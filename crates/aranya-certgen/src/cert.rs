//! Certificate types for CA and signed certificates.

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    collections::HashSet,
    fmt,
    fs::{self, OpenOptions},
    io::Write,
    net::IpAddr,
    ops::Deref,
    path::{Path, PathBuf},
    str::FromStr,
};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, DnValue, ExtendedKeyUsagePurpose,
    IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, SigningKey,
};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::error::CertGenError;

/// Options for saving certificates to disk.
#[derive(Debug, Clone, Default)]
pub struct SaveOptions {
    /// Create parent directories if they don't exist.
    pub create_parents: bool,
    /// Overwrite existing files.
    pub force: bool,
}

impl SaveOptions {
    /// Enable creating parent directories if they don't exist.
    pub fn create_parents(mut self) -> Self {
        self.create_parents = true;
        self
    }

    /// Enable overwriting existing files.
    pub fn force(mut self) -> Self {
        self.force = true;
        self
    }
}

/// A DNS name for use in a [`SubjectAltName`].
///
/// [`DnsName::new`] applies a few sanity checks; [`DnsName::new_unchecked`]
/// skips them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DnsName(String);

impl DnsName {
    /// Creates a DNS name after basic sanity checks.
    ///
    /// The name may only contain ASCII letters, digits, `.`, `-`, `_` and `*`
    /// (for wildcards). The checks only catch common mistakes. They do not
    /// verify that the name is well-formed (e.g. `a..b` is accepted), and a
    /// malformed name yields a SAN that never matches.
    ///
    /// # Errors
    ///
    /// Returns [`CertGenError::InvalidSan`] if the name is empty, contains any
    /// other character, or is an IP address (use [`SubjectAltName::Ip`] for
    /// those; rustls will not match an IP against a DNS SAN).
    pub fn new(name: impl Into<String>) -> Result<Self, CertGenError> {
        let name = name.into();
        let reason = if name.is_empty() {
            Some("DNS name is empty")
        } else if !name.chars().all(is_dns_char) {
            Some("DNS name may only contain ASCII letters, digits, '.', '-', '_' and '*'")
        } else if name.parse::<IpAddr>().is_ok() {
            Some("IP address given as DNS name; use an IP SAN")
        } else {
            None
        };
        match reason {
            Some(reason) => Err(CertGenError::InvalidSan {
                value: name,
                reason,
            }),
            None => Ok(Self(name)),
        }
    }

    /// Creates a DNS name without the checks in [`DnsName::new`].
    ///
    /// An escape hatch for names the checks wrongly reject. Certificate
    /// generation still fails if the name is not ASCII.
    pub fn new_unchecked(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// Returns the name as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Returns whether `c` may appear in a [`DnsName`].
///
/// `_` is not valid in hostnames but is common in practice and accepted by
/// rustls. `*` is for wildcard labels.
fn is_dns_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '*')
}

impl fmt::Display for DnsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A Subject Alternative Name (SAN) entry for a signed certificate.
///
/// SANs list the addresses a device is reachable at. rustls ignores the CN and
/// only checks SANs, so peers must connect using one of these values.
///
/// [`FromStr`] auto-detects the type: input that parses as an IP address
/// becomes [`SubjectAltName::Ip`], anything else [`SubjectAltName::Dns`].
///
/// # Example
///
/// ```
/// use aranya_certgen::SubjectAltName;
///
/// let ip: SubjectAltName = "10.0.0.5".parse().unwrap();
/// assert!(matches!(ip, SubjectAltName::Ip(_)));
///
/// let dns: SubjectAltName = "device1.example.com".parse().unwrap();
/// assert!(matches!(dns, SubjectAltName::Dns(_)));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SubjectAltName {
    /// A DNS name, e.g. `device1.example.com` or `*.example.com`.
    Dns(DnsName),
    /// An IPv4 or IPv6 address.
    Ip(IpAddr),
}

impl SubjectAltName {
    /// Creates a DNS SAN, checking the name with [`DnsName::new`].
    ///
    /// # Errors
    ///
    /// Returns [`CertGenError::InvalidSan`] if [`DnsName::new`] rejects the
    /// name.
    pub fn dns(name: impl Into<String>) -> Result<Self, CertGenError> {
        DnsName::new(name).map(Self::Dns)
    }

    /// Creates a DNS SAN without checking the name.
    ///
    /// See [`DnsName::new_unchecked`].
    pub fn dns_unchecked(name: impl Into<String>) -> Self {
        Self::Dns(DnsName::new_unchecked(name))
    }

    fn to_rcgen(&self) -> Result<SanType, CertGenError> {
        Ok(match self {
            Self::Dns(name) => SanType::DnsName(name.as_str().try_into()?),
            Self::Ip(ip) => SanType::IpAddress(*ip),
        })
    }
}

impl From<DnsName> for SubjectAltName {
    fn from(name: DnsName) -> Self {
        Self::Dns(name)
    }
}

impl From<IpAddr> for SubjectAltName {
    fn from(ip: IpAddr) -> Self {
        Self::Ip(ip)
    }
}

impl FromStr for SubjectAltName {
    type Err = CertGenError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.parse::<IpAddr>() {
            Ok(ip) => Ok(Self::Ip(ip)),
            Err(_) => Self::dns(s),
        }
    }
}

impl fmt::Display for SubjectAltName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(name) => write!(f, "DNS:{name}"),
            Self::Ip(ip) => write!(f, "IP:{ip}"),
        }
    }
}

/// Paths for certificate and private key files.
///
/// Provides a single source of truth for path calculation, ensuring consistent
/// naming conventions across save and load operations.
///
/// # Example
///
/// ```
/// use aranya_certgen::CertPaths;
///
/// let paths = CertPaths::new("ca");
/// assert_eq!(paths.cert().to_str().unwrap(), "ca.crt.pem");
/// assert_eq!(paths.key().to_str().unwrap(), "ca.key.pem");
///
/// let paths = CertPaths::new("./certs/server");
/// assert_eq!(paths.cert().to_str().unwrap(), "./certs/server.crt.pem");
/// assert_eq!(paths.key().to_str().unwrap(), "./certs/server.key.pem");
/// ```
#[derive(Debug, Clone)]
pub struct CertPaths {
    /// Path to the certificate file (`.crt.pem`).
    cert: PathBuf,
    /// Path to the private key file (`.key.pem`).
    key: PathBuf,
}

impl CertPaths {
    /// Creates paths from a prefix.
    ///
    /// The prefix is used as the base path, with `.crt.pem` and `.key.pem`
    /// extensions appended for the certificate and key files respectively.
    pub fn new(prefix: impl AsRef<Path>) -> Self {
        let prefix = prefix.as_ref();
        Self {
            cert: prefix.with_extension("crt.pem"),
            key: prefix.with_extension("key.pem"),
        }
    }

    /// Returns the path to the certificate file.
    pub fn cert(&self) -> &Path {
        &self.cert
    }

    /// Returns the path to the private key file.
    pub fn key(&self) -> &Path {
        &self.key
    }
}

/// A Certificate Authority (CA) certificate that can sign other certificates.
///
/// `CaCert` holds a CA certificate and its private key, and can generate
/// signed certificates. All generated keys use P-256 ECDSA.
///
/// # Security
///
/// The private key is wrapped in [`Zeroizing`] and automatically zeroized when dropped
/// to prevent key material from lingering in memory. The key is stored directly (not
/// inside rcgen's `Issuer`). When signing certificates, an `Issuer` is created temporarily
/// with a reference to the key - no copy is made.
///
/// # Example
///
/// ```no_run
/// use aranya_certgen::{CaCert, CertPaths, SaveOptions};
///
/// // Create a new CA and save
/// let ca = CaCert::new("My CA", 365).unwrap();
/// ca.save(&CertPaths::new("ca"), SaveOptions::default())
///     .unwrap();
///
/// // Generate a signed certificate
/// let signed = ca.generate("my-server", 365).unwrap();
/// signed
///     .save(&CertPaths::new("server"), SaveOptions::default())
///     .unwrap();
/// ```
// Debug intentionally not implemented to avoid risk of exposing private keys.
#[allow(missing_debug_implementations)]
pub struct CaCert {
    cert_pem: String,
    key: Zeroizing<KeyPair>,
}

impl CaCert {
    /// Creates a new Certificate Authority (CA) with a self-signed certificate.
    ///
    /// Generates a new P-256 ECDSA key pair and creates a self-signed CA certificate
    /// that can be used to sign other certificates.
    ///
    /// # Arguments
    ///
    /// * `cn` - The Common Name (CN) for the CA certificate.
    /// * `days` - The validity period in days from now.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - `days` is 0 ([`CertGenError::InvalidDays`])
    /// - Key generation or certificate signing fails ([`CertGenError::Generate`])
    pub fn new(cn: &str, days: u32) -> Result<Self, CertGenError> {
        if days == 0 {
            return Err(CertGenError::InvalidDays);
        }
        let (cert, key) = generate_root_ca(cn, days)?;
        let cert_pem = cert.pem();

        Ok(Self {
            cert_pem,
            key: Zeroizing::new(key),
        })
    }

    /// Generates a leaf certificate signed by this CA.
    ///
    /// Creates a new P-256 ECDSA key pair and generates a certificate signed by
    /// this CA. The resulting certificate cannot sign other certificates.
    ///
    /// The CN is also used as the certificate's only SAN (an IP SAN if it
    /// parses as an IP address, otherwise a DNS SAN checked with
    /// [`DnsName::new`]). Use [`CaCert::generate_with_sans`] to list multiple
    /// addresses, or to use a CN that is not a valid address.
    ///
    /// # Arguments
    ///
    /// * `cn` - The Common Name (CN) for the certificate.
    /// * `days` - The validity period in days from now. Must be greater than 0.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - `days` is 0 ([`CertGenError::InvalidDays`])
    /// - The CN is neither an IP address nor a valid DNS name
    ///   ([`CertGenError::InvalidSan`])
    /// - Key generation or certificate signing fails ([`CertGenError::Generate`])
    pub fn generate(&self, cn: &str, days: u32) -> Result<SignedCert, CertGenError> {
        self.generate_with_sans(cn, &[], days)
    }

    /// Generates a leaf certificate signed by this CA with explicit SANs.
    ///
    /// Use this when a device is reachable at more than one address (e.g.
    /// several IPs and/or DNS names). Peers may connect using any of them.
    ///
    /// If `sans` is empty, the CN is used as the only SAN, as in
    /// [`CaCert::generate`], and must be an IP address or a valid DNS name. Otherwise exactly the given SANs are used (the CN
    /// is not added) and duplicates are removed.
    ///
    /// # Arguments
    ///
    /// * `cn` - The Common Name (CN) for the certificate.
    /// * `sans` - The Subject Alternative Names for the certificate.
    /// * `days` - The validity period in days from now. Must be greater than 0.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - `days` is 0 ([`CertGenError::InvalidDays`])
    /// - `sans` is empty and the CN is neither an IP address nor a valid DNS
    ///   name ([`CertGenError::InvalidSan`])
    /// - A DNS SAN is not ASCII ([`CertGenError::Generate`])
    /// - Key generation or certificate signing fails ([`CertGenError::Generate`])
    ///
    /// # Example
    ///
    /// ```
    /// use aranya_certgen::{CaCert, SubjectAltName};
    ///
    /// let ca = CaCert::new("My CA", 365).unwrap();
    /// let sans = [
    ///     "10.0.0.5".parse::<SubjectAltName>().unwrap(),
    ///     "192.168.1.5".parse().unwrap(),
    ///     SubjectAltName::dns("device1.example.com").unwrap(),
    /// ];
    /// let signed = ca.generate_with_sans("device1", &sans, 365).unwrap();
    /// ```
    pub fn generate_with_sans(
        &self,
        cn: &str,
        sans: &[SubjectAltName],
        days: u32,
    ) -> Result<SignedCert, CertGenError> {
        if days == 0 {
            return Err(CertGenError::InvalidDays);
        }
        let sans = if sans.is_empty() {
            vec![cn.parse::<SubjectAltName>()?]
        } else {
            // Drop duplicates, keeping the caller's order.
            let mut seen = HashSet::with_capacity(sans.len());
            sans.iter()
                .filter(|san| seen.insert(*san))
                .cloned()
                .collect()
        };
        // Create issuer on-demand using a reference to our key.
        let issuer = Issuer::from_ca_cert_pem(&self.cert_pem, self.key.deref())?;
        let (cert, key) = generate_signed_cert(cn, &sans, &issuer, days)?;
        let cert_pem = cert.pem();

        Ok(SignedCert {
            cert_pem,
            key: Zeroizing::new(key),
            sans,
        })
    }

    /// Loads a CA certificate and private key from PEM files.
    ///
    /// # Arguments
    ///
    /// * `paths` - Paths to the certificate and key files.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The files cannot be read ([`CertGenError::Io`])
    /// - The certificate cannot be parsed ([`CertGenError::ParseCert`])
    /// - The private key cannot be parsed ([`CertGenError::ParseKey`])
    pub fn load(paths: &CertPaths) -> Result<Self, CertGenError> {
        let cert_pem =
            fs::read_to_string(&paths.cert).map_err(|e| CertGenError::io(&paths.cert, e))?;

        // Wrap in Zeroizing to ensure the key PEM is zeroized on drop, even if parsing fails
        let key_pem = Zeroizing::new(
            fs::read_to_string(&paths.key).map_err(|e| CertGenError::io(&paths.key, e))?,
        );

        let key = Zeroizing::new(
            KeyPair::from_pem(&key_pem).map_err(|e| CertGenError::parse_key(&paths.key, e))?,
        );

        // Validate that the cert is a valid CA certificate
        Issuer::from_ca_cert_pem(&cert_pem, &*key)
            .map_err(|e| CertGenError::not_ca_cert(&paths.cert, e))?;

        Ok(Self { cert_pem, key })
    }

    /// Saves the CA certificate and private key to PEM files.
    ///
    /// # Arguments
    ///
    /// * `paths` - Paths to save the certificate and key files.
    /// * `options` - Settings for directory creation and file overwriting.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - [`CertGenError::DirNotFound`] if directory doesn't exist and `create_parents` is false
    /// - [`CertGenError::FileExists`] if files exist and `force` is false
    /// - [`CertGenError::Io`] if writing files fails
    pub fn save(&self, paths: &CertPaths, options: SaveOptions) -> Result<(), CertGenError> {
        save_cert_and_key(paths, &self.cert_pem, &self.key.serialize_pem(), options)
    }

    /// Returns the certificate as a PEM-encoded string.
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }
}

/// A signed leaf certificate that cannot sign other certificates.
///
/// `SignedCert` holds a certificate signed by a CA and its private key.
/// Unlike [`CaCert`], this type cannot be used to sign other certificates.
///
/// # Security
///
/// The private key is wrapped in [`Zeroizing`] and automatically zeroized when dropped
/// to prevent key material from lingering in memory.
///
/// # Example
///
/// ```no_run
/// use aranya_certgen::{CaCert, CertPaths, SaveOptions};
///
/// let ca = CaCert::new("My CA", 365).unwrap();
/// let signed = ca.generate("my-server", 365).unwrap();
/// signed
///     .save(&CertPaths::new("server"), SaveOptions::default())
///     .unwrap();
/// ```
// Debug intentionally not implemented to avoid risk of exposing private keys.
#[allow(missing_debug_implementations)]
pub struct SignedCert {
    cert_pem: String,
    key: Zeroizing<KeyPair>,
    sans: Vec<SubjectAltName>,
}

impl SignedCert {
    /// Saves the certificate and private key to PEM files.
    ///
    /// # Arguments
    ///
    /// * `paths` - Paths to save the certificate and key files.
    /// * `options` - Settings for directory creation and file overwriting.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - [`CertGenError::DirNotFound`] if directory doesn't exist and `create_parents` is false
    /// - [`CertGenError::FileExists`] if files exist and `force` is false
    /// - [`CertGenError::Io`] if writing files fails
    pub fn save(&self, paths: &CertPaths, options: SaveOptions) -> Result<(), CertGenError> {
        save_cert_and_key(paths, &self.cert_pem, &self.key.serialize_pem(), options)
    }

    /// Returns the certificate as a PEM-encoded string.
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// Returns the Subject Alternative Names in the certificate.
    pub fn subject_alt_names(&self) -> &[SubjectAltName] {
        &self.sans
    }
}

// ============================================================================
// Internal helper functions
// ============================================================================

/// Saves a certificate and private key to PEM files.
fn save_cert_and_key(
    paths: &CertPaths,
    cert_pem: &str,
    key_pem: &str,
    options: SaveOptions,
) -> Result<(), CertGenError> {
    // Check/create parent directory
    if let Some(dir) = paths.cert.parent()
        && !dir.as_os_str().is_empty()
        && !dir.exists()
    {
        if options.create_parents {
            fs::create_dir_all(dir).map_err(|e| CertGenError::io(dir, e))?;
        } else {
            return Err(CertGenError::DirNotFound(dir.display().to_string()));
        }
    }

    // Write certificate file using OpenOptions to avoid TOCTOU race condition.
    // Use create_new when force is false to atomically fail if file exists.
    let mut cert_options = OpenOptions::new();
    cert_options.write(true);
    if options.force {
        cert_options.create(true).truncate(true);
    } else {
        cert_options.create_new(true);
    }
    let mut cert_file = cert_options
        .open(&paths.cert)
        .map_err(|e| CertGenError::io(&paths.cert, e))?;
    cert_file
        .write_all(cert_pem.as_bytes())
        .map_err(|e| CertGenError::io(&paths.cert, e))?;

    // Write private key with restrictive permissions set at creation time
    // to prevent race condition where others could read the key before
    // permissions are set.
    let mut key_options = OpenOptions::new();
    key_options.write(true);
    if options.force {
        key_options.create(true).truncate(true);
    } else {
        key_options.create_new(true);
    }
    // Set restrictive permissions on Unix. Windows uses ACLs which require different APIs.
    #[cfg(unix)]
    key_options.mode(0o600);
    let mut key_file = key_options
        .open(&paths.key)
        .map_err(|e| CertGenError::io(&paths.key, e))?;
    key_file
        .write_all(key_pem.as_bytes())
        .map_err(|e| CertGenError::io(&paths.key, e))?;

    Ok(())
}

/// Generates a self-signed root CA certificate with a P-256 ECDSA private key.
fn generate_root_ca(cn: &str, days: u32) -> Result<(Certificate, KeyPair), CertGenError> {
    let mut params = CertificateParams::default();

    params
        .distinguished_name
        .push(DnType::CommonName, DnValue::Utf8String(cn.to_string()));
    params.distinguished_name.push(
        DnType::OrganizationName,
        DnValue::Utf8String("Certificate Authority".to_string()),
    );

    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];

    let now = OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now
        .checked_add(Duration::days(i64::from(days)))
        .ok_or(CertGenError::InvalidDays)?;

    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;

    Ok((cert, key_pair))
}

/// Generates a certificate signed by a CA with a P-256 ECDSA private key.
fn generate_signed_cert(
    cn: &str,
    sans: &[SubjectAltName],
    issuer: &Issuer<'_, impl SigningKey>,
    days: u32,
) -> Result<(Certificate, KeyPair), CertGenError> {
    let mut params = CertificateParams::default();

    params
        .distinguished_name
        .push(DnType::CommonName, DnValue::Utf8String(cn.to_string()));

    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];

    // rustls ignores CN and only checks SANs.
    params.subject_alt_names = sans
        .iter()
        .map(SubjectAltName::to_rcgen)
        .collect::<Result<_, _>>()?;

    let now = OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now
        .checked_add(Duration::days(i64::from(days)))
        .ok_or(CertGenError::InvalidDays)?;

    let key_pair = KeyPair::generate()?;
    let cert = params.signed_by(&key_pair, issuer)?;

    Ok((cert, key_pair))
}
