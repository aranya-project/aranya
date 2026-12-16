//! Library for generating root CA certificates and signed certificates.
//!
//! All generated keys currently use **P-256 ECDSA** (NIST P-256 / secp256r1 curve with ECDSA signatures).
//!
//! # Future Work
//!
//! The following features may be added in the future:
//!
//! - **DER/BER format support**: Currently only PEM format is supported for saving/loading
//!   certificates. DER (Distinguished Encoding Rules) and BER (Basic Encoding Rules)
//!   binary format support could be added for environments where base64 encoding
//!   overhead is undesirable.
//!
//! - **Additional key types**: Support for other key algorithms such as:
//!   - P-384 ECDSA
//!   - Ed25519
//!   - HPKE (Hybrid Public Key Encryption) keys for use with MLS or other protocols
//!   - Post-quantum algorithms (e.g., ML-KEM, ML-DSA)
//!
//! - **Certificate extensions**: Support for additional X.509 extensions such as
//!   custom OIDs and extension values.
//!
//! - **CSR support**: Certificate Signing Request (CSR) generation and signing.
//!
//! # Example
//!
//! ```no_run
//! use aranya_certgen::{CaCert, CertPaths, SaveOptions};
//!
//! // Create a new CA and save
//! let ca = CaCert::new("My Root CA", 365).unwrap();
//! ca.save(&CertPaths::new("ca"), SaveOptions::default())
//!     .unwrap();
//!
//! // Generate a signed certificate and save
//! let signed = ca.generate("my-server", 365).unwrap();
//! signed
//!     .save(&CertPaths::new("server"), SaveOptions::default())
//!     .unwrap();
//!
//! // Save to a specific path with options
//! ca.save(
//!     &CertPaths::new("./certs/myca"),
//!     SaveOptions::default().create_parents(),
//! )
//! .unwrap();
//! ```
//!
//! # Multiple Addresses (SANs)
//!
//! By default the CN is the certificate's only Subject Alternative Name (SAN).
//! A device reachable at several IPs or DNS names can list them all:
//!
//! ```
//! use aranya_certgen::{CaCert, SubjectAltName};
//!
//! let ca = CaCert::new("My Root CA", 365).unwrap();
//! let sans = [
//!     SubjectAltName::Ip("10.0.0.5".parse().unwrap()),
//!     SubjectAltName::Ip("fd00::5".parse().unwrap()),
//!     SubjectAltName::dns("device1.example.com").unwrap(),
//! ];
//! let signed = ca.generate_with_sans("device1", &sans, 365).unwrap();
//! ```
//!
//! # Loading an Existing CA
//!
//! ```no_run
//! use aranya_certgen::{CaCert, CertPaths};
//!
//! let ca = CaCert::load(&CertPaths::new("ca")).unwrap();
//! let ca = CaCert::load(&CertPaths::new("./certs/myca")).unwrap();
//!
//! // Generate certificates signed by the loaded CA
//! let signed = ca.generate("server", 365).unwrap();
//! ```

mod cert;
mod error;

pub use cert::{CaCert, CertPaths, DnsName, SaveOptions, SignedCert, SubjectAltName};
pub use error::CertGenError;
