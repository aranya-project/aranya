//! Integration tests for certificate generation.

#![allow(clippy::arithmetic_side_effects, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aranya_certgen::{CaCert, CertGenError, CertPaths, SaveOptions, SubjectAltName};
use x509_parser::prelude::*;

#[test]
fn test_ca_cert_roundtrip() {
    let ca = CaCert::new("Test CA", 365).expect("should create CA");

    let dir = tempfile::tempdir().unwrap();
    let paths = CertPaths::new(dir.path().join("ca"));

    ca.save(&paths, SaveOptions::default())
        .expect("should save");
    let loaded = CaCert::load(&paths).expect("should load");

    assert_eq!(ca.cert_pem(), loaded.cert_pem());

    // Verify the files are named correctly
    assert!(paths.cert().exists());
    assert!(paths.key().exists());
}

#[test]
fn test_signed_cert_save() {
    let ca = CaCert::new("Test CA", 365).expect("should create CA");

    let cert = ca
        .generate("test-server", 365)
        .expect("should generate cert");

    let dir = tempfile::tempdir().unwrap();
    let paths = CertPaths::new(dir.path().join("server"));

    cert.save(&paths, SaveOptions::default())
        .expect("should save");

    // Verify the files are named correctly
    assert!(paths.cert().exists());
    assert!(paths.key().exists());
}

#[test]
fn test_multiple_certs_are_unique() {
    let ca = CaCert::new("Test CA", 365).expect("should create CA");

    let cert1 = ca
        .generate("server-1", 365)
        .expect("should generate cert 1");
    let cert2 = ca
        .generate("server-2", 365)
        .expect("should generate cert 2");

    // Each generated cert should be unique
    assert_ne!(cert1.cert_pem(), cert2.cert_pem());
}

#[test]
fn test_cert_signed_by_ca() {
    let ca = CaCert::new("Test CA", 365).expect("should create CA");

    let cert = ca
        .generate("test-server", 365)
        .expect("should generate cert");

    // Parse the CA certificate to get its public key
    let (_, ca_pem) = parse_x509_pem(ca.cert_pem().as_bytes()).expect("should parse CA PEM");
    let ca_cert = ca_pem.parse_x509().expect("should parse CA cert");

    // Parse the signed certificate
    let (_, signed_pem) =
        parse_x509_pem(cert.cert_pem().as_bytes()).expect("should parse signed PEM");
    let signed_cert = signed_pem.parse_x509().expect("should parse signed cert");

    // Verify the signed certificate's signature using the CA's public key
    signed_cert
        .verify_signature(Some(ca_cert.public_key()))
        .expect("certificate should be signed by CA");
}

#[test]
fn test_save_fails_if_dir_not_exists() {
    let ca = CaCert::new("Test CA", 365).expect("should create CA");

    let dir = tempfile::tempdir().unwrap();
    let paths = CertPaths::new(dir.path().join("nonexistent").join("ca"));

    let result = ca.save(&paths, SaveOptions::default());

    assert!(
        matches!(result, Err(CertGenError::DirNotFound(_))),
        "expected DirNotFound error, got {:?}",
        result
    );
}

#[test]
fn test_save_fails_if_file_exists() {
    let ca = CaCert::new("Test CA", 365).expect("should create CA");

    let dir = tempfile::tempdir().unwrap();
    let paths = CertPaths::new(dir.path().join("ca"));

    // Save once successfully
    ca.save(&paths, SaveOptions::default())
        .expect("first save should succeed");

    // Second save should fail because files exist
    let result = ca.save(&paths, SaveOptions::default());

    assert!(
        matches!(result, Err(CertGenError::FileExists(_))),
        "expected FileExists error, got {:?}",
        result
    );
}

#[test]
fn test_save_with_create_parents() {
    let ca = CaCert::new("Test CA", 365).expect("should create CA");

    let dir = tempfile::tempdir().unwrap();
    let paths = CertPaths::new(dir.path().join("a").join("b").join("c").join("ca"));

    // Should succeed with create_parents option
    ca.save(&paths, SaveOptions::default().create_parents())
        .expect("save with create_parents should succeed");

    assert!(paths.cert().exists());
    assert!(paths.key().exists());
}

#[test]
fn test_save_with_force() {
    let ca = CaCert::new("Test CA", 365).expect("should create CA");

    let dir = tempfile::tempdir().unwrap();
    let paths = CertPaths::new(dir.path().join("ca"));

    // Save once
    ca.save(&paths, SaveOptions::default())
        .expect("first save should succeed");

    // Second save with force should succeed
    ca.save(&paths, SaveOptions::default().force())
        .expect("save with force should succeed");
}

#[test]
fn test_hostname_cn_creates_dns_san() {
    let ca = CaCert::new("Test CA", 365).expect("should create CA");

    let cert = ca
        .generate("my-server.local", 365)
        .expect("should generate cert");

    // Parse the certificate and verify SANs
    let (_, pem) = parse_x509_pem(cert.cert_pem().as_bytes()).expect("should parse PEM");
    let x509_cert = pem.parse_x509().expect("should parse cert");

    // Get Subject Alternative Names extension
    let san_ext = x509_cert
        .get_extension_unique(&oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME)
        .expect("should have SAN extension")
        .expect("SAN extension should exist");

    let san = match san_ext.parsed_extension() {
        ParsedExtension::SubjectAlternativeName(san) => san,
        _ => panic!("expected SubjectAlternativeName"),
    };

    // Should have exactly one DNS SAN matching the CN
    assert_eq!(san.general_names.len(), 1);
    match &san.general_names[0] {
        GeneralName::DNSName(name) => assert_eq!(*name, "my-server.local"),
        other => panic!("expected DNSName, got {:?}", other),
    }
}

#[test]
fn test_ipv4_cn_creates_ip_san() {
    let ca = CaCert::new("Test CA", 365).expect("should create CA");

    let cert = ca
        .generate("127.0.0.1", 365)
        .expect("should generate cert with IPv4 CN");

    // Parse the certificate and verify SANs
    let (_, pem) = parse_x509_pem(cert.cert_pem().as_bytes()).expect("should parse PEM");
    let x509_cert = pem.parse_x509().expect("should parse cert");

    // Get Subject Alternative Names extension
    let san_ext = x509_cert
        .get_extension_unique(&oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME)
        .expect("should have SAN extension")
        .expect("SAN extension should exist");

    let san = match san_ext.parsed_extension() {
        ParsedExtension::SubjectAlternativeName(san) => san,
        _ => panic!("expected SubjectAlternativeName"),
    };

    // Should have exactly one IP SAN matching the CN
    assert_eq!(san.general_names.len(), 1);
    match &san.general_names[0] {
        GeneralName::IPAddress(bytes) => {
            assert_eq!(bytes.len(), 4);
            let arr: [u8; 4] = (*bytes).try_into().expect("should be 4 bytes");
            assert_eq!(
                IpAddr::V4(Ipv4Addr::from(arr)),
                "127.0.0.1".parse::<IpAddr>().unwrap()
            );
        }
        other => panic!("expected IPAddress, got {:?}", other),
    }
}

#[test]
fn test_ipv6_cn_creates_ip_san() {
    let ca = CaCert::new("Test CA", 365).expect("should create CA");

    let cert = ca
        .generate("::1", 365)
        .expect("should generate cert with IPv6 CN");

    // Parse the certificate and verify SANs
    let (_, pem) = parse_x509_pem(cert.cert_pem().as_bytes()).expect("should parse PEM");
    let x509_cert = pem.parse_x509().expect("should parse cert");

    // Get Subject Alternative Names extension
    let san_ext = x509_cert
        .get_extension_unique(&oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME)
        .expect("should have SAN extension")
        .expect("SAN extension should exist");

    let san = match san_ext.parsed_extension() {
        ParsedExtension::SubjectAlternativeName(san) => san,
        _ => panic!("expected SubjectAlternativeName"),
    };

    // Should have exactly one IP SAN matching the CN
    assert_eq!(san.general_names.len(), 1);
    match &san.general_names[0] {
        GeneralName::IPAddress(bytes) => {
            assert_eq!(bytes.len(), 16);
            let arr: [u8; 16] = (*bytes).try_into().expect("should be 16 bytes");
            assert_eq!(
                IpAddr::V6(Ipv6Addr::from(arr)),
                "::1".parse::<IpAddr>().unwrap()
            );
        }
        other => panic!("expected IPAddress, got {:?}", other),
    }
}

/// Returns the SANs of a PEM certificate as `SubjectAltName`s.
fn parse_sans(cert_pem: &str) -> Vec<SubjectAltName> {
    let (_, pem) = parse_x509_pem(cert_pem.as_bytes()).expect("should parse PEM");
    let x509_cert = pem.parse_x509().expect("should parse cert");
    let san_ext = x509_cert
        .get_extension_unique(&oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME)
        .expect("should have SAN extension")
        .expect("SAN extension should exist");
    let san = match san_ext.parsed_extension() {
        ParsedExtension::SubjectAlternativeName(san) => san,
        _ => panic!("expected SubjectAlternativeName"),
    };
    san.general_names
        .iter()
        .map(|gn| match gn {
            GeneralName::DNSName(name) => SubjectAltName::dns_unchecked(*name),
            GeneralName::IPAddress(bytes) => match bytes.len() {
                4 => {
                    let arr: [u8; 4] = (*bytes).try_into().expect("4 bytes");
                    SubjectAltName::Ip(IpAddr::V4(Ipv4Addr::from(arr)))
                }
                16 => {
                    let arr: [u8; 16] = (*bytes).try_into().expect("16 bytes");
                    SubjectAltName::Ip(IpAddr::V6(Ipv6Addr::from(arr)))
                }
                n => panic!("unexpected IP length {n}"),
            },
            other => panic!("unexpected SAN {:?}", other),
        })
        .collect()
}

#[test]
fn test_multiple_sans() {
    let ca = CaCert::new("Test CA", 365).expect("should create CA");

    let sans = vec![
        SubjectAltName::Ip("10.0.0.5".parse().unwrap()),
        SubjectAltName::Ip("192.168.1.5".parse().unwrap()),
        SubjectAltName::Ip("fd00::5".parse().unwrap()),
        SubjectAltName::dns("device1.example.com").unwrap(),
        SubjectAltName::dns("device1.local").unwrap(),
    ];
    let cert = ca
        .generate_with_sans("device1", &sans, 365)
        .expect("should generate cert");

    // Exactly the given SANs; the CN is not added.
    assert_eq!(parse_sans(cert.cert_pem()), sans);
    assert_eq!(cert.subject_alt_names(), sans.as_slice());

    // Still signed by the CA.
    let (_, ca_pem) = parse_x509_pem(ca.cert_pem().as_bytes()).unwrap();
    let ca_cert = ca_pem.parse_x509().unwrap();
    let (_, pem) = parse_x509_pem(cert.cert_pem().as_bytes()).unwrap();
    pem.parse_x509()
        .unwrap()
        .verify_signature(Some(ca_cert.public_key()))
        .expect("certificate should be signed by CA");
}

#[test]
fn test_duplicate_sans_removed() {
    let ca = CaCert::new("Test CA", 365).expect("should create CA");

    let ip = SubjectAltName::Ip("10.0.0.5".parse().unwrap());
    let dns = SubjectAltName::dns("device1.example.com").unwrap();
    let cert = ca
        .generate_with_sans("device1", &[ip.clone(), dns.clone(), ip.clone()], 365)
        .expect("should generate cert");

    assert_eq!(parse_sans(cert.cert_pem()), vec![ip, dns]);
}

#[test]
fn test_empty_sans_falls_back_to_cn() {
    let ca = CaCert::new("Test CA", 365).expect("should create CA");

    let cert = ca
        .generate_with_sans("10.0.0.5", &[], 365)
        .expect("should generate cert");

    assert_eq!(
        parse_sans(cert.cert_pem()),
        vec![SubjectAltName::Ip("10.0.0.5".parse().unwrap())]
    );
}

#[test]
fn test_invalid_cn_fallback_rejected() {
    let ca = CaCert::new("Test CA", 365).expect("should create CA");

    // With no SANs the CN becomes the SAN, so it must pass `DnsName::new`.
    for cn in ["My Device", "host:4321"] {
        assert!(
            matches!(ca.generate(cn, 365), Err(CertGenError::InvalidSan { .. })),
            "expected InvalidSan for CN {cn:?}"
        );
    }

    // Any CN is fine when SANs are given explicitly.
    let sans = [SubjectAltName::Ip("10.0.0.5".parse().unwrap())];
    ca.generate_with_sans("My Device", &sans, 365)
        .expect("should generate cert");
}

#[test]
fn test_wildcard_dns_san() {
    let ca = CaCert::new("Test CA", 365).expect("should create CA");

    let sans = vec![SubjectAltName::dns("*.example.com").unwrap()];
    let cert = ca
        .generate_with_sans("wildcard", &sans, 365)
        .expect("should generate cert");

    assert_eq!(parse_sans(cert.cert_pem()), sans);
}

#[test]
fn test_san_parse_auto_detects() {
    assert_eq!(
        "10.0.0.5".parse::<SubjectAltName>().unwrap(),
        SubjectAltName::Ip("10.0.0.5".parse().unwrap())
    );
    assert_eq!(
        "::1".parse::<SubjectAltName>().unwrap(),
        SubjectAltName::Ip("::1".parse().unwrap())
    );
    assert_eq!(
        "host.example.com".parse::<SubjectAltName>().unwrap(),
        SubjectAltName::dns("host.example.com").unwrap()
    );
}

#[test]
fn test_invalid_dns_sans_rejected() {
    for bad in [
        "",
        "has space",
        "10.0.0.5",
        "::1",
        "caf\u{e9}.example",
        "host:4321",
        "host/path",
    ] {
        assert!(
            matches!(
                SubjectAltName::dns(bad),
                Err(CertGenError::InvalidSan { .. })
            ),
            "expected InvalidSan for {bad:?}"
        );
    }
}

#[test]
fn test_dns_unchecked_skips_validation() {
    // `dns` rejects an IP literal; `dns_unchecked` is the escape hatch.
    let san = SubjectAltName::dns_unchecked("10.0.0.5");
    let ca = CaCert::new("Test CA", 365).expect("should create CA");
    let cert = ca
        .generate_with_sans("device1", std::slice::from_ref(&san), 365)
        .expect("should generate cert");
    assert_eq!(parse_sans(cert.cert_pem()), vec![san]);
}
