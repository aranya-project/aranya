//! Error types for certificate generation operations.

use std::path::Path;

use thiserror::Error;

/// Errors that can occur during certificate generation operations.
#[derive(Error, Debug)]
pub enum CertGenError {
    /// An I/O error occurred while reading or writing a file.
    #[error("IO error for '{path}': {source}")]
    Io {
        /// The path to the file that caused the error.
        path: String,
        /// The underlying I/O error.
        source: std::io::Error,
    },

    /// Failed to parse a PEM-encoded certificate.
    #[error("Failed to parse certificate '{path}': {source}")]
    ParseCert {
        /// The path to the certificate file that failed to parse.
        path: String,
        /// The underlying parsing error.
        source: rcgen::Error,
    },

    /// Failed to parse a PEM-encoded private key.
    #[error("Failed to parse private key '{path}': {source}")]
    ParseKey {
        /// The path to the key file that failed to parse.
        path: String,
        /// The underlying parsing error.
        source: rcgen::Error,
    },

    /// Failed to generate a certificate.
    #[error("Failed to generate certificate: {0}")]
    Generate(#[from] rcgen::Error),

    /// Invalid validity period.
    #[error("Invalid validity period: days must be greater than 0")]
    InvalidDays,

    /// Invalid Subject Alternative Name.
    #[error("Invalid subject alternative name '{value}': {reason}")]
    InvalidSan {
        /// The rejected value.
        value: String,
        /// Why it was rejected.
        reason: &'static str,
    },

    /// Directory does not exist.
    #[error("Directory does not exist: {0}")]
    DirNotFound(String),

    /// File already exists.
    #[error("File already exists: {0}")]
    FileExists(String),

    /// Certificate is not a valid CA certificate.
    #[error("Certificate '{path}' is not a valid CA certificate: {source}")]
    NotCaCert {
        /// The path to the certificate file.
        path: String,
        /// The underlying error from rcgen.
        source: rcgen::Error,
    },
}

impl CertGenError {
    /// Creates a new I/O error with the given path and source error.
    ///
    /// If the error is `AlreadyExists`, returns [`CertGenError::FileExists`] instead.
    pub fn io(path: impl AsRef<Path>, source: std::io::Error) -> Self {
        let path = path.as_ref().display().to_string();
        if source.kind() == std::io::ErrorKind::AlreadyExists {
            return Self::FileExists(path);
        }
        Self::Io { path, source }
    }

    /// Creates a new certificate parsing error with the given path and source error.
    pub fn parse_cert(path: impl AsRef<Path>, source: rcgen::Error) -> Self {
        Self::ParseCert {
            path: path.as_ref().display().to_string(),
            source,
        }
    }

    /// Creates a new key parsing error with the given path and source error.
    pub fn parse_key(path: impl AsRef<Path>, source: rcgen::Error) -> Self {
        Self::ParseKey {
            path: path.as_ref().display().to_string(),
            source,
        }
    }

    /// Creates a new error indicating the certificate is not a valid CA.
    pub fn not_ca_cert(path: impl AsRef<Path>, source: rcgen::Error) -> Self {
        Self::NotCaCert {
            path: path.as_ref().display().to_string(),
            source,
        }
    }
}
