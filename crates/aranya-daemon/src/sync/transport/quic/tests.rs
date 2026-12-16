#![cfg(test)]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::{fs, net::SocketAddr, path::Path, sync::Arc, time::Duration};

use aranya_certgen::{CaCert, CertPaths, SaveOptions, SignedCert, SubjectAltName};
use quinn::rustls::{
    self,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use tempfile::TempDir;

use super::{
    certs::{build_client_config, build_server_config, load_device_cert, load_root_certs},
    transport_config,
};
use crate::sync::SyncResponse;

/// Test infrastructure for QUIC/TLS tests.
///
/// Provides common setup for mTLS testing including certificate generation,
/// QUIC endpoint creation, and connection helpers.
struct QuicTestSetup {
    /// Temp directory holding all certificates (kept alive for test duration).
    _temp_dir: TempDir,
    /// Server QUIC endpoint.
    server_endpoint: quinn::Endpoint,
    /// Address the server is listening on.
    server_addr: SocketAddr,
    /// Client QUIC endpoint.
    client_endpoint: quinn::Endpoint,
    /// Client TLS configuration for connecting to the server.
    client_config: quinn::ClientConfig,
}

impl QuicTestSetup {
    /// Creates a test setup where client and server trust the same CA.
    ///
    /// Both parties can successfully verify each other's certificates.
    fn with_shared_ca() -> Self {
        Self::with_server_sans(&[])
    }

    /// Like [`Self::with_shared_ca`], but the server cert lists `sans` as its
    /// SANs. An empty slice uses the CN (`127.0.0.1`) as the only SAN.
    fn with_server_sans(sans: &[SubjectAltName]) -> Self {
        let temp_dir = TempDir::new().expect("failed to create temp dir");

        // Create a single CA that both client and server will trust
        let ca = CaCert::new("Test CA", 365).expect("failed to create CA");

        // Generate server and client certs signed by the same CA
        let server_cert = ca
            .generate_with_sans("127.0.0.1", sans, 365)
            .expect("failed to generate server cert");
        let client_cert = ca
            .generate("127.0.0.1", 365)
            .expect("failed to generate client cert");

        // Save CA cert (both will trust this)
        let ca_dir = temp_dir.path().join("ca");
        fs::create_dir(&ca_dir).expect("failed to create ca dir");
        Self::save_ca(&ca, &ca_dir);

        // Save device certs
        let server_paths = Self::save_device_cert(&server_cert, temp_dir.path(), "server");
        let client_paths = Self::save_device_cert(&client_cert, temp_dir.path(), "client");

        // Load certs - both trust the same CA
        let root_store = Arc::new(load_root_certs(&ca_dir).expect("failed to load CA roots"));
        let (server_certs, server_key) = Self::load_device(&server_paths);
        let (client_certs, client_key) = Self::load_device(&client_paths);

        Self::build(
            temp_dir,
            root_store.clone(),
            server_certs,
            server_key,
            root_store,
            client_certs,
            client_key,
        )
    }

    /// Creates a test setup where client and server trust different CAs.
    ///
    /// The server trusts CA1 and has a cert signed by CA1.
    /// The client trusts CA2 and has a cert signed by CA2.
    /// Neither can verify the other's certificate, causing mTLS to fail.
    fn with_mismatched_cas() -> Self {
        let temp_dir = TempDir::new().expect("failed to create temp dir");

        // Create two separate CAs that don't trust each other
        let ca1 = CaCert::new("Test CA 1", 365).expect("failed to create CA1");
        let ca2 = CaCert::new("Test CA 2", 365).expect("failed to create CA2");

        // Generate server cert signed by CA1
        let server_cert = ca1
            .generate("127.0.0.1", 365)
            .expect("failed to generate server cert");

        // Generate client cert signed by CA2 (different CA!)
        let client_cert = ca2
            .generate("127.0.0.1", 365)
            .expect("failed to generate client cert");

        // Save CA1 certs (server will trust only CA1)
        let ca1_dir = temp_dir.path().join("ca1");
        fs::create_dir(&ca1_dir).expect("failed to create ca1 dir");
        Self::save_ca(&ca1, &ca1_dir);

        // Save CA2 certs (client will trust only CA2)
        let ca2_dir = temp_dir.path().join("ca2");
        fs::create_dir(&ca2_dir).expect("failed to create ca2 dir");
        Self::save_ca(&ca2, &ca2_dir);

        // Save device certs
        let server_paths = Self::save_device_cert(&server_cert, temp_dir.path(), "server");
        let client_paths = Self::save_device_cert(&client_cert, temp_dir.path(), "client");

        // Load server certs (trusts CA1 only)
        let server_root_store = load_root_certs(&ca1_dir).expect("failed to load CA1 roots");
        let (server_certs, server_key) = Self::load_device(&server_paths);

        // Load client certs (trusts CA2 only - MISMATCH!)
        let client_root_store = load_root_certs(&ca2_dir).expect("failed to load CA2 roots");
        let (client_certs, client_key) = Self::load_device(&client_paths);

        Self::build(
            temp_dir,
            Arc::new(server_root_store),
            server_certs,
            server_key,
            Arc::new(client_root_store),
            client_certs,
            client_key,
        )
    }

    /// Saves a CA certificate to the specified directory.
    fn save_ca(ca: &CaCert, dir: &Path) {
        let ca_paths = CertPaths::new(dir.join("ca"));
        ca.save(&ca_paths, SaveOptions::default())
            .expect("failed to save CA");
    }

    /// Saves a device certificate and returns the paths.
    fn save_device_cert(cert: &SignedCert, base_dir: &Path, name: &str) -> CertPaths {
        let paths = CertPaths::new(base_dir.join(name));
        cert.save(&paths, SaveOptions::default())
            .expect("failed to save device cert");
        paths
    }

    /// Loads a device certificate and key from the given paths.
    fn load_device(paths: &CertPaths) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        load_device_cert(paths.cert(), paths.key()).expect("failed to load device cert")
    }

    /// Builds QUIC endpoints with the specified TLS configurations.
    fn build(
        temp_dir: TempDir,
        server_root_store: Arc<rustls::RootCertStore>,
        server_certs: Vec<CertificateDer<'static>>,
        server_key: PrivateKeyDer<'static>,
        client_root_store: Arc<rustls::RootCertStore>,
        client_certs: Vec<CertificateDer<'static>>,
        client_key: PrivateKeyDer<'static>,
    ) -> Self {
        // Build server TLS config
        let mut server_tls_config =
            build_server_config(server_root_store, server_certs, server_key)
                .expect("failed to build server TLS config");
        server_tls_config.alpn_protocols = vec![b"test".to_vec()];

        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls_config)
                .expect("failed to create QUIC server config"),
        ));
        // Use production transport config (no idle timeout)
        server_config.transport_config(transport_config());

        // Build client TLS config
        let mut client_tls_config =
            build_client_config(client_root_store, client_certs, client_key)
                .expect("failed to build client TLS config");
        client_tls_config.alpn_protocols = vec![b"test".to_vec()];

        let mut client_config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls_config)
                .expect("failed to create QUIC client config"),
        ));
        // Use production transport config (no idle timeout)
        client_config.transport_config(transport_config());

        // Create server endpoint
        let server_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server_endpoint =
            quinn::Endpoint::server(server_config, server_addr).expect("failed to create server");
        let server_addr = server_endpoint
            .local_addr()
            .expect("failed to get server addr");

        // Create client endpoint
        let client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
            .expect("failed to create client");

        Self {
            _temp_dir: temp_dir,
            server_endpoint,
            server_addr,
            client_endpoint,
            client_config,
        }
    }

    /// Attempts to connect the client to the server.
    ///
    /// Returns the connection result, which may be an error if the handshake fails.
    async fn connect(&self) -> Result<quinn::Connection, quinn::ConnectionError> {
        self.connect_as("127.0.0.1").await
    }

    /// Connects to the server, verifying its cert against `server_name`.
    ///
    /// The daemon uses the host part of a peer's address as the server name,
    /// so this simulates dialing the same device via different addresses.
    async fn connect_as(
        &self,
        server_name: &str,
    ) -> Result<quinn::Connection, quinn::ConnectionError> {
        self.client_endpoint
            .connect_with(self.client_config.clone(), self.server_addr, server_name)
            .expect("failed to start connection")
            .await
    }

    /// Attempts to connect the client to the server with a timeout.
    ///
    /// Returns `Ok(Connection)` if the connection succeeds within the timeout,
    /// or `Err` if the timeout expires.
    async fn connect_with_timeout(
        &self,
        timeout_secs: u64,
    ) -> Result<quinn::Connection, tokio::time::error::Elapsed> {
        tokio::time::timeout(Duration::from_secs(timeout_secs), async {
            self.connect().await.expect("connection failed")
        })
        .await
    }
}

/// Tests that mTLS verification fails when certificates are signed by different
/// CAs that don't trust each other.
///
/// When the server cannot verify the client's certificate (signed by a different CA),
/// the TLS handshake fails and the connection is closed with an error.
#[tokio::test]
async fn test_tls_handshake_fails_with_mismatched_certs() {
    let setup = QuicTestSetup::with_mismatched_cas();

    // Spawn server task to accept connections
    let server_endpoint = setup.server_endpoint.clone();
    let server_handle = tokio::spawn(async move {
        // Accept the incoming connection - this will fail during TLS handshake
        // because the server can't verify the client's certificate
        let incoming = server_endpoint.accept().await;
        match incoming {
            Some(conn) => {
                let result = conn.await;
                // The connection should fail due to certificate verification
                result.err()
            }
            None => None,
        }
    });

    // Client attempts to connect - should fail because certs are mismatched
    let connect_result = setup.connect().await;

    // The connection should fail due to mTLS verification failure
    assert!(
        connect_result.is_err(),
        "connection should fail with mismatched certificates"
    );

    // Server should also see an error
    let server_result = server_handle.await.expect("server task panicked");
    assert!(
        server_result.is_some(),
        "server should have received a connection error"
    );
}

/// Tests that a QUIC connection succeeds when both client and server use
/// certificates signed by the same CA and trust that CA.
///
/// This test verifies the happy path for mTLS: when certificates are properly
/// configured, the connection completes quickly and data can be sent over
/// a bidirectional QUIC stream.
#[tokio::test]
async fn test_quic_connection_succeeds_with_valid_certs() {
    let setup = QuicTestSetup::with_shared_ca();

    // Spawn server task to accept connection and echo data
    let server_endpoint = setup.server_endpoint.clone();
    let server_handle = tokio::spawn(async move {
        let incoming = server_endpoint
            .accept()
            .await
            .expect("no incoming connection");
        let connection = incoming.await.expect("failed to accept connection");

        // Accept a bidirectional stream
        let (mut send, mut recv) = connection
            .accept_bi()
            .await
            .expect("failed to accept stream");

        // Read data from client
        let data = recv
            .read_to_end(1024)
            .await
            .expect("failed to read from client");

        // Echo it back
        send.write_all(&data)
            .await
            .expect("failed to write to client");
        send.finish().expect("failed to finish stream");

        // Wait for the stream to be fully closed before returning
        // This ensures the client has time to read the response
        let _ = send.stopped().await;

        data
    });

    // Connection should succeed quickly with valid certs
    let connection = setup
        .connect_with_timeout(5)
        .await
        .expect("connection should complete within timeout");

    // Open a bidirectional stream and send data
    let (mut send, mut recv) = connection.open_bi().await.expect("failed to open stream");

    let test_data = b"Hello, QUIC with mTLS!";
    send.write_all(test_data)
        .await
        .expect("failed to write data");
    send.finish().expect("failed to finish stream");

    // Read the echoed response
    let response = recv
        .read_to_end(1024)
        .await
        .expect("failed to read response");

    assert_eq!(response, test_data, "server should echo back the same data");

    // Verify server received the correct data
    let server_received = server_handle.await.expect("server task panicked");
    assert_eq!(
        server_received, test_data,
        "server should have received the test data"
    );
}

/// Tests that serialized messages can be sent and received over QUIC.
///
/// This test verifies the transport layer's ability to handle protocol-like
/// messages using the same serialization format (postcard) as the sync protocol.
/// It demonstrates that the QUIC transport correctly handles:
/// - Serialized request messages from client to server
/// - Serialized response messages from server to client
///
/// Note: A full poll sync test requires the complete Aranya stack (PolicyStore,
/// StorageProvider, graphs) and is better suited for integration testing in
/// `crates/aranya-client/tests/`. This test validates the transport layer
/// independently of the sync protocol logic.
#[tokio::test]
async fn test_serialized_message_exchange() {
    let setup = QuicTestSetup::with_shared_ca();

    // Spawn server task that receives a request and sends a SyncResponse
    let server_endpoint = setup.server_endpoint.clone();
    let server_handle = tokio::spawn(async move {
        let incoming = server_endpoint
            .accept()
            .await
            .expect("no incoming connection");
        let connection = incoming.await.expect("failed to accept connection");

        // Accept a bidirectional stream
        let (mut send, mut recv) = connection
            .accept_bi()
            .await
            .expect("failed to accept stream");

        // Read request data
        let request_data = recv
            .read_to_end(4096)
            .await
            .expect("failed to read from client");

        // Deserialize the request (just to verify format)
        let request: String =
            postcard::from_bytes(&request_data).expect("failed to deserialize request");

        // Create and send a SyncResponse (clone for response, keep original for return)
        let response = SyncResponse::Ok(request.as_bytes().to_vec().into_boxed_slice());
        let response_data = postcard::to_allocvec(&response).expect("failed to serialize response");

        send.write_all(&response_data)
            .await
            .expect("failed to write to client");
        send.finish().expect("failed to finish stream");
        let _ = send.stopped().await;

        request
    });

    // Connect and send a serialized request
    let connection = setup
        .connect_with_timeout(5)
        .await
        .expect("connection should complete within timeout");

    let (mut send, mut recv) = connection.open_bi().await.expect("failed to open stream");

    // Send a serialized request message
    let request_msg = "sync_request_data".to_string();
    let request_data = postcard::to_allocvec(&request_msg).expect("failed to serialize request");
    send.write_all(&request_data)
        .await
        .expect("failed to write request");
    send.finish().expect("failed to finish stream");

    // Read and deserialize the response
    let response_data = recv
        .read_to_end(4096)
        .await
        .expect("failed to read response");
    let response: SyncResponse =
        postcard::from_bytes(&response_data).expect("failed to deserialize response");

    // Verify the response
    match response {
        SyncResponse::Ok(data) => {
            let echoed = String::from_utf8(data.into_vec()).expect("invalid UTF-8");
            assert_eq!(
                echoed, request_msg,
                "server should echo request in response"
            );
        }
        SyncResponse::Err(e) => panic!("unexpected error response: {}", e),
    }

    // Verify server received and processed the request
    let server_received = server_handle.await.expect("server task panicked");
    assert_eq!(server_received, request_msg);
}

/// Asserts that a connection failed because the server cert is not valid for
/// `name`, rather than for some unrelated reason.
#[track_caller]
fn assert_name_rejected(res: Result<quinn::Connection, quinn::ConnectionError>, name: &str) {
    match res {
        Ok(_) => panic!("connect as {name} should fail: not in SANs"),
        Err(quinn::ConnectionError::TransportError(err)) => assert!(
            err.reason.contains("not valid for name"),
            "connect as {name} failed for the wrong reason: {err}"
        ),
        Err(err) => panic!("connect as {name} failed for the wrong reason: {err}"),
    }
}

/// Tests that a device whose cert lists several SANs is reachable via each of
/// them, and that a name not in its SANs is rejected.
///
/// The server name is what rustls verifies against the cert's SANs; the daemon
/// sets it to the host part of the peer address. All connections go to the
/// same loopback socket so the test does not depend on extra interfaces.
#[tokio::test]
async fn test_multiple_sans_each_accepted() {
    let sans = [
        SubjectAltName::Ip("127.0.0.1".parse().unwrap()),
        SubjectAltName::Ip("10.0.0.5".parse().unwrap()),
        SubjectAltName::Ip("fd00::5".parse().unwrap()),
        SubjectAltName::dns("device1.example.com").unwrap(),
        SubjectAltName::dns("*.lan.example.com").unwrap(),
    ];
    let setup = QuicTestSetup::with_server_sans(&sans);

    let accepted = [
        "127.0.0.1",
        "10.0.0.5",
        "fd00::5",
        "device1.example.com",
        "device1.lan.example.com",
    ];
    let rejected = [
        "10.0.0.6",
        "device2.example.com",
        "a.b.lan.example.com",
        "localhost",
    ];
    let total = accepted.len() + rejected.len();

    // Accept and drive every incoming handshake; results are checked client-side.
    let server_endpoint = setup.server_endpoint.clone();
    let server_handle = tokio::spawn(async move {
        for _ in 0..total {
            let incoming = server_endpoint
                .accept()
                .await
                .expect("no incoming connection");
            let _ = incoming.await;
        }
    });

    for name in accepted {
        let conn = tokio::time::timeout(Duration::from_secs(5), setup.connect_as(name))
            .await
            .unwrap_or_else(|_| panic!("connect as {name} timed out"));
        let conn = conn.unwrap_or_else(|e| panic!("connect as {name} should succeed: {e}"));
        conn.close(0u32.into(), b"done");
    }

    for name in rejected {
        let res = tokio::time::timeout(Duration::from_secs(5), setup.connect_as(name))
            .await
            .unwrap_or_else(|_| panic!("connect as {name} timed out"));
        assert_name_rejected(res, name);
    }

    tokio::time::timeout(Duration::from_secs(5), server_handle)
        .await
        .expect("server task timed out")
        .expect("server task panicked");
}

/// Tests that when explicit SANs are given the CN is not added as a SAN, so a
/// cert for `127.0.0.1` with only a DNS SAN cannot be used via `127.0.0.1`.
#[tokio::test]
async fn test_explicit_sans_exclude_cn() {
    let sans = [SubjectAltName::dns("device1.example.com").unwrap()];
    let setup = QuicTestSetup::with_server_sans(&sans);

    let server_endpoint = setup.server_endpoint.clone();
    let server_handle = tokio::spawn(async move {
        for _ in 0..2 {
            let incoming = server_endpoint
                .accept()
                .await
                .expect("no incoming connection");
            let _ = incoming.await;
        }
    });

    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        setup.connect_as("device1.example.com"),
    )
    .await
    .expect("connect via DNS SAN timed out")
    .expect("DNS SAN should be accepted");
    conn.close(0u32.into(), b"done");

    // The CN is not a SAN when explicit SANs are given.
    let res = tokio::time::timeout(Duration::from_secs(5), setup.connect_as("127.0.0.1"))
        .await
        .expect("connect via CN timed out");
    assert_name_rejected(res, "127.0.0.1");

    tokio::time::timeout(Duration::from_secs(5), server_handle)
        .await
        .expect("server task timed out")
        .expect("server task panicked");
}
