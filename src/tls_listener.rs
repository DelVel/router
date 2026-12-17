//! TLS for the client-facing listener (`--tls-cert-path`, `--tls-key-path`).
//!
//! The router's ports are above 1023, so on a host with several users any of
//! them can listen there while the router is down. Over plain HTTP a client
//! cannot tell, and sends its API key and prompts to whoever answers. With TLS
//! the client verifies the router's certificate before it sends anything.

use axum::serve::Listener;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use tokio_rustls::{server::TlsStream, TlsAcceptor};
use tracing::{debug, warn};

/// How long a client may take to finish the TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Finished handshakes that may wait for `accept`.
const HANDSHAKE_QUEUE: usize = 1024;

fn invalid_input(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Read a PEM certificate chain (server certificate first) and its PEM private key.
pub fn load_server_config(
    cert_path: &str,
    key_path: &str,
) -> io::Result<Arc<rustls::ServerConfig>> {
    let certs = CertificateDer::pem_file_iter(cert_path)
        .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
        .map_err(|err| invalid_input(format!("--tls-cert-path {cert_path}: {err}")))?;
    if certs.is_empty() {
        return Err(invalid_input(format!(
            "--tls-cert-path {cert_path}: no certificate found"
        )));
    }
    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|err| invalid_input(format!("--tls-key-path {key_path}: {err}")))?;

    // The provider is named because the dependency tree builds rustls with both
    // ring and aws-lc-rs, and rustls then has no default to pick.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| invalid_input(format!("TLS protocol versions: {err}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| {
            invalid_input(format!(
                "--tls-cert-path {cert_path} and --tls-key-path {key_path}: {err}"
            ))
        })?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// A listener that hands out connections once their TLS handshake is done.
///
/// Handshakes run in their own tasks, so a client that stalls in one does not
/// keep the others from being accepted.
pub struct TlsListener {
    local_addr: SocketAddr,
    handshaken: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
}

impl TlsListener {
    pub fn new(listener: TcpListener, config: Arc<rustls::ServerConfig>) -> io::Result<Self> {
        let local_addr = listener.local_addr()?;
        let acceptor = TlsAcceptor::from(config);
        let (queue, handshaken) = mpsc::channel(HANDSHAKE_QUEUE);
        tokio::spawn(async move {
            loop {
                let (tcp, peer) = tokio::select! {
                    // the listener was dropped: stop accepting
                    _ = queue.closed() => break,
                    accepted = listener.accept() => match accepted {
                        Ok(connection) => connection,
                        Err(err) => {
                            // e.g. out of file descriptors: wait instead of spinning
                            warn!("Failed to accept a connection: {err}");
                            tokio::time::sleep(Duration::from_secs(1)).await;
                            continue;
                        }
                    },
                };
                if let Err(err) = tcp.set_nodelay(true) {
                    warn!("Failed to set TCP_NODELAY on incoming connection: {err}");
                }
                let acceptor = acceptor.clone();
                let queue = queue.clone();
                tokio::spawn(async move {
                    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                        Ok(Ok(tls)) => {
                            let _ = queue.send((tls, peer)).await;
                        }
                        Ok(Err(err)) => debug!("TLS handshake with {peer} failed: {err}"),
                        Err(_) => debug!("TLS handshake with {peer} timed out"),
                    }
                });
            }
        });
        Ok(Self {
            local_addr,
            handshaken,
        })
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.handshaken.recv().await {
            Some(connection) => connection,
            // the accept task holds a sender for as long as it runs
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

#[cfg(all(test, feature = "cpu", feature = "ready"))]
mod tests {
    use super::*;
    use axum::{routing::get, Router};
    use rustls::pki_types::ServerName;
    use std::io::Write;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsConnector;

    struct TestCert {
        cert_pem: String,
        cert_file: tempfile::NamedTempFile,
        key_file: tempfile::NamedTempFile,
    }

    fn pem_file(pem: &str) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(pem.as_bytes()).unwrap();
        file
    }

    fn test_cert() -> TestCert {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = cert.pem();
        TestCert {
            cert_file: pem_file(&cert_pem),
            key_file: pem_file(&key_pair.serialize_pem()),
            cert_pem,
        }
    }

    fn path(file: &tempfile::NamedTempFile) -> &str {
        file.path().to_str().unwrap()
    }

    /// A client that trusts only `cert_pem`.
    fn connector(cert_pem: &str) -> TlsConnector {
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        TlsConnector::from(Arc::new(config))
    }

    async fn serve_hello(cert: &TestCert) -> SocketAddr {
        let config = load_server_config(path(&cert.cert_file), path(&cert.key_file)).unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener = TlsListener::new(tcp, config).unwrap();
        let addr = Listener::local_addr(&listener).unwrap();
        let app = Router::new().route("/", get(|| async { "hello" }));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    async fn get_over_tls(connector: &TlsConnector, addr: SocketAddr) -> io::Result<String> {
        let tcp = TcpStream::connect(addr).await?;
        let name = ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(name, tcp).await?;
        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut response = String::new();
        tls.read_to_string(&mut response).await?;
        Ok(response)
    }

    #[tokio::test]
    async fn serves_https_to_a_client_that_trusts_the_certificate() {
        let cert = test_cert();
        let addr = serve_hello(&cert).await;

        let response = get_over_tls(&connector(&cert.cert_pem), addr)
            .await
            .unwrap();

        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("hello"), "{response}");
    }

    #[tokio::test]
    async fn client_rejects_a_certificate_it_does_not_trust() {
        let served = test_cert();
        let trusted = test_cert();
        let addr = serve_hello(&served).await;

        let err = get_over_tls(&connector(&trusted.cert_pem), addr)
            .await
            .unwrap_err();

        assert!(err.to_string().contains("certificate"), "{err}");
    }

    #[tokio::test]
    async fn plain_http_and_stalled_clients_do_not_block_the_listener() {
        let cert = test_cert();
        let addr = serve_hello(&cert).await;

        // one client never starts the handshake, one speaks plain HTTP
        let _stalled = TcpStream::connect(addr).await.unwrap();
        let mut plain = TcpStream::connect(addr).await.unwrap();
        plain
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        let _ = plain.read_to_end(&mut answer).await;
        assert!(!String::from_utf8_lossy(&answer).contains("hello"));

        let response = get_over_tls(&connector(&cert.cert_pem), addr)
            .await
            .unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }

    #[test]
    fn load_server_config_reports_which_file_is_wrong() {
        let cert = test_cert();
        let other = test_cert();
        let empty = pem_file("");

        let err = load_server_config("/nonexistent/cert.pem", path(&cert.key_file)).unwrap_err();
        assert!(err.to_string().contains("--tls-cert-path"), "{err}");

        let err = load_server_config(path(&empty), path(&cert.key_file)).unwrap_err();
        assert!(err.to_string().contains("no certificate found"), "{err}");

        let err = load_server_config(path(&cert.cert_file), path(&empty)).unwrap_err();
        assert!(err.to_string().contains("--tls-key-path"), "{err}");

        // a key that does not belong to the certificate
        let err = load_server_config(path(&cert.cert_file), path(&other.key_file)).unwrap_err();
        assert!(err.to_string().contains("--tls-key-path"), "{err}");
    }
}
