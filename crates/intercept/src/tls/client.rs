//! Upstream side: the OS trust store checks the real server's certificate, as the app would.

use std::io;
use std::sync::Arc;

use rustls::ClientConfig;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::{H2, HTTP11, provider};
use crate::InterceptError;

/// The OS verifier (`rustls-platform-verifier`).
pub fn platform_verifier() -> Result<Arc<dyn ServerCertVerifier>, InterceptError> {
    Ok(Arc::new(rustls_platform_verifier::Verifier::new(
        provider(),
    )?))
}

/// Two configs: ALPN `h2` then `http/1.1`, and `http/1.1` only.
pub(crate) fn configs(
    verifier: Arc<dyn ServerCertVerifier>,
) -> Result<(Arc<ClientConfig>, Arc<ClientConfig>), InterceptError> {
    let base = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let mut h2 = base.clone();
    h2.alpn_protocols = vec![H2.to_vec(), HTTP11.to_vec()];
    let mut h1 = base;
    h1.alpn_protocols = vec![HTTP11.to_vec()];
    Ok((Arc::new(h2), Arc::new(h1)))
}

/// TCP to `host:port` (system resolver), then TLS with `sni` as the server name.
pub(crate) async fn connect(
    cfg: Arc<ClientConfig>,
    host: &str,
    port: u16,
    sni: &str,
) -> io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect((host, port)).await?;
    let name = ServerName::try_from(sni.to_owned())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    TlsConnector::from(cfg).connect(name, tcp).await
}
