//! Live leaf certificate: a TLS handshake that stops as soon as the server's certificate arrives.
//! Only the ClientHello and a fatal alert go out, never application data.

use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, Error, SignatureScheme};

#[derive(Debug)]
struct Capture {
    leaf: Mutex<Option<Vec<u8>>>,
    schemes: Vec<SignatureScheme>,
}

fn stop() -> Error {
    Error::General("certificate read; handshake stopped on purpose".to_owned())
}

impl ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if let Ok(mut slot) = self.leaf.lock() {
            *slot = Some(end_entity.to_vec());
        }
        Err(stop())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(stop())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(stop())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// DER of the leaf certificate `ip` presents for `host` (SNI), within `timeout` overall.
pub fn leaf_certificate(host: &str, ip: IpAddr, timeout: Duration) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + timeout;
    #[expect(
        deprecated,
        reason = "aws-lc-rs is not in the offline cargo cache; post-quantum key exchange does not matter for reading a certificate"
    )]
    let provider = Arc::new(ring::default_provider());
    let capture = Arc::new(Capture {
        leaf: Mutex::new(None),
        schemes: provider
            .signature_verification_algorithms
            .supported_schemes(),
    });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(capture.clone())
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    let name = ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
    let mut conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let mut sock = TcpStream::connect_timeout(&SocketAddr::new(ip, 443), timeout)
        .map_err(|e| e.to_string())?;
    let mut failure = String::from("handshake ended without a certificate");
    while conn.is_handshaking() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            failure = format!("timed out after {} s", timeout.as_secs());
            break;
        }
        sock.set_read_timeout(Some(left))
            .map_err(|e| e.to_string())?;
        sock.set_write_timeout(Some(left))
            .map_err(|e| e.to_string())?;
        if let Err(e) = conn.complete_io(&mut sock) {
            failure = e.to_string();
            break;
        }
    }
    let leaf = capture.leaf.lock().map_err(|e| e.to_string())?.take();
    leaf.ok_or(failure)
}
