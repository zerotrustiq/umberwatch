//! Client side of a tunnel: read the ClientHello and keep its bytes, then decrypt with a leaf for its
//! SNI, or replay the bytes upstream untouched. Pinning signals mark the host for pass-through.

use std::sync::Arc;

use rustls::server::Acceptor;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio_rustls::TlsAcceptor;

use super::http::{Origin, serve};
use crate::prefixed::Prefixed;
use crate::state::{PassReason, Proxy};
use crate::tls::H2;
use crate::tls::passthrough::relay;

/// A ClientHello larger than this is not read further; the connection is relayed raw.
const MAX_HELLO: usize = 64 * 1024;
const TLS_HANDSHAKE: u8 = 0x16;
const NOT_TLS: &str = "tunnels that did not start with TLS, relayed without decoding";
const RELAY_ENDED: &str = "relayed connections that ended with a network error";
const NO_LEAF: &str = "hosts whose session certificate could not be made, relayed without decoding";
const ECH: &str = "TLS connections that offered Encrypted Client Hello (only the public name is seen; a failed handshake there is not counted as pinning)";
/// TLS extension `encrypted_client_hello` (RFC 9849).
const ECH_EXTENSION: usize = 0xfe0d;

/// Where a stream goes: the CONNECT target, or the original destination of a redirected connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    /// System mode: the name of the process that opened the connection, when known.
    pub process: Option<String>,
}

enum Hello {
    Tls { bytes: Vec<u8>, sni: Option<String> },
    NotTls(Vec<u8>),
}

/// Handle one stream bound for `target`, however it arrived.
pub async fn tunnel<S>(proxy: Arc<Proxy>, mut stream: S, target: Target)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (hello, sni) = match read_hello(&mut stream).await {
        Some(Hello::Tls { bytes, sni }) => (bytes, sni),
        Some(Hello::NotTls(bytes)) => {
            proxy.note(NOT_TLS);
            pass(&proxy, stream, &bytes, &target).await;
            return;
        }
        None => return,
    };
    let host = sni.unwrap_or_else(|| target.host.clone());
    let process = target.process.clone();
    let ech = has_ech(&hello);
    if ech {
        proxy.note(ECH);
    }
    if proxy.passes(&host, process.as_deref()) {
        pass(&proxy, stream, &hello, &target).await;
        return;
    }
    let Ok(cfg) = proxy.server_config(&host) else {
        proxy.note(NO_LEAF);
        pass(&proxy, stream, &hello, &target).await;
        return;
    };
    let Ok(tls) = TlsAcceptor::from(cfg)
        .accept(Prefixed::new(hello, stream))
        .await
    else {
        // An ECH client fails against the public name and retries without ECH: not a pinning signal.
        if !ech {
            proxy.mark(&host, process.as_deref(), PassReason::HandshakeFailed);
        }
        return;
    };
    let h2 = tls.get_ref().1.alpn_protocol() == Some(H2);
    let origin = Origin::Tls {
        host: host.clone(),
        target,
        h2,
    };
    if serve(proxy.clone(), tls, origin).await == 0 && !ech {
        proxy.mark(&host, process.as_deref(), PassReason::ClosedNoRequest);
    }
}

async fn pass<S>(proxy: &Proxy, stream: S, replay: &[u8], target: &Target)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if relay(stream, replay, &target.host, target.port)
        .await
        .is_err()
    {
        proxy.note(RELAY_ENDED);
    }
}

/// Read until a whole ClientHello has arrived, keeping every byte. `None` when the client sent nothing.
async fn read_hello<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Hello> {
    let mut bytes = Vec::new();
    let mut acceptor = Acceptor::default();
    let mut buf = [0u8; 4096];
    loop {
        let n = match stream.read(&mut buf).await {
            Ok(n) if n > 0 => n,
            _ => return (!bytes.is_empty()).then_some(Hello::NotTls(bytes)),
        };
        let chunk = buf.get(..n).unwrap_or_default();
        bytes.extend_from_slice(chunk);
        if bytes.first() != Some(&TLS_HANDSHAKE) || bytes.len() > MAX_HELLO {
            return Some(Hello::NotTls(bytes));
        }
        let mut rest = chunk;
        while !rest.is_empty() {
            match acceptor.read_tls(&mut rest) {
                Ok(n) if n > 0 => {}
                _ => return Some(Hello::NotTls(bytes)),
            }
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => {
                let sni = accepted.client_hello().server_name().map(str::to_owned);
                return Some(Hello::Tls { bytes, sni });
            }
            Ok(None) => {}
            Err(_) => return Some(Hello::NotTls(bytes)),
        }
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes([
        *b.get(at)?,
        *b.get(at + 1)?,
    ])))
}

/// True when the ClientHello in the first TLS record lists the ECH extension.
fn has_ech(bytes: &[u8]) -> bool {
    let Some(len) = u16_at(bytes, 3) else {
        return false;
    };
    let Some(hs) = bytes.get(5..).map(|b| b.get(..len).unwrap_or(b)) else {
        return false;
    };
    ech_extension(hs).unwrap_or(false)
}

/// Walk a ClientHello handshake message: header, version, random, session id, ciphers, compression, extensions.
fn ech_extension(hs: &[u8]) -> Option<bool> {
    if *hs.first()? != 1 {
        return Some(false);
    }
    let mut at = 4 + 2 + 32;
    at += 1 + usize::from(*hs.get(at)?);
    at += 2 + u16_at(hs, at)?;
    at += 1 + usize::from(*hs.get(at)?);
    let end = (at + 2 + u16_at(hs, at)?).min(hs.len());
    at += 2;
    while at + 4 <= end {
        if u16_at(hs, at)? == ECH_EXTENSION {
            return Some(true);
        }
        at += 4 + u16_at(hs, at + 2)?;
    }
    Some(false)
}
