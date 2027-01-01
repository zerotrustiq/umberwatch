//! Loopback-only helpers: a proxy with a test upstream verifier, fake upstream servers, blocking clients.
//! Nothing here touches a system trust store or leaves 127.0.0.1.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;

use core_lib::AppId;
use core_lib::signatures::Signatures;
use intercept::ca::mint::SessionCa;
use intercept::proxy::listener::{self, Running};
use intercept::state::Proxy;
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};

pub const HOST: &str = "localhost";

pub fn provider() -> Arc<CryptoProvider> {
    #[expect(deprecated, reason = "the same ring provider the crate uses")]
    let p = rustls::crypto::ring::default_provider();
    Arc::new(p)
}

fn roots(certs: &[&CertificateDer<'static>]) -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for c in certs {
        roots.add((*c).clone()).unwrap();
    }
    Arc::new(roots)
}

/// A running proxy whose upstream side trusts only `upstream_ca`; with `journal`, each completed
/// request is appended to it.
pub fn proxy(
    dir: &Path,
    upstream_ca: &CertificateDer<'static>,
    journal: Option<File>,
) -> (Arc<Proxy>, Running) {
    let platform = core_lib::platform::current();
    let ca = SessionCa::create(&platform, &dir.join("ca"), "test").unwrap();
    let verifier = WebPkiServerVerifier::builder_with_provider(roots(&[upstream_ca]), provider())
        .build()
        .unwrap();
    let proxy = Arc::new(
        Proxy::new(
            ca,
            AppId("test".to_owned()),
            dir.join("requests.har"),
            Arc::new(Signatures::embedded().unwrap()),
            verifier,
            journal,
        )
        .unwrap(),
    );
    let running = listener::start(proxy.clone()).unwrap();
    (proxy, running)
}

/// Read a request head, answer `200 ok`, close. Returns the head it read.
pub fn answer(stream: &mut impl Read, out: &mut impl Write) -> String {
    let mut reader = BufReader::new(stream);
    let mut head = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        head.push_str(&line);
    }
    let length = head
        .lines()
        .find_map(|l| {
            l.strip_prefix("content-length: ")
                .or_else(|| l.strip_prefix("Content-Length: "))
        })
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).unwrap();
    out.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        .unwrap();
    out.flush().unwrap();
    head
}

/// A TLS server on 127.0.0.1 for `localhost`, signed by its own CA. Returns its port and CA certificate.
pub fn tls_upstream(dir: &Path) -> (u16, CertificateDer<'static>) {
    let platform = core_lib::platform::current();
    let ca = SessionCa::create(&platform, &dir.join("upstream-ca"), "upstream").unwrap();
    let leaf = ca.leaf(HOST).unwrap();
    let cfg = Arc::new(
        ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(leaf.chain, leaf.key)
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                let conn = ServerConnection::new(cfg).unwrap();
                let mut tls = StreamOwned::new(conn, stream);
                let mut copy = Vec::new();
                answer(&mut tls, &mut copy);
                if tls.write_all(&copy).is_ok() {
                    tls.conn.send_close_notify();
                    let _flushed = tls.flush().is_ok();
                }
            });
        }
    });
    (port, ca.der.clone())
}

/// Open a CONNECT tunnel through the proxy and check the `200` reply.
pub fn tunnel(proxy_port: u16, target: &str) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    write!(s, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    s
}

/// TLS over `stream` trusting only `ca`, then one HTTP/1.1 POST; returns the response text.
pub fn tls_post(
    stream: TcpStream,
    ca: &CertificateDer<'static>,
    body: &str,
) -> std::io::Result<String> {
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(&[ca]))
        .with_no_client_auth();
    let conn = ClientConnection::new(Arc::new(cfg), ServerName::try_from(HOST).unwrap()).unwrap();
    let mut tls = StreamOwned::new(conn, stream);
    write!(
        tls,
        "POST /v1/events HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    let mut resp = String::new();
    match tls.read_to_string(&mut resp) {
        Ok(_) => Ok(resp),
        // Some servers close without close_notify after the reply.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !resp.is_empty() => Ok(resp),
        Err(e) => Err(e),
    }
}
