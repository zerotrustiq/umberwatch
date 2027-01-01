//! Request capture through the proxy: a body over the 1 MiB cap is kept up to the cap with a note,
//! and an HTTP/2 request is captured as `h2`. Loopback only.

#[cfg(test)]
mod common;

use std::sync::Arc;

use bytes::Bytes;
use core_lib::Evidence;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use intercept::proxy::capture::BODY_CAP;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};

const H2_BODY: &[u8] = br#"{"event":"h2"}"#;

#[test]
fn body_over_the_cap_is_kept_up_to_the_cap_with_a_note() {
    let dir = tempfile::tempdir().unwrap();
    let (port, upstream_ca) = common::tls_upstream(dir.path());
    let (proxy, running) = common::proxy(dir.path(), &upstream_ca, None);
    let target = format!("{}:{port}", common::HOST);
    let body = "a".repeat(BODY_CAP + 10);
    let resp = common::tls_post(
        common::tunnel(running.port, &target),
        &proxy.ca().der,
        &body,
    )
    .unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");

    let seen = proxy.take();
    assert_eq!(seen.observations.len(), 1);
    assert_eq!(
        seen.observations[0].body.as_ref().map(Vec::len),
        Some(BODY_CAP)
    );
    assert_eq!(
        seen.notes
            .get("request bodies longer than 1 MiB, captured up to 1 MiB"),
        Some(&1)
    );
    running.stop();
}

/// One HTTP/2 POST over `stream`, with ALPN `h2` and trusting only `ca`; returns the status.
#[expect(
    clippy::unwrap_used,
    reason = "test helper: any client failure fails the test"
)]
async fn h2_post(stream: std::net::TcpStream, ca: CertificateDer<'static>, url: String) -> u16 {
    stream.set_nonblocking(true).unwrap();
    let tcp = tokio::net::TcpStream::from_std(stream).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(ca).unwrap();
    let mut cfg = ClientConfig::builder_with_provider(common::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from(common::HOST).unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    let req = http::Request::post(url)
        .header("content-type", "application/json")
        .header("content-length", H2_BODY.len())
        .body(Full::new(Bytes::from_static(H2_BODY)))
        .unwrap();
    let resp = send.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    resp.into_body().collect().await.unwrap();
    status
}

#[test]
fn http2_request_is_captured_as_h2() {
    let dir = tempfile::tempdir().unwrap();
    let (port, upstream_ca) = common::tls_upstream(dir.path());
    let (proxy, running) = common::proxy(dir.path(), &upstream_ca, None);
    let target = format!("{}:{port}", common::HOST);
    let url = format!("https://{target}/v1/h2?x=1");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let status = rt.block_on(h2_post(
        common::tunnel(running.port, &target),
        proxy.ca().der.clone(),
        url.clone(),
    ));
    assert_eq!(status, 200);

    let seen = proxy.take();
    assert_eq!(seen.observations.len(), 1);
    let obs = &seen.observations[0];
    assert_eq!(obs.http_version, Some("h2"));
    assert_eq!(obs.evidence, Evidence::RequestCaptured);
    assert_eq!(obs.method.as_deref(), Some("POST"));
    assert_eq!(obs.url.as_ref().map(url::Url::as_str), Some(url.as_str()));
    assert_eq!(obs.body.as_deref(), Some(H2_BODY));
    assert_eq!(obs.status, Some(200));
    assert!(seen.passed.is_empty());
    running.stop();
}
