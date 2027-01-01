//! Phase 6 Task 4.3: a normal client is decrypted, and a client that rejects the session
//! certificate (pinning) is passed through untouched and keeps working on retry. Loopback only.

#[cfg(test)]
mod common;

use std::time::Duration;

use core_lib::Evidence;
use intercept::state::PassReason;

#[test]
fn normal_client_decrypted_and_pinning_client_passed_through() {
    let dir = tempfile::tempdir().unwrap();
    let (port, upstream_ca) = common::tls_upstream(dir.path());
    let (proxy, running) = common::proxy(dir.path(), &upstream_ca, None);
    let target = format!("{}:{port}", common::HOST);

    // Trusts the session CA: decrypted and captured.
    let resp = common::tls_post(
        common::tunnel(running.port, &target),
        &proxy.ca().der,
        r#"{"event":"open"}"#,
    )
    .unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");

    // Trusts only the real server's CA: the first handshake fails, a retry goes through untouched.
    let first = common::tls_post(common::tunnel(running.port, &target), &upstream_ca, "{}");
    assert!(first.is_err());
    let retried = (0..5).find_map(|_| {
        let r = common::tls_post(common::tunnel(running.port, &target), &upstream_ca, "{}").ok();
        if r.is_none() {
            std::thread::sleep(Duration::from_millis(100));
        }
        r
    });
    assert!(retried.is_some_and(|r| r.starts_with("HTTP/1.1 200")));

    let seen = proxy.take();
    assert_eq!(seen.observations.len(), 1);
    let obs = &seen.observations[0];
    assert_eq!(obs.evidence, Evidence::RequestCaptured);
    assert_eq!(obs.method.as_deref(), Some("POST"));
    assert_eq!(
        obs.url.as_ref().map(url::Url::as_str),
        Some(format!("https://{target}/v1/events").as_str())
    );
    assert_eq!(obs.body.as_deref(), Some(&br#"{"event":"open"}"#[..]));
    assert_eq!(obs.status, Some(200));
    assert_eq!(
        seen.passed.get(common::HOST),
        Some(&PassReason::HandshakeFailed)
    );
    running.stop();
}
