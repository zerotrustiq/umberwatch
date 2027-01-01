use std::path::{Path, PathBuf};

use core_lib::{AppId, Evidence, RawRef};
use record::netlog::load::{Load, load_file};
use record::netlog::rebuild::rebuild;

#[expect(
    clippy::panic,
    reason = "test helper: a skipped fixture fails the test"
)]
fn run(name: &str) -> (Vec<core_lib::Observation>, core_lib::Coverage) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/netlog")
        .join(name);
    let Load::Loaded(log) = load_file(&path) else {
        panic!("{name} skipped");
    };
    let raw = RawRef {
        path: Path::new(name).to_path_buf(),
        offset: 0,
        sha256: [0; 32],
    };
    rebuild(&log, &AppId("x".to_owned()), &raw)
}

/// Synthetic log in the shape of the probe page (3 GETs, a no-store GET, fetch POST, sendBeacon,
/// keepalive POST) on one TLS keep-alive socket. A real Chromium capture replaces it once the probe runs.
#[test]
fn probe_shaped_log_gives_seven_captured_requests_with_post_bodies() {
    let (obs, coverage) = run("probe_synthetic.json");
    assert_eq!(obs.len(), 7);
    assert!(obs.iter().all(|o| o.evidence == Evidence::RequestCaptured));
    let body = |path: &str| {
        obs.iter()
            .find(|o| o.url.as_ref().is_some_and(|u| u.path() == path))
            .and_then(|o| o.body.clone())
    };
    assert_eq!(body("/fetch").unwrap(), br#"{"msg":"fetch body"}"#);
    assert_eq!(body("/beacon").unwrap(), b"beacon=1&x=2");
    assert_eq!(body("/keepalive").unwrap(), b"keepalive payload");
    assert_eq!(body("/a"), None);
    assert!(
        obs[0]
            .req_headers
            .contains(&("Host".to_owned(), "probe.test".to_owned()))
    );
    assert!(coverage.cannot_see.is_empty(), "{:?}", coverage.cannot_see);
}

#[test]
fn http_stream_pool_links_are_walked_and_the_request_line_picks_the_socket() {
    let (obs, coverage) = run("stream_pool.json");
    let post = obs
        .iter()
        .find(|o| o.method.as_deref() == Some("POST"))
        .unwrap();
    assert_eq!(post.body.as_deref(), Some(&b"a=1&b=2"[..]));
    assert!(coverage.cannot_see.is_empty(), "{:?}", coverage.cannot_see);
}
