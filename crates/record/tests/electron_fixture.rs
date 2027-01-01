//! Electron fixture (tests/fixtures/electron): a main-process `net.request` is captured, and Node
//! `fetch` is reported as NotObservable, naming the app's background Node process.

use std::path::{Path, PathBuf};

use core_lib::apps::AppsFile;
use core_lib::{AppId, Evidence, RawRef};
use record::coverage::record_block;
use record::netlog::load::{Load, load_file};
use record::netlog::rebuild::rebuild;

#[test]
fn net_request_captured_and_node_fetch_not_observable() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/electron/netlog.json");
    let Load::Loaded(log) = load_file(&path) else {
        panic!("fixture skipped");
    };
    let raw = RawRef {
        path: Path::new("netlog.json").to_path_buf(),
        offset: 0,
        sha256: [0; 32],
    };
    let (obs, mut coverage) = rebuild(&log, &AppId("claude-desktop".to_owned()), &raw);
    assert_eq!(obs.len(), 1);
    assert_eq!(obs[0].evidence, Evidence::RequestCaptured);
    assert_eq!(
        obs[0].body.as_deref(),
        Some(&br#"{"via":"electron-net"}"#[..])
    );
    assert!(
        !obs.iter()
            .any(|o| o.url.as_ref().is_some_and(|u| u.path() == "/node-fetch"))
    );

    let apps = AppsFile::embedded().unwrap();
    let claude = apps.get("claude-desktop").unwrap();
    let facts = record_block(&mut coverage, claude, &obs, false);
    assert!(
        coverage
            .cannot_see
            .iter()
            .any(|n| n.starts_with("Node traffic (Node fetch"))
    );
    assert!(
        coverage
            .cannot_see
            .iter()
            .any(|n| n.contains("background Node process"))
    );
    assert!(facts.iter().any(|f| f == "Protocols used: HTTP/1.1: 1"));
    assert!(facts.iter().any(|f| f.starts_with("Mode: default")));
}
