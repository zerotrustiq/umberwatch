//! `--offline` proof (Phase 4 Task 3). This test makes no lookup; CI runs its binary inside a network
//! namespace under strace and fails on any AF_INET/AF_INET6 socket or resolver connect (.github/workflows/ci.yml).

use std::path::PathBuf;

use cli::pipeline::{Capture, report};
use core_lib::signatures::Signatures;
use core_lib::{AppId, Coverage, Evidence, Observation, RawRef, SourceKind};

fn obs(url: &str) -> Observation {
    Observation {
        process: None,
        app: AppId("claude-desktop".to_owned()),
        source: SourceKind::NetLog,
        time: None,
        method: Some("GET".to_owned()),
        url: url.parse().ok(),
        status: None,
        http_version: Some("HTTP/1.1"),
        req_headers: Vec::new(),
        body: None,
        evidence: Evidence::RequestCaptured,
        raw: RawRef {
            path: PathBuf::from("netlog.json"),
            offset: 0,
            sha256: [0; 32],
        },
    }
}

#[test]
fn offline_pipeline_makes_no_lookup() {
    let sigs = Signatures::embedded().unwrap();
    let redacted = report(Capture {
        sigs: &sigs,
        app_name: "Claude",
        app_id: "claude-desktop",
        command: "record",
        observations: vec![
            obs("https://s-cdn.anthropic.com/images/e.gif?t=x"),
            obs("https://unknown.example/t"),
        ],
        source: Coverage::empty(SourceKind::NetLog),
        other_coverage: Vec::new(),
        notes: Vec::new(),
        offline: true,
        canaries: &[],
        home: None,
        local: Vec::new(),
        cached: Default::default(),
    });
    let r = redacted.get();
    assert!(r.lookups.is_empty(), "{:?}", r.lookups);
    assert_eq!(r.owners.len(), 2);
    assert!(
        r.owners
            .iter()
            .all(|o| o.offline_unknown || o.organization.is_some()),
        "{:?}",
        r.owners
    );
}
