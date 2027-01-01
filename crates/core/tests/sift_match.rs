use std::path::PathBuf;

use core_lib::matcher::analyze;
use core_lib::signatures::Signatures;
use core_lib::{AppId, Evidence, FieldKind, Observation, RawRef, SourceKind};

fn get(url: &str) -> Observation {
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
fn sift_beacon_gives_one_finding_and_s_js_none() {
    let sigs = Signatures::embedded().unwrap();
    let beacon = get(
        "https://s-cdn.anthropic.com/images/e.gif?t=My%20chat&u=https%3A%2F%2Fclaude.ai%2Fnew%3Fq%3Dhi&rf=&S=sess1&ui=user1&uu=uuid1&v=1",
    );
    let script = get("https://s-cdn.anthropic.com/s.js");
    let a = analyze(vec![beacon, script], &sigs, "claude-desktop", &[], &[]);
    assert_eq!(a.findings.len(), 1);
    let f = &a.findings[0];
    assert_eq!(f.signature.0, "sift-pageview");
    assert_eq!(f.evidence, Evidence::RequestCaptured);
    let kind = |n: &str| f.fields.iter().find(|x| x.name == n).map(|x| x.kind);
    for n in ["t", "u", "rf"] {
        assert_eq!(kind(n), Some(FieldKind::UserContent), "{n}");
    }
    for n in ["S", "ui", "uu"] {
        assert_eq!(kind(n), Some(FieldKind::Identifier), "{n}");
    }
    assert_eq!(kind("v"), Some(FieldKind::Unclassified));
}

#[test]
fn other_apps_do_not_match_sift() {
    let sigs = Signatures::embedded().unwrap();
    let beacon = get("https://s-cdn.anthropic.com/images/e.gif?t=x");
    assert!(
        analyze(vec![beacon], &sigs, "cursor", &[], &[])
            .findings
            .is_empty()
    );
}
