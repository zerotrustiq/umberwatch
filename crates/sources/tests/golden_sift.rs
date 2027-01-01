//! Sift golden test (Phase 5 Task 6.2). The 2 evidence files have no license and are never committed:
//! CI downloads them and sets `UMBERWATCH_SIFT_DIR`; this test checks their SHA-256 first.

use std::path::Path;

use core_lib::matcher::analyze;
use core_lib::signatures::Signatures;
use core_lib::store::{hex, sha256_file};
use core_lib::{AppId, Evidence, FieldKind, SourceKind};
use sources::cache::CacheRead;
use sources::cache::simple::read;

const FILES: [(&str, &str); 2] = [
    (
        "198745b96454e578_0",
        "ccc793dd6ed197c16f9cdf82435b9e3a77eacec06779a955d269728b92145d0c",
    ),
    (
        "2fc9766c30157916_0",
        "6c5d32245caddeb4190a95ea18685689c6baebcce3290d45fe22eb02c75ebd5f",
    ),
];
const HOST: &str = "s-cdn.anthropic.com";

#[test]
fn sift_evidence_gives_one_finding() {
    let Some(dir) = std::env::var_os("UMBERWATCH_SIFT_DIR") else {
        eprintln!("skipped: set UMBERWATCH_SIFT_DIR to a folder holding the 2 Sift evidence files");
        return;
    };
    let dir = Path::new(&dir);
    for (name, want) in FILES {
        assert_eq!(hex(&sha256_file(&dir.join(name)).unwrap()), want, "{name}");
    }
    let mut out = CacheRead::new(SourceKind::CacheSimple);
    read(dir, &AppId("claude-desktop".to_owned()), &mut out);
    out.finish();
    assert_eq!(out.observations.len(), 2, "{:?}", out.coverage.cannot_see);
    assert!(
        out.observations
            .iter()
            .all(|o| o.evidence == Evidence::RequestStored)
    );

    // No index: the dates come from stream 0, not the file times of the download.
    let beacon = out
        .observations
        .iter()
        .find(|o| {
            o.url
                .as_ref()
                .is_some_and(|u| u.path().starts_with("/images/"))
        })
        .unwrap();
    assert_eq!(beacon.time.unwrap().date_naive().to_string(), "2026-09-11");
    assert_eq!(beacon.status, Some(200));

    let cert = out.hosts.get(HOST).and_then(|h| h.cert.as_deref()).unwrap();
    let org = owner::cert::organization(cert).unwrap();
    // The anthropic.com name is served with Sift's certificate: the real owner.
    assert_eq!(org.as_deref(), Some("Sift Science, Inc."));

    let sigs = Signatures::embedded().unwrap();
    let a = analyze(out.observations, &sigs, "claude-desktop", &[], &[]);
    assert_eq!(a.findings.len(), 1, "s.js gives no finding");
    let f = &a.findings[0];
    assert_eq!(f.signature.0, "sift-pageview");
    assert_eq!(f.evidence, Evidence::RequestStored);
    let kind = |n: &str| f.fields.iter().find(|x| x.name == n).map(|x| x.kind);
    for n in ["t", "u"] {
        assert_eq!(kind(n), Some(FieldKind::UserContent), "{n}");
    }
    for n in ["S", "ui", "uu"] {
        assert_eq!(kind(n), Some(FieldKind::Identifier), "{n}");
    }
}
