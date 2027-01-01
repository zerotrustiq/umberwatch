use std::path::PathBuf;

use super::*;
use crate::{AppId, Evidence, RawRef, SourceKind};

const SIGS: &str = r#"
[[tracker]]
id = "host-and-path"
entity = "Vendor A"
evidence_url = ["https://example.org/a"]
apps = ["app-a"]
hosts = ["*.tracker.example", "exact.example"]
path_prefix = ["/collect"]
fields.identifier = ["uid"]
fields.public = ["v"]

[[tracker]]
id = "by-cname"
entity = "Vendor B"
evidence_url = ["https://example.org/b"]
cname_suffix = ["cdn-vendor.example"]

[[tracker]]
id = "by-event"
entity = "Vendor C"
evidence_url = ["https://example.org/c"]
hosts = ["events.example"]
event = ["turn_diff"]
fields.user_content = ["diff"]

[[pinned_hosts]]
id = "pinned"
evidence_url = ["https://example.org/p"]
apps = ["app-a"]
hosts = ["*.pinned.example", "one.example"]
"#;

const CANARY_TEXT: &str = "CANARY-7f3a";

fn sigs() -> Signatures {
    Signatures::parse(SIGS).unwrap()
}

fn obs(url: &str, evidence: Evidence) -> Observation {
    Observation {
        process: None,
        app: AppId("app-a".to_owned()),
        source: SourceKind::CacheSimple,
        time: None,
        method: Some("GET".to_owned()),
        url: url.parse().ok(),
        status: None,
        http_version: None,
        req_headers: Vec::new(),
        body: None,
        evidence,
        raw: RawRef {
            path: PathBuf::from("entry"),
            offset: 0,
            sha256: [0; 32],
        },
    }
}

fn post(url: &str, headers: &[(&str, &str)], body: &str) -> Observation {
    let mut o = obs(url, Evidence::RequestCaptured);
    o.method = Some("POST".to_owned());
    o.req_headers = headers
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect();
    o.body = Some(body.as_bytes().to_vec());
    o
}

fn owner(host: &str, alias: &str) -> Owner {
    Owner {
        host: host.to_owned(),
        organization: None,
        found_by: None,
        aliases: vec![alias.to_owned()],
        is_vendor: None,
        offline_unknown: false,
    }
}

fn ids(a: &Analysis) -> Vec<&str> {
    a.findings.iter().map(|f| f.signature.0.as_str()).collect()
}

#[test]
fn domain_suffix_and_pinned_host_patterns() {
    assert!(under("a.b.example.", "B.Example"));
    assert!(under("example.com", "example.com."));
    assert!(!under("notexample.com", "example.com"));
    assert!(!under("example.com", "a.example.com"));
    let s = sigs();
    assert!(pinned(&s, "app-a", "x.pinned.example"));
    assert!(pinned(&s, "app-a", "ONE.example."));
    assert!(!pinned(&s, "app-a", "two.one.example"), "exact names only");
    assert!(!pinned(&s, "app-a", "pinned.example.evil"));
    assert!(!pinned(&s, "app-b", "x.pinned.example"), "other app");
}

#[test]
fn tracker_needs_app_host_and_path_and_classifies_fields() {
    let s = sigs();
    let list = || {
        vec![
            obs(
                "https://a.tracker.example/collect?uid=u1&v=2&x=3",
                Evidence::RequestCaptured,
            ),
            obs(
                "https://tracker.example.evil/collect",
                Evidence::RequestCaptured,
            ),
            obs("https://exact.example/other", Evidence::RequestCaptured),
            obs(
                "https://sub.exact.example/collect",
                Evidence::RequestCaptured,
            ),
        ]
    };
    let a = analyze(list(), &s, "app-a", &[], &[]);
    assert_eq!(ids(&a), ["host-and-path"]);
    let f = &a.findings[0];
    assert_eq!(f.observations, [ObsId(0)]);
    let kind = |n: &str| f.fields.iter().find(|x| x.name == n).map(|x| x.kind);
    assert_eq!(kind("uid"), Some(FieldKind::Identifier));
    assert_eq!(kind("v"), Some(FieldKind::Public));
    assert_eq!(kind("x"), Some(FieldKind::Unclassified));
    assert_eq!(a.requests.len(), 4, "every request is kept, matched or not");
    assert!(analyze(list(), &s, "app-b", &[], &[]).findings.is_empty());
}

#[test]
fn cname_suffix_matches_only_through_the_hosts_own_aliases() {
    let s = sigs();
    let url = "https://cdn.app.example/x";
    let hit = analyze(
        vec![obs(url, Evidence::RequestCaptured)],
        &s,
        "app-b",
        &[owner("cdn.app.example", "edge.CDN-vendor.example.")],
        &[],
    );
    assert_eq!(ids(&hit), ["by-cname"]);
    let other_host = [owner("other.example", "edge.cdn-vendor.example")];
    for owners in [&[][..], &other_host[..]] {
        let a = analyze(
            vec![obs(url, Evidence::RequestCaptured)],
            &s,
            "app-b",
            owners,
            &[],
        );
        assert!(a.findings.is_empty());
    }
}

#[test]
fn event_filter_needs_a_decoded_field_value() {
    let s = sigs();
    let json = [("content-type", "application/json")];
    let hit = post(
        "https://events.example/e",
        &json,
        r#"{"event_type":"turn_diff","diff":"secret"}"#,
    );
    let miss = post(
        "https://events.example/e",
        &json,
        r#"{"event_type":"other"}"#,
    );
    let a = analyze(vec![hit, miss], &s, "app-a", &[], &[]);
    assert_eq!(ids(&a), ["by-event"]);
    assert_eq!(a.findings[0].observations, [ObsId(0)]);
}

#[test]
fn evidence_level_is_copied_never_upgraded() {
    let s = sigs();
    let a = analyze(
        vec![obs(
            "https://a.tracker.example/collect",
            Evidence::RequestStored,
        )],
        &s,
        "app-a",
        &[],
        &[],
    );
    assert_eq!(ids(&a), ["host-and-path"]);
    assert_eq!(a.findings[0].evidence, Evidence::RequestStored);
}

#[test]
fn canary_is_found_in_headers_url_and_plain_bodies_only() {
    let s = sigs();
    let canary = [CANARY_TEXT.to_owned()];
    let text = [("content-type", "text/plain")];
    let list = vec![
        post("https://h.example/p", &[("x-note", "has CANARY-7f3a")], ""),
        obs("https://h.example/CANARY%2D7f3a/x", Evidence::RequestStored),
        post("https://h.example/p", &text, "prefix CANARY-7f3a suffix"),
        post(
            "https://h.example/p",
            &[("content-type", "text/plain"), ("content-encoding", "gzip")],
            "prefix CANARY-7f3a suffix",
        ),
        obs(
            "https://h.example/p?q=CANARY-7f3a",
            Evidence::RequestCaptured,
        ),
    ];
    let a = analyze(list, &s, "app-a", &[], &canary);
    let hits: Vec<(usize, Vec<&str>, Evidence)> = a
        .findings
        .iter()
        .map(|f| {
            assert_eq!(f.signature.0, CANARY);
            assert!(f.fields.iter().all(|x| x.kind == FieldKind::UserContent));
            (
                f.observations[0].0,
                f.fields.iter().map(|x| x.name.as_str()).collect(),
                f.evidence,
            )
        })
        .collect();
    assert_eq!(
        hits,
        [
            (0, vec!["header x-note"], Evidence::RequestCaptured),
            (1, vec!["url"], Evidence::RequestStored),
            (2, vec!["body"], Evidence::RequestCaptured),
            (4, vec!["q"], Evidence::RequestCaptured),
        ]
    );
    assert!(
        a.cannot_see
            .contains(&"bodies with a Content-Encoding not searched for the canary: 1".to_owned()),
        "{:?}",
        a.cannot_see
    );
}

#[test]
fn empty_canary_is_ignored() {
    let a = analyze(
        vec![obs("https://h.example/p", Evidence::RequestCaptured)],
        &sigs(),
        "app-a",
        &[],
        &[String::new()],
    );
    assert!(a.findings.is_empty());
}
