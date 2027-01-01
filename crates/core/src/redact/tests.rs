use std::path::{Path, PathBuf};

use url::Url;

use super::*;
use crate::{AppId, Coverage, Evidence, ObsId, Redactable, SigId, SourceKind};

const HOME: &str = "/home/seeded-account";

fn obs(url: &str, headers: &[(&str, &str)], body: Option<&str>) -> Observation {
    Observation {
        process: None,
        app: AppId("chatgpt-desktop".to_owned()),
        source: SourceKind::NetLog,
        time: None,
        method: Some("POST".to_owned()),
        url: Url::parse(url).ok(),
        status: None,
        http_version: Some("HTTP/1.1"),
        req_headers: headers
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect(),
        body: body.map(|b| b.as_bytes().to_vec()),
        evidence: Evidence::RequestCaptured,
        raw: RawRef {
            path: PathBuf::from(format!("{HOME}/.umberwatch/runs/x/raw/netlog.json")),
            offset: 0,
            sha256: [0; 32],
        },
    }
}

fn fld(name: &str, value: &str, kind: FieldKind) -> Field {
    Field {
        name: name.to_owned(),
        value: Redactable(value.to_owned()),
        kind,
    }
}

fn run(report: Report, canaries: &[String]) -> Report {
    let rules = Rules {
        home: Some(Path::new(HOME)),
        canaries,
    };
    super::report(report, &rules).get().clone()
}

fn one(o: Observation, fields: Vec<Field>) -> Report {
    Report {
        requests: vec![Request { obs: o, fields }],
        ..Report::default()
    }
}

#[test]
fn secret_headers_dropped_and_other_values_masked() {
    let o = obs(
        "https://a.example/x",
        &[
            ("Cookie", "sid=seed-cookie"),
            ("Authorization", "Bearer seed-bearer"),
            ("X-Session-Id", "seed-session"),
            ("Content-Type", "application/json"),
            ("X-Custom", "seed-custom"),
        ],
        None,
    );
    let r = run(one(o, Vec::new()), &[]);
    let h = &r.requests[0].obs.req_headers;
    let names: Vec<&str> = h.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["Content-Type", "X-Custom"]);
    assert_eq!(h[0].1, "application/json");
    assert_eq!(h[1].1, "[redacted: header, 11 chars]");
}

#[test]
fn default_deny_masks_unknown_field_and_keeps_public() {
    let key = "AKIAIOSFODNN7EXAMPLE";
    let o = obs("https://unknown.example/t", &[], Some("{}"));
    let fields = vec![
        fld("blob.aws", key, FieldKind::Unclassified),
        fld("event_type", "codex_turn_diff_event", FieldKind::Public),
    ];
    let r = run(one(o, fields), &[]);
    let f = &r.requests[0].fields;
    assert_eq!(f[0].value.0, "[redacted: unclassified, 20 chars]");
    assert_eq!(f[1].value.0, "codex_turn_diff_event");
    assert_eq!(
        r.requests[0].obs.body.as_deref(),
        Some(&b"[redacted: body, 2 bytes]"[..])
    );
}

#[test]
fn url_query_values_redacted_by_kind_and_uuid_in_path() {
    let o = obs(
        "https://u:p@s-cdn.anthropic.com/images/123e4567-e89b-12d3-a456-426614174000/p.gif?t=seed-title&S=seed-id#frag",
        &[],
        None,
    );
    let fields = vec![
        fld("t", "seed-title", FieldKind::UserContent),
        fld("S", "seed-id", FieldKind::Identifier),
    ];
    let r = run(one(o, fields), &[]);
    let url = r.requests[0]
        .obs
        .url
        .as_ref()
        .map(Url::to_string)
        .unwrap_or_default();
    assert!(
        !url.contains("seed") && !url.contains("u:p") && !url.contains("frag"),
        "{url}"
    );
    assert!(!url.contains("123e4567"), "{url}");
    assert!(
        url.contains("t=%5Bredacted%3A+user_content%2C+10+chars%5D"),
        "{url}"
    );
}

#[test]
fn home_folder_becomes_tilde() {
    let mut cov = Coverage::empty(SourceKind::Install);
    cov.not_present
        .push(PathBuf::from(format!("{HOME}/Applications/Claude.app")));
    let mut report = one(obs("https://a.example/", &[], None), Vec::new());
    report.coverage.push(cov);
    let r = run(report, &[]);
    assert_eq!(
        r.coverage[0].not_present[0],
        Path::new("~/Applications/Claude.app")
    );
    assert!(r.requests[0].obs.raw.path.starts_with("~"));
}

#[test]
fn canary_never_survives() {
    let canary = "Plum Harbor 7731".to_owned();
    let o = obs("https://chatgpt.com/Plum%20Harbor%207731", &[], None);
    let fields = vec![fld("event_type", "Plum Harbor 7731", FieldKind::Public)];
    let mut report = one(o, fields);
    report.findings.push(Finding {
        signature: SigId(CANARY.to_owned()),
        entity: "canary sent".to_owned(),
        fields: vec![fld("event_type", &canary, FieldKind::UserContent)],
        evidence: Evidence::RequestCaptured,
        observations: vec![ObsId(0)],
        note: None,
    });
    let r = run(report, std::slice::from_ref(&canary));
    assert_eq!(r.findings[0].fields[0].value.0, "[redacted: canary]");
    assert_eq!(r.requests[0].fields[0].value.0, "[redacted: canary]");
    let text = format!("{r:?}");
    assert!(!text.contains("Plum"), "{text}");
}
