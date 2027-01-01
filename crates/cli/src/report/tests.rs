//! The five report cases, checked in all three writers for wording rules and key phrases.

use std::path::PathBuf;

use chrono::DateTime;
use core_lib::redact::{self, Rules};
use core_lib::report::{Report, Request};
use core_lib::{
    AppId, Coverage, Evidence, Field, FieldKind, Finding, ObsId, Observation, Owner, RawRef,
    Redactable, SigId, SourceKind,
};

use super::{json, markdown, terminal, wording};

fn render_all(report: Report) -> String {
    let redacted = redact::report(
        report,
        &Rules {
            home: None,
            canaries: &[],
        },
    );
    let mut term = Vec::new();
    terminal::write(&mut term, &redacted).unwrap();
    let text = format!(
        "{}\n{}\n{}",
        markdown::render(&redacted),
        json::render(&redacted).unwrap(),
        String::from_utf8(term).unwrap()
    );
    assert_eq!(wording::forbidden_word(&text), None, "{text}");
    assert!(text.contains(wording::RAW_WARNING));
    assert!(!markdown::render(&redacted).contains('\u{1b}'));
    text
}

fn base(offline: bool, coverage: Vec<Coverage>) -> Report {
    Report {
        app: "Claude".to_owned(),
        command: "record".to_owned(),
        offline,
        coverage,
        ..Report::default()
    }
}

#[test]
fn forbidden_words_are_whole_word_and_case_insensitive() {
    assert_eq!(wording::forbidden_word("All CLEAN here"), Some("clean"));
    assert_eq!(
        wording::forbidden_word("Nothing was sent."),
        Some("nothing was sent")
    );
    assert_eq!(wording::forbidden_word("a trojan"), Some("trojan"));
    assert_eq!(
        wording::forbidden_word("cleanup, unsafe, malicioustext"),
        None
    );
}

#[test]
fn no_evidence_gives_the_dates_covered() {
    let mut c = Coverage::empty(SourceKind::CacheSimple);
    c.window =
        DateTime::from_timestamp(1_767_225_600, 0).zip(DateTime::from_timestamp(1_767_312_000, 0));
    let text = render_all(base(false, vec![c]));
    assert!(
        text.contains("cache_simple: no evidence found. Dates covered: 2026-01-01 to 2026-01-02.")
    );
}

fn observation(source: SourceKind) -> Observation {
    Observation {
        process: None,
        app: AppId("claude-desktop".to_owned()),
        source,
        time: DateTime::from_timestamp(1_767_225_600, 0),
        method: Some("GET".to_owned()),
        url: "https://s-cdn.anthropic.com/images/e.gif?t=x".parse().ok(),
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
fn stored_requests_without_a_match_say_no_known_tracker_matched() {
    let mut r = base(
        false,
        vec![
            Coverage::empty(SourceKind::CacheSimple),
            Coverage::empty(SourceKind::CacheBlockfile),
        ],
    );
    r.requests.push(Request {
        obs: observation(SourceKind::CacheSimple),
        fields: Vec::new(),
    });
    let text = render_all(r);
    // Once each in Markdown, JSON and terminal.
    let matched = "cache_simple: no known tracker matched. Dates covered: none.";
    assert_eq!(text.matches(matched).count(), 3, "{text}");
    let nothing = "cache_blockfile: no evidence found. Dates covered: none.";
    assert_eq!(text.matches(nothing).count(), 3, "{text}");
    assert!(!text.contains("cache_simple: no evidence found"));
}

#[test]
fn finding_with_owner() {
    let obs = observation(SourceKind::NetLog);
    let field = Field {
        name: "t".to_owned(),
        value: Redactable("x".to_owned()),
        kind: FieldKind::UserContent,
    };
    let mut r = base(false, vec![Coverage::empty(SourceKind::NetLog)]);
    r.requests.push(Request {
        obs,
        fields: vec![field.clone()],
    });
    r.findings.push(Finding {
        signature: SigId("sift-pageview".to_owned()),
        entity: "Sift Science, Inc.".to_owned(),
        fields: vec![field],
        evidence: Evidence::RequestCaptured,
        observations: vec![ObsId(0)],
        note: None,
    });
    r.owners.push(Owner {
        host: "s-cdn.anthropic.com".to_owned(),
        organization: Some("Sift Science, Inc.".to_owned()),
        found_by: Some("live certificate"),
        is_vendor: Some(false),
        ..Owner::default()
    });
    let text = render_all(r);
    assert!(
        text.contains(
            "Owner: Sift Science, Inc. (from the live certificate), not the app's vendor"
        )
    );
    assert!(text.contains("Evidence: request captured live"));
    assert!(text.contains("t (user_content): [redacted: user_content, 1 chars]"));
}

#[test]
fn offline_owner_is_unknown_offline() {
    let mut r = base(true, vec![Coverage::empty(SourceKind::NetLog)]);
    r.owners.push(Owner {
        host: "a.example".to_owned(),
        offline_unknown: true,
        ..Owner::default()
    });
    let text = render_all(r);
    assert!(text.contains("\"summary\": \"unknown (offline)\""));
    assert!(text.contains("none (--offline)"));
}

#[test]
fn app_not_present_and_unsupported_backend() {
    let mut discovery = Coverage::empty(SourceKind::Discovery);
    discovery
        .not_present
        .push(PathBuf::from("/Applications/Claude.app"));
    let mut cache = Coverage::empty(SourceKind::CacheBlockfile);
    cache
        .cannot_see
        .push("unsupported cache backend (version 3.0)".to_owned());
    let text = render_all(base(false, vec![discovery, cache]));
    assert!(text.contains("not present: /Applications/Claude.app"));
    assert!(text.contains("cache_blockfile: unsupported cache backend (version 3.0)"));
    assert!(text.contains("What this recording cannot see"));
    assert!(!text.contains("What this scan cannot see"));
}

#[test]
fn cannot_see_heading_fits_the_command() {
    assert_eq!(wording::cannot_see("scan"), "What this scan cannot see");
    for command in ["record", "record --intercept", "record --system"] {
        assert_eq!(
            wording::cannot_see(command),
            "What this recording cannot see"
        );
    }
}
