//! All report wording in one place, so the evidence-honesty rules hold in every writer.

use core_lib::report::Request;
use core_lib::{Coverage, Evidence, LookupKind, Owner, SourceKind};

/// Never printed by our own wording (whole word, case-insensitive).
pub const FORBIDDEN: [&str; 6] = [
    "clean",
    "safe",
    "nothing was sent",
    "spyware",
    "trojan",
    "malicious",
];

pub const RAW_WARNING: &str = "Do not share the raw/ folder: it holds cookies, tokens and full request bodies. Only share/ is redacted.";

/// The first forbidden word found in `text` as a whole word.
pub fn forbidden_word(text: &str) -> Option<&'static str> {
    let lower = text.to_lowercase();
    FORBIDDEN.into_iter().find(|word| {
        lower.match_indices(word).any(|(at, _)| {
            let before = lower.get(..at).and_then(|s| s.chars().next_back());
            let after = lower.get(at + word.len()..).and_then(|s| s.chars().next());
            !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric)
        })
    })
}

/// The heading over what the report's method cannot see, worded for the command that made it.
pub fn cannot_see(command: &str) -> &'static str {
    if command.starts_with("record") {
        "What this recording cannot see"
    } else {
        "What this scan cannot see"
    }
}

pub fn evidence(e: Evidence) -> &'static str {
    match e {
        Evidence::CodePresent => "code present on disk",
        Evidence::HostContacted => "host contacted (a history file names it)",
        Evidence::RequestStored => "request stored in the cache",
        Evidence::RequestCaptured => "request captured live",
        Evidence::NotObservable => "not observable by this method",
    }
}

pub fn dates(c: &Coverage) -> String {
    c.window.map_or_else(
        || "none".to_owned(),
        |(oldest, newest)| format!("{} to {}", oldest.date_naive(), newest.date_naive()),
    )
}

/// Sources that hold evidence; owner lookups and app discovery don't, so they never get a Findings line.
pub fn holds_evidence(source: SourceKind) -> bool {
    !matches!(source, SourceKind::Owner | SourceKind::Discovery)
}

/// The Findings line for a source with no finding: "no known tracker matched" when the source
/// stored requests, "no evidence found" only when it found nothing at all.
pub fn no_finding(c: &Coverage, requests: &[Request]) -> String {
    let what = if requests.iter().any(|q| q.obs.source == c.source) {
        "no known tracker matched"
    } else {
        "no evidence found"
    };
    format!("{}: {what}. Dates covered: {}.", c.source.id(), dates(c))
}

pub fn owner(o: &Owner) -> String {
    let who = match (&o.organization, o.found_by) {
        (Some(org), Some(step)) => format!("{org} (from the {step})"),
        (Some(org), None) => org.clone(),
        (None, _) if o.offline_unknown => "unknown (offline)".to_owned(),
        (None, _) => "unknown".to_owned(),
    };
    let vendor = match o.is_vendor {
        Some(false) => ", not the app's vendor",
        Some(true) => ", the app's vendor",
        None => "",
    };
    let aliases = if o.aliases.is_empty() {
        String::new()
    } else {
        format!("; aliases: {}", o.aliases.join(", "))
    };
    format!("{who}{vendor}{aliases}")
}

/// Dates, size against the limit, and paths that were not present.
pub fn coverage(c: &Coverage) -> String {
    let mut line = format!("{}: dates covered {}", c.source.id(), dates(c));
    if let Some((used, limit)) = c.size_vs_limit {
        line.push_str(&format!("; size {used} of {limit} bytes"));
    }
    if !c.not_present.is_empty() {
        let paths: Vec<String> = c
            .not_present
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        line.push_str(&format!("; not present: {}", paths.join(", ")));
    }
    line
}

pub fn lookup(kind: LookupKind) -> &'static str {
    match kind {
        LookupKind::DnsCname => "DNS alias",
        LookupKind::DnsAddr => "DNS address",
        LookupKind::TlsCert => "certificate",
    }
}
