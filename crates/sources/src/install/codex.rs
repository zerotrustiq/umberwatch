//! Codex local checks (ChatGPT desktop): `[[local_trace]]` folders in Codex home, metadata only, and the
//! `[analytics] enabled` value in `config.toml`. Trace files hold the user's own code: never opened.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, Duration, Utc};
use core_lib::apps::{AppEntry, expand};
use core_lib::signatures::{LocalTrace, Signatures, applies};
use core_lib::{Coverage, Evidence, Finding, SigId, SourceKind};

use super::{Check, public};
use crate::discover::{Env, read_capped};

const CONFIG_CAP: u64 = 1 << 20;
/// Files counted per trace folder before the walk stops.
const MAX_FILES: u64 = 100_000;

/// None when the app has no Codex home candidates.
pub fn check(app: &AppEntry, os: &str, env: Env<'_>, sigs: &Signatures) -> Option<Check> {
    if app.codex_home.is_empty() {
        return None;
    }
    let candidates: Vec<&str> = app
        .codex_home
        .iter()
        .filter(|c| c.os == os)
        .map(|c| c.path.as_str())
        .collect();
    let mut coverage = Coverage::empty(SourceKind::Footprints);
    if os != "macos" {
        coverage
            .cannot_see
            .push("Codex home location is not verified on this OS".to_owned());
    }
    let Some(home) = candidates.iter().find_map(|c| expand(c, env)) else {
        coverage
            .cannot_see
            .push("Codex home: no candidate for this OS could be expanded".to_owned());
        return Some(Check {
            findings: Vec::new(),
            coverage,
            notes: Vec::new(),
        });
    };
    let mut findings = Vec::new();
    for trace in sigs
        .local_trace
        .iter()
        .filter(|t| applies(&t.apps, &app.id))
    {
        findings.extend(trace_check(trace, &home, &mut coverage));
    }
    let notes = vec![format!(
        "Codex analytics setting ([analytics] enabled in config.toml): {}. Account training settings live on the server: not checked.",
        analytics(&home.join("config.toml"), &mut coverage)
    )];
    Some(Check {
        findings,
        coverage,
        notes,
    })
}

struct Stats {
    files: u64,
    bytes: u64,
    oldest: Option<SystemTime>,
    newest: Option<SystemTime>,
    truncated: bool,
}

fn trace_check(trace: &LocalTrace, home: &Path, coverage: &mut Coverage) -> Option<Finding> {
    let dir = home.join(&trace.path);
    if !dir.is_dir() {
        coverage.not_present.push(dir);
        if let Some(days) = trace.keep_days {
            let now = DateTime::<Utc>::from(SystemTime::now());
            coverage.window = Some((now - Duration::days(i64::from(days)), now));
            coverage.cannot_see.push(format!(
                "{}: the source states the app keeps these files {days} days, so older ones may be gone",
                trace.id
            ));
        }
        return None;
    }
    let mut stats = Stats {
        files: 0,
        bytes: 0,
        oldest: None,
        newest: None,
        truncated: false,
    };
    walk(&dir, &mut stats, coverage);
    if stats.truncated {
        coverage.cannot_see.push(format!(
            "{}: stopped counting after {MAX_FILES} files",
            trace.id
        ));
    }
    let (Some(oldest), Some(newest)) = (stats.oldest, stats.newest) else {
        coverage
            .cannot_see
            .push(format!("{}: folder present, no files in it", trace.id));
        return None;
    };
    let (oldest, newest) = (DateTime::<Utc>::from(oldest), DateTime::<Utc>::from(newest));
    coverage.window = Some((oldest, newest));
    Some(Finding {
        signature: SigId(trace.id.clone()),
        entity: "files on this machine".to_owned(),
        fields: vec![
            public("folder", dir.display().to_string()),
            public("files", stats.files.to_string()),
            public("total bytes", stats.bytes.to_string()),
            public("oldest modified", oldest.to_rfc3339()),
            public("newest modified", newest.to_rfc3339()),
        ],
        evidence: Evidence::CodePresent,
        observations: Vec::new(),
        note: Some(format!(
            "{} between {} and {}; this does not show they were sent.",
            trace.meaning,
            oldest.date_naive(),
            newest.date_naive()
        )),
    })
}

/// Count files, total size and modified dates below `dir`. Metadata only; symlinks are not followed.
fn walk(dir: &Path, stats: &mut Stats, coverage: &mut Coverage) {
    let mut stack: Vec<PathBuf> = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                coverage.cannot_see.push(format!("{}: {e}", dir.display()));
                continue;
            }
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                stack.push(entry.path());
            } else if meta.is_file() {
                if stats.files >= MAX_FILES {
                    stats.truncated = true;
                    return;
                }
                stats.files += 1;
                stats.bytes = stats.bytes.saturating_add(meta.len());
                if let Ok(t) = meta.modified() {
                    stats.oldest = Some(stats.oldest.map_or(t, |o| o.min(t)));
                    stats.newest = Some(stats.newest.map_or(t, |n| n.max(t)));
                }
            }
        }
    }
}

/// "on", "off", "not set", or "unknown" with the reason recorded in Coverage.
fn analytics(path: &Path, coverage: &mut Coverage) -> &'static str {
    if !path.is_file() {
        return "not set";
    }
    let text = match read_capped(path, CONFIG_CAP)
        .and_then(|b| String::from_utf8(b).map_err(|e| format!("{}: {e}", path.display())))
    {
        Ok(t) => t,
        Err(e) => {
            coverage
                .cannot_see
                .push(format!("config.toml skipped: {e}"));
            return "unknown";
        }
    };
    match toml::from_str::<toml::Table>(&text) {
        Ok(table) => match table
            .get("analytics")
            .and_then(|a| a.get("enabled"))
            .and_then(toml::Value::as_bool)
        {
            Some(true) => "on",
            Some(false) => "off",
            None => "not set",
        },
        Err(e) => {
            coverage.cannot_see.push(format!(
                "config.toml skipped: not valid TOML ({})",
                e.message()
            ));
            "unknown"
        }
    }
}
