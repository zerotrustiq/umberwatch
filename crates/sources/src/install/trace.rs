//! `[[local_trace]]` checks: folders and files an app leaves on disk. Metadata only; never opened.

use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, Duration, Utc};
use core_lib::apps::AppEntry;
use core_lib::signatures::{LocalTrace, Signatures, TraceBase, applies};
use core_lib::{Coverage, Evidence, Finding, SigId, SourceKind};

use super::{Check, public};
use crate::cache::discover::data_dirs;
use crate::discover::Env;

/// Files counted per trace folder before the walk stops.
const MAX_FILES: u64 = 100_000;

/// The traces with this base that apply to `app`.
pub(super) fn traces<'a>(
    sigs: &'a Signatures,
    app: &'a str,
    base: TraceBase,
) -> impl Iterator<Item = &'a LocalTrace> {
    sigs.local_trace
        .iter()
        .filter(move |t| t.base == base && applies(&t.apps, app))
}

/// `base = "data"` traces in every data folder of the app. None when no such trace applies.
pub fn data_check(app: &AppEntry, os: &str, env: Env<'_>, sigs: &Signatures) -> Option<Check> {
    let rules: Vec<&LocalTrace> = traces(sigs, &app.id, TraceBase::Data).collect();
    if rules.is_empty() {
        return None;
    }
    let mut coverage = Coverage::empty(SourceKind::Footprints);
    let (dirs, missing) = data_dirs(app, os, env);
    if dirs.is_empty() {
        coverage.not_present.extend(missing);
    }
    let mut findings = Vec::new();
    for dir in &dirs {
        for trace in &rules {
            findings.extend(trace_check(trace, dir, &mut coverage));
        }
    }
    Some(Check {
        findings,
        coverage,
        notes: Vec::new(),
    })
}

struct Stats {
    files: u64,
    bytes: u64,
    oldest: Option<SystemTime>,
    newest: Option<SystemTime>,
    truncated: bool,
}

/// One trace below `base`: a folder, a file, or absent (recorded in Coverage).
pub(super) fn trace_check(
    trace: &LocalTrace,
    base: &Path,
    coverage: &mut Coverage,
) -> Option<Finding> {
    let path = base.join(&trace.path);
    if path.is_dir() {
        return folder_check(trace, &path, coverage);
    }
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() => Some(file_finding(trace, &path, &meta, coverage)),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            coverage
                .cannot_see
                .push(format!("{}: {}: {e}", trace.id, path.display()));
            None
        }
        _ => {
            absent(trace, path, coverage);
            None
        }
    }
}

fn absent(trace: &LocalTrace, path: PathBuf, coverage: &mut Coverage) {
    coverage.not_present.push(path);
    if let Some(days) = trace.keep_days {
        let now = DateTime::<Utc>::from(SystemTime::now());
        coverage.window = Some((now - Duration::days(i64::from(days)), now));
        coverage.cannot_see.push(format!(
            "{}: the source states the app keeps these files {days} days, so older ones may be gone",
            trace.id
        ));
    }
    if let Some(note) = &trace.absent_note {
        let line = format!("{}: {note}", trace.id);
        if !coverage.cannot_see.contains(&line) {
            coverage.cannot_see.push(line);
        }
    }
}

fn folder_check(trace: &LocalTrace, dir: &Path, coverage: &mut Coverage) -> Option<Finding> {
    let mut stats = Stats {
        files: 0,
        bytes: 0,
        oldest: None,
        newest: None,
        truncated: false,
    };
    walk(dir, &mut stats, coverage);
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
    widen(coverage, oldest, newest);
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

/// A single file: path, size and modified time from its metadata.
fn file_finding(
    trace: &LocalTrace,
    path: &Path,
    meta: &Metadata,
    coverage: &mut Coverage,
) -> Finding {
    let modified = meta.modified().ok().map(DateTime::<Utc>::from);
    let when = match modified {
        Some(t) => {
            widen(coverage, t, t);
            format!("file last modified {}", t.date_naive())
        }
        None => "file modified time unreadable".to_owned(),
    };
    Finding {
        signature: SigId(trace.id.clone()),
        entity: "file on this machine".to_owned(),
        fields: vec![
            public("file", path.display().to_string()),
            public("bytes", meta.len().to_string()),
            public(
                "modified",
                modified.map_or_else(|| "unknown".to_owned(), |t| t.to_rfc3339()),
            ),
        ],
        evidence: Evidence::CodePresent,
        observations: Vec::new(),
        note: Some(format!("{} ({when}).", trace.meaning)),
    }
}

pub(crate) fn widen(coverage: &mut Coverage, oldest: DateTime<Utc>, newest: DateTime<Utc>) {
    coverage.window = Some(match coverage.window {
        Some((o, n)) => (o.min(oldest), n.max(newest)),
        None => (oldest, newest),
    });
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
