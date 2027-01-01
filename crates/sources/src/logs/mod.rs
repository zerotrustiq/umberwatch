//! Logs source: the app's `main*.log` files, read for `[[log_marker]]` helper start lines. Only times,
//! counts and app versions are reported; logs can hold user data, so nothing else is kept. Read-only.

pub mod parse;

use std::path::{Path, PathBuf};

use chrono::NaiveDateTime;
use core_lib::apps::{AppEntry, expand};
use core_lib::signatures::{LogMarker, Signatures, applies};
use core_lib::{Coverage, Evidence, Finding, SigId, SourceKind};

use crate::discover::Env;
use crate::install::trace::widen;
use crate::install::{Check, public};
use parse::LogRead;

const ROTATION: &str = "main.log rolls over at about 10 MB and only a few older files are kept (4 on macOS), so older lines are gone";
const LOCAL_TIME: &str =
    "log times are the machine's local time with no zone, so a date can differ by one day from UTC";

/// One app version's stretch of the log: from its first start line to the next other version's start,
/// or to the folder's last line.
struct Run<'a> {
    version: &'a str,
    from: NaiveDateTime,
    to: NaiveDateTime,
}

/// Every existing log folder of the app, read for each marker that applies. None when the app has no
/// log candidates or no marker applies.
pub fn check(app: &AppEntry, os: &str, env: Env<'_>, sigs: &Signatures) -> Option<Check> {
    let markers: Vec<&LogMarker> = sigs
        .log_marker
        .iter()
        .filter(|m| applies(&m.apps, &app.id))
        .collect();
    if markers.is_empty() || app.logs.is_empty() {
        return None;
    }
    let mut check = Check {
        findings: Vec::new(),
        coverage: Coverage::empty(SourceKind::Logs),
        notes: Vec::new(),
    };
    for candidate in app.logs.iter().filter(|c| c.os == os) {
        let Some(dir) = expand(&candidate.path, env) else {
            continue;
        };
        if !dir.is_dir() {
            check.coverage.not_present.push(dir);
            continue;
        }
        for marker in &markers {
            folder(marker, &dir, &mut check);
        }
    }
    if check.coverage.window.is_some() {
        check.coverage.cannot_see.push(ROTATION.to_owned());
        check.coverage.cannot_see.push(LOCAL_TIME.to_owned());
    }
    Some(check)
}

/// One log folder: the marker finding, the versions seen and what the logs show per affected version.
fn folder(marker: &LogMarker, dir: &Path, check: &mut Check) {
    let coverage = &mut check.coverage;
    let files = match main_logs(dir) {
        Ok(f) if f.is_empty() => {
            coverage
                .cannot_see
                .push(format!("{}: no main log files", dir.display()));
            return;
        }
        Ok(f) => f,
        Err(e) => {
            coverage.cannot_see.push(format!("{}: {e}", dir.display()));
            return;
        }
    };
    let mut read = LogRead::default();
    for file in &files {
        if let Err(e) = parse::read(file, &marker.module, &mut read) {
            coverage
                .cannot_see
                .push(format!("{}: read stopped, {e}", file.display()));
        }
    }
    if read.skipped > 0 {
        coverage.cannot_see.push(format!(
            "{}: {} lines skipped, not UTF-8",
            dir.display(),
            read.skipped
        ));
    }
    let (Some(oldest), Some(newest)) = (read.oldest, read.newest) else {
        coverage
            .cannot_see
            .push(format!("{}: no dated lines", dir.display()));
        return;
    };
    widen(coverage, oldest.and_utc(), newest.and_utc());
    read.starts.sort();
    read.marker.sort();
    if let (Some(first), Some(last)) = (read.marker.first(), read.marker.last()) {
        check
            .findings
            .push(finding(marker, dir, *first, *last, read.marker.len()));
    }
    let runs = runs(&read.starts, newest);
    if runs.is_empty() {
        coverage.cannot_see.push(format!(
            "{}: no app start lines, so the versions that ran are unknown",
            dir.display()
        ));
        return;
    }
    let seen: Vec<String> = runs
        .iter()
        .map(|r| {
            let affected = if marker.affected(r.version) {
                ", shipped the module"
            } else {
                ""
            };
            format!(
                "{} ({} to {}{affected})",
                r.version,
                r.from.date(),
                r.to.date()
            )
        })
        .collect();
    check.notes.push(format!(
        "logs in {}: app versions started: {}.",
        dir.display(),
        seen.join(", ")
    ));
    let mut affected = runs
        .iter()
        .filter(|r| marker.affected(r.version))
        .peekable();
    if affected.peek().is_none() {
        check.notes.push(format!(
            "{}: no version that shipped the module was started in these logs ({} to {}).",
            marker.id,
            oldest.date(),
            newest.date()
        ));
    }
    for run in affected {
        let within = |t: &NaiveDateTime| run.from <= *t && *t <= run.to;
        if read.marker.iter().any(within) {
            continue;
        }
        if read.other_forks.iter().any(within) {
            check.notes.push(format!(
                "{}: no evidence found that the module started while {} ran, {} to {}: other helpers' start lines are logged in that period and this one is not. The logs show nothing about other dates.",
                marker.id,
                run.version,
                run.from.date(),
                run.to.date()
            ));
        } else {
            coverage.cannot_see.push(format!(
                "{}: the logs cover {} from {} to {} but hold no helper start lines in that period, so they cannot show whether the module started",
                marker.id,
                run.version,
                run.from.date(),
                run.to.date()
            ));
        }
    }
}

/// `main.log` and its rolled-over `main<N>.log` files; symlinks are not followed.
fn main_logs(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)?
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter(|e| e.file_name().to_str().is_some_and(is_main_log))
        .map(|e| e.path())
        .collect();
    files.sort();
    Ok(files)
}

fn is_main_log(name: &str) -> bool {
    name.strip_prefix("main")
        .and_then(|rest| rest.strip_suffix(".log"))
        .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
}

/// Consecutive start lines with one version make one run; it ends where another version starts.
fn runs(starts: &[(NaiveDateTime, String)], newest: NaiveDateTime) -> Vec<Run<'_>> {
    let mut out: Vec<Run<'_>> = Vec::new();
    for (time, version) in starts {
        if out.last().is_some_and(|r| r.version == version.as_str()) {
            continue;
        }
        if let Some(last) = out.last_mut() {
            last.to = *time;
        }
        out.push(Run {
            version: version.as_str(),
            from: *time,
            to: newest,
        });
    }
    out
}

fn finding(
    marker: &LogMarker,
    dir: &Path,
    first: NaiveDateTime,
    last: NaiveDateTime,
    lines: usize,
) -> Finding {
    Finding {
        signature: SigId(marker.id.clone()),
        entity: "log line on this machine".to_owned(),
        fields: vec![
            public("log folder", dir.display().to_string()),
            public("first logged (local time)", first.to_string()),
            public("last logged (local time)", last.to_string()),
            public("lines", lines.to_string()),
        ],
        evidence: Evidence::CodePresent,
        observations: Vec::new(),
        note: Some(format!(
            "{} (logged {} to {}).",
            marker.meaning,
            first.date(),
            last.date()
        )),
    }
}
