//! Install snapshot and diff (FR-5): save this run's snapshot, compare it with the newest earlier one
//! and report new, changed and removed files as one CodePresent finding.

use std::path::Path;
use std::time::SystemTime;

use chrono::{DateTime, NaiveDateTime, Utc};
use core_lib::snapshot::{self, Diff, FileRecord, Previous, SCHEMA, Snapshot};
use core_lib::{Evidence, Finding, Platform, SigId};

use super::{Check, INTEGRITY_NOTE, entropy, public, walk};
use crate::discover::Install;

pub const SIG: &str = "install-change";
const STAMP: &str = "%Y%m%dT%H%M%SZ";
/// Files listed by name in the finding; the rest are counted (the snapshot file lists them all).
const LIST_MAX: usize = 50;
const NOTE: &str = "Files in the install folder differ from the previous snapshot. This is a fact about files on disk, not about what the app sent.";

/// Walk the install, save the snapshot under `base` and add the diff to the install check.
pub fn check(
    install: &Install,
    version: Option<&str>,
    app: &str,
    platform: &dyn Platform,
    base: &Path,
    into: &mut Check,
) {
    let now = DateTime::<Utc>::from(SystemTime::now())
        .format(STAMP)
        .to_string();
    check_at(install, version, app, platform, base, &now, into);
}

/// `check` with the snapshot time given, so tests can run several scans in one second.
pub fn check_at(
    install: &Install,
    version: Option<&str>,
    app: &str,
    platform: &dyn Platform,
    base: &Path,
    taken: &str,
    into: &mut Check,
) {
    // A packed AppImage has no files to walk; `install::check` already says why in the Coverage.
    if install.packed() {
        return;
    }
    let w = walk::walk(&install.root);
    into.coverage.cannot_see.extend(
        w.counts
            .iter()
            .map(|(r, n)| format!("install snapshot, {r}: {n}")),
    );
    let snap = Snapshot {
        schema: SCHEMA,
        app: app.to_owned(),
        version: version.unwrap_or("unknown").to_owned(),
        taken: taken.to_owned(),
        files: w.files,
    };
    let previous = snapshot::newest(base, app);
    if let Err(e) = snapshot::save(platform, base, &snap) {
        into.coverage
            .cannot_see
            .push(format!("install snapshot not saved: {e}"));
        return;
    }
    match previous {
        Previous::None => into
            .notes
            .push("Baseline saved, changes show from the next scan".to_owned()),
        Previous::Damaged(why) => into.notes.push(format!(
            "The previous install snapshot could not be read ({why}), so a new baseline was saved"
        )),
        Previous::Found(old) => {
            let d = snapshot::diff(&old, &snap);
            if d.is_empty() && old.version == snap.version {
                into.notes
                    .push(format!("Install: no changes since {}", day(&old.taken)));
            } else {
                let f = finding(&old, &snap, &d, &into.notes);
                into.findings.push(f);
            }
        }
    }
}

fn day(stamp: &str) -> String {
    NaiveDateTime::parse_from_str(stamp, STAMP)
        .map_or_else(|_| stamp.to_owned(), |t| t.date().to_string())
}

/// The asar integrity state from the install check's notes, for an `.asar` path.
fn integrity<'a>(path: &str, notes: &'a [String]) -> Option<&'a str> {
    if !path.ends_with(".asar") {
        return None;
    }
    notes.iter().find_map(|n| {
        let (rel, state) = n.strip_prefix(INTEGRITY_NOTE)?.split_once(": ")?;
        path.ends_with(rel).then_some(state)
    })
}

fn detail(f: &FileRecord, notes: &[String]) -> String {
    let mut parts = vec![format!("{} bytes", f.size)];
    if let Some(t) = &f.link {
        parts.push(format!("link to {t}"));
    }
    if let Some(n) = &f.note {
        parts.push(n.clone());
    }
    if f.entropy_hint {
        parts.push(entropy::LABEL.to_owned());
    }
    if let Some(s) = integrity(&f.path, notes) {
        parts.push(format!("asar integrity: {s}"));
    }
    parts.join(", ")
}

fn finding(old: &Snapshot, new: &Snapshot, d: &Diff, notes: &[String]) -> Finding {
    let mut fields = Vec::new();
    if old.version != new.version {
        fields.push(public(
            "upgrade",
            format!("{} to {}", old.version, new.version),
        ));
    }
    fields.push(public("compared with the snapshot of", day(&old.taken)));
    let groups = [
        ("new", &d.new),
        ("changed", &d.changed),
        ("removed", &d.removed),
    ];
    for (label, files) in groups {
        fields.push(public(&format!("{label} files"), files.len().to_string()));
    }
    let listed = groups
        .iter()
        .flat_map(|(label, files)| files.iter().map(move |f| (*label, *f)));
    for (label, f) in listed.clone().take(LIST_MAX) {
        fields.push(public(&format!("{label}: {}", f.path), detail(f, notes)));
    }
    let more = listed.count().saturating_sub(LIST_MAX);
    if more > 0 {
        fields.push(public(
            "not listed here",
            format!("{more} more files, all in the snapshot file"),
        ));
    }
    Finding {
        signature: SigId(SIG.to_owned()),
        entity: "install change".to_owned(),
        fields,
        evidence: Evidence::CodePresent,
        observations: Vec::new(),
        note: Some(NOTE.to_owned()),
    }
}
