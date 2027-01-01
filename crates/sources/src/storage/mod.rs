//! Local Storage source: Chromium's `Local Storage/leveldb` in each data folder, read from an owner-only
//! copy for the `[[storage_key]]` keys. Only the time at the end of each value leaves this module: the
//! rest can hold an account ID. Read-only.

pub mod leveldb;
mod table;

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use core_lib::apps::AppEntry;
use core_lib::matcher::local_storage_key;
use core_lib::signatures::{Signatures, StorageKey, applies};
use core_lib::{Coverage, Evidence, Finding, Platform, SigId, SourceKind};

use crate::cache::blockfile::open::copy_matching;
use crate::cache::discover::data_dirs;
use crate::discover::Env;
use crate::install::{Check, public};
use leveldb::{Entry, read_log};

const COPIED: &str = "Local Storage is read from a copy taken while the app may be running, so the newest writes may be missing";
const NEWEST_ONLY: &str = "Local Storage keeps only the newest value of each key once its files are compacted, so earlier runs may leave no trace";
const BROWSER: &str =
    "the same site opened in a web browser keeps its own Local Storage, which is not checked";
const ZERO: &str = "0 (no time stored)";
const DELETED_ONLY: &str = "not kept (only the deletion of the value remains)";
/// Epoch milliseconds from 2001 to 2286 have 13 digits.
const MS_DIGITS: usize = 13;

/// The time at the end of a stored value; the rest of the value is never kept.
#[derive(Debug, Clone, Copy)]
enum Stored {
    At(DateTime<Utc>),
    /// The value ends in `0`.
    Zero,
    Unrecognised,
}

/// The newest write and the newest deletion of one key, by sequence number.
#[derive(Debug, Clone, Copy, Default)]
struct Newest {
    put: Option<(u64, Stored)>,
    deleted: Option<u64>,
}

impl Newest {
    fn add(&mut self, e: Entry<'_>) {
        if e.put {
            if self.put.is_none_or(|(seq, _)| e.sequence > seq) {
                self.put = Some((e.sequence, stored(e.value)));
            }
        } else if self.deleted.is_none_or(|seq| e.sequence > seq) {
            self.deleted = Some(e.sequence);
        }
    }
}

/// Every data folder's Local Storage, read for each `[[storage_key]]` that applies. None when none applies.
pub fn check(
    app: &AppEntry,
    os: &str,
    env: Env<'_>,
    sigs: &Signatures,
    platform: &dyn Platform,
) -> Option<Check> {
    let rules: Vec<&StorageKey> = sigs
        .storage_key
        .iter()
        .filter(|k| applies(&k.apps, &app.id))
        .collect();
    if rules.is_empty() {
        return None;
    }
    let mut check = Check {
        findings: Vec::new(),
        coverage: Coverage::empty(SourceKind::Footprints),
        notes: Vec::new(),
    };
    let (dirs, missing) = data_dirs(app, os, env);
    if dirs.is_empty() {
        check.coverage.not_present.extend(missing);
    }
    let mut read_any = false;
    for dir in &dirs {
        let db = dir.join("Local Storage").join("leveldb");
        if db.is_dir() {
            read_any = true;
            folder(&rules, &db, platform, &mut check);
        } else {
            check.coverage.not_present.push(db);
        }
    }
    if read_any {
        for line in [COPIED, NEWEST_ONLY, BROWSER] {
            check.coverage.cannot_see.push(line.to_owned());
        }
    }
    for rule in &rules {
        let found = check.findings.iter().any(|f| f.signature.0 == rule.id);
        if let (false, Some(note)) = (found, &rule.absent_note) {
            check
                .coverage
                .cannot_see
                .push(format!("{}: {note}", rule.id));
        }
    }
    Some(check)
}

fn is_db_file(name: &str) -> bool {
    [".log", ".ldb", ".sst"]
        .iter()
        .any(|ext| name.ends_with(ext))
}

/// One `Local Storage/leveldb` folder: copy it, read every log and table, keep the newest value per key.
fn folder(rules: &[&StorageKey], db: &Path, platform: &dyn Platform, check: &mut Check) {
    let coverage = &mut check.coverage;
    let copied = match copy_matching(db, platform, "umberwatch-storage-", is_db_file) {
        Ok(c) => c,
        Err(e) => {
            coverage
                .cannot_see
                .push(format!("{}: not copied, {e}", db.display()));
            return;
        }
    };
    coverage.cannot_see.extend(
        copied
            .skipped
            .iter()
            .map(|s| format!("{}: {s}", db.display())),
    );
    let files = match db_files(copied.dir.path()) {
        Ok(f) if f.is_empty() => {
            coverage
                .cannot_see
                .push(format!("{}: no leveldb files read", db.display()));
            return;
        }
        Ok(f) => f,
        Err(e) => {
            coverage.cannot_see.push(format!("{}: {e}", db.display()));
            return;
        }
    };
    let wanted: Vec<Vec<u8>> = rules
        .iter()
        .map(|r| local_storage_key(&r.origin, &r.key))
        .collect();
    let mut newest = vec![Newest::default(); rules.len()];
    for path in &files {
        let name = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) => {
                coverage
                    .cannot_see
                    .push(format!("{}: {name}: {e}", db.display()));
                continue;
            }
        };
        let mut visit = |e: Entry<'_>| {
            for (key, n) in wanted.iter().zip(newest.iter_mut()) {
                if e.key == key.as_slice() {
                    n.add(e);
                }
            }
        };
        if name.ends_with(".log") {
            let damaged = read_log(&data, &mut visit);
            if damaged > 0 {
                coverage.cannot_see.push(format!(
                    "{}: {name}: {damaged} damaged records skipped",
                    db.display()
                ));
            }
        } else if let Err(e) = table::read_table(&data, &mut visit) {
            coverage
                .cannot_see
                .push(format!("{}: {name}: skipped, {e}", db.display()));
        }
    }
    for (rule, n) in rules.iter().zip(&newest) {
        if n.put.is_some() || n.deleted.is_some() {
            check.findings.push(finding(rule, db, n));
        }
    }
}

/// The copied log and table files, sorted by name.
fn db_files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)?
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter(|e| e.file_name().to_str().is_some_and(is_db_file))
        .map(|e| e.path())
        .collect();
    files.sort();
    Ok(files)
}

/// The time at the end of a value: `<tag><anything> <epoch ms>[.<fraction>]`, tag 1 Latin-1, 0 UTF-16LE.
fn stored(value: &[u8]) -> Stored {
    let Some((tag, rest)) = value.split_first() else {
        return Stored::Unrecognised;
    };
    let text: String = match tag {
        1 => rest.iter().map(|&b| char::from(b)).collect(),
        0 if rest.len() % 2 == 0 => char::decode_utf16(
            rest.as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_le_bytes(*p)),
        )
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect(),
        _ => return Stored::Unrecognised,
    };
    let token = text.rsplit(' ').next().unwrap_or_default();
    let (ms, fraction) = token.split_once('.').unwrap_or((token, "0"));
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(ms) || !digits(fraction) {
        return Stored::Unrecognised;
    }
    if ms.bytes().all(|b| b == b'0') {
        return Stored::Zero;
    }
    ms.parse::<i64>()
        .ok()
        .filter(|_| ms.len() == MS_DIGITS)
        .and_then(DateTime::from_timestamp_millis)
        .map_or(Stored::Unrecognised, Stored::At)
}

fn finding(rule: &StorageKey, db: &Path, n: &Newest) -> Finding {
    let (time, deleted_after) = match n.put {
        Some((seq, stored)) => {
            let time = match stored {
                Stored::At(t) => t.to_rfc3339(),
                Stored::Zero => ZERO.to_owned(),
                Stored::Unrecognised => "not recognised".to_owned(),
            };
            (time, n.deleted.is_some_and(|d| d > seq))
        }
        None => (DELETED_ONLY.to_owned(), false),
    };
    let mut note = format!("{} ({}: {time}).", rule.meaning, rule.time_label);
    if deleted_after {
        note.push_str(" The value was deleted after this write.");
    }
    Finding {
        signature: SigId(rule.id.clone()),
        entity: "local storage value on this machine".to_owned(),
        fields: vec![
            public("folder", db.display().to_string()),
            public(&rule.time_label, time),
        ],
        evidence: Evidence::CodePresent,
        observations: Vec::new(),
        note: Some(note),
    }
}
