//! Install source: every `.asar` under the app's resources folder, its header integrity and code strings.

pub mod asar;
pub mod changes;
pub mod codex;
pub mod entropy;
pub mod integrity;
pub mod trace;
pub mod walk;

#[cfg(test)]
mod changes_tests;
#[cfg(test)]
mod tests;

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use core_lib::matcher::count_strings;
use core_lib::signatures::{CodeString, Signatures, applies};
use core_lib::{Coverage, Evidence, Field, FieldKind, Finding, Redactable, SigId, SourceKind};

use crate::discover::{APPIMAGE_PACKED, Install};
use asar::{AsarError, Header};
use integrity::Table;

/// Bytes read per step of the code-string scan. `ion-dist.asar` is about 186 MB, so it is never loaded whole.
pub const CHUNK: usize = 1 << 20;

/// Start of the per-archive integrity note; the install diff reads the state back from it.
pub const INTEGRITY_NOTE: &str = "asar integrity, ";

/// Past-end entry names listed per archive.
const MAX_NAMES: usize = 5;

const CODE_NOTE: &str = "The string is in the app's packed code. This shows the code is present, not that it ran or sent anything.";

/// What one source check produced: findings, its Coverage and report notes.
#[derive(Debug, Clone)]
pub struct Check {
    pub findings: Vec<Finding>,
    pub coverage: Coverage,
    pub notes: Vec<String>,
}

pub fn public(name: &str, value: String) -> Field {
    Field {
        name: name.to_owned(),
        value: Redactable(value),
        kind: FieldKind::Public,
    }
}

pub fn check(install: &Install, version: Option<&str>, app: &str, sigs: &Signatures) -> Check {
    check_with(install, version, app, sigs, CHUNK)
}

/// `check` with the scan step size given, so tests can split a string across two steps.
pub fn check_with(
    install: &Install,
    version: Option<&str>,
    app: &str,
    sigs: &Signatures,
    chunk: usize,
) -> Check {
    let mut coverage = Coverage::empty(SourceKind::Install);
    let mut notes = Vec::new();
    let mut findings = Vec::new();
    if install.packed() {
        coverage.cannot_see.push(APPIMAGE_PACKED.to_owned());
        return Check {
            coverage,
            notes,
            findings,
        };
    }
    let resources = install.resources();
    let (archives, skipped) = asar::list_archives(&resources);
    coverage.cannot_see.extend(skipped);
    if archives.is_empty() {
        coverage.not_present.push(resources.clone());
    }
    let table = integrity::table(install);
    if let Table::Unsupported(reason) = &table {
        notes.push(format!("asar integrity: {reason}"));
    }
    let rules: Vec<&CodeString> = sigs
        .code_string
        .iter()
        .filter(|c| applies(&c.apps, app))
        .collect();
    let strings: Vec<String> = rules.iter().flat_map(|c| c.strings.clone()).collect();
    for archive in &archives {
        let rel = archive
            .strip_prefix(&resources)
            .unwrap_or(archive)
            .to_string_lossy()
            .replace('\\', "/");
        let (header, counts) = match scan(archive, &strings, chunk) {
            Ok(done) => done,
            Err(e) => {
                coverage.cannot_see.push(format!("{rel}: skipped, {e}"));
                continue;
            }
        };
        let past = header.past_end();
        if !past.is_empty() {
            // Entry names come from the file: escaped, and only the first few listed.
            let shown: Vec<String> = past
                .iter()
                .take(MAX_NAMES)
                .map(|n| n.escape_debug().to_string())
                .collect();
            coverage.cannot_see.push(format!(
                "{rel}: entries past the end of the archive, not read ({}): {}",
                past.len(),
                shown.join(", ")
            ));
        }
        if let Table::Shipped {
            entries,
            base,
            ignore_case,
        } = &table
        {
            let state = integrity::state(entries, base, *ignore_case, archive, &header.raw_json);
            notes.push(format!("{INTEGRITY_NOTE}{rel}: {}", state.text()));
        }
        let mut counts = counts.into_iter();
        for rule in &rules {
            let hits: Vec<(&String, u64)> = rule
                .strings
                .iter()
                .zip(counts.by_ref().take(rule.strings.len()))
                .collect();
            if hits.iter().any(|(_, n)| *n > 0) {
                findings.push(code_finding(rule, &rel, &hits, version));
            }
        }
    }
    Check {
        findings,
        coverage,
        notes,
    }
}

/// Parse the header, then count each string in the packed bytes after it.
fn scan(archive: &Path, strings: &[String], chunk: usize) -> Result<(Header, Vec<u64>), AsarError> {
    let mut file = File::open(archive)?;
    let header = Header::read(&mut file)?;
    file.seek(SeekFrom::Start(header.data_start))?;
    let packed = header.file_len.saturating_sub(header.data_start);
    let counts = count_strings(file.take(packed), strings, chunk)?;
    Ok((header, counts))
}

fn code_finding(
    rule: &CodeString,
    rel: &str,
    hits: &[(&String, u64)],
    version: Option<&str>,
) -> Finding {
    let mut fields = vec![public("archive", rel.to_owned())];
    fields.extend(
        hits.iter()
            .map(|(s, n)| public(&format!("hits of {s}"), n.to_string())),
    );
    fields.push(public(
        "app version",
        version.unwrap_or("unknown").to_owned(),
    ));
    Finding {
        signature: SigId(rule.id.clone()),
        entity: "code present".to_owned(),
        fields,
        evidence: Evidence::CodePresent,
        observations: Vec::new(),
        note: Some(CODE_NOTE.to_owned()),
    }
}
