//! Chromium Simple cache (macOS and Linux): entries, index and stream 0, into RequestStored
//! Observations through the shared `CacheRead`.

pub mod entry;
pub mod index;

use std::collections::HashMap;
use std::path::Path;

use chrono::{DateTime, Utc};
use core_lib::{AppId, RawRef};
use sha2::{Digest, Sha256};

use crate::cache::{CacheRead, MAX_ENTRY_FILE, decode_stream0, discover};
use entry::EntryError;

#[cfg(test)]
mod tests;

/// Default Simple cache limit on macOS and Linux, about 1.25 GiB (tech spec §5.2). An estimate.
const SIMPLE_LIMIT: u64 = 1_342_177_280;

fn mtime(path: &Path) -> Option<DateTime<Utc>> {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .map(DateTime::from)
}

/// Read one Simple cache folder into `out`. Files are only read, never opened for writing.
pub fn read(dir: &Path, app: &AppId, out: &mut CacheRead) {
    let index = index_dates(dir, out);
    let Ok(rd) = std::fs::read_dir(dir) else {
        out.coverage.not_present.push(dir.to_path_buf());
        return;
    };
    let mut names: Vec<String> = rd
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in names {
        if name.starts_with("todelete_") {
            out.count("todelete_ files skipped");
            continue;
        }
        match discover::entry_suffix(&name) {
            Some("0") => {}
            Some("1") => {
                out.count("_1 files (stream 2) skipped");
                continue;
            }
            Some("s") => {
                out.count("_s files (sparse) skipped");
                continue;
            }
            _ => continue,
        }
        let hash = name.get(..16).and_then(|h| u64::from_str_radix(h, 16).ok());
        let path = dir.join(&name);
        match std::fs::metadata(&path) {
            Ok(m) if m.len() > MAX_ENTRY_FILE => {
                out.count("entries over 64 MiB, not read");
                continue;
            }
            Ok(_) => {}
            Err(_) => {
                out.count("entries unreadable");
                continue;
            }
        }
        let Ok(bytes) = std::fs::read(&path) else {
            out.count("entries unreadable");
            continue;
        };
        let e = match entry::parse(&bytes) {
            Ok(e) => e,
            Err(EntryError::InProgress) => {
                out.count("entries in progress, skipped");
                continue;
            }
            Err(e) => {
                out.count(format!("entries skipped, {e}"));
                continue;
            }
        };
        let info = decode_stream0(out, e.stream0);
        let time = hash
            .and_then(|h| index.get(&h).copied())
            .or_else(|| info.as_ref().and_then(|i| i.response_time))
            .or_else(|| mtime(&path));
        let raw = RawRef {
            path: path.clone(),
            offset: e.key_offset as u64,
            sha256: Sha256::digest(&bytes).into(),
        };
        out.add(app, e.key, info.as_ref(), time, raw);
    }
}

/// Last-used dates from `index-dir/the-real-index`, or an empty map with the reason in Coverage.
fn index_dates(dir: &Path, out: &mut CacheRead) -> HashMap<u64, DateTime<Utc>> {
    let path = dir.join("index-dir").join("the-real-index");
    let bytes = match std::fs::metadata(&path) {
        Ok(m) if m.len() <= MAX_ENTRY_FILE => std::fs::read(&path).ok(),
        Ok(_) => None,
        Err(_) => {
            out.count("folders with no index (dates from stream 0, then file time)");
            return HashMap::new();
        }
    };
    let Some(bytes) = bytes else {
        out.count("index unreadable (dates from stream 0, then file time)");
        return HashMap::new();
    };
    match index::parse(&bytes) {
        Ok(i) => {
            let used = out.coverage.size_vs_limit.map_or(0, |(u, _)| u);
            out.coverage.size_vs_limit = Some((used.saturating_add(i.cache_size), SIMPLE_LIMIT));
            let undated = usize::try_from(i.entry_count)
                .unwrap_or(usize::MAX)
                .saturating_sub(i.last_used.len());
            if undated > 0 {
                out.count_n("index records without a usable date", undated);
            }
            i.last_used
        }
        Err(e) => {
            out.count(format!("index ignored, {e}"));
            HashMap::new()
        }
    }
}
