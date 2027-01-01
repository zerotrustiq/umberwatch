//! Chromium blockfile cache (Windows): walk the index hash table and every `next` chain, read each
//! EntryStore and hand stream 0 to the shared HttpResponseInfo decoder.

pub mod addr;
pub mod block_file;
pub mod entry;
pub mod index;
pub mod open;

#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use core_lib::{AppId, Platform, RawRef};

use crate::cache::{CacheRead, MAX_ENTRY_FILE, decode_stream0};
use addr::{Addr, initialized};
use block_file::{BlockError, BlockFile, read_external};
use entry::{CHILD_ENTRY, EntryStore, State};

/// Default blockfile limit on Windows, about 320 MiB (tech spec §5.2). An estimate.
const BLOCKFILE_LIMIT: u64 = 320 << 20;
const RANKINGS_KIND: u32 = 1;
const ENTRY_KIND: u32 = 2;

/// Open block files of the temp copy, by file number; a failed open is kept with its reason.
struct Files {
    dir: PathBuf,
    open: HashMap<u32, Result<BlockFile, String>>,
    hashes: HashMap<String, Result<[u8; 32], String>>,
}

impl Files {
    fn read(&mut self, raw: u32, kind: u32) -> Result<(u64, Vec<u8>), String> {
        let Addr::Block { file, kind: k, .. } = Addr::decode(raw).map_err(|e| e.to_string())?
        else {
            return Err("an external file where blocks were expected".to_owned());
        };
        if k != kind {
            return Err(format!(
                "address of block type {k} where type {kind} was expected"
            ));
        }
        let dir = &self.dir;
        let slot = self.open.entry(file).or_insert_with(|| {
            let path = dir.join(format!("data_{file}"));
            if !path.is_file() {
                return Err(format!("data_{file} missing"));
            }
            BlockFile::open(&path, file, kind).map_err(|e| format!("data_{file}: {e}"))
        });
        match slot {
            Ok(f) => f.read(raw).map_err(|e| e.to_string()),
            Err(why) => Err(why.clone()),
        }
    }

    /// Exactly `size` bytes at a block or `f_` address.
    fn stream(&mut self, raw: u32, size: usize) -> Result<Vec<u8>, String> {
        let bytes = match Addr::decode(raw).map_err(|e| e.to_string())? {
            Addr::External { .. } if size as u64 > MAX_ENTRY_FILE => {
                return Err("stream over 64 MiB, not read".to_owned());
            }
            a @ Addr::External { .. } => read_external(&self.dir.join(a.file_name()), size as u64)
                .map_err(|e| e.to_string())?,
            Addr::Block { kind, .. } => self.read(raw, kind)?.1,
        };
        bytes
            .get(..size)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| BlockError::Short.to_string())
    }

    /// SHA-256 of a copied file, once per file; the error text when it could not be hashed.
    fn sha256(&mut self, name: &str) -> Result<[u8; 32], String> {
        let path = self.dir.join(name);
        self.hashes
            .entry(name.to_owned())
            .or_insert_with(|| core_lib::store::sha256_file(&path).map_err(|e| e.to_string()))
            .clone()
    }
}

/// Read one blockfile folder into `out`, from an owner-only temp copy deleted at the end.
pub fn read(dir: &Path, app: &AppId, platform: &dyn Platform, out: &mut CacheRead) {
    let copied = match open::copy(dir, platform) {
        Ok(c) => c,
        Err(e) => {
            out.coverage
                .cannot_see
                .push(format!("{}: not copied, {e}", dir.display()));
            return;
        }
    };
    out.coverage
        .cannot_see
        .extend(copied.skipped.iter().cloned());
    let index = match std::fs::read(copied.dir.path().join("index")) {
        Ok(b) => index::parse(&b).map_err(|e| e.to_string()),
        Err(e) => Err(format!("index not read, {e}")),
    };
    let index = match index {
        Ok(i) => i,
        Err(why) => {
            out.coverage
                .cannot_see
                .push(format!("{}: skipped, {why}", dir.display()));
            return;
        }
    };
    out.coverage.cannot_see.push(
        "read from a copy taken while the app may be running; entries may be inconsistent"
            .to_owned(),
    );
    if index.crash {
        out.coverage
            .cannot_see
            .push("the index was not closed cleanly (app running or crashed)".to_owned());
    }
    let used = out.coverage.size_vs_limit.map_or(0, |(u, _)| u);
    let bytes = u64::try_from(index.num_bytes).unwrap_or_default();
    out.coverage.size_vs_limit = Some((used.saturating_add(bytes), BLOCKFILE_LIMIT));
    let mut files = Files {
        dir: copied.dir.path().to_path_buf(),
        open: HashMap::new(),
        hashes: HashMap::new(),
    };
    let mut visited = HashSet::new();
    let mut found = 0usize;
    for &bucket in &index.table {
        let mut at = bucket;
        while initialized(at) {
            if !visited.insert(at) {
                out.count("entry chains with a cycle, stopped");
                break;
            }
            let (offset, blocks) = match files.read(at, ENTRY_KIND) {
                Ok(r) => r,
                Err(why) => {
                    out.count(format!("entries skipped, {why}"));
                    break;
                }
            };
            let e = match entry::parse(&blocks) {
                Ok(e) => e,
                Err(why) => {
                    out.count(format!("entries skipped, {why}"));
                    break;
                }
            };
            found += 1;
            let name = Addr::decode(at).map(|a| a.file_name()).unwrap_or_default();
            let sha256 = files.sha256(&name).unwrap_or_else(|why| {
                out.count(format!("entries whose file could not be hashed, {why}"));
                [0; 32]
            });
            let raw = RawRef {
                path: dir.join(&name),
                offset,
                sha256,
            };
            add_entry(&mut files, &e, app, raw, out);
            at = e.next;
        }
    }
    out.coverage.cannot_see.push(format!(
        "{}: {found} entries read, the index counts {}",
        dir.display(),
        index.num_entries
    ));
}

fn add_entry(files: &mut Files, e: &EntryStore, app: &AppId, raw: RawRef, out: &mut CacheRead) {
    let key = if initialized(e.long_key) {
        match files.stream(e.long_key, e.key_len) {
            Ok(k) => k,
            Err(why) => {
                out.count(format!("entries skipped, long key: {why}"));
                return;
            }
        }
    } else {
        e.inline_key.clone()
    };
    if e.flags & CHILD_ENTRY != 0 || key.starts_with(b"Range_") {
        out.count("sparse child entries skipped");
        return;
    }
    match e.state {
        State::Normal => {}
        State::Evicted => out.count("evicted entries, kept"),
        State::Doomed => out.count("doomed entries, kept"),
        State::Other(n) => out.count(format!("entries in unknown state {n}, kept")),
    }
    let info = match files.stream(e.data_addr[0], e.data_size[0]) {
        Ok(s0) => decode_stream0(out, &s0),
        Err(why) => {
            out.count(format!("response info not read, {why}"));
            None
        }
    };
    let used = files
        .read(e.rankings_node, RANKINGS_KIND)
        .ok()
        .and_then(|(_, node)| entry::last_used(&node));
    out.add(app, &key, info.as_ref(), used.or(e.creation_time), raw);
}
