//! Walk an install folder: per file SHA-256 (streamed), size, mtime and the entropy hint. Symbolic
//! links are recorded, never followed. Nothing is written into the folder.

use std::collections::BTreeMap;
use std::fs::{File, Metadata};
use std::io::Read;
use std::path::Path;

use chrono::{DateTime, SecondsFormat, Utc};
use core_lib::snapshot::FileRecord;
use sha2::{Digest, Sha256};

use super::entropy;

pub const MAX_DEPTH: usize = 64;
/// Files above this get size and mtime only.
pub const MAX_HASH: u64 = 1 << 30;
const HEAD: usize = 16;
const CHUNK: usize = 1 << 20;

#[derive(Debug, Default)]
pub struct Walk {
    pub files: Vec<FileRecord>,
    /// Reasons with counts, for Coverage.
    pub counts: BTreeMap<String, usize>,
}

impl Walk {
    fn count(&mut self, reason: &str) {
        *self.counts.entry(reason.to_owned()).or_default() += 1;
    }
}

pub fn walk(root: &Path) -> Walk {
    let mut out = Walk::default();
    visit(root, root, 0, &mut out);
    out.files.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

fn rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn visit(root: &Path, dir: &Path, depth: usize, out: &mut Walk) {
    if depth > MAX_DEPTH {
        out.count("folders past the depth limit, not listed");
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        out.count("folders unreadable");
        return;
    };
    for e in rd.filter_map(Result::ok) {
        let path = e.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            out.count("files unreadable");
            continue;
        };
        if meta.is_dir() {
            visit(root, &path, depth + 1, out);
            continue;
        }
        let mut rec = FileRecord {
            path: rel(root, &path),
            size: meta.len(),
            mtime: mtime(&meta),
            sha256: None,
            link: None,
            entropy_hint: false,
            note: None,
        };
        if meta.file_type().is_symlink() {
            rec.link = std::fs::read_link(&path)
                .ok()
                .map(|t| t.to_string_lossy().into_owned());
            out.count("symbolic links, recorded and not followed");
        } else if meta.len() > MAX_HASH {
            rec.note = Some("not hashed: over limit".to_owned());
            out.count("files over 1 GiB, not hashed");
        } else {
            match hash(&path) {
                Ok((sha, head, hist)) => {
                    rec.sha256 = Some(sha);
                    rec.entropy_hint = entropy::hint(meta.len(), &head, &hist);
                }
                Err(e) => {
                    rec.note = Some(format!("not hashed: {e}"));
                    out.count("files unreadable");
                }
            }
        }
        out.files.push(rec);
    }
}

fn mtime(meta: &Metadata) -> Option<String> {
    let t: DateTime<Utc> = meta.modified().ok()?.into();
    Some(t.to_rfc3339_opts(SecondsFormat::Secs, true))
}

/// SHA-256 hex, the first bytes (for the magic check) and the byte histogram, in one streamed pass.
fn hash(path: &Path) -> std::io::Result<(String, Vec<u8>, [u64; 256])> {
    let mut file = File::open(path)?;
    let mut sha = Sha256::new();
    let mut hist = [0u64; 256];
    let mut head = Vec::with_capacity(HEAD);
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = file.read(&mut buf)?;
        let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
            break;
        };
        sha.update(chunk);
        if head.len() < HEAD {
            head.extend(chunk.iter().take(HEAD - head.len()));
        }
        for &b in chunk {
            if let Some(slot) = hist.get_mut(usize::from(b)) {
                *slot += 1;
            }
        }
    }
    Ok((core_lib::store::hex(&sha.finalize()), head, hist))
}
