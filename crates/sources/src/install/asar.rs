//! asar archive header (Electron). Little-endian layout:
//! 0: u32 = 4, 4: u32 headerSize, 8: u32 = headerSize - 4, 12: i32 JSON length, 16: JSON.
//! File data starts at `8 + headerSize`. There is no magic number; the size checks are the format check.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde_json::Value;

#[derive(Debug, thiserror::Error)]
pub enum AsarError {
    #[error("read failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("not an asar archive: {0}")]
    Format(&'static str),
    #[error("header JSON is not valid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("entry {0} runs past the end of the archive")]
    PastEnd(String),
    #[error("entry {0} is unpacked, a link or a folder")]
    NotPacked(String),
}

/// The parsed header, with the raw JSON bytes kept for the integrity hash.
#[derive(Debug, Clone)]
pub struct Header {
    pub raw_json: Vec<u8>,
    pub tree: Value,
    /// Absolute offset where file data starts.
    pub data_start: u64,
    pub file_len: u64,
}

/// A packed file inside the archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub offset: u64,
    pub size: u64,
}

fn u32_at(b: &[u8; 16], at: usize) -> u32 {
    let mut w = [0u8; 4];
    if let Some(src) = b.get(at..at + 4) {
        w.copy_from_slice(src);
    }
    u32::from_le_bytes(w)
}

impl Header {
    pub fn read<R: Read + Seek>(file: &mut R) -> Result<Self, AsarError> {
        let file_len = file.seek(SeekFrom::End(0))?;
        let mut head = [0u8; 16];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut head)?;
        if u32_at(&head, 0) != 4 {
            return Err(AsarError::Format("size pickle length is not 4"));
        }
        let header_size = u64::from(u32_at(&head, 4));
        if 8 + header_size > file_len {
            return Err(AsarError::Format(
                "headerSize runs past the end of the file",
            ));
        }
        if u64::from(u32_at(&head, 8)) + 4 != header_size {
            return Err(AsarError::Format(
                "header pickle length does not match headerSize",
            ));
        }
        let json_len = i32::from_le_bytes(u32_at(&head, 12).to_le_bytes());
        let json_len =
            u64::try_from(json_len).map_err(|_| AsarError::Format("negative JSON length"))?;
        if json_len + 8 > header_size {
            return Err(AsarError::Format("JSON length exceeds headerSize"));
        }
        let cap = usize::try_from(json_len).map_err(|_| AsarError::Format("JSON too large"))?;
        let mut raw_json = vec![0u8; cap];
        file.read_exact(&mut raw_json)?;
        let tree = serde_json::from_slice(&raw_json)?;
        Ok(Self {
            raw_json,
            tree,
            data_start: 8 + header_size,
            file_len,
        })
    }

    /// Look up a packed file by its path components (`["package.json"]`).
    pub fn entry(&self, path: &[&str]) -> Result<Option<Entry>, AsarError> {
        let mut node = &self.tree;
        for part in path {
            match node.get("files").and_then(|f| f.get(*part)) {
                Some(next) => node = next,
                None => return Ok(None),
            }
        }
        let name = path.join("/");
        let offset = node
            .get("offset")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<u64>().ok());
        let size = node.get("size").and_then(Value::as_u64);
        let (Some(offset), Some(size)) = (offset, size) else {
            return Err(AsarError::NotPacked(name));
        };
        let end = self
            .data_start
            .checked_add(offset)
            .and_then(|s| s.checked_add(size));
        match end {
            Some(end) if end <= self.file_len => Ok(Some(Entry { offset, size })),
            _ => Err(AsarError::PastEnd(name)),
        }
    }

    /// Names of packed files whose range runs past the end of the archive. They are recorded, never read.
    pub fn past_end(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![(String::new(), &self.tree)];
        while let Some((prefix, node)) = stack.pop() {
            if let Some(files) = node.get("files").and_then(Value::as_object) {
                for (name, child) in files {
                    stack.push((format!("{prefix}/{name}"), child));
                }
                continue;
            }
            let offset = node
                .get("offset")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<u64>().ok());
            let size = node.get("size").and_then(Value::as_u64);
            if let (Some(offset), Some(size)) = (offset, size) {
                let end = self
                    .data_start
                    .checked_add(offset)
                    .and_then(|s| s.checked_add(size));
                if end.is_none_or(|e| e > self.file_len) {
                    out.push(prefix);
                }
            }
        }
        out.sort();
        out
    }

    /// Read a packed file, at most `max` bytes. A larger entry is an error.
    pub fn read_entry<R: Read + Seek>(
        &self,
        file: &mut R,
        entry: Entry,
        max: u64,
    ) -> Result<Vec<u8>, AsarError> {
        if entry.size > max {
            return Err(AsarError::Format("entry larger than the read limit"));
        }
        let len = usize::try_from(entry.size).map_err(|_| AsarError::Format("entry too large"))?;
        let mut buf = vec![0u8; len];
        let start = self
            .data_start
            .checked_add(entry.offset)
            .ok_or(AsarError::Format("entry offset overflows"))?;
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut buf)?;
        Ok(buf)
    }
}

/// Read one packed file from the archive at `archive`.
pub fn read_file(archive: &Path, path: &[&str], max: u64) -> Result<Option<Vec<u8>>, AsarError> {
    let mut file = File::open(archive)?;
    let header = Header::read(&mut file)?;
    match header.entry(path)? {
        Some(entry) => header.read_entry(&mut file, entry, max).map(Some),
        None => Ok(None),
    }
}

/// Deepest folder level searched below `resources` (Cursor keeps `app/node_modules.asar` one level down).
const MAX_DEPTH: usize = 4;

/// Every `.asar` file below `resources`, sorted. Symlinks and `.asar.unpacked` folders are skipped.
/// Folders that can't be read are returned as reasons.
pub fn list_archives(resources: &Path) -> (Vec<PathBuf>, Vec<String>) {
    let mut found = Vec::new();
    let mut skipped = Vec::new();
    let mut stack = vec![(resources.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                skipped.push(format!("{}: {e}", dir.display()));
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let is_asar = path.extension().is_some_and(|x| x == "asar");
            if kind.is_file() && is_asar {
                found.push(path);
            } else if kind.is_dir()
                && depth < MAX_DEPTH
                && !path.to_string_lossy().ends_with(".asar.unpacked")
            {
                stack.push((path, depth + 1));
            }
        }
    }
    found.sort();
    (found, skipped)
}
