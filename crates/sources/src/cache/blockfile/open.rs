//! Copy the blockfile (or leveldb) files to an owner-only temp folder before opening them (CLAUDE.md "Read-only").
//! `File::open` plus `io::copy`, not `fs::copy`: Rust's default Windows share mode (read, write and
//! delete) matches Chromium's, so the copy works while the app runs. No admin, no VSS.

use std::fs::File;
use std::path::Path;

use core_lib::{CoreError, Platform};

/// Windows `ERROR_SHARING_VIOLATION`.
const SHARING_VIOLATION: i32 = 32;

/// The copy is deleted when this is dropped, at the end of the scan.
pub struct Copied {
    pub dir: tempfile::TempDir,
    /// Files not copied, with the reason.
    pub skipped: Vec<String>,
}

fn cache_file(name: &str) -> bool {
    name == "index" || name.starts_with("data_") || name.starts_with("f_")
}

fn copy_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    let mut from = File::open(src)?;
    let mut to = File::create(dst)?;
    std::io::copy(&mut from, &mut to).map(drop)
}

pub fn copy(src: &Path, platform: &dyn Platform) -> Result<Copied, CoreError> {
    copy_matching(src, platform, "umberwatch-cache-", cache_file)
}

/// Copy the regular files in `src` whose name passes `keep` into a new owner-only temp folder.
pub fn copy_matching(
    src: &Path,
    platform: &dyn Platform,
    prefix: &str,
    keep: fn(&str) -> bool,
) -> Result<Copied, CoreError> {
    let dir = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir()
        .map_err(|e| CoreError::io(std::env::temp_dir(), e))?;
    platform.make_private(dir.path())?;
    let mut skipped = Vec::new();
    let entries = std::fs::read_dir(src).map_err(|e| CoreError::io(src, e))?;
    for e in entries.filter_map(Result::ok) {
        let name = e.file_name().to_string_lossy().into_owned();
        if !keep(&name) || !e.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        if let Err(err) = copy_file(&e.path(), &dir.path().join(&name)) {
            let why = if err.raw_os_error() == Some(SHARING_VIOLATION) {
                "locked by another process (sharing violation)".to_owned()
            } else {
                err.to_string()
            };
            skipped.push(format!("{name}: not copied, {why}"));
        }
    }
    Ok(Copied { dir, skipped })
}
