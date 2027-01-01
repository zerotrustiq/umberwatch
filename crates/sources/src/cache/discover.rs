//! Find an app's cache folders and tell the backend from folder contents, not the OS.

use std::path::{Path, PathBuf};

use core_lib::apps::{AppEntry, expand};

use crate::discover::Env;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Simple,
    Blockfile,
    /// `sqldb*`: recorded as an unsupported backend.
    Sql,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheDir {
    pub path: PathBuf,
    pub backend: Backend,
}

/// `<16 hex>_<suffix>`: `_0` holds streams 0 and 1, `_1` stream 2, `_s` sparse data.
pub fn entry_suffix(name: &str) -> Option<&str> {
    let (hash, suffix) = name.split_at_checked(16)?;
    let suffix = suffix.strip_prefix('_')?;
    hash.bytes()
        .all(|b| b.is_ascii_hexdigit())
        .then_some(suffix)
}

fn names(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

pub fn backend(dir: &Path) -> Option<Backend> {
    let names = names(dir);
    let has = |f: &dyn Fn(&str) -> bool| names.iter().any(|n| f(n));
    if has(&|n| n == "index") && has(&|n| n.starts_with("data_")) {
        Some(Backend::Blockfile)
    } else if has(&|n| n == "index-dir" || entry_suffix(n) == Some("0")) {
        Some(Backend::Simple)
    } else if has(&|n| n.starts_with("sqldb")) {
        Some(Backend::Sql)
    } else {
        None
    }
}

/// The app's profile folders that exist, and the candidates that were checked and missing.
pub fn data_dirs(app: &AppEntry, os: &str, env: Env<'_>) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let (mut found, mut missing) = (Vec::new(), Vec::new());
    for c in app.data.iter().filter(|c| c.os == os) {
        match expand(&c.path, env) {
            Some(p) if p.is_dir() => found.push(p),
            Some(p) => missing.push(p),
            None => {}
        }
    }
    (found, missing)
}

/// `Cache/Cache_Data`, `Cache` and `Partitions/*/Cache/Cache_Data` under a profile folder.
pub fn cache_dirs(profile: &Path) -> Vec<CacheDir> {
    let cache = profile.join("Cache");
    let mut candidates = vec![cache.join("Cache_Data"), cache];
    let partitions = profile.join("Partitions");
    let mut parts = names(&partitions);
    parts.sort();
    candidates.extend(
        parts
            .iter()
            .map(|p| partitions.join(p).join("Cache").join("Cache_Data")),
    );
    candidates
        .into_iter()
        .filter_map(|path| backend(&path).map(|backend| CacheDir { path, backend }))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backends_from_folder_contents() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path();
        let simple = p.join("Cache/Cache_Data");
        let block = p.join("Partitions/a/Cache/Cache_Data");
        let sql = p.join("Partitions/b/Cache/Cache_Data");
        for d in [&simple, &block, &sql] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(simple.join("0123456789abcdef_0"), b"").unwrap();
        std::fs::write(block.join("index"), b"").unwrap();
        std::fs::write(block.join("data_0"), b"").unwrap();
        std::fs::write(sql.join("sqldb0"), b"").unwrap();
        let found: Vec<Backend> = cache_dirs(p).into_iter().map(|c| c.backend).collect();
        assert_eq!(found, [Backend::Simple, Backend::Blockfile, Backend::Sql]);
        assert_eq!(entry_suffix("0123456789abcdef_s"), Some("s"));
        assert_eq!(entry_suffix("todelete_0123456789abcdef_0"), None);
    }
}
