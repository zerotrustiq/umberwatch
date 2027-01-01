//! `~/.umberwatch/system/pending-removal.toml`: written before the redirect rules are loaded, updated
//! with the pf token, deleted only once the helper reports the rules removed. Every start removes
//! what a leftover marker lists. The session CA keeps its own Phase 6 marker and recovery.

use std::io::Read;
use std::path::{Path, PathBuf};

use core_lib::{Platform, store};
use serde::{Deserialize, Serialize};

use crate::InterceptError;

pub const FILE: &str = "pending-removal.toml";
/// A marker is a few lines; anything larger is not ours.
const MAX_MARKER: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Marker {
    /// What was loaded, in words: `nft table inet umberwatch` or `pf anchor com.apple/umberwatch`.
    pub redirect: String,
    /// The group the rules exclude.
    pub gid: u32,
    /// macOS: the `pfctl -E` token that `pfctl -X` releases.
    pub token: Option<String>,
}

/// `~/.umberwatch/system/pending-removal.toml`.
pub fn path(platform: &dyn Platform) -> Result<PathBuf, InterceptError> {
    Ok(store::base_dir(platform)?.join("system").join(FILE))
}

pub fn write(platform: &dyn Platform, path: &Path, m: &Marker) -> Result<(), InterceptError> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        platform.make_private(dir)?;
    }
    let text = toml::to_string(m).map_err(std::io::Error::other)?;
    Ok(store::write_atomic(platform, path, text.as_bytes())?)
}

/// `Ok(None)` when there is no marker.
pub fn read(path: &Path) -> Result<Option<Marker>, InterceptError> {
    let bad = |reason: String| InterceptError::Marker(path.display().to_string(), reason);
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut text = String::new();
    file.take(MAX_MARKER + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_MARKER {
        return Err(bad("larger than 64 KiB".to_owned()));
    }
    toml::from_str(&text)
        .map(Some)
        .map_err(|e| bad(e.to_string()))
}

pub fn remove(path: &Path) -> Result<(), InterceptError> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("system").join(FILE);
        let platform = core_lib::platform::current();
        assert_eq!(read(&path).unwrap(), None);
        let m = Marker {
            redirect: "pf anchor com.apple/umberwatch".to_owned(),
            gid: 46001,
            token: Some("9351728420562781235".to_owned()),
        };
        write(&platform, &path, &m).unwrap();
        assert_eq!(read(&path).unwrap(), Some(m));
        remove(&path).unwrap();
        assert_eq!(read(&path).unwrap(), None);
    }

    #[test]
    fn oversized_or_malformed_marker_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        std::fs::write(&path, vec![b'#'; 64 * 1024 + 1]).unwrap();
        assert!(matches!(
            read(&path),
            Err(InterceptError::Marker(_, reason)) if reason.contains("64 KiB")
        ));
        std::fs::write(&path, "redirect = 1\n").unwrap();
        assert!(matches!(read(&path), Err(InterceptError::Marker(..))));
    }
}
