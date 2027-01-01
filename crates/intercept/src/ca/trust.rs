//! Install and remove the session CA. A `pending-removal` marker is written before any store is
//! changed. Once every store that took the CA has dropped it again, the session's CA folder (key,
//! certificate, marker) is deleted.

use std::io::Read;
use std::path::{Path, PathBuf};

use core_lib::{CaCert, Platform, StoreResult, TrustScope, store};
use serde::{Deserialize, Serialize};

use crate::InterceptError;

pub const MARKER: &str = "pending-removal";
/// A marker is a few hundred bytes; anything larger is not ours.
const MAX_MARKER: u64 = 64 * 1024;

#[derive(Debug, Serialize, Deserialize)]
struct Marker {
    pem: PathBuf,
    name: String,
    sha1: String,
    serial: String,
    /// Stores that reported the CA added. `None` until install finished: then every store counts.
    trusted: Option<Vec<String>>,
}

impl Marker {
    fn new(ca: &CaCert) -> Self {
        Self {
            pem: ca.pem.clone(),
            name: ca.name.clone(),
            sha1: ca.sha1.clone(),
            serial: ca.serial.clone(),
            trusted: None,
        }
    }

    fn ca(&self) -> CaCert {
        CaCert {
            pem: self.pem.clone(),
            name: self.name.clone(),
            sha1: self.sha1.clone(),
            serial: self.serial.clone(),
        }
    }
}

fn marker_path(ca: &CaCert) -> PathBuf {
    ca.pem
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(MARKER)
}

fn write_marker(platform: &dyn Platform, path: &Path, m: &Marker) -> Result<(), InterceptError> {
    let json = serde_json::to_vec(m).map_err(std::io::Error::other)?;
    Ok(store::write_atomic(platform, path, &json)?)
}

/// Write the marker, add the CA to every store, then note in the marker which stores took it.
/// Fails when a store `scope` needs did not take it; the marker stays for the removal.
pub fn install(
    platform: &dyn Platform,
    ca: &CaCert,
    scope: TrustScope,
) -> Result<Vec<StoreResult>, InterceptError> {
    let path = marker_path(ca);
    let mut marker = Marker::new(ca);
    write_marker(platform, &path, &marker)?;
    let results = platform.trust_ca(ca);
    marker.trusted = Some(
        results
            .iter()
            .filter(|r| r.result.is_ok())
            .map(|r| r.store.to_owned())
            .collect(),
    );
    write_marker(platform, &path, &marker)?;
    let missing = results.iter().find_map(|r| match &r.result {
        Err(reason) if platform.store_needed(r.store, scope) => {
            Some(format!("{}: {reason}", r.store))
        }
        _ => None,
    });
    match missing {
        Some(reason) => Err(InterceptError::Trust(reason)),
        None => Ok(results),
    }
}

/// At the end of a session: remove the CA from the stores once install started (`trusted`); else no
/// store ever saw it, so only its folder is deleted.
pub fn end(platform: &dyn Platform, ca: Option<&CaCert>, trusted: bool) -> Vec<StoreResult> {
    match ca {
        Some(ca) if trusted => remove(platform, ca),
        Some(ca) => delete_folder(&marker_path(ca)).into_iter().collect(),
        None => Vec::new(),
    }
}

/// Remove the CA from every store. Its folder goes once each store that took the CA reports it removed.
pub fn remove(platform: &dyn Platform, ca: &CaCert) -> Vec<StoreResult> {
    let path = marker_path(ca);
    // An unreadable marker counts every store, so the marker stays until each one is clean.
    let trusted = read_marker(&path).ok().and_then(|m| m.trusted);
    finish(platform, ca, &path, trusted.as_deref())
}

fn finish(
    platform: &dyn Platform,
    ca: &CaCert,
    marker: &Path,
    trusted: Option<&[String]>,
) -> Vec<StoreResult> {
    let mut results = platform.untrust_ca(ca);
    let took = |store: &str| trusted.is_none_or(|t| t.iter().any(|s| s == store));
    // A store that never took the CA has nothing to remove, whatever its tool said.
    results.retain(|r| took(r.store));
    if results.iter().all(|r| r.result.is_ok()) {
        results.extend(delete_folder(marker));
    }
    results
}

/// Delete the CA folder that holds `marker`: key, certificate and marker together. Only a named
/// folder, never `.`; one already gone counts as deleted.
fn delete_folder(marker: &Path) -> Option<StoreResult> {
    let dir = marker.parent().filter(|d| d.file_name().is_some())?;
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Some(StoreResult {
            store: "session CA folder",
            result: Err(format!("{}: {e}", dir.display())),
        }),
        _ => None,
    }
}

/// Read a marker left in `dir` and remove its CA from every store it went into.
pub fn remove_marked(
    platform: &dyn Platform,
    dir: &Path,
) -> Result<Vec<StoreResult>, InterceptError> {
    let path = dir.join(MARKER);
    let marker = read_marker(&path)?;
    Ok(finish(
        platform,
        &marker.ca(),
        &path,
        marker.trusted.as_deref(),
    ))
}

fn read_marker(path: &Path) -> Result<Marker, InterceptError> {
    let bad = |reason: String| InterceptError::Marker(path.display().to_string(), reason);
    let mut text = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_MARKER + 1)
        .read_to_end(&mut text)?;
    if text.len() as u64 > MAX_MARKER {
        return Err(bad("larger than 64 KiB".to_owned()));
    }
    serde_json::from_slice(&text).map_err(|e| bad(e.to_string()))
}
