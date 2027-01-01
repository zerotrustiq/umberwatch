//! Every umberwatch start first removes any session CA a killed run left in a trust store.

use std::path::PathBuf;

use core_lib::{Platform, StoreResult};

use super::{ca_root, trust};
use crate::InterceptError;

/// One leftover CA folder and what its removal did.
#[derive(Debug)]
pub struct Recovered {
    pub dir: PathBuf,
    pub result: Result<Vec<StoreResult>, InterceptError>,
}

/// Remove every CA listed in a `pending-removal` marker under `~/.umberwatch/ca/`.
pub fn recover(platform: &dyn Platform) -> Result<Vec<Recovered>, InterceptError> {
    let root = ca_root(platform)?;
    let entries = match std::fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut out = Vec::new();
    for entry in entries {
        let dir = entry?.path();
        if dir.join(trust::MARKER).is_file() {
            let result = trust::remove_marked(platform, &dir);
            out.push(Recovered { dir, result });
        }
    }
    Ok(out)
}
