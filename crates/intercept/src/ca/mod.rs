//! Session CA: create it, add it to the trust stores with consent, and always remove it.

use std::path::PathBuf;

use core_lib::{Platform, store};

use crate::InterceptError;

pub mod mint;
pub mod recover;
pub mod trust;

/// `~/.umberwatch/ca`: one folder per session.
pub fn ca_root(platform: &dyn Platform) -> Result<PathBuf, InterceptError> {
    Ok(store::base_dir(platform)?.join("ca"))
}

/// `~/.umberwatch/ca/<session>`, with `ca` itself owner-only like `runs/`.
pub fn session_dir(platform: &dyn Platform, session: &str) -> Result<PathBuf, InterceptError> {
    let root = ca_root(platform)?;
    std::fs::create_dir_all(&root)?;
    platform.make_private(&root)?;
    Ok(root.join(session))
}
