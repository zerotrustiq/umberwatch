//! Install snapshots: `~/.umberwatch/snapshots/<app>/<version>-<time>.json`, written through the
//! shared atomic writer, and the diff against the newest earlier snapshot.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{CoreError, Platform, store};

/// Schema 2 added `hosts`. Schema 1 snapshots are still read, with no host list.
pub const SCHEMA: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRecord {
    /// Relative to the install folder, `/` separators.
    pub path: String,
    pub size: u64,
    /// RFC 3339, when the OS reports it.
    pub mtime: Option<String>,
    /// Lowercase hex. None for links and files over the size limit.
    pub sha256: Option<String>,
    /// Set for symbolic links, which are recorded and never followed.
    pub link: Option<String>,
    pub entropy_hint: bool,
    /// Why the file was not hashed, when it was not.
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema: u32,
    pub app: String,
    pub version: String,
    /// `%Y%m%dT%H%M%SZ`, also the end of the file name.
    pub taken: String,
    pub files: Vec<FileRecord>,
    /// Hosts from `https://` addresses in the app's asar archives, sorted. None when the list was not
    /// complete, and in schema 1 snapshots, which had no list.
    #[serde(default)]
    pub hosts: Option<Vec<String>>,
}

#[derive(Debug)]
pub enum Previous {
    None,
    /// The newest snapshot could not be read; the reason.
    Damaged(String),
    Found(Box<Snapshot>),
}

#[derive(Debug, Default)]
pub struct Diff<'a> {
    pub new: Vec<&'a FileRecord>,
    pub changed: Vec<&'a FileRecord>,
    pub removed: Vec<&'a FileRecord>,
}

/// Hosts in the new list and not the old one, and the reverse, both sorted.
#[derive(Debug, Default)]
pub struct HostDiff<'a> {
    pub added: Vec<&'a str>,
    pub removed: Vec<&'a str>,
}

impl Diff<'_> {
    pub fn is_empty(&self) -> bool {
        self.new.is_empty() && self.changed.is_empty() && self.removed.is_empty()
    }
}

pub fn app_dir(base: &Path, app: &str) -> PathBuf {
    base.join("snapshots").join(app)
}

/// The version text used in a file name: anything but letters, digits, `.` and `_` becomes `_`.
fn file_safe(version: &str) -> String {
    version
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn save(platform: &dyn Platform, base: &Path, snap: &Snapshot) -> Result<PathBuf, CoreError> {
    let dir = app_dir(base, &snap.app);
    for d in [base.to_path_buf(), base.join("snapshots"), dir.clone()] {
        std::fs::create_dir_all(&d).map_err(|e| CoreError::io(&d, e))?;
        platform.make_private(&d)?;
    }
    let path = dir.join(format!("{}-{}.json", file_safe(&snap.version), snap.taken));
    let text = serde_json::to_vec_pretty(snap)
        .map_err(|e| CoreError::io(&path, std::io::Error::other(e)))?;
    store::write_atomic(platform, &path, &text)?;
    Ok(path)
}

/// The newest snapshot by the time at the end of its file name.
pub fn newest(base: &Path, app: &str) -> Previous {
    let Ok(rd) = std::fs::read_dir(app_dir(base, app)) else {
        return Previous::None;
    };
    let newest = rd
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .filter_map(|p| {
            let stamp = p.file_stem()?.to_str()?.rsplit('-').next()?.to_owned();
            Some((stamp, p))
        })
        .max();
    let Some((_, path)) = newest else {
        return Previous::None;
    };
    let parsed = std::fs::read(&path)
        .map_err(|e| e.to_string())
        .and_then(|b| serde_json::from_slice::<Snapshot>(&b).map_err(|e| e.to_string()));
    match parsed {
        Ok(s) if (1..=SCHEMA).contains(&s.schema) && s.app == app => Previous::Found(Box::new(s)),
        Ok(s) => Previous::Damaged(format!("unknown schema {} or another app", s.schema)),
        Err(e) => Previous::Damaged(e),
    }
}

/// New, changed and removed files on path plus SHA-256 (link target and size when not hashed).
pub fn diff<'a>(old: &'a Snapshot, new: &'a Snapshot) -> Diff<'a> {
    let before: BTreeMap<&str, &FileRecord> =
        old.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let after: BTreeMap<&str, &FileRecord> =
        new.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let same = |a: &FileRecord, b: &FileRecord| {
        a.sha256 == b.sha256 && a.link == b.link && (a.sha256.is_some() || a.size == b.size)
    };
    let mut d = Diff::default();
    for (path, f) in &after {
        match before.get(path) {
            None => d.new.push(f),
            Some(o) if !same(o, f) => d.changed.push(f),
            Some(_) => {}
        }
    }
    d.removed = before
        .iter()
        .filter(|(p, _)| !after.contains_key(*p))
        .map(|(_, f)| *f)
        .collect();
    d
}

pub fn host_diff<'a>(old: &'a [String], new: &'a [String]) -> HostDiff<'a> {
    let before: BTreeSet<&str> = old.iter().map(String::as_str).collect();
    let after: BTreeSet<&str> = new.iter().map(String::as_str).collect();
    HostDiff {
        added: after.difference(&before).copied().collect(),
        removed: before.difference(&after).copied().collect(),
    }
}
