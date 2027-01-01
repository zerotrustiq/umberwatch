//! Linux AppImage: a running instance first (its files are read from the mount folder), else the
//! newest file whose name matches, searched in the candidate's folders. Nothing inside a packed file is read.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use core_lib::apps::{InstallCandidate, InstallKind, expand};
use core_lib::{Coverage, Platform};

use super::{Env, Install};

pub fn find(
    c: &InstallCandidate,
    env: Env<'_>,
    platform: &dyn Platform,
    coverage: &mut Coverage,
) -> Option<Install> {
    let (name, exe) = (c.name.as_deref()?, c.exe.as_deref()?);
    if let Some(p) = platform
        .appimage_processes()
        .into_iter()
        .find(|p| p.exe == p.vars.mount.join(exe))
    {
        return Some(install(p.vars.mount, Some(p.exe), p.vars.file));
    }
    let mut newest: Option<(SystemTime, PathBuf)> = None;
    for template in &c.dirs {
        let Some(dir) = expand(template, env) else {
            coverage
                .cannot_see
                .push(format!("{template}: a variable in the path is not set"));
            continue;
        };
        for found in matching(&dir, name) {
            if newest.as_ref().is_none_or(|(t, _)| found.0 > *t) {
                newest = Some(found);
            }
        }
        coverage.not_present.push(dir.join(name));
    }
    newest.map(|(_, file)| install(file.clone(), None, file))
}

fn install(root: PathBuf, exe: Option<PathBuf>, file: PathBuf) -> Install {
    Install {
        kind: InstallKind::AppImage,
        root,
        exe,
        msix: None,
        appimage: Some(file),
    }
}

/// Files in `dir` whose name matches, with their modification time. A missing folder has none.
fn matching(dir: &Path, name: &str) -> Vec<(SystemTime, PathBuf)> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    rd.flatten()
        .filter(|e| e.file_name().to_str().is_some_and(|n| glob_match(name, n)))
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .map(|p| {
            let time = std::fs::metadata(&p)
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            (time, p)
        })
        .collect()
}

/// `*` matches any run of characters; everything else matches itself, ignoring ASCII case.
pub fn glob_match(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (pattern.to_ascii_lowercase(), name.to_ascii_lowercase());
    let mut parts = pattern.split('*');
    let Some(mut rest) = name.strip_prefix(parts.next().unwrap_or_default()) else {
        return false;
    };
    let parts: Vec<&str> = parts.collect();
    let Some((last, middle)) = parts.split_last() else {
        return rest.is_empty();
    };
    for part in middle {
        let Some(at) = rest.find(part) else {
            return false;
        };
        rest = rest.get(at + part.len()..).unwrap_or_default();
    }
    rest.ends_with(last)
}

/// `Cursor-2.1.42-x86_64.AppImage` gives `2.1.42`: the first `-` or `_` part made of dotted numbers.
pub fn version_from_name(file: &Path) -> Option<String> {
    let name = file.file_name()?.to_str()?;
    let stem = name
        .len()
        .checked_sub(".appimage".len())
        .filter(|&at| {
            name.get(at..)
                .is_some_and(|s| s.eq_ignore_ascii_case(".appimage"))
        })
        .and_then(|at| name.get(..at))
        .unwrap_or(name);
    stem.split(['-', '_'])
        .find(|part| {
            part.starts_with(|c: char| c.is_ascii_digit())
                && part.contains('.')
                && part.chars().all(|c| c.is_ascii_digit() || c == '.')
        })
        .map(str::to_owned)
}
