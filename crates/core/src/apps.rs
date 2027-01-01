use std::ffi::OsString;
use std::path::PathBuf;

use serde::Deserialize;

use crate::CoreError;

const APPS_TOML: &str = include_str!("../apps.toml");

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppsFile {
    pub app: Vec<AppEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppEntry {
    pub id: String,
    pub name: String,
    pub install: Vec<InstallCandidate>,
    #[serde(default)]
    pub data: Vec<DataCandidate>,
    /// App-specific traffic record cannot see, named for the report.
    #[serde(default)]
    pub not_observable: Vec<String>,
    /// Codex home candidates (ChatGPT desktop); the first one that expands is used.
    #[serde(default)]
    pub codex_home: Vec<DataCandidate>,
    /// Log folders; every one that exists is read.
    #[serde(default)]
    pub logs: Vec<DataCandidate>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InstallKind {
    Bundle,
    Dir,
    Squirrel,
    Msix,
    /// Linux AppImage file, found by `name` in `dirs` or from a running instance.
    AppImage,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallCandidate {
    pub os: String,
    pub kind: InstallKind,
    pub path: Option<String>,
    pub family: Option<String>,
    /// Main exe, relative to the install folder (or the `app-<version>` folder for Squirrel,
    /// or the mount folder for an AppImage).
    pub exe: Option<String>,
    /// AppImage: file name pattern, `*` only, case-insensitive.
    pub name: Option<String>,
    /// AppImage: folders searched for `name`; the newest matching file wins.
    #[serde(default)]
    pub dirs: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataCandidate {
    pub os: String,
    pub path: String,
}

impl AppsFile {
    /// The `apps.toml` shipped in the binary.
    pub fn embedded() -> Result<Self, CoreError> {
        Self::parse(APPS_TOML)
    }

    pub fn parse(text: &str) -> Result<Self, CoreError> {
        let file: Self = toml::from_str(text).map_err(|e| CoreError::Apps(e.to_string()))?;
        for app in &file.app {
            for c in &app.install {
                let ok = match c.kind {
                    InstallKind::Msix => c.family.is_some(),
                    InstallKind::AppImage => {
                        c.name.is_some() && c.exe.is_some() && !c.dirs.is_empty()
                    }
                    _ => c.path.is_some(),
                };
                if !ok {
                    return Err(CoreError::Apps(format!(
                        "{}: {:?} candidate on {} lacks its path, family, or AppImage name, dirs and exe",
                        app.id, c.kind, c.os
                    )));
                }
            }
        }
        Ok(file)
    }

    pub fn get(&self, id: &str) -> Option<&AppEntry> {
        self.app.iter().find(|a| a.id == id)
    }
}

/// Replace every `{VAR}` with the variable's value. None if a variable is unset or a brace is unclosed.
pub fn expand(template: &str, env: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    let mut out = OsString::new();
    let mut rest = template;
    while let Some((before, after)) = rest.split_once('{') {
        let (var, tail) = after.split_once('}')?;
        out.push(before);
        out.push(env(var).filter(|v| !v.is_empty())?);
        rest = tail;
    }
    out.push(rest);
    Some(PathBuf::from(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_file_parses_with_all_three_apps() {
        let apps = AppsFile::embedded().unwrap();
        for id in ["claude-desktop", "chatgpt-desktop", "cursor"] {
            assert!(apps.get(id).is_some(), "{id}");
        }
    }
}
