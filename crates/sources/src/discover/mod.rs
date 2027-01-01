//! Find each app from its `apps.toml` candidates and read its version. One `Coverage` per app.

use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};

use core_lib::apps::{AppEntry, InstallCandidate, InstallKind, expand};
use core_lib::{AppId, Coverage, Platform, SourceKind};

pub mod appimage;
pub mod linux;
pub mod macos;
pub mod windows;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Msix {
    pub family: String,
    pub full_name: String,
    pub app_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Install {
    pub kind: InstallKind,
    /// The `.app` bundle, the install folder, the newest `app-<version>` folder, the MSIX package root,
    /// or for an AppImage its mount folder while it runs, else the AppImage file itself.
    pub root: PathBuf,
    pub exe: Option<PathBuf>,
    pub msix: Option<Msix>,
    /// The AppImage file (`APPIMAGE`); relaunch runs it.
    pub appimage: Option<PathBuf>,
}

/// Why nothing inside an AppImage is read while it is not running.
pub const APPIMAGE_PACKED: &str = "the AppImage is not running, so the files packed inside it were not read (no squashfs reader, no extraction)";

impl Install {
    /// An AppImage that is not running: only its file is known, nothing inside it is readable.
    pub fn packed(&self) -> bool {
        self.kind == InstallKind::AppImage && self.exe.is_none()
    }

    /// Where Electron keeps `app.asar`.
    pub fn resources(&self) -> PathBuf {
        match self.kind {
            InstallKind::Bundle => self.root.join("Contents").join("Resources"),
            _ => self.exe_dir().join("resources"),
        }
    }

    fn exe_dir(&self) -> PathBuf {
        self.exe
            .as_deref()
            .and_then(Path::parent)
            .map_or_else(|| self.root.clone(), Path::to_path_buf)
    }
}

#[derive(Debug, Clone)]
pub struct AppDiscovery {
    pub app: AppId,
    pub install: Option<Install>,
    pub version: Option<String>,
    /// `not_present` lists every path checked when the app is missing; `cannot_see` holds read failures.
    pub coverage: Coverage,
}

pub type Env<'a> = &'a dyn Fn(&str) -> Option<OsString>;

/// Check the candidates for `os` (`std::env::consts::OS` values) in order; the first hit wins.
pub fn discover(app: &AppEntry, os: &str, env: Env<'_>, platform: &dyn Platform) -> AppDiscovery {
    let mut coverage = Coverage::empty(SourceKind::Discovery);
    let install = app
        .install
        .iter()
        .filter(|c| c.os == os)
        .find_map(|c| find(c, env, platform, &mut coverage));
    let version = install.as_ref().and_then(|i| match read_version(i, os) {
        Ok(v) => Some(v),
        Err(reason) => {
            coverage
                .cannot_see
                .push(format!("version unreadable: {reason}"));
            None
        }
    });
    if install.is_some() {
        coverage.not_present.clear();
    }
    AppDiscovery {
        app: AppId(app.id.clone()),
        install,
        version,
        coverage,
    }
}

fn find(
    c: &InstallCandidate,
    env: Env<'_>,
    platform: &dyn Platform,
    coverage: &mut Coverage,
) -> Option<Install> {
    match c.kind {
        InstallKind::Msix => return find_msix(c, platform, coverage),
        InstallKind::AppImage => return appimage::find(c, env, platform, coverage),
        _ => {}
    }
    let template = c.path.as_deref()?;
    let Some(path) = expand(template, env) else {
        coverage
            .cannot_see
            .push(format!("{template}: a variable in the path is not set"));
        return None;
    };
    let root = match c.kind {
        InstallKind::Squirrel => newest_app_dir(&path),
        _ => Some(path.clone()).filter(|p| p.is_dir()),
    };
    let exe = root
        .as_ref()
        .and_then(|r| c.exe.as_ref().map(|e| r.join(e)));
    match (root, exe) {
        (Some(root), Some(exe)) if exe.is_file() => Some(install(c.kind, root, Some(exe), None)),
        (Some(root), None) => Some(install(c.kind, root, None, None)),
        (_, exe) => {
            coverage.not_present.push(exe.unwrap_or(path));
            None
        }
    }
}

fn install(kind: InstallKind, root: PathBuf, exe: Option<PathBuf>, msix: Option<Msix>) -> Install {
    Install {
        kind,
        root,
        exe,
        msix,
        appimage: None,
    }
}

fn find_msix(
    c: &InstallCandidate,
    platform: &dyn Platform,
    coverage: &mut Coverage,
) -> Option<Install> {
    let family = c.family.as_deref()?;
    let packages = match platform.msix_packages(family) {
        Ok(p) => p,
        Err(e) => {
            coverage
                .cannot_see
                .push(format!("MSIX family {family}: {e}"));
            return None;
        }
    };
    let Some(pkg) = packages
        .into_iter()
        .max_by_key(|p| version_key(&windows::msix_version(&p.full_name).unwrap_or_default()))
    else {
        coverage
            .not_present
            .push(PathBuf::from(format!("MSIX family {family}")));
        return None;
    };
    let app_id = match windows::msix_app_id(&pkg.root) {
        Ok(id) => Some(id),
        Err(e) => {
            coverage.cannot_see.push(e);
            None
        }
    };
    let exe = c.exe.as_ref().map(|e| pkg.root.join(e));
    let msix = Msix {
        family: family.to_owned(),
        full_name: pkg.full_name,
        app_id,
    };
    Some(install(InstallKind::Msix, pkg.root, exe, Some(msix)))
}

/// Squirrel keeps old `app-<version>` folders; take the newest.
fn newest_app_dir(dir: &Path) -> Option<PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let key = version_key(name.strip_prefix("app-")?);
            Some((key, e.path()))
        })
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, p)| p)
}

fn version_key(v: &str) -> Vec<u64> {
    v.split('.').map(|p| p.parse().unwrap_or(0)).collect()
}

/// Primary reader per install kind, then the package.json fallback. Every failure reason is kept.
fn read_version(install: &Install, os: &str) -> Result<String, String> {
    if install.packed()
        && let Some(file) = install.appimage.as_deref()
    {
        return appimage::version_from_name(file)
            .ok_or_else(|| format!("{APPIMAGE_PACKED}, and the file name has no version"));
    }
    let primary = match (&install.kind, &install.msix, &install.exe) {
        (InstallKind::Bundle, _, _) => Some(macos::bundle_version(&install.root)),
        (_, Some(m), _) => Some(
            windows::msix_version(&m.full_name)
                .ok_or_else(|| format!("no version in package name {}", m.full_name)),
        ),
        (_, None, Some(exe)) if os == "windows" => Some(windows::exe_version(exe)),
        _ => None,
    };
    let mut reasons = Vec::new();
    match primary {
        Some(Ok(v)) => return Ok(v),
        Some(Err(e)) => reasons.push(e),
        None => {}
    }
    linux::package_version(&install.resources()).map_err(|e| {
        reasons.push(e);
        reasons.join("; ")
    })
}

/// Read a whole file only if it is at most `cap` bytes.
pub(crate) fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let len = file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if len > cap {
        return Err(format!("{}: larger than {cap} bytes", path.display()));
    }
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(buf)
}

#[cfg(test)]
mod tests;
