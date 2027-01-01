use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};

use crate::{CoreError, Platform};

/// `<base>/runs/<UTC timestamp>-<command>/{raw,share}`, every folder owner-only.
#[derive(Debug, Clone)]
pub struct RunDir {
    pub root: PathBuf,
    pub raw: PathBuf,
    pub share: PathBuf,
}

/// `~/.umberwatch`.
pub fn base_dir(platform: &dyn Platform) -> Result<PathBuf, CoreError> {
    Ok(platform.home_dir()?.join(".umberwatch"))
}

pub fn create_run(
    platform: &dyn Platform,
    base: &Path,
    command: &str,
) -> Result<RunDir, CoreError> {
    let stamp = DateTime::<Utc>::from(SystemTime::now()).format("%Y%m%dT%H%M%SZ");
    let runs = base.join("runs");
    let root = runs.join(format!("{stamp}-{command}"));
    let run = RunDir {
        raw: root.join("raw"),
        share: root.join("share"),
        root,
    };
    // `create_dir_all` leaves existing folders as they were, so each one is made private here.
    for dir in [base, runs.as_path(), &run.root, &run.raw, &run.share] {
        std::fs::create_dir_all(dir).map_err(|e| CoreError::io(dir, e))?;
        platform.make_private(dir)?;
    }
    Ok(run)
}

pub fn sha256_file(path: &Path) -> Result<[u8; 32], CoreError> {
    let mut file = std::fs::File::open(path).map_err(|e| CoreError::io(path, e))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buf).map_err(|e| CoreError::io(path, e))?;
        match buf.get(..n) {
            Some(chunk) if n > 0 => hasher.update(chunk),
            _ => break,
        }
    }
    Ok(hasher.finalize().into())
}

/// Lowercase hex, as `sha256sum` prints it.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// File name of the run manifest, at the run root.
pub const MANIFEST: &str = "manifest.sha256";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Write a whole file at once: an owner-only temp file in the same folder, then `rename` over `path`.
pub fn write_atomic(platform: &dyn Platform, path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(CoreError::io(
            path,
            std::io::Error::new(ErrorKind::InvalidInput, "no folder or file name"),
        ));
    };
    let tmp = dir.join(format!(
        ".{}.tmp-{}-{}",
        name.to_string_lossy(),
        std::process::id(),
        TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = platform.create_private_file(&tmp)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| CoreError::io(&tmp, e))?;
    drop(file);
    std::fs::rename(&tmp, path).map_err(|e| CoreError::io(path, e))
}

/// Write `manifest.sha256` at `root`: every file below it except the manifest, in `sha256sum` format
/// (`<hash>  <relative path>`, `/` separators), so `shasum -a 256 -c` checks it. Call it last.
pub fn write_manifest(platform: &dyn Platform, root: &Path) -> Result<PathBuf, CoreError> {
    let mut files = Vec::new();
    collect_files(root, root, &mut files)?;
    files.sort();
    let mut text = String::new();
    for rel in files.iter().filter(|r| r.as_str() != MANIFEST) {
        let hash = sha256_file(&root.join(rel))?;
        text.push_str(&format!("{}  {rel}\n", hex(&hash)));
    }
    let path = root.join(MANIFEST);
    write_atomic(platform, &path, text.as_bytes())?;
    Ok(path)
}

/// Regular files below `dir`, relative to `root`. Symlinks are not followed.
fn collect_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), CoreError> {
    for entry in std::fs::read_dir(dir).map_err(|e| CoreError::io(dir, e))? {
        let entry = entry.map_err(|e| CoreError::io(dir, e))?;
        let path = entry.path();
        let kind = entry.file_type().map_err(|e| CoreError::io(&path, e))?;
        if kind.is_dir() {
            collect_files(root, &path, out)?;
        } else if kind.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            let parts: Vec<String> = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            out.push(parts.join("/"));
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn run_folders_are_owner_only() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join(".umberwatch");
        std::fs::create_dir(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let run = create_run(&crate::platform::current(), &base, "record").unwrap();
        for dir in [&base, &run.root, &run.raw, &run.share] {
            let mode = std::fs::metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{}", dir.display());
        }
    }

    #[test]
    fn manifest_checks_out_and_files_are_owner_only() {
        let tmp = tempfile::tempdir().unwrap();
        let platform = crate::platform::current();
        let run = create_run(&platform, &tmp.path().join(".umberwatch"), "record").unwrap();
        write_atomic(&platform, &run.raw.join("requests.har"), b"raw").unwrap();
        write_atomic(&platform, &run.share.join("report.md"), b"one").unwrap();
        write_atomic(&platform, &run.share.join("report.md"), b"two").unwrap();
        let manifest = write_manifest(&platform, &run.root).unwrap();
        for f in [
            &manifest,
            &run.raw.join("requests.har"),
            &run.share.join("report.md"),
        ] {
            let mode = std::fs::metadata(f).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", f.display());
        }
        let text = std::fs::read_to_string(&manifest).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(lines[0].ends_with("  raw/requests.har"), "{text}");
        assert!(
            lines[1].starts_with(&hex(&Sha256::digest(b"two"))),
            "{text}"
        );
        // shasum ships with macOS and Perl; skip the tool check where it is missing.
        if let Ok(out) = std::process::Command::new("shasum")
            .args(["-a", "256", "-c", MANIFEST])
            .current_dir(&run.root)
            .output()
        {
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stdout)
            );
        }
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    /// icacls lists only the user's SID, with no inherited `(I)` entries.
    #[test]
    fn run_folder_acl_is_owner_only() {
        let tmp = tempfile::tempdir().unwrap();
        let platform = crate::platform::current();
        let run = create_run(&platform, &tmp.path().join(".umberwatch"), "record").unwrap();
        write_atomic(&platform, &run.share.join("report.md"), b"x").unwrap();
        let who = std::process::Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .unwrap();
        let who = String::from_utf8_lossy(&who.stdout);
        let mut cols = who
            .trim()
            .split(',')
            .map(|c| c.trim_matches('"').to_owned());
        let user = cols.next().unwrap();
        let sid = cols.next().unwrap();
        for path in [run.root.clone(), run.share.join("report.md")] {
            let out = std::process::Command::new("icacls")
                .arg(&path)
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            let aces: Vec<&str> = text.lines().filter(|l| l.contains(":(")).collect();
            assert!(!aces.is_empty(), "{text}");
            for ace in aces {
                let ace = ace.trim_start_matches(&*path.to_string_lossy()).trim();
                let account = ace.split(":(").next().unwrap_or_default();
                assert!(
                    account.eq_ignore_ascii_case(&sid) || account.eq_ignore_ascii_case(&user),
                    "{text}"
                );
                if path == run.root {
                    assert!(!ace.contains("(I)"), "inherited entry: {text}");
                }
            }
        }
    }
}
