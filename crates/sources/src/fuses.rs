//! Electron fuses: sentinel, then version byte, length byte, one ASCII byte per fuse.
//! Order from electron `build/fuses/fuses.json5` (`_version: 1`). Also the capability rules built on them.

use std::path::PathBuf;

use core_lib::apps::InstallKind;
use core_lib::{Coverage, Platform, SourceKind};

use crate::discover::{APPIMAGE_PACKED, Install};

const SENTINEL: &[u8] = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";
const VERSION: u8 = 1;
pub const NAMES: [&str; 9] = [
    "RunAsNode",
    "CookieEncryption",
    "NodeOptions",
    "NodeCliInspect",
    "EmbeddedAsarIntegrityValidation",
    "OnlyLoadAppFromAsar",
    "LoadBrowserProcessSpecificV8Snapshot",
    "GrantFileProtocolExtraPrivileges",
    "WasmTrapHandlers",
];
const NODE_OPTIONS: usize = 2;
const ASAR_INTEGRITY: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuseState {
    Off,
    On,
    /// `r`: removed, neither on nor off.
    Removed,
    Unknown(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuseBlock {
    /// Byte offset of the sentinel.
    pub offset: usize,
    pub fuses: Vec<FuseState>,
}

/// Every sentinel in `bytes`. Fuse bytes are capped by the bytes left; unknown versions are skipped with a reason.
pub fn scan(bytes: &[u8]) -> (Vec<FuseBlock>, Vec<String>) {
    let mut blocks = Vec::new();
    let mut skipped = Vec::new();
    let mut from = 0;
    while let Some(pos) = find(bytes.get(from..).unwrap_or_default(), SENTINEL) {
        let offset = from + pos;
        from = offset + SENTINEL.len();
        let version = bytes.get(from).copied();
        let len = bytes.get(from + 1).copied();
        match (version, len) {
            (Some(VERSION), Some(len)) => {
                let wire = bytes.get(from + 2..).unwrap_or_default();
                let wire = wire.get(..usize::from(len)).unwrap_or(wire);
                if wire.len() < usize::from(len) {
                    skipped.push(format!("fuse block at {offset} is cut off"));
                    continue;
                }
                let fuses = wire.iter().map(|&b| state(b)).collect();
                blocks.push(FuseBlock { offset, fuses });
            }
            (Some(v), Some(_)) => {
                skipped.push(format!("fuse block at {offset} has unknown version {v}"));
            }
            _ => skipped.push(format!("fuse block at {offset} is cut off")),
        }
    }
    (blocks, skipped)
}

fn state(b: u8) -> FuseState {
    match b {
        b'0' => FuseState::Off,
        b'1' => FuseState::On,
        b'r' => FuseState::Removed,
        other => FuseState::Unknown(other),
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Binaries holding the fuses: the main exe, or on macOS every `Contents/Frameworks/<Name>.framework/<Name>`
/// (the framework name is not assumed: ChatGPT ships "Codex Framework").
pub fn fuse_binaries(install: &Install) -> Vec<PathBuf> {
    if install.kind != InstallKind::Bundle {
        return install.exe.iter().cloned().collect();
    }
    let dir = install.root.join("Contents").join("Frameworks");
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "framework"))
        .filter_map(|p| Some(p.join(p.file_stem()?)))
        .filter(|p| p.is_file())
        .collect();
    out.sort();
    out
}

/// Read the fuses of an install: the first block found, plus a Coverage with every skip reason.
pub fn read(install: &Install) -> (Option<FuseBlock>, Coverage) {
    let mut coverage = Coverage::empty(SourceKind::Fuses);
    if install.packed() {
        coverage.cannot_see.push(APPIMAGE_PACKED.to_owned());
        return (None, coverage);
    }
    let binaries = fuse_binaries(install);
    if binaries.is_empty() {
        coverage.not_present.push(install.root.clone());
    }
    let mut blocks = Vec::new();
    for bin in binaries {
        match std::fs::read(&bin) {
            Ok(bytes) => {
                let (found, skipped) = scan(&bytes);
                blocks.extend(found);
                coverage.cannot_see.extend(
                    skipped
                        .into_iter()
                        .map(|s| format!("{}: {s}", bin.display())),
                );
            }
            Err(e) => coverage.cannot_see.push(format!("{}: {e}", bin.display())),
        }
    }
    if blocks
        .windows(2)
        .any(|w| w.first().map(|a| &a.fuses) != w.get(1).map(|b| &b.fuses))
    {
        coverage
            .cannot_see
            .push("fuse blocks differ between architecture slices; the first is used".to_owned());
    }
    (blocks.into_iter().next(), coverage)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Likely,
    Unavailable,
    NeedsCheck,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    pub level: Level,
    pub reason: String,
}

fn cap(level: Level, reason: &str) -> Capability {
    Capability {
        level,
        reason: reason.to_owned(),
    }
}

/// What capture paths are possible for one app, each with its reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    pub network_log: Capability,
    pub node_key_log: Capability,
    pub intercept: Capability,
    /// "enforced", "not enforced", "removed" or "unknown" (for the Phase 4 integrity report).
    pub asar_integrity: &'static str,
    pub keylog_warning: Option<String>,
}

impl Capabilities {
    pub fn from_fuses(fuses: Option<&FuseBlock>, keylog_warning: Option<String>) -> Self {
        let network_log = cap(
            Level::Likely,
            "no fuse controls the network log; not yet proven by a probe run for this app",
        );
        let Some(block) = fuses else {
            let unknown = cap(
                Level::Unknown,
                "Electron fuses not found or not read in the app binary",
            );
            return Self {
                network_log,
                node_key_log: unknown.clone(),
                intercept: unknown,
                asar_integrity: "unknown",
                keylog_warning,
            };
        };
        let node_key_log = match block.fuses.get(NODE_OPTIONS) {
            Some(FuseState::On) => cap(
                Level::Unavailable,
                "NodeOptions is on, but a packaged app keeps only --http-parser and --max-http-header-size, so --tls-keylog is dropped",
            ),
            _ => cap(
                Level::Unavailable,
                "NodeOptions is off, so NODE_OPTIONS is ignored",
            ),
        };
        let asar_integrity = match block.fuses.get(ASAR_INTEGRITY) {
            Some(FuseState::On) => "enforced",
            Some(FuseState::Off) => "not enforced",
            Some(FuseState::Removed) => "removed",
            _ => "unknown",
        };
        Self {
            network_log,
            node_key_log,
            intercept: cap(
                Level::NeedsCheck,
                "needs the app to trust the OS certificate store (checked by intercept)",
            ),
            asar_integrity,
            keylog_warning,
        }
    }

    pub fn lines(&self) -> Vec<String> {
        let mut out = vec![
            "Capabilities:".to_owned(),
            format!(
                "  network log (record): {:?}, {}",
                self.network_log.level, self.network_log.reason
            ),
            format!(
                "  Node key log: {:?}, {}",
                self.node_key_log.level, self.node_key_log.reason
            ),
            format!(
                "  intercept: {:?}, {}",
                self.intercept.level, self.intercept.reason
            ),
            format!("  asar integrity check: {}", self.asar_integrity),
        ];
        out.extend(
            self.keylog_warning
                .iter()
                .map(|w| format!("  warning: {w}")),
        );
        out
    }
}

/// Chromium honours both `--ssl-key-log-file` and `SSLKEYLOGFILE`. Uses the running app's command line and
/// environment when readable, else our own environment and the OS settings (Windows registry).
pub fn keylog_warning(
    running: Option<(&[String], &[String])>,
    platform: &dyn Platform,
) -> Option<String> {
    let mut found = Vec::new();
    match running {
        Some((cmd, environ)) => {
            if cmd.iter().any(|a| a.starts_with("--ssl-key-log-file")) {
                found.push("--ssl-key-log-file on the app's command line");
            }
            if environ.iter().any(|e| {
                e.strip_prefix("SSLKEYLOGFILE=")
                    .is_some_and(|v| !v.is_empty())
            }) {
                found.push("SSLKEYLOGFILE in the app's environment");
            }
        }
        None => {
            if std::env::var_os("SSLKEYLOGFILE").is_some_and(|v| !v.is_empty()) {
                found.push("SSLKEYLOGFILE in this environment");
            }
            if platform
                .system_env("SSLKEYLOGFILE")
                .is_ok_and(|v| !v.is_empty())
            {
                found.push("SSLKEYLOGFILE in the user or system environment settings");
            }
        }
    }
    (!found.is_empty()).then(|| {
        format!(
            "TLS keys are being written to a file ({})",
            found.join(", ")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(version: u8, fuses: &[u8]) -> Vec<u8> {
        let mut v = SENTINEL.to_vec();
        v.push(version);
        v.push(fuses.len() as u8);
        v.extend(fuses);
        v
    }

    #[test]
    fn two_sentinels_are_both_read() {
        let mut bin = b"junk".to_vec();
        bin.extend(block(1, b"101100011"));
        bin.extend(b"more junk");
        bin.extend(block(1, b"10110001"));
        let (blocks, skipped) = scan(&bin);
        assert_eq!(blocks.len(), 2);
        assert!(skipped.is_empty());
        assert_eq!(blocks[0].fuses.len(), 9);
        assert_eq!(blocks[1].fuses.len(), 8);
        assert_eq!(blocks[0].fuses[2], FuseState::On);
    }

    #[test]
    fn unknown_version_is_skipped_with_reason() {
        let (blocks, skipped) = scan(&block(2, b"1011"));
        assert!(blocks.is_empty());
        assert!(skipped[0].contains("unknown version 2"));
    }

    #[test]
    fn truncated_block_is_skipped() {
        let full = block(1, b"10110001");
        let (blocks, skipped) = scan(&full[..full.len() - 3]);
        assert!(blocks.is_empty());
        assert_eq!(skipped.len(), 1);
        let (blocks, skipped) = scan(&full[..SENTINEL.len()]);
        assert!(blocks.is_empty());
        assert_eq!(skipped.len(), 1);
    }

    #[test]
    fn removed_fuse_and_capabilities() {
        let (blocks, _) = scan(&block(1, b"10r00"));
        assert_eq!(blocks[0].fuses[2], FuseState::Removed);
        let caps = Capabilities::from_fuses(blocks.first(), None);
        assert_eq!(caps.node_key_log.level, Level::Unavailable);
        assert_eq!(caps.asar_integrity, "not enforced");
        assert_eq!(caps.network_log.level, Level::Likely);
        let none = Capabilities::from_fuses(None, None);
        assert_eq!(none.intercept.level, Level::Unknown);
    }
}
