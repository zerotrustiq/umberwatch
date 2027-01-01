use std::fs;
use std::path::{Path, PathBuf};

use crate::util::find_all;

const SENTINEL: &[u8] = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";
const NAMES: [&str; 9] = [
    "RunAsNode",
    "CookieEncryption",
    "NodeOptions",
    "NodeCliInspect",
    "AsarIntegrity",
    "OnlyLoadFromAsar",
    "BrowserV8Snapshot",
    "FileProtocolExtraPrivileges",
    "WasmTrapHandlers",
];

pub fn run(path: &Path) -> Result<(), String> {
    let binaries = if path.is_dir() {
        framework_binaries(path)?
    } else {
        vec![path.to_path_buf()]
    };
    for bin in binaries {
        let b = fs::read(&bin).map_err(|e| format!("{}: {e}", bin.display()))?;
        let hits = find_all(&b, SENTINEL);
        println!("binary: {}\nsentinels: {}", bin.display(), hits.len());
        for off in hits {
            print_fuses(&b, off + SENTINEL.len());
        }
    }
    Ok(())
}

/// macOS: every `Contents/Frameworks/<Name>.framework/<Name>`; the name is not assumed.
fn framework_binaries(app: &Path) -> Result<Vec<PathBuf>, String> {
    let dir = app.join("Contents").join("Frameworks");
    let rd = fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut out: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "framework"))
        .filter_map(|p| Some(p.join(p.file_stem()?)))
        .filter(|p| p.is_file())
        .collect();
    out.sort();
    Ok(out)
}

fn print_fuses(b: &[u8], start: usize) {
    let (Some(&version), Some(&len)) = (b.get(start), b.get(start + 1)) else {
        println!("  fuse block truncated at {start}");
        return;
    };
    let wire = b
        .get(start + 2..start + 2 + usize::from(len))
        .unwrap_or(&[]);
    let raw = String::from_utf8_lossy(wire);
    println!("  offset={start} version={version:#04x} length={len} raw={raw}");
    for (i, byte) in wire.iter().enumerate() {
        let state = match byte {
            b'0' => "off",
            b'1' => "on",
            b'r' => "removed",
            _ => "unknown",
        };
        println!(
            "    {i} {} {state}",
            NAMES.get(i).unwrap_or(&"(newer fuse)")
        );
    }
}
