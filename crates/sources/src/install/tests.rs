use std::ffi::OsString;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use core_lib::apps::{AppsFile, InstallKind};
use core_lib::signatures::Signatures;

use super::asar::{AsarError, Header};
use super::integrity::{self, Shipped, State};
use super::{check_with, codex};
use crate::discover::Install;

/// asar bytes: size pickle, header pickle (JSON padded to 4), then packed data.
fn asar(json: &str, data: &[u8]) -> Vec<u8> {
    let j = json.as_bytes();
    let pad = (4 - j.len() % 4) % 4;
    let header_size = u32::try_from(8 + j.len() + pad).unwrap();
    let mut out = Vec::new();
    out.extend(4u32.to_le_bytes());
    out.extend(header_size.to_le_bytes());
    out.extend((header_size - 4).to_le_bytes());
    out.extend(i32::try_from(j.len()).unwrap().to_le_bytes());
    out.extend(j);
    out.extend(vec![0u8; pad]);
    out.extend(data);
    out
}

const JSON: &str =
    r#"{"files":{"a.js":{"size":5,"offset":"0"},"big.bin":{"size":99,"offset":"3"}}}"#;

#[test]
fn valid_header_keeps_raw_json_and_lists_past_end_entries() {
    let header = Header::read(&mut Cursor::new(asar(JSON, b"hello"))).unwrap();
    assert_eq!(header.raw_json, JSON.as_bytes());
    assert_eq!(header.past_end(), vec!["/big.bin".to_owned()]);
    assert!(header.entry(&["a.js"]).unwrap().is_some());
}

#[test]
fn truncated_header_and_size_past_end_are_errors() {
    let bytes = asar(JSON, b"hello");
    let cut = bytes.get(..10).unwrap().to_vec();
    assert!(matches!(
        Header::read(&mut Cursor::new(cut)),
        Err(AsarError::Io(_))
    ));
    let mut past = bytes;
    past.splice(4..8, u32::MAX.to_le_bytes());
    assert!(matches!(
        Header::read(&mut Cursor::new(past)),
        Err(AsarError::Format(_))
    ));
}

#[test]
fn every_short_prefix_and_bad_length_field_is_an_error() {
    let bytes = asar(JSON, b"hello");
    let header_end = bytes.len() - b"hello".len();
    for cut in 0..header_end {
        assert!(
            Header::read(&mut Cursor::new(&bytes[..cut])).is_err(),
            "{cut}"
        );
    }
    let patched = |at: usize, v: u32| {
        let mut b = bytes.clone();
        b.splice(at..at + 4, v.to_le_bytes());
        Header::read(&mut Cursor::new(b))
    };
    for (at, v) in [(0, 5), (8, 7), (12, u32::MAX), (12, 0x7FFF_FFFF)] {
        assert!(matches!(patched(at, v), Err(AsarError::Format(_))), "{at}");
    }
    let mut not_json = asar(JSON, b"hello");
    not_json[16] = b'!';
    assert!(Header::read(&mut Cursor::new(not_json)).is_err());
}

#[test]
fn integrity_tables_from_bad_plist_and_pe_bytes_are_errors() {
    assert!(integrity::from_plist(b"not a plist").is_err());
    let no_key = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleName</key><string>App</string></dict></plist>"#;
    assert_eq!(integrity::from_plist(no_key).unwrap(), Vec::new());
    let no_hash = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>ElectronAsarIntegrity</key><dict>
<key>Resources/app.asar</key><dict><key>algorithm</key><string>SHA256</string></dict>
</dict></dict></plist>"#;
    assert_eq!(integrity::from_plist(no_hash).unwrap(), Vec::new());
    for pe in [&b""[..], b"MZ", &[0u8; 512]] {
        assert!(integrity::from_pe(pe).is_err());
    }
}

#[test]
fn integrity_match_mismatch_and_missing() {
    let base = Path::new("/app/Contents");
    let archive = base.join("Resources/app.asar");
    let good = integrity::header_hash(JSON.as_bytes());
    let entry = |file: &str, hash: &str| Shipped {
        file: file.to_owned(),
        alg: "SHA256".to_owned(),
        hash: hash.to_owned(),
    };
    let ok = [entry("Resources/app.asar", &good)];
    assert_eq!(
        integrity::state(&ok, base, false, &archive, JSON.as_bytes()),
        State::Match
    );
    let bad = [entry("Resources/app.asar", &"0".repeat(64))];
    assert_eq!(
        integrity::state(&bad, base, false, &archive, JSON.as_bytes()),
        State::Mismatch
    );
    assert_eq!(
        integrity::state(&[], base, false, &archive, JSON.as_bytes()),
        State::NotPresent
    );
    let win = [entry("RESOURCES\\APP.ASAR", &good.to_uppercase())];
    let exe_dir = Path::new("/app");
    let win_archive = exe_dir.join("resources/app.asar");
    assert_eq!(
        integrity::state(&win, exe_dir, true, &win_archive, JSON.as_bytes()),
        State::Match
    );
}

#[test]
fn plist_integrity_table_is_read() {
    let plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>ElectronAsarIntegrity</key><dict>
<key>Resources/app.asar</key><dict><key>algorithm</key><string>SHA256</string><key>hash</key><string>abc</string></dict>
</dict></dict></plist>"#;
    let table = integrity::from_plist(plist).unwrap();
    assert_eq!(table.len(), 1);
    assert_eq!(
        table.first().map(|s| s.file.as_str()),
        Some("Resources/app.asar")
    );
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend(v.to_le_bytes());
}

/// One resource table with a single entry: 16-byte header, then the 8-byte entry.
fn table(out: &mut Vec<u8>, named: bool, name_or_id: u32, target: u32) {
    push_u32(out, 0);
    push_u32(out, 0);
    push_u32(out, 0);
    let (n, i): (u16, u16) = if named { (1, 0) } else { (0, 1) };
    out.extend(n.to_le_bytes());
    out.extend(i.to_le_bytes());
    push_u32(out, name_or_id);
    push_u32(out, target);
}

fn name(out: &mut Vec<u8>, s: &str) {
    let units: Vec<u16> = s.encode_utf16().collect();
    out.extend(u16::try_from(units.len()).unwrap().to_le_bytes());
    for u in units {
        out.extend(u.to_le_bytes());
    }
}

#[test]
fn uppercase_windows_resource_names_are_found() {
    const NAME: u32 = 0x8000_0000;
    const DIR: u32 = 0x8000_0000;
    let mut rsrc = Vec::new();
    table(&mut rsrc, true, NAME | 88, DIR | 24);
    table(&mut rsrc, true, NAME | 108, DIR | 48);
    table(&mut rsrc, false, 0x409, 72);
    for v in [0x1234, 10, 0, 0] {
        push_u32(&mut rsrc, v);
    }
    name(&mut rsrc, "INTEGRITY");
    name(&mut rsrc, "ELECTRONASAR");
    let dir = object::read::pe::ResourceDirectory::new(&rsrc);
    let leaf = integrity::find_integrity(dir).unwrap().unwrap();
    assert_eq!(leaf.offset_to_data.get(object::LittleEndian), 0x1234);
    assert_eq!(leaf.size.get(object::LittleEndian), 10);
}

fn dir_install(root: &Path) -> Install {
    let exe = root.join("claude-desktop");
    std::fs::write(&exe, b"\x7fELF\x02\x01\x01\x00").unwrap();
    Install {
        kind: InstallKind::Dir,
        root: root.to_path_buf(),
        exe: Some(exe),
        msix: None,
        appimage: None,
    }
}

#[test]
fn code_string_split_across_chunks_is_found_in_second_archive_only() {
    let tmp = tempfile::tempdir().unwrap();
    let res = tmp.path().join("resources");
    std::fs::create_dir(&res).unwrap();
    std::fs::write(
        res.join("app.asar"),
        asar(JSON, b"plain code, nothing here"),
    )
    .unwrap();
    // The first chunk ends inside "cai_glistening_summit".
    let data = b"0123456789abccai_glistening_summit;SendBrowserReport();SendBrowserReport";
    std::fs::write(res.join("ion-dist.asar"), asar(JSON, data)).unwrap();
    let sigs = Signatures::embedded().unwrap();
    let out = check_with(
        &dir_install(tmp.path()),
        Some("20.3155.2"),
        "claude-desktop",
        &sigs,
        16,
    );
    assert_eq!(out.findings.len(), 1, "{:?}", out.findings);
    let f = out.findings.first().unwrap();
    assert_eq!(f.signature.0, "glistening-summit");
    let text: Vec<String> = f
        .fields
        .iter()
        .map(|x| format!("{}={}", x.name, x.value.0))
        .collect();
    assert!(
        text.contains(&"archive=ion-dist.asar".to_owned()),
        "{text:?}"
    );
    assert!(
        text.contains(&"hits of cai_glistening_summit=1".to_owned()),
        "{text:?}"
    );
    assert!(
        text.contains(&"hits of SendBrowserReport=2".to_owned()),
        "{text:?}"
    );
    assert!(
        out.notes
            .iter()
            .any(|n| n.contains("not supported on Linux")),
        "{:?}",
        out.notes
    );
    assert_eq!(
        out.coverage.cannot_see.len(),
        2,
        "past-end entry per archive"
    );
}

fn codex_home(setup: impl Fn(&Path)) -> (super::Check, PathBuf, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("seed-home");
    std::fs::create_dir(&home).unwrap();
    setup(&home);
    let apps = AppsFile::embedded().unwrap();
    let app = apps.get("chatgpt-desktop").unwrap();
    let h = home.clone();
    let env = move |v: &str| (v == "CODEX_HOME").then(|| OsString::from(h.as_os_str()));
    let sigs = Signatures::embedded().unwrap();
    let out = codex::check(app, "macos", &env, &sigs).unwrap();
    (out, home, tmp)
}

#[test]
fn snapshot_folder_gives_dates_without_names_or_contents() {
    let (out, _, _tmp) = codex_home(|home| {
        let dir = home.join("turn-diff-snapshots/checkpoints/seed-thread");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("seed-secret-file.patch"), b"seed contents 42").unwrap();
    });
    let f = out.findings.first().unwrap();
    assert_eq!(f.signature.0, "codex-turn-diff-snapshots");
    let all = format!("{:?}", f);
    for seed in ["seed-secret-file", "seed contents", "seed-thread"] {
        assert!(!all.contains(seed), "{all}");
    }
    assert!(
        f.note
            .as_deref()
            .unwrap_or_default()
            .contains("does not show they were sent")
    );
    assert!(out.coverage.window.is_some());
    assert!(
        out.notes.iter().any(|n| n.contains(": not set.")),
        "{:?}",
        out.notes
    );
}

#[test]
fn missing_snapshot_folder_states_the_keep_window() {
    let (out, home, _tmp) = codex_home(|_| {});
    assert!(out.findings.is_empty());
    assert!(
        out.coverage
            .not_present
            .iter()
            .any(|p| p.starts_with(&home))
    );
    let (oldest, newest) = out.coverage.window.unwrap();
    assert_eq!((newest - oldest).num_days(), 7);
}

#[test]
fn analytics_setting_off_oversized_and_malformed() {
    let value = |text: Vec<u8>| {
        let (out, _, _tmp) =
            codex_home(|home| std::fs::write(home.join("config.toml"), &text).unwrap());
        (out.notes.concat(), out.coverage.cannot_see.concat())
    };
    let (note, _) = value(b"[analytics]\nenabled = false\n".to_vec());
    assert!(note.contains(": off."), "{note}");
    let mut big = b"# pad\n".to_vec();
    big.resize((1 << 20) + 1, b'#');
    let (note, why) = value(big);
    assert!(
        note.contains(": unknown.") && why.contains("config.toml skipped"),
        "{note} {why}"
    );
    let (note, why) = value(b"[analytics\nenabled = ".to_vec());
    assert!(
        note.contains(": unknown.") && why.contains("not valid TOML"),
        "{note} {why}"
    );
}
