//! Seeded-secret case for the Local Storage source: the account ID in the Glistening Summit values, other
//! keys and values, and the account name in the path never reach share/ or the terminal; only the times are.

mod common;

use cli::pipeline::{Capture, report};
use core_lib::apps::AppsFile;
use core_lib::signatures::Signatures;
use core_lib::{Coverage, SourceKind};
use sources::storage::{self, leveldb::masked_crc};

use common::rendered;

const ORIGIN: &[u8] = b"_https://claude.ai\x00\x01";

/// One write batch of puts, as a single FULL record of a leveldb `.log` file.
#[cfg(test)]
fn log_file(puts: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut batch = 7u64.to_le_bytes().to_vec();
    batch.extend_from_slice(&u32::try_from(puts.len()).unwrap().to_le_bytes());
    for (key, value) in puts {
        batch.push(1);
        batch.push(u8::try_from(key.len()).unwrap());
        batch.extend_from_slice(key);
        batch.push(u8::try_from(value.len()).unwrap());
        batch.extend_from_slice(value);
    }
    let mut out = masked_crc(&[&[1], &batch]).to_le_bytes().to_vec();
    out.extend_from_slice(&u16::try_from(batch.len()).unwrap().to_le_bytes());
    out.push(1);
    out.extend_from_slice(&batch);
    out
}

#[test]
fn claude_local_storage_holds_no_seeded_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("seed-account-name");
    let db = home.join("Library/Application Support/Claude/Local Storage/leveldb");
    std::fs::create_dir_all(&db).unwrap();
    let next = [ORIGIN, b"cai_glistening_summit.next"].concat();
    let last = [ORIGIN, b"cai_glistening_summit.last"].concat();
    let other = [ORIGIN, b"seedotherkey-3"].concat();
    let file = log_file(&[
        (&next, b"\x01seedaccountid-4242 1798200000000.5183"),
        (&last, b"\x01seedaccountid-4242 1798300000000"),
        (&other, b"\x01seedothervalue-9"),
    ]);
    std::fs::write(db.join("000003.log"), file).unwrap();
    let apps = AppsFile::embedded().unwrap();
    let app = apps.get("claude-desktop").unwrap();
    let h = home.clone();
    let env = move |v: &str| (v == "HOME").then(|| h.clone().into_os_string());
    let sigs = Signatures::embedded().unwrap();
    let platform = core_lib::platform::current();
    let check = storage::check(app, "macos", &env, &sigs, &platform).unwrap();
    assert_eq!(check.findings.len(), 2);
    let redacted = report(Capture {
        sigs: &sigs,
        app_name: "Claude",
        app_id: "claude-desktop",
        command: "scan",
        observations: Vec::new(),
        source: Coverage::empty(SourceKind::CacheSimple),
        other_coverage: Vec::new(),
        notes: Vec::new(),
        offline: true,
        canaries: &[],
        home: Some(&home),
        local: vec![check],
        cached: Default::default(),
    });
    let outputs = rendered(&redacted).unwrap();
    for (name, text) in &outputs {
        for seed in [
            "seed-account-name",
            "seedaccountid",
            "seedotherkey",
            "seedothervalue",
        ] {
            assert!(!text.contains(seed), "{name} holds {seed}");
        }
    }
    let [(_, md), ..] = outputs;
    assert!(
        md.contains("local storage value on this machine [glistening-summit-started]"),
        "{md}"
    );
    assert!(
        md.contains("next run planned for: 2026-12-25T12:00:00+00:00"),
        "{md}"
    );
    assert!(
        md.contains("report prepared at: 2026-12-26T15:46:40+00:00"),
        "{md}"
    );
}
