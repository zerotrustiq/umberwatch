use core_lib::{Evidence, SourceKind};

use super::*;
use crate::cache::NOT_STORED;

#[test]
fn skipped_entries_and_a_bad_index_are_counted_in_coverage() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let good = entry::build(b"1/0/https://a.example/x", b"", b"");
    let mut version = good.clone();
    version[8] = 9;
    let mut in_progress = good.clone();
    let n = in_progress.len();
    in_progress[n - 24..].fill(0);
    std::fs::write(d.join("0000000000000001_0"), &good).unwrap();
    std::fs::write(d.join("0000000000000002_0"), &version).unwrap();
    std::fs::write(d.join("0000000000000003_0"), &in_progress).unwrap();
    std::fs::write(d.join("todelete_0000000000000004_0"), &good).unwrap();
    std::fs::create_dir(d.join("index-dir")).unwrap();
    let mut idx = index::build(&[(1, 0)], 0);
    let last = idx.len() - 1;
    idx[last] ^= 1;
    std::fs::write(d.join("index-dir/the-real-index"), idx).unwrap();

    let app = AppId("x".to_owned());
    let mut out = CacheRead::new(SourceKind::CacheSimple);
    read(d, &app, &mut out);
    read(&d.join("missing"), &app, &mut out);
    out.finish();

    assert_eq!(out.observations.len(), 1);
    assert_eq!(out.observations[0].evidence, Evidence::RequestStored);
    let lines = out.coverage.cannot_see.join("\n");
    for want in [
        "entries skipped, unknown entry version 9: 1",
        "entries in progress, skipped: 1",
        "todelete_ files skipped: 1",
        "index ignored, CRC mismatch: 1",
        NOT_STORED,
    ] {
        assert!(lines.contains(want), "{want} in {lines}");
    }
    assert_eq!(out.coverage.not_present, [d.join("missing")]);
}
