use super::*;
use crate::cache::CacheRead;
use core_lib::SourceKind;

const A: u32 = 0xA001_0000;
const B: u32 = 0xA001_0001;
const MISSING: u32 = 0xA005_0000;
const RANKINGS: u32 = 0x9000_0000;
const STREAM0: u32 = 0xB002_0000;
// 2026-09-11 00:00:05 UTC, microseconds since 1601.
const USED: u64 = 13_433_558_405_000_000;

fn pickle() -> Vec<u8> {
    let mut pay = 3i32.to_le_bytes().to_vec();
    pay.extend_from_slice(&[0; 16]);
    let headers = b"HTTP/1.1 204 No Content\0\0";
    pay.extend_from_slice(&(headers.len() as i32).to_le_bytes());
    pay.extend_from_slice(headers);
    pay.resize(pay.len().next_multiple_of(4), 0);
    pay.extend_from_slice(&7i32.to_le_bytes());
    pay.extend_from_slice(b"1.2.3.4\0");
    pay.extend_from_slice(&443u32.to_le_bytes());
    let mut b = (pay.len() as u32).to_le_bytes().to_vec();
    b.extend(pay);
    b
}

#[test]
fn walks_chains_with_a_cycle_guard_and_a_missing_file() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let s0 = pickle();
    let len = s0.len() as u32;
    let a = entry::build(B, RANKINGS, b"1/0/https://a.example/one", (STREAM0, len), 0);
    let b = entry::build(A, RANKINGS, b"1/0/https://a.example/two", (STREAM0, len), 0);
    let child = entry::build(0, 0, b"Range_x", (0, 0), entry::CHILD_ENTRY);
    std::fs::write(
        d.join("index"),
        index::build(0x30000, &[A, MISSING, 0xA001_0002]),
    )
    .unwrap();
    std::fs::write(
        d.join("data_1"),
        block_file::build(256, 16, &[&a, &b, &child]),
    )
    .unwrap();
    std::fs::write(
        d.join("data_0"),
        block_file::build(36, 16, &[&USED.to_le_bytes()]),
    )
    .unwrap();
    std::fs::write(d.join("data_2"), block_file::build(1024, 16, &[&s0])).unwrap();

    let mut out = CacheRead::new(SourceKind::CacheBlockfile);
    read(
        d,
        &AppId("x".to_owned()),
        &core_lib::platform::current(),
        &mut out,
    );
    out.finish();
    let urls: Vec<&str> = out
        .observations
        .iter()
        .filter_map(|o| o.url.as_ref().map(url::Url::as_str))
        .collect();
    assert_eq!(urls, ["https://a.example/one", "https://a.example/two"]);
    let o = &out.observations[0];
    assert_eq!(o.status, Some(204));
    assert_eq!(o.time.unwrap().to_rfc3339(), "2026-09-11T00:00:05+00:00");
    assert_eq!(o.raw.offset, 8192);
    let lines = out.coverage.cannot_see.join("\n");
    for want in [
        "entry chains with a cycle, stopped: 1",
        "entries skipped, data_5 missing: 1",
        "sparse child entries skipped: 1",
    ] {
        assert!(lines.contains(want), "{want} in {lines}");
    }
}

#[test]
fn unknown_index_version_skips_the_folder_with_the_reason() {
    let t = tempfile::tempdir().unwrap();
    std::fs::write(t.path().join("index"), index::build(0x10000, &[A])).unwrap();
    let mut out = CacheRead::new(SourceKind::CacheBlockfile);
    read(
        t.path(),
        &AppId("x".to_owned()),
        &core_lib::platform::current(),
        &mut out,
    );
    assert!(out.observations.is_empty());
    let lines = out.coverage.cannot_see.join("\n");
    assert!(
        lines.contains("skipped, unknown index version 0x10000"),
        "{lines}"
    );
}
