use std::path::PathBuf;

use record::netlog::load::{Load, Loaded, load, load_file};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/netlog")
        .join(name)
}

#[expect(
    clippy::panic,
    reason = "test helper: a skipped fixture fails the test"
)]
fn loaded(name: &str) -> Loaded {
    match load_file(&fixture(name)) {
        Load::Loaded(l) => l,
        Load::Skipped(reason) => panic!("{name} skipped: {reason}"),
    }
}

#[test]
fn complete_log_maps_ids_and_times() {
    let l = loaded("complete.json");
    assert_eq!(l.events.len(), 3);
    assert!(l.cut_off_at.is_none());
    assert!(l.notes.is_empty());
    let start = &l.events[1];
    assert!(start.is("URL_REQUEST_START_JOB"));
    assert_eq!(start.source_type.as_deref(), Some("URL_REQUEST"));
    assert_eq!(start.phase.as_deref(), Some("PHASE_BEGIN"));
    assert_eq!(start.params["method"], "GET");
    assert_eq!(
        l.wall_time(start.time).unwrap().timestamp_millis(),
        1_767_225_600_101
    );
}

#[test]
fn cut_mid_event_keeps_complete_events() {
    let l = loaded("cut.json");
    assert_eq!(l.events.len(), 2);
    assert_eq!(l.cut_off_at.unwrap().timestamp_millis(), 1_767_225_600_101);
    assert!(l.notes[0].starts_with("log was cut off; recovered up to"));
}

#[test]
fn crlf_line_ends_parse() {
    assert_eq!(loaded("crlf.json").events.len(), 3);
}

#[test]
fn unknown_type_id_is_kept_as_unknown() {
    let l = loaded("unknown_type.json");
    let e = &l.events[2];
    assert_eq!(e.kind, None);
    assert_eq!(e.kind_id, 999);
    assert_eq!(e.source_type, None);
}

#[test]
fn ndjson_is_skipped_with_reason() {
    let Load::Skipped(reason) = load_file(&fixture("ndjson.json")) else {
        panic!("NDJSON must be skipped");
    };
    assert!(reason.contains("NDJSON"));
}

#[expect(clippy::panic, reason = "test helper: a loaded input fails the test")]
fn skipped(bytes: &[u8]) -> String {
    match load(bytes) {
        Load::Skipped(reason) => reason,
        Load::Loaded(l) => panic!("loaded {} events", l.events.len()),
    }
}

#[expect(
    clippy::unwrap_used,
    reason = "test helper: a missing fixture fails the test"
)]
fn complete() -> String {
    std::fs::read_to_string(fixture("complete.json")).unwrap()
}

#[test]
fn not_a_netlog_unknown_version_or_bad_constants_is_skipped_with_reason() {
    for bytes in [&b""[..], b"<html>", b"[1,2,3]", b"{\"events\":[]}"] {
        assert!(skipped(bytes).contains("not a NetLog"));
    }
    let v2 = complete().replace("\"logFormatVersion\":1", "\"logFormatVersion\":2");
    assert!(skipped(v2.as_bytes()).contains("format version 2 is not supported"));
    let no_offset = complete().replace("\"timeTickOffset\":\"1767225600000\"", "\"x\":0");
    assert!(skipped(no_offset.as_bytes()).contains("no usable timeTickOffset"));
    assert!(skipped(b"{\"constants\":{\"logEventTypes\":{").contains("cut off inside constants"));
    assert!(skipped(b"{\"constants\":[1,2]}").contains("constants are not valid"));
}

#[test]
fn every_prefix_is_loaded_or_skipped_and_never_invents_events() {
    let text = complete();
    for cut in 0..text.len() {
        if let Load::Loaded(l) = load(&text.as_bytes()[..cut]) {
            assert!(l.events.len() <= 3, "{cut}");
        }
    }
}

#[test]
fn events_without_type_source_or_time_are_counted_and_skipped() {
    let text = complete().replace(
        "\"events\": [\n",
        "\"events\": [\n{\"phase\":1,\"time\":\"100\",\"type\":1},\n{\"source\":{\"id\":1},\"type\":1},\n",
    );
    let Load::Loaded(l) = load(text.as_bytes()) else {
        panic!("must load");
    };
    assert_eq!(l.events.len(), 3);
    assert_eq!(
        l.notes,
        ["2 events had no usable type, source or time and were skipped"]
    );
}
