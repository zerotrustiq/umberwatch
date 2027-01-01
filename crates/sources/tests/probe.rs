//! Probe fixture (Phase 5 Task 6.2, tech spec §12): the page in tests/fixtures/probe sends 7 requests.
//! Scan must give 3 RequestStored (the cacheable GETs) and 4 NotObservable (no-store GET, fetch POST,
//! sendBeacon, keepalive POST). CI builds the cache with tests/fixtures/probe/run.sh and sets
//! `UMBERWATCH_PROBE_CACHE` to its folder; Simple or blockfile, by folder contents.

use std::path::Path;

use core_lib::{AppId, Evidence, SourceKind};
use sources::cache::discover::{Backend, backend};
use sources::cache::{self, CacheRead};

const STORED: [&str; 3] = ["/get/1", "/get/2", "/get/3"];
const NOT_STORED: [&str; 4] = ["/nostore", "/post", "/beacon", "/keepalive"];

#[test]
fn probe_gives_3_request_stored_and_4_not_observable() {
    let Some(dir) = std::env::var_os("UMBERWATCH_PROBE_CACHE") else {
        eprintln!(
            "skipped: set UMBERWATCH_PROBE_CACHE to the cache folder made by tests/fixtures/probe/run.sh"
        );
        return;
    };
    let dir = Path::new(&dir);
    let app = AppId("probe".to_owned());
    let mut out = match backend(dir) {
        Some(Backend::Simple) => {
            let mut out = CacheRead::new(SourceKind::CacheSimple);
            cache::simple::read(dir, &app, &mut out);
            out
        }
        Some(Backend::Blockfile) => {
            let mut out = CacheRead::new(SourceKind::CacheBlockfile);
            cache::blockfile::read(dir, &app, &core_lib::platform::current(), &mut out);
            out
        }
        other => panic!("no readable cache backend in {}: {other:?}", dir.display()),
    };
    out.finish();
    let cached = |path: &str| {
        out.observations.iter().any(|o| {
            o.evidence == Evidence::RequestStored
                && o.url.as_ref().is_some_and(|u| u.path() == path)
        })
    };
    let stored = STORED
        .iter()
        .chain(&NOT_STORED)
        .filter(|p| cached(p))
        .count();
    let not_observable = STORED
        .iter()
        .chain(&NOT_STORED)
        .filter(|p| !cached(p))
        .count();
    assert_eq!(
        (stored, not_observable),
        (3, 4),
        "{:?}",
        out.coverage.cannot_see
    );
    assert!(STORED.iter().all(|p| cached(p)));
}
