//! Each captured request is in the owner-only capture file in `raw/` while the proxy still runs, so
//! a killed run keeps it; the report is built from that file. Loopback only.

#[cfg(test)]
mod common;

use std::io::Write;
use std::time::{Duration, Instant};

use core_lib::AppId;
use intercept::journal;

#[test]
fn completed_request_is_on_disk_before_the_stop_and_read_back_from_it() {
    let dir = tempfile::tempdir().unwrap();
    let (port, upstream_ca) = common::tls_upstream(dir.path());
    let path = dir.path().join(journal::FILE);
    let file = journal::create(&core_lib::platform::current(), &path).unwrap();
    let (proxy, running) = common::proxy(dir.path(), &upstream_ca, Some(file));
    let t = common::tunnel(running.port, &format!("{}:{port}", common::HOST));
    common::tls_post(t, &proxy.ca().der, r#"{"n":1}"#).unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while std::fs::read_to_string(&path).unwrap().lines().count() == 0 && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    running.stop();
    let mut seen = proxy.take();
    // A run killed while writing leaves a torn last line.
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    f.write_all(br#"{"obs":{"time":"#).unwrap();
    let har = dir.path().join("requests.har");
    journal::load(&path, &AppId("test".to_owned()), &har, &mut seen);
    assert_eq!(seen.observations.len(), 1);
    let obs = &seen.observations[0];
    assert_eq!(obs.body.as_deref(), Some(br#"{"n":1}"#.as_slice()));
    assert_eq!(obs.status, Some(200));
    assert_eq!((obs.raw.path.as_path(), obs.raw.offset), (har.as_path(), 0));
    let torn = seen
        .notes
        .iter()
        .find(|(k, _)| k.starts_with("lines of the raw capture file"));
    assert_eq!(torn.map(|(_, n)| *n), Some(1), "{:?}", seen.notes);
}
