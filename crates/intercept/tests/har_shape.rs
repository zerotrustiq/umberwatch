//! Phase 6 Task 5.3: the HAR from an intercept capture and the HAR from a record (NetLog) capture
//! have the same shape: the same keys, nesting and value types. Loopback only.

#[cfg(test)]
mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use core_lib::{AppId, RawRef};
use record::har;
use record::netlog::load::{Load, load_file};
use record::netlog::rebuild::rebuild;
use serde_json::Value;

/// Every key path with its value type; array items share one `[]` path.
fn shape(v: &Value, path: &str, out: &mut BTreeSet<String>) {
    let kind = match v {
        Value::Object(map) => {
            for (k, v) in map {
                shape(v, &format!("{path}.{k}"), out);
            }
            return;
        }
        Value::Array(items) => {
            for v in items {
                shape(v, &format!("{path}[]"), out);
            }
            return;
        }
        Value::String(_) => "string",
        Value::Number(_) => "number",
        Value::Bool(_) => "bool",
        Value::Null => "null",
    };
    out.insert(format!("{path}: {kind}"));
}

#[cfg(test)]
fn har_shape(observations: &[core_lib::Observation]) -> BTreeSet<String> {
    let json: Value =
        serde_json::from_str(&har::raw(observations, "umberwatch").to_json().unwrap()).unwrap();
    let mut out = BTreeSet::new();
    shape(&json, "", &mut out);
    out
}

#[test]
fn intercept_har_matches_record_har_in_shape() {
    let dir = tempfile::tempdir().unwrap();
    let (port, upstream_ca) = common::tls_upstream(dir.path());
    let (proxy, running) = common::proxy(dir.path(), &upstream_ca, None);
    let t = common::tunnel(running.port, &format!("{}:{port}", common::HOST));
    common::tls_post(t, &proxy.ca().der, r#"{"via":"intercept"}"#).unwrap();
    running.stop();
    let intercepted = proxy.take().observations;
    assert_eq!(intercepted.len(), 1);

    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/electron/netlog.json");
    let Load::Loaded(log) = load_file(&fixture) else {
        panic!("fixture skipped");
    };
    let raw = RawRef {
        path: Path::new("netlog.json").to_path_buf(),
        offset: 0,
        sha256: [0; 32],
    };
    let (recorded, _) = rebuild(&log, &AppId("test".to_owned()), &raw);
    assert_eq!(recorded.len(), 1);

    assert_eq!(har_shape(&intercepted), har_shape(&recorded));
}
