//! What the proxy saw as one JSON object per line: each request in the capture file in `raw/` as it
//! completes, and the capture child's passed hosts and notes sent to the parent when it stops. Both
//! are read back capped and checked like any input.

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use core_lib::{AppId, Evidence, Observation, RawRef, SourceKind};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::state::{PassReason, Seen};

/// A request body is at most 1 MiB, so a line is well under this.
pub const MAX_LINE: usize = 4 << 20;

#[derive(Debug, Serialize, Deserialize)]
pub struct WireObs {
    time: Option<String>,
    method: Option<String>,
    url: Option<String>,
    status: Option<u16>,
    http_version: Option<String>,
    headers: Vec<(String, String)>,
    body: Option<String>,
    process: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Line {
    Obs(WireObs),
    Passed(String, PassReason),
    Note(String, usize),
}

/// One observation as a line: the capture file in `raw/` holds one per completed request.
pub fn obs_line(o: &Observation) -> Option<String> {
    serde_json::to_string(&Line::Obs(WireObs {
        time: o.time.map(|t| t.to_rfc3339()),
        method: o.method.clone(),
        url: o.url.as_ref().map(Url::to_string),
        status: o.status,
        http_version: o.http_version.map(str::to_owned),
        headers: o.req_headers.clone(),
        body: o.body.as_ref().map(|b| STANDARD.encode(b)),
        process: o.process.clone(),
    }))
    .ok()
}

/// The passed hosts and notes of `seen`; its requests are already in the capture file.
pub fn encode(seen: &Seen) -> Vec<String> {
    let passed = seen.passed.iter().map(|(k, r)| Line::Passed(k.clone(), *r));
    let notes = seen.notes.iter().map(|(n, c)| Line::Note(n.clone(), *c));
    passed
        .chain(notes)
        .filter_map(|l| serde_json::to_string(&l).ok())
        .collect()
}

/// Add one line to `seen`. False when the line is not ours (too long, not JSON, bad base64).
pub fn decode(line: &str, app: &AppId, har: &Path, seen: &mut Seen) -> bool {
    if line.len() > MAX_LINE {
        return false;
    }
    match serde_json::from_str::<Line>(line) {
        Ok(Line::Obs(w)) => match observation(w, app, har, seen.observations.len()) {
            Some(o) => seen.observations.push(o),
            None => return false,
        },
        Ok(Line::Passed(key, reason)) => {
            seen.passed.entry(key).or_insert(reason);
        }
        Ok(Line::Note(note, count)) => *seen.notes.entry(note).or_default() += count,
        Err(_) => return false,
    }
    true
}

fn observation(w: WireObs, app: &AppId, har: &Path, index: usize) -> Option<Observation> {
    let body = match w.body {
        Some(b) => Some(STANDARD.decode(b).ok()?),
        None => None,
    };
    Some(Observation {
        app: app.clone(),
        source: SourceKind::Intercept,
        time: w
            .time
            .and_then(|t| DateTime::parse_from_rfc3339(&t).ok())
            .map(|t| t.with_timezone(&Utc)),
        method: w.method,
        url: w.url.and_then(|u| Url::parse(&u).ok()),
        status: w.status,
        http_version: Some(match w.http_version.as_deref() {
            Some("h2") => "h2",
            Some("HTTP/1.0") => "HTTP/1.0",
            _ => "HTTP/1.1",
        }),
        req_headers: w.headers,
        body,
        evidence: Evidence::RequestCaptured,
        raw: RawRef {
            path: har.to_path_buf(),
            offset: index as u64,
            sha256: [0; 32],
        },
        process: w.process,
    })
}
