//! Chromium HTTP cache: the RequestStored Observation, host data and stream 0 decoding shared by
//! both backends. `simple` (macOS and Linux) and `blockfile` (Windows) read the files.

pub mod blockfile;
pub mod discover;
pub mod key;
pub mod pickle;
pub mod response_info;
pub mod simple;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use core_lib::{AppId, Coverage, Evidence, Observation, RawRef, SourceKind};

use response_info::ResponseInfo;

/// Entry files above this size are counted and not read (bodies are never needed whole).
pub const MAX_ENTRY_FILE: u64 = 64 << 20;
const NOT_STORED: &str = "POST bodies, no-store responses, sendBeacon and keepalive requests are never stored in the cache";

/// What the cache holds about one host: the first stored leaf certificate and every DNS alias.
#[derive(Debug, Clone, Default)]
pub struct HostCache {
    pub cert: Option<Vec<u8>>,
    pub aliases: Vec<String>,
}

/// One backend's result over every cache folder of an app.
#[derive(Debug, Clone)]
pub struct CacheRead {
    pub observations: Vec<Observation>,
    pub hosts: BTreeMap<String, HostCache>,
    pub coverage: Coverage,
    /// Skip and decode reasons with counts, turned into Coverage lines by `finish`.
    pub counts: BTreeMap<String, usize>,
}

impl CacheRead {
    pub fn new(source: SourceKind) -> Self {
        Self {
            observations: Vec::new(),
            hosts: BTreeMap::new(),
            coverage: Coverage::empty(source),
            counts: BTreeMap::new(),
        }
    }

    pub fn count(&mut self, reason: impl Into<String>) {
        self.count_n(reason, 1);
    }

    pub fn count_n(&mut self, reason: impl Into<String>, n: usize) {
        *self.counts.entry(reason.into()).or_default() += n;
    }

    pub fn widen(&mut self, t: DateTime<Utc>) {
        let w = &mut self.coverage.window;
        *w = Some(w.map_or((t, t), |(lo, hi)| (lo.min(t), hi.max(t))));
    }

    /// Build the RequestStored Observation for one entry and keep its host's cached data.
    pub fn add(
        &mut self,
        app: &AppId,
        key: &[u8],
        info: Option<&ResponseInfo>,
        time: Option<DateTime<Utc>>,
        raw: RawRef,
    ) {
        let text = String::from_utf8_lossy(key);
        let parsed = match key::parse(&text) {
            Ok(k) => k,
            Err(e) => {
                self.count(format!("entries skipped, {e}"));
                return;
            }
        };
        if let Some(t) = time {
            self.widen(t);
        }
        if let (Some(host), Some(info)) = (parsed.url.host_str(), info) {
            let h = self.hosts.entry(host.to_owned()).or_default();
            if h.cert.is_none() {
                h.cert.clone_from(&info.leaf_cert);
            }
            for a in &info.dns_aliases {
                if !h.aliases.contains(a) {
                    h.aliases.push(a.clone());
                }
            }
        }
        let method = if parsed.stored_post() { "POST" } else { "GET" };
        self.observations.push(Observation {
            process: None,
            app: app.clone(),
            source: self.coverage.source,
            time,
            method: Some(method.to_owned()),
            url: Some(parsed.url),
            status: info.and_then(|i| i.status),
            http_version: None,
            req_headers: Vec::new(),
            body: None,
            evidence: Evidence::RequestStored,
            raw,
        });
    }

    /// Move the counted reasons into Coverage, with the fixed note on what a cache cannot hold.
    pub fn finish(&mut self) {
        let counts = std::mem::take(&mut self.counts);
        let read_any = !self.observations.is_empty() || !counts.is_empty();
        self.coverage
            .cannot_see
            .extend(counts.into_iter().map(|(r, n)| format!("{r}: {n}")));
        if self.coverage.size_vs_limit.is_some() {
            self.coverage
                .cannot_see
                .push("the size limit is an estimate of the default".to_owned());
        }
        if read_any {
            self.coverage.cannot_see.push(NOT_STORED.to_owned());
        }
    }
}

/// Decode stream 0, counting a failure or an early stop.
pub fn decode_stream0(out: &mut CacheRead, stream0: &[u8]) -> Option<ResponseInfo> {
    match response_info::decode(stream0) {
        Ok(info) => {
            if let Some(why) = info.stopped {
                out.count(format!("response info {why}"));
            }
            if info.zstd_body {
                out.count("bodies stored zstd-compressed, not decoded");
            }
            Some(info)
        }
        Err(e) => {
            out.count(format!("response info not decoded, {e}"));
            None
        }
    }
}
