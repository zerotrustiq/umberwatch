//! Rebuild HTTP/1.1 requests (method, URL, headers, body) from NetLog events and decrypted socket bytes.

use std::collections::{HashMap, HashSet, VecDeque};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use core_lib::{AppId, Coverage, Evidence, Observation, RawRef, SourceKind};
use serde_json::Value;
use url::Url;

use super::load::{Event, Loaded};

const START_JOB: &str = "URL_REQUEST_START_JOB";
const SEND_HEADERS: &str = "HTTP_TRANSACTION_SEND_REQUEST_HEADERS";
const SEND_HEADERS_H2: &str = "HTTP_TRANSACTION_HTTP2_SEND_REQUEST_HEADERS";
const SEND_HEADERS_QUIC: &str = "HTTP_TRANSACTION_QUIC_SEND_REQUEST_HEADERS";
const SEND_BODY: &str = "HTTP_TRANSACTION_SEND_REQUEST_BODY";
const SSL_SENT: &str = "SSL_SOCKET_BYTES_SENT";
const PLAIN_SENT: &str = "SOCKET_BYTES_SENT";
const SSL_CONNECT: &str = "SSL_CONNECT";
const MAX_HEADERS: usize = 256;

struct Index<'a> {
    by_source: HashMap<u64, Vec<&'a Event>>,
    source_type: HashMap<u64, &'a str>,
    graph: HashMap<u64, Vec<u64>>,
}

/// `source_dependency` edges in both directions, from every event that has one.
fn index(events: &[Event]) -> Index<'_> {
    let mut ix = Index {
        by_source: HashMap::new(),
        source_type: HashMap::new(),
        graph: HashMap::new(),
    };
    for e in events {
        ix.by_source.entry(e.source_id).or_default().push(e);
        if let Some(t) = e.source_type.as_deref() {
            ix.source_type.entry(e.source_id).or_insert(t);
        }
        let dep = e
            .params
            .get("source_dependency")
            .and_then(|d| d.get("id"))
            .and_then(Value::as_u64);
        if let Some(dep) = dep.filter(|&d| d != e.source_id) {
            ix.graph.entry(e.source_id).or_default().push(dep);
            ix.graph.entry(dep).or_default().push(e.source_id);
        }
    }
    ix
}

impl Index<'_> {
    fn is(&self, source: u64, kind: &str) -> bool {
        self.source_type.get(&source) == Some(&kind)
    }

    /// SOCKET sources reachable from a request, nearest first, without walking through other requests.
    fn sockets_of(&self, request: u64) -> Vec<u64> {
        let mut seen = HashSet::from([request]);
        let mut queue = VecDeque::from([request]);
        let mut out = Vec::new();
        while let Some(node) = queue.pop_front() {
            for &next in self.graph.get(&node).into_iter().flatten() {
                if !seen.insert(next) || self.is(next, "URL_REQUEST") {
                    continue;
                }
                if self.is(next, "SOCKET") {
                    out.push(next);
                }
                queue.push_back(next);
            }
        }
        out
    }

    /// Plaintext sent by a socket, in order. On a TLS socket `SOCKET_BYTES_SENT` is ciphertext, so only
    /// `SSL_SOCKET_BYTES_SENT` is used there.
    fn sent(&self, socket: u64) -> Vec<(usize, Vec<u8>)> {
        let events = self
            .by_source
            .get(&socket)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let tls = events.iter().any(|e| e.is(SSL_SENT) || e.is(SSL_CONNECT));
        let kind = if tls { SSL_SENT } else { PLAIN_SENT };
        events
            .iter()
            .filter(|e| e.is(kind))
            .filter_map(|e| {
                let b64 = e.params.get("bytes")?.as_str()?;
                Some((e.index, STANDARD.decode(b64).ok()?))
            })
            .collect()
    }
}

#[derive(Default)]
struct NotDecoded {
    http2: usize,
    quic: usize,
    websocket: usize,
    upload_missing: usize,
    body_cut: usize,
}

/// Every request in the log as a RequestCaptured observation, plus the NetLog Coverage.
pub fn rebuild(log: &Loaded, app: &AppId, raw: &RawRef) -> (Vec<Observation>, Coverage) {
    let ix = index(&log.events);
    let mut nd = NotDecoded::default();
    let mut out = Vec::new();
    let mut requests: Vec<u64> = ix
        .by_source
        .keys()
        .copied()
        .filter(|&s| ix.is(s, "URL_REQUEST"))
        .collect();
    requests.sort_unstable();
    for source in requests {
        let mut job: Option<(&str, &str, bool)> = None;
        let events = ix
            .by_source
            .get(&source)
            .map(Vec::as_slice)
            .unwrap_or_default();
        for (pos, e) in events.iter().enumerate() {
            if e.is(START_JOB) {
                let p = &e.params;
                let url = p.get("url").and_then(Value::as_str).unwrap_or_default();
                let method = p.get("method").and_then(Value::as_str).unwrap_or_default();
                job = Some((url, method, p.get("upload_id").is_some()));
                continue;
            }
            let h2 = e.is(SEND_HEADERS_H2);
            let quic = e.is(SEND_HEADERS_QUIC);
            if !(e.is(SEND_HEADERS) || h2 || quic) {
                continue;
            }
            let Some((url, method, has_upload)) = job else {
                continue;
            };
            let body_event = events
                .get(pos + 1..)
                .unwrap_or_default()
                .iter()
                .find(|b| b.is(SEND_BODY));
            let wants_body = has_upload || body_event.is_some_and(|b| expects_body(b));
            let body = if h2 || quic {
                if h2 {
                    nd.http2 += 1
                } else {
                    nd.quic += 1
                }
                None
            } else if wants_body {
                find_body(&ix, source, e, &mut nd)
            } else {
                None
            };
            if url.starts_with("ws:") || url.starts_with("wss:") {
                nd.websocket += 1;
            }
            out.push(Observation {
                process: None,
                app: app.clone(),
                source: SourceKind::NetLog,
                time: log.wall_time(e.time),
                method: Some(method.to_owned()).filter(|m| !m.is_empty()),
                url: Url::parse(url).ok(),
                status: None,
                http_version: Some(if h2 {
                    "h2"
                } else if quic {
                    "h3"
                } else {
                    "HTTP/1.1"
                }),
                req_headers: headers(e),
                body,
                evidence: Evidence::RequestCaptured,
                raw: raw.clone(),
            });
        }
    }
    (out, coverage(log, &ix, &nd))
}

fn expects_body(body_event: &Event) -> bool {
    let p = &body_event.params;
    p.get("length")
        .and_then(Value::as_u64)
        .is_some_and(|n| n > 0)
        || p.get("is_chunked").and_then(Value::as_bool) == Some(true)
}

/// `name: value` strings from the headers event.
fn headers(e: &Event) -> Vec<(String, String)> {
    let list = e
        .params
        .get("headers")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    list.iter()
        .filter_map(Value::as_str)
        .map(|h| match h.split_once(':') {
            Some((n, v)) if !n.is_empty() => (n.to_owned(), v.trim_start().to_owned()),
            _ => (h.to_owned(), String::new()),
        })
        .collect()
}

/// The socket whose sent bytes, at or after the headers event, start with this request's line.
fn find_body(
    ix: &Index<'_>,
    request: u64,
    headers_event: &Event,
    nd: &mut NotDecoded,
) -> Option<Vec<u8>> {
    let line = headers_event
        .params
        .get("line")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if line.is_empty() {
        nd.upload_missing += 1;
        return None;
    }
    for socket in ix.sockets_of(request) {
        let sent = ix.sent(socket);
        let Some(start) = sent
            .iter()
            .position(|(i, b)| *i >= headers_event.index && b.starts_with(line.as_bytes()))
        else {
            continue;
        };
        let mut buf = Vec::new();
        for (_, bytes) in sent.iter().skip(start) {
            buf.extend_from_slice(bytes);
            match split_body(&buf) {
                Split::Done(body) => return Some(body),
                Split::Invalid => break,
                Split::NeedMore => {}
            }
        }
        nd.body_cut += 1;
        return None;
    }
    nd.upload_missing += 1;
    None
}

enum Split {
    Done(Vec<u8>),
    NeedMore,
    Invalid,
}

/// Header block end by httparse, then the body by Content-Length or chunked encoding.
fn split_body(buf: &[u8]) -> Split {
    let mut hdrs = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut hdrs);
    let head_len = match req.parse(buf) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => return Split::NeedMore,
        Err(_) => return Split::Invalid,
    };
    let rest = buf.get(head_len..).unwrap_or_default();
    let header = |name: &str| {
        req.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| String::from_utf8_lossy(h.value).trim().to_ascii_lowercase())
    };
    if header("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        return dechunk(rest);
    }
    let Some(len) = header("content-length").and_then(|v| v.parse::<usize>().ok()) else {
        return Split::Done(Vec::new());
    };
    match rest.get(..len) {
        Some(body) => Split::Done(body.to_vec()),
        None => Split::NeedMore,
    }
}

fn dechunk(mut rest: &[u8]) -> Split {
    let mut body = Vec::new();
    loop {
        let (skip, size) = match httparse::parse_chunk_size(rest) {
            Ok(httparse::Status::Complete((skip, size))) => (skip, size),
            Ok(httparse::Status::Partial) => return Split::NeedMore,
            Err(_) => return Split::Invalid,
        };
        if size == 0 {
            return Split::Done(body);
        }
        let Some(size) = usize::try_from(size).ok() else {
            return Split::Invalid;
        };
        let Some(end) = skip.checked_add(size) else {
            return Split::Invalid;
        };
        match (rest.get(skip..end), rest.get(end..)) {
            (Some(chunk), Some(after)) if after.len() >= 2 => {
                body.extend_from_slice(chunk);
                rest = after.get(2..).unwrap_or_default();
            }
            _ => return Split::NeedMore,
        }
    }
}

fn coverage(log: &Loaded, ix: &Index<'_>, nd: &NotDecoded) -> Coverage {
    let mut c = Coverage::empty(SourceKind::NetLog);
    let first = log.events.first().and_then(|e| log.wall_time(e.time));
    let last = log.events.last().and_then(|e| log.wall_time(e.time));
    c.window = first.zip(last);
    c.cannot_see.extend(log.notes.iter().cloned());
    if nd.quic == 0 && ix.source_type.values().any(|t| *t == "QUIC_SESSION") {
        c.cannot_see.push("QUIC traffic not decoded".to_owned());
    }
    for (n, what) in [
        (
            nd.http2,
            "HTTP/2 request bodies not decoded (only lengths are logged)",
        ),
        (nd.quic, "QUIC requests not decoded"),
        (
            nd.websocket,
            "WebSocket payloads not decoded (masked and possibly compressed)",
        ),
        (
            nd.upload_missing,
            "requests with an upload whose socket bytes were not found",
        ),
        (nd.body_cut, "request bodies cut off before their end"),
    ] {
        if n > 0 {
            c.cannot_see.push(format!("{what}: {n}"));
        }
    }
    c
}
