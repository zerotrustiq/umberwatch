//! HAR 1.2 from Observations. `raw/` gets the full file; `share/` gets one built from `Redacted<Report>`.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use core_lib::Observation;
use core_lib::redact::Redacted;
use core_lib::report::Report;
use serde::Serialize;

/// File name of the HAR in both `raw/` and `share/`.
pub const FILE: &str = "requests.har";

#[derive(Debug, Serialize)]
pub struct Har {
    log: Log,
}

#[derive(Debug, Serialize)]
struct Log {
    version: &'static str,
    creator: Creator,
    entries: Vec<Entry>,
}

#[derive(Debug, Serialize)]
struct Creator {
    name: String,
    version: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    started_date_time: String,
    time: f64,
    request: Request,
    response: Response,
    cache: Empty,
    timings: Timings,
}

#[derive(Debug, Serialize)]
struct Empty {}

#[derive(Debug, Serialize)]
struct NameValue {
    name: String,
    value: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    method: String,
    url: String,
    http_version: String,
    cookies: Vec<NameValue>,
    headers: Vec<NameValue>,
    query_string: Vec<NameValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    post_data: Option<PostData>,
    headers_size: i64,
    body_size: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PostData {
    mime_type: String,
    text: String,
    /// HAR custom field: `text` holds base64 of a body that is not UTF-8.
    #[serde(rename = "_encoding", skip_serializing_if = "Option::is_none")]
    encoding: Option<&'static str>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Response {
    status: u16,
    status_text: String,
    http_version: String,
    cookies: Vec<NameValue>,
    headers: Vec<NameValue>,
    content: Content,
    #[serde(rename = "redirectURL")]
    redirect_url: String,
    headers_size: i64,
    body_size: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Content {
    size: i64,
    mime_type: String,
}

/// Never negative: the sources have no timing data.
#[derive(Debug, Serialize)]
struct Timings {
    send: f64,
    wait: f64,
    receive: f64,
}

/// The full HAR, for `raw/` only.
pub fn raw(observations: &[Observation], creator: &str) -> Har {
    build(observations.iter(), creator)
}

/// The HAR for `share/`, from redacted data only.
pub fn share(report: &Redacted<Report>, creator: &str) -> Har {
    build(report.get().requests.iter().map(|r| &r.obs), creator)
}

fn build<'a>(observations: impl Iterator<Item = &'a Observation>, creator: &str) -> Har {
    Har {
        log: Log {
            version: "1.2",
            creator: Creator {
                name: creator.to_owned(),
                version: env!("CARGO_PKG_VERSION"),
            },
            entries: observations.map(entry).collect(),
        },
    }
}

fn nv(name: &str, value: &str) -> NameValue {
    NameValue {
        name: name.to_owned(),
        value: value.to_owned(),
    }
}

fn entry(o: &Observation) -> Entry {
    let http_version = o.http_version.unwrap_or("unknown").to_owned();
    let post_data = o.body.as_ref().map(|b| {
        let (text, encoding) = match std::str::from_utf8(b) {
            Ok(t) => (t.to_owned(), None),
            Err(_) => (STANDARD.encode(b), Some("base64")),
        };
        PostData {
            mime_type: o.header("content-type").unwrap_or_default().to_owned(),
            text,
            encoding,
        }
    });
    Entry {
        started_date_time: o
            .time
            .map_or_else(|| "1970-01-01T00:00:00Z".to_owned(), |t| t.to_rfc3339()),
        time: 0.0,
        request: Request {
            method: o.method.clone().unwrap_or_default(),
            url: o.url.as_ref().map(ToString::to_string).unwrap_or_default(),
            http_version,
            cookies: Vec::new(),
            headers: o.req_headers.iter().map(|(n, v)| nv(n, v)).collect(),
            query_string: o
                .url
                .as_ref()
                .map(|u| u.query_pairs().map(|(k, v)| nv(&k, &v)).collect())
                .unwrap_or_default(),
            body_size: o
                .body
                .as_ref()
                .map_or(0, |b| i64::try_from(b.len()).unwrap_or(i64::MAX)),
            post_data,
            headers_size: -1,
        },
        response: Response {
            status: o.status.unwrap_or(0),
            status_text: String::new(),
            http_version: String::new(),
            cookies: Vec::new(),
            headers: Vec::new(),
            content: Content {
                size: -1,
                mime_type: String::new(),
            },
            redirect_url: String::new(),
            headers_size: -1,
            body_size: -1,
        },
        cache: Empty {},
        timings: Timings {
            send: 0.0,
            wait: 0.0,
            receive: 0.0,
        },
    }
}

impl Har {
    pub fn to_json(&self) -> serde_json::Result<String> {
        serde_json::to_string_pretty(self)
    }
}
