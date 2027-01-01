//! Each decrypted request becomes a RequestCaptured Observation; its body is teed up to a cap.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_lib::{Evidence, Observation, RawRef, SourceKind};
use http::{HeaderMap, Version};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use url::Url;

use crate::state::Proxy;

/// Request bodies are kept up to this many bytes; the rest is forwarded without capture.
pub const BODY_CAP: usize = 1 << 20;
const TRUNCATED: &str = "request bodies longer than 1 MiB, captured up to 1 MiB";

pub(crate) fn headers(map: &HeaderMap) -> Vec<(String, String)> {
    map.iter()
        .map(|(n, v)| {
            (
                n.as_str().to_owned(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect()
}

fn version(v: Version) -> &'static str {
    match v {
        Version::HTTP_2 => "h2",
        Version::HTTP_10 => "HTTP/1.0",
        _ => "HTTP/1.1",
    }
}

/// The Observation for a request head. The body, trailers and status are filled in later.
pub(crate) fn observation(
    proxy: &Proxy,
    parts: &http::request::Parts,
    url: Option<Url>,
    process: Option<String>,
) -> Observation {
    Observation {
        process,
        app: proxy.app.clone(),
        source: SourceKind::Intercept,
        time: Some(DateTime::<Utc>::from(std::time::SystemTime::now())),
        method: Some(parts.method.to_string()),
        url,
        status: None,
        http_version: Some(version(parts.version)),
        req_headers: headers(&parts.headers),
        body: None,
        evidence: Evidence::RequestCaptured,
        // Offset is the HAR entry index and the hash is the raw HAR's, both set once it is written.
        raw: RawRef {
            path: proxy.raw.clone(),
            offset: 0,
            sha256: [0; 32],
        },
    }
}

/// Forwards the request body unchanged and keeps a copy of its first `BODY_CAP` bytes and its trailers.
pub(crate) struct Tee {
    inner: Incoming,
    proxy: Arc<Proxy>,
    index: usize,
    kept: Vec<u8>,
    truncated: bool,
    trailers: Vec<(String, String)>,
    done: bool,
}

impl Tee {
    pub(crate) fn new(inner: Incoming, proxy: Arc<Proxy>, index: usize) -> Self {
        Self {
            inner,
            proxy,
            index,
            kept: Vec::new(),
            truncated: false,
            trailers: Vec::new(),
            done: false,
        }
    }

    fn keep(&mut self, data: &Bytes) {
        let room = BODY_CAP.saturating_sub(self.kept.len());
        if data.len() > room {
            self.truncated = true;
        }
        self.kept
            .extend_from_slice(data.get(..data.len().min(room)).unwrap_or_default());
    }

    /// Once, at the end of the body or when it is dropped early: store what was kept. This ends the
    /// request's body part.
    fn finish(&mut self) {
        if std::mem::replace(&mut self.done, true) {
            return;
        }
        let body = std::mem::take(&mut self.kept);
        let trailers = std::mem::take(&mut self.trailers);
        self.proxy.update(self.index, |o| {
            if !body.is_empty() {
                o.body = Some(body);
            }
            o.req_headers.extend(trailers);
        });
        if self.truncated {
            self.proxy.note(TRUNCATED);
        }
        self.proxy.part_done(self.index);
    }
}

impl Body for Tee {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = &mut *self;
        let frame = ready!(Pin::new(&mut this.inner).poll_frame(cx));
        match &frame {
            Some(Ok(f)) => {
                if let Some(data) = f.data_ref() {
                    this.keep(data);
                } else if let Some(t) = f.trailers_ref() {
                    this.trailers.extend(headers(t));
                }
            }
            None => this.finish(),
            Some(Err(_)) => {}
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Tee {
    fn drop(&mut self) {
        self.finish();
    }
}
