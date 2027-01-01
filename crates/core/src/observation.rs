use std::path::PathBuf;

use chrono::{DateTime, Utc};
use url::Url;

use crate::Evidence;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AppId(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceKind {
    CacheSimple,
    CacheBlockfile,
    NetLog,
    Intercept,
    Install,
    Footprints,
    /// The app's own log files.
    Logs,
    Fuses,
    Discovery,
    /// Host owner lookups (not a file source).
    Owner,
}

impl SourceKind {
    pub fn id(self) -> &'static str {
        match self {
            Self::CacheSimple => "cache_simple",
            Self::CacheBlockfile => "cache_blockfile",
            Self::NetLog => "netlog",
            Self::Intercept => "intercept",
            Self::Install => "install",
            Self::Footprints => "footprints",
            Self::Logs => "logs",
            Self::Fuses => "fuses",
            Self::Discovery => "discovery",
            Self::Owner => "owner",
        }
    }
}

/// Where an observation came from: file path, byte offset and SHA-256 of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRef {
    pub path: PathBuf,
    pub offset: u64,
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct Observation {
    pub app: AppId,
    pub source: SourceKind,
    pub time: Option<DateTime<Utc>>,
    pub method: Option<String>,
    pub url: Option<Url>,
    pub status: Option<u16>,
    /// `HTTP/1.1`, `h2` or `h3`, when the source knows it.
    pub http_version: Option<&'static str>,
    pub req_headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub evidence: Evidence,
    pub raw: RawRef,
    /// `record --system`: the sending process's name (file name only), or "unknown process".
    pub process: Option<String>,
}

impl Observation {
    /// First request header with this name, compared case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.req_headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// True when the body has a `Content-Encoding` other than `identity`, so it can't be read as text.
    pub fn body_encoded(&self) -> bool {
        self.header("content-encoding")
            .is_some_and(|v| !v.trim().eq_ignore_ascii_case("identity"))
    }
}
