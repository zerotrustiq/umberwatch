//! The proxy core every connection shares: session CA, leaf cache, upstream TLS and what was seen.
//! It does not depend on how a stream arrived, so a transparent listener can feed it too.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use core_lib::signatures::Signatures;
use core_lib::{AppId, Observation, matcher};
use rustls::client::danger::ServerCertVerifier;
use rustls::{ClientConfig, ServerConfig};

use crate::InterceptError;
use crate::ca::mint::SessionCa;
use crate::tls::{client, server};
use crate::wire;

/// Cached leaf configs are rebuilt after this long; the CA itself lasts longer.
const LEAF_TTL: Duration = Duration::from_secs(3600);
/// A request is complete once its body ended and its response (or the failure) is known.
const PARTS: u8 = 2;
const NOT_WRITTEN: &str = "requests that could not be written to the raw capture file";

/// Why a host's traffic was passed through without decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum PassReason {
    /// Listed in `[[pinned_hosts]]`.
    Pinned,
    /// The client's handshake failed after our certificate was shown.
    HandshakeFailed,
    /// The handshake completed and the client closed with no request.
    ClosedNoRequest,
}

impl PassReason {
    pub fn text(self) -> &'static str {
        match self {
            Self::Pinned => "listed in pinned_hosts",
            Self::HandshakeFailed => {
                "the app's TLS handshake failed after the session certificate was shown"
            }
            Self::ClosedNoRequest => {
                "the app closed the connection after the handshake with no request (pinning, or an unused connection)"
            }
        }
    }
}

/// What the proxy saw during the session.
#[derive(Debug, Default)]
pub struct Seen {
    pub observations: Vec<Observation>,
    /// Hosts passed through untouched, with the first reason.
    pub passed: BTreeMap<String, PassReason>,
    /// Counted notes for the intercept Coverage.
    pub notes: BTreeMap<String, usize>,
}

pub struct Proxy {
    ca: SessionCa,
    leaves: Mutex<HashMap<String, (Arc<ServerConfig>, Instant)>>,
    upstream_h2: Arc<ClientConfig>,
    upstream_h1: Arc<ClientConfig>,
    sigs: Arc<Signatures>,
    pub(crate) app: AppId,
    /// Where the observations' `RawRef` points: the raw HAR, written at the end.
    pub(crate) raw: PathBuf,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    seen: Seen,
    /// Per observation: the parts still open.
    left: Vec<u8>,
    /// The capture file in `raw/`, appended to as each request completes.
    journal: Option<File>,
}

fn pass_key(host: &str, process: Option<&str>) -> String {
    match process {
        Some(p) => format!("{host} ({p})"),
        None => host.to_owned(),
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Proxy {
    /// `verifier` checks upstream certificates: the OS trust store in a session, test roots in tests.
    /// `journal`: the capture file each completed request is appended to (none in tests).
    pub fn new(
        ca: SessionCa,
        app: AppId,
        raw: PathBuf,
        sigs: Arc<Signatures>,
        verifier: Arc<dyn ServerCertVerifier>,
        journal: Option<File>,
    ) -> Result<Self, InterceptError> {
        let (upstream_h2, upstream_h1) = client::configs(verifier)?;
        Ok(Self {
            ca,
            leaves: Mutex::new(HashMap::new()),
            upstream_h2,
            upstream_h1,
            sigs,
            app,
            raw,
            inner: Mutex::new(Inner {
                journal,
                ..Inner::default()
            }),
        })
    }

    pub fn ca(&self) -> &SessionCa {
        &self.ca
    }

    /// True when this host's traffic goes through untouched: pinned by the rules or by a signal this
    /// session. In system mode a signal is kept per host and sending process.
    pub fn passes(&self, host: &str, process: Option<&str>) -> bool {
        let key = pass_key(host, process);
        let seen = &mut lock(&self.inner).seen;
        if seen.passed.contains_key(&key) {
            return true;
        }
        if matcher::pinned(&self.sigs, &self.app.0, host) {
            seen.passed.insert(key, PassReason::Pinned);
            return true;
        }
        false
    }

    /// Pass this host (from this process, in system mode) through for the rest of the session.
    pub fn mark(&self, host: &str, process: Option<&str>, reason: PassReason) {
        lock(&self.inner)
            .seen
            .passed
            .entry(pass_key(host, process))
            .or_insert(reason);
    }

    pub fn note(&self, note: &'static str) {
        *lock(&self.inner)
            .seen
            .notes
            .entry(note.to_owned())
            .or_default() += 1;
    }

    /// Store an observation; the index lets the body and status be filled in later. Each of its
    /// `PARTS` ends with one `part_done`.
    pub fn push(&self, mut obs: Observation) -> usize {
        let mut inner = lock(&self.inner);
        let index = inner.seen.observations.len();
        obs.raw.offset = index as u64;
        inner.seen.observations.push(obs);
        inner.left.push(PARTS);
        index
    }

    pub fn update(&self, index: usize, f: impl FnOnce(&mut Observation)) {
        if let Some(obs) = lock(&self.inner).seen.observations.get_mut(index) {
            f(obs);
        }
    }

    /// One part of a request ended; after the last one the request is appended to the capture file.
    pub fn part_done(&self, index: usize) {
        let mut guard = lock(&self.inner);
        let Inner {
            seen,
            left,
            journal,
        } = &mut *guard;
        let Some(n) = left.get_mut(index) else {
            return;
        };
        *n = n.saturating_sub(1);
        let (0, Some(file), Some(obs)) = (*n, journal.as_mut(), seen.observations.get(index))
        else {
            return;
        };
        let written = wire::obs_line(obs)
            .is_some_and(|line| file.write_all(format!("{line}\n").as_bytes()).is_ok());
        if !written {
            *seen.notes.entry(NOT_WRITTEN.to_owned()).or_default() += 1;
        }
    }

    /// Everything seen so far; the proxy keeps running with an empty record.
    pub fn take(&self) -> Seen {
        let mut inner = lock(&self.inner);
        inner.left.clear();
        std::mem::take(&mut inner.seen)
    }

    /// A server config presenting a leaf for `host`, minted once and cached.
    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>, InterceptError> {
        if let Some((cfg, made)) = lock(&self.leaves).get(host)
            && made.elapsed() < LEAF_TTL
        {
            return Ok(cfg.clone());
        }
        let cfg = server::config(self.ca.leaf(host)?)?;
        lock(&self.leaves).insert(host.to_owned(), (cfg.clone(), Instant::now()));
        Ok(cfg)
    }

    /// Upstream TLS config offering the protocol the app chose: `h2` (with HTTP/1.1 fallback) or HTTP/1.1.
    pub fn upstream(&self, h2: bool) -> Arc<ClientConfig> {
        if h2 {
            self.upstream_h2.clone()
        } else {
            self.upstream_h1.clone()
        }
    }
}
