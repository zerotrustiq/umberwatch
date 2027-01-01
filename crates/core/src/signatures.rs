//! `crates/core/rules/signatures.toml`: schema, embedding and load-time checks.

use std::collections::{BTreeMap, HashSet};

use serde::Deserialize;

use crate::FieldKind;

const SIGNATURES_TOML: &str = include_str!("../rules/signatures.toml");

#[derive(Debug, thiserror::Error)]
pub enum SignatureError {
    #[error("signatures.toml is not valid: {0}")]
    Parse(String),
    #[error("signature {0} has no evidence_url")]
    MissingEvidence(String),
    #[error("signature id {0} is used twice")]
    DuplicateId(String),
    #[error("signature {0} has no host or cname_suffix to match")]
    NoMatcher(String),
    #[error("signature {0} has an empty string or path to match")]
    Empty(String),
    #[error("local_trace {0} path must be relative and stay inside the app's home")]
    BadPath(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signatures {
    #[serde(default)]
    pub tracker: Vec<Tracker>,
    #[serde(default)]
    pub vendors: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub code_string: Vec<CodeString>,
    #[serde(default)]
    pub local_trace: Vec<LocalTrace>,
    #[serde(default)]
    pub pinned_hosts: Vec<PinnedHost>,
}

/// Hosts known to reject a certificate from another CA: intercept passes them through from the first connection.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedHost {
    pub id: String,
    #[serde(default)]
    pub apps: Vec<String>,
    /// Exact host names, or `*.domain` for the domain and its subdomains.
    pub hosts: Vec<String>,
    #[serde(default)]
    pub evidence_url: Vec<String>,
}

/// Strings searched for in the packed bytes of every `.asar`. A hit means code present, never sent or ran.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeString {
    pub id: String,
    #[serde(default)]
    pub apps: Vec<String>,
    pub strings: Vec<String>,
    #[serde(default)]
    pub evidence_url: Vec<String>,
}

/// A folder an app leaves on disk, relative to the app's home from `apps.toml`. Only its metadata is read.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalTrace {
    pub id: String,
    #[serde(default)]
    pub apps: Vec<String>,
    pub path: String,
    /// What the folder's presence means, as a fact.
    pub meaning: String,
    /// How many days the app keeps the files, when the source states it.
    pub keep_days: Option<u32>,
    #[serde(default)]
    pub evidence_url: Vec<String>,
}

/// True when an entry with this `apps` list applies to `app`; empty means every app.
pub fn applies(apps: &[String], app: &str) -> bool {
    apps.is_empty() || apps.iter().any(|a| a == app)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tracker {
    pub id: String,
    pub entity: String,
    #[serde(default)]
    pub evidence_url: Vec<String>,
    /// App ids this entry applies to; empty means every app.
    #[serde(default)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub cname_suffix: Vec<String>,
    #[serde(default)]
    pub path_prefix: Vec<String>,
    /// Event names; when set, one decoded field value must equal one of them.
    #[serde(default)]
    pub event: Vec<String>,
    #[serde(default)]
    pub fields: TrackerFields,
    pub report_text: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackerFields {
    #[serde(default)]
    pub public: Vec<String>,
    #[serde(default)]
    pub user_content: Vec<String>,
    #[serde(default)]
    pub identifier: Vec<String>,
}

impl TrackerFields {
    /// Kind of a field, by its name or the last segment of a dotted JSON path.
    pub fn kind(&self, name: &str) -> FieldKind {
        let leaf = name.rsplit('.').next().unwrap_or(name);
        let has = |list: &[String]| list.iter().any(|n| n == name || n == leaf);
        if has(&self.identifier) {
            FieldKind::Identifier
        } else if has(&self.user_content) {
            FieldKind::UserContent
        } else if has(&self.public) {
            FieldKind::Public
        } else {
            FieldKind::Unclassified
        }
    }
}

impl Signatures {
    /// The file shipped in the binary.
    pub fn embedded() -> Result<Self, SignatureError> {
        Self::parse(SIGNATURES_TOML)
    }

    pub fn parse(text: &str) -> Result<Self, SignatureError> {
        let sigs: Self = toml::from_str(text).map_err(|e| SignatureError::Parse(e.to_string()))?;
        let mut ids = HashSet::new();
        let entries = sigs
            .tracker
            .iter()
            .map(|t| (&t.id, &t.evidence_url))
            .chain(sigs.code_string.iter().map(|c| (&c.id, &c.evidence_url)))
            .chain(sigs.local_trace.iter().map(|l| (&l.id, &l.evidence_url)))
            .chain(sigs.pinned_hosts.iter().map(|p| (&p.id, &p.evidence_url)));
        for (id, urls) in entries {
            if urls.iter().all(|u| u.trim().is_empty()) {
                return Err(SignatureError::MissingEvidence(id.clone()));
            }
            if !ids.insert(id.as_str()) {
                return Err(SignatureError::DuplicateId(id.clone()));
            }
        }
        for t in &sigs.tracker {
            if t.hosts.is_empty() && t.cname_suffix.is_empty() {
                return Err(SignatureError::NoMatcher(t.id.clone()));
            }
        }
        for p in &sigs.pinned_hosts {
            if p.hosts.is_empty() || p.hosts.iter().any(String::is_empty) {
                return Err(SignatureError::Empty(p.id.clone()));
            }
        }
        for c in &sigs.code_string {
            if c.strings.is_empty() || c.strings.iter().any(String::is_empty) {
                return Err(SignatureError::Empty(c.id.clone()));
            }
        }
        for l in &sigs.local_trace {
            let path = std::path::Path::new(&l.path);
            if l.path.is_empty() {
                return Err(SignatureError::Empty(l.id.clone()));
            }
            let inside = path
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)));
            if !inside {
                return Err(SignatureError::BadPath(l.id.clone()));
            }
        }
        Ok(sigs)
    }
}
