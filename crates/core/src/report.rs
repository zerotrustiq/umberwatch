//! The model every writer reads, once redaction has turned it into `Redacted<Report>`.

use crate::{Coverage, Field, Finding, Lookup, Observation, Owner};

/// One captured request and its decoded, classified fields.
#[derive(Debug, Clone)]
pub struct Request {
    pub obs: Observation,
    pub fields: Vec<Field>,
}

#[derive(Debug, Clone, Default)]
pub struct Report {
    /// App display name.
    pub app: String,
    pub command: String,
    pub offline: bool,
    pub requests: Vec<Request>,
    pub findings: Vec<Finding>,
    pub owners: Vec<Owner>,
    pub lookups: Vec<Lookup>,
    pub coverage: Vec<Coverage>,
    /// Facts about the run itself: mode, duration, protocols used.
    pub notes: Vec<String>,
}
