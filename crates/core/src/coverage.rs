use std::path::PathBuf;

use chrono::{DateTime, Utc};

use crate::SourceKind;

/// What one source looked at. Every source returns one, even when it found nothing.
#[derive(Debug, Clone)]
pub struct Coverage {
    pub source: SourceKind,
    /// Oldest and newest entry dates seen.
    pub window: Option<(DateTime<Utc>, DateTime<Utc>)>,
    /// Bytes used and the size limit, in bytes.
    pub size_vs_limit: Option<(u64, u64)>,
    pub cannot_see: Vec<String>,
    pub not_present: Vec<PathBuf>,
}

impl Coverage {
    pub fn empty(source: SourceKind) -> Self {
        Self {
            source,
            window: None,
            size_vs_limit: None,
            cannot_see: Vec::new(),
            not_present: Vec::new(),
        }
    }
}
