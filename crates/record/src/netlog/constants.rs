//! The NetLog `constants` block: only the fields the loader needs. Every id is mapped through the file's
//! own tables, never hardcoded.

use std::collections::HashMap;
use std::sync::Arc;

use serde::Deserialize;

pub const FORMAT_VERSION: i64 = 1;

#[derive(Deserialize)]
pub(crate) struct RawConstants {
    #[serde(rename = "logFormatVersion")]
    log_format_version: Option<i64>,
    #[serde(rename = "logEventTypes", default)]
    log_event_types: HashMap<String, u32>,
    #[serde(rename = "logEventPhase", default)]
    log_event_phase: HashMap<String, u32>,
    #[serde(rename = "logSourceType", default)]
    log_source_type: HashMap<String, u32>,
    /// Chromium writes it as a string of milliseconds.
    #[serde(rename = "timeTickOffset")]
    time_tick_offset: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default)]
pub struct Constants {
    pub event_types: HashMap<u32, Arc<str>>,
    pub phases: HashMap<u32, Arc<str>>,
    pub source_types: HashMap<u32, Arc<str>>,
    /// Milliseconds to add to an event `time` to get Unix wall-clock milliseconds.
    pub time_tick_offset: i64,
}

fn invert(map: HashMap<String, u32>) -> HashMap<u32, Arc<str>> {
    map.into_iter()
        .map(|(name, id)| (id, Arc::from(name)))
        .collect()
}

/// A JSON number or a string holding one.
pub(crate) fn lenient_i64(v: &serde_json::Value) -> Option<i64> {
    v.as_i64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

impl RawConstants {
    /// Gate on `logFormatVersion == 1`; an unknown version is a reason to skip the file.
    pub(crate) fn check(self) -> Result<Constants, String> {
        match self.log_format_version {
            Some(FORMAT_VERSION) => {}
            Some(v) => {
                return Err(format!(
                    "NetLog format version {v} is not supported (expected 1)"
                ));
            }
            None => return Err("NetLog constants have no logFormatVersion".to_owned()),
        }
        let time_tick_offset = self
            .time_tick_offset
            .as_ref()
            .and_then(lenient_i64)
            .ok_or("NetLog constants have no usable timeTickOffset")?;
        Ok(Constants {
            event_types: invert(self.log_event_types),
            phases: invert(self.log_event_phase),
            source_types: invert(self.log_source_type),
            time_tick_offset,
        })
    }
}
