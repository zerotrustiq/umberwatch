//! Codex local checks (ChatGPT desktop): `base = "codex_home"` traces (`trace.rs`) and the
//! `[analytics] enabled` value in `config.toml`. Trace files hold the user's own code: never opened.

use std::path::Path;

use core_lib::apps::{AppEntry, expand};
use core_lib::signatures::{Signatures, TraceBase};
use core_lib::{Coverage, SourceKind};

use super::Check;
use super::trace::{trace_check, traces};
use crate::discover::{Env, read_capped};

const CONFIG_CAP: u64 = 1 << 20;

/// None when the app has no Codex home candidates.
pub fn check(app: &AppEntry, os: &str, env: Env<'_>, sigs: &Signatures) -> Option<Check> {
    if app.codex_home.is_empty() {
        return None;
    }
    let candidates: Vec<&str> = app
        .codex_home
        .iter()
        .filter(|c| c.os == os)
        .map(|c| c.path.as_str())
        .collect();
    let mut coverage = Coverage::empty(SourceKind::Footprints);
    if os != "macos" {
        coverage
            .cannot_see
            .push("Codex home location is not verified on this OS".to_owned());
    }
    let Some(home) = candidates.iter().find_map(|c| expand(c, env)) else {
        coverage
            .cannot_see
            .push("Codex home: no candidate for this OS could be expanded".to_owned());
        return Some(Check {
            findings: Vec::new(),
            coverage,
            notes: Vec::new(),
        });
    };
    let mut findings = Vec::new();
    for trace in traces(sigs, &app.id, TraceBase::CodexHome) {
        findings.extend(trace_check(trace, &home, &mut coverage));
    }
    let notes = vec![format!(
        "Codex analytics setting ([analytics] enabled in config.toml): {}. Account training settings live on the server: not checked.",
        analytics(&home.join("config.toml"), &mut coverage)
    )];
    Some(Check {
        findings,
        coverage,
        notes,
    })
}

/// "on", "off", "not set", or "unknown" with the reason recorded in Coverage.
fn analytics(path: &Path, coverage: &mut Coverage) -> &'static str {
    if !path.is_file() {
        return "not set";
    }
    let text = match read_capped(path, CONFIG_CAP)
        .and_then(|b| String::from_utf8(b).map_err(|e| format!("{}: {e}", path.display())))
    {
        Ok(t) => t,
        Err(e) => {
            coverage
                .cannot_see
                .push(format!("config.toml skipped: {e}"));
            return "unknown";
        }
    };
    match toml::from_str::<toml::Table>(&text) {
        Ok(table) => match table
            .get("analytics")
            .and_then(|a| a.get("enabled"))
            .and_then(toml::Value::as_bool)
        {
            Some(true) => "on",
            Some(false) => "off",
            None => "not set",
        },
        Err(e) => {
            coverage.cannot_see.push(format!(
                "config.toml skipped: not valid TOML ({})",
                e.message()
            ));
            "unknown"
        }
    }
}
