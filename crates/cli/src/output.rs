//! Run-folder writing shared by record and scan: raw HAR, the redacted share/ files, the manifest.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};
use cli::report::{json, markdown, terminal};
use core_lib::redact::Redacted;
use core_lib::report::Report;
use core_lib::store::{self, RunDir};
use core_lib::{Observation, Platform};
use record::har;

const BIN: &str = "umberwatch";
const HAR: &str = har::FILE;

pub fn write_file(platform: &dyn Platform, path: &Path, text: &str) -> Result<()> {
    store::write_atomic(platform, path, text.as_bytes())
        .with_context(|| format!("writing {}", path.display()))
}

/// The unredacted requests, into the owner-only raw/ folder. Call before the pipeline takes them.
pub fn raw(platform: &dyn Platform, run: &RunDir, observations: &[Observation]) -> Result<()> {
    write_file(
        platform,
        &run.raw.join(HAR),
        &har::raw(observations, BIN).to_json()?,
    )
}

/// The redacted report into share/, then the manifest, the terminal summary and the folder paths.
pub fn share(
    platform: &dyn Platform,
    run: &RunDir,
    redacted: &Redacted<Report>,
    out: &mut impl Write,
) -> Result<()> {
    let share = &run.share;
    write_file(
        platform,
        &share.join("report.md"),
        &markdown::render(redacted),
    )?;
    write_file(
        platform,
        &share.join("report.json"),
        &json::render(redacted)?,
    )?;
    write_file(
        platform,
        &share.join(HAR),
        &har::share(redacted, BIN).to_json()?,
    )?;
    store::write_manifest(platform, &run.root).context("writing the run manifest")?;
    terminal::write(&mut anstream::stdout(), redacted)?;
    writeln!(out, "Share folder (redacted): {}", share.display())?;
    writeln!(out, "Raw folder (owner-only): {}", run.raw.display())?;
    Ok(())
}
