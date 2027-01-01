//! `umberwatch scan`: read the evidence apps left on disk (caches, install changes) for every app
//! found, one run folder per app.

use std::io::Write;

use anyhow::{Context, Result, bail};
use cli::pipeline::{self, Capture};
use core_lib::apps::{AppEntry, AppsFile};
use core_lib::signatures::Signatures;
use core_lib::{Coverage, Observation, Platform, SourceKind, store};
use sources::cache::discover::{Backend, cache_dirs, data_dirs};
use sources::cache::{self, CacheRead};
use sources::discover::discover;
use sources::{fuses, install, logs, storage};

use crate::output;

#[derive(clap::Args)]
pub struct ScanArgs {
    /// App id from apps.toml (claude-desktop, chatgpt-desktop or cursor); every app when left out
    app: Option<String>,
    /// No DNS or certificate lookups
    #[arg(long)]
    offline: bool,
}

pub fn run(args: &ScanArgs) -> Result<()> {
    let apps = AppsFile::embedded()?;
    let selected: Vec<&AppEntry> = match &args.app {
        Some(id) => match apps.get(id) {
            Some(a) => vec![a],
            None => {
                let known: Vec<&str> = apps.app.iter().map(|a| a.id.as_str()).collect();
                bail!("unknown app {id}; known apps: {}", known.join(", "));
            }
        },
        None => apps.app.iter().collect(),
    };
    let platform = core_lib::platform::current();
    let sigs = Signatures::embedded()?;
    let base = store::base_dir(&platform)?;
    let mut out = std::io::stdout();
    for app in selected {
        scan_app(app, &platform, &sigs, &base, args.offline, &mut out)?;
    }
    Ok(())
}

/// Both cache backends over every profile folder of the app.
fn read_caches(app: &AppEntry, platform: &dyn Platform) -> (CacheRead, CacheRead, bool) {
    let env = |v: &str| std::env::var_os(v);
    let (profiles, missing) = data_dirs(app, std::env::consts::OS, &env);
    let id = core_lib::AppId(app.id.clone());
    let mut simple = CacheRead::new(SourceKind::CacheSimple);
    let mut block = CacheRead::new(SourceKind::CacheBlockfile);
    if profiles.is_empty() {
        simple.coverage.not_present.extend(missing.iter().cloned());
        block.coverage.not_present.extend(missing);
    }
    for profile in &profiles {
        let dirs = cache_dirs(profile);
        if dirs.is_empty() {
            simple.coverage.not_present.push(profile.join("Cache"));
        }
        for d in dirs {
            match d.backend {
                Backend::Simple => cache::simple::read(&d.path, &id, &mut simple),
                Backend::Blockfile => cache::blockfile::read(&d.path, &id, platform, &mut block),
                Backend::Sql => simple
                    .coverage
                    .cannot_see
                    .push(format!("{}: unsupported backend (SQL)", d.path.display())),
            }
        }
    }
    simple.finish();
    block.finish();
    (simple, block, !profiles.is_empty())
}

fn scan_app(
    app: &AppEntry,
    platform: &dyn Platform,
    sigs: &Signatures,
    base: &std::path::Path,
    offline: bool,
    out: &mut impl Write,
) -> Result<()> {
    let env = |v: &str| std::env::var_os(v);
    let os = std::env::consts::OS;
    let found = discover(app, os, &env, platform);
    let (simple, block, has_data) = read_caches(app, platform);
    if found.install.is_none() && !has_data {
        writeln!(out, "{}: not found on this machine", app.name)?;
        return Ok(());
    }
    let version = found.version.as_deref();
    writeln!(
        out,
        "{}: version {}",
        app.name,
        version.unwrap_or("unknown")
    )?;

    let mut other_coverage = vec![found.coverage.clone(), block.coverage];
    let mut local = Vec::new();
    if let Some(inst) = &found.install {
        let (mut check, hosts) = install::check_hosts(inst, version, &app.id, sigs);
        install::changes::check(inst, version, &app.id, platform, base, hosts, &mut check);
        local.push(check);
        other_coverage.push(fuses::read(inst).1);
    }
    local.extend(install::codex::check(app, os, &env, sigs));
    local.extend(install::trace::data_check(app, os, &env, sigs));
    local.extend(logs::check(app, os, &env, sigs));
    local.extend(storage::check(app, os, &env, sigs, platform));
    let mut footprints = Coverage::empty(SourceKind::Footprints);
    footprints
        .cannot_see
        .push("network state files have no reader in this version".to_owned());
    other_coverage.push(footprints);

    let mut observations: Vec<Observation> = simple.observations;
    observations.extend(block.observations);
    let mut cached = simple.hosts;
    for (host, hc) in block.hosts {
        cached.entry(host).or_insert(hc);
    }
    let run = store::create_run(platform, base, &format!("scan-{}", app.id))
        .context("creating the run folder")?;
    output::raw(platform, &run, &observations)?;
    let home = platform.home_dir().ok();
    let redacted = pipeline::report(Capture {
        sigs,
        app_name: &app.name,
        app_id: &app.id,
        command: "scan",
        observations,
        source: simple.coverage,
        other_coverage,
        notes: Vec::new(),
        offline,
        canaries: &[],
        home: home.as_deref(),
        local,
        cached,
    });
    output::share(platform, &run, &redacted, out)
}
