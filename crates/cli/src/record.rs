use std::io::{BufReader, Stdout, Write};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use cli::pipeline::{self, Capture};
use core_lib::apps::{AppEntry, AppsFile};
use core_lib::signatures::Signatures;
use core_lib::store::RunDir;
use core_lib::{Coverage, Observation, Platform, RawRef, store};
use intercept::system;
use intercept::system::session::ALL_APPS;
use record::consent::{Ask, Console};
use record::netlog::load::{Load, load_file};
use record::netlog::rebuild::rebuild;
use record::quit::{Proc, SystemProcesses};
use record::session::{self, Options, still_running_note};
use record::{coverage, har};
use sources::discover::{AppDiscovery, discover};
use sources::{install, logs, storage};

use crate::output;

/// The report's app name when no app was named with `--system`.
const ALL_APPS_NAME: &str = "every app on this computer";

#[derive(clap::Args)]
pub struct RecordArgs {
    /// App id from apps.toml: claude-desktop, chatgpt-desktop or cursor (optional with --system)
    #[arg(required_unless_present = "system")]
    app: Option<String>,
    /// Skip the consent prompt (for scripts)
    #[arg(long)]
    yes: bool,
    /// Keep HTTP/2 and QUIC on (their request bodies are then not decoded)
    #[arg(long, conflicts_with_all = ["intercept", "system"])]
    keep_protocols: bool,
    /// Relaunch the app through a local proxy with a session certificate authority, and decrypt its traffic
    #[arg(long, conflicts_with = "system")]
    intercept: bool,
    /// Redirect every app's TCP 80 and 443 traffic into the local proxy for this session (needs your admin password)
    #[arg(long)]
    system: bool,
    /// No DNS or certificate lookups
    #[arg(long)]
    offline: bool,
    /// Text to look for in what the app sends, such as a planted chat title (repeatable)
    #[arg(long)]
    canary: Vec<String>,
}

pub fn run(args: &RecordArgs) -> Result<()> {
    let apps = AppsFile::embedded()?;
    let app = match args.app.as_deref() {
        Some(id) => match apps.get(id) {
            Some(app) => Some(app),
            None => {
                let known: Vec<&str> = apps.app.iter().map(|a| a.id.as_str()).collect();
                bail!("unknown app {id}; known apps: {}", known.join(", "));
            }
        },
        None => None,
    };
    let platform = core_lib::platform::current();
    let env = |v: &str| std::env::var_os(v);
    let mut out = std::io::stdout();
    let found = match app {
        Some(app) => Some(find(&platform, &mut out, app, &env)?),
        None => None,
    };

    // No persistent stdin lock: the Enter watcher started during recording reads stdin too.
    let mut ask = Console {
        input: BufReader::new(std::io::stdin()),
        output: std::io::stdout(),
    };
    let sigs = Arc::new(Signatures::embedded()?);
    let captured = match (app, &found) {
        _ if args.system => {
            let named = app.zip(found.as_ref()).map(|(a, f)| (a.name.as_str(), f));
            system_capture(&platform, &mut ask, &mut out, named, args.yes)?
        }
        (Some(app), Some(found)) if args.intercept => {
            intercept_capture(&platform, &mut ask, &mut out, &app.name, found, &sigs, args)?
        }
        (Some(app), Some(found)) => {
            netlog_capture(&platform, &mut ask, &mut out, app, found, args)?
        }
        _ => bail!("name an app, or use --system"),
    };

    let mut local = Vec::new();
    if let (Some(app), Some(found)) = (app, &found) {
        if let Some(install) = &found.install {
            local.push(install::check(
                install,
                found.version.as_deref(),
                &app.id,
                &sigs,
            ));
        }
        local.extend(install::codex::check(
            app,
            std::env::consts::OS,
            &env,
            &sigs,
        ));
        local.extend(install::trace::data_check(
            app,
            std::env::consts::OS,
            &env,
            &sigs,
        ));
        local.extend(logs::check(app, std::env::consts::OS, &env, &sigs));
        local.extend(storage::check(
            app,
            std::env::consts::OS,
            &env,
            &sigs,
            &platform,
        ));
    }

    let home = platform.home_dir().ok();
    let redacted = pipeline::report(Capture {
        sigs: &sigs,
        app_name: app.map_or(ALL_APPS_NAME, |a| a.name.as_str()),
        app_id: app.map_or(ALL_APPS, |a| a.id.as_str()),
        command: captured.command,
        observations: captured.observations,
        source: captured.source,
        other_coverage: found.iter().map(|f| f.coverage.clone()).collect(),
        notes: captured.notes,
        offline: args.offline,
        canaries: &args.canary,
        home: home.as_deref(),
        local,
        cached: Default::default(),
    });
    output::share(&platform, &captured.run, &redacted, &mut out)?;
    Ok(())
}

/// Discover an installed app and say where it is; an app that is not installed stops the run.
fn find(
    platform: &dyn Platform,
    out: &mut Stdout,
    app: &AppEntry,
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<AppDiscovery> {
    let found = discover(app, std::env::consts::OS, env, platform);
    match (&found.install, &found.version) {
        (Some(i), v) => writeln!(
            out,
            "{}: found at {}, version {}",
            app.name,
            i.appimage.as_ref().unwrap_or(&i.root).display(),
            v.as_deref().unwrap_or("unknown")
        )?,
        (None, _) => {
            let checked: Vec<String> = found
                .coverage
                .not_present
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            bail!(
                "{} was not found on this machine. Checked: {}",
                app.name,
                checked.join(", ")
            );
        }
    }
    print_notes(out, &found.coverage)?;
    Ok(found)
}

/// One session's requests, with the Coverage of the source that captured them.
struct Captured {
    run: RunDir,
    command: &'static str,
    observations: Vec<Observation>,
    source: Coverage,
    notes: Vec<String>,
}

fn netlog_capture(
    platform: &dyn Platform,
    ask: &mut dyn Ask,
    out: &mut Stdout,
    app: &AppEntry,
    found: &AppDiscovery,
    args: &RecordArgs,
) -> Result<Captured> {
    let opts = Options {
        yes: args.yes,
        keep_protocols: args.keep_protocols,
    };
    let done = session::record(
        platform,
        &SystemProcesses,
        ask,
        out,
        &app.name,
        found,
        &opts,
    )?;
    print_leftovers(out, &done.leftovers)?;
    let running = still_running_note(&app.name, &done.still_running);
    let log = match load_file(&done.log) {
        Load::Loaded(log) => log,
        Load::Skipped(reason) => bail!("the network log could not be read: {reason}"),
    };
    let raw = RawRef {
        path: done.log.clone(),
        offset: 0,
        sha256: store::sha256_file(&done.log).context("hashing the network log")?,
    };
    let (observations, mut netlog) = rebuild(&log, &found.app, &raw);
    let mut notes = coverage::record_block(&mut netlog, app, &observations, args.keep_protocols);
    notes.extend(running);
    output::raw(platform, &done.run, &observations)?;
    Ok(Captured {
        run: done.run,
        command: "record",
        observations,
        source: netlog,
        notes,
    })
}

fn intercept_capture(
    platform: &dyn Platform,
    ask: &mut dyn Ask,
    out: &mut Stdout,
    name: &str,
    found: &AppDiscovery,
    sigs: &Arc<Signatures>,
    args: &RecordArgs,
) -> Result<Captured> {
    let done = intercept::session::run(
        platform,
        &SystemProcesses,
        ask,
        out,
        name,
        found,
        sigs.clone(),
        args.yes,
    )?;
    print_leftovers(out, &done.leftovers)?;
    let (source, mut notes) = intercept::coverage::block(&done);
    notes.extend(still_running_note(name, &done.still_running));
    raw_har(
        platform,
        done.run,
        done.seen.observations,
        source,
        notes,
        "record --intercept",
    )
}

fn system_capture(
    platform: &dyn Platform,
    ask: &mut dyn Ask,
    out: &mut Stdout,
    app: Option<(&str, &AppDiscovery)>,
    yes: bool,
) -> Result<Captured> {
    let mut backend = system::backend();
    let done = system::session::run(
        platform,
        &SystemProcesses,
        ask,
        out,
        backend.as_mut(),
        app,
        yes,
    )?;
    print_leftovers(out, &done.leftovers)?;
    let (source, mut notes) = system::coverage::block(&done);
    notes.extend(still_running_note(
        app.map_or(ALL_APPS_NAME, |(n, _)| n),
        &done.still_running,
    ));
    raw_har(
        platform,
        done.run,
        done.seen.observations,
        source,
        notes,
        "record --system",
    )
}

/// Write the raw HAR of captured requests and point each observation at its hash.
fn raw_har(
    platform: &dyn Platform,
    run: RunDir,
    mut observations: Vec<Observation>,
    source: Coverage,
    notes: Vec<String>,
    command: &'static str,
) -> Result<Captured> {
    output::raw(platform, &run, &observations)?;
    // Each observation points at its entry in the raw HAR; the hash is taken once the file is written.
    let har = run.raw.join(har::FILE);
    let sha256 = store::sha256_file(&har).context("hashing the raw HAR")?;
    for o in &mut observations {
        o.raw.sha256 = sha256;
    }
    Ok(Captured {
        run,
        command,
        observations,
        source,
        notes,
    })
}

fn print_leftovers(out: &mut Stdout, leftovers: &[Proc]) -> Result<()> {
    for p in leftovers {
        writeln!(
            out,
            "Still running, not stopped by umberwatch: {}",
            p.describe()
        )?;
    }
    Ok(())
}

fn print_notes(out: &mut impl Write, coverage: &Coverage) -> Result<()> {
    for note in &coverage.cannot_see {
        writeln!(out, "  not seen: {note}")?;
    }
    Ok(())
}
