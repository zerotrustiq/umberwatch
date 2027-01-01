//! The parent side of `record --system [<app>]`, as the user. Consent first; then the session CA is
//! trusted (Phase 6 marker), the system marker written, and the helper started. With an app, the
//! Phase 6 quit and relaunch run too, with only `NODE_EXTRA_CA_CERTS` added (the redirect does the
//! rest). Whatever happens, the helper is stopped, the rules removed and the CA removed.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use core_lib::store::{self, RunDir};
use core_lib::{AppId, CaCert, Platform, StoreResult, TrustScope};
use record::RecordError;
use record::consent::Ask;
use record::har;
use record::quit::{Proc, Processes};
use record::restore::{self, StopReason};
use record::session::{self, Launch, Mode, Session};
use sources::discover::AppDiscovery;

use super::elevate::{Backend, Finished};
use super::marker::{self, Marker};
use super::{ChildArgs, consent};
use crate::ca::mint::SessionCa;
use crate::ca::{session_dir, trust};
use crate::journal;
use crate::state::Seen;

const DISK_CHECK_EVERY: Duration = Duration::from_secs(5);
/// Observations of a run without a named app.
pub const ALL_APPS: &str = "system";

/// What one system session saw and did.
#[derive(Debug)]
pub struct SystemRun {
    pub run: RunDir,
    pub stop: StopReason,
    pub leftovers: Vec<Proc>,
    pub still_running: Vec<Proc>,
    pub os: &'static str,
    pub port: u16,
    pub gid: u32,
    pub window: (DateTime<Utc>, DateTime<Utc>),
    pub seen: Seen,
    /// UDP 443 sends rejected, or why the count could not be read.
    pub quic: Result<u64, String>,
    pub trusted: Vec<StoreResult>,
    pub removed: Vec<StoreResult>,
    /// The helper's report on removing the redirect rules.
    pub rules_removed: Result<(), String>,
    /// What the helper reported going wrong during the session, such as an early end of capture.
    pub errors: Vec<String>,
}

struct SystemMode<'a> {
    platform: &'a dyn Platform,
    backend: &'a mut dyn Backend,
    app: AppId,
    raw: PathBuf,
    ca: Option<CaCert>,
    child: Option<ChildArgs>,
    trusted: Option<Vec<StoreResult>>,
    marker: PathBuf,
    gid: u32,
    port: u16,
    started: DateTime<Utc>,
}

fn setup(e: impl std::fmt::Display) -> RecordError {
    RecordError::Launch(format!("system capture setup failed: {e}"))
}

fn now() -> DateTime<Utc> {
    DateTime::<Utc>::from(SystemTime::now())
}

impl SystemMode<'_> {
    fn ca_dir(&self) -> &Path {
        self.ca
            .as_ref()
            .and_then(|c| c.pem.parent())
            .unwrap_or_else(|| Path::new("?"))
    }

    /// After consent: trust the CA, write the marker, then start the backend.
    fn start(&mut self) -> Result<(), RecordError> {
        let (Some(ca), Some(child)) = (self.ca.clone(), self.child.clone()) else {
            return Err(setup("prepare did not run"));
        };
        // Removal runs from here on, even if install stops halfway.
        self.trusted = Some(Vec::new());
        self.trusted = Some(trust::install(self.platform, &ca, TrustScope::System).map_err(setup)?);
        // Windows excludes our traffic by process id, not by group.
        self.gid = if cfg!(windows) {
            0
        } else {
            self.platform.free_gid()?
        };
        let mut m = Marker {
            redirect: redirect_words(std::env::consts::OS).to_owned(),
            gid: self.gid,
            token: None,
        };
        marker::write(self.platform, &self.marker, &m).map_err(setup)?;
        let (platform, path) = (self.platform, self.marker.clone());
        let mut token = |t: &str| {
            m.token = Some(t.to_owned());
            marker::write(platform, &path, &m).map_err(|e| e.to_string())
        };
        self.port = self
            .backend
            .start(self.gid, &child, &mut token)
            .map_err(setup)?;
        self.started = now();
        Ok(())
    }

    /// Stop the backend; the marker goes once the redirect is reported removed.
    fn finish(&mut self, seen: &mut Seen) -> Finished {
        let har = self.raw.join(har::FILE);
        let (quic, mut removed, errors) = self.backend.finish(&self.app, &har, seen);
        if removed.is_ok()
            && let Err(e) = marker::remove(&self.marker)
        {
            removed = Err(format!("{}: {e}", self.marker.display()));
        }
        (quic, removed, errors)
    }
}

fn redirect_words(os: &str) -> &'static str {
    match os {
        "macos" => "pf anchor com.apple/umberwatch",
        "windows" => "WinDivert helper",
        _ => "nft table inet umberwatch",
    }
}

impl Mode for SystemMode<'_> {
    fn command(&self) -> &'static str {
        "system"
    }

    fn prepare(&mut self, run: &RunDir) -> Result<Launch, RecordError> {
        let session = run.root.file_name().map_or_else(
            || "session".to_owned(),
            |n| n.to_string_lossy().into_owned(),
        );
        let dir = session_dir(self.platform, &session).map_err(setup)?;
        let ca = SessionCa::create(self.platform, &dir, &session).map_err(setup)?;
        let until = ca
            .not_after()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.raw = run.raw.clone();
        self.child = Some(ChildArgs {
            ca_dir: dir,
            ca_name: ca.cert.name.clone(),
            ca_until: until,
            app: self.app.0.clone(),
            journal: run.raw.join(journal::FILE),
        });
        let env = vec![(
            "NODE_EXTRA_CA_CERTS".to_owned(),
            ca.cert.pem.display().to_string(),
        )];
        self.ca = Some(ca.cert);
        Ok(Launch {
            flags: Vec::new(),
            env,
        })
    }

    fn consent_text(&self, app: &str) -> String {
        consent::text(std::env::consts::OS, Some(app), self.ca_dir(), &self.raw)
    }

    fn after_consent(&mut self) -> Result<(), RecordError> {
        self.start()
    }

    fn launched(&mut self, _launch: &Launch, _cmdline: Option<&[String]>) -> Result<(), String> {
        Ok(())
    }

    fn failed(&self, reason: String) -> RecordError {
        RecordError::Launch(format!("the app did not start again: {reason}"))
    }
}

/// No app named: the same steps without the quit and relaunch.
fn alone(
    platform: &dyn Platform,
    ask: &mut dyn Ask,
    out: &mut dyn Write,
    yes: bool,
    mode: &mut SystemMode<'_>,
) -> Result<Session, RecordError> {
    let run = store::create_run(platform, &store::base_dir(platform)?, mode.command())?;
    mode.prepare(&run)?;
    let text = consent::text(std::env::consts::OS, None, mode.ca_dir(), &mode.raw);
    if !yes && !ask.yes(&text) {
        return Err(RecordError::Declined);
    }
    mode.after_consent()?;
    writeln!(
        out,
        "Recording the web traffic of every app. Press Enter here to stop."
    )?;
    let stop = restore::wait_for_stop(&run.raw, &restore::stdin_enter(), DISK_CHECK_EVERY);
    if let StopReason::LowDisk(free) = stop {
        writeln!(out, "Stopping: only {free} bytes of disk space left.")?;
    }
    Ok(Session {
        run,
        stop,
        leftovers: Vec::new(),
        still_running: Vec::new(),
    })
}

/// Run one system session. Whatever happens, the helper stops, the rules go and the CA is removed.
pub fn run(
    platform: &dyn Platform,
    procs: &dyn Processes,
    ask: &mut dyn Ask,
    out: &mut dyn Write,
    backend: &mut dyn Backend,
    app: Option<(&str, &AppDiscovery)>,
    yes: bool,
) -> Result<SystemRun, RecordError> {
    let mut mode = SystemMode {
        platform,
        backend,
        app: app.map_or_else(|| AppId(ALL_APPS.to_owned()), |(_, f)| f.app.clone()),
        raw: PathBuf::new(),
        ca: None,
        child: None,
        trusted: None,
        marker: marker::path(platform).map_err(setup)?,
        gid: 0,
        port: 0,
        started: now(),
    };
    let result = match app {
        Some((name, found)) => session::run(platform, procs, ask, out, name, found, yes, &mut mode),
        None => alone(platform, ask, out, yes, &mut mode),
    };
    let ended = now();
    let mut seen = Seen::default();
    let (quic, rules_removed, errors) = mode.finish(&mut seen);
    if mode.child.is_some() {
        let (raw, app) = (&mode.raw, &mode.app);
        journal::load(
            &raw.join(journal::FILE),
            app,
            &raw.join(har::FILE),
            &mut seen,
        );
    }
    let trusted = mode.trusted.take();
    let removed = trust::end(platform, mode.ca.as_ref(), trusted.is_some());
    let done = match result {
        Ok(done) => done,
        Err(e) => {
            if let Err(reason) = &rules_removed {
                writeln!(
                    out,
                    "The redirect rules may still be loaded: {reason}. umberwatch removes them at the next start."
                )?;
            }
            for r in &removed {
                if let Err(reason) = &r.result {
                    writeln!(
                        out,
                        "The session CA may still be in {}: {reason}. umberwatch removes it at the next start.",
                        r.store
                    )?;
                }
            }
            return Err(e);
        }
    };
    Ok(SystemRun {
        run: done.run,
        stop: done.stop,
        leftovers: done.leftovers,
        still_running: done.still_running,
        os: std::env::consts::OS,
        port: mode.port,
        gid: mode.gid,
        window: (mode.started, ended),
        seen,
        quic,
        trusted: trusted.unwrap_or_default(),
        removed,
        rules_removed,
        errors,
    })
}

/// At every start: remove the redirect rules a killed run left, as its marker lists. `None` when
/// there was no marker. The session CA is recovered by `ca::recover` from its own marker.
pub fn recover(
    platform: &dyn Platform,
    backend: &dyn Backend,
) -> Result<Option<Result<(), String>>, crate::InterceptError> {
    let path = marker::path(platform)?;
    let Some(m) = marker::read(&path)? else {
        return Ok(None);
    };
    let result = backend.remove(m.token.as_deref());
    if result.is_ok() {
        marker::remove(&path)?;
    }
    Ok(Some(result))
}
