//! `record --intercept`: the record session in proxy mode. The CA is trusted only after the yes and
//! removed on every way out; the proxy and the connection watch stop before the CA is removed.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use core_lib::signatures::Signatures;
use core_lib::store::RunDir;
use core_lib::{AppId, CaCert, Platform, StoreResult, TrustScope};
use record::RecordError;
use record::consent::Ask;
use record::har;
use record::quit::{self, Proc, Processes, SystemProcesses, Target};
use record::restore::StopReason;
use record::session::{self, Launch, Mode};
use record::verify::started_with;
use sources::discover::AppDiscovery;

use crate::ca::mint::SessionCa;
use crate::ca::{session_dir, trust};
use crate::proxy::listener::{self, Running};
use crate::state::{Proxy, Seen};
use crate::tls::client::platform_verifier;
use crate::watch::{self, Watch, Watched};
use crate::{InterceptError, journal, launch};

/// What one intercept session saw and did.
#[derive(Debug)]
pub struct Intercepted {
    pub run: RunDir,
    pub stop: StopReason,
    pub leftovers: Vec<Proc>,
    pub still_running: Vec<Proc>,
    pub port: u16,
    pub window: (DateTime<Utc>, DateTime<Utc>),
    pub seen: Seen,
    pub watched: Watched,
    /// Per trust store: the CA added, then removed.
    pub trusted: Vec<StoreResult>,
    pub removed: Vec<StoreResult>,
    /// The app is an MSIX package (its environment passes through PowerShell).
    pub msix: bool,
}

struct InterceptMode<'a> {
    platform: &'a dyn Platform,
    target: Target,
    app: AppId,
    sigs: Arc<Signatures>,
    raw: PathBuf,
    ca: Option<CaCert>,
    proxy: Option<Arc<Proxy>>,
    running: Option<Running>,
    trusted: Option<Vec<StoreResult>>,
    watch: Option<Watch>,
    started: DateTime<Utc>,
}

fn setup(e: InterceptError) -> RecordError {
    RecordError::Launch(format!("intercept setup failed: {e}"))
}

fn now() -> DateTime<Utc> {
    DateTime::<Utc>::from(SystemTime::now())
}

impl Mode for InterceptMode<'_> {
    fn command(&self) -> &'static str {
        "intercept"
    }

    fn prepare(&mut self, run: &RunDir) -> Result<Launch, RecordError> {
        // Before consent, so a store the app needs and cannot get stops the run before the app is touched.
        self.platform
            .trust_preflight()
            .map_err(|reason| setup(InterceptError::Trust(reason)))?;
        let session = run.root.file_name().map_or_else(
            || "session".to_owned(),
            |n| n.to_string_lossy().into_owned(),
        );
        let dir = session_dir(self.platform, &session).map_err(setup)?;
        let ca = SessionCa::create(self.platform, &dir, &session).map_err(setup)?;
        let cert = ca.cert.clone();
        self.raw = run.raw.clone();
        let verifier = platform_verifier().map_err(setup)?;
        let journal =
            journal::create(self.platform, &run.raw.join(journal::FILE)).map_err(setup)?;
        let proxy = Arc::new(
            Proxy::new(
                ca,
                self.app.clone(),
                run.raw.join(har::FILE),
                self.sigs.clone(),
                verifier,
                Some(journal),
            )
            .map_err(setup)?,
        );
        let running = listener::start(proxy.clone()).map_err(setup)?;
        let launch = Launch {
            flags: launch::flags(running.port),
            env: launch::env(running.port, &cert.pem),
        };
        self.ca = Some(cert);
        self.proxy = Some(proxy);
        self.running = Some(running);
        Ok(launch)
    }

    fn consent_text(&self, app: &str) -> String {
        let port = self.running.as_ref().map_or(0, |r| r.port);
        let ca_dir = self
            .ca
            .as_ref()
            .and_then(|c| c.pem.parent())
            .unwrap_or_else(|| Path::new("?"));
        format!(
            "To intercept, umberwatch will:\n\
             1. Create a certificate authority for this session only, in {}. Its key stays on this machine.\n\
             2. Add it to the trust stores {app} reads. This may ask for your admin password, or Windows asks you to confirm.\n\
             3. Quit {app}, including its tray or menu bar icon and its background processes.\n\
             4. Start {app} again with its traffic sent through a local proxy on 127.0.0.1:{port}, which decrypts and records it. Other apps are not affected.\n\
             5. Write the captured requests to {}. They hold your cookies and sign-in tokens, so the folder is readable by your account only.\n\
             When you press Enter here, {app} quits and starts again normally, and the certificate authority is removed from every store.\n\
             Type yes to continue:",
            ca_dir.display(),
            self.raw.display()
        )
    }

    fn after_consent(&mut self) -> Result<(), RecordError> {
        if let Some(ca) = &self.ca {
            // Removal runs from here on, even if install stops halfway.
            self.trusted = Some(Vec::new());
            self.trusted = Some(trust::install(self.platform, ca, TrustScope::App).map_err(setup)?);
        }
        Ok(())
    }

    /// The watch and the window start at the launch, not after the check, which can take seconds.
    fn started(&mut self) {
        let target = self.target.clone();
        let procs = move || {
            quit::in_install(&SystemProcesses.list(), &target)
                .into_iter()
                .map(|p| (p.pid, process_name(&p)))
                .collect()
        };
        let port = self.running.as_ref().map_or(0, |r| r.port);
        self.started = now();
        self.watch = Some(watch::start(
            core_lib::platform::current(),
            procs,
            port,
            watch::EVERY,
        ));
    }

    fn launched(&mut self, launch: &Launch, cmdline: Option<&[String]>) -> Result<(), String> {
        started_with(&launch.flags, cmdline)
    }

    fn failed(&self, reason: String) -> RecordError {
        RecordError::Launch(format!("the app did not start through the proxy: {reason}"))
    }
}

fn process_name(p: &Proc) -> String {
    p.exe.as_ref().and_then(|e| e.file_name()).map_or_else(
        || format!("pid {}", p.pid),
        |n| n.to_string_lossy().into_owned(),
    )
}

/// Run one intercept session. Whatever happens, the watch and proxy stop and the CA is removed.
#[expect(
    clippy::too_many_arguments,
    reason = "the session's collaborators, each used once"
)]
pub fn run(
    platform: &dyn Platform,
    procs: &dyn Processes,
    ask: &mut dyn Ask,
    out: &mut dyn Write,
    name: &str,
    found: &AppDiscovery,
    sigs: Arc<Signatures>,
    yes: bool,
) -> Result<Intercepted, RecordError> {
    let mut mode = InterceptMode {
        platform,
        target: found.install.as_ref().map(Target::of).unwrap_or_default(),
        app: found.app.clone(),
        sigs,
        raw: PathBuf::new(),
        ca: None,
        proxy: None,
        running: None,
        trusted: None,
        watch: None,
        started: now(),
    };
    let result = session::run(platform, procs, ask, out, name, found, yes, &mut mode);
    let ended = now();
    let watched = mode.watch.take().map(Watch::stop).unwrap_or_default();
    let port = mode.running.as_ref().map_or(0, |r| r.port);
    if let Some(running) = mode.running.take() {
        running.stop();
    }
    let mut seen = Seen::default();
    if let Some(proxy) = &mode.proxy {
        seen = proxy.take();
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
    Ok(Intercepted {
        run: done.run,
        stop: done.stop,
        leftovers: done.leftovers,
        still_running: done.still_running,
        port,
        window: (mode.started, ended),
        seen,
        watched,
        trusted: trusted.unwrap_or_default(),
        removed,
        msix: found.install.as_ref().is_some_and(|i| i.msix.is_some()),
    })
}
