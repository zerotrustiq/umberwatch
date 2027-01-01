//! One session: capabilities, consent, quit, relaunch in a mode, check, wait, restore.
//! Record (NetLog) and intercept (proxy) are modes of the same steps.

use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use core_lib::platform::Env;
use core_lib::store::{self, RunDir};
use core_lib::{LaunchPlan, Platform};
use sources::discover::{AppDiscovery, Install};
use sources::fuses::{self, Capabilities};

use crate::RecordError;
use crate::consent::{Ask, consent_text};
use crate::launch::{self, RAW_LOG};
use crate::quit::{self, Proc, Processes, QuitConfig, Target};
use crate::restore::{self, StopReason, relaunch};
use crate::verify;

pub struct Options {
    /// Skip the consent prompt (`--yes`). The tray prompt becomes a bounded wait and nothing is force quit.
    pub yes: bool,
    pub keep_protocols: bool,
}

/// Switches and environment variables added to the app's command line for one session.
#[derive(Debug, Clone, Default)]
pub struct Launch {
    pub flags: Vec<String>,
    pub env: Env,
}

/// What a mode adds to the shared quit, relaunch and restore steps.
pub trait Mode {
    /// Run-folder name suffix, such as `record`.
    fn command(&self) -> &'static str;
    /// Once the run folder exists: the switches and environment for the relaunch.
    fn prepare(&mut self, run: &RunDir) -> Result<Launch, RecordError>;
    /// What the session is about to do, stated plainly, ending with the yes question.
    fn consent_text(&self, app: &str) -> String;
    /// After the yes and before the app is quit.
    fn after_consent(&mut self) -> Result<(), RecordError> {
        Ok(())
    }
    /// The app was just started in this mode, before the check below: begin anything that must not
    /// miss its first seconds (the check can wait up to `CHECK_WINDOW` for the main process).
    fn started(&mut self) {}
    /// The app was started in this mode: check that the mode took effect.
    fn launched(&mut self, launch: &Launch, cmdline: Option<&[String]>) -> Result<(), String>;
    /// The error for a failed `launched` check.
    fn failed(&self, reason: String) -> RecordError;
}

/// Record mode: Chromium's network log into `raw/netlog.json`.
struct NetLogMode {
    keep_protocols: bool,
    log: PathBuf,
}

impl Mode for NetLogMode {
    fn command(&self) -> &'static str {
        "record"
    }

    fn prepare(&mut self, run: &RunDir) -> Result<Launch, RecordError> {
        self.log = run.raw.join(RAW_LOG);
        Ok(Launch {
            flags: launch::log_flags(&self.log, self.keep_protocols),
            env: Env::new(),
        })
    }

    fn consent_text(&self, app: &str) -> String {
        consent_text(app, &self.log)
    }

    fn launched(&mut self, launch: &Launch, cmdline: Option<&[String]>) -> Result<(), String> {
        verify::check_log(&self.log, &launch.flags, cmdline, CHECK_WINDOW, POLL)
    }

    fn failed(&self, reason: String) -> RecordError {
        RecordError::NotLogging(reason)
    }
}

#[derive(Debug)]
pub struct Recorded {
    pub run: RunDir,
    pub log: PathBuf,
    pub stop: StopReason,
    /// Non-Electron children still running after the quits, listed only.
    pub leftovers: Vec<Proc>,
    /// The app's own processes, when it did not quit at the stop (`--yes` only).
    pub still_running: Vec<Proc>,
}

/// The outcome of one session in any mode.
#[derive(Debug)]
pub struct Session {
    pub run: RunDir,
    pub stop: StopReason,
    /// Non-Electron children still running after the quits, listed only.
    pub leftovers: Vec<Proc>,
    /// The app's own processes, when it did not quit at the stop (`--yes` only).
    pub still_running: Vec<Proc>,
}

const QUIT_WAIT: Duration = Duration::from_secs(15);
/// `--yes`: how long the app gets to exit instead of the tray prompt.
pub const UNATTENDED_WAIT: Duration = Duration::from_secs(60);
pub const POLL: Duration = Duration::from_millis(500);
pub const CHECK_WINDOW: Duration = Duration::from_secs(10);
const DISK_CHECK_EVERY: Duration = Duration::from_secs(5);

/// Record with the network log (the `record` command without `--intercept`).
pub fn record(
    platform: &dyn Platform,
    procs: &dyn Processes,
    ask: &mut dyn Ask,
    out: &mut dyn Write,
    name: &str,
    found: &AppDiscovery,
    opts: &Options,
) -> Result<Recorded, RecordError> {
    let mut mode = NetLogMode {
        keep_protocols: opts.keep_protocols,
        log: PathBuf::new(),
    };
    let done = run(platform, procs, ask, out, name, found, opts.yes, &mut mode)?;
    Ok(Recorded {
        run: done.run,
        log: mode.log,
        stop: done.stop,
        leftovers: done.leftovers,
        still_running: done.still_running,
    })
}

/// The shared steps. `yes` skips the consent prompt.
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
    yes: bool,
    mode: &mut dyn Mode,
) -> Result<Session, RecordError> {
    let install = found
        .install
        .as_ref()
        .ok_or_else(|| RecordError::Launch(format!("{name} was not found on this machine")))?;
    let target = Target::of(install);
    let cfg = QuitConfig {
        app_name: name,
        target: &target,
        wait: QUIT_WAIT,
        poll: POLL,
        unattended: yes.then_some(UNATTENDED_WAIT),
    };
    let running = quit::in_install(&procs.list(), &target);
    let main = quit::main_process(&running);
    let (block, fuse_coverage) = fuses::read(install);
    let warning = fuses::keylog_warning(
        main.map(|m| (m.cmd.as_slice(), m.keylog_env.as_slice())),
        platform,
    );
    for line in Capabilities::from_fuses(block.as_ref(), warning).lines() {
        writeln!(out, "{line}")?;
    }
    for note in &fuse_coverage.cannot_see {
        writeln!(out, "  fuses not read: {note}")?;
    }

    let run = store::create_run(platform, &store::base_dir(platform)?, mode.command())?;
    let session = mode.prepare(&run)?;
    // Both launches are built before anything is quit, so a plan error never leaves the app closed.
    let original = main.map(|m| m.cmd.clone()).unwrap_or_default();
    let mode_plan = launch::plan(install, &original, &session.flags, &session.env)?;
    // The app is started again at the end only if it was running before the session.
    let normal = main
        .map(|_| launch::plan(install, &original, &[], &[]))
        .transpose()?;
    if !yes && !ask.yes(&mode.consent_text(name)) {
        return Err(RecordError::Declined);
    }
    mode.after_consent()?;

    let mut leftovers = Vec::new();
    if main.is_some() {
        leftovers = quit::quit(platform, procs, ask, &cfg)?.leftovers;
    }

    if let Err(e) = platform.launch_app(&mode_plan) {
        return Err(launch_failed(
            platform,
            install,
            normal.as_ref(),
            e.to_string(),
        ));
    }
    mode.started();

    let started = quit::wait_main(procs, &target, CHECK_WINDOW, POLL);
    let cmdline = started.as_ref().map(|p| p.cmd.as_slice());
    if let Err(mut reason) = mode.launched(&session, cmdline) {
        let restored = if quit::in_install(&procs.list(), &target).is_empty() {
            relaunch(platform, normal.as_ref()).map_err(RecordError::from)
        } else {
            restore::stop_and_restore(platform, procs, ask, &cfg, normal.as_ref()).map(drop)
        };
        note_failed_relaunch(&mut reason, restored);
        return Err(mode.failed(reason));
    }

    writeln!(
        out,
        "Recording {name}. Use it as usual, then press Enter here to stop."
    )?;
    // Started only now, so the prompts above read their own answers.
    let stop = restore::wait_for_stop(&run.raw, &restore::stdin_enter(), DISK_CHECK_EVERY);
    if let StopReason::LowDisk(free) = stop {
        writeln!(out, "Stopping: only {free} bytes of disk space left.")?;
    }
    let mut still_running = Vec::new();
    match restore::stop_and_restore(platform, procs, ask, &cfg, normal.as_ref()) {
        Ok(Some(outcome)) => leftovers.extend(outcome.leftovers),
        Ok(None) => writeln!(out, "{name} had already quit before the stop.")?,
        // `--yes`: no one to answer, so the session ends with the app still running, not started again.
        Err(RecordError::StillRunning(procs)) => {
            writeln!(
                out,
                "{name} did not quit within {} s and was not force quit. It was not started again.",
                UNATTENDED_WAIT.as_secs()
            )?;
            still_running = procs;
        }
        Err(e) => return Err(e),
    }
    Ok(Session {
        run,
        stop,
        leftovers,
        still_running,
    })
}

/// `--yes` left the app running at the stop: a report note listing its processes.
pub fn still_running_note(name: &str, procs: &[Proc]) -> Option<String> {
    (!procs.is_empty()).then(|| {
        let list: Vec<String> = procs.iter().map(Proc::describe).collect();
        format!(
            "{name} did not quit within {} s of the stop and was not force quit (--yes, no one to answer). \
             Still running: {}. It keeps this session's switches until it is quit and started again.",
            UNATTENDED_WAIT.as_secs(),
            list.join(", ")
        )
    })
}

/// The mode's launch failed: start the app normally again if it was running, then say why record is not possible.
fn launch_failed(
    platform: &dyn Platform,
    install: &Install,
    normal: Option<&LaunchPlan>,
    reason: String,
) -> RecordError {
    let relaunch = relaunch(platform, normal);
    let mut msg = if install.msix.is_some() {
        format!(
            "record is not possible for this install: the packaged launch failed ({reason}), \
             and adding the switches through Claude's chromiumFlags setting is not yet proven by a probe run"
        )
    } else {
        reason
    };
    note_failed_relaunch(&mut msg, relaunch);
    RecordError::Launch(msg)
}

fn note_failed_relaunch<E: std::fmt::Display>(msg: &mut String, relaunch: Result<(), E>) {
    if let Err(e) = relaunch {
        msg.push_str(&format!("; the normal relaunch also failed ({e})"));
    }
}
