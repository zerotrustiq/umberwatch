//! Find an app's processes by install path (or AppImage) and quit them without force by default.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use core_lib::{AppImageVars, Platform, QuitSent};
use sources::discover::Install;

use crate::RecordError;
use crate::consent::Ask;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proc {
    pub pid: u32,
    pub parent: Option<u32>,
    pub exe: Option<PathBuf>,
    pub cmd: Vec<String>,
    /// Only the `SSLKEYLOGFILE=` entries of the environment; nothing else is kept.
    pub keylog_env: Vec<String>,
    /// `APPIMAGE` and `APPDIR` from the environment, when started from an AppImage.
    pub appimage: Option<AppImageVars>,
}

impl Proc {
    /// `process <pid> (<exe>)`, for lists shown to the user.
    pub fn describe(&self) -> String {
        let exe = self
            .exe
            .as_ref()
            .map_or_else(|| "unknown".to_owned(), |e| e.display().to_string());
        format!("process {} ({exe})", self.pid)
    }
}

/// A process list source: the real one reads the OS through sysinfo; tests use a fake.
pub trait Processes {
    fn list(&self) -> Vec<Proc>;
}

pub struct SystemProcesses;

impl Processes for SystemProcesses {
    fn list(&self) -> Vec<Proc> {
        use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
        let Ok(mut sys) = System::new() else {
            return Vec::new();
        };
        let kind = ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::Always)
            .with_cmd(UpdateKind::Always)
            .with_environ(UpdateKind::Always);
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
        sys.processes()
            .iter()
            .map(|(pid, p)| {
                let environ: Vec<_> = p.environ().iter().map(|e| e.to_string_lossy()).collect();
                Proc {
                    pid: pid.as_u32(),
                    parent: p.parent().map(sysinfo::Pid::as_u32),
                    exe: p.exe().map(Path::to_path_buf),
                    cmd: p
                        .cmd()
                        .iter()
                        .map(|a| a.to_string_lossy().into_owned())
                        .collect(),
                    keylog_env: environ
                        .iter()
                        .filter(|e| e.starts_with("SSLKEYLOGFILE="))
                        .map(|e| e.to_string())
                        .collect(),
                    appimage: AppImageVars::from_environ(environ.iter().map(AsRef::as_ref)),
                }
            })
            .collect()
    }
}

/// Which processes belong to one install.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Target {
    pub root: PathBuf,
    /// The AppImage file: its mount folder changes on every launch, so it is matched instead of `root`.
    pub appimage: Option<PathBuf>,
}

impl Target {
    pub fn of(install: &Install) -> Self {
        Self {
            root: install.root.clone(),
            appimage: install.appimage.clone(),
        }
    }

    /// The exe sits inside the install folder, never matched by name. For an AppImage, also: started
    /// from that file with the exe inside the process's own mount folder, which follows a relaunch (a
    /// shell opened from the app inherits the variables but runs from elsewhere). A packed AppImage's
    /// root is the file itself, which only its runtime process runs from: that one is never matched.
    pub fn owns(&self, p: &Proc) -> bool {
        let Some(exe) = p.exe.as_deref() else {
            return false;
        };
        let in_root = exe.starts_with(&self.root);
        match &self.appimage {
            Some(file) => {
                (in_root && &self.root != file)
                    || p.appimage
                        .as_ref()
                        .is_some_and(|v| &v.file == file && exe.starts_with(&v.mount))
            }
            None => in_root,
        }
    }
}

/// Processes that belong to the install.
pub fn in_install(procs: &[Proc], target: &Target) -> Vec<Proc> {
    procs.iter().filter(|p| target.owns(p)).cloned().collect()
}

fn typed(p: &Proc) -> bool {
    p.cmd.iter().any(|a| a.starts_with("--type="))
}

/// The main process has no `--type=` switch (renderers, GPU and utility processes all have one) and
/// started those helpers. Other processes without one (the crash handler, language servers run by
/// the app's own exe) start none, so the list order never decides.
fn helpers_parent(procs: &[Proc]) -> Option<&Proc> {
    procs
        .iter()
        .filter(|m| !typed(m))
        .find(|m| procs.iter().any(|c| c.parent == Some(m.pid) && typed(c)))
}

/// The main process; before any helper runs, the one without `--type=` whose parent is not in the list.
pub fn main_process(procs: &[Proc]) -> Option<&Proc> {
    helpers_parent(procs).or_else(|| {
        procs
            .iter()
            .filter(|m| !typed(m))
            .find(|m| !procs.iter().any(|p| Some(p.pid) == m.parent))
    })
}

#[derive(Debug, Clone)]
pub struct QuitOutcome {
    /// The main process as it was before quitting; its command line is reused for relaunch.
    pub main: Proc,
    pub forced: bool,
    /// Children outside the install folder (CLI tools, MCP servers) still running. Listed, never killed.
    pub leftovers: Vec<Proc>,
}

pub struct QuitConfig<'a> {
    pub app_name: &'a str,
    pub target: &'a Target,
    /// Longer than 10 s: Claude shuts down its MCP servers on quit.
    pub wait: Duration,
    pub poll: Duration,
    /// With `--yes` no one answers the tray prompt: wait this long for the app to exit instead, then
    /// stop with `StillRunning`. Nothing is force quit without a yes.
    pub unattended: Option<Duration>,
}

impl QuitConfig<'_> {
    fn gone(&self, procs: &dyn Processes, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        loop {
            if in_install(&procs.list(), self.target).is_empty() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(self.poll);
        }
    }
}

/// The started app's main process, looked for until `window` passes (an AppImage mounts first).
/// Until then only the one that started helpers counts: just after launch the crash handler may
/// also run without a parent in the list.
pub fn wait_main(
    procs: &dyn Processes,
    target: &Target,
    window: Duration,
    poll: Duration,
) -> Option<Proc> {
    let deadline = Instant::now() + window;
    loop {
        let ours = in_install(&procs.list(), target);
        if let Some(main) = helpers_parent(&ours) {
            return Some(main.clone());
        }
        if Instant::now() >= deadline {
            return main_process(&ours).cloned();
        }
        std::thread::sleep(poll);
    }
}

/// One graceful quit request, the OS fallback, the tray prompt (or the unattended wait), and a force
/// quit only after a second yes.
pub fn quit(
    platform: &dyn Platform,
    procs: &dyn Processes,
    ask: &mut dyn Ask,
    cfg: &QuitConfig<'_>,
) -> Result<QuitOutcome, RecordError> {
    let all = procs.list();
    let ours = in_install(&all, cfg.target);
    let main = main_process(&ours)
        .cloned()
        .ok_or_else(|| RecordError::NoMainProcess(cfg.target.root.display().to_string()))?;
    let children = descendants_outside(&all, main.pid, cfg.target);

    // Never a second SIGTERM: Electron handles only the first, and a second one kills it at once.
    let mut gone = match platform.quit_app(main.pid)? {
        QuitSent::Sent => cfg.gone(procs, cfg.wait),
        QuitSent::Refused(_) => false,
    };
    // A failed fallback (app not scriptable) moves on to the tray prompt.
    if !gone && matches!(platform.quit_fallback(&cfg.target.root), Ok(true)) {
        gone = cfg.gone(procs, cfg.wait);
    }
    if !gone && let Some(wait) = cfg.unattended {
        if !cfg.gone(procs, wait) {
            return Err(RecordError::StillRunning(in_install(
                &procs.list(),
                cfg.target,
            )));
        }
        gone = true;
    }
    if !gone {
        ask.wait_enter(&format!(
            "{} is still running. Please quit it from its tray or menu bar icon, then press Enter.",
            cfg.app_name
        ));
        gone = cfg.gone(procs, cfg.wait);
    }
    let mut forced = false;
    if !gone {
        let question = format!(
            "{} is still running. Force it to quit? Unsaved work in it may be lost. Type yes to force quit:",
            cfg.app_name
        );
        if !ask.yes(&question) {
            return Err(RecordError::NotQuit);
        }
        for p in in_install(&procs.list(), cfg.target) {
            platform.force_kill(p.pid)?;
        }
        forced = true;
        if !cfg.gone(procs, cfg.wait) {
            return Err(RecordError::NotQuit);
        }
    }
    let alive = procs.list();
    let leftovers = children
        .into_iter()
        .filter(|c| alive.iter().any(|p| p.pid == c.pid))
        .collect();
    Ok(QuitOutcome {
        main,
        forced,
        leftovers,
    })
}

/// Every process under `root_pid` that does not belong to the install.
fn descendants_outside(all: &[Proc], root_pid: u32, target: &Target) -> Vec<Proc> {
    let mut tree = vec![root_pid];
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&parent) = tree.get(i) {
        for p in all.iter().filter(|p| p.parent == Some(parent)) {
            if tree.contains(&p.pid) {
                continue;
            }
            tree.push(p.pid);
            if !target.owns(p) {
                out.push(p.clone());
            }
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests;
