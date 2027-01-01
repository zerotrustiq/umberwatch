use std::cell::RefCell;
use std::rc::Rc;

use core_lib::{CoreError, LaunchPlan};

use super::*;

/// A fake Electron-like app: quits on the first SIGTERM unless it cancels, counts every request.
#[derive(Default)]
struct State {
    running: bool,
    cancels_quit: bool,
    terms: u32,
    kills: u32,
    launches: u32,
}

#[derive(Clone)]
struct Fake(Rc<RefCell<State>>);

fn proc(pid: u32, parent: Option<u32>, exe: &str, cmd: &[&str]) -> Proc {
    Proc {
        pid,
        parent,
        exe: Some(PathBuf::from(exe)),
        cmd: cmd.iter().map(|s| (*s).to_owned()).collect(),
        keylog_env: Vec::new(),
        appimage: None,
    }
}

impl Processes for Fake {
    fn list(&self) -> Vec<Proc> {
        let mut out = vec![proc(99, Some(10), "/usr/bin/node", &["node", "mcp-server"])];
        if self.0.borrow().running {
            out.push(proc(
                10,
                None,
                "/opt/App/app",
                &["/opt/App/app", "--no-sandbox"],
            ));
            out.push(proc(
                11,
                Some(10),
                "/opt/App/app",
                &["/opt/App/app", "--type=renderer"],
            ));
        }
        out
    }
}

impl Platform for Fake {
    fn data_roots(&self) -> Result<Vec<PathBuf>, CoreError> {
        Ok(Vec::new())
    }
    fn home_dir(&self) -> Result<PathBuf, CoreError> {
        Ok(PathBuf::new())
    }
    fn make_private(&self, _: &Path) -> Result<(), CoreError> {
        Ok(())
    }
    fn quit_app(&self, pid: u32) -> Result<QuitSent, CoreError> {
        assert_eq!(pid, 10, "quit goes to the main process only");
        let mut s = self.0.borrow_mut();
        s.terms += 1;
        if !s.cancels_quit {
            s.running = false;
        }
        Ok(QuitSent::Sent)
    }
    fn force_kill(&self, _: u32) -> Result<(), CoreError> {
        let mut s = self.0.borrow_mut();
        s.kills += 1;
        s.running = false;
        Ok(())
    }
    fn launch_app(&self, _: &LaunchPlan) -> Result<(), CoreError> {
        self.0.borrow_mut().launches += 1;
        Ok(())
    }
}

struct Script {
    force: bool,
    asked: u32,
}

impl Ask for Script {
    fn yes(&mut self, _: &str) -> bool {
        self.asked += 1;
        self.force
    }
    fn wait_enter(&mut self, _: &str) {
        self.asked += 1;
    }
}

fn run(cancels_quit: bool, force: bool) -> (Result<QuitOutcome, RecordError>, Rc<RefCell<State>>) {
    let state = Rc::new(RefCell::new(State {
        running: true,
        cancels_quit,
        ..State::default()
    }));
    let fake = Fake(state.clone());
    let target = Target {
        root: PathBuf::from("/opt/App"),
        appimage: None,
    };
    let cfg = QuitConfig {
        app_name: "App",
        target: &target,
        wait: Duration::from_millis(30),
        poll: Duration::from_millis(5),
        unattended: None,
    };
    let mut ask = Script { force, asked: 0 };
    (quit(&fake, &fake, &mut ask, &cfg), state)
}

#[test]
fn graceful_quit_sends_one_sigterm_and_keeps_the_command_line() {
    let (out, state) = run(false, false);
    let out = out.unwrap();
    assert_eq!(state.borrow().terms, 1);
    assert_eq!(state.borrow().kills, 0);
    assert_eq!(out.main.cmd, ["/opt/App/app", "--no-sandbox"]);
    assert!(!out.forced);
    assert_eq!(
        out.leftovers.iter().map(|p| p.pid).collect::<Vec<_>>(),
        [99]
    );
}

#[test]
fn cancelled_quit_never_sends_a_second_sigterm_and_needs_a_second_yes() {
    let (out, state) = run(true, false);
    assert!(matches!(out, Err(RecordError::NotQuit)));
    assert_eq!(state.borrow().terms, 1);
    assert_eq!(state.borrow().kills, 0);

    let (out, state) = run(true, true);
    assert!(out.unwrap().forced);
    assert_eq!(state.borrow().terms, 1);
    assert!(state.borrow().kills >= 1);
}

#[test]
fn appimage_processes_match_by_file_and_their_own_mount_folder() {
    let target = Target {
        root: PathBuf::from("/tmp/.mount_cursorAAAA"),
        appimage: Some(PathBuf::from("/home/u/Cursor.AppImage")),
    };
    let vars = |file: &str, mount: &str| {
        Some(AppImageVars {
            file: PathBuf::from(file),
            mount: PathBuf::from(mount),
        })
    };
    let with = |exe: &str, v| Proc {
        appimage: v,
        ..proc(1, None, exe, &[])
    };
    // Relaunched: a new mount folder, same AppImage file.
    let relaunched = with(
        "/tmp/.mount_cursorBBBB/usr/share/cursor/cursor",
        vars("/home/u/Cursor.AppImage", "/tmp/.mount_cursorBBBB"),
    );
    assert!(target.owns(&relaunched));
    // A shell opened in the app's terminal inherits the variables.
    let shell = with(
        "/usr/bin/bash",
        vars("/home/u/Cursor.AppImage", "/tmp/.mount_cursorBBBB"),
    );
    assert!(!target.owns(&shell));
    let other = with(
        "/tmp/.mount_otherCCCC/app",
        vars("/home/u/Other.AppImage", "/tmp/.mount_otherCCCC"),
    );
    assert!(!target.owns(&other));
    // The mount folder found at discovery still counts without the variables.
    assert!(target.owns(&with(
        "/tmp/.mount_cursorAAAA/usr/share/cursor/cursor",
        None
    )));
    // Not running at discovery: the root is the file, and the runtime process runs from it.
    let packed = Target {
        root: PathBuf::from("/home/u/Cursor.AppImage"),
        ..target
    };
    assert!(!packed.owns(&with("/home/u/Cursor.AppImage", None)));
    assert!(packed.owns(&relaunched));
}

#[test]
fn stop_after_the_app_exited_counts_as_quit_and_still_relaunches() {
    let state = Rc::new(RefCell::new(State::default()));
    let fake = Fake(state.clone());
    let target = Target {
        root: PathBuf::from("/opt/App"),
        appimage: None,
    };
    let cfg = QuitConfig {
        app_name: "App",
        target: &target,
        wait: Duration::from_millis(30),
        poll: Duration::from_millis(5),
        unattended: None,
    };
    let normal = LaunchPlan::Exe {
        exe: PathBuf::from("/opt/App/app"),
        args: Vec::new(),
        env: Vec::new(),
    };
    let mut ask = Script {
        force: false,
        asked: 0,
    };
    let out =
        crate::restore::stop_and_restore(&fake, &fake, &mut ask, &cfg, Some(&normal)).unwrap();
    assert!(out.is_none());
    assert_eq!(state.borrow().terms, 0);
    assert_eq!(state.borrow().launches, 1);
    assert_eq!(ask.asked, 0);
}

#[test]
fn main_process_is_the_one_that_started_the_helpers_whatever_the_order() {
    let procs = [
        proc(
            5,
            Some(1),
            "/opt/App/chrome_crashpad_handler",
            &["crashpad", "--monitor-self"],
        ),
        proc(
            30,
            Some(12),
            "/opt/App/app",
            &["/opt/App/app", "server.js", "--node-ipc"],
        ),
        proc(
            12,
            Some(10),
            "/opt/App/app",
            &["/opt/App/app", "--type=utility"],
        ),
        proc(
            10,
            Some(1),
            "/opt/App/app",
            &["/opt/App/app", "--no-sandbox"],
        ),
        proc(
            11,
            Some(10),
            "/opt/App/app",
            &["/opt/App/app", "--type=renderer"],
        ),
    ];
    assert_eq!(main_process(&procs).map(|p| p.pid), Some(10));
    // Just launched, no helper yet: the one whose parent is outside the list.
    assert_eq!(main_process(&procs[3..4]).map(|p| p.pid), Some(10));
}

#[test]
fn unattended_quit_waits_then_stops_without_force_or_relaunch() {
    let state = Rc::new(RefCell::new(State {
        running: true,
        cancels_quit: true,
        ..State::default()
    }));
    let fake = Fake(state.clone());
    let target = Target {
        root: PathBuf::from("/opt/App"),
        appimage: None,
    };
    let cfg = QuitConfig {
        app_name: "App",
        target: &target,
        wait: Duration::from_millis(30),
        poll: Duration::from_millis(5),
        unattended: Some(Duration::from_millis(30)),
    };
    let normal = LaunchPlan::Exe {
        exe: PathBuf::from("/opt/App/app"),
        args: Vec::new(),
        env: Vec::new(),
    };
    let mut ask = Script {
        force: true,
        asked: 0,
    };
    let out = crate::restore::stop_and_restore(&fake, &fake, &mut ask, &cfg, Some(&normal));
    let Err(RecordError::StillRunning(procs)) = out else {
        panic!("expected StillRunning, got {out:?}");
    };
    assert_eq!(procs.iter().map(|p| p.pid).collect::<Vec<_>>(), [10, 11]);
    assert_eq!(ask.asked, 0, "no prompt, no force-quit question");
    let s = state.borrow();
    assert_eq!((s.terms, s.kills, s.launches), (1, 0, 0));
}

#[test]
fn wait_main_finds_the_started_app_or_gives_up() {
    let state = Rc::new(RefCell::new(State::default()));
    let fake = Fake(state.clone());
    let target = Target {
        root: PathBuf::from("/opt/App"),
        appimage: None,
    };
    let (window, poll) = (Duration::from_millis(20), Duration::from_millis(5));
    assert!(wait_main(&fake, &target, window, poll).is_none());
    state.borrow_mut().running = true;
    assert_eq!(
        wait_main(&fake, &target, window, poll).map(|p| p.pid),
        Some(10)
    );
}
