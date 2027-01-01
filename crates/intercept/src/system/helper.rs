//! The privileged helper (`sudo umberwatch __system-helper`, root). It starts the capture child with
//! the user's uid and the dedicated gid, loads the redirect rules once the child listens, relays the
//! child's lines to the parent, and removes the rules when the parent says `stop`, when the parent's
//! pipe closes (Ctrl-C) or when the child's pipe closes. It never touches the user's files.
//!
//! Lines to the parent: `token <t>`, `ready <port>`, `error <text>`, the child's wire lines,
//! `quic <n>` or `quic-unknown <text>`, and always last `removed` or `not-removed <text>`.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use core_lib::Platform;
use core_lib::platform::Redirect;

use super::{CAPTURE, ChildArgs, lookup, send_line};

/// After `stop`, the child has this long to send its lines and exit.
const STOP_WAIT: Duration = Duration::from_secs(30);

enum Event {
    Stop,
    ChildGone,
}

/// `__system-helper remove [--token T]` or `__system-helper --gid G <child args>`.
pub fn main(platform: &dyn Platform, args: &[String]) -> Result<(), String> {
    let flag = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
    };
    if args.first().map(String::as_str) == Some("remove") {
        return platform
            .redirect_remove(flag("--token").map(String::as_str))
            .map_err(|e| e.to_string());
    }
    let gid = flag("--gid")
        .and_then(|g| g.parse().ok())
        .ok_or("no --gid")?;
    let child = ChildArgs::parse(args).ok_or("incomplete capture arguments")?;
    session(platform, gid, &child);
    Ok(())
}

fn session(platform: &dyn Platform, gid: u32, args: &ChildArgs) {
    let mut child = match spawn(gid, args) {
        Ok(c) => c,
        Err(e) => {
            send_line(&format!("error the capture process did not start: {e}"));
            return send_line("removed");
        }
    };
    let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        return stop_child(
            &mut child,
            None,
            "error the capture process has no pipes",
            Ok(()),
        );
    };
    let stdin = Arc::new(Mutex::new(stdin));
    let mut out = BufReader::new(stdout);
    let mut first = String::new();
    let port = match out.read_line(&mut first) {
        Ok(_) => first
            .trim()
            .strip_prefix("ready ")
            .and_then(|p| p.parse::<u16>().ok()),
        Err(_) => None,
    };
    let Some(port) = port else {
        let why = first.trim();
        let msg = format!(
            "error the capture process did not start: {}",
            why.strip_prefix("error ").unwrap_or(why)
        );
        return stop_child(&mut child, Some(&stdin), &msg, Ok(()));
    };
    let token = match platform.redirect_install(Redirect { port, gid }) {
        Ok(t) => t,
        Err(e) => {
            // A half-loaded pf anchor is flushed; a refused nft table was never added.
            let msg = format!("error the redirect rules were refused: {e}");
            let undo = platform.redirect_remove(None).map_err(|u| u.to_string());
            return stop_child(&mut child, Some(&stdin), &msg, undo);
        }
    };
    if let Some(t) = &token {
        send_line(&format!("token {t}"));
    }
    send_line(&format!("ready {port}"));

    let (tx, rx) = mpsc::channel();
    let parent_tx = tx.clone();
    std::thread::spawn(move || {
        // `stop`, or the parent's pipe closing (Ctrl-C, crash), ends the session the same way.
        for line in std::io::stdin().lock().lines() {
            if line.map_or(true, |l| l.trim() == "stop") {
                break;
            }
        }
        drop(parent_tx.send(Event::Stop));
    });
    let answers = stdin.clone();
    std::thread::spawn(move || {
        let platform = core_lib::platform::current();
        for line in out.lines().map_while(Result::ok) {
            match lookup::answer_line(&platform, &line) {
                Some(answer) => write_child(&answers, &answer),
                None => send_line(&line),
            }
        }
        drop(tx.send(Event::ChildGone));
    });

    if let Ok(Event::ChildGone) = rx.recv() {
        let at = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now())
            .format("%Y-%m-%d %H:%M:%S UTC");
        send_line(&format!(
            "error the capture process ended early at {at}; nothing after that was captured"
        ));
    } else {
        write_child(&stdin, "stop");
        loop {
            match rx.recv_timeout(STOP_WAIT) {
                Ok(Event::ChildGone) | Err(RecvTimeoutError::Disconnected) => break,
                Ok(Event::Stop) => {}
                Err(RecvTimeoutError::Timeout) => {
                    send_line("error the capture process did not stop in time and was ended");
                    break;
                }
            }
        }
    }
    finish(&mut child);
    match platform.quic_rejected() {
        Ok(n) => send_line(&format!("quic {n}")),
        Err(e) => send_line(&format!("quic-unknown {e}")),
    }
    status(
        platform
            .redirect_remove(token.as_deref())
            .map_err(|e| e.to_string()),
    );
}

fn status(removed: Result<(), String>) {
    match removed {
        Ok(()) => send_line("removed"),
        Err(e) => send_line(&format!("not-removed {e}")),
    }
}

fn spawn(gid: u32, args: &ChildArgs) -> std::io::Result<Child> {
    let uid: u32 = std::env::var("SUDO_UID")
        .ok()
        .and_then(|u| u.parse().ok())
        .ok_or_else(|| {
            std::io::Error::other("SUDO_UID is not set: start umberwatch through sudo")
        })?;
    // With `uid` set while root and no `groups` given, std drops every supplementary group.
    Command::new(std::env::current_exe()?)
        .arg(CAPTURE)
        .args(args.to_args())
        .uid(uid)
        .gid(gid)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
}

fn write_child(stdin: &Mutex<ChildStdin>, line: &str) {
    let mut w = stdin.lock().unwrap_or_else(PoisonError::into_inner);
    // A child that already exited cannot take the line; its exit is seen on its stdout.
    let _sent = writeln!(w, "{line}").and_then(|()| w.flush()).is_ok();
}

fn stop_child(
    child: &mut Child,
    stdin: Option<&Mutex<ChildStdin>>,
    msg: &str,
    removed: Result<(), String>,
) {
    if let Some(s) = stdin {
        write_child(s, "stop");
    }
    finish(child);
    send_line(msg);
    status(removed);
}

/// Wait for the child; if it is still running, end it.
fn finish(child: &mut Child) {
    if matches!(child.try_wait(), Ok(None)) {
        let _ended = child.kill().is_ok();
    }
    let _waited = child.wait().is_ok();
}
