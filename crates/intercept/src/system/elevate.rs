//! How the parent reaches the privileged side. Linux and macOS (`Sudo`): the same binary under
//! `sudo`. The password is asked once in the foreground (`sudo -v`); the session helper then starts
//! with `sudo -n` in its own process group, so Ctrl-C stops only the parent and the helper, seeing
//! its stdin close, removes the rules. Windows uses the WinDivert helper exe (`windows.rs`). Tests
//! use a fake.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};

use core_lib::AppId;

use super::{ChildArgs, HELPER};
use crate::state::Seen;
use crate::wire;

/// The QUIC count, the removal result and the helper's error lines a finished session reports.
pub type Finished = (Result<u64, String>, Result<(), String>, Vec<String>);

pub trait Backend {
    /// After consent and the marker: load the redirect and start capturing; returns the proxy port.
    /// `token` records a pf enable token in the marker before the redirect is in use.
    fn start(
        &mut self,
        gid: u32,
        child: &ChildArgs,
        token: &mut dyn FnMut(&str) -> Result<(), String>,
    ) -> Result<u16, String>;
    /// Stop capturing and remove the redirect. Adds what was seen to `seen`. A backend that never
    /// started reports the removal as done, since nothing was loaded.
    fn finish(&mut self, app: &AppId, har: &Path, seen: &mut Seen) -> Finished;
    /// At a later start: remove what a killed run left, as its marker lists.
    fn remove(&self, token: Option<&str>) -> Result<(), String>;
}

struct Helper {
    child: Child,
    out: BufReader<ChildStdout>,
}

#[derive(Default)]
pub struct Sudo {
    helper: Option<Helper>,
}

fn exe() -> io::Result<String> {
    Ok(std::env::current_exe()?.display().to_string())
}

/// One helper line, at most `wire::MAX_LINE` bytes; `None` at the end of its output.
fn read_line(out: &mut BufReader<ChildStdout>) -> Option<String> {
    let mut buf = Vec::new();
    let n = out
        .by_ref()
        .take(wire::MAX_LINE as u64 + 1)
        .read_until(b'\n', &mut buf)
        .ok()?;
    (n > 0).then(|| String::from_utf8_lossy(&buf).trim_end().to_owned())
}

fn spawn(args: &[String]) -> io::Result<Child> {
    let asked = Command::new("sudo").arg("-v").status()?;
    if !asked.success() {
        return Err(io::Error::other("sudo did not accept the password"));
    }
    let mut cmd = Command::new("sudo");
    cmd.arg("-n").arg(exe()?).arg(HELPER).args(args);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    // No terminal on any stream: sudo then needs no pseudo-terminal in the background group.
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
}

impl Backend for Sudo {
    fn start(
        &mut self,
        gid: u32,
        child: &ChildArgs,
        token: &mut dyn FnMut(&str) -> Result<(), String>,
    ) -> Result<u16, String> {
        let mut args = vec!["--gid".to_owned(), gid.to_string()];
        args.extend(child.to_args());
        let mut proc = spawn(&args).map_err(|e| e.to_string())?;
        let Some(mut out) = proc.stdout.take().map(BufReader::new) else {
            return Err("the helper has no output pipe".to_owned());
        };
        let ready = loop {
            match read_line(&mut out) {
                Some(l) if l.starts_with("token ") => token(l.trim_start_matches("token "))?,
                Some(l) => break l,
                None => break String::new(),
            }
        };
        self.helper = Some(Helper { child: proc, out });
        ready
            .strip_prefix("ready ")
            .and_then(|p| p.parse().ok())
            .ok_or_else(|| {
                ready.strip_prefix("error ").map_or_else(
                    || "the helper stopped before the redirect was ready (was the admin password refused?)".to_owned(),
                    str::to_owned,
                )
            })
    }

    fn finish(&mut self, app: &AppId, har: &Path, seen: &mut Seen) -> Finished {
        let mut quic = Err("the helper did not report it".to_owned());
        let Some(mut h) = self.helper.take() else {
            return (quic, Ok(()), Vec::new());
        };
        let mut removed = Err("the helper did not report it".to_owned());
        if let Some(mut stdin) = h.child.stdin.take() {
            // A helper that already exited cannot take it; its output ends either way.
            let _sent = writeln!(stdin, "stop").is_ok();
        }
        let mut errors = Vec::new();
        while let Some(line) = read_line(&mut h.out) {
            if line.starts_with('{') {
                wire::decode(&line, app, har, seen);
            } else if let Some(n) = line.strip_prefix("quic ") {
                quic = n.parse().map_err(|_| format!("not a number: {n}"));
            } else if let Some(e) = line.strip_prefix("quic-unknown ") {
                quic = Err(e.to_owned());
            } else if line == "removed" {
                removed = Ok(());
            } else if let Some(e) = line.strip_prefix("not-removed ") {
                removed = Err(e.to_owned());
            } else if let Some(e) = line.strip_prefix("error ") {
                errors.push(e.to_owned());
            }
        }
        let _waited = h.child.wait().is_ok();
        (quic, removed, errors)
    }

    fn remove(&self, token: Option<&str>) -> Result<(), String> {
        let mut cmd = Command::new("sudo");
        cmd.arg(exe().map_err(|e| e.to_string())?)
            .arg(HELPER)
            .arg("remove");
        if let Some(t) = token {
            cmd.args(["--token", t]);
        }
        let out = cmd
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("sudo: {e}"))?;
        if out.status.success() {
            return Ok(());
        }
        Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}
