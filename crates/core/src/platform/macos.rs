use std::ffi::OsStr;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::conns::{self, Conn};
use super::redirect::{self, PF_ANCHOR, Redirect};
use super::{
    CaCert, LaunchPlan, Platform, QuitSent, StoreResult, env_dir, run, run_attached, run_input,
    spawn, unix, unsupported,
};
use crate::CoreError;

const SYSTEM_KEYCHAIN: &str = "/Library/Keychains/System.keychain";

pub struct MacOs;

impl Platform for MacOs {
    fn data_roots(&self) -> Result<Vec<PathBuf>, CoreError> {
        Ok(vec![self.home_dir()?.join("Library/Application Support")])
    }

    fn home_dir(&self) -> Result<PathBuf, CoreError> {
        env_dir("HOME")
    }

    fn make_private(&self, dir: &Path) -> Result<(), CoreError> {
        unix::make_private(dir)
    }

    fn create_private_file(&self, path: &Path) -> Result<std::fs::File, CoreError> {
        unix::create_private_file(path)
    }

    fn quit_app(&self, pid: u32) -> Result<QuitSent, CoreError> {
        unix::quit_app(pid)
    }

    fn quit_fallback(&self, app: &Path) -> Result<bool, CoreError> {
        let path = app
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        run("osascript", ["-e", &format!("quit app \"{path}\"")]).map(|_| true)
    }

    fn force_kill(&self, pid: u32) -> Result<(), CoreError> {
        unix::force_kill(pid)
    }

    fn launch_app(&self, plan: &LaunchPlan) -> Result<(), CoreError> {
        match plan {
            LaunchPlan::Bundle { bundle, args, env } => {
                let mut argv = vec!["-n".into(), "-a".into(), bundle.clone().into_os_string()];
                for (k, v) in env {
                    argv.push("--env".into());
                    argv.push(format!("{k}={v}").into());
                }
                argv.push("--args".into());
                argv.extend(args.iter().map(Into::into));
                spawn(Path::new("open"), argv, &[])
            }
            LaunchPlan::Exe { exe, args, env } => spawn(exe, args, env),
            other @ LaunchPlan::Msix { .. } => Err(unsupported(other)),
        }
    }

    fn trust_ca(&self, ca: &CaCert) -> Vec<StoreResult> {
        // No `-p ssl`: Claude ignores a trust setting limited to SSL.
        let result = run_attached(
            "sudo",
            [
                OsStr::new("security"),
                OsStr::new("add-trusted-cert"),
                OsStr::new("-d"),
                OsStr::new("-r"),
                OsStr::new("trustRoot"),
                OsStr::new("-k"),
                OsStr::new(SYSTEM_KEYCHAIN),
                ca.pem.as_os_str(),
            ],
        );
        vec![StoreResult {
            store: "System keychain",
            result,
        }]
    }

    fn untrust_ca(&self, ca: &CaCert) -> Vec<StoreResult> {
        let trust = run_attached(
            "sudo",
            [
                OsStr::new("security"),
                OsStr::new("remove-trusted-cert"),
                OsStr::new("-d"),
                ca.pem.as_os_str(),
            ],
        );
        let cert = run_attached(
            "sudo",
            [
                "security",
                "delete-certificate",
                "-Z",
                ca.sha1.as_str(),
                SYSTEM_KEYCHAIN,
            ],
        );
        vec![
            StoreResult {
                store: "System keychain trust setting",
                result: trust,
            },
            StoreResult {
                store: "System keychain",
                result: cert,
            },
        ]
    }

    fn list_connections(&self, pids: &[u32]) -> Result<Vec<Conn>, CoreError> {
        if pids.is_empty() {
            return Ok(Vec::new());
        }
        let list: Vec<String> = pids.iter().map(u32::to_string).collect();
        match run(
            "lsof",
            ["-nP", "-iTCP", "-a", "-p", &list.join(","), "-F", "pn"],
        ) {
            Ok(text) => Ok(conns::lsof(&text)),
            // lsof exits 1 with no output when none of the processes has a TCP socket.
            Err(CoreError::Command { reason, .. }) if reason.is_empty() => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    fn free_gid(&self) -> Result<u32, CoreError> {
        let used = redirect::used_gids(&run("dscl", [".", "-list", "/Groups", "PrimaryGroupID"])?);
        redirect::GID_CANDIDATES
            .into_iter()
            .find(|g| !used.contains(g))
            .ok_or_else(|| CoreError::Command {
                command: "dscl",
                reason: "every candidate group id is in use".to_owned(),
            })
    }

    fn redirect_install(&self, r: Redirect) -> Result<Option<String>, CoreError> {
        run_input(
            "pfctl",
            ["-a", PF_ANCHOR, "-f", "-"],
            &redirect::pf_anchor(r),
        )?;
        // pfctl prints the enable token on stderr.
        let out = Command::new("pfctl")
            .arg("-E")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| CoreError::Command {
                command: "pfctl",
                reason: e.to_string(),
            })?;
        let text = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        redirect::pf_token(&text)
            .map(Some)
            .ok_or_else(|| CoreError::Command {
                command: "pfctl",
                reason: format!("no enable token in: {}", text.trim()),
            })
    }

    fn redirect_remove(&self, token: Option<&str>) -> Result<(), CoreError> {
        run("pfctl", ["-a", PF_ANCHOR, "-F", "all"])?;
        match token {
            Some(t) => run("pfctl", ["-X", t]).map(drop),
            None => Ok(()),
        }
    }

    fn quic_rejected(&self) -> Result<u64, CoreError> {
        let text = run("pfctl", ["-a", PF_ANCHOR, "-s", "labels"])?;
        Ok(redirect::pf_label_packets(&text).unwrap_or(0))
    }

    fn state_dst(&self, peer: SocketAddr) -> Result<Option<SocketAddr>, CoreError> {
        Ok(redirect::pf_state_dst(
            &run("pfctl", ["-s", "state"])?,
            peer,
        ))
    }

    fn process_at(&self, peer: SocketAddr) -> Option<(u32, String)> {
        let text = run("lsof", ["-nP", &format!("-iTCP@{peer}"), "-F", "pc"]).ok()?;
        conns::lsof_command(&text, std::process::id())
    }
}
