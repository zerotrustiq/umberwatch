use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use super::conns::{self, Conn};
use super::{
    CaCert, LaunchPlan, MsixPackage, Platform, QuitSent, StoreResult, env_dir, run, run_attached,
    spawn, unsupported,
};
use crate::CoreError;

pub struct Windows;

const PACKAGES_KEY: &str = r"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
const ENV_KEYS: [&str; 2] = [
    r"HKCU\Environment",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
];

impl Platform for Windows {
    fn data_roots(&self) -> Result<Vec<PathBuf>, CoreError> {
        Ok(vec![env_dir("APPDATA")?, env_dir("LOCALAPPDATA")?])
    }

    fn home_dir(&self) -> Result<PathBuf, CoreError> {
        env_dir("USERPROFILE")
    }

    /// Owner-only ACL: drop inherited entries and grant full control to the current user's SID.
    fn make_private(&self, dir: &Path) -> Result<(), CoreError> {
        let out = run("whoami", ["/user", "/fo", "csv", "/nh"])?;
        let sid = out
            .trim()
            .rsplit(',')
            .next()
            .map(|s| s.trim().trim_matches('"'))
            .filter(|s| s.starts_with("S-"))
            .ok_or_else(|| CoreError::Command {
                command: "whoami",
                reason: "no SID in output".to_owned(),
            })?;
        let grant = format!("*{sid}:(OI)(CI)F");
        run(
            "icacls",
            [
                dir.as_os_str(),
                "/inheritance:r".as_ref(),
                "/grant:r".as_ref(),
                grant.as_ref(),
            ],
        )
        .map(drop)
    }

    fn msix_packages(&self, family: &str) -> Result<Vec<MsixPackage>, CoreError> {
        let Some((name, publisher)) = family.rsplit_once('_') else {
            return Ok(Vec::new());
        };
        let prefix = format!("{name}_");
        let suffix = format!("__{publisher}");
        let Ok(list) = run("reg", ["query", PACKAGES_KEY]) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for key in list.lines().map(str::trim) {
            let Some(full_name) = key.rsplit('\\').next() else {
                continue;
            };
            if !full_name.starts_with(&prefix) || !full_name.ends_with(&suffix) {
                continue;
            }
            let values = run("reg", ["query", key, "/v", "PackageRootFolder"])?;
            if let Some(root) = reg_value(&values, "PackageRootFolder") {
                out.push(MsixPackage {
                    full_name: full_name.to_owned(),
                    root: PathBuf::from(root),
                });
            }
        }
        Ok(out)
    }

    fn system_env(&self, name: &str) -> Result<Vec<String>, CoreError> {
        Ok(ENV_KEYS
            .iter()
            .filter_map(|key| run("reg", ["query", *key, "/v", name]).ok())
            .filter_map(|out| reg_value(&out, name))
            .collect())
    }

    /// `taskkill` without `/F` only sends WM_CLOSE. Tray apps often cancel it.
    fn quit_app(&self, pid: u32) -> Result<QuitSent, CoreError> {
        match run("taskkill", ["/PID", &pid.to_string()]) {
            Ok(_) => Ok(QuitSent::Sent),
            Err(CoreError::Command { reason, .. }) => Ok(QuitSent::Refused(reason)),
            Err(e) => Err(e),
        }
    }

    fn force_kill(&self, pid: u32) -> Result<(), CoreError> {
        run("taskkill", ["/F", "/PID", &pid.to_string()]).map(drop)
    }

    fn launch_app(&self, plan: &LaunchPlan) -> Result<(), CoreError> {
        match plan {
            LaunchPlan::Exe { exe, args, env } => spawn(exe, args, env),
            LaunchPlan::Msix {
                family,
                app_id,
                exe,
                args_line,
                env,
            } => {
                // Set in this PowerShell first; whether the packaged app inherits it is not yet proven by a probe run.
                let set_env: String = env
                    .iter()
                    .map(|(k, v)| {
                        format!(
                            "Set-Item -Path {} -Value {}; ",
                            ps_quote(&format!("Env:{k}")),
                            ps_quote(v)
                        )
                    })
                    .collect();
                let script = format!(
                    "{set_env}Invoke-CommandInDesktopPackage -PackageFamilyName {} -AppId {} -Command {} -Args {} -PreventBreakaway",
                    ps_quote(family),
                    ps_quote(app_id),
                    ps_quote(&exe.to_string_lossy()),
                    ps_quote(args_line),
                );
                run("powershell", ["-NoProfile", "-Command", &script]).map(drop)
            }
            other @ LaunchPlan::Bundle { .. } => Err(unsupported(other)),
        }
    }

    fn trust_ca(&self, ca: &CaCert) -> Vec<StoreResult> {
        // CurrentUser Root store: Windows shows its own Security Warning dialog to confirm.
        let result = run_attached(
            "certutil",
            [
                OsStr::new("-user"),
                OsStr::new("-addstore"),
                OsStr::new("Root"),
                ca.pem.as_os_str(),
            ],
        );
        vec![StoreResult {
            store: "CurrentUser Root store",
            result,
        }]
    }

    fn untrust_ca(&self, ca: &CaCert) -> Vec<StoreResult> {
        let result = run_attached(
            "certutil",
            ["-user", "-delstore", "Root", ca.serial.as_str()],
        );
        vec![StoreResult {
            store: "CurrentUser Root store",
            result,
        }]
    }

    fn list_connections(&self, pids: &[u32]) -> Result<Vec<Conn>, CoreError> {
        let text = run("netstat", ["-ano"])?;
        Ok(conns::netstat(&text)
            .into_iter()
            .filter(|c| pids.contains(&c.pid))
            .collect())
    }
}

/// PowerShell single-quoted literal.
fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The data of `name` in `reg query` output: `    name    REG_SZ    data`.
fn reg_value(out: &str, name: &str) -> Option<String> {
    out.lines().find_map(|line| {
        let rest = line.trim_start().strip_prefix(name)?;
        if !rest.starts_with(char::is_whitespace) {
            return None;
        }
        let (_, data) = rest.trim_start().split_once(char::is_whitespace)?;
        let data = data.trim();
        (!data.is_empty()).then(|| data.to_owned())
    })
}
