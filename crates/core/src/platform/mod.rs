use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::CoreError;

pub mod conns;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
pub mod redirect;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::Linux as Current;
#[cfg(target_os = "macos")]
pub use macos::MacOs as Current;
#[cfg(windows)]
pub use windows::Windows as Current;

/// An installed MSIX package: full name (`Name_Version_Arch__PublisherId`) and root folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsixPackage {
    pub full_name: String,
    pub root: PathBuf,
}

/// Where a process started from an AppImage came from: the file (`APPIMAGE`) and the folder it is
/// mounted on for this launch (`APPDIR`, a new `/tmp/.mount_*` folder every time).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppImageVars {
    pub file: PathBuf,
    pub mount: PathBuf,
}

impl AppImageVars {
    /// From `NAME=value` environment entries; None unless both variables are set and absolute.
    pub fn from_environ<'a>(entries: impl IntoIterator<Item = &'a str>) -> Option<Self> {
        let (mut file, mut mount) = (None, None);
        for entry in entries {
            if let Some(v) = entry.strip_prefix("APPIMAGE=") {
                file = Some(PathBuf::from(v));
            } else if let Some(v) = entry.strip_prefix("APPDIR=") {
                mount = Some(PathBuf::from(v));
            }
        }
        Some(Self {
            file: file.filter(|p| p.is_absolute())?,
            mount: mount.filter(|p| p.is_absolute())?,
        })
    }
}

/// A running process of the current user that was started from an AppImage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppImageProc {
    pub exe: PathBuf,
    pub vars: AppImageVars,
}

/// Result of a graceful quit request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuitSent {
    Sent,
    /// The OS tool refused, with its own message (Windows: no window to close).
    Refused(String),
}

/// Environment variables added for the launched app, as name and value.
pub type Env = Vec<(String, String)>;

/// How to start an app. Arguments are passed as given; `Msix::args_line` is already quoted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchPlan {
    /// macOS: `open -n -a <bundle> --env <K=V> --args <args>`.
    Bundle {
        bundle: PathBuf,
        args: Vec<String>,
        env: Env,
    },
    Exe {
        exe: PathBuf,
        args: Vec<String>,
        env: Env,
    },
    /// Windows: `Invoke-CommandInDesktopPackage ... -PreventBreakaway`, run from a PowerShell that has `env` set.
    Msix {
        family: String,
        app_id: String,
        exe: PathBuf,
        args_line: String,
        env: Env,
    },
}

/// A session CA as the trust stores know it. The same values add and remove it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaCert {
    /// The certificate in PEM, inside the session's CA folder.
    pub pem: PathBuf,
    /// Common name, unique per session; the NSS nickname.
    pub name: String,
    /// SHA-1 of the DER certificate in upper-case hex (macOS `delete-certificate -Z`).
    pub sha1: String,
    /// Serial number in hex (Windows `certutil -delstore`).
    pub serial: String,
}

/// What happened in one trust store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreResult {
    pub store: &'static str,
    /// `Err` holds the tool's message or the reason the store was skipped.
    pub result: Result<(), String>,
}

/// Which clients must trust the session CA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustScope {
    /// `record --intercept`: the target app only (its Node gets `NODE_EXTRA_CA_CERTS`).
    App,
    /// `record --system`: every process, so the store other programs read.
    System,
}

pub use conns::Conn;
pub use redirect::Redirect;

/// OS-specific behaviour: paths, permissions, process control and launch.
pub trait Platform {
    /// Per-user folders where apps keep their data, in lookup order.
    fn data_roots(&self) -> Result<Vec<PathBuf>, CoreError>;
    /// The user's home folder.
    fn home_dir(&self) -> Result<PathBuf, CoreError>;
    /// Make an existing folder readable and writable by the current user only.
    fn make_private(&self, dir: &Path) -> Result<(), CoreError>;
    /// Create a new file for the current user only. Unix sets mode 0o600; on Windows the file
    /// inherits the owner-only ACL that `make_private` put on its folder.
    fn create_private_file(&self, path: &Path) -> Result<File, CoreError> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| CoreError::io(path, e))
    }
    /// Installed MSIX packages of one family (`Name_PublisherId`).
    fn msix_packages(&self, _family: &str) -> Result<Vec<MsixPackage>, CoreError> {
        Ok(Vec::new())
    }
    /// Values of an environment variable set in the OS user and system settings (Windows registry).
    fn system_env(&self, _name: &str) -> Result<Vec<String>, CoreError> {
        Ok(Vec::new())
    }
    /// Linux: the current user's processes started from an AppImage.
    fn appimage_processes(&self) -> Vec<AppImageProc> {
        Vec::new()
    }
    /// Ask a process to quit normally, once.
    fn quit_app(&self, pid: u32) -> Result<QuitSent, CoreError>;
    /// Second, OS-level quit request for an app (macOS `osascript`). Returns false if none exists.
    fn quit_fallback(&self, _app: &Path) -> Result<bool, CoreError> {
        Ok(false)
    }
    /// Kill a process at once. Only after the user's second yes.
    fn force_kill(&self, pid: u32) -> Result<(), CoreError>;
    fn launch_app(&self, plan: &LaunchPlan) -> Result<(), CoreError>;
    /// Add the session CA to every trust store the app reads. May ask for the admin password.
    fn trust_ca(&self, _ca: &CaCert) -> Vec<StoreResult> {
        Vec::new()
    }
    /// Before consent: the tools each needed store uses are present, else a message naming what to install.
    fn trust_preflight(&self) -> Result<(), String> {
        Ok(())
    }
    /// The session cannot go on when the CA is not in `store`.
    fn store_needed(&self, _store: &str, _scope: TrustScope) -> bool {
        true
    }
    /// Remove the session CA from every store `trust_ca` adds it to.
    fn untrust_ca(&self, _ca: &CaCert) -> Vec<StoreResult> {
        Vec::new()
    }
    /// Open TCP connections (established or connecting) of these processes.
    fn list_connections(&self, _pids: &[u32]) -> Result<Vec<Conn>, CoreError> {
        Ok(Vec::new())
    }
    /// `record --system`: a numeric group id no group uses, for the capture child.
    fn free_gid(&self) -> Result<u32, CoreError> {
        Err(not_here("a free group id"))
    }
    /// Load the redirect rules (as root). Returns the pf enable token on macOS.
    fn redirect_install(&self, _r: Redirect) -> Result<Option<String>, CoreError> {
        Err(not_here("the system redirect"))
    }
    /// Remove the redirect rules (as root); `token` is what `redirect_install` returned.
    fn redirect_remove(&self, _token: Option<&str>) -> Result<(), CoreError> {
        Err(not_here("the system redirect"))
    }
    /// UDP 443 sends the redirect rules rejected so far (as root).
    fn quic_rejected(&self) -> Result<u64, CoreError> {
        Err(not_here("the QUIC counter"))
    }
    /// Linux: where a redirected connection was going, from the kernel's NAT table.
    fn original_dst(&self, _sock: socket2::SockRef<'_>) -> Result<SocketAddr, CoreError> {
        Err(not_here("the original destination of a socket"))
    }
    /// macOS: where the redirected connection from `peer` was going, from pf's state table (as root).
    fn state_dst(&self, _peer: SocketAddr) -> Result<Option<SocketAddr>, CoreError> {
        Ok(None)
    }
    /// The process owning the local end `peer` of a connection to us, as pid and name.
    fn process_at(&self, _peer: SocketAddr) -> Option<(u32, String)> {
        None
    }
}

pub fn current() -> Current {
    Current
}

fn env_dir(var: &'static str) -> Result<PathBuf, CoreError> {
    match std::env::var_os(var) {
        Some(v) if !v.is_empty() => Ok(PathBuf::from(v)),
        _ => Err(CoreError::MissingEnv(var)),
    }
}

/// Run an OS tool, returning stdout. A non-zero exit is an error carrying stderr and stdout.
fn run<I, S>(command: &'static str, args: I) -> Result<String, CoreError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let out = Command::new(command)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| CoreError::Command {
            command,
            reason: e.to_string(),
        })?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() {
        return Ok(stdout);
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    Err(CoreError::Command {
        command,
        reason: format!("{} {}", stderr.trim(), stdout.trim())
            .trim()
            .to_owned(),
    })
}

fn not_here(what: &str) -> CoreError {
    CoreError::Command {
        command: "record --system",
        reason: format!("{what} is not available on this OS"),
    }
}

/// Run an OS tool with `input` on its stdin, returning stdout; a non-zero exit is an error with stderr.
#[cfg(unix)]
fn run_input<I, S>(command: &'static str, args: I, input: &str) -> Result<String, CoreError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    use std::io::Write;
    let fail = |reason: String| CoreError::Command { command, reason };
    let mut child = Command::new(command)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| fail(e.to_string()))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| fail(e.to_string()))?;
    }
    let out = child.wait_with_output().map_err(|e| fail(e.to_string()))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() {
        return Ok(stdout);
    }
    Err(fail(String::from_utf8_lossy(&out.stderr).trim().to_owned()))
}

/// Run an OS tool with our terminal attached, so `sudo` can ask for the password.
fn run_attached<I, S>(command: &'static str, args: I) -> Result<(), String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let out = Command::new(command)
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("{command}: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!(
        "{command}: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    ))
}

/// Start a program detached from our stdin and stdout, with `env` added; it keeps running after we exit.
fn spawn<I, S>(program: &Path, args: I, env: &[(String, String)]) -> Result<(), CoreError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    Command::new(program)
        .args(args)
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(drop)
        .map_err(|e| CoreError::io(program, e))
}

fn unsupported(plan: &LaunchPlan) -> CoreError {
    CoreError::Command {
        command: "launch",
        reason: format!("launch kind not available on this OS: {plan:?}"),
    }
}
