//! `record --system`: every process's TCP 80/443 redirected into the proxy core for one session.
//!
//! Linux and macOS run three processes. The parent (the user's `umberwatch`) asks consent, trusts
//! the session CA, writes the marker and waits for Enter. The helper (`sudo umberwatch
//! __system-helper`, root) loads and removes the redirect rules. The capture child (`umberwatch
//! __system-capture`, the user's uid and a dedicated gid the rules skip) runs the proxy. Helper and
//! child talk over the child's stdin and stdout, parent and helper over the helper's.

pub mod accept;
pub mod capture;
pub mod consent;
pub mod coverage;
pub mod elevate;
#[cfg(unix)]
pub mod helper;
pub mod lookup;
pub mod marker;
pub mod session;
#[cfg(windows)]
pub mod windows;

/// This OS's way to the privileged side.
pub fn backend() -> Box<dyn elevate::Backend> {
    #[cfg(windows)]
    let b = windows::WinDivert::default();
    #[cfg(not(windows))]
    let b = elevate::Sudo::default();
    Box::new(b)
}

/// Hidden subcommands of the one binary.
pub const HELPER: &str = "__system-helper";
pub const CAPTURE: &str = "__system-capture";

/// One protocol line on stdout. Whoever reads it is our parent process; if it is gone, nobody does.
pub fn send_line(line: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let _sent = writeln!(out, "{line}").and_then(|()| out.flush()).is_ok();
}

/// What the capture child needs, passed from the parent through the helper as arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildArgs {
    pub ca_dir: std::path::PathBuf,
    pub ca_name: String,
    /// The CA's expiry, in seconds since 1970.
    pub ca_until: u64,
    pub app: String,
    /// The capture file in the run's `raw/` folder, appended to as each request completes.
    pub journal: std::path::PathBuf,
}

impl ChildArgs {
    pub fn to_args(&self) -> Vec<String> {
        vec![
            "--ca-dir".to_owned(),
            self.ca_dir.display().to_string(),
            "--ca-name".to_owned(),
            self.ca_name.clone(),
            "--ca-until".to_owned(),
            self.ca_until.to_string(),
            "--app".to_owned(),
            self.app.clone(),
            "--journal".to_owned(),
            self.journal.display().to_string(),
        ]
    }

    /// The inverse of `to_args`; `None` on anything else.
    pub fn parse(args: &[String]) -> Option<Self> {
        let get = |flag: &str| {
            args.iter()
                .position(|a| a == flag)
                .and_then(|i| args.get(i + 1))
                .cloned()
        };
        Some(Self {
            ca_dir: get("--ca-dir")?.into(),
            ca_name: get("--ca-name")?,
            ca_until: get("--ca-until")?.parse().ok()?,
            app: get("--app")?,
            journal: get("--journal")?.into(),
        })
    }
}
