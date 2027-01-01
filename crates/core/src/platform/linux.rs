use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::conns::{self, Conn};
use super::redirect::{self, NFT_TABLE, QUIC_COUNTER, Redirect};
use super::{
    AppImageProc, AppImageVars, CaCert, LaunchPlan, Platform, QuitSent, StoreResult, TrustScope,
    env_dir, run, run_attached, run_input, spawn, unix, unsupported,
};
use crate::CoreError;

/// `update-ca-certificates` reads `*.crt` files from here.
const SYSTEM_CA_DIR: &str = "/usr/local/share/ca-certificates";
const SYSTEM_STORE: &str = "system store (update-ca-certificates)";
const NSS_STORE: &str = "NSS database (Chromium)";
const NO_CERTUTIL: &str = "certutil is not installed. It adds the session CA to the NSS database that Chromium apps read. \
     Install it (Ubuntu and Debian: libnss3-tools; Fedora: nss-tools; Arch: nss), then run again";
const NO_TERMINAL: &str =
    "skipped: sudo cannot ask for the password without a terminal and needs one";
/// `/proc/net/tcp` is read up to this many bytes.
const MAX_PROC_NET: u64 = 32 << 20;
/// `/proc/<pid>/environ` is read up to this many bytes (the kernel's own limit is lower).
const MAX_ENVIRON: u64 = 4 << 20;

pub struct Linux;

impl Platform for Linux {
    fn data_roots(&self) -> Result<Vec<PathBuf>, CoreError> {
        let config = match env_dir("XDG_CONFIG_HOME") {
            Ok(dir) if dir.is_absolute() => dir,
            _ => self.home_dir()?.join(".config"),
        };
        Ok(vec![config])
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

    fn appimage_processes(&self) -> Vec<AppImageProc> {
        use std::os::unix::fs::MetadataExt;
        let Ok(me) = std::fs::metadata("/proc/self").map(|m| m.uid()) else {
            return Vec::new();
        };
        let Ok(rd) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for proc in rd.flatten().take(conns::MAX_LINES) {
            let dir = proc.path();
            let mine = proc
                .file_name()
                .to_str()
                .is_some_and(|n| n.parse::<u32>().is_ok())
                && std::fs::metadata(&dir).is_ok_and(|m| m.uid() == me);
            if !mine {
                continue;
            }
            // The process may have exited, or its environment may not be readable.
            let Ok(exe) = std::fs::read_link(dir.join("exe")) else {
                continue;
            };
            let Ok(environ) = read_bytes(&dir.join("environ"), MAX_ENVIRON) else {
                continue;
            };
            let entries = environ
                .split(|&b| b == 0)
                .filter_map(|e| std::str::from_utf8(e).ok());
            if let Some(vars) = AppImageVars::from_environ(entries) {
                out.push(AppImageProc { exe, vars });
            }
        }
        out
    }

    fn quit_app(&self, pid: u32) -> Result<QuitSent, CoreError> {
        unix::quit_app(pid)
    }

    fn force_kill(&self, pid: u32) -> Result<(), CoreError> {
        unix::force_kill(pid)
    }

    fn launch_app(&self, plan: &LaunchPlan) -> Result<(), CoreError> {
        match plan {
            LaunchPlan::Exe { exe, args, env } => spawn(exe, args, env),
            other => Err(unsupported(other)),
        }
    }

    fn trust_preflight(&self) -> Result<(), String> {
        if on_path("certutil") {
            Ok(())
        } else {
            Err(NO_CERTUTIL.to_owned())
        }
    }

    /// `--intercept` needs the NSS database Chromium reads; `--system` needs the system store every other
    /// program reads, and the NSS database stays best effort there.
    fn store_needed(&self, store: &str, scope: TrustScope) -> bool {
        match scope {
            TrustScope::App => store == NSS_STORE,
            TrustScope::System => store == SYSTEM_STORE,
        }
    }

    fn trust_ca(&self, ca: &CaCert) -> Vec<StoreResult> {
        let copy = system_copy(ca);
        let system = if sudo_usable() {
            run_attached(
                "sudo",
                [OsStr::new("cp"), ca.pem.as_os_str(), copy.as_os_str()],
            )
            .and_then(|()| run_attached("sudo", ["update-ca-certificates"]))
        } else {
            Err(NO_TERMINAL.to_owned())
        };
        let nss = self.nss_db().and_then(|db| {
            create_nss_db(&db)?;
            run_attached(
                "certutil",
                [
                    OsStr::new("-d"),
                    nss_arg(&db).as_os_str(),
                    OsStr::new("-A"),
                    OsStr::new("-t"),
                    OsStr::new("C,,"),
                    OsStr::new("-n"),
                    OsStr::new(&ca.name),
                    OsStr::new("-i"),
                    ca.pem.as_os_str(),
                ],
            )
        });
        stores(system, nss)
    }

    fn untrust_ca(&self, ca: &CaCert) -> Vec<StoreResult> {
        let copy = system_copy(ca);
        // No copy means the CA never went into the system store: nothing to remove, no sudo.
        let system = if copy.is_file() {
            run_attached(
                "sudo",
                [OsStr::new("rm"), OsStr::new("-f"), copy.as_os_str()],
            )
            .and_then(|()| run_attached("sudo", ["update-ca-certificates", "--fresh"]))
        } else {
            Ok(())
        };
        let nss = self.nss_db().and_then(|db| {
            run_attached(
                "certutil",
                [
                    OsStr::new("-d"),
                    nss_arg(&db).as_os_str(),
                    OsStr::new("-D"),
                    OsStr::new("-n"),
                    OsStr::new(&ca.name),
                ],
            )
        });
        stores(system, nss)
    }

    fn list_connections(&self, pids: &[u32]) -> Result<Vec<Conn>, CoreError> {
        let mut by_inode = HashMap::new();
        for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
            // A missing table (no IPv6) has no connections to add.
            if let Ok(text) = read_capped(Path::new(table)) {
                by_inode.extend(conns::proc_net_tcp(&text));
            }
        }
        let mut out = Vec::new();
        for &pid in pids {
            // The process may have exited since it was listed.
            let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
                continue;
            };
            for fd in fds.flatten().take(conns::MAX_LINES) {
                if let Ok(link) = std::fs::read_link(fd.path())
                    && let Some(inode) = conns::socket_inode(&link.to_string_lossy())
                    && let Some(&remote) = by_inode.get(&inode)
                {
                    out.push(Conn { pid, remote });
                }
            }
        }
        Ok(out)
    }

    fn free_gid(&self) -> Result<u32, CoreError> {
        for gid in redirect::GID_CANDIDATES {
            // getent exits 2 when no group has this id (files, LDAP or any other NSS source).
            let status = Command::new("getent")
                .args(["group", &gid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .status()
                .map_err(|e| CoreError::Command {
                    command: "getent",
                    reason: e.to_string(),
                })?;
            if status.code() == Some(2) {
                return Ok(gid);
            }
        }
        Err(CoreError::Command {
            command: "getent",
            reason: "every candidate group id is in use".to_owned(),
        })
    }

    fn redirect_install(&self, r: Redirect) -> Result<Option<String>, CoreError> {
        run_input("nft", ["-f", "-"], &redirect::nft_table(r)).map(|_| None)
    }

    fn redirect_remove(&self, _token: Option<&str>) -> Result<(), CoreError> {
        match run("nft", ["delete", "table", "inet", NFT_TABLE]) {
            // Already gone (reboot, or removed by hand) counts as removed.
            Err(CoreError::Command { reason, .. }) if reason.contains("No such file") => Ok(()),
            other => other.map(drop),
        }
    }

    fn quic_rejected(&self) -> Result<u64, CoreError> {
        let text = run("nft", ["list", "counter", "inet", NFT_TABLE, QUIC_COUNTER])?;
        redirect::nft_counter(&text).ok_or_else(|| CoreError::Command {
            command: "nft",
            reason: "no packet count in the counter listing".to_owned(),
        })
    }

    fn original_dst(&self, sock: socket2::SockRef<'_>) -> Result<SocketAddr, CoreError> {
        let fail = |reason: String| CoreError::Command {
            command: "SO_ORIGINAL_DST",
            reason,
        };
        let local = sock.local_addr().map_err(|e| fail(e.to_string()))?;
        let addr = if local.is_ipv6() {
            sock.original_dst_v6()
        } else {
            sock.original_dst_v4()
        }
        .map_err(|e| fail(e.to_string()))?;
        addr.as_socket()
            .ok_or_else(|| fail("not an IP address".to_owned()))
    }

    fn process_at(&self, peer: SocketAddr) -> Option<(u32, String)> {
        let table = if peer.is_ipv6() {
            "/proc/net/tcp6"
        } else {
            "/proc/net/tcp"
        };
        let inode = conns::proc_net_tcp_inode(&read_capped(Path::new(table)).ok()?, peer)?;
        let want = format!("socket:[{inode}]");
        // Other users' processes are not readable: they stay unknown.
        for proc in std::fs::read_dir("/proc")
            .ok()?
            .flatten()
            .take(conns::MAX_LINES)
        {
            let Some(pid) = proc.file_name().to_str().and_then(|n| n.parse().ok()) else {
                continue;
            };
            let Ok(fds) = std::fs::read_dir(proc.path().join("fd")) else {
                continue;
            };
            let owns = fds.flatten().take(conns::MAX_LINES).any(|fd| {
                std::fs::read_link(fd.path()).is_ok_and(|l| l.as_os_str() == want.as_str())
            });
            if owns {
                let comm = std::fs::read_to_string(proc.path().join("comm")).unwrap_or_default();
                return Some((pid, comm.trim().to_owned()));
            }
        }
        None
    }
}

impl Linux {
    /// The NSS database Electron reads: `~/.pki/nssdb` when present, else `~/.local/share/pki/nssdb` (Chromium M146+).
    fn nss_db(&self) -> Result<PathBuf, String> {
        let home = self.home_dir().map_err(|e| e.to_string())?;
        let legacy = home.join(".pki/nssdb");
        Ok(if legacy.is_dir() {
            legacy
        } else {
            home.join(".local/share/pki/nssdb")
        })
    }
}

/// sudo can run when it can ask on the controlling terminal, or when it needs no password at all
/// (cached credentials or a NOPASSWD rule, as on CI runners).
fn sudo_usable() -> bool {
    let terminal = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_ok();
    terminal
        || std::process::Command::new("sudo")
            .args(["-n", "true"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

fn on_path(tool: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(tool).is_file()))
}

fn system_copy(ca: &CaCert) -> PathBuf {
    Path::new(SYSTEM_CA_DIR).join(format!("umberwatch-{}.crt", ca.sha1))
}

fn nss_arg(db: &Path) -> std::ffi::OsString {
    let mut arg = std::ffi::OsString::from("sql:");
    arg.push(db);
    arg
}

/// Creates an empty NSS database as the user when none exists yet.
fn create_nss_db(db: &Path) -> Result<(), String> {
    if db.join("cert9.db").is_file() {
        return Ok(());
    }
    std::fs::create_dir_all(db).map_err(|e| format!("{}: {e}", db.display()))?;
    run_attached(
        "certutil",
        [
            OsStr::new("-d"),
            nss_arg(db).as_os_str(),
            OsStr::new("-N"),
            OsStr::new("--empty-password"),
        ],
    )
}

fn stores(system: Result<(), String>, nss: Result<(), String>) -> Vec<StoreResult> {
    vec![
        StoreResult {
            store: SYSTEM_STORE,
            result: system,
        },
        StoreResult {
            store: NSS_STORE,
            result: nss,
        },
    ]
}

fn read_bytes(path: &Path, cap: u64) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(cap)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn read_capped(path: &Path) -> std::io::Result<String> {
    let mut text = String::new();
    std::fs::File::open(path)?
        .take(MAX_PROC_NET)
        .read_to_string(&mut text)?;
    Ok(text)
}
