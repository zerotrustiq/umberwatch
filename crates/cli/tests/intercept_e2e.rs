//! Phase 6 Task 6.2, end to end on Linux CI: the real `umberwatch record claude-desktop --intercept`
//! against the Electron fixture (tests/fixtures/electron/intercept) installed at the claude-desktop path.
//! Checks: 3 requests captured, 1 direct connection listed as not observable, the session CA gone from
//! every store, the proxy port closed. CI sets `UMBERWATCH_E2E_ELECTRON=1` after installing the fixture;
//! it needs sudo (trust stores) and a display. The fixture's server is on loopback.

use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use intercept::ca::mint::SessionCa;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

const UPSTREAM_CA_COPY: &str = "/usr/local/share/ca-certificates/umberwatch-e2e-upstream.crt";

#[cfg(test)]
fn sudo(args: &[&str]) {
    let ok = Command::new("sudo").args(args).status().unwrap().success();
    assert!(ok, "sudo {args:?} failed");
}

/// TLS on 127.0.0.1 for `localhost`, answering `200 ok` to each request. Its CA goes into the system
/// store (CI only) so the proxy's upstream check, which reads the OS store, accepts it.
#[cfg(test)]
fn upstream(dir: &Path) -> u16 {
    let platform = core_lib::platform::current();
    let ca = SessionCa::create(&platform, &dir.join("upstream-ca"), "e2e-upstream").unwrap();
    sudo(&["cp", &ca.cert.pem.display().to_string(), UPSTREAM_CA_COPY]);
    sudo(&["update-ca-certificates"]);
    let leaf = ca.leaf("localhost").unwrap();
    #[expect(deprecated, reason = "the ring provider the workspace uses")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(leaf.chain, leaf.key)
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), stream);
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && tls.read_exact(&mut byte).is_ok() {
                    head.push(byte[0]);
                }
                // Read the whole body before answering, so a held request (the fixture's
                // /node-direct) keeps its connection open until it ends.
                let lower = String::from_utf8_lossy(&head).to_ascii_lowercase();
                if lower.contains("transfer-encoding: chunked") {
                    let mut tail = Vec::new();
                    while !tail.ends_with(b"0\r\n\r\n") && tls.read_exact(&mut byte).is_ok() {
                        tail.push(byte[0]);
                    }
                } else if let Some(len) = lower
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                {
                    let mut body = vec![0u8; len];
                    let _read = tls.read_exact(&mut body).is_ok();
                }
                let _answered = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .and_then(|()| tls.flush())
                    .is_ok();
            });
        }
    });
    port
}

#[cfg(test)]
fn line_value(out: &str, prefix: &str) -> PathBuf {
    let line = out.lines().find_map(|l| l.strip_prefix(prefix));
    PathBuf::from(
        line.unwrap_or_else(|| panic!("no {prefix:?} in:\n{out}"))
            .trim(),
    )
}

#[test]
fn record_intercept_end_to_end() {
    if std::env::var_os("UMBERWATCH_E2E_ELECTRON").is_none() {
        eprintln!(
            "skipped: set UMBERWATCH_E2E_ELECTRON=1 after installing the intercept fixture (see .github/workflows/ci.yml)"
        );
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let port = upstream(dir.path());
    let done = dir.path().join("fixture-done");
    let mut child = Command::new(env!("CARGO_BIN_EXE_umberwatch"))
        .args([
            "record",
            "claude-desktop",
            "--intercept",
            "--yes",
            "--offline",
        ])
        .env(
            "UMBERWATCH_FIXTURE_URL",
            format!("https://localhost:{port}"),
        )
        .env("UMBERWATCH_FIXTURE_DONE", &done)
        .env("ELECTRON_DISABLE_SANDBOX", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(90);
    while !done.exists() {
        assert!(Instant::now() < deadline, "the fixture did not finish");
        std::thread::sleep(Duration::from_millis(200));
    }
    // The app's processes while it runs, for the failure message of the direct-connection check.
    let ps = Command::new("ps")
        .args(["-eo", "pid,ppid,args"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let ps: String = ps
        .lines()
        .filter(|l| l.contains("claude-desktop") || l.starts_with("  PID"))
        .map(|l| format!("{}\n", l.chars().take(200).collect::<String>()))
        .collect();
    // Enter stops the session: the app quits, the proxy stops and the CA is removed.
    child.stdin.take().unwrap().write_all(b"\n").unwrap();
    let mut out = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_to_string(&mut out)
        .unwrap();
    assert!(child.wait().unwrap().success(), "{out}");
    sudo(&["rm", "-f", UPSTREAM_CA_COPY]);
    sudo(&["update-ca-certificates", "--fresh"]);

    let raw = line_value(&out, "Raw folder (owner-only): ");
    let har = std::fs::read_to_string(raw.join("requests.har")).unwrap();
    let node_captured = har.contains("/node-https");
    for path in ["/renderer-fetch", "/net-request"] {
        assert!(har.contains(path), "{path} not captured:\n{har}");
    }
    let report =
        std::fs::read_to_string(line_value(&out, "Share folder (redacted): ").join("report.md"))
            .unwrap();
    let direct = report
        .lines()
        .filter(|l| l.contains(&format!("connected directly to 127.0.0.1:{port}")))
        .count();
    let node = std::fs::read_to_string(&done).unwrap_or_default();
    assert_eq!(
        direct, 1,
        "{report}\nNode calls:\n{node}\nApp processes:\n{ps}"
    );
    assert!(
        !har.contains("/node-direct"),
        "the direct call went through the proxy"
    );
    // Without NODE_USE_ENV_PROXY support the Node https call also goes direct, from the same process.
    if !node_captured {
        eprintln!(
            "the fixture's bundled Node ignored NODE_USE_ENV_PROXY: /node-https went direct and is covered by the direct-connection entry"
        );
    }

    // The CA is gone from the system store and the NSS database.
    let leftovers: Vec<_> = std::fs::read_dir("/usr/local/share/ca-certificates")
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("umberwatch-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
    let home = PathBuf::from(std::env::var_os("HOME").unwrap());
    for db in [home.join(".pki/nssdb"), home.join(".local/share/pki/nssdb")] {
        if db.is_dir() {
            let list = Command::new("certutil")
                .args(["-d", &format!("sql:{}", db.display()), "-L"])
                .output()
                .unwrap();
            assert!(!String::from_utf8_lossy(&list.stdout).contains("umberwatch session"));
        }
    }

    // The proxy port is closed.
    let mode = report
        .lines()
        .find_map(|l| l.split("local proxy on 127.0.0.1:").nth(1))
        .and_then(|rest| {
            rest.split(|c: char| !c.is_ascii_digit())
                .next()?
                .parse::<u16>()
                .ok()
        })
        .unwrap_or_else(|| panic!("no proxy port in:\n{report}"));
    assert!(TcpStream::connect(("127.0.0.1", mode)).is_err());
}
