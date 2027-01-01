//! Phase 7 Task 6.2, end to end on Linux CI inside `sudo unshare --net` (see .github/workflows/ci.yml):
//! the real `umberwatch record --system --yes`, run as the CI user, against fixture servers on the
//! dummy address 10.99.0.1. Five clients: a captured HTTPS POST, a client that trusts only its own CA
//! (passed through, then answered on retry), a UDP 443 send (QUIC counter 1), a client in the
//! excluded group (direct, not captured), a plain HTTP GET (captured). Then both cleanup cases: after
//! a normal exit and after `kill -9` plus the next start, no nft table, CA file or marker is left.
//! Skipped unless CI sets UMBERWATCH_E2E_SYSTEM=1 (it needs root, nft and a network namespace).
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::Arc;

use intercept::ca::mint::SessionCa;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, StreamOwned};

const ADDR: &str = "10.99.0.1";
const HOST: &str = "fixture.test";
const FIXTURE_CA: &str = "/usr/local/share/ca-certificates/umberwatch-e2e-fixture.crt";
const BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

#[cfg(test)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[expect(deprecated, reason = "the ring provider the workspace uses")]
    let p = rustls::crypto::ring::default_provider();
    Arc::new(p)
}

#[cfg(test)]
fn ok(cmd: &mut Command) -> bool {
    cmd.status().is_ok_and(|s| s.success())
}

/// Read one request (head plus Content-Length body), answer `200 ok`.
#[cfg(test)]
fn answer(stream: &mut (impl Read + Write)) {
    let mut reader = BufReader::new(&mut *stream);
    let mut len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; len];
    let _read = reader.read_exact(&mut body).is_ok();
    let _sent = stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        .is_ok();
}

/// HTTPS on 10.99.0.1:443 for fixture.test and plain HTTP on :80. The fixture CA goes into the
/// namespace's system store so the capture child's upstream check accepts it.
#[cfg(test)]
fn servers(dir: &Path) -> CertificateDer<'static> {
    let platform = core_lib::platform::current();
    let ca = SessionCa::create(&platform, &dir.join("fixture-ca"), "e2e-fixture").unwrap();
    std::fs::copy(&ca.cert.pem, FIXTURE_CA).unwrap();
    assert!(ok(&mut Command::new("update-ca-certificates")));
    let leaf = ca.leaf(HOST).unwrap();
    let cfg = Arc::new(
        ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(leaf.chain, leaf.key)
            .unwrap(),
    );
    let tls = TcpListener::bind((ADDR, 443)).unwrap();
    std::thread::spawn(move || {
        for mut s in tls.incoming().flatten() {
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                    return;
                };
                let mut tls = StreamOwned::new(conn, &mut s);
                answer(&mut tls);
                // End with close_notify: a rustls client reading to the end fails without it.
                tls.conn.send_close_notify();
                let _closed = tls.flush().is_ok();
            });
        }
    });
    let plain = TcpListener::bind((ADDR, 80)).unwrap();
    std::thread::spawn(move || {
        for mut s in plain.incoming().flatten() {
            std::thread::spawn(move || answer(&mut s));
        }
    });
    ca.der
}

/// POST over TLS to 10.99.0.1:443 with SNI fixture.test, trusting `roots`. True on `200`.
#[cfg(test)]
fn post(roots: RootCertStore, path: &str) -> bool {
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = ClientConnection::new(Arc::new(cfg), ServerName::try_from(HOST).unwrap()).unwrap();
    let mut tls = StreamOwned::new(conn, TcpStream::connect((ADDR, 443)).unwrap());
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 9\r\nConnection: close\r\n\r\nseed-body"
    );
    let mut resp = String::new();
    tls.write_all(req.as_bytes()).is_ok()
        && tls.read_to_string(&mut resp).is_ok()
        && resp.starts_with("HTTP/1.1 200")
}

#[cfg(test)]
fn system_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(BUNDLE).unwrap().flatten() {
        let _added = roots.add(c).is_ok();
    }
    roots
}

#[cfg(test)]
fn user_home(user: &str) -> PathBuf {
    let out = Command::new("getent")
        .args(["passwd", user])
        .output()
        .unwrap();
    let line = String::from_utf8(out.stdout).unwrap();
    PathBuf::from(line.trim().split(':').nth(5).unwrap())
}

/// `umberwatch <args>` as the CI user, which then reaches root through sudo itself.
#[cfg(test)]
fn umberwatch(user: &str, args: &[&str]) -> Command {
    let mut cmd = Command::new("sudo");
    cmd.args(["-u", user, "-H", "--", env!("CARGO_BIN_EXE_umberwatch")])
        .args(args);
    cmd
}

/// Start a system session and read its output until it is recording.
#[cfg(test)]
fn start(user: &str) -> (Child, BufReader<ChildStdout>, String) {
    let mut child = umberwatch(user, &["record", "--system", "--yes", "--offline"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut seen = String::new();
    while !seen.contains("Press Enter here to stop") {
        let mut line = String::new();
        assert!(
            out.read_line(&mut line).unwrap() > 0,
            "ended early:\n{seen}"
        );
        seen.push_str(&line);
    }
    (child, out, seen)
}

#[cfg(test)]
fn table_loaded() -> bool {
    ok(Command::new("nft")
        .args(["list", "table", "inet", "umberwatch"])
        .stdout(Stdio::null())
        .stderr(Stdio::null()))
}

/// Session CA copies left in the system store (the fixture's own CA excluded).
#[cfg(test)]
fn ca_left() -> Vec<String> {
    std::fs::read_dir("/usr/local/share/ca-certificates")
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("umberwatch-") && n != "umberwatch-e2e-fixture.crt")
        .collect()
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
fn record_system_end_to_end() {
    let (Some(_), Ok(user)) = (
        std::env::var_os("UMBERWATCH_E2E_SYSTEM"),
        std::env::var("UMBERWATCH_E2E_USER"),
    ) else {
        eprintln!("skipped: runs in CI inside sudo unshare --net (see .github/workflows/ci.yml)");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let fixture_ca = servers(dir.path());
    let marker = user_home(&user).join(".umberwatch/system/pending-removal.toml");

    let (mut child, mut out, mut text) = start(&user);
    assert!(table_loaded(), "no nft table while recording");
    // 1. Captured with its body: the client trusts the system store, which now has the session CA.
    assert!(post(system_roots(), "/captured"));
    // 2. Trusts only its own CA: the first try fails on the session certificate, the retry passes through.
    let mut own = RootCertStore::empty();
    own.add(fixture_ca.clone()).unwrap();
    assert!(!post(own.clone(), "/own-ca"));
    // The pass-through mark lands when the proxy sees the failed handshake end, so retry briefly.
    let retried = (0..5).any(|_| {
        let ok = post(own.clone(), "/own-ca");
        if !ok {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        ok
    });
    if !retried {
        // Stop the session so its report (passed-through hosts, relay notes) shows why.
        child.stdin.take().unwrap().write_all(b"\n").unwrap();
        out.read_to_string(&mut text).unwrap();
        let _exited = child.wait().is_ok();
        let report = std::fs::read_to_string(
            line_value(&text, "Share folder (redacted): ").join("report.md"),
        )
        .unwrap_or_default();
        panic!("no answer on retry\n{text}\n{report}");
    }
    // 3. One UDP 443 send, rejected by the rules.
    let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
    let _sent = udp.send_to(b"quic", (ADDR, 443)).is_ok();
    // 4. The excluded group goes direct.
    let gid: u32 = std::fs::read_to_string(&marker)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("gid = "))
        .and_then(|g| g.trim().parse().ok())
        .unwrap();
    let pem = dir.path().join("fixture-ca/ca.pem");
    let direct = Command::new("curl")
        .args(["-sf", "--cacert", &pem.display().to_string()])
        .args(["--resolve", &format!("{HOST}:443:{ADDR}")])
        .arg(format!("https://{HOST}/excluded"))
        .gid(gid)
        .status()
        .unwrap();
    assert!(direct.success(), "the excluded group did not go direct");
    // 5. Plain HTTP on port 80.
    let mut plain = TcpStream::connect((ADDR, 80)).unwrap();
    plain
        .write_all(b"GET /plain HTTP/1.1\r\nHost: 10.99.0.1\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut resp = String::new();
    plain.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");

    child.stdin.take().unwrap().write_all(b"\n").unwrap();
    out.read_to_string(&mut text).unwrap();
    assert!(child.wait().unwrap().success(), "{text}");
    let har = std::fs::read_to_string(
        line_value(&text, "Raw folder (owner-only): ").join("requests.har"),
    )
    .unwrap();
    for want in ["/captured", "seed-body", "/plain"] {
        assert!(har.contains(want), "{want} not captured:\n{har}");
    }
    for not in ["/excluded", "/own-ca"] {
        assert!(!har.contains(not), "{not} was captured");
    }
    let report =
        std::fs::read_to_string(line_value(&text, "Share folder (redacted): ").join("report.md"))
            .unwrap();
    assert!(
        report.contains(&format!("{HOST} (")) && report.contains("passed through"),
        "{report}"
    );
    assert!(
        report.contains("sends rejected so apps fall back to TCP, not observable: 1"),
        "{report}"
    );
    // Cleanup after a normal exit.
    assert!(!table_loaded() && ca_left().is_empty() && !marker.exists());

    // Cleanup after kill -9 of the helper and the parent: the next start removes both.
    let (mut child, _out, _) = start(&user);
    assert!(ok(Command::new("pkill").args([
        "-9",
        "-f",
        "__system-helper"
    ])));
    child.kill().unwrap();
    let _reaped = child.wait().is_ok();
    assert!(table_loaded() && marker.exists(), "nothing left to recover");
    let _scan = umberwatch(&user, &["scan", "--offline"])
        .stdout(Stdio::null())
        .status();
    assert!(!table_loaded(), "nft table left after the next start");
    assert!(ca_left().is_empty(), "session CA left: {:?}", ca_left());
    assert!(!marker.exists(), "marker left");

    std::fs::remove_file(FIXTURE_CA).unwrap();
    // Test teardown only; one retry, as a rebuild running at the same moment fails with "Already exists".
    let fresh = || ok(Command::new("update-ca-certificates").arg("--fresh"));
    assert!(fresh() || fresh());
}
