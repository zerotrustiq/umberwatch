//! Phase 6 Task 2.3: a fixture child that honours `HTTPS_PROXY` gives no entry; one that connects
//! directly gives one not-observable entry with its process name. The children are this test binary
//! run again with a role; every socket is on loopback.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command};
use std::time::Duration;

use intercept::watch;

const ROLE: &str = "UMBERWATCH_WATCH_CHILD";

/// Child side: `proxy` connects to `HTTPS_PROXY`, `direct:<addr>` connects to `<addr>`; both hold on.
#[test]
fn watch_fixture_child() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    let addr = match role.strip_prefix("direct:") {
        Some(addr) => addr.to_owned(),
        None => std::env::var("HTTPS_PROXY")
            .unwrap()
            .trim_start_matches("http://")
            .to_owned(),
    };
    let _held = TcpStream::connect(addr).unwrap();
    std::thread::sleep(Duration::from_secs(10));
}

#[cfg(test)]
fn child(role: &str, proxy_port: u16) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "watch_fixture_child", "--nocapture"])
        .env(ROLE, role)
        .env("HTTPS_PROXY", format!("http://127.0.0.1:{proxy_port}"))
        .spawn()
        .unwrap()
}

#[test]
fn direct_connection_listed_and_proxied_one_not() {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
    let remote: SocketAddr = elsewhere.local_addr().unwrap();

    let mut honours = child("proxy", proxy_port);
    let mut direct = child(&format!("direct:{remote}"), proxy_port);
    let (_a, _) = proxy.accept().unwrap();
    let (_b, _) = elsewhere.accept().unwrap();

    let pids = [
        (honours.id(), "honours-proxy".to_owned()),
        (direct.id(), "connects-directly".to_owned()),
    ];
    let w = watch::start(
        core_lib::platform::current(),
        move || pids.to_vec(),
        proxy_port,
        Duration::from_millis(100),
    );
    std::thread::sleep(Duration::from_millis(500));
    let watched = w.stop();
    honours.kill().unwrap();
    direct.kill().unwrap();
    let _reaped = honours.wait().is_ok() && direct.wait().is_ok();

    assert_eq!(watched.error, None);
    assert_eq!(watched.direct.len(), 1, "{:?}", watched.direct);
    assert_eq!(watched.direct[0].process, "connects-directly");
    assert_eq!(watched.direct[0].remote, remote);
}
