//! Phase 6 Task 1.3: a CONNECT tunnel, a plain HTTP request, an oversized request line (rejected,
//! no panic) and a connect attempt after shutdown (refused). Loopback only.

#[cfg(test)]
mod common;

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};

use core_lib::Evidence;

/// A plain HTTP server on 127.0.0.1 answering `200 ok`.
#[cfg(test)]
fn http_upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut out = stream.try_clone().unwrap();
            common::answer(&mut stream, &mut out);
            let _closed = stream.shutdown(Shutdown::Both).is_ok();
        }
    });
    port
}

#[test]
fn connect_tunnel_plain_request_oversized_head_and_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let (tls_port, upstream_ca) = common::tls_upstream(dir.path());
    let (proxy, running) = common::proxy(dir.path(), &upstream_ca, None);

    // CONNECT to a TLS server: decrypted with the session CA and forwarded.
    let t = common::tunnel(running.port, &format!("{}:{tls_port}", common::HOST));
    let resp = common::tls_post(t, &proxy.ca().der, "{}").unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");

    // CONNECT to a non-TLS echo server: relayed raw, both ways.
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = echo.accept() {
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).unwrap();
            s.write_all(&buf).unwrap();
        }
    });
    let mut t = common::tunnel(running.port, &format!("127.0.0.1:{echo_port}"));
    t.write_all(b"hello").unwrap();
    let mut back = [0u8; 5];
    t.read_exact(&mut back).unwrap();
    assert_eq!(&back, b"hello");

    // Plain absolute-form HTTP: forwarded and captured.
    let http_port = http_upstream();
    let mut s = TcpStream::connect(("127.0.0.1", running.port)).unwrap();
    write!(
        s,
        "GET http://127.0.0.1:{http_port}/plain?q=1 HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.ends_with("ok"), "{resp}");

    // A request line past the 16 KiB cap: 431, and the proxy keeps serving.
    let mut s = TcpStream::connect(("127.0.0.1", running.port)).unwrap();
    let long = format!("GET http://127.0.0.1/{} HTTP/1.1\r\n", "a".repeat(20_000));
    let _sent = s.write_all(long.as_bytes()).is_ok();
    let mut resp = String::new();
    let _read = s.read_to_string(&mut resp).is_ok();
    assert!(resp.starts_with("HTTP/1.1 431"), "{resp}");

    let seen = proxy.take();
    let plain: Vec<_> = seen
        .observations
        .iter()
        .filter(|o| o.url.as_ref().is_some_and(|u| u.path() == "/plain"))
        .collect();
    assert_eq!(plain.len(), 1);
    assert_eq!(plain[0].evidence, Evidence::RequestCaptured);
    assert_eq!(plain[0].status, Some(200));
    assert!(
        seen.notes
            .keys()
            .any(|n| n.starts_with("tunnels that did not start with TLS"))
    );

    // After shutdown the port refuses connections.
    let port = running.port;
    running.stop();
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
}
