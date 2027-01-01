//! Switches and environment that point the relaunched app and its child processes at the proxy.

use std::path::Path;

use core_lib::platform::Env;

fn proxy_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}")
}

/// Chromium: the proxy with nothing exempted (`<-loopback>` drops its built-in localhost bypass, as
/// `NO_PROXY` is empty for child processes), and QUIC off (it would skip the proxy). HTTP/2 stays on:
/// TLS ends in our proxy.
pub fn flags(port: u16) -> Vec<String> {
    vec![
        format!("--proxy-server={}", proxy_url(port)),
        "--proxy-bypass-list=<-loopback>".to_owned(),
        "--disable-quic".to_owned(),
    ]
}

/// Child processes: proxy variables in both cases, nothing exempted, Node's proxy switch and the session CA.
pub fn env(port: u16, ca_pem: &Path) -> Env {
    let url = proxy_url(port);
    let mut env: Env = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]
        .into_iter()
        .map(|k| (k.to_owned(), url.clone()))
        .collect();
    env.extend(
        [
            ("NO_PROXY", String::new()),
            ("no_proxy", String::new()),
            ("NODE_USE_ENV_PROXY", "1".to_owned()),
            ("NODE_EXTRA_CA_CERTS", ca_pem.display().to_string()),
        ]
        .map(|(k, v)| (k.to_owned(), v)),
    );
    env
}
