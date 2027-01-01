//! One redirected connection: where it was going and which process sent it, then TLS (Phase 6
//! tunnel), plain HTTP in origin form, or a raw relay. No `CONNECT` and no DNS lookup: upstream is
//! the original IP, and TLS is checked against the SNI.

use std::sync::Arc;

use core_lib::Platform;
use tokio::net::TcpStream;

use super::lookup::Find;
use crate::proxy::http::{Origin, serve};
use crate::proxy::tunnel::{Target, tunnel};
use crate::state::Proxy;

pub const UNKNOWN_PROCESS: &str = "unknown process";
const LOOP: &str = "connections whose original destination was umberwatch's own listener, dropped (our own traffic was not excluded)";
const NO_DST: &str = "redirected connections whose original destination could not be read, closed";

pub async fn handle(proxy: Arc<Proxy>, find: Arc<Find>, stream: TcpStream) {
    let (Ok(local), Ok(peer)) = (stream.local_addr(), stream.peer_addr()) else {
        return;
    };
    let Some(dst) = find.dst(&stream, peer).await else {
        proxy.note(NO_DST);
        return;
    };
    if dst.ip().is_loopback() && dst.port() == local.port() {
        proxy.note(LOOP);
        return;
    }
    let process = tokio::task::spawn_blocking(move || {
        core_lib::platform::current()
            .process_at(peer)
            .map(|(_, name)| name)
    })
    .await
    .ok()
    .flatten()
    .unwrap_or_else(|| UNKNOWN_PROCESS.to_owned());
    let target = Target {
        host: dst.ip().to_string(),
        port: dst.port(),
        process: Some(process),
    };
    let mut first = [0u8; 1];
    match stream.peek(&mut first).await {
        Ok(n) if n > 0 => {}
        _ => return,
    }
    // A request line starts with an upper-case method; TLS and anything else go through the tunnel,
    // which decrypts TLS and relays the rest untouched.
    if first.first().is_some_and(u8::is_ascii_uppercase) {
        serve(proxy, stream, Origin::Direct(target)).await;
    } else {
        tunnel(proxy, stream, target).await;
    }
}
