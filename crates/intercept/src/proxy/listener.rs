//! The loopback listener: `127.0.0.1` and `[::1]` on one random free port, for this session only.

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;

use super::connect;
use crate::InterceptError;
use crate::state::Proxy;

/// Tries at finding a port free on both loopback addresses.
const BIND_TRIES: usize = 8;
const SHUTDOWN_WAIT: Duration = Duration::from_secs(2);

/// A running proxy. Dropping the runtime closes the port and every open connection.
pub struct Running {
    pub port: u16,
    pub addrs: Vec<SocketAddr>,
    runtime: Runtime,
}

/// What runs for each accepted connection.
pub type Handler = Arc<dyn Fn(TcpStream) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Where the listener accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bind {
    /// `127.0.0.1` and `[::1]`: the explicit proxy, and the Linux and macOS redirects.
    Loopback,
    /// Every IPv4 address: the Windows reflect redirect delivers to the interface address. Only
    /// connections the helper's table knows are served.
    AnyV4,
}

/// The explicit proxy: each connection starts with `CONNECT` or an absolute-form request.
pub fn start(proxy: Arc<Proxy>) -> Result<Running, InterceptError> {
    start_with(
        Arc::new(move |stream| Box::pin(connect::handle(proxy.clone(), stream))),
        Bind::Loopback,
    )
}

/// Bind and start accepting on a runtime of its own, so the caller can stay synchronous.
pub fn start_with(handler: Handler, on: Bind) -> Result<Running, InterceptError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let listeners = match on {
        Bind::Loopback => runtime.block_on(bind())?,
        Bind::AnyV4 => vec![runtime.block_on(TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)))?],
    };
    let addrs = listeners
        .iter()
        .map(TcpListener::local_addr)
        .collect::<io::Result<Vec<_>>>()?;
    let port = addrs.first().map_or(0, SocketAddr::port);
    for listener in listeners {
        runtime.spawn(accept(listener, handler.clone()));
    }
    Ok(Running {
        port,
        addrs,
        runtime,
    })
}

impl Running {
    /// Stop: no new connections, open ones dropped, the port released.
    pub fn stop(self) {
        self.runtime.shutdown_timeout(SHUTDOWN_WAIT);
    }
}

async fn bind() -> io::Result<Vec<TcpListener>> {
    for _ in 0..BIND_TRIES {
        let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = v4.local_addr()?.port();
        match TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await {
            Ok(v6) => return Ok(vec![v4, v6]),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {}
            // No IPv6 loopback on this machine: 127.0.0.1 alone, which the relaunch flags use.
            Err(_) => return Ok(vec![v4]),
        }
    }
    Ok(vec![TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?])
}

async fn accept(listener: TcpListener, handler: Handler) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                tokio::spawn(handler(stream));
            }
            // Out of file handles or similar: wait briefly instead of spinning.
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}
