//! Once a second, the TCP connections of the app's processes: any remote address that is not our
//! proxy went around it and is listed as not observable.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime};

use chrono::{DateTime, Utc};
use core_lib::Platform;

pub const EVERY: Duration = Duration::from_secs(1);

/// A connection that skipped the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectConn {
    pub process: String,
    pub remote: SocketAddr,
    pub first_seen: DateTime<Utc>,
}

#[derive(Debug, Default)]
pub struct Watched {
    pub direct: Vec<DirectConn>,
    /// The last listing error, if listing failed.
    pub error: Option<String>,
}

pub struct Watch {
    stop: mpsc::Sender<()>,
    handle: JoinHandle<Watched>,
}

/// Start sampling. `procs` gives the app's current processes as pid and name; `proxy_port` is ours on loopback.
pub fn start<P, F>(platform: P, procs: F, proxy_port: u16, every: Duration) -> Watch
where
    P: Platform + Send + 'static,
    F: Fn() -> Vec<(u32, String)> + Send + 'static,
{
    let (stop, rx) = mpsc::channel();
    let handle = std::thread::spawn(move || {
        let mut seen: BTreeMap<(String, SocketAddr), DateTime<Utc>> = BTreeMap::new();
        let mut error = None;
        loop {
            let list = procs();
            let pids: Vec<u32> = list.iter().map(|(pid, _)| *pid).collect();
            match platform.list_connections(&pids) {
                Ok(conns) => {
                    for c in conns {
                        let ours = c.remote.ip().is_loopback() && c.remote.port() == proxy_port;
                        let name = list
                            .iter()
                            .find(|(p, _)| *p == c.pid)
                            .map(|(_, n)| n.clone());
                        if let (false, Some(name)) = (ours, name) {
                            seen.entry((name, c.remote))
                                .or_insert_with(|| DateTime::<Utc>::from(SystemTime::now()));
                        }
                    }
                }
                Err(e) => error = Some(e.to_string()),
            }
            if !matches!(rx.recv_timeout(every), Err(RecvTimeoutError::Timeout)) {
                break;
            }
        }
        let mut direct: Vec<DirectConn> = seen
            .into_iter()
            .map(|((process, remote), first_seen)| DirectConn {
                process,
                remote,
                first_seen,
            })
            .collect();
        direct.sort_by_key(|d| d.first_seen);
        Watched { direct, error }
    });
    Watch { stop, handle }
}

impl Watch {
    /// Stop sampling and return what was seen.
    pub fn stop(self) -> Watched {
        drop(self.stop);
        self.handle.join().unwrap_or_else(|_| Watched {
            direct: Vec::new(),
            error: Some("the connection watch stopped unexpectedly".to_owned()),
        })
    }
}
