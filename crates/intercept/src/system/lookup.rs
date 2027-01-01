//! Where a redirected connection was going. Linux reads it from the kernel on the socket itself;
//! macOS (pf state, root only) and Windows (the WinDivert helper's table) ask a privileged helper with
//! `lookup <peer>` lines and get `dst <peer> <addr>` or `dst <peer> none` back.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use core_lib::Platform;
use tokio::net::TcpStream;
use tokio::sync::oneshot;

/// A helper that does not answer in this time leaves the connection without a destination.
const ANSWER_WAIT: Duration = Duration::from_secs(3);

pub enum Find {
    /// Linux: `SO_ORIGINAL_DST` on the accepted socket.
    Kernel,
    /// macOS and Windows: ask the helper.
    Helper(Arc<Client>),
}

impl Find {
    pub async fn dst(&self, stream: &TcpStream, peer: SocketAddr) -> Option<SocketAddr> {
        match self {
            Self::Kernel => core_lib::platform::current()
                .original_dst(socket2::SockRef::from(stream))
                .ok(),
            Self::Helper(client) => client.ask(peer).await,
        }
    }
}

type Waiting = HashMap<SocketAddr, oneshot::Sender<Option<SocketAddr>>>;

/// The asking side of the line protocol. `send` writes one line to the helper.
pub struct Client {
    send: Box<dyn Fn(String) + Send + Sync>,
    waiting: Mutex<Waiting>,
}

impl Client {
    pub fn new(send: impl Fn(String) + Send + Sync + 'static) -> Self {
        Self {
            send: Box::new(send),
            waiting: Mutex::new(HashMap::new()),
        }
    }

    pub async fn ask(&self, peer: SocketAddr) -> Option<SocketAddr> {
        let (tx, rx) = oneshot::channel();
        self.waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(peer, tx);
        (self.send)(format!("lookup {peer}"));
        tokio::time::timeout(ANSWER_WAIT, rx).await.ok()?.ok()?
    }

    /// Hand a `dst` line to the asker waiting for it. False when the line is not a `dst` answer.
    pub fn answer(&self, line: &str) -> bool {
        let Some((peer, dst)) = parse_answer(line) else {
            return false;
        };
        let waiter = self
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&peer);
        if let Some(tx) = waiter {
            // The asker may have given up already; nothing else waits for this answer.
            let _delivered = tx.send(dst).is_ok();
        }
        true
    }
}

/// `lookup <peer>` from the child: the helper's answer line, or `None` for any other line.
pub fn answer_line(platform: &dyn Platform, line: &str) -> Option<String> {
    let peer: SocketAddr = line.strip_prefix("lookup ")?.trim().parse().ok()?;
    let dst = platform.state_dst(peer).ok().flatten();
    Some(match dst {
        Some(d) => format!("dst {peer} {d}"),
        None => format!("dst {peer} none"),
    })
}

fn parse_answer(line: &str) -> Option<(SocketAddr, Option<SocketAddr>)> {
    let mut words = line.strip_prefix("dst ")?.split_whitespace();
    let peer = words.next()?.parse().ok()?;
    Some((peer, words.next()?.parse().ok()))
}
