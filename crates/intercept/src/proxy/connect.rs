//! The first request on a proxy connection: `CONNECT host:port` (a tunnel) or an absolute-form
//! `http://` request. The head is untrusted: its size and header count are capped.

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::http::{Origin, serve};
use super::tunnel::{Target, tunnel};
use crate::prefixed::Prefixed;
use crate::state::Proxy;

/// Request line plus headers, in bytes.
pub const MAX_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;
const TOO_LARGE: &[u8] =
    b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n";
const BAD: &[u8] = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

enum Head {
    /// The CONNECT target and any bytes the client sent after the head.
    Connect(Target, Vec<u8>),
    /// A plain proxy request: every byte read so far, head included.
    Http(Vec<u8>),
}

pub(crate) async fn handle(proxy: Arc<Proxy>, mut stream: TcpStream) {
    let head = match read_head(&mut stream).await {
        Ok(Some(head)) => head,
        Ok(None) => return,
        Err(reply) => {
            // The client may already be gone; nothing else is owed to it.
            let _replied = stream.write_all(reply).await.is_ok();
            return;
        }
    };
    match head {
        Head::Connect(target, rest) => {
            if stream.write_all(ESTABLISHED).await.is_ok() {
                tunnel(proxy, Prefixed::new(rest, stream), target).await;
            }
        }
        Head::Http(bytes) => {
            serve(proxy, Prefixed::new(bytes, stream), Origin::Plain).await;
        }
    }
}

/// `Ok(None)` when the client closed first; `Err` holds the reply for a head that is too large or malformed.
async fn read_head(stream: &mut TcpStream) -> Result<Option<Head>, &'static [u8]> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        let n = match stream.read(&mut chunk).await {
            Ok(n) if n > 0 => n,
            _ => return Ok(None),
        };
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut req = httparse::Request::new(&mut headers);
        let (len, connect, path) = match req.parse(&buf) {
            Ok(httparse::Status::Complete(len)) if len <= MAX_HEAD => (
                len,
                req.method == Some("CONNECT"),
                req.path.map(str::to_owned),
            ),
            Ok(httparse::Status::Partial) if buf.len() <= MAX_HEAD => continue,
            Ok(_) | Err(httparse::Error::TooManyHeaders) => return Err(TOO_LARGE),
            Err(_) => return Err(BAD),
        };
        if !connect {
            return Ok(Some(Head::Http(buf)));
        }
        let target = path.as_deref().and_then(parse_target).ok_or(BAD)?;
        return Ok(Some(Head::Connect(
            target,
            buf.get(len..).unwrap_or_default().to_vec(),
        )));
    }
}

/// `host:port` or `[v6]:port`.
fn parse_target(s: &str) -> Option<Target> {
    let (host, port) = s.rsplit_once(':')?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    Some(Target {
        host: host.to_owned(),
        port: port.parse().ok()?,
        process: None,
    })
}
