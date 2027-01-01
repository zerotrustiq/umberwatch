//! hyper on the decrypted (or plain) client stream, a hyper client to the real server, capture between.

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http::header::{CONNECTION, HOST, UPGRADE};
use http::{HeaderValue, Request, Response, StatusCode, Uri, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use url::Url;

use super::capture::{Tee, observation};
use super::tunnel::Target;
use crate::state::Proxy;
use crate::tls::client;

type Resp = Response<BoxBody<Bytes, hyper::Error>>;
type BoxError = Box<dyn std::error::Error + Send + Sync>;

const WEBSOCKET: &str = "WebSocket connections: handshake recorded, payloads not decoded";
const CLIENT_ERROR: &str = "app connections that ended with an HTTP protocol error";

/// Where the requests on one client connection go.
pub enum Origin {
    /// Decrypted TLS: the SNI host, the tunnel target, and whether the app chose `h2`.
    Tls {
        host: String,
        target: Target,
        h2: bool,
    },
    /// Plain `http://` proxy requests in absolute form; each opens its own upstream connection.
    Plain,
    /// System mode: plain HTTP redirected from its original destination, in origin form with a `Host`
    /// header; each request opens its own connection to that destination.
    Direct(Target),
}

impl Origin {
    fn process(&self) -> Option<String> {
        match self {
            Self::Tls { target, .. } | Self::Direct(target) => target.process.clone(),
            Self::Plain => None,
        }
    }
}

enum Sender {
    H1(http1::SendRequest<Tee>),
    H2(http2::SendRequest<Tee>),
}

impl Sender {
    fn is_closed(&self) -> bool {
        match self {
            Self::H1(s) => s.is_closed(),
            Self::H2(s) => s.is_closed(),
        }
    }
}

struct Conn {
    proxy: Arc<Proxy>,
    origin: Origin,
    upstream: Mutex<Option<Sender>>,
    requests: AtomicUsize,
}

/// Serve HTTP/1.1 or HTTP/2 on `io` until the app closes it. Returns how many requests arrived.
pub async fn serve<I>(proxy: Arc<Proxy>, io: I, origin: Origin) -> usize
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let conn = Arc::new(Conn {
        proxy,
        origin,
        upstream: Mutex::new(None),
        requests: AtomicUsize::new(0),
    });
    let c = conn.clone();
    let svc = service_fn(move |req| {
        let c = c.clone();
        async move { Ok::<_, Infallible>(c.handle(req).await) }
    });
    let builder = auto::Builder::new(TokioExecutor::new());
    if builder
        .serve_connection_with_upgrades(TokioIo::new(io), svc)
        .await
        .is_err()
    {
        conn.proxy.note(CLIENT_ERROR);
    }
    conn.requests.load(Ordering::Relaxed)
}

fn status(code: StatusCode) -> Resp {
    let mut resp = Response::new(Empty::new().map_err(|never| match never {}).boxed());
    *resp.status_mut() = code;
    resp
}

fn is_upgrade<B>(req: &Request<B>) -> bool {
    req.version() != Version::HTTP_2 && req.headers().contains_key(UPGRADE)
}

/// The response part of one request: ends when `handle` returns or is dropped, on every path.
struct ResponsePart {
    proxy: Arc<Proxy>,
    index: usize,
}

impl Drop for ResponsePart {
    fn drop(&mut self) {
        self.proxy.part_done(self.index);
    }
}

impl Conn {
    async fn handle(&self, mut req: Request<Incoming>) -> Resp {
        self.requests.fetch_add(1, Ordering::Relaxed);
        let upgrade = is_upgrade(&req);
        let client_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
        let url = self.url(&req);
        let (mut parts, body) = req.into_parts();
        let index = self.proxy.push(observation(
            &self.proxy,
            &parts,
            url.clone(),
            self.origin.process(),
        ));
        let _response = ResponsePart {
            proxy: self.proxy.clone(),
            index,
        };
        // Made before any early return, so the body part ends on every path too.
        let body = Tee::new(body, self.proxy.clone(), index);
        if upgrade {
            self.proxy.note(WEBSOCKET);
        }
        let Some(url) = url else {
            return status(StatusCode::BAD_REQUEST);
        };
        parts.uri = match Uri::try_from(url.as_str()) {
            Ok(uri) => uri,
            Err(_) => return status(StatusCode::BAD_REQUEST),
        };
        let req = Request::from_parts(parts, body);
        let Ok(mut resp) = self.send(req, &url).await else {
            return status(StatusCode::BAD_GATEWAY);
        };
        let code = resp.status();
        self.proxy.update(index, |o| o.status = Some(code.as_u16()));
        if let Some(client) = client_upgrade
            && code == StatusCode::SWITCHING_PROTOCOLS
        {
            let server = hyper::upgrade::on(&mut resp);
            tokio::spawn(async move {
                if let (Ok(c), Ok(s)) = (client.await, server.await) {
                    // A WebSocket closing with a reset is normal; nothing is decoded either way.
                    let (mut c, mut s) = (TokioIo::new(c), TokioIo::new(s));
                    let _closed_cleanly =
                        tokio::io::copy_bidirectional(&mut c, &mut s).await.is_ok();
                }
            });
        }
        resp.map(BodyExt::boxed)
    }

    /// The request URL: as sent for plain proxy requests; for TLS, `https` plus the SNI host when the request has no authority.
    fn url<B>(&self, req: &Request<B>) -> Option<Url> {
        let uri = req.uri();
        match &self.origin {
            Origin::Plain => Url::parse(&uri.to_string()).ok(),
            Origin::Direct(target) => {
                let authority = req
                    .headers()
                    .get(HOST)
                    .and_then(|h| h.to_str().ok())
                    .map_or_else(|| format!("{}:{}", target.host, target.port), str::to_owned);
                let path = uri.path_and_query().map_or("/", |p| p.as_str());
                Url::parse(&format!("http://{authority}{path}")).ok()
            }
            Origin::Tls { host, target, .. } => {
                let authority = match uri.authority() {
                    Some(a) => a.to_string(),
                    None if target.port == 443 => host.clone(),
                    None => format!("{host}:{}", target.port),
                };
                let path = uri.path_and_query().map_or("/", |p| p.as_str());
                Url::parse(&format!("https://{authority}{path}")).ok()
            }
        }
    }

    async fn send(&self, req: Request<Tee>, url: &Url) -> Result<Response<Incoming>, BoxError> {
        let (host, target, h2) = match &self.origin {
            Origin::Tls { host, target, h2 } => (host, target, h2),
            Origin::Plain => {
                let host = url.host_str().ok_or("no host in the URL")?;
                let mut sender = plain(host, url.port_or_known_default().unwrap_or(80)).await?;
                return Ok(sender.send_request(for_h1(req, url)).await?);
            }
            // The original destination, not the Host header: no new DNS lookup, no other server.
            Origin::Direct(target) => {
                let mut sender = plain(&target.host, target.port).await?;
                return Ok(sender.send_request(for_h1(req, url)).await?);
            }
        };
        let mut slot = self.upstream.lock().await;
        // An HTTP/1.1 server that answered `Connection: close` leaves a sender that is not ready again.
        if let Some(Sender::H1(s)) = slot.as_mut()
            && s.ready().await.is_err()
        {
            *slot = None;
        }
        if slot.as_ref().is_none_or(Sender::is_closed) {
            let tls =
                client::connect(self.proxy.upstream(*h2), &target.host, target.port, host).await?;
            *slot = Some(handshake(tls).await?);
        }
        match slot.as_mut() {
            Some(Sender::H2(s)) => {
                let mut s = s.clone();
                drop(slot);
                Ok(s.send_request(for_h2(req)).await?)
            }
            Some(Sender::H1(s)) => {
                s.ready().await?;
                Ok(s.send_request(for_h1(req, url)).await?)
            }
            None => Err("no upstream connection".into()),
        }
    }
}

/// hyper client over an upstream stream, by the protocol the server chose.
async fn handshake(tls: tokio_rustls::client::TlsStream<TcpStream>) -> Result<Sender, BoxError> {
    if tls.get_ref().1.alpn_protocol() == Some(crate::tls::H2) {
        let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
        tokio::spawn(conn);
        return Ok(Sender::H2(sender));
    }
    let (sender, conn) = http1::handshake(TokioIo::new(tls)).await?;
    tokio::spawn(conn.with_upgrades());
    Ok(Sender::H1(sender))
}

/// A fresh plain HTTP/1.1 connection.
async fn plain(host: &str, port: u16) -> Result<http1::SendRequest<Tee>, BoxError> {
    let tcp = TcpStream::connect((host, port)).await?;
    let (sender, conn) = http1::handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(conn.with_upgrades());
    Ok(sender)
}

/// HTTP/2 upstream: absolute URI carries the authority; hyper drops connection-specific headers.
fn for_h2(mut req: Request<Tee>) -> Request<Tee> {
    *req.version_mut() = Version::HTTP_2;
    req.headers_mut().remove(HOST);
    req
}

/// HTTP/1.1 upstream: origin-form URI and a Host header; hop-by-hop headers kept only for an upgrade.
fn for_h1(mut req: Request<Tee>, url: &Url) -> Request<Tee> {
    let upgrade = is_upgrade(&req);
    *req.version_mut() = Version::HTTP_11;
    let path = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_owned();
    if let Ok(uri) = Uri::try_from(path) {
        *req.uri_mut() = uri;
    }
    let headers = req.headers_mut();
    headers.remove("proxy-connection");
    if !upgrade {
        headers.remove(CONNECTION);
        headers.remove("keep-alive");
    }
    if !headers.contains_key(HOST) {
        let authority = match url.port() {
            Some(p) => format!("{}:{p}", url.host_str().unwrap_or_default()),
            None => url.host_str().unwrap_or_default().to_owned(),
        };
        if let Ok(v) = HeaderValue::from_str(&authority) {
            headers.insert(HOST, v);
        }
    }
    req
}
