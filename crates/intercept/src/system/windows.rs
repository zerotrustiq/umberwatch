//! Windows: the separate elevated WinDivert helper (`umberwatch-windows-system-helper.exe`, an
//! optional download under LGPL, never linked into umberwatch). umberwatch runs the proxy itself,
//! creates a named pipe and starts the helper with UAC; the helper connects, diverts outgoing TCP
//! 80/443 to the proxy, skips this process by pid, drops UDP 443, and answers `lookup` lines from
//! its table. WinDivert stops diverting when the helper exits, so nothing is left to remove later.
//! Not compiled or run on the Linux build machine: probe on real OS.

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, UNIX_EPOCH};

use core_lib::AppId;
use core_lib::signatures::Signatures;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::ServerOptions;
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, oneshot};

use super::ChildArgs;
use super::accept;
use super::elevate::{Backend, Finished};
use super::lookup::{Client, Find};
use crate::ca::mint::SessionCa;
use crate::proxy::listener::{self, Bind, Handler, Running};
use crate::state::{Proxy, Seen};
use crate::tls::client::platform_verifier;

pub const HELPER_EXE: &str = "umberwatch-windows-system-helper.exe";
/// The user has this long to answer the UAC prompt.
const CONNECT_WAIT: Duration = Duration::from_secs(120);
const STOP_WAIT: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Status {
    quic: Option<Result<u64, String>>,
    removed: Option<Result<(), String>>,
    errors: Vec<String>,
}

#[derive(Default)]
pub struct WinDivert {
    rt: Option<Runtime>,
    running: Option<Running>,
    proxy: Option<Arc<Proxy>>,
    send: Option<mpsc::UnboundedSender<String>>,
    status: Arc<Mutex<Status>>,
    done: Option<oneshot::Receiver<()>>,
}

/// PowerShell single-quoted text: a quote is written twice.
fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

impl Backend for WinDivert {
    fn start(
        &mut self,
        _gid: u32,
        child: &ChildArgs,
        _token: &mut dyn FnMut(&str) -> Result<(), String>,
    ) -> Result<u16, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let helper = exe.with_file_name(HELPER_EXE);
        if !helper.is_file() {
            return Err(format!(
                "the Windows system helper is a separate download: put {HELPER_EXE} next to {}",
                exe.display()
            ));
        }
        let until = UNIX_EPOCH + Duration::from_secs(child.ca_until);
        let ca =
            SessionCa::load(&child.ca_dir, &child.ca_name, until).map_err(|e| e.to_string())?;
        let sigs = Signatures::embedded().map_err(|e| e.to_string())?;
        let verifier = platform_verifier().map_err(|e| e.to_string())?;
        let journal = crate::journal::create(&core_lib::platform::current(), &child.journal)
            .map_err(|e| e.to_string())?;
        let proxy = Arc::new(
            Proxy::new(
                ca,
                AppId(child.app.clone()),
                Default::default(),
                Arc::new(sigs),
                verifier,
                Some(journal),
            )
            .map_err(|e| e.to_string())?,
        );
        let rt = Runtime::new().map_err(|e| e.to_string())?;
        let (send, mut outbox) = mpsc::unbounded_channel::<String>();
        let tx = send.clone();
        let client = Arc::new(Client::new(move |line| {
            let _queued = tx.send(line).is_ok();
        }));
        let find = Arc::new(Find::Helper(client.clone()));
        let p = proxy.clone();
        let handler: Handler =
            Arc::new(move |stream| Box::pin(accept::handle(p.clone(), find.clone(), stream)));
        let running = listener::start_with(handler, Bind::AnyV4).map_err(|e| e.to_string())?;

        let name = format!(r"\\.\pipe\umberwatch-system-{}", std::process::id());
        let server = rt
            .block_on(async { ServerOptions::new().first_pipe_instance(true).create(&name) })
            .map_err(|e| e.to_string())?;
        let args = format!(
            "--pipe {name} --port {} --pid {}",
            running.port,
            std::process::id()
        );
        let started = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!(
                    "Start-Process -Verb RunAs -FilePath {} -ArgumentList {}",
                    ps_quote(&helper.display().to_string()),
                    ps_quote(&args)
                ),
            ])
            .status()
            .map_err(|e| e.to_string())?;
        if !started.success() {
            running.stop();
            return Err("the helper was not started (was the Windows prompt declined?)".to_owned());
        }

        let (ready_tx, ready_rx) = oneshot::channel::<Result<(), String>>();
        let (done_tx, done_rx) = oneshot::channel();
        let status = self.status.clone();
        let connected =
            rt.block_on(async { tokio::time::timeout(CONNECT_WAIT, server.connect()).await });
        if !matches!(connected, Ok(Ok(()))) {
            running.stop();
            return Err("the helper did not connect (was the Windows prompt declined?)".to_owned());
        }
        let (read, mut write) = tokio::io::split(server);
        rt.spawn(async move {
            while let Some(line) = outbox.recv().await {
                if write
                    .write_all(format!("{line}\n").as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        rt.spawn(async move {
            let mut ready = Some(ready_tx);
            let mut lines = BufReader::new(read).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if client.answer(&line) {
                    continue;
                }
                let mut s = status.lock().unwrap_or_else(PoisonError::into_inner);
                if line == "ready" {
                    if let Some(r) = ready.take() {
                        let _told = r.send(Ok(())).is_ok();
                    }
                } else if let Some(e) = line.strip_prefix("error ") {
                    match ready.take() {
                        Some(r) => {
                            let _told = r.send(Err(e.to_owned())).is_ok();
                        }
                        None => s.errors.push(e.to_owned()),
                    }
                } else if let Some(n) = line.strip_prefix("quic ") {
                    s.quic = Some(n.parse().map_err(|_| format!("not a number: {n}")));
                } else if line == "removed" {
                    s.removed = Some(Ok(()));
                } else if let Some(e) = line.strip_prefix("not-removed ") {
                    s.removed = Some(Err(e.to_owned()));
                }
            }
            let _told = done_tx.send(()).is_ok();
        });
        match rt.block_on(async { tokio::time::timeout(CONNECT_WAIT, ready_rx).await }) {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => {
                running.stop();
                return Err(format!("the WinDivert helper failed: {e}"));
            }
            _ => {
                running.stop();
                return Err("the WinDivert helper did not get ready".to_owned());
            }
        }
        let port = running.port;
        self.rt = Some(rt);
        self.running = Some(running);
        self.proxy = Some(proxy);
        self.send = Some(send);
        self.done = Some(done_rx);
        Ok(port)
    }

    fn finish(&mut self, _app: &AppId, har: &Path, seen: &mut Seen) -> Finished {
        let (Some(rt), Some(running), Some(proxy)) =
            (self.rt.take(), self.running.take(), self.proxy.take())
        else {
            return (
                Err("the helper did not start".to_owned()),
                Ok(()),
                Vec::new(),
            );
        };
        running.stop();
        *seen = proxy.take();
        for o in &mut seen.observations {
            o.raw.path = har.to_path_buf();
        }
        if let Some(send) = self.send.take() {
            let _sent = send.send("stop".to_owned()).is_ok();
        }
        if let Some(done) = self.done.take() {
            let _ended = rt.block_on(async { tokio::time::timeout(STOP_WAIT, done).await });
        }
        rt.shutdown_timeout(Duration::from_secs(2));
        let s = std::mem::take(&mut *self.status.lock().unwrap_or_else(PoisonError::into_inner));
        (
            s.quic
                .unwrap_or_else(|| Err("the helper did not report it".to_owned())),
            // The diversion ends with the helper process in any case (WinDivert closes its handle).
            s.removed.unwrap_or(Ok(())),
            s.errors,
        )
    }

    fn remove(&self, _token: Option<&str>) -> Result<(), String> {
        // WinDivert stopped when the helper exited; the CA has its own marker.
        Ok(())
    }
}
