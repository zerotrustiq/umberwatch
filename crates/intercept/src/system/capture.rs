//! The capture child: the user's uid and the dedicated gid, so the redirect rules skip its own
//! upstream connections. It runs the proxy core on redirected streams, says `ready <port>`, appends
//! each completed request to the capture file in `raw/`, and on `stop` (or when its stdin closes)
//! sends its passed hosts and notes as wire lines and exits.

use std::io::BufRead;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use core_lib::AppId;
use core_lib::signatures::Signatures;

use super::lookup::{Client, Find};
use super::{ChildArgs, accept, send_line};
use crate::ca::mint::SessionCa;
use crate::proxy::listener::{self, Bind, Handler};
use crate::state::Proxy;
use crate::tls::client::platform_verifier;
use crate::wire;
use crate::{InterceptError, journal};

/// Run the capture; a failure is also sent to the helper as an `error` line.
pub fn run(args: &ChildArgs) -> Result<(), InterceptError> {
    let result = capture(args);
    if let Err(e) = &result {
        send_line(&format!("error {e}"));
    }
    result
}

fn capture(args: &ChildArgs) -> Result<(), InterceptError> {
    let until = UNIX_EPOCH + Duration::from_secs(args.ca_until);
    let ca = SessionCa::load(&args.ca_dir, &args.ca_name, until)?;
    let sigs = Signatures::embedded().map_err(std::io::Error::other)?;
    // The parent sets each observation's raw path when it reads the capture file.
    let journal = journal::create(&core_lib::platform::current(), &args.journal)?;
    let proxy = Arc::new(Proxy::new(
        ca,
        AppId(args.app.clone()),
        PathBuf::new(),
        Arc::new(sigs),
        platform_verifier()?,
        Some(journal),
    )?);
    let client = Arc::new(Client::new(|line: String| send_line(&line)));
    let find = Arc::new(if cfg!(target_os = "linux") {
        Find::Kernel
    } else {
        Find::Helper(client.clone())
    });
    let p = proxy.clone();
    let handler: Handler =
        Arc::new(move |stream| Box::pin(accept::handle(p.clone(), find.clone(), stream)));
    let running = listener::start_with(handler, Bind::Loopback)?;
    send_line(&format!("ready {}", running.port));
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        if line == "stop" {
            break;
        }
        client.answer(&line);
    }
    running.stop();
    for line in wire::encode(&proxy.take()) {
        send_line(&line);
    }
    Ok(())
}
