//! The record Coverage block: mode, duration, protocols used, and what recording cannot see.

use std::collections::BTreeMap;

use core_lib::apps::AppEntry;
use core_lib::{Coverage, Observation};

/// Applies to every Electron app (DeepWiki electron/electron Q14 to Q16).
const NODE_SOCKETS: &str = "Node traffic (Node fetch, http, https) in the main process and utility processes: it uses Node's own sockets";
const ELECTRON_NET: &str = "Electron net and net.fetch requests, in the main process or a utility process, go through Chromium and are captured";

/// Adds the not-observable items to the NetLog Coverage and returns the run facts for the report.
pub fn record_block(
    netlog: &mut Coverage,
    app: &AppEntry,
    observations: &[Observation],
    keep_protocols: bool,
) -> Vec<String> {
    netlog.cannot_see.push(NODE_SOCKETS.to_owned());
    netlog.cannot_see.extend(app.not_observable.iter().cloned());
    let mode = if keep_protocols {
        netlog.cannot_see.push(
            "request bodies may be missing (--keep-protocols kept HTTP/2 and QUIC on)".to_owned(),
        );
        "--keep-protocols (HTTP/2 and QUIC on; bodies may be missing)"
    } else {
        "default (HTTP/2 and QUIC off so request bodies are logged)"
    };
    let mut facts = vec![format!("Mode: {mode}")];
    if let Some((from, to)) = netlog.window {
        facts.push(format!("Duration: {} s", (to - from).num_seconds()));
    }
    facts.extend(protocols(observations));
    facts.push(ELECTRON_NET.to_owned());
    facts
}

/// `Protocols used: h2: 3, HTTP/1.1: 1`, or nothing when there were no requests.
pub fn protocols(observations: &[Observation]) -> Option<String> {
    let mut protocols: BTreeMap<&str, usize> = BTreeMap::new();
    for o in observations {
        *protocols
            .entry(o.http_version.unwrap_or("unknown"))
            .or_default() += 1;
    }
    let list: Vec<String> = protocols.iter().map(|(p, n)| format!("{p}: {n}")).collect();
    (!list.is_empty()).then(|| format!("Protocols used: {}", list.join(", ")))
}
