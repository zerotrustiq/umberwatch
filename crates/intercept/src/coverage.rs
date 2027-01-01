//! The intercept Coverage, built only from what this run saw: passed-through hosts with their
//! signal, direct connections from the watch, trust-store results. No per-app verdict is hardcoded.

use core_lib::{Coverage, SourceKind, StoreResult};
use record::coverage::protocols;

use crate::session::Intercepted;
use crate::state::Seen;

const SAMPLED: &str =
    "connections that skip the proxy are sampled every second; shorter ones can be missed";
const NODE: &str = "Node traffic is captured only when the app's Node honours HTTPS_PROXY (NODE_USE_ENV_PROXY needs a newer Node) and NODE_EXTRA_CA_CERTS; the app's Node version is not read from its files, so Node traffic that ignores them shows up only as a direct-connection entry";
const EARLIER: &str = "a helper process already running before the relaunch keeps its old settings; it shows up only as a direct connection";
const MSIX: &str = "this app is a packaged (MSIX) app: its proxy variables are set through PowerShell, and whether it receives them is not yet proven";

/// The Coverage for the intercept source, and the run facts for the report.
pub fn block(done: &Intercepted) -> (Coverage, Vec<String>) {
    let mut c = Coverage::empty(SourceKind::Intercept);
    c.window = Some(done.window);
    c.cannot_see.extend(passed_lines(&done.seen));
    for d in &done.watched.direct {
        c.cannot_see.push(format!(
            "{} connected directly to {}, first seen {}: not observable (it did not use the proxy)",
            d.process,
            d.remote,
            d.first_seen.format("%Y-%m-%d %H:%M:%S UTC")
        ));
    }
    if let Some(e) = &done.watched.error {
        c.cannot_see.push(format!(
            "the connection watch could not list connections: {e}"
        ));
    }
    c.cannot_see
        .extend([SAMPLED, NODE, EARLIER].map(str::to_owned));
    if done.msix {
        c.cannot_see.push(MSIX.to_owned());
    }
    for (store, reason) in failed(&done.trusted) {
        c.cannot_see.push(format!(
            "session CA not added to {store} ({reason}): clients that read it reject the session certificate and are passed through"
        ));
    }
    c.cannot_see.extend(note_lines(&done.seen));

    let mut facts = vec![format!(
        "Mode: intercept through a local proxy on 127.0.0.1:{}",
        done.port
    )];
    facts.push(format!(
        "Duration: {} s",
        (done.window.1 - done.window.0).num_seconds()
    ));
    facts.extend(protocols(&done.seen.observations));
    for (store, reason) in failed(&done.removed) {
        facts.push(format!(
            "The session CA may still be in {store} ({reason}); umberwatch removes it at the next start"
        ));
    }
    (c, facts)
}

/// Hosts passed through untouched, with the signal that decided it.
pub(crate) fn passed_lines(seen: &Seen) -> impl Iterator<Item = String> + '_ {
    seen.passed.iter().map(|(host, reason)| {
        format!(
            "{host}: passed through untouched, not observable ({})",
            reason.text()
        )
    })
}

/// The proxy's counted notes.
pub(crate) fn note_lines(seen: &Seen) -> impl Iterator<Item = String> + '_ {
    seen.notes
        .iter()
        .map(|(note, count)| format!("{note}: {count}"))
}

pub(crate) fn failed(results: &[StoreResult]) -> impl Iterator<Item = (&'static str, &str)> {
    results
        .iter()
        .filter_map(|r| r.result.as_ref().err().map(|e| (r.store, e.as_str())))
}
