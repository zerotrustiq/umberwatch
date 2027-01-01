//! The system-mode Coverage, built only from what this run saw and counted: QUIC sends rejected,
//! pass-through hosts per process, ECH, trust-store results, and the limits of the redirect itself.

use core_lib::{Coverage, SourceKind};
use record::coverage::protocols;

use super::session::SystemRun;
use crate::coverage::{failed, note_lines, passed_lines};

const OWN_TRUST: &str = "apps with their own certificate list (Firefox, Java, Python certifi, Node without NODE_USE_SYSTEM_CA) reject the session certificate; their hosts show above as passed through, not observable";
const OTHER_PORTS: &str = "TCP ports other than 80 and 443 are not redirected, not observable";
const NAMESPACES: &str =
    "containers and other network namespaces do not pass this computer's redirect, not observable";
const MAC_IPV6: &str = "IPv6 TCP 80 and 443 was refused so apps fell back to IPv4; an app that did not retry sent nothing";

/// The Coverage for the system source, and the run facts for the report.
pub fn block(done: &SystemRun) -> (Coverage, Vec<String>) {
    let mut c = Coverage::empty(SourceKind::Intercept);
    c.window = Some(done.window);
    c.cannot_see.extend(done.errors.iter().cloned());
    c.cannot_see.extend(passed_lines(&done.seen));
    c.cannot_see.push(match &done.quic {
        Ok(n) => {
            format!("UDP 443 (QUIC) sends rejected so apps fall back to TCP, not observable: {n}")
        }
        Err(e) => format!("UDP 443 (QUIC) was blocked; the rejected count could not be read: {e}"),
    });
    c.cannot_see
        .extend([OWN_TRUST, OTHER_PORTS, NAMESPACES].map(str::to_owned));
    if done.os == "macos" {
        c.cannot_see.push(MAC_IPV6.to_owned());
    }
    c.cannot_see.push(if done.os == "windows" {
        "umberwatch's own connections (by process id) are not redirected".to_owned()
    } else {
        format!(
            "traffic of group {} (umberwatch's own capture process) is not redirected",
            done.gid
        )
    });
    for (store, reason) in failed(&done.trusted) {
        c.cannot_see.push(format!(
            "session CA not added to {store} ({reason}): clients that read it reject the session certificate and are passed through"
        ));
    }
    c.cannot_see.extend(note_lines(&done.seen));

    let mut facts = vec![format!(
        "Mode: every process's TCP 80 and 443 redirected to a local proxy on port {}",
        done.port
    )];
    facts.push(format!(
        "Duration: {} s",
        (done.window.1 - done.window.0).num_seconds()
    ));
    facts.extend(protocols(&done.seen.observations));
    if let Err(e) = &done.rules_removed {
        facts.push(format!(
            "The redirect rules may still be loaded ({e}); umberwatch removes them at the next start"
        ));
    }
    for (store, reason) in failed(&done.removed) {
        facts.push(format!(
            "The session CA may still be in {store} ({reason}); umberwatch removes it at the next start"
        ));
    }
    (c, facts)
}
