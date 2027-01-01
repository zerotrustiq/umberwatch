//! `umberwatch-windows-system-helper.exe`: the elevated side of `umberwatch record --system` on
//! Windows. umberwatch starts it with UAC and these arguments: `--pipe <name> --port <proxy port>
//! --pid <umberwatch pid>`. It connects to umberwatch's named pipe and then:
//! - a SOCKET-layer sniff handle reads connect events, which carry the process id;
//! - a NETWORK handle diverts outgoing TCP 80/443 and the proxy's replies, and drops UDP 443;
//! - connections of umberwatch and of this helper pass untouched; the rest are "reflected" (the
//!   streamdump method: swap the addresses, mark inbound, point at the proxy port), so the Windows
//!   TCP stack is kept and no userspace TCP stack is needed;
//! - a packet that arrives before its connect event is held until the event is seen;
//! - `lookup <peer>` lines are answered from the table of client port to original destination.
//!
//! WinDivert stops diverting when this process exits or is killed. Probe on real OS: which reflect
//! variant works (this is the interface-address one, so umberwatch's listener must accept on that
//! address), the Windows Firewall prompt, Defender, driver policy. IPv4 only: IPv6 is not diverted.

#[cfg(windows)]
mod run;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    match run::main(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("umberwatch-windows-system-helper: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("umberwatch-windows-system-helper runs on Windows only");
}
