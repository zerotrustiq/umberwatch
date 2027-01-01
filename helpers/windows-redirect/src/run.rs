//! The helper's work; see main.rs. Written against windivert 0.6.0; not compiled on the Linux build
//! machine, so the first Windows build and the real-OS probe come before any release.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, PoisonError};

use windivert::prelude::*;
use windivert_sys::ChecksumFlags;

/// Packets held per connection while its connect event is still on the way.
const MAX_HELD: usize = 64;
const TCP: u8 = 6;
const UDP: u8 = 17;

type Table = Arc<Mutex<HashMap<u16, SocketAddr>>>;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn main(args: &[String]) -> Result<(), String> {
    let get = |flag: &str| {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1))
            .ok_or_else(|| format!("missing {flag}"))
    };
    let port: u16 = get("--port")?.parse().map_err(|_| "bad --port")?;
    let pid: u32 = get("--pid")?.parse().map_err(|_| "bad --pid")?;
    let pipe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(get("--pipe")?)
        .map_err(|e| format!("the umberwatch pipe: {e}"))?;
    let writer = Mutex::new(pipe.try_clone().map_err(|e| e.to_string())?);
    let say = |line: &str| {
        let mut w = lock(&writer);
        // umberwatch may be gone; then nobody reads this and the helper ends with the pipe.
        let _said = writeln!(w, "{line}").and_then(|()| w.flush()).is_ok();
    };

    let filter = format!(
        "outbound and !loopback and !impostor and ((ip and tcp and (tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.SrcPort == {port})) or (udp and udp.DstPort == 443))"
    );
    let opened = WinDivert::network(&filter, 0, WinDivertFlags::new()).and_then(|net| {
        let events = WinDivert::socket(
            "tcp and event == CONNECT and (remotePort == 80 or remotePort == 443)",
            0,
            WinDivertFlags::new().set_sniff(),
        )?;
        Ok((net, events))
    });
    let (net, events) = match opened {
        Ok(handles) => handles,
        Err(e) => {
            say(&format!("error WinDivertOpen failed: {e}"));
            return Err(e.to_string());
        }
    };

    let table: Table = Arc::new(Mutex::new(HashMap::new()));
    let quic = Arc::new(AtomicU64::new(0));
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        while let Ok(p) = events.recv(None) {
            if tx.send((p.address.local_port(), p.address.process_id())).is_err() {
                break;
            }
        }
    });
    let (t, q) = (table.clone(), quic.clone());
    let own = [pid, std::process::id()];
    std::thread::spawn(move || divert(&net, port, own, &rx, &t, &q));
    say("ready");

    for line in BufReader::new(pipe).lines() {
        let Ok(line) = line else { break };
        if line.trim() == "stop" {
            break;
        }
        if let Some(peer) = line.strip_prefix("lookup ") {
            say(&answer(peer.trim(), &table));
        }
    }
    say(&format!("quic {}", quic.load(Ordering::Relaxed)));
    // Returning ends the process; WinDivert closes its handles and stops diverting.
    say("removed");
    Ok(())
}

/// The proxy sees a reflected connection from `<original IP>:<client port>`.
fn answer(peer: &str, table: &Table) -> String {
    let dst = peer
        .parse::<SocketAddr>()
        .ok()
        .and_then(|p| lock(table).get(&p.port()).copied());
    match dst {
        Some(d) => format!("dst {peer} {d}"),
        None => format!("dst {peer} none"),
    }
}

fn divert(
    net: &WinDivert<NetworkLayer>,
    port: u16,
    own: [u32; 2],
    events: &Receiver<(u16, u32)>,
    table: &Table,
    quic: &AtomicU64,
) {
    let mut pids: HashMap<u16, u32> = HashMap::new();
    let mut held: HashMap<u16, Vec<WinDivertPacket<'static, NetworkLayer>>> = HashMap::new();
    let mut buf = vec![0u8; 65_535];
    while let Ok(p) = net.recv(Some(&mut buf)) {
        let packet = p.into_owned();
        for (local, pid) in events.try_iter() {
            pids.insert(local, pid);
            for p in held.remove(&local).unwrap_or_default() {
                route(net, p, pid, port, own, table);
            }
        }
        let Some(ihl) = ihl(&packet.data) else {
            send(net, packet);
            continue;
        };
        match packet.data.get(9).copied() {
            Some(UDP) => {
                quic.fetch_add(1, Ordering::Relaxed);
            }
            Some(TCP) if port_at(&packet.data, ihl) == Some(port) => reply(net, packet, ihl, table),
            Some(TCP) => {
                let Some(client) = port_at(&packet.data, ihl) else {
                    continue;
                };
                match pids.get(&client) {
                    Some(&pid) => route(net, packet, pid, port, own, table),
                    None => {
                        let list = held.entry(client).or_default();
                        if list.len() < MAX_HELD {
                            list.push(packet);
                        }
                    }
                }
            }
            _ => send(net, packet),
        }
    }
}

/// Our own connections go out untouched; the rest are reflected to the proxy and noted in the table.
fn route(
    net: &WinDivert<NetworkLayer>,
    mut packet: WinDivertPacket<'static, NetworkLayer>,
    pid: u32,
    port: u16,
    own: [u32; 2],
    table: &Table,
) {
    let Some(ihl) = ihl(&packet.data) else { return };
    if own.contains(&pid) {
        return send(net, packet);
    }
    let (Some(client), Some(dport), Some(dst)) = (
        port_at(&packet.data, ihl),
        port_at(&packet.data, ihl + 2),
        addr_at(&packet.data, 16),
    ) else {
        return;
    };
    lock(table).insert(client, SocketAddr::new(IpAddr::V4(dst), dport));
    let data = packet.data.to_mut();
    if set_port(data, ihl + 2, port).and_then(|()| swap_addrs(data)).is_some() {
        reflect(net, packet);
    }
}

/// The proxy answering a reflected connection: back to the client as if from the original server.
fn reply(
    net: &WinDivert<NetworkLayer>,
    mut packet: WinDivertPacket<'static, NetworkLayer>,
    ihl: usize,
    table: &Table,
) {
    let Some(client) = port_at(&packet.data, ihl + 2) else { return };
    let Some(orig) = lock(table).get(&client).copied() else {
        return send(net, packet);
    };
    let data = packet.data.to_mut();
    if set_port(data, ihl, orig.port()).and_then(|()| swap_addrs(data)).is_some() {
        reflect(net, packet);
    }
}

fn reflect(net: &WinDivert<NetworkLayer>, mut packet: WinDivertPacket<'static, NetworkLayer>) {
    packet.address.set_outbound(false);
    if packet.recalculate_checksums(ChecksumFlags::new()).is_ok() {
        send(net, packet);
    }
}

fn send(net: &WinDivert<NetworkLayer>, packet: WinDivertPacket<'static, NetworkLayer>) {
    // A packet the stack refuses is lost like any dropped packet; TCP sends it again.
    let _sent = net.send(&packet).is_ok();
}

/// IPv4 header length, or `None` for anything else.
fn ihl(d: &[u8]) -> Option<usize> {
    let b = *d.first()?;
    (b >> 4 == 4).then(|| usize::from(b & 0x0f) * 4)
}

fn port_at(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*d.get(at)?, *d.get(at + 1)?]))
}

fn addr_at(d: &[u8], at: usize) -> Option<Ipv4Addr> {
    let b: [u8; 4] = d.get(at..at + 4)?.try_into().ok()?;
    Some(Ipv4Addr::from(b))
}

fn set_port(d: &mut [u8], at: usize, port: u16) -> Option<()> {
    d.get_mut(at..at + 2)?.copy_from_slice(&port.to_be_bytes());
    Some(())
}

fn swap_addrs(d: &mut [u8]) -> Option<()> {
    let src: [u8; 4] = d.get(12..16)?.try_into().ok()?;
    let dst: [u8; 4] = d.get(16..20)?.try_into().ok()?;
    d.get_mut(12..16)?.copy_from_slice(&dst);
    d.get_mut(16..20)?.copy_from_slice(&src);
    Some(())
}
