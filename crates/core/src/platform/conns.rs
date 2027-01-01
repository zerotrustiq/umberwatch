//! Parsers for the OS tools that list TCP connections. Their output is untrusted text: every parser
//! caps the lines it reads and skips lines it does not understand.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// At most this many lines are read from one listing.
pub const MAX_LINES: usize = 200_000;

/// One TCP connection of a process: its pid and the remote address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Conn {
    pub pid: u32,
    pub remote: SocketAddr,
}

/// `/proc/net/tcp` or `/proc/net/tcp6`: socket inode and remote address of each connected socket.
pub fn proc_net_tcp(text: &str) -> Vec<(u64, SocketAddr)> {
    text.lines()
        .skip(1)
        .take(MAX_LINES)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let remote = hex_addr(cols.get(2)?)?;
            // 01 ESTABLISHED, 02 SYN_SENT: a connection going out or open.
            if !matches!(*cols.get(3)?, "01" | "02") || remote.ip().is_unspecified() {
                return None;
            }
            Some((cols.get(9)?.parse().ok()?, remote))
        })
        .collect()
}

/// `/proc/net/tcp` or `/proc/net/tcp6`: the socket inode whose local address is `local`.
pub fn proc_net_tcp_inode(text: &str, local: SocketAddr) -> Option<u64> {
    text.lines().skip(1).take(MAX_LINES).find_map(|line| {
        let cols: Vec<&str> = line.split_whitespace().collect();
        (hex_addr(cols.get(1)?)? == local)
            .then(|| cols.get(9)?.parse().ok())
            .flatten()
    })
}

/// `lsof -nP -iTCP@<addr> -F pc`: the first process other than `own_pid`, as pid and command name.
pub fn lsof_command(text: &str, own_pid: u32) -> Option<(u32, String)> {
    let mut pid = None;
    for line in text.lines().take(MAX_LINES) {
        if let Some(p) = line.strip_prefix('p') {
            pid = p.parse().ok().filter(|&p| p != own_pid);
        } else if let (Some(pid), Some(name)) = (pid, line.strip_prefix('c')) {
            return Some((pid, name.to_owned()));
        }
    }
    None
}

/// `0100007F:1F90` (IPv4) or 32 hex digits plus port (IPv6), each 32-bit word in host byte order.
fn hex_addr(s: &str) -> Option<SocketAddr> {
    let (ip, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let words: Vec<u32> = (0..ip.len() / 8)
        .map(|i| {
            ip.get(i * 8..i * 8 + 8)
                .and_then(|w| u32::from_str_radix(w, 16).ok())
        })
        .collect::<Option<_>>()?;
    let ip = match (ip.len(), words.as_slice()) {
        (8, [w]) => IpAddr::V4(Ipv4Addr::from(w.swap_bytes())),
        (32, [a, b, c, d]) => {
            let mut octets = [0u8; 16];
            for (chunk, w) in octets.as_chunks_mut::<4>().0.iter_mut().zip([a, b, c, d]) {
                chunk.copy_from_slice(&w.to_le_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// `socket:[12345]` from a `/proc/<pid>/fd` link target.
pub fn socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// `lsof -nP -iTCP -a -p <pids> -F pn`: `p<pid>` lines, then `n<local>-><remote>` lines.
pub fn lsof(text: &str) -> Vec<Conn> {
    let mut pid = None;
    let mut out = Vec::new();
    for line in text.lines().take(MAX_LINES) {
        if let Some(p) = line.strip_prefix('p') {
            pid = p.parse().ok();
        } else if let (Some(pid), Some(name)) = (pid, line.strip_prefix('n'))
            && let Some((_, remote)) = name.split_once("->")
            && let Ok(remote) = remote.parse()
        {
            out.push(Conn { pid, remote });
        }
    }
    out
}

/// `netstat -ano`: `TCP <local> <remote> <state> <pid>` rows, IPv6 addresses in brackets. The state
/// name is localized, so rows are kept by their remote address (listening rows have port 0).
pub fn netstat(text: &str) -> Vec<Conn> {
    text.lines()
        .take(MAX_LINES)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            match cols.as_slice() {
                [proto, _local, remote, _state, pid] if proto.eq_ignore_ascii_case("TCP") => {
                    let remote: SocketAddr = remote.parse().ok()?;
                    (remote.port() != 0 && !remote.ip().is_unspecified()).then_some(Conn {
                        pid: pid.parse().ok()?,
                        remote,
                    })
                }
                _ => None,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    /// 93.184.216.34:443 as `/proc/net/tcp` writes it.
    const REMOTE: &str = "22D8B85D:01BB";

    fn row(local: &str, remote: &str, st: &str, inode: &str) -> String {
        format!(
            "   0: {local} {remote} {st} 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0000000000000000 20 4 30 10 -1\n"
        )
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn proc_net_tcp_keeps_open_outgoing_sockets_and_skips_bad_rows() {
        let text = [
            HEAD.to_owned(),
            row("0100007F:9C40", REMOTE, "01", "111"),
            row("0100007F:9C41", REMOTE, "02", "222"),
            row("0100007F:1F90", "00000000:0000", "0A", "333"),
            row("0100007F:9C42", REMOTE, "06", "444"),
            row("0100007F:9C43", "00000000:0000", "01", "555"),
            row("0100007F:9C44", "ZZZZZZZZ:01BB", "01", "666"),
            row("0100007F:9C45", "0100007F00:01BB", "01", "777"),
            row("0100007F:9C46", REMOTE, "01", "not-a-number"),
            "   1: 0100007F:9C47 22D8B85D:01BB\n".to_owned(),
            "garbage\n".to_owned(),
        ]
        .concat();
        let remote = addr("93.184.216.34:443");
        assert_eq!(proc_net_tcp(&text), [(111, remote), (222, remote)]);
        // The first line is the header, never a row.
        assert!(proc_net_tcp(&row("0100007F:9C40", REMOTE, "01", "111")).is_empty());
    }

    #[test]
    fn proc_net_tcp6_words_are_host_order() {
        let text = [
            HEAD.to_owned(),
            row(
                "00000000000000000000000001000000:9C40",
                "00470626000000000000000011110000:01BB",
                "01",
                "9",
            ),
        ]
        .concat();
        assert_eq!(proc_net_tcp(&text), [(9, addr("[2606:4700::1111]:443"))]);
        assert_eq!(proc_net_tcp_inode(&text, addr("[::1]:40000")), Some(9));
    }

    #[test]
    fn inode_of_a_local_address() {
        let text = [
            HEAD.to_owned(),
            "junk\n".to_owned(),
            row("0100007F:9C40", REMOTE, "01", "111"),
            row("0100007F:9C41", REMOTE, "01", "x"),
        ]
        .concat();
        assert_eq!(
            proc_net_tcp_inode(&text, addr("127.0.0.1:40000")),
            Some(111)
        );
        assert_eq!(proc_net_tcp_inode(&text, addr("127.0.0.1:40001")), None);
        assert_eq!(proc_net_tcp_inode(&text, addr("127.0.0.1:1")), None);
        assert_eq!(socket_inode("socket:[12345]"), Some(12345));
        for link in ["pipe:[12345]", "socket:[x]", "socket:[1", "/dev/null"] {
            assert_eq!(socket_inode(link), None, "{link}");
        }
    }

    #[test]
    fn lsof_pairs_each_remote_with_the_pid_above_it() {
        let text = "n10.0.0.2:1->1.2.3.4:5\np123\nf10\nn10.0.0.2:50000->93.184.216.34:443\nn*:8080\n\
                    p456\nn[::1]:5000->[2606:4700::1111]:443\npbad\nn10.0.0.2:1->1.2.3.4:5\n";
        assert_eq!(
            lsof(text),
            [
                Conn {
                    pid: 123,
                    remote: addr("93.184.216.34:443")
                },
                Conn {
                    pid: 456,
                    remote: addr("[2606:4700::1111]:443")
                },
            ]
        );
        assert!(lsof("").is_empty());
    }

    #[test]
    fn lsof_command_skips_our_own_process() {
        let text = "cstray\np100\ncumberwatch\np200\ncClaude\n";
        assert_eq!(lsof_command(text, 100), Some((200, "Claude".to_owned())));
        assert_eq!(lsof_command("p100\ncumberwatch\n", 100), None);
        assert_eq!(lsof_command("pxyz\ncClaude\n", 100), None);
    }

    #[test]
    fn netstat_keeps_tcp_rows_with_a_remote_whatever_the_state_language() {
        let text = "\nActive Connections\n\n  Proto  Local Address          Foreign Address        State           PID\n\
            \x20 TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1000\n\
            \x20 TCP    10.0.0.2:50000         93.184.216.34:443      ESTABLISHED     4242\n\
            \x20 TCP    10.0.0.2:50001         93.184.216.34:443      HERGESTELLT     4243\n\
            \x20 TCP    [::]:135               [::]:0                 LISTENING       1000\n\
            \x20 TCP    [fe80::1%12]:50002     [2606:4700::1111]:443  ESTABLISHED     4244\n\
            \x20 UDP    0.0.0.0:5353           *:*                                    1500\n\
            \x20 TCP    10.0.0.2:50003         93.184.216.34:443      ESTABLISHED     notapid\n\
            \x20 TCP    10.0.0.2:50004         0.0.0.0:443            SYN_SENT        4245\n";
        let pids: Vec<(u32, SocketAddr)> =
            netstat(text).iter().map(|c| (c.pid, c.remote)).collect();
        assert_eq!(
            pids,
            [
                (4242, addr("93.184.216.34:443")),
                (4243, addr("93.184.216.34:443")),
                (4244, addr("[2606:4700::1111]:443")),
            ]
        );
    }
}
