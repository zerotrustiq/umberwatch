//! `record --system`: the redirect rule text each OS loads, and parsers for what its tools print.
//! No OS calls here, so every OS's text is built and tested on any machine. Tool output is untrusted:
//! every parser caps the lines it reads and skips lines it does not understand.

use std::collections::HashSet;
use std::net::SocketAddr;

use super::conns::MAX_LINES;

/// Linux: the one nftables table umberwatch adds.
pub const NFT_TABLE: &str = "umberwatch";
/// macOS: the pf anchor. The default `/etc/pf.conf` already loads `com.apple/*`.
pub const PF_ANCHOR: &str = "com.apple/umberwatch";
/// Name of the counter (nft) or label (pf) on the rule that rejects UDP 443.
pub const QUIC_COUNTER: &str = "quic_rejected";

/// What one redirect session needs: the listener port and the group whose traffic goes direct.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Redirect {
    pub port: u16,
    pub gid: u32,
}

/// `nft -f -` input. The leading add and delete remove a table left by an earlier run, so the load
/// either replaces it whole or fails whole.
pub fn nft_table(r: Redirect) -> String {
    let Redirect { port, gid } = r;
    format!(
        "table inet {NFT_TABLE}\n\
         delete table inet {NFT_TABLE}\n\
         table inet {NFT_TABLE} {{\n\
         \tcounter {QUIC_COUNTER} {{ }}\n\
         \tchain to_proxy {{\n\
         \t\ttype nat hook output priority -100; policy accept;\n\
         \t\tmeta skgid {gid} return\n\
         \t\tip daddr 127.0.0.0/8 return\n\
         \t\tip6 daddr ::1 return\n\
         \t\ttcp dport {{ 80, 443 }} redirect to :{port}\n\
         \t}}\n\
         \tchain quic {{\n\
         \t\ttype filter hook output priority 0; policy accept;\n\
         \t\tmeta skgid {gid} return\n\
         \t\tudp dport 443 counter name {QUIC_COUNTER} reject\n\
         \t}}\n\
         }}\n"
    )
}

/// `nft list counter inet umberwatch quic_rejected`: the `packets N` value.
pub fn nft_counter(text: &str) -> Option<u64> {
    text.lines().take(MAX_LINES).find_map(|line| {
        let mut words = line.split_whitespace();
        while let Some(w) = words.next() {
            if w == "packets" {
                return words.next()?.parse().ok();
            }
        }
        None
    })
}

/// `pfctl -a com.apple/umberwatch -f -` input. IPv6 TCP 80/443 is refused so apps fall back to IPv4
/// (Happy Eyeballs); IPv6 `route-to` is not confirmed to work.
pub fn pf_anchor(r: Redirect) -> String {
    let Redirect { port, gid } = r;
    format!(
        "rdr pass on lo0 inet proto tcp from any to ! 127.0.0.0/8 port {{ 80, 443 }} -> 127.0.0.1 port {port}\n\
         pass out route-to (lo0 127.0.0.1) inet proto tcp from any to ! 127.0.0.0/8 port {{ 80, 443 }} group != {gid} keep state\n\
         block return out quick inet6 proto tcp to ! ::1 port {{ 80, 443 }} group != {gid}\n\
         block return out quick proto udp to port 443 group != {gid} label \"{QUIC_COUNTER}\"\n"
    )
}

/// `pfctl -E` prints `Token : <number>`; `pfctl -X <token>` later puts pf back as it was.
pub fn pf_token(text: &str) -> Option<String> {
    text.lines().take(MAX_LINES).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        let value = value.trim();
        (key.trim() == "Token" && !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
            .then(|| value.to_owned())
    })
}

/// `pfctl -a com.apple/umberwatch -s labels`: `<label> <evaluations> <packets> <bytes> ...`.
pub fn pf_label_packets(text: &str) -> Option<u64> {
    text.lines().take(MAX_LINES).find_map(|line| {
        let mut cols = line.split_whitespace();
        (cols.next()? == QUIC_COUNTER)
            .then(|| cols.nth(1)?.parse().ok())
            .flatten()
    })
}

/// `pfctl -s state`: the original destination of the redirected connection from `peer`, read from
/// an established line such as `ALL tcp 127.0.0.1:8080 <- 10.0.0.5:443 <- 192.168.1.10:51234` (the
/// form mitmproxy's `pf.py` reads: the field after the client's address pair).
pub fn pf_state_dst(text: &str, peer: SocketAddr) -> Option<SocketAddr> {
    let spec = peer.to_string();
    text.lines().take(MAX_LINES).find_map(|line| {
        if !line.contains("ESTABLISHED:ESTABLISHED") {
            return None;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if !cols.contains(&spec.as_str()) {
            return None;
        }
        cols.get(4)?.parse().ok()
    })
}

/// macOS `dscl . -list /Groups PrimaryGroupID`: `<name> <gid>` per line.
pub fn used_gids(text: &str) -> HashSet<u32> {
    text.lines()
        .take(MAX_LINES)
        .filter_map(|line| line.split_whitespace().last()?.parse().ok())
        .collect()
}

/// Group ids tried for the capture child, first unused one wins.
pub const GID_CANDIDATES: std::ops::Range<u32> = 46_000..46_100;

#[cfg(test)]
mod tests {
    use super::*;

    const R: Redirect = Redirect {
        port: 40123,
        gid: 46001,
    };

    #[test]
    fn nft_table_text() {
        let t = nft_table(R);
        assert!(t.starts_with("table inet umberwatch\ndelete table inet umberwatch\n"));
        assert!(t.contains("meta skgid 46001 return"));
        // `redirect` is an nft keyword, so it cannot name a chain.
        assert!(t.contains("\tchain to_proxy {\n"));
        assert!(t.contains("tcp dport { 80, 443 } redirect to :40123"));
        assert!(t.contains("udp dport 443 counter name quic_rejected reject"));
        assert_eq!(t.matches("meta skgid 46001 return").count(), 2);
    }

    #[test]
    fn nft_counter_value() {
        let out =
            "table inet umberwatch {\n\tcounter quic_rejected {\n\t\tpackets 3 bytes 180\n\t}\n}\n";
        assert_eq!(nft_counter(out), Some(3));
        assert_eq!(nft_counter("nothing here"), None);
    }

    #[test]
    fn pf_anchor_text() {
        let t = pf_anchor(R);
        assert!(t.starts_with("rdr pass on lo0"));
        assert!(t.contains("-> 127.0.0.1 port 40123"));
        assert_eq!(t.matches("group != 46001").count(), 3);
    }

    fn fixture(name: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/system")
            .join(name);
        std::fs::read_to_string(path).unwrap()
    }

    #[test]
    fn pf_enable_token() {
        assert_eq!(
            pf_token(&fixture("pfctl-E.txt")).as_deref(),
            Some("9351728420562781235")
        );
        assert_eq!(pf_token("pf enabled\nToken : abc"), None);
    }

    #[test]
    fn pf_state_lookup() {
        let text = fixture("pfctl-s-state.txt");
        let peer: SocketAddr = "192.168.1.10:51234".parse().unwrap();
        assert_eq!(
            pf_state_dst(&text, peer),
            Some("93.184.216.34:443".parse().unwrap())
        );
        let other: SocketAddr = "192.168.1.10:1".parse().unwrap();
        assert_eq!(pf_state_dst(&text, other), None);
    }

    #[test]
    fn pf_labels_and_gids() {
        assert_eq!(pf_label_packets(&fixture("pfctl-s-labels.txt")), Some(7));
        let gids = used_gids("staff 20\neveryone 12\nbad line x\n");
        assert!(gids.contains(&20) && gids.contains(&12) && gids.len() == 2);
    }
}
