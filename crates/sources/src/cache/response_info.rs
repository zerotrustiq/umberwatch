//! Stream 0: the HttpResponseInfo pickle (4 B header). Field order from Chromium
//! `net/http/http_response_info.cc`; ccl_chromium_cache stops after the port.

use chrono::{DateTime, Utc};

use super::pickle::{Pickle, PickleError, time_1601};

const VERSION: i32 = 3;
const VERSION_MASK: i32 = 0xFF;
const HAS_CERT: i32 = 1 << 8;
const HAS_SECURITY_BITS: i32 = 1 << 9;
const HAS_CERT_STATUS: i32 = 1 << 10;
const HAS_VARY_DATA: i32 = 1 << 11;
const HAS_SSL_CONNECTION_STATUS: i32 = 1 << 16;
const HAS_ALPN: i32 = 1 << 17;
const HAS_CONNECTION_INFO: i32 = 1 << 18;
const HAS_SCTS: i32 = 1 << 20;
const HAS_KEY_EXCHANGE_GROUP: i32 = 1 << 22;
const HAS_STALENESS: i32 = 1 << 24;
const HAS_PEER_SIGNATURE_ALGORITHM: i32 = 1 << 25;
const HAS_DNS_ALIASES: i32 = 1 << 27;
const HAS_EXTRA_FLAGS: i32 = 1 << 31;
const EXTRA_ORIGINAL_RESPONSE_TIME: i32 = 1 << 2;
const EXTRA_ZSTD_BODY: i32 = 1 << 4;
const VARY_DATA_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResponseError {
    #[error(transparent)]
    Pickle(#[from] PickleError),
    #[error("unknown HttpResponseInfo version {0}")]
    Version(i32),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseInfo {
    pub request_time: Option<DateTime<Utc>>,
    pub response_time: Option<DateTime<Utc>>,
    /// From the first header line (`HTTP/1.1 200`).
    pub status: Option<u16>,
    /// Header lines after the status line, Latin-1 decoded.
    pub headers: Vec<String>,
    /// DER of the first certificate in the stored chain.
    pub leaf_cert: Option<Vec<u8>>,
    pub remote: Option<(String, u16)>,
    pub alpn: Option<String>,
    pub dns_aliases: Vec<String>,
    /// Chromium stored the body zstd-compressed on disk. Not decoded.
    pub zstd_body: bool,
    /// Why the decode stopped early, when it did.
    pub stopped: Option<&'static str>,
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
}

pub fn decode(stream0: &[u8]) -> Result<ResponseInfo, ResponseError> {
    let mut p = Pickle::new(stream0, 4)?;
    let flags = p.i32()?;
    if flags & VERSION_MASK != VERSION {
        return Err(ResponseError::Version(flags & VERSION_MASK));
    }
    let extra = if flags & HAS_EXTRA_FLAGS != 0 {
        p.i32()?
    } else {
        0
    };
    let mut info = ResponseInfo {
        request_time: time_1601(p.i64()?),
        response_time: time_1601(p.i64()?),
        zstd_body: extra & EXTRA_ZSTD_BODY != 0,
        ..ResponseInfo::default()
    };
    if extra & EXTRA_ORIGINAL_RESPONSE_TIME != 0 {
        p.i64()?;
    }
    let raw = latin1(p.string()?);
    let mut lines = raw.split('\0').filter(|l| !l.is_empty());
    info.status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse().ok());
    info.headers = lines.map(str::to_owned).collect();
    if flags & HAS_CERT != 0 {
        let count = p.count()?;
        for i in 0..count {
            let der = p.string()?;
            if i == 0 {
                info.leaf_cert = Some(der.to_vec());
            }
        }
    }
    if flags & HAS_CERT_STATUS != 0 {
        p.u32()?;
    }
    if flags & HAS_SECURITY_BITS != 0 {
        p.i32()?;
    }
    if flags & HAS_SSL_CONNECTION_STATUS != 0 {
        p.i32()?;
    }
    if flags & HAS_SCTS != 0 {
        info.stopped = Some("stopped at SCT list");
        return Ok(info);
    }
    if flags & HAS_VARY_DATA != 0 {
        p.bytes(VARY_DATA_LEN)?;
    }
    let host = latin1(p.string()?);
    let port = p.u16()?;
    info.remote = Some((host, port));
    if flags & HAS_ALPN != 0 {
        info.alpn = Some(latin1(p.string()?));
    }
    if flags & HAS_CONNECTION_INFO != 0 {
        p.i32()?;
    }
    if flags & HAS_KEY_EXCHANGE_GROUP != 0 {
        p.i32()?;
    }
    if flags & HAS_STALENESS != 0 {
        p.i64()?;
    }
    if flags & HAS_PEER_SIGNATURE_ALGORITHM != 0 {
        p.i32()?;
    }
    if flags & HAS_DNS_ALIASES != 0 {
        let count = p.count()?;
        for _ in 0..count {
            info.dns_aliases.push(latin1(p.string()?));
        }
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_str(b: &mut Vec<u8>, s: &[u8]) {
        b.extend_from_slice(&(s.len() as i32).to_le_bytes());
        b.extend_from_slice(s);
        b.resize(b.len().next_multiple_of(4), 0);
    }

    /// A pickle with certs, cert status, vary data, IP, ALPN and DNS aliases.
    pub fn sample(vary: bool) -> Vec<u8> {
        let mut flags = VERSION | HAS_CERT | HAS_CERT_STATUS | HAS_ALPN | HAS_DNS_ALIASES;
        flags |= HAS_EXTRA_FLAGS;
        if vary {
            flags |= HAS_VARY_DATA;
        }
        let mut pay = flags.to_le_bytes().to_vec();
        pay.extend_from_slice(&EXTRA_ZSTD_BODY.to_le_bytes());
        pay.extend_from_slice(&13_433_558_400_000_000i64.to_le_bytes());
        pay.extend_from_slice(&13_433_558_401_000_000i64.to_le_bytes());
        push_str(&mut pay, b"HTTP/1.1 200 OK\0content-type: image/gif\0\0");
        pay.extend_from_slice(&2i32.to_le_bytes());
        push_str(&mut pay, b"leaf-der");
        push_str(&mut pay, b"issuer-der");
        pay.extend_from_slice(&0u32.to_le_bytes());
        if vary {
            pay.extend_from_slice(&[7; 16]);
        }
        push_str(&mut pay, b"192.0.2.1");
        pay.extend_from_slice(&443u32.to_le_bytes());
        push_str(&mut pay, b"h2");
        pay.extend_from_slice(&1i32.to_le_bytes());
        push_str(&mut pay, b"cdn1.example.net");
        let mut b = (pay.len() as u32).to_le_bytes().to_vec();
        b.extend(pay);
        b
    }

    #[test]
    fn decodes_every_field_with_and_without_vary_data() {
        for vary in [false, true] {
            let i = decode(&sample(vary)).unwrap();
            assert_eq!(i.status, Some(200));
            assert_eq!(i.headers, ["content-type: image/gif"]);
            assert_eq!(i.leaf_cert.as_deref(), Some(&b"leaf-der"[..]));
            assert_eq!(i.remote, Some(("192.0.2.1".to_owned(), 443)));
            assert_eq!(i.alpn.as_deref(), Some("h2"));
            assert_eq!(i.dns_aliases, ["cdn1.example.net"]);
            assert!(i.zstd_body && i.stopped.is_none());
            assert_eq!(
                i.response_time.unwrap().to_rfc3339(),
                "2026-09-11T00:00:01+00:00"
            );
        }
    }

    #[test]
    fn truncated_pickle_is_an_error() {
        let b = sample(true);
        for cut in 0..b.len() {
            let mut t = b[..cut].to_vec();
            if t.len() >= 4 {
                t[..4].copy_from_slice(&((cut - 4) as u32).to_le_bytes());
            }
            assert!(decode(&t).is_err(), "cut at {cut}");
        }
    }
}
