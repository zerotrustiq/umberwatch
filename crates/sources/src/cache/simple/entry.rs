//! Simple cache entry file `<hash>_0`, parsed from the end:
//! header (24 B), key, stream 1, EOF1, stream 0, optional key SHA-256 (32 B), EOF0.

use crate::cache::pickle::{u32_at, u64_at};

pub const HEADER_MAGIC: u64 = 0xfcfb_6d1b_a772_5c30;
pub const EOF_MAGIC: u64 = 0xf4fa_6f45_970d_41d8;
/// The only header version seen (Phase 1 probe, probes/RESULTS.md).
pub const VERSION: u32 = 5;
/// Header and EOF record size. The older 20 B layout was never seen, so it is not accepted.
const RECORD: usize = 24;
const FLAG_KEY_SHA256: u32 = 2;
const KEY_SHA_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EntryError {
    #[error("header magic missing")]
    Magic,
    #[error("unknown entry version {0}")]
    Version(u32),
    #[error("in progress (final EOF record still zeroed)")]
    InProgress,
    #[error("unknown layout ({0})")]
    Layout(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry<'a> {
    pub version: u32,
    pub key: &'a [u8],
    pub key_offset: usize,
    /// HttpResponseInfo pickle.
    pub stream0: &'a [u8],
    pub stream0_offset: usize,
    /// The body is located, not read. Its size comes from positions: EOF1's stream_size is 0 in real files.
    pub stream1_offset: usize,
    pub stream1_len: usize,
}

pub fn parse(b: &[u8]) -> Result<Entry<'_>, EntryError> {
    if u64_at(b, 0) != Some(HEADER_MAGIC) {
        return Err(EntryError::Magic);
    }
    let version = u32_at(b, 8).ok_or(EntryError::Layout("header truncated"))?;
    if version != VERSION {
        return Err(EntryError::Version(version));
    }
    let key_len = u32_at(b, 12)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(EntryError::Layout("header truncated"))?;
    let eof0 = b
        .len()
        .checked_sub(RECORD)
        .ok_or(EntryError::Layout("shorter than two records"))?;
    let tail = b.get(eof0..).unwrap_or_default();
    if tail.iter().all(|&x| x == 0) {
        return Err(EntryError::InProgress);
    }
    if u64_at(b, eof0) != Some(EOF_MAGIC) {
        return Err(EntryError::Layout("EOF0 magic missing"));
    }
    let flags = u32_at(b, eof0 + 8).ok_or(EntryError::Layout("EOF0 truncated"))?;
    let s0_len = u32_at(b, eof0 + 16)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(EntryError::Layout("EOF0 truncated"))?;
    let sha = if flags & FLAG_KEY_SHA256 != 0 {
        KEY_SHA_LEN
    } else {
        0
    };
    let s0_start = eof0
        .checked_sub(sha)
        .and_then(|e| e.checked_sub(s0_len))
        .ok_or(EntryError::Layout("stream 0 larger than the file"))?;
    let eof1 = s0_start
        .checked_sub(RECORD)
        .ok_or(EntryError::Layout("no room for EOF1"))?;
    if u64_at(b, eof1) != Some(EOF_MAGIC) {
        return Err(EntryError::Layout("EOF1 magic missing"));
    }
    let key_end = RECORD
        .checked_add(key_len)
        .filter(|&e| e <= eof1)
        .ok_or(EntryError::Layout("key runs past EOF1"))?;
    let key = b.get(RECORD..key_end).unwrap_or_default();
    let stream0 = b.get(s0_start..s0_start + s0_len).unwrap_or_default();
    Ok(Entry {
        version,
        key,
        key_offset: RECORD,
        stream0,
        stream0_offset: s0_start,
        stream1_offset: key_end,
        stream1_len: eof1 - key_end,
    })
}

/// Build an entry file for tests and fuzz seeds: key, body, stream 0, key SHA-256 placeholder.
#[cfg(test)]
pub fn build(key: &[u8], body: &[u8], stream0: &[u8]) -> Vec<u8> {
    let rec = |flags: u32, size: usize| {
        let mut r = EOF_MAGIC.to_le_bytes().to_vec();
        r.extend_from_slice(&flags.to_le_bytes());
        r.extend_from_slice(&0u32.to_le_bytes());
        r.extend_from_slice(&(size as u32).to_le_bytes());
        r.extend_from_slice(&[0; 4]);
        r
    };
    let mut b = HEADER_MAGIC.to_le_bytes().to_vec();
    b.extend_from_slice(&VERSION.to_le_bytes());
    b.extend_from_slice(&(key.len() as u32).to_le_bytes());
    b.extend_from_slice(&[0; 8]);
    b.extend_from_slice(key);
    b.extend_from_slice(body);
    b.extend(rec(1, 0));
    b.extend_from_slice(stream0);
    b.extend_from_slice(&[0xAB; KEY_SHA_LEN]);
    b.extend(rec(3, stream0.len()));
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_from_the_end() {
        let b = build(b"1/0/https://a.example/x", b"body!", b"pickle");
        let e = parse(&b).unwrap();
        assert_eq!(e.key, b"1/0/https://a.example/x");
        assert_eq!(e.stream0, b"pickle");
        assert_eq!(e.stream1_len, 5);
        assert_eq!(&b[e.stream1_offset..e.stream1_offset + 5], b"body!");
    }

    #[test]
    fn skips_with_reasons() {
        let good = build(b"k", b"", b"s");
        let mut zeroed = good.clone();
        let n = zeroed.len();
        zeroed[n - 24..].fill(0);
        assert_eq!(parse(&zeroed), Err(EntryError::InProgress));
        let mut v = good.clone();
        v[8] = 9;
        assert_eq!(parse(&v), Err(EntryError::Version(9)));
        let mut long_key = good.clone();
        long_key[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(parse(&long_key), Err(EntryError::Layout(_))));
        for cut in 0..good.len() {
            assert!(parse(&good[..cut]).is_err());
        }
    }
}
