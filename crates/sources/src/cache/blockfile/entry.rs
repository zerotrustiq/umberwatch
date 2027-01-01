//! EntryStore (256 B per block, 1 to 4 blocks), Chromium `disk_format.h`.

use chrono::{DateTime, Utc};

use crate::cache::pickle::{i32_at, time_1601, u32_at, u64_at};

pub const BLOCK: usize = 256;
const KEY_OFFSET: usize = 96;
/// `EntryFlags::CHILD_ENTRY` (value 2): a sparse child, not a request.
pub const CHILD_ENTRY: u32 = 1 << 1;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EntryError {
    #[error("entry shorter than one 256 B block")]
    Short,
    #[error("negative key length or stream size")]
    Negative,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Normal,
    Evicted,
    Doomed,
    Other(i32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryStore {
    pub next: u32,
    pub rankings_node: u32,
    pub state: State,
    pub creation_time: Option<DateTime<Utc>>,
    pub key_len: usize,
    pub long_key: u32,
    pub data_size: [usize; 4],
    pub data_addr: [u32; 4],
    pub flags: u32,
    /// Key bytes stored in the entry blocks, capped by `key_len` and the blocks read.
    pub inline_key: Vec<u8>,
}

/// Parse an entry from all of its blocks. The public entry point for the EntryStore fuzz target.
pub fn parse(b: &[u8]) -> Result<EntryStore, EntryError> {
    if b.len() < BLOCK {
        return Err(EntryError::Short);
    }
    let u = |off| u32_at(b, off).unwrap_or_default();
    let len =
        |off| usize::try_from(i32_at(b, off).unwrap_or_default()).map_err(|_| EntryError::Negative);
    let key_len = len(32)?;
    let mut data_size = [0usize; 4];
    let mut data_addr = [0u32; 4];
    for (i, (size, addr)) in data_size.iter_mut().zip(data_addr.iter_mut()).enumerate() {
        *size = len(40 + 4 * i)?;
        *addr = u(56 + 4 * i);
    }
    let state = match i32_at(b, 20).unwrap_or_default() {
        0 => State::Normal,
        1 => State::Evicted,
        2 => State::Doomed,
        n => State::Other(n),
    };
    let key_end = KEY_OFFSET.saturating_add(key_len).min(b.len());
    Ok(EntryStore {
        next: u(4),
        rankings_node: u(8),
        state,
        creation_time: u64_at(b, 24)
            .and_then(|t| i64::try_from(t).ok())
            .and_then(time_1601),
        key_len,
        long_key: u(36),
        data_size,
        data_addr,
        flags: u(72),
        inline_key: b.get(KEY_OFFSET..key_end).unwrap_or_default().to_vec(),
    })
}

/// RankingsNode (36 B): the first u64 is last_used, microseconds since 1601.
pub fn last_used(node: &[u8]) -> Option<DateTime<Utc>> {
    u64_at(node, 0)
        .and_then(|t| i64::try_from(t).ok())
        .and_then(time_1601)
}

#[cfg(test)]
pub fn build(next: u32, rankings: u32, key: &[u8], stream0: (u32, u32), flags: u32) -> Vec<u8> {
    let mut b = vec![0u8; BLOCK];
    b[4..8].copy_from_slice(&next.to_le_bytes());
    b[8..12].copy_from_slice(&rankings.to_le_bytes());
    b[24..32].copy_from_slice(&13_433_558_400_000_000u64.to_le_bytes());
    b[32..36].copy_from_slice(&(key.len() as i32).to_le_bytes());
    b[40..44].copy_from_slice(&stream0.1.to_le_bytes());
    b[56..60].copy_from_slice(&stream0.0.to_le_bytes());
    b[72..76].copy_from_slice(&flags.to_le_bytes());
    let end = (KEY_OFFSET + key.len()).min(BLOCK);
    b[KEY_OFFSET..end].copy_from_slice(&key[..end - KEY_OFFSET]);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_and_capped_key() {
        let e = parse(&build(
            7,
            9,
            b"1/0/https://a.example/",
            (0xA001_0002, 40),
            CHILD_ENTRY,
        ))
        .unwrap();
        assert_eq!((e.next, e.rankings_node, e.state), (7, 9, State::Normal));
        assert_eq!(e.inline_key, b"1/0/https://a.example/");
        assert_eq!((e.data_addr[0], e.data_size[0]), (0xA001_0002, 40));
        assert_eq!(e.flags & CHILD_ENTRY, CHILD_ENTRY);
        let long = build(0, 0, &[b'k'; 300], (0, 0), 0);
        assert_eq!(parse(&long).unwrap().inline_key.len(), BLOCK - KEY_OFFSET);
        assert_eq!(parse(&long[..100]), Err(EntryError::Short));
    }

    #[test]
    fn negative_key_length_or_stream_size_is_an_error() {
        for off in [32, 44] {
            let mut b = build(0, 0, b"k", (0, 0), 0);
            b[off..off + 4].copy_from_slice(&i32::MIN.to_le_bytes());
            assert_eq!(parse(&b), Err(EntryError::Negative), "{off}");
        }
    }
}
