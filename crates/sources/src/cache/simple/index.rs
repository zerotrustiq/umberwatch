//! `index-dir/the-real-index`: a Pickle with an 8 B header (payload size, CRC32 of the payload).
//! Layout from Chromium `simple_index_file.cc`.

use std::collections::HashMap;

use chrono::{DateTime, Utc};

use crate::cache::pickle::{Pickle, PickleError, crc32, time_1601, u32_at};

pub const MAGIC: u64 = 0x656e_7465_7220_796f;
pub const VERSION: u32 = 9;
const HEADER: usize = 8;
const MAX_ENTRIES: u64 = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IndexError {
    #[error(transparent)]
    Pickle(#[from] PickleError),
    #[error("CRC mismatch")]
    Crc,
    #[error("magic missing")]
    Magic,
    #[error("unknown index version {0}")]
    Version(u32),
    #[error("entry count {0} is over the 1,000,000 limit")]
    TooMany(u64),
}

#[derive(Debug, Clone, Default)]
pub struct Index {
    pub entry_count: u64,
    pub cache_size: u64,
    /// Entry hash (the file name's 16 hex digits) to last-used time.
    pub last_used: HashMap<u64, DateTime<Utc>>,
    pub last_modified: Option<DateTime<Utc>>,
}

pub fn parse(b: &[u8]) -> Result<Index, IndexError> {
    let mut p = Pickle::new(b, HEADER)?;
    if u32_at(b, 4) != Some(crc32(p.payload())) {
        return Err(IndexError::Crc);
    }
    if p.u64()? != MAGIC {
        return Err(IndexError::Magic);
    }
    let version = p.u32()?;
    if version != VERSION {
        return Err(IndexError::Version(version));
    }
    let entry_count = p.u64()?;
    if entry_count > MAX_ENTRIES {
        return Err(IndexError::TooMany(entry_count));
    }
    let cache_size = p.u64()?;
    p.u32()?; // write reason
    // Each record is 24 B, so the map is capped by the bytes actually left, not the count read.
    let room = p.left() / 24;
    let mut last_used = HashMap::with_capacity(room.min(entry_count as usize));
    for _ in 0..entry_count {
        let hash = p.u64()?;
        let used = p.i64()?;
        p.u64()?; // packed size and in-memory bits
        if let Some(t) = time_1601(used) {
            last_used.insert(hash, t);
        }
    }
    let last_modified = time_1601(p.i64()?);
    Ok(Index {
        entry_count,
        cache_size,
        last_used,
        last_modified,
    })
}

#[cfg(test)]
pub fn build(records: &[(u64, i64)], cache_size: u64) -> Vec<u8> {
    let mut pay = MAGIC.to_le_bytes().to_vec();
    pay.extend_from_slice(&VERSION.to_le_bytes());
    pay.extend_from_slice(&(records.len() as u64).to_le_bytes());
    pay.extend_from_slice(&cache_size.to_le_bytes());
    pay.extend_from_slice(&1u32.to_le_bytes());
    for (h, t) in records {
        pay.extend_from_slice(&h.to_le_bytes());
        pay.extend_from_slice(&t.to_le_bytes());
        pay.extend_from_slice(&(4u64 << 8).to_le_bytes());
    }
    pay.extend_from_slice(&0i64.to_le_bytes());
    let mut b = (pay.len() as u32).to_le_bytes().to_vec();
    b.extend_from_slice(&crc32(&pay).to_le_bytes());
    b.extend(pay);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-09-11 00:00:00 UTC in microseconds since 1601.
    const T: i64 = 13_433_558_400_000_000;

    #[test]
    fn records_and_crc() {
        let b = build(&[(0xabc, T), (0xdef, 0)], 4096);
        let i = parse(&b).unwrap();
        assert_eq!((i.entry_count, i.cache_size), (2, 4096));
        assert_eq!(i.last_used.len(), 1);
        assert_eq!(
            i.last_used[&0xabc].to_rfc3339(),
            "2026-09-11T00:00:00+00:00"
        );
        let mut bad = b.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert_eq!(parse(&bad).unwrap_err(), IndexError::Crc);
        assert!(parse(&b[..b.len() - 4]).is_err());
    }

    /// Change payload bytes at `at` and fix the CRC, so only the changed field is wrong.
    fn patched(at: usize, bytes: &[u8]) -> Vec<u8> {
        let mut b = build(&[(0xabc, T)], 4096);
        b[HEADER + at..HEADER + at + bytes.len()].copy_from_slice(bytes);
        let crc = crc32(&b[HEADER..]);
        b[4..8].copy_from_slice(&crc.to_le_bytes());
        b
    }

    #[test]
    fn magic_version_and_entry_count_are_checked() {
        assert_eq!(parse(&patched(0, &[0; 8])).unwrap_err(), IndexError::Magic);
        assert_eq!(
            parse(&patched(8, &8u32.to_le_bytes())).unwrap_err(),
            IndexError::Version(8)
        );
        assert_eq!(
            parse(&patched(12, &(MAX_ENTRIES + 1).to_le_bytes())).unwrap_err(),
            IndexError::TooMany(MAX_ENTRIES + 1)
        );
        // A count under the limit but past the bytes left is a read error, not a large allocation.
        assert!(matches!(
            parse(&patched(12, &MAX_ENTRIES.to_le_bytes())),
            Err(IndexError::Pickle(_))
        ));
    }
}
