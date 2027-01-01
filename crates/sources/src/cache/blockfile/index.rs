//! Blockfile `index`: IndexHeader, then the hash table of CacheAddr at offset 368.

use crate::cache::pickle::{i32_at, i64_at, u32_at};

pub const MAGIC: u32 = 0xC103_CAC3;
const VERSIONS: [u32; 3] = [0x20000, 0x20001, 0x30000];
const TABLE_OFFSET: usize = 368;
const DEFAULT_TABLE_LEN: usize = 0x10000;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IndexError {
    #[error("index magic missing")]
    Magic,
    #[error("unknown index version {0:#x}")]
    Version(u32),
    #[error("index header truncated")]
    Truncated,
    #[error("hash table runs past the end of the index")]
    Table,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    pub version: u32,
    pub num_entries: i32,
    pub num_bytes: i64,
    /// Non-zero when the index was not closed cleanly.
    pub crash: bool,
    pub table: Vec<u32>,
}

pub fn parse(b: &[u8]) -> Result<Index, IndexError> {
    if u32_at(b, 0) != Some(MAGIC) {
        return Err(IndexError::Magic);
    }
    let version = u32_at(b, 4).ok_or(IndexError::Truncated)?;
    if !VERSIONS.contains(&version) {
        return Err(IndexError::Version(version));
    }
    let field = |off| i32_at(b, off).ok_or(IndexError::Truncated);
    let num_entries = field(8)?;
    let num_bytes = if version == 0x30000 {
        i64_at(b, 48).ok_or(IndexError::Truncated)?
    } else {
        i64::from(field(12)?)
    };
    let table_len = match usize::try_from(field(28)?).map_err(|_| IndexError::Table)? {
        0 => DEFAULT_TABLE_LEN,
        n => n,
    };
    let crash = field(32)? != 0;
    let end = table_len
        .checked_mul(4)
        .and_then(|n| n.checked_add(TABLE_OFFSET))
        .ok_or(IndexError::Table)?;
    let table = b
        .get(TABLE_OFFSET..end)
        .ok_or(IndexError::Table)?
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    Ok(Index {
        version,
        num_entries,
        num_bytes,
        crash,
        table,
    })
}

#[cfg(test)]
pub fn build(version: u32, table: &[u32]) -> Vec<u8> {
    let mut b = vec![0u8; TABLE_OFFSET];
    b[..4].copy_from_slice(&MAGIC.to_le_bytes());
    b[4..8].copy_from_slice(&version.to_le_bytes());
    b[8..12].copy_from_slice(&(table.iter().filter(|&&a| a != 0).count() as i32).to_le_bytes());
    b[28..32].copy_from_slice(&(table.len() as i32).to_le_bytes());
    for a in table {
        b.extend_from_slice(&a.to_le_bytes());
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_and_table() {
        let i = parse(&build(0x30000, &[0, 7, 0])).unwrap();
        assert_eq!(
            (i.num_entries, i.table.as_slice(), i.crash),
            (1, &[0, 7, 0][..], false)
        );
        assert_eq!(
            parse(&build(0x10000, &[])),
            Err(IndexError::Version(0x10000))
        );
        let b = build(0x20000, &[1, 2]);
        assert_eq!(parse(&b[..b.len() - 1]), Err(IndexError::Table));
        let mut m = b.clone();
        m[0] = 0;
        assert_eq!(parse(&m), Err(IndexError::Magic));
    }
}
