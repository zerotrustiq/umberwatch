//! `data_N` block files (8192 B BlockFileHeader) and `f_xxxxxx` external files, read on demand.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use super::addr::{AddrError, BLOCK_HEADER, block_size, span};
use crate::cache::pickle::u32_at;

pub const MAGIC: u32 = 0xC104_CAC3;
pub const VERSION: u32 = 0x20000;

#[derive(Debug, thiserror::Error)]
pub enum BlockError {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Addr(#[from] AddrError),
    #[error("block file magic missing")]
    Magic,
    #[error("unknown block file version {0:#x}")]
    Version(u32),
    #[error("block file entry size {0} does not match data_{1}")]
    EntrySize(u32, u32),
    #[error("stream is shorter than its stored size")]
    Short,
}

#[derive(Debug)]
pub struct BlockFile {
    file: File,
    len: u64,
    entry_size: u32,
    max_entries: u32,
}

impl BlockFile {
    /// Open a `data_N` file and check its header against the block type `kind` expected in it.
    pub fn open(path: &Path, number: u32, kind: u32) -> Result<Self, BlockError> {
        let mut file = File::open(path)?;
        let len = file.metadata()?.len();
        let mut head = [0u8; 24];
        file.read_exact(&mut head)?;
        if u32_at(&head, 0) != Some(MAGIC) {
            return Err(BlockError::Magic);
        }
        let version = u32_at(&head, 4).unwrap_or_default();
        if version != VERSION {
            return Err(BlockError::Version(version));
        }
        let entry_size = u32_at(&head, 12).unwrap_or_default();
        if block_size(kind) != Some(entry_size) {
            return Err(BlockError::EntrySize(entry_size, number));
        }
        if len < BLOCK_HEADER {
            return Err(BlockError::Addr(AddrError::PastEnd));
        }
        Ok(Self {
            file,
            len,
            entry_size,
            max_entries: u32_at(&head, 20).unwrap_or_default(),
        })
    }

    /// All blocks of a block address, and their byte offset in the file.
    pub fn read(&mut self, raw: u32) -> Result<(u64, Vec<u8>), BlockError> {
        let (offset, len) = span(raw, self.entry_size, self.max_entries, self.len)?;
        let mut buf = vec![0u8; usize::try_from(len).map_err(|_| AddrError::PastEnd)?];
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(&mut buf)?;
        Ok((offset, buf))
    }
}

/// Exactly `size` bytes of an `f_` file: a file shorter than `size` is an error, never a short read.
pub fn read_external(path: &Path, size: u64) -> Result<Vec<u8>, BlockError> {
    let file = File::open(path)?;
    if file.metadata()?.len() < size {
        return Err(BlockError::Short);
    }
    let mut buf = Vec::new();
    file.take(size).read_to_end(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
pub fn build(entry_size: u32, max_entries: u32, blocks: &[&[u8]]) -> Vec<u8> {
    let mut b = vec![0u8; BLOCK_HEADER as usize];
    b[..4].copy_from_slice(&MAGIC.to_le_bytes());
    b[4..8].copy_from_slice(&VERSION.to_le_bytes());
    b[12..16].copy_from_slice(&entry_size.to_le_bytes());
    b[20..24].copy_from_slice(&max_entries.to_le_bytes());
    for blk in blocks {
        let mut one = blk.to_vec();
        one.resize(entry_size as usize, 0);
        b.extend(one);
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_gates() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("data_1");
        std::fs::write(&p, build(256, 4, &[b"first"])).unwrap();
        let mut f = BlockFile::open(&p, 1, 2).unwrap();
        let (off, blk) = f.read(0xA001_0000).unwrap();
        assert_eq!((off, &blk[..5]), (8192, &b"first"[..]));
        assert!(matches!(
            BlockFile::open(&p, 1, 3),
            Err(BlockError::EntrySize(256, 1))
        ));
        // start block 1 is inside max_entries but past the end of the file
        assert!(matches!(
            f.read(0xA001_0001),
            Err(BlockError::Addr(AddrError::PastEnd))
        ));
        let mut bad = build(256, 4, &[]);
        bad[0] = 0;
        std::fs::write(&p, &bad).unwrap();
        assert!(matches!(BlockFile::open(&p, 1, 2), Err(BlockError::Magic)));
        bad = build(256, 4, &[]);
        bad[4] = 1;
        std::fs::write(&p, &bad).unwrap();
        assert!(matches!(
            BlockFile::open(&p, 1, 2),
            Err(BlockError::Version(_))
        ));
    }
}
