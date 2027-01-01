//! CacheAddr (Chromium `addr.h`): where an entry, key or stream lives.

/// Block files start with an 8192 B header.
pub const BLOCK_HEADER: u64 = 8192;

const INITIALIZED: u32 = 0x8000_0000;
const TYPE_MASK: u32 = 0x7000_0000;
const RESERVED: u32 = 0x0C00_0000;
const BLOCKS_MASK: u32 = 0x0300_0000;
const FILE_MASK: u32 = 0x00FF_0000;
const START_MASK: u32 = 0x0000_FFFF;
const EXTERNAL_MASK: u32 = 0x0FFF_FFFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AddrError {
    #[error("address not initialized")]
    NotInitialized,
    #[error("reserved bits set in a block address")]
    Reserved,
    #[error("file type {0} is not used by the HTTP cache")]
    Type(u32),
    #[error("block address past the end of its file")]
    PastEnd,
    #[error("block file entry size {0} does not match the address type")]
    EntrySize(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Addr {
    /// A whole `f_xxxxxx` file.
    External { file: u32 },
    /// `blocks` consecutive blocks of `data_<file>` from block `start`.
    Block {
        kind: u32,
        blocks: u32,
        file: u32,
        start: u32,
    },
}

pub fn initialized(v: u32) -> bool {
    v & INITIALIZED != 0
}

/// Block size for types 1 to 4 (RANKINGS 36, BLOCK_256, BLOCK_1K, BLOCK_4K).
pub fn block_size(kind: u32) -> Option<u32> {
    match kind {
        1 => Some(36),
        2 => Some(256),
        3 => Some(1024),
        4 => Some(4096),
        _ => None,
    }
}

impl Addr {
    pub fn decode(v: u32) -> Result<Self, AddrError> {
        if !initialized(v) {
            return Err(AddrError::NotInitialized);
        }
        let kind = (v & TYPE_MASK) >> 28;
        if kind == 0 {
            return Ok(Self::External {
                file: v & EXTERNAL_MASK,
            });
        }
        if block_size(kind).is_none() {
            return Err(AddrError::Type(kind));
        }
        if v & RESERVED != 0 {
            return Err(AddrError::Reserved);
        }
        Ok(Self::Block {
            kind,
            blocks: ((v & BLOCKS_MASK) >> 24) + 1,
            file: (v & FILE_MASK) >> 16,
            start: v & START_MASK,
        })
    }

    pub fn file_name(&self) -> String {
        match self {
            Self::External { file } => format!("f_{file:06x}"),
            Self::Block { file, .. } => format!("data_{file}"),
        }
    }
}

/// Byte offset and length of a block address in a block file with this header, checked against
/// `max_entries` and the file length. The public entry point for the address fuzz target.
pub fn span(
    v: u32,
    entry_size: u32,
    max_entries: u32,
    file_len: u64,
) -> Result<(u64, u64), AddrError> {
    let Addr::Block {
        kind,
        blocks,
        start,
        ..
    } = Addr::decode(v)?
    else {
        return Err(AddrError::Type(0));
    };
    let size = block_size(kind).ok_or(AddrError::Type(kind))?;
    if size != entry_size {
        return Err(AddrError::EntrySize(entry_size));
    }
    if start.saturating_add(blocks) > max_entries {
        return Err(AddrError::PastEnd);
    }
    let offset = BLOCK_HEADER + u64::from(start) * u64::from(size);
    let len = u64::from(blocks) * u64::from(size);
    if offset.saturating_add(len) > file_len {
        return Err(AddrError::PastEnd);
    }
    Ok((offset, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_block_and_external() {
        // initialized, type 2, 2 blocks, data_1, block 5
        let v = 0x8000_0000 | (2 << 28) | (1 << 24) | (1 << 16) | 5;
        assert_eq!(
            Addr::decode(v),
            Ok(Addr::Block {
                kind: 2,
                blocks: 2,
                file: 1,
                start: 5
            })
        );
        assert_eq!(span(v, 256, 100, 1 << 20), Ok((8192 + 5 * 256, 512)));
        let ext = Addr::decode(0x8000_0000 | 0x2a).unwrap();
        assert_eq!(ext.file_name(), "f_00002a");
    }

    #[test]
    fn rejects_bad_addresses() {
        let v = 0x8000_0000 | (2 << 28) | 5;
        assert_eq!(Addr::decode(5), Err(AddrError::NotInitialized));
        assert_eq!(Addr::decode(v | RESERVED), Err(AddrError::Reserved));
        assert_eq!(
            Addr::decode(0x8000_0000 | (5 << 28)),
            Err(AddrError::Type(5))
        );
        assert_eq!(span(v, 1024, 100, 1 << 20), Err(AddrError::EntrySize(1024)));
        assert_eq!(span(v, 256, 5, 1 << 20), Err(AddrError::PastEnd));
        assert_eq!(span(v, 256, 100, 8192 + 5 * 256), Err(AddrError::PastEnd));
    }
}
