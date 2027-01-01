//! leveldb `.log` (write-ahead) reader and the byte helpers `.ldb` tables share. Every file is untrusted:
//! no indexing, every length is checked against the bytes present, nothing is sized from a length field.
//! Format: https://github.com/google/leveldb/blob/main/doc/log_format.md

/// Log files are split into blocks of this size; a record never crosses a block end.
const BLOCK: usize = 32 * 1024;
/// checksum (4), length (2), type (1).
const HEADER: usize = 7;
/// CRC-32C (Castagnoli), reflected.
const CRC32C_POLY: u32 = 0x82F6_3B78;
const CRC_MASK_DELTA: u32 = 0xa282_ead8;

#[derive(Debug, thiserror::Error)]
pub enum LevelDbError {
    #[error("not a leveldb table (magic number missing)")]
    BadMagic,
    #[error("malformed {0}")]
    Malformed(&'static str),
    #[error("block compression type {0} is not supported")]
    Compression(u8),
    #[error("block checksum does not match")]
    Checksum,
}

/// One write (`put`) or deletion of a key, with its sequence number.
#[derive(Debug, Clone, Copy)]
pub struct Entry<'a> {
    pub sequence: u64,
    pub put: bool,
    pub key: &'a [u8],
    pub value: &'a [u8],
}

/// Forward-only reader over untrusted bytes.
pub(super) struct Cursor<'a> {
    data: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub(super) fn take(&mut self, n: usize, what: &'static str) -> Result<&'a [u8], LevelDbError> {
        let (head, rest) = self
            .data
            .split_at_checked(n)
            .ok_or(LevelDbError::Malformed(what))?;
        self.data = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self, what: &'static str) -> Result<[u8; N], LevelDbError> {
        let (head, rest) = self
            .data
            .split_first_chunk::<N>()
            .ok_or(LevelDbError::Malformed(what))?;
        self.data = rest;
        Ok(*head)
    }

    fn varint(&mut self, what: &'static str) -> Result<u64, LevelDbError> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let [b] = self.array::<1>(what)?;
            value |= u64::from(b & 0x7f) << shift;
            if b < 0x80 {
                return Ok(value);
            }
        }
        Err(LevelDbError::Malformed(what))
    }

    pub(super) fn varint_len(&mut self, what: &'static str) -> Result<usize, LevelDbError> {
        usize::try_from(self.varint(what)?).map_err(|_| LevelDbError::Malformed(what))
    }

    /// A varint length followed by that many bytes.
    fn prefixed(&mut self, what: &'static str) -> Result<&'a [u8], LevelDbError> {
        let n = self.varint_len(what)?;
        self.take(n, what)
    }
}

/// leveldb's masked CRC-32C over the chunks in order, as stored in log record headers and block trailers.
pub fn masked_crc(chunks: &[&[u8]]) -> u32 {
    let mut crc = !0u32;
    for byte in chunks.iter().flat_map(|c| c.iter()) {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let low = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32C_POLY & low);
        }
    }
    (!crc).rotate_right(15).wrapping_add(CRC_MASK_DELTA)
}

/// Every entry in a `.log` file, in order. Returns how many records were skipped as damaged (bad
/// checksum, bad length, unknown type or a malformed batch); a torn last record ends the read.
pub fn read_log(data: &[u8], visit: &mut dyn FnMut(Entry<'_>)) -> u32 {
    let mut damaged = 0u32;
    let mut pos = 0usize;
    let mut batch: Vec<u8> = Vec::new();
    let mut in_batch = false;
    while pos < data.len() {
        let block_left = BLOCK - pos % BLOCK;
        let skip_block = pos.saturating_add(block_left);
        let Some(header) = data
            .get(pos..)
            .and_then(|rest| rest.first_chunk::<HEADER>())
        else {
            break;
        };
        if block_left < HEADER {
            pos = skip_block;
            continue;
        }
        let [c0, c1, c2, c3, l0, l1, kind] = *header;
        let crc = u32::from_le_bytes([c0, c1, c2, c3]);
        let len = usize::from(u16::from_le_bytes([l0, l1]));
        if kind == 0 && len == 0 {
            // Zero fill from preallocation: nothing more in this block.
            pos = skip_block;
            continue;
        }
        let start = pos + HEADER;
        if len > block_left - HEADER {
            damaged += 1;
            in_batch = false;
            pos = skip_block;
            continue;
        }
        let Some(payload) = data.get(start..start + len) else {
            break;
        };
        if masked_crc(&[&[kind], payload]) != crc {
            damaged += 1;
            in_batch = false;
            pos = skip_block;
            continue;
        }
        pos = start + len;
        match kind {
            1 => {
                in_batch = false;
                damaged += u32::from(write_batch(payload, visit).is_err());
            }
            2 => {
                batch.clear();
                batch.extend_from_slice(payload);
                in_batch = true;
            }
            3 if in_batch => batch.extend_from_slice(payload),
            4 if in_batch => {
                batch.extend_from_slice(payload);
                in_batch = false;
                damaged += u32::from(write_batch(&batch, visit).is_err());
            }
            _ => damaged += 1,
        }
    }
    damaged
}

/// sequence (8), count (4), then per entry: tag (1 put, 0 delete), key, and for a put the value.
fn write_batch(data: &[u8], visit: &mut dyn FnMut(Entry<'_>)) -> Result<(), LevelDbError> {
    let mut c = Cursor::new(data);
    let first = u64::from_le_bytes(c.array::<8>("write batch")?);
    let count = u32::from_le_bytes(c.array::<4>("write batch")?);
    for n in 0..count {
        let sequence = first
            .checked_add(u64::from(n))
            .ok_or(LevelDbError::Malformed("write batch sequence"))?;
        let [tag] = c.array::<1>("write batch")?;
        let key = c.prefixed("write batch key")?;
        let (put, value) = match tag {
            1 => (true, c.prefixed("write batch value")?),
            0 => (false, &[][..]),
            _ => return Err(LevelDbError::Malformed("write batch tag")),
        };
        visit(Entry {
            sequence,
            put,
            key,
            value,
        });
    }
    Ok(())
}
