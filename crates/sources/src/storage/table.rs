//! leveldb sorted table (`.ldb`, `.sst`) reader: footer, index block, data blocks (plain or Snappy).
//! Untrusted input: lengths are checked against the bytes present, and a Snappy block's stated size is
//! capped by its compressed size before anything is allocated.
//! Format: https://github.com/google/leveldb/blob/main/doc/table_format.md

use std::borrow::Cow;

use super::leveldb::{Cursor, Entry, LevelDbError, masked_crc};

/// `0xdb4775248b80fb57`, little-endian, in the last 8 bytes.
const MAGIC: [u8; 8] = 0xdb47_7524_8b80_fb57_u64.to_le_bytes();
const FOOTER: usize = 48;
/// Snappy's largest expansion is a 3-byte copy producing 64 bytes (about 21.3 times).
const SNAPPY_MAX_RATIO: usize = 22;

/// Every entry in a table, in key order.
pub fn read_table(data: &[u8], visit: &mut dyn FnMut(Entry<'_>)) -> Result<(), LevelDbError> {
    let footer = data
        .last_chunk::<FOOTER>()
        .ok_or(LevelDbError::Malformed("table footer"))?;
    let (handles, magic) = footer
        .split_last_chunk::<8>()
        .ok_or(LevelDbError::Malformed("table footer"))?;
    if *magic != MAGIC {
        return Err(LevelDbError::BadMagic);
    }
    let mut c = Cursor::new(handles);
    handle(&mut c)?; // metaindex block: filters only, not needed
    let index = block(data, handle(&mut c)?)?;
    entries(&index, &mut |_, value| {
        let data_block = block(data, handle(&mut Cursor::new(value))?)?;
        entries(&data_block, &mut |internal_key, value| {
            let (key, trailer) = internal_key
                .split_last_chunk::<8>()
                .ok_or(LevelDbError::Malformed("internal key"))?;
            let tag = u64::from_le_bytes(*trailer);
            let put = match tag & 0xff {
                1 => true,
                0 => false,
                _ => return Err(LevelDbError::Malformed("internal key type")),
            };
            visit(Entry {
                sequence: tag >> 8,
                put,
                key,
                value,
            });
            Ok(())
        })
    })
}

/// A block handle: offset and size, both varints.
fn handle(c: &mut Cursor<'_>) -> Result<(usize, usize), LevelDbError> {
    Ok((c.varint_len("block handle")?, c.varint_len("block handle")?))
}

/// A block's contents after its trailer (type byte, masked CRC of contents and type) is checked.
fn block(data: &[u8], (offset, size): (usize, usize)) -> Result<Cow<'_, [u8]>, LevelDbError> {
    let mut c = Cursor::new(data);
    c.take(offset, "block offset")?;
    let contents = c.take(size, "block")?;
    let [kind, c0, c1, c2, c3] = *c
        .take(5, "block trailer")?
        .first_chunk::<5>()
        .ok_or(LevelDbError::Malformed("block trailer"))?;
    if masked_crc(&[contents, &[kind]]) != u32::from_le_bytes([c0, c1, c2, c3]) {
        return Err(LevelDbError::Checksum);
    }
    match kind {
        0 => Ok(Cow::Borrowed(contents)),
        1 => unsnappy(contents).map(Cow::Owned),
        other => Err(LevelDbError::Compression(other)),
    }
}

fn unsnappy(input: &[u8]) -> Result<Vec<u8>, LevelDbError> {
    let bad = |_| LevelDbError::Malformed("snappy block");
    let len = snap::raw::decompress_len(input).map_err(bad)?;
    if len > input.len().saturating_mul(SNAPPY_MAX_RATIO) {
        return Err(LevelDbError::Malformed("snappy block size"));
    }
    let mut out = vec![0u8; len];
    let written = snap::raw::Decoder::new()
        .decompress(input, &mut out)
        .map_err(bad)?;
    out.truncate(written);
    Ok(out)
}

/// Called with each key and value in a block.
type Visit<'f> = dyn FnMut(&[u8], &[u8]) -> Result<(), LevelDbError> + 'f;

/// Each key and value in a block. Keys share a prefix with the previous key; the restart array at the
/// end is skipped, since every entry is read in order.
fn entries(block: &[u8], f: &mut Visit<'_>) -> Result<(), LevelDbError> {
    let (body, count) = block
        .split_last_chunk::<4>()
        .ok_or(LevelDbError::Malformed("block restarts"))?;
    let restarts = usize::try_from(u32::from_le_bytes(*count))
        .ok()
        .and_then(|n| n.checked_mul(4))
        .ok_or(LevelDbError::Malformed("block restarts"))?;
    let end = body
        .len()
        .checked_sub(restarts)
        .ok_or(LevelDbError::Malformed("block restarts"))?;
    let mut c = Cursor::new(body.get(..end).unwrap_or_default());
    let mut key: Vec<u8> = Vec::new();
    while !c.is_empty() {
        let shared = c.varint_len("block entry")?;
        let unshared = c.varint_len("block entry")?;
        let value_len = c.varint_len("block entry")?;
        if shared > key.len() {
            return Err(LevelDbError::Malformed("block entry key"));
        }
        key.truncate(shared);
        key.extend_from_slice(c.take(unshared, "block entry key")?);
        f(&key, c.take(value_len, "block entry value")?)?;
    }
    Ok(())
}
