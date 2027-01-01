//! Bounded little-endian reads, the Chromium Pickle reader, CRC32 and 1601-based times, shared by
//! the Simple index, the HttpResponseInfo decoder and the blockfile reader.

use chrono::{DateTime, Utc};

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum PickleError {
    #[error("truncated: {need} bytes needed at payload offset {at}, {left} left")]
    Truncated { at: usize, need: usize, left: usize },
    #[error("payload size {0} is larger than the bytes present")]
    Size(u32),
    #[error("negative length or count {0}")]
    Negative(i32),
}

fn array<const N: usize>(b: &[u8], off: usize) -> Option<[u8; N]> {
    b.get(off..off.checked_add(N)?)?.try_into().ok()
}

pub fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    array(b, off).map(u16::from_le_bytes)
}

pub fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    array(b, off).map(u32::from_le_bytes)
}

pub fn i32_at(b: &[u8], off: usize) -> Option<i32> {
    array(b, off).map(i32::from_le_bytes)
}

pub fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    array(b, off).map(u64::from_le_bytes)
}

pub fn i64_at(b: &[u8], off: usize) -> Option<i64> {
    array(b, off).map(i64::from_le_bytes)
}

/// Microseconds from 1601-01-01 to 1970-01-01.
const EPOCH_1601: i64 = 11_644_473_600_000_000;

/// Chromium `base::Time` (microseconds since 1601, UTC). Zero means "not set".
pub fn time_1601(micros: i64) -> Option<DateTime<Utc>> {
    if micros <= 0 {
        return None;
    }
    DateTime::from_timestamp_micros(micros.checked_sub(EPOCH_1601)?)
}

/// CRC-32 (IEEE, as zlib computes it), bit by bit: index files are small.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Reads a Pickle payload: every field starts on a 4-byte boundary, 64-bit values included.
#[derive(Debug, Clone)]
pub struct Pickle<'a> {
    payload: &'a [u8],
    pos: usize,
    header: usize,
}

impl<'a> Pickle<'a> {
    /// `header` is the header size in bytes (4 for HttpResponseInfo, 8 for the Simple index). The
    /// first u32 of the header is the payload size; the payload must fit in the bytes given.
    pub fn new(bytes: &'a [u8], header: usize) -> Result<Self, PickleError> {
        let size = u32_at(bytes, 0).ok_or(PickleError::Truncated {
            at: 0,
            need: 4,
            left: bytes.len(),
        })?;
        let len = usize::try_from(size).map_err(|_| PickleError::Size(size))?;
        let payload = header
            .checked_add(len)
            .and_then(|end| bytes.get(header..end))
            .ok_or(PickleError::Size(size))?;
        Ok(Self {
            payload,
            pos: 0,
            header,
        })
    }

    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// Offset of the next field from the start of the pickle, header included.
    pub fn offset(&self) -> usize {
        self.header.saturating_add(self.pos)
    }

    pub fn left(&self) -> usize {
        self.payload.len().saturating_sub(self.pos)
    }

    /// `n` bytes, then the cursor moves to the next 4-byte boundary.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], PickleError> {
        let err = PickleError::Truncated {
            at: self.pos,
            need: n,
            left: self.left(),
        };
        let end = self.pos.checked_add(n).ok_or_else(|| err.clone())?;
        let out = self.payload.get(self.pos..end).ok_or(err)?;
        self.pos = end.checked_next_multiple_of(4).unwrap_or(usize::MAX);
        Ok(out)
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], PickleError> {
        let at = self.pos;
        let left = self.left();
        self.bytes(N)?
            .try_into()
            .map_err(|_| PickleError::Truncated { at, need: N, left })
    }

    pub fn i32(&mut self) -> Result<i32, PickleError> {
        self.fixed().map(i32::from_le_bytes)
    }

    pub fn u32(&mut self) -> Result<u32, PickleError> {
        self.fixed().map(u32::from_le_bytes)
    }

    /// Chromium writes a u16 into a 4-byte slot.
    pub fn u16(&mut self) -> Result<u16, PickleError> {
        self.u32().map(|v| (v & 0xFFFF) as u16)
    }

    pub fn i64(&mut self) -> Result<i64, PickleError> {
        self.fixed().map(i64::from_le_bytes)
    }

    pub fn u64(&mut self) -> Result<u64, PickleError> {
        self.fixed().map(u64::from_le_bytes)
    }

    /// A non-negative i32 count or length.
    pub fn count(&mut self) -> Result<usize, PickleError> {
        let n = self.i32()?;
        usize::try_from(n).map_err(|_| PickleError::Negative(n))
    }

    /// An i32 length, then that many bytes (Chromium `WriteString` and `WriteData`).
    pub fn string(&mut self) -> Result<&'a [u8], PickleError> {
        let n = self.count()?;
        self.bytes(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_zlib() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn aligned_reads_and_truncation() {
        // payload: i32 1, string "abc" (padded to 4), i64 7
        let mut b = vec![20, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, b'a', b'b', b'c', 0];
        b.extend_from_slice(&7i64.to_le_bytes());
        let mut p = Pickle::new(&b, 4).unwrap();
        assert_eq!(p.i32().unwrap(), 1);
        assert_eq!(p.string().unwrap(), b"abc");
        assert_eq!(p.i64().unwrap(), 7);
        assert!(p.i32().is_err());
        assert!(Pickle::new(&b[..10], 4).is_err());
    }
}
