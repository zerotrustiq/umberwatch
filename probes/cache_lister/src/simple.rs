use crate::util::{blank_url, fmt_unix, i64_at, u32_at, u64_at, win_micros_to_unix};

const ENTRY_MAGIC: u64 = 0xfcfb_6d1b_a772_5c30;
const EOF_MAGIC: u64 = 0xf4fa_6f45_970d_41d8;
const INDEX_MAGIC: u64 = 0x656e_7465_7220_796f;
const FLAG_KEY_SHA256: u32 = 2;

pub struct Entry {
    pub version: u32,
    pub layout: usize,
    pub key: String,
    pub stream0_len: usize,
    pub stream1_len: usize,
    /// (request, response) Unix seconds and the pickle offset they were read at.
    pub times: Option<(i64, i64, usize)>,
}

pub fn parse_entry(b: &[u8]) -> Result<Entry, String> {
    if u64_at(b, 0) != Some(ENTRY_MAGIC) {
        return Err("start magic missing".into());
    }
    let version = u32_at(b, 8).ok_or("header truncated")?;
    let key_len = usize::try_from(u32_at(b, 12).ok_or("header truncated")?)
        .map_err(|_| "key length too large")?;
    [24, 20]
        .into_iter()
        .find_map(|layout| try_layout(b, layout, version, key_len))
        .ok_or_else(|| "magics do not line up in the 24 B or 20 B layout".into())
}

/// Reads from the end: EOF0, optional key SHA-256, stream 0, EOF1, then stream 1 back to the key.
/// EOF1's stream_size is 0 in real files (Sift evidence), so stream 1 size comes from positions.
fn try_layout(b: &[u8], layout: usize, version: u32, key_len: usize) -> Option<Entry> {
    let eof0 = b.len().checked_sub(layout)?;
    if u64_at(b, eof0)? != EOF_MAGIC {
        return None;
    }
    let flags = u32_at(b, eof0 + 8)?;
    let s0 = usize::try_from(u32_at(b, eof0 + 16)?).ok()?;
    let sha = if flags & FLAG_KEY_SHA256 != 0 { 32 } else { 0 };
    let s0_start = eof0.checked_sub(sha)?.checked_sub(s0)?;
    let eof1 = s0_start.checked_sub(layout)?;
    if u64_at(b, eof1)? != EOF_MAGIC {
        return None;
    }
    let key_end = layout.checked_add(key_len)?;
    let s1 = eof1.checked_sub(key_end)?;
    let key = String::from_utf8_lossy(b.get(layout..key_end)?).into_owned();
    let stream0 = b.get(s0_start..s0_start.checked_add(s0)?)?;
    Some(Entry {
        version,
        layout,
        key,
        stream0_len: s0,
        stream1_len: s1,
        times: stream0_times(stream0),
    })
}

/// HttpResponseInfo pickle: u32 payload size, i32 flags, [i32 extra flags], i64 request, i64 response.
/// Both offsets are tried; the first giving two dates in 2000..2100 wins and is reported.
fn stream0_times(pickle: &[u8]) -> Option<(i64, i64, usize)> {
    [8usize, 12].into_iter().find_map(|off| {
        let req = win_micros_to_unix(i64_at(pickle, off)?)?;
        let resp = win_micros_to_unix(i64_at(pickle, off + 8)?)?;
        Some((req, resp, off))
    })
}

/// Key is `<n>/<upload id or 0>/[_dk_<top-site> <frame-site> ]<url>`.
pub fn describe_key(key: &str) -> String {
    let mut fields = key.splitn(3, '/');
    let (Some(first), Some(second), Some(rest)) = (fields.next(), fields.next(), fields.next())
    else {
        return "key: unrecognised".into();
    };
    let kind = if second == "0" { "" } else { " stored-post" };
    let url = rest.rsplit(' ').next().unwrap_or(rest);
    let dk = if rest.starts_with("_dk_") {
        " double-keyed"
    } else {
        ""
    };
    format!(
        "prefix={first}/{}{kind}{dk} url={}",
        if second == "0" { "0" } else { "*" },
        blank_url(url)
    )
}

pub struct Index {
    pub version: u32,
    pub entry_count: u64,
    pub cache_size: u64,
    pub window: Option<(i64, i64)>,
    pub records_read: usize,
}

const INDEX_RECORD: usize = 24;

/// the-real-index: pickle header, then magic u64, version u32, entry_count u64, cache_size u64,
/// reason u32 (version 7+), then records of hash u64, last_used i64, packed size u64.
pub fn parse_index(b: &[u8]) -> Result<Index, String> {
    let start = (0..64)
        .find(|&o| u64_at(b, o) == Some(INDEX_MAGIC))
        .ok_or("index magic not found in first 64 bytes")?;
    let version = u32_at(b, start + 8).ok_or("index truncated")?;
    let entry_count = u64_at(b, start + 12).ok_or("index truncated")?;
    let cache_size = u64_at(b, start + 20).ok_or("index truncated")?;
    let records = start + if version >= 7 { 32 } else { 28 };
    let room = b.len().saturating_sub(records) / INDEX_RECORD;
    let n = usize::try_from(entry_count).unwrap_or(usize::MAX).min(room);
    let mut window: Option<(i64, i64)> = None;
    for i in 0..n {
        let Some(t) = i64_at(b, records + i * INDEX_RECORD + 8).and_then(win_micros_to_unix) else {
            continue;
        };
        window = Some(crate::util::widen(window, t));
    }
    Ok(Index {
        version,
        entry_count,
        cache_size,
        window,
        records_read: n,
    })
}

pub fn fmt_window(w: Option<(i64, i64)>) -> String {
    w.map_or_else(
        || "none".into(),
        |(lo, hi)| format!("{} .. {}", fmt_unix(lo), fmt_unix(hi)),
    )
}
