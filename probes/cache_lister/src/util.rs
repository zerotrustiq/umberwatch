pub fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

pub fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

pub fn i64_at(b: &[u8], off: usize) -> Option<i64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(i64::from_le_bytes(s.try_into().ok()?))
}

const SECS_1601_TO_1970: i64 = 11_644_473_600;

/// Microseconds since 1601-01-01 UTC to Unix seconds, if the date falls in 2000..2100.
pub fn win_micros_to_unix(micros: i64) -> Option<i64> {
    let secs = micros
        .checked_div(1_000_000)?
        .checked_sub(SECS_1601_TO_1970)?;
    (946_684_800..4_102_444_800).contains(&secs).then_some(secs)
}

pub fn widen(window: Option<(i64, i64)>, t: i64) -> (i64, i64) {
    window.map_or((t, t), |(lo, hi)| (lo.min(t), hi.max(t)))
}

pub fn fmt_unix(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        tod / 3600,
        tod % 3600 / 60,
        tod % 60
    )
}

/// Keeps scheme, host and path shape; blanks ID-like path segments, query values and fragments.
pub fn blank_url(url: &str) -> String {
    let (no_frag, _) = url.split_once('#').unwrap_or((url, ""));
    let (base, query) = no_frag.split_once('?').unwrap_or((no_frag, ""));
    let (scheme, rest) = base.split_once("://").unwrap_or(("", base));
    let mut parts = rest.split('/');
    let host = parts.next().unwrap_or("");
    let path: Vec<&str> = parts
        .map(|seg| if id_like(seg) { "#" } else { seg })
        .collect();
    let mut out = format!("{scheme}://{host}");
    if !path.is_empty() {
        out.push('/');
        out.push_str(&path.join("/"));
    }
    if !query.is_empty() {
        let keys: Vec<String> = query
            .split('&')
            .map(|kv| format!("{}=*", kv.split_once('=').map_or(kv, |(k, _)| k)))
            .collect();
        out.push('?');
        out.push_str(&keys.join("&"));
    }
    out
}

fn id_like(seg: &str) -> bool {
    seg.len() >= 24 || (seg.len() >= 6 && seg.chars().any(|c| c.is_ascii_digit()))
}

pub fn count(hay: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() {
        return 0;
    }
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

pub fn find_all(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    hay.windows(needle.len())
        .enumerate()
        .filter(|(_, w)| *w == needle)
        .map(|(i, _)| i)
        .collect()
}
