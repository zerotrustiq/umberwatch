//! Line reader for `main*.log`. Keeps only line times, helper start times and `appVersion` values:
//! logs can hold user data, so no other text leaves this module.

use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use chrono::NaiveDateTime;

/// e.g. `2026-12-25 10:00:00 [info] [umber-finch] worker forked`
const STAMP: &str = "%Y-%m-%d %H:%M:%S";
const STAMP_LEN: usize = 19;
const FORKED: &str = "worker forked";
const START: &str = "Starting app";
const VERSION_KEY: &str = "appVersion: '";
const MAX_VERSION: usize = 32;

/// What one log folder holds, as far as this source reads it. Times are local, with no zone.
#[derive(Debug, Default)]
pub struct LogRead {
    pub oldest: Option<NaiveDateTime>,
    pub newest: Option<NaiveDateTime>,
    /// App start times and the version each start logged.
    pub starts: Vec<(NaiveDateTime, String)>,
    /// Times the marker's module was logged as started.
    pub marker: Vec<NaiveDateTime>,
    /// Times any other helper was logged as started.
    pub other_forks: Vec<NaiveDateTime>,
    /// Lines skipped because they are not UTF-8.
    pub skipped: u64,
}

/// Add one file's lines to `into`. Reads no further than the file's length when opened.
pub fn read(path: &Path, module: &str, into: &mut LogRead) -> std::io::Result<()> {
    let file = File::open(path)?;
    let len = file.metadata()?.len();
    for line in BufReader::new(file.take(len)).split(b'\n') {
        let line = line?;
        match std::str::from_utf8(&line) {
            Ok(text) => into.line(text.trim_end_matches('\r'), module),
            Err(_) => into.skipped += 1,
        }
    }
    Ok(())
}

impl LogRead {
    fn line(&mut self, text: &str, module: &str) {
        let Some((time, message)) = split_prefix(text) else {
            return;
        };
        self.oldest = Some(self.oldest.map_or(time, |o| o.min(time)));
        self.newest = Some(self.newest.map_or(time, |n| n.max(time)));
        if let Some(tag) = forked_module(message) {
            if tag == module {
                self.marker.push(time);
            } else {
                self.other_forks.push(time);
            }
        } else if let Some(version) = start_version(message) {
            self.starts.push((time, version));
        }
    }
}

/// `YYYY-MM-DD HH:MM:SS [level] message`: the time and the message. None for continuation lines.
fn split_prefix(text: &str) -> Option<(NaiveDateTime, &str)> {
    let time = NaiveDateTime::parse_from_str(text.get(..STAMP_LEN)?, STAMP).ok()?;
    let (_level, message) = text.get(STAMP_LEN..)?.strip_prefix(" [")?.split_once(']')?;
    Some((time, message.trim_start()))
}

/// The module of a `[<module>] worker forked` message.
fn forked_module(message: &str) -> Option<&str> {
    let (tag, rest) = message.strip_prefix('[')?.split_once(']')?;
    let named = !tag.is_empty()
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let after = rest.strip_prefix(' ')?.strip_prefix(FORKED)?;
    (named && (after.is_empty() || after.starts_with(char::is_whitespace))).then_some(tag)
}

/// The version of a `Starting app { appVersion: 'x.y.z', ... }` message: digits and dots only.
fn start_version(message: &str) -> Option<String> {
    let (_, after) = message.strip_prefix(START)?.split_once(VERSION_KEY)?;
    let (version, _) = after.split_once('\'')?;
    let valid = !version.is_empty()
        && version.len() <= MAX_VERSION
        && version.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    valid.then(|| version.to_owned())
}
