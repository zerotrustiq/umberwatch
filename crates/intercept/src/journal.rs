//! Each captured request, appended to `raw/` as one wire line once it completes, so a killed run
//! still leaves its capture. The reports are built from this file at the end.

use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use core_lib::{AppId, Platform};

use crate::InterceptError;
use crate::state::Seen;
use crate::wire;

/// File name in the owner-only `raw/` folder.
pub const FILE: &str = "requests.jsonl";
const BAD_LINES: &str =
    "lines of the raw capture file that could not be read (a run ended while writing one)";

/// A new owner-only file; it fails if one is already there.
pub fn create(platform: &dyn Platform, path: &Path) -> Result<File, InterceptError> {
    Ok(platform.create_private_file(path)?)
}

/// Replace `seen`'s observations with the file's, in the order they completed, each pointing at
/// its entry in the raw HAR `har`. When the file cannot be read, the ones in memory stay, with a note.
pub fn load(path: &Path, app: &AppId, har: &Path, seen: &mut Seen) {
    let mut read = Seen::default();
    let mut bad = 0;
    let result = File::open(path).and_then(|f| {
        let mut reader = BufReader::new(f);
        loop {
            let mut buf = Vec::new();
            let n = reader
                .by_ref()
                .take(wire::MAX_LINE as u64 + 1)
                .read_until(b'\n', &mut buf)?;
            if n == 0 {
                return Ok(());
            }
            if !wire::decode(
                String::from_utf8_lossy(&buf).trim_end(),
                app,
                har,
                &mut read,
            ) {
                bad += 1;
            }
        }
    });
    match result {
        Ok(()) => seen.observations = read.observations,
        Err(e) => {
            seen.notes.insert(
                format!(
                    "the raw capture file {} could not be read ({e}); the requests held in memory were used",
                    path.display()
                ),
                1,
            );
        }
    }
    if bad > 0 {
        seen.notes.insert(BAD_LINES.to_owned(), bad);
    }
}
