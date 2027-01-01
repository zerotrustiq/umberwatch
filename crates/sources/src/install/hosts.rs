//! Hosts in the app's packed code: every `https://<host>` in the asar bytes. The bytes are read as a
//! stream, one byte at a time, so a host split across two read steps is still found.
//! Same rule as claude-check's `https://((?:[a-z0-9-]+\.)+[a-z]{2,})(?![a-z0-9.-])`: the host is the
//! whole run of `[a-z0-9.-]` after the prefix, with at least two labels and a last label of letters only.

use std::collections::BTreeSet;
use std::io::Read;

const PREFIX: &[u8] = b"https://";
/// Longest DNS name. A longer run is not a host and is skipped.
const HOST_MAX: usize = 253;
/// Hosts kept per scan. Past this the list is cut and not compared.
pub const MAX_HOSTS: usize = 10_000;

#[derive(Debug, Default)]
pub struct Hosts {
    found: BTreeSet<String>,
    /// Bytes of `PREFIX` matched so far.
    matched: usize,
    /// Inside a run after the prefix.
    in_host: bool,
    run: Vec<u8>,
    too_long: bool,
    /// More than `MAX_HOSTS` hosts were found.
    pub cut: bool,
    /// An archive or folder was not read.
    pub skipped: bool,
}

fn host_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-'
}

/// At least two labels, none empty, the last one two or more letters.
fn is_host(run: &[u8]) -> bool {
    let mut labels = run.split(|b| *b == b'.');
    let Some(last) = labels.next_back() else {
        return false;
    };
    let mut before = 0;
    for label in labels {
        if label.is_empty() {
            return false;
        }
        before += 1;
    }
    before > 0 && last.len() >= 2 && last.iter().all(u8::is_ascii_lowercase)
}

impl Hosts {
    pub fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.byte(b);
        }
    }

    fn byte(&mut self, b: u8) {
        if self.in_host {
            if host_byte(b) {
                if self.run.len() < HOST_MAX {
                    self.run.push(b);
                } else {
                    self.too_long = true;
                }
            } else {
                self.end_run();
            }
        }
        // The prefix is tracked on every byte, so `https://` inside a rejected run still starts a host.
        self.matched = if PREFIX.get(self.matched) == Some(&b) {
            self.matched + 1
        } else {
            usize::from(b == b'h')
        };
        if self.matched == PREFIX.len() {
            self.matched = 0;
            self.in_host = true;
        }
    }

    fn end_run(&mut self) {
        self.in_host = false;
        if !self.too_long && is_host(&self.run) {
            // The run holds only ASCII bytes.
            let host = String::from_utf8_lossy(&self.run);
            if self.found.len() < MAX_HOSTS {
                self.found.insert(host.into_owned());
            } else if !self.found.contains(host.as_ref()) {
                self.cut = true;
            }
        }
        self.run.clear();
        self.too_long = false;
    }

    /// End of one archive: a run that reaches the end is a host, and no prefix carries to the next archive.
    pub fn finish(&mut self) {
        if self.in_host {
            self.end_run();
        }
        self.matched = 0;
    }

    /// The sorted hosts, or None when the list is not complete.
    pub fn into_list(self) -> Option<Vec<String>> {
        (!self.cut && !self.skipped).then(|| self.found.into_iter().collect())
    }
}

/// Passes every byte read through to `hosts`.
pub struct Tap<'a, R> {
    pub inner: R,
    pub hosts: &'a mut Hosts,
}

impl<R: Read> Read for Tap<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hosts.feed(buf.get(..n).unwrap_or_default());
        Ok(n)
    }
}
