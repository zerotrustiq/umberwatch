//! Field-level redaction for `share/` and the terminal. Writers accept only `Redacted<T>`, and only
//! this module can build one. Default deny: a value stays only when a signature marks its field public.

use std::path::{Path, PathBuf};

use percent_encoding::percent_decode_str;
use url::Url;

use crate::matcher::CANARY;
use crate::report::{Report, Request};
use crate::{Field, FieldKind, Finding, Observation, RawRef};

#[cfg(test)]
mod tests;

/// Data that has been through redaction. The field is private, so no other module can build one.
#[derive(Debug, Clone)]
pub struct Redacted<T>(T);

impl<T> Redacted<T> {
    pub fn get(&self) -> &T {
        &self.0
    }
}

pub struct Rules<'a> {
    /// The user's home folder, shown as `~` because it holds the account name.
    pub home: Option<&'a Path>,
    pub canaries: &'a [String],
}

const DROP_HEADERS: [&str; 5] = [
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
];
const SECRET_WORDS: [&str; 3] = ["token", "secret", "session"];
/// Header values that describe the body, not the user; every other header value is redacted.
const PUBLIC_HEADERS: [&str; 4] = [
    "content-type",
    "content-length",
    "content-encoding",
    "accept",
];
const UUID_LEN: usize = 36;

pub fn report(mut r: Report, rules: &Rules) -> Redacted<Report> {
    for req in &mut r.requests {
        request(req, rules);
    }
    for f in &mut r.findings {
        finding(f, rules);
    }
    for c in &mut r.coverage {
        for p in &mut c.not_present {
            *p = home_path(p, rules.home);
        }
        for note in &mut c.cannot_see {
            *note = rules.scrub(note);
        }
    }
    for note in &mut r.notes {
        *note = rules.scrub(note);
    }
    for l in &mut r.lookups {
        l.result = rules.scrub(&l.result);
    }
    Redacted(r)
}

fn masked(kind: FieldKind, value: &str) -> String {
    format!("[redacted: {}, {} chars]", kind.id(), value.chars().count())
}

fn field(f: &mut Field, rules: &Rules) {
    f.name = rules.scrub(&f.name);
    f.value.0 = match f.kind {
        FieldKind::Public => rules.scrub(&f.value.0),
        kind => masked(kind, &f.value.0),
    };
}

fn finding(f: &mut Finding, rules: &Rules) {
    let canary = f.signature.0 == CANARY;
    for fld in &mut f.fields {
        if canary {
            fld.name = rules.scrub(&fld.name);
            fld.value.0 = "[redacted: canary]".to_owned();
        } else {
            field(fld, rules);
        }
    }
}

fn request(req: &mut Request, rules: &Rules) {
    let kind_of = |name: &str| {
        req.fields
            .iter()
            .find(|f| f.name == name)
            .map_or(FieldKind::Unclassified, |f| f.kind)
    };
    let obs = &mut req.obs;
    if let Some(url) = obs.url.as_mut() {
        share_url(url, &kind_of, rules);
    }
    headers(obs, rules);
    if let Some(process) = obs.process.as_mut() {
        *process = rules.scrub(process);
    }
    if let Some(body) = obs.body.take() {
        obs.body = Some(format!("[redacted: body, {} bytes]", body.len()).into_bytes());
    }
    obs.raw = RawRef {
        path: home_path(&obs.raw.path, rules.home),
        ..obs.raw.clone()
    };
    for f in &mut req.fields {
        field(f, rules);
    }
}

/// No user info or fragment; path segments checked for UUIDs and the canary; each query value redacted
/// by its field kind.
fn share_url(url: &mut Url, kind_of: &dyn Fn(&str) -> FieldKind, rules: &Rules) {
    // Both fail only on URLs that cannot hold user info, which then have none to clear.
    url.set_username("")
        .and_then(|()| url.set_password(None))
        .unwrap_or_default();
    url.set_fragment(None);
    let path = percent_decode_str(url.path())
        .decode_utf8_lossy()
        .into_owned();
    let clean = rules.scrub(&path);
    if clean != path {
        url.set_path(&clean);
    }
    if url.query().is_none() {
        return;
    }
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| {
            let value = match kind_of(&k) {
                FieldKind::Public => rules.scrub(&v),
                kind => masked(kind, &v),
            };
            (rules.scrub(&k), value)
        })
        .collect();
    url.query_pairs_mut().clear().extend_pairs(pairs);
}

fn headers(obs: &mut Observation, rules: &Rules) {
    obs.req_headers.retain(|(name, _)| {
        let lower = name.to_ascii_lowercase();
        !DROP_HEADERS.contains(&lower.as_str()) && !SECRET_WORDS.iter().any(|w| lower.contains(w))
    });
    for (name, value) in &mut obs.req_headers {
        *value = if PUBLIC_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
            rules.scrub(value)
        } else {
            format!("[redacted: header, {} chars]", value.chars().count())
        };
    }
}

fn home_path(path: &Path, home: Option<&Path>) -> PathBuf {
    match home.and_then(|h| path.strip_prefix(h).ok()) {
        Some(rest) => Path::new("~").join(rest),
        None => path.to_path_buf(),
    }
}

impl Rules<'_> {
    /// Canary text, the home folder and UUID-shaped values removed from text that stays visible.
    fn scrub(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for c in self.canaries.iter().filter(|c| !c.is_empty()) {
            out = out.replace(c.as_str(), "[redacted: canary]");
        }
        if let Some(home) = self.home.and_then(Path::to_str).filter(|h| h.len() > 1) {
            out = out.replace(home, "~");
        }
        mask_uuids(&out)
    }
}

fn is_uuid(b: &[u8]) -> bool {
    b.len() == UUID_LEN
        && b.iter().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

fn mask_uuids(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut last) = (0, 0);
    while i + UUID_LEN <= bytes.len() {
        if bytes.get(i..i + UUID_LEN).is_some_and(is_uuid) {
            // A match starts and ends on ASCII, so both slice points are char boundaries.
            out.push_str(text.get(last..i).unwrap_or_default());
            out.push_str("[redacted: uuid]");
            i += UUID_LEN;
            last = i;
        } else {
            i += 1;
        }
    }
    out.push_str(text.get(last..).unwrap_or_default());
    out
}
