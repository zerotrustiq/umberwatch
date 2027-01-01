//! Observation -> classified fields and Findings: host suffix, CNAME suffix, path prefix, event name,
//! field classifier, and the canary search.

use std::collections::BTreeMap;
use std::io::Read;

use percent_encoding::percent_decode_str;

use crate::report::Request;
use crate::signatures::{self, Signatures, Tracker};
use crate::{Field, FieldKind, Finding, ObsId, Observation, Owner, Redactable, SigId, url_fields};

#[cfg(test)]
mod tests;

/// Signature id of a canary hit.
pub const CANARY: &str = "canary";

/// `name` is `domain` or a subdomain of it (case-insensitive, trailing dots ignored).
pub fn under(name: &str, domain: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    name == domain || name.ends_with(&format!(".{domain}"))
}

/// True when `[[pinned_hosts]]` lists `host` for `app`.
pub fn pinned(sigs: &Signatures, app: &str, host: &str) -> bool {
    sigs.pinned_hosts
        .iter()
        .filter(|p| crate::signatures::applies(&p.apps, app))
        .any(|p| p.hosts.iter().any(|pat| host_matches(pat, host)))
}

/// Chromium Local Storage's leveldb key for `key` under `origin`: `_`, the origin, NUL, then the key
/// tagged as Latin-1 (`0x01`). Signatures keep origin and key ASCII, so their UTF-8 bytes are Latin-1.
pub fn local_storage_key(origin: &str, key: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(origin.len() + key.len() + 3);
    out.push(b'_');
    out.extend_from_slice(origin.as_bytes());
    out.extend_from_slice(&[0x00, 0x01]);
    out.extend_from_slice(key.as_bytes());
    out
}

fn host_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(base) => under(host, base),
        None => host.trim_end_matches('.').eq_ignore_ascii_case(pattern),
    }
}

fn matches(
    t: &Tracker,
    app: &str,
    obs: &Observation,
    aliases: &[String],
    fields: &[Field],
) -> bool {
    let Some(url) = obs.url.as_ref() else {
        return false;
    };
    let host = url.host_str().unwrap_or_default();
    let applies = signatures::applies(&t.apps, app);
    let by_host = t.hosts.iter().any(|p| host_matches(p, host))
        || t.cname_suffix
            .iter()
            .any(|s| aliases.iter().any(|a| under(a, s)));
    let by_path = t.path_prefix.is_empty()
        || t.path_prefix
            .iter()
            .any(|p| url.path().starts_with(p.as_str()));
    let by_event = t.event.is_empty() || fields.iter().any(|f| t.event.contains(&f.value.0));
    applies && by_host && by_path && by_event
}

/// Where `canary` appears in one request: field paths, header names, the URL, or the raw body.
fn canary_hits(obs: &Observation, fields: &[Field], canary: &str) -> Vec<String> {
    let mut hits: Vec<String> = fields
        .iter()
        .filter(|f| f.value.0.contains(canary))
        .map(|f| f.name.clone())
        .collect();
    for (name, value) in &obs.req_headers {
        if value.contains(canary) {
            hits.push(format!("header {name}"));
        }
    }
    if let Some(url) = &obs.url {
        let decoded = percent_decode_str(url.as_str()).decode_utf8_lossy();
        if hits.is_empty() && (url.as_str().contains(canary) || decoded.contains(canary)) {
            hits.push("url".to_owned());
        }
    }
    let in_body = obs
        .body
        .as_deref()
        .is_some_and(|b| !obs.body_encoded() && String::from_utf8_lossy(b).contains(canary));
    if hits.is_empty() && in_body {
        hits.push("body".to_owned());
    }
    hits
}

/// Code-string matcher: hits of each string in a stream read `chunk` bytes at a time. The last
/// (longest string - 1) bytes of each piece are kept, and a hit is counted only when it ends in new
/// bytes, so a string split across two pieces is counted once.
pub fn count_strings<R: Read>(
    mut reader: R,
    strings: &[String],
    chunk: usize,
) -> std::io::Result<Vec<u64>> {
    let mut counts = vec![0u64; strings.len()];
    let keep = strings
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(0)
        .saturating_sub(1);
    let mut piece = vec![0u8; chunk.max(1)];
    let mut buf: Vec<u8> = Vec::with_capacity(keep + piece.len());
    loop {
        let n = reader.read(&mut piece)?;
        let Some(new) = piece.get(..n).filter(|p| !p.is_empty()) else {
            break;
        };
        let carried = buf.len();
        buf.extend_from_slice(new);
        for (s, count) in strings.iter().zip(counts.iter_mut()) {
            let needle = s.as_bytes();
            if needle.is_empty() {
                continue;
            }
            let hits = buf
                .windows(needle.len())
                .enumerate()
                .filter(|(i, w)| i + needle.len() > carried && *w == needle)
                .count();
            *count += u64::try_from(hits).unwrap_or(u64::MAX);
        }
        let old = buf.len().saturating_sub(keep);
        buf.drain(..old);
    }
    Ok(counts)
}

pub struct Analysis {
    pub requests: Vec<Request>,
    pub findings: Vec<Finding>,
    /// What could not be decoded or searched, with counts.
    pub cannot_see: Vec<String>,
}

/// Decode, classify and match every observation. `owners` supplies each host's aliases.
pub fn analyze(
    observations: Vec<Observation>,
    sigs: &Signatures,
    app: &str,
    owners: &[Owner],
    canaries: &[String],
) -> Analysis {
    let mut notes: BTreeMap<String, usize> = BTreeMap::new();
    let mut findings = Vec::new();
    let mut requests = Vec::with_capacity(observations.len());
    let canaries: Vec<&String> = canaries.iter().filter(|c| !c.is_empty()).collect();
    for (i, obs) in observations.into_iter().enumerate() {
        let (mut fields, note) = url_fields::request(&obs);
        if let Some(n) = note {
            *notes.entry(n).or_default() += 1;
        }
        let host = obs
            .url
            .as_ref()
            .and_then(|u| u.host_str())
            .unwrap_or_default();
        let aliases = owners
            .iter()
            .find(|o| o.host == host)
            .map(|o| o.aliases.as_slice())
            .unwrap_or_default();
        if let Some(t) = sigs
            .tracker
            .iter()
            .find(|t| matches(t, app, &obs, aliases, &fields))
        {
            for f in &mut fields {
                f.kind = t.fields.kind(&f.name);
            }
            findings.push(Finding {
                signature: SigId(t.id.clone()),
                entity: t.entity.clone(),
                fields: fields.clone(),
                evidence: obs.evidence,
                observations: vec![ObsId(i)],
                note: t.report_text.clone(),
            });
        }
        if !canaries.is_empty() && obs.body.is_some() && obs.body_encoded() {
            *notes
                .entry("bodies with a Content-Encoding not searched for the canary".to_owned())
                .or_default() += 1;
        }
        for canary in &canaries {
            let hits: Vec<Field> = canary_hits(&obs, &fields, canary)
                .into_iter()
                .map(|name| Field {
                    name,
                    value: Redactable(canary.to_string()),
                    kind: FieldKind::UserContent,
                })
                .collect();
            if !hits.is_empty() {
                findings.push(Finding {
                    signature: SigId(CANARY.to_owned()),
                    entity: "canary sent".to_owned(),
                    fields: hits,
                    evidence: obs.evidence,
                    observations: vec![ObsId(i)],
                    note: None,
                });
            }
        }
        requests.push(Request { obs, fields });
    }
    let cannot_see = notes
        .into_iter()
        .map(|(n, c)| format!("{n}: {c}"))
        .collect();
    Analysis {
        requests,
        findings,
        cannot_see,
    }
}
