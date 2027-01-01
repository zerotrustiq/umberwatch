//! Real owner per host: cached certificate and aliases, then live DNS and TLS (skipped with
//! `--offline`), then the alias fallback and the vendor check. Every live query becomes a `Lookup`.

pub mod cert;
pub mod dns;
pub mod tls;
pub mod vendor;

use std::time::{Duration, SystemTime};

use chrono::{DateTime, Utc};
use core_lib::signatures::Signatures;
use core_lib::{Coverage, Lookup, LookupKind, Owner, SourceKind};

use crate::cert::CertError;

/// Hard cap on each live lookup.
pub const TIMEOUT: Duration = Duration::from_secs(5);

/// What one host brings from the cache (Phase 5); record has neither.
#[derive(Debug, Default)]
pub struct Cached<'a> {
    pub cert: Option<&'a [u8]>,
    pub aliases: &'a [String],
}

pub struct Ctx<'a> {
    pub sigs: &'a Signatures,
    pub app: &'a str,
    pub offline: bool,
}

pub struct Resolved {
    pub owners: Vec<Owner>,
    pub lookups: Vec<Lookup>,
    pub coverage: Coverage,
}

pub fn resolve_all<'a>(
    hosts: impl IntoIterator<Item = (&'a str, Cached<'a>)>,
    ctx: &Ctx,
) -> Resolved {
    let mut out = Resolved {
        owners: Vec::new(),
        lookups: Vec::new(),
        coverage: Coverage::empty(SourceKind::Owner),
    };
    if ctx.offline {
        out.coverage
            .cannot_see
            .push("live DNS and certificate lookups (--offline)".to_owned());
    }
    for (host, cached) in hosts {
        out.owners.push(resolve(
            host,
            &cached,
            ctx,
            &mut out.lookups,
            &mut out.coverage.cannot_see,
        ));
    }
    out
}

/// DNS names compare without case and without the trailing root dot.
fn same_name(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

fn now() -> DateTime<Utc> {
    DateTime::from(SystemTime::now())
}

fn resolve(
    host: &str,
    cached: &Cached,
    ctx: &Ctx,
    lookups: &mut Vec<Lookup>,
    notes: &mut Vec<String>,
) -> Owner {
    let mut owner = Owner {
        host: host.to_owned(),
        // Chromium's stored chain starts with the host itself; only the names after it are aliases.
        aliases: cached
            .aliases
            .iter()
            .filter(|a| !same_name(a, host))
            .cloned()
            .collect(),
        ..Owner::default()
    };
    // Sets the owner when an O is read; returns what was read, for the lookup log.
    let mut read_o = |der: &[u8], step: &'static str, owner: &mut Owner| {
        let outcome = match cert::organization(der) {
            Ok(Some(o)) => {
                let text = format!("O={o}");
                owner.organization = Some(o);
                owner.found_by = Some(step);
                return text;
            }
            Ok(None) => return "certificate has no O".to_owned(),
            Err(CertError::Unreadable) => "O unreadable".to_owned(),
            Err(e) => format!("not read ({e})"),
        };
        notes.push(format!("{host}: {step} {outcome}"));
        outcome
    };
    if let Some(der) = cached.cert {
        read_o(der, "cached certificate", &mut owner);
    }
    // DNS always runs online (the alias chain feeds the fallback); TLS only while the owner is unknown.
    if !ctx.offline {
        let answer = dns::resolve(host, TIMEOUT);
        if let Ok(found) = &answer {
            lookups.push(Lookup {
                host: host.to_owned(),
                kind: LookupKind::DnsCname,
                result: if found.aliases.is_empty() {
                    "no aliases".to_owned()
                } else {
                    found.aliases.join(" -> ")
                },
                at: now(),
            });
            for alias in &found.aliases {
                if !owner.aliases.iter().any(|a| same_name(a, alias)) {
                    owner.aliases.push(alias.clone());
                }
            }
        }
        lookups.push(Lookup {
            host: host.to_owned(),
            kind: LookupKind::DnsAddr,
            result: match &answer {
                Ok(found) => found
                    .ips
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                Err(e) => format!("failed: {e}"),
            },
            at: now(),
        });
        match answer.as_ref().map(|a| a.ips.first()) {
            Ok(Some(ip)) if owner.organization.is_none() => {
                let leaf = tls::leaf_certificate(host, *ip, TIMEOUT);
                let result = match &leaf {
                    Ok(der) => read_o(der, "live certificate", &mut owner),
                    Err(e) => {
                        notes.push(format!("{host}: certificate not fetched ({e})"));
                        format!("failed: {e}")
                    }
                };
                lookups.push(Lookup {
                    host: host.to_owned(),
                    kind: LookupKind::TlsCert,
                    result,
                    at: now(),
                });
            }
            Err(e) => notes.push(format!("{host}: DNS lookup failed ({e})")),
            _ => {}
        }
    }
    if owner.organization.is_none()
        && let Some(entity) = vendor::entity_by_alias(ctx.sigs, &owner.aliases)
    {
        owner.organization = Some(entity.to_owned());
        owner.found_by = Some("alias suffix in signatures.toml");
    }
    owner.is_vendor = vendor::is_vendor(ctx.sigs, ctx.app, owner.organization.as_deref());
    owner.offline_unknown = ctx.offline && owner.organization.is_none();
    owner
}
