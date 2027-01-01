//! Report writers. Each takes only `Redacted<Report>`; terminal and Markdown share one block list.

pub mod json;
pub mod markdown;
pub mod terminal;
pub mod wording;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use core_lib::Finding;
use core_lib::report::{Report, Request};

/// A titled group of lines, rendered by the terminal and Markdown writers.
pub struct Block {
    pub title: String,
    pub lines: Vec<String>,
}

/// The request a finding came from.
pub fn request_of<'a>(r: &'a Report, f: &Finding) -> Option<&'a Request> {
    f.observations.first().and_then(|id| r.requests.get(id.0))
}

fn host(req: &Request) -> &str {
    req.obs
        .url
        .as_ref()
        .and_then(|u| u.host_str())
        .unwrap_or("unknown")
}

fn finding_block(r: &Report, f: &Finding) -> Block {
    let req = request_of(r, f);
    let mut lines = vec![format!("Evidence: {}", wording::evidence(f.evidence))];
    if let Some(req) = req {
        let h = host(req);
        let when = req
            .obs
            .time
            .map_or_else(|| "time unknown".to_owned(), |t| t.to_rfc3339());
        lines.push(format!("Sent to: {h} at {when}"));
        if let Some(o) = r.owners.iter().find(|o| o.host == h) {
            lines.push(format!("Owner: {}", wording::owner(o)));
        }
    }
    for fld in &f.fields {
        lines.push(format!("{} ({}): {}", fld.name, fld.kind.id(), fld.value.0));
    }
    lines.extend(f.note.iter().cloned());
    Block {
        title: format!("{} [{}]", f.entity, f.signature.0),
        lines,
    }
}

pub fn blocks(r: &Report) -> Vec<Block> {
    let mut out = vec![Block {
        title: format!("{}: {} report", r.app, r.command),
        lines: r.notes.clone(),
    }];
    if r.findings.is_empty() {
        out.push(Block {
            title: "Findings".to_owned(),
            lines: r
                .coverage
                .iter()
                .filter(|c| wording::holds_evidence(c.source))
                .map(|c| wording::no_finding(c, &r.requests))
                .collect(),
        });
    }
    out.extend(r.findings.iter().map(|f| finding_block(r, f)));

    let mut hosts: BTreeMap<&str, usize> = BTreeMap::new();
    for req in &r.requests {
        *hosts.entry(host(req)).or_default() += 1;
    }
    if !hosts.is_empty() {
        let lines = hosts
            .into_iter()
            .map(|(h, n)| {
                let count = format!("{h}: {n} request{}", if n == 1 { "" } else { "s" });
                match r.owners.iter().find(|o| o.host == h) {
                    Some(o) => format!("{count}; owner {}", wording::owner(o)),
                    None => count,
                }
            })
            .collect();
        out.push(Block {
            title: "Hosts contacted".to_owned(),
            lines,
        });
    }

    let lookups: Vec<String> = r
        .lookups
        .iter()
        .map(|l| {
            format!(
                "{} {}: {} ({})",
                wording::lookup(l.kind),
                l.host,
                l.result,
                l.at.to_rfc3339()
            )
        })
        .collect();
    out.push(Block {
        title: "Lookups made".to_owned(),
        lines: if lookups.is_empty() {
            vec![
                if r.offline {
                    "none (--offline)"
                } else {
                    "none"
                }
                .to_owned(),
            ]
        } else {
            lookups
        },
    });

    out.push(Block {
        title: wording::cannot_see(&r.command).to_owned(),
        lines: r
            .coverage
            .iter()
            .flat_map(|c| {
                c.cannot_see
                    .iter()
                    .map(move |n| format!("{}: {n}", c.source.id()))
            })
            .collect(),
    });
    out.push(Block {
        title: "Coverage".to_owned(),
        lines: r.coverage.iter().map(wording::coverage).collect(),
    });
    out
}
