//! Captured requests -> owners -> findings -> `Redacted<Report>`, shared by record and the tests.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use core_lib::redact::{self, Redacted, Rules};
use core_lib::report::Report;
use core_lib::signatures::Signatures;
use core_lib::{Coverage, Observation, matcher};
use owner::{Cached, Ctx};
use sources::cache::HostCache;
use sources::install::Check;

pub struct Capture<'a> {
    /// The rules, loaded once per run and shared with the local checks.
    pub sigs: &'a Signatures,
    pub app_name: &'a str,
    pub app_id: &'a str,
    pub command: &'a str,
    pub observations: Vec<Observation>,
    /// Coverage of the source that produced the observations; decode notes are added to it.
    pub source: Coverage,
    pub other_coverage: Vec<Coverage>,
    pub notes: Vec<String>,
    pub offline: bool,
    pub canaries: &'a [String],
    pub home: Option<&'a Path>,
    /// Local file checks (install archives, Codex home): their findings, Coverage and notes.
    pub local: Vec<Check>,
    /// Per host, the certificate and DNS aliases the cache stored (scan only).
    pub cached: BTreeMap<String, HostCache>,
}

pub fn report(c: Capture) -> Redacted<Report> {
    let sigs = c.sigs;
    let hosts: BTreeSet<String> = c
        .observations
        .iter()
        .filter_map(|o| o.url.as_ref()?.host_str().map(str::to_owned))
        .collect();
    let ctx = Ctx {
        sigs,
        app: c.app_id,
        offline: c.offline,
    };
    let cached = |h: &str| {
        c.cached.get(h).map_or_else(Cached::default, |hc| Cached {
            cert: hc.cert.as_deref(),
            aliases: &hc.aliases,
        })
    };
    let resolved = owner::resolve_all(hosts.iter().map(|h| (h.as_str(), cached(h))), &ctx);
    let analysis = matcher::analyze(c.observations, sigs, c.app_id, &resolved.owners, c.canaries);
    let mut source = c.source;
    source.cannot_see.extend(analysis.cannot_see);
    let mut coverage = c.other_coverage;
    let mut findings = analysis.findings;
    let mut notes = c.notes;
    for check in c.local {
        findings.extend(check.findings);
        coverage.push(check.coverage);
        notes.extend(check.notes);
    }
    coverage.extend([source, resolved.coverage]);
    let report = Report {
        app: c.app_name.to_owned(),
        command: c.command.to_owned(),
        offline: c.offline,
        requests: analysis.requests,
        findings,
        owners: resolved.owners,
        lookups: resolved.lookups,
        coverage,
        notes,
    };
    let rules = Rules {
        home: c.home,
        canaries: c.canaries,
    };
    redact::report(report, &rules)
}
