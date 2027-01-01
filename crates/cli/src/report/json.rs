use core_lib::Field;
use core_lib::redact::Redacted;
use core_lib::report::Report;
use serde_json::{Value, json};

use super::{request_of, wording};

pub const SCHEMA_VERSION: u32 = 1;

fn fields(list: &[Field]) -> Value {
    list.iter()
        .map(|f| json!({"name": f.name, "kind": f.kind.id(), "value": f.value.0}))
        .collect()
}

pub fn render(report: &Redacted<Report>) -> serde_json::Result<String> {
    let r = report.get();
    let findings: Vec<Value> = r
        .findings
        .iter()
        .map(|f| {
            let req = request_of(r, f);
            json!({
                "signature": f.signature.0,
                "entity": f.entity,
                "evidence": f.evidence.id(),
                "url": req.and_then(|q| q.obs.url.as_ref()).map(ToString::to_string),
                "time": req.and_then(|q| q.obs.time).map(|t| t.to_rfc3339()),
                "fields": fields(&f.fields),
                "note": f.note,
            })
        })
        .collect();
    let requests: Vec<Value> = r
        .requests
        .iter()
        .map(|q| {
            json!({
                "method": q.obs.method,
                "url": q.obs.url.as_ref().map(ToString::to_string),
                "http_version": q.obs.http_version,
                "process": q.obs.process,
                "time": q.obs.time.map(|t| t.to_rfc3339()),
                "evidence": q.obs.evidence.id(),
                "headers": q.obs.req_headers,
                "fields": fields(&q.fields),
            })
        })
        .collect();
    let owners: Vec<Value> = r
        .owners
        .iter()
        .map(|o| {
            json!({
                "host": o.host,
                "organization": o.organization,
                "found_by": o.found_by,
                "aliases": o.aliases,
                "is_vendor": o.is_vendor,
                "summary": wording::owner(o),
            })
        })
        .collect();
    let lookups: Vec<Value> = r
        .lookups
        .iter()
        .map(|l| json!({"host": l.host, "kind": l.kind.id(), "result": l.result, "at": l.at.to_rfc3339()}))
        .collect();
    let coverage: Vec<Value> = r
        .coverage
        .iter()
        .map(|c| {
            json!({
                "source": c.source.id(),
                "oldest": c.window.map(|w| w.0.to_rfc3339()),
                "newest": c.window.map(|w| w.1.to_rfc3339()),
                "size_used": c.size_vs_limit.map(|s| s.0),
                "size_limit": c.size_vs_limit.map(|s| s.1),
                "cannot_see": c.cannot_see,
                "not_present": c.not_present.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                "summary": if r.findings.is_empty() && wording::holds_evidence(c.source) {
                    wording::no_finding(c, &r.requests)
                } else {
                    wording::coverage(c)
                },
            })
        })
        .collect();
    serde_json::to_string_pretty(&json!({
        "schema_version": SCHEMA_VERSION,
        "app": r.app,
        "command": r.command,
        "offline": r.offline,
        "notes": r.notes,
        "findings": findings,
        "requests": requests,
        "owners": owners,
        "lookups": lookups,
        "coverage": coverage,
        "raw_folder": wording::RAW_WARNING,
    }))
}
