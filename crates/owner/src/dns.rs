//! Live DNS through hickory-resolver with the system resolver config: alias chain and addresses.

use std::net::IpAddr;
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::RData;

/// What one live lookup found: the alias (CNAME) chain in answer order, then the addresses.
#[derive(Debug, Default)]
pub struct Answer {
    pub aliases: Vec<String>,
    pub ips: Vec<IpAddr>,
}

/// Aliases and addresses of `host`, or the reason there are none. The trailing dot stops search
/// domains being tried; one attempt, capped at `timeout`.
pub fn resolve(host: &str, timeout: Duration) -> Result<Answer, String> {
    let name = format!("{}.", host.trim_end_matches('.'));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| e.to_string())?;
    let mut builder = TokioResolver::builder_tokio().map_err(|e| e.to_string())?;
    let opts = builder.options_mut();
    opts.timeout = timeout;
    opts.attempts = 1;
    let resolver = builder.build().map_err(|e| e.to_string())?;
    let found = runtime
        .block_on(resolver.lookup_ip(name))
        .map_err(|e| e.to_string())?;
    // The A and AAAA answers each repeat the chain, so keep the first of each name.
    let mut aliases: Vec<String> = Vec::new();
    for r in found.as_lookup().answers() {
        if let RData::CNAME(c) = &r.data {
            let alias = c.0.to_utf8().trim_end_matches('.').to_owned();
            if !aliases.contains(&alias) {
                aliases.push(alias);
            }
        }
    }
    let answer = Answer {
        aliases,
        ips: found.iter().collect(),
    };
    if answer.ips.is_empty() {
        return Err("no addresses".to_owned());
    }
    Ok(answer)
}
