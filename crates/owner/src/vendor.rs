//! Vendor check and the offline alias fallback, both from `crates/core/rules/signatures.toml`.

use core_lib::matcher::under;
use core_lib::signatures::Signatures;

/// Tracker entity whose `cname_suffix` covers one of the aliases.
pub fn entity_by_alias<'a>(sigs: &'a Signatures, aliases: &[String]) -> Option<&'a str> {
    sigs.tracker
        .iter()
        .find(|t| {
            t.cname_suffix
                .iter()
                .any(|s| aliases.iter().any(|a| under(a, s)))
        })
        .map(|t| t.entity.as_str())
}

/// `Some(true)` when the owner starts with one of the app's vendor names, `None` when either is unknown.
pub fn is_vendor(sigs: &Signatures, app: &str, owner: Option<&str>) -> Option<bool> {
    let names = sigs.vendors.get(app)?;
    let owner = owner?.to_ascii_lowercase();
    Some(
        names
            .iter()
            .any(|n| owner.starts_with(&n.to_ascii_lowercase())),
    )
}
