//! Helpers shared by the seeded-secret tests.

use cli::report::{json, markdown, terminal};
use core_lib::redact::Redacted;
use core_lib::report::Report;
use record::har;

/// Every share/ output and the terminal text, by name.
pub fn rendered(
    redacted: &Redacted<Report>,
) -> Result<[(&'static str, String); 4], Box<dyn std::error::Error>> {
    let mut term = Vec::new();
    terminal::write(&mut term, redacted)?;
    Ok([
        ("report.md", markdown::render(redacted)),
        ("report.json", json::render(redacted)?),
        (
            "requests.har",
            har::share(redacted, "umberwatch").to_json()?,
        ),
        ("terminal", String::from_utf8(term)?),
    ])
}
