use core_lib::redact::Redacted;
use core_lib::report::Report;

use super::{blocks, wording};

pub fn render(report: &Redacted<Report>) -> String {
    let mut out = String::new();
    for (i, b) in blocks(report.get()).iter().enumerate() {
        let hashes = if i == 0 { "#" } else { "##" };
        out.push_str(&format!("{hashes} {}\n\n", b.title));
        for line in &b.lines {
            out.push_str(&format!("- {line}\n"));
        }
        out.push('\n');
    }
    out.push_str(wording::RAW_WARNING);
    out.push('\n');
    out
}
