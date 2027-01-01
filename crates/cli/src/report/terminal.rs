use std::io::{self, Write};

use anstyle::Style;
use core_lib::redact::Redacted;
use core_lib::report::Report;

use super::{blocks, wording};

/// Colour is dropped by anstream when the output is not a terminal or `NO_COLOR` is set.
pub fn write(out: &mut dyn Write, report: &Redacted<Report>) -> io::Result<()> {
    let title = Style::new().bold();
    for b in blocks(report.get()) {
        writeln!(out, "{title}{}{title:#}", b.title)?;
        for line in &b.lines {
            writeln!(out, "  {line}")?;
        }
        writeln!(out)?;
    }
    writeln!(out, "{}", wording::RAW_WARNING)
}
