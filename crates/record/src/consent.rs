//! The consent prompt shown before record restarts an app, and the console questions used later.

use std::io::{BufRead, Write};
use std::path::Path;

/// Questions put to the user. The console version reads stdin; tests use a scripted one.
pub trait Ask {
    /// True only on an explicit "y" or "yes".
    fn yes(&mut self, question: &str) -> bool;
    /// Show a message and wait for Enter.
    fn wait_enter(&mut self, message: &str);
}

pub struct Console<R, W> {
    pub input: R,
    pub output: W,
}

impl<R: BufRead, W: Write> Console<R, W> {
    fn line(&mut self, text: &str) -> String {
        let mut answer = String::new();
        // A failed read or write counts as no answer, so nothing continues without a yes.
        if writeln!(self.output, "{text}")
            .and_then(|()| self.output.flush())
            .is_err()
            || self.input.read_line(&mut answer).is_err()
        {
            answer.clear();
        }
        answer
    }
}

impl<R: BufRead, W: Write> Ask for Console<R, W> {
    fn yes(&mut self, question: &str) -> bool {
        matches!(
            self.line(question).trim().to_ascii_lowercase().as_str(),
            "y" | "yes"
        )
    }

    fn wait_enter(&mut self, message: &str) {
        drop(self.line(message));
    }
}

/// What record is about to do, stated plainly.
pub fn consent_text(app: &str, raw_log: &Path) -> String {
    format!(
        "To record, umberwatch will:\n\
         1. Quit {app}, including its tray or menu bar icon and its background processes.\n\
         2. Start {app} again with Chromium's network log turned on.\n\
         3. Write that log to {}. The log holds your cookies and sign-in tokens, so the folder is readable by your account only.\n\
         When you press Enter here, {app} quits and starts again normally.\n\
         Type yes to continue:",
        raw_log.display()
    )
}
