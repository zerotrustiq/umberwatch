//! The check that network logging started: the file exists, starts with the constants block and grows.

use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

const PREFIX: &[u8] = b"{\"constants\":";

/// Within `timeout`: flags on the command line (only when it is readable), then file exists, prefix, growth.
pub fn check_log(
    log: &Path,
    flags: &[String],
    cmdline: Option<&[String]>,
    timeout: Duration,
    poll: Duration,
) -> Result<(), String> {
    flags_present(flags, cmdline)?;
    let deadline = Instant::now() + timeout;
    let mut first_size = None;
    let mut last_problem = "the log file was not created";
    loop {
        match std::fs::metadata(log) {
            Ok(meta) => match starts_with_constants(log) {
                Ok(true) => match first_size {
                    None => first_size = Some(meta.len()),
                    Some(size) if meta.len() > size => return Ok(()),
                    Some(_) => last_problem = "the log file is not growing",
                },
                Ok(false) => last_problem = "the log file does not start with {\"constants\":",
                Err(_) => last_problem = "the log file cannot be read",
            },
            Err(_) => last_problem = "the log file was not created",
        }
        if Instant::now() >= deadline {
            return Err(last_problem.to_owned());
        }
        std::thread::sleep(poll);
    }
}

/// Every flag is on the app's command line (checked only when the command line is readable).
pub fn flags_present(flags: &[String], cmdline: Option<&[String]>) -> Result<(), String> {
    match cmdline.and_then(|cmd| flags.iter().find(|f| !cmd.contains(f))) {
        Some(missing) => Err(format!("{missing} is not on the app's command line")),
        None => Ok(()),
    }
}

/// A mode with no log to watch: the started app's main process was found and has every flag.
pub fn started_with(flags: &[String], cmdline: Option<&[String]>) -> Result<(), String> {
    let cmd = cmdline.ok_or("no process of the app was found after the relaunch")?;
    flags_present(flags, Some(cmd))
}

/// False while the file is shorter than the prefix (it may still be filling).
fn starts_with_constants(log: &Path) -> std::io::Result<bool> {
    let mut head = Vec::with_capacity(PREFIX.len());
    std::fs::File::open(log)?
        .take(PREFIX.len() as u64)
        .read_to_end(&mut head)?;
    Ok(head == PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn started_with_fails_when_no_process_was_found() {
        let flags = ["--proxy-server=http://127.0.0.1:1".to_owned()];
        assert!(started_with(&flags, None).is_err());
        assert!(started_with(&flags, Some(&["app".to_owned()])).is_err());
        assert!(started_with(&flags, Some(&["app".to_owned(), flags[0].clone()])).is_ok());
    }
}
