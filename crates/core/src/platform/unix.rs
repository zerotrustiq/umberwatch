use std::fs::{File, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use super::{QuitSent, run};
use crate::CoreError;

pub fn make_private(dir: &Path) -> Result<(), CoreError> {
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| CoreError::io(dir, e))
}

pub fn create_private_file(path: &Path) -> Result<File, CoreError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| CoreError::io(path, e))
}

/// One SIGTERM. Electron handles only the first; a second one kills at once, so callers never repeat it.
pub fn quit_app(pid: u32) -> Result<QuitSent, CoreError> {
    run("kill", ["-s", "TERM", &pid.to_string()]).map(|_| QuitSent::Sent)
}

pub fn force_kill(pid: u32) -> Result<(), CoreError> {
    run("kill", ["-s", "KILL", &pid.to_string()]).map(drop)
}
