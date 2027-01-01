//! Stop on Enter or when disk space runs low, then quit the app normally and start it again without logging.

use std::path::Path;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

use core_lib::{CoreError, LaunchPlan, Platform};

use crate::RecordError;
use crate::consent::Ask;
use crate::quit::{self, Processes, QuitConfig, QuitOutcome};

/// Below this much free space the recording stops as if Enter was pressed.
pub const FREE_SPACE_FLOOR: u64 = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    Enter,
    /// Free bytes left when the recording stopped.
    LowDisk(u64),
}

/// A channel that receives once when the user presses Enter (or stdin closes).
pub fn stdin_enter() -> Receiver<()> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        // EOF or a read error also means stop. The receiver may be gone after a low-disk stop.
        let _read_ok = std::io::stdin().read_line(&mut line).is_ok();
        let _delivered = tx.send(()).is_ok();
    });
    rx
}

/// Wait for Enter, checking the free space under `dir` every `every`.
pub fn wait_for_stop(dir: &Path, enter: &Receiver<()>, every: Duration) -> StopReason {
    loop {
        match enter.recv_timeout(every) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => return StopReason::Enter,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if let Some(free) = free_space(dir).filter(|&f| f < FREE_SPACE_FLOOR) {
            return StopReason::LowDisk(free);
        }
    }
}

/// Free bytes on the disk holding `dir` (the disk with the longest mount point that contains it).
pub fn free_space(dir: &Path) -> Option<u64> {
    let disks = sysinfo::Disks::new_with_refreshed_list().ok()?;
    disks
        .iter()
        .filter(|d| dir.starts_with(d.mount_point()))
        .max_by_key(|d| d.mount_point().as_os_str().len())
        .map(sysinfo::Disk::available_space)
}

/// Graceful quit (which lets Chromium finish the log), then a normal launch with the original
/// command line when the app was running before record (`normal` is `None` otherwise).
/// `None` when the app had already quit: it counts as quit.
pub fn stop_and_restore(
    platform: &dyn Platform,
    procs: &dyn Processes,
    ask: &mut dyn Ask,
    cfg: &QuitConfig<'_>,
    normal: Option<&LaunchPlan>,
) -> Result<Option<QuitOutcome>, RecordError> {
    let outcome = if quit::main_process(&quit::in_install(&procs.list(), cfg.target)).is_some() {
        Some(quit::quit(platform, procs, ask, cfg)?)
    } else {
        None
    };
    relaunch(platform, normal)?;
    Ok(outcome)
}

/// Starts the app normally, or does nothing when it was not running before record.
pub fn relaunch(platform: &dyn Platform, normal: Option<&LaunchPlan>) -> Result<(), CoreError> {
    normal.map_or(Ok(()), |plan| platform.launch_app(plan))
}
