use core_lib::CoreError;

#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error("input or output failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("the user did not agree")]
    Declined,
    #[error("no main process found inside {0}")]
    NoMainProcess(String),
    #[error("the app is still running and was not force quit")]
    NotQuit,
    /// `--yes`: the app did not exit within the unattended wait. Its processes at that moment.
    #[error("the app did not quit in time, and nothing is force quit without a yes")]
    StillRunning(Vec<crate::quit::Proc>),
    #[error("cannot launch: {0}")]
    Launch(String),
    #[error("network logging did not start: {0}")]
    NotLogging(String),
}
