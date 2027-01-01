use core_lib::CoreError;

#[derive(Debug, thiserror::Error)]
pub enum InterceptError {
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error("input or output failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("certificate creation failed: {0}")]
    Cert(#[from] rcgen::Error),
    #[error("TLS setup failed: {0}")]
    Tls(#[from] rustls::Error),
    #[error("the removal marker {0} is not valid: {1}")]
    Marker(String, String),
    #[error("the session CA cannot be trusted: {0}")]
    Trust(String),
}
