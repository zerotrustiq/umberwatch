//! `record --intercept`: a loopback proxy with a session CA that captures the app's HTTP traffic.

pub mod ca;
pub mod coverage;
pub mod error;
pub mod journal;
pub mod launch;
pub mod prefixed;
pub mod proxy;
pub mod session;
pub mod state;
pub mod system;
pub mod tls;
pub mod watch;
pub mod wire;

pub use error::InterceptError;
