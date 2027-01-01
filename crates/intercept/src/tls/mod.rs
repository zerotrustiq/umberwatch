//! TLS settings: the server config for a session leaf, the upstream client with a normal verifier,
//! and the raw relay for connections passed through untouched.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;

pub mod client;
pub mod passthrough;
pub mod server;

pub(crate) const H2: &[u8] = b"h2";
pub(crate) const HTTP11: &[u8] = b"http/1.1";

/// ring, the provider the rest of the workspace (and rcgen) uses.
pub(crate) fn provider() -> Arc<CryptoProvider> {
    #[expect(
        deprecated,
        reason = "ring has no post-quantum key exchange; clients and servers fall back to X25519, and aws-lc-rs would add a second C crypto build"
    )]
    let provider = rustls::crypto::ring::default_provider();
    Arc::new(provider)
}
