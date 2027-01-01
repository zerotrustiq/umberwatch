//! Server side: the TLS config that presents a session leaf to the client.

use std::sync::Arc;

use rustls::ServerConfig;

use super::{H2, HTTP11, provider};
use crate::InterceptError;
use crate::ca::mint::Leaf;

pub(crate) fn config(leaf: Leaf) -> Result<Arc<ServerConfig>, InterceptError> {
    let mut cfg = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(leaf.chain, leaf.key)?;
    cfg.alpn_protocols = vec![H2.to_vec(), HTTP11.to_vec()];
    Ok(Arc::new(cfg))
}
