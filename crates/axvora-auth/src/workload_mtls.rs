//! Mutual TLS built from SPIFFE X.509-SVIDs.
//!
//! Authorization is explicit: each side configures the exact SPIFFE IDs it
//! accepts. Trust-domain policy is restricted to the local trust domain as
//! defense in depth. Certificate rotation is handled by the underlying
//! [`X509Source`].

use std::sync::Arc;

use rustls::{ClientConfig, ServerConfig};
use spiffe::X509Source;
use spiffe_rustls::{LocalOnly, authorizer, mtls_client, mtls_server};

use crate::AuthError;

pub use spiffe_rustls_tokio::{PeerIdentity, TlsAcceptor, TlsConnector};

/// Builds a client configuration that only accepts servers with one of the
/// exact SPIFFE IDs in `authorized_servers`.
pub fn client_config(
    source: X509Source,
    authorized_servers: &[&str],
    trust_domain: &str,
) -> Result<Arc<ClientConfig>, AuthError> {
    let trust_domain = trust_domain
        .try_into()
        .map_err(|_| AuthError::NotConfigured)?;
    let authorizer = authorizer::exact(authorized_servers.iter().copied())
        .map_err(|_| AuthError::NotConfigured)?;
    let config = mtls_client(source)
        .authorize(authorizer)
        .trust_domain_policy(LocalOnly(trust_domain))
        .build()
        .map_err(|_| AuthError::NotConfigured)?;
    Ok(Arc::new(config))
}

/// Builds a server configuration that only accepts clients with one of the
/// exact SPIFFE IDs in `authorized_clients`.
pub fn server_config(
    source: X509Source,
    authorized_clients: &[&str],
    trust_domain: &str,
) -> Result<Arc<ServerConfig>, AuthError> {
    let trust_domain = trust_domain
        .try_into()
        .map_err(|_| AuthError::NotConfigured)?;
    let authorizer = authorizer::exact(authorized_clients.iter().copied())
        .map_err(|_| AuthError::NotConfigured)?;
    let config = mtls_server(source)
        .authorize(authorizer)
        .trust_domain_policy(LocalOnly(trust_domain))
        .build()
        .map_err(|_| AuthError::NotConfigured)?;
    Ok(Arc::new(config))
}
