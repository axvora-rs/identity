//! Workload identity acquisition through the SPIFFE Workload API.
//!
//! [`WorkloadIdentity`] owns an X.509 source and a JWT source. Both sources
//! keep their material fresh in the background, including trust-bundle
//! rotation, and withdraw material when the Workload API denies it. This
//! module never stores credentials on disk and never logs key material.

use std::sync::Arc;

use spiffe::{BundleSource, JwtSource, JwtSvid, TrustDomain, X509Bundle, X509Source, X509Svid};
use thiserror::Error;

/// A workload identity source could not provide material.
#[derive(Debug, Error)]
pub enum WorkloadError {
    #[error("workload identity source is unavailable")]
    Source(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl WorkloadError {
    fn source(error: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Source(Box::new(error))
    }
}

/// Live X.509-SVID, JWT-SVID, and trust-bundle sources.
pub struct WorkloadIdentity {
    x509: X509Source,
    jwt: JwtSource,
}

impl WorkloadIdentity {
    /// Connects to the Workload API named by `SPIFFE_ENDPOINT_SOCKET`.
    ///
    /// The sources reconnect automatically. Callers should treat a connection
    /// failure as a startup error instead of falling back to static keys.
    pub async fn connect() -> Result<Self, WorkloadError> {
        let x509 = X509Source::new().await.map_err(WorkloadError::source)?;
        let jwt = JwtSource::new().await.map_err(WorkloadError::source)?;
        Ok(Self { x509, jwt })
    }

    pub fn x509_source(&self) -> &X509Source {
        &self.x509
    }

    pub fn jwt_source(&self) -> &JwtSource {
        &self.jwt
    }

    /// Current X.509-SVID snapshot. The source rotates it in the background.
    pub fn x509_svid(&self) -> Result<Arc<X509Svid>, WorkloadError> {
        self.x509.svid().map_err(WorkloadError::source)
    }

    /// Current trust bundle for one trust domain, if the Workload API
    /// provides one.
    pub fn trust_bundle(
        &self,
        trust_domain: &TrustDomain,
    ) -> Result<Option<Arc<X509Bundle>>, WorkloadError> {
        self.x509
            .bundle_for_trust_domain(trust_domain)
            .map_err(WorkloadError::source)
    }

    /// Fetches a short-lived JWT-SVID bound to the supplied audiences.
    pub async fn jwt_svid(&self, audience: &[&str]) -> Result<JwtSvid, WorkloadError> {
        self.jwt
            .fetch_jwt_svid(audience)
            .await
            .map_err(WorkloadError::source)
    }

    /// Stops both background watchers. Already acquired snapshots remain
    /// owned by their callers until dropped.
    pub async fn shutdown(&self) {
        self.x509.shutdown().await;
        self.jwt.shutdown().await;
    }
}

impl std::fmt::Debug for WorkloadIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WorkloadIdentity")
            .field("x509", &"[SPIFFE SOURCE]")
            .field("jwt", &"[SPIFFE SOURCE]")
            .finish()
    }
}
