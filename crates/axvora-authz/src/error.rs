use std::fmt;

use thiserror::Error;

/// Errors raised while constructing permissions or enforcing boundaries.
#[derive(Clone, Eq, PartialEq, Error)]
pub enum AuthorizationError {
    #[error("permission must use a `resource:action` form with safe lowercase segments")]
    InvalidPermission(String),
    #[error("cross-tenant access is not permitted")]
    CrossTenant { left: String, right: String },
}

impl fmt::Debug for AuthorizationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Keep caller-provided identifiers available for typed handling only.
        formatter
            .debug_tuple("AuthorizationError")
            .field(&self.to_string())
            .finish()
    }
}
