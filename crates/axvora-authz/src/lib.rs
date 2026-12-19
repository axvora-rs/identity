//! Deny-by-default authorization for AXVORA capabilities.
//!
//! Authorization is enforced in use cases, never by exposing database entities
//! directly. The crate models a subject, an action, and a resource; policies
//! return an explicit [`Decision`]. Cross-tenant access is denied unless the
//! configured policy opts into multi-tenant administration.

mod error;
mod model;
mod policy;

pub use error::AuthorizationError;
pub use model::{AuthorizationRequest, Decision, Outcome, Permission, Resource, Subject};
pub use policy::{
    AbacPolicy, AbacRule, AttributeRule, Authorizer, PolicyChain, RbacPolicy, Role,
    ensure_same_tenant,
};

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
