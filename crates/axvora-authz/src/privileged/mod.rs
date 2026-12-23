//! Separation of duties and tamper-evident auditing for privileged actions.
//!
//! A privileged action is a high-impact operation (granting a role, rotating a
//! key, deleting a tenant) that requires an explicit justification and an
//! independent approval. This module models the request, enforces separation
//! of duties, and appends every decision - allowed or denied - to an
//! append-only hash chain so that later edits are detectable.
//!
//! The [`PrivilegedAudit`] trait is the seam for durable storage: the bundled
//! [`PrivilegedAuditLog`] is an in-memory hash chain, and a host can adapt its
//! own tamper-evident audit store (for example `axvora-audit`) to the trait.

mod audit;
mod duties;
mod model;
mod workflow;

pub use audit::{
    GENESIS_HASH, PrivilegedAudit, PrivilegedAuditError, PrivilegedAuditLog, PrivilegedAuditRecord,
};
pub use duties::{DutyConflict, SeparationOfDuties};
pub use model::{
    Approval, MAX_JUSTIFICATION_CHARS, PrivilegedActionOutcome, PrivilegedActionRequest,
    PrivilegedAuditEntry,
};
pub use workflow::{APPROVAL_ACTION, PrivilegedActionWorkflow};
