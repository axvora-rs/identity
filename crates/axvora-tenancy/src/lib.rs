//! Multi-tenancy contracts and isolation guards.
//!
//! Every tenant-owned record must carry a [`TenantId`]. Use cases must call
//! [`ensure_tenant`] before returning or mutating a record, and tenant
//! resolution must be explicit rather than inferred from mutable request data.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// A validated tenant identifier.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TenantId(String);

impl TenantId {
    pub fn new(value: impl Into<String>) -> Result<Self, TenancyError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 64
            || !value.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_".contains(&byte)
            })
        {
            return Err(TenancyError::InvalidTenantId(value));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for TenantId {
    type Error = TenancyError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<TenantId> for String {
    fn from(value: TenantId) -> Self {
        value.0
    }
}

impl std::fmt::Display for TenantId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Lifecycle state of a tenant.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TenantStatus {
    Active,
    Suspended,
    Archived,
}

impl TenantStatus {
    pub fn allows_requests(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// Stored tenant metadata. It never contains credentials.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Tenant {
    pub id: TenantId,
    pub name: String,
    pub status: TenantStatus,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, Value>,
}

impl Tenant {
    pub fn new(id: TenantId, name: impl Into<String>) -> Self {
        Self {
            id,
            name: name.into(),
            status: TenantStatus::Active,
            attributes: BTreeMap::new(),
        }
    }

    pub fn with_status(mut self, status: TenantStatus) -> Self {
        self.status = status;
        self
    }
}

/// An in-memory tenant directory suitable for tests and single-process hosts.
#[derive(Clone, Debug, Default)]
pub struct TenantStore {
    tenants: BTreeMap<TenantId, Tenant>,
}

impl TenantStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, tenant: Tenant) -> Option<Tenant> {
        self.tenants.insert(tenant.id.clone(), tenant)
    }

    pub fn get(&self, id: &TenantId) -> Option<&Tenant> {
        self.tenants.get(id)
    }

    pub fn remove(&mut self, id: &TenantId) -> Option<Tenant> {
        self.tenants.remove(id)
    }

    /// Returns a tenant only when it exists and accepts requests.
    pub fn require_active(&self, id: &TenantId) -> Result<&Tenant, TenancyError> {
        let tenant = self
            .get(id)
            .ok_or_else(|| TenancyError::UnknownTenant(id.clone()))?;
        if !tenant.status.allows_requests() {
            return Err(TenancyError::InactiveTenant {
                tenant: id.clone(),
                status: tenant.status,
            });
        }
        Ok(tenant)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Tenant> {
        self.tenants.values()
    }
}

/// Resolves the current tenant from trusted request metadata.
pub trait TenantResolver: Send + Sync {
    fn resolve(&self, metadata: &BTreeMap<String, String>) -> Result<TenantId, TenancyError>;
}

/// Resolves a tenant from a configured request header.
#[derive(Clone, Debug)]
pub struct HeaderTenantResolver {
    header: String,
}

impl HeaderTenantResolver {
    pub fn new(header: impl Into<String>) -> Self {
        Self {
            header: header.into(),
        }
    }

    pub fn default_header() -> Self {
        Self::new("x-axvora-tenant")
    }

    pub fn header(&self) -> &str {
        &self.header
    }
}

impl TenantResolver for HeaderTenantResolver {
    fn resolve(&self, metadata: &BTreeMap<String, String>) -> Result<TenantId, TenancyError> {
        let value = metadata
            .get(&self.header)
            .ok_or(TenancyError::MissingTenant)?;
        TenantId::new(value.clone())
    }
}

/// The resolved tenant for the current unit of work.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TenantContext {
    pub tenant: TenantId,
}

impl TenantContext {
    pub fn new(tenant: TenantId) -> Self {
        Self { tenant }
    }

    pub fn tenant(&self) -> &TenantId {
        &self.tenant
    }
}

/// Implemented by tenant-owned records.
pub trait TenantScoped {
    fn tenant_id(&self) -> &TenantId;
}

/// Ensures a record belongs to the active tenant before it is returned or
/// mutated. Missing tenant metadata is rejected for tenant-owned records.
pub fn ensure_tenant(
    context: &TenantContext,
    record: &impl TenantScoped,
) -> Result<(), TenancyError> {
    if record.tenant_id() == context.tenant() {
        Ok(())
    } else {
        Err(TenancyError::CrossTenant {
            active: context.tenant.clone(),
            record: record.tenant_id().clone(),
        })
    }
}

/// Errors raised by tenant resolution and isolation checks.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum TenancyError {
    #[error("tenant identifier `{0}` is invalid")]
    InvalidTenantId(String),
    #[error("tenant `{0}` does not exist")]
    UnknownTenant(TenantId),
    #[error("tenant `{tenant}` is not active (status: {status:?})")]
    InactiveTenant {
        tenant: TenantId,
        status: TenantStatus,
    },
    #[error("the request does not identify a tenant")]
    MissingTenant,
    #[error("record belongs to tenant `{record}`, not the active tenant `{active}`")]
    CrossTenant { active: TenantId, record: TenantId },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenant_id(value: &str) -> TenantId {
        TenantId::new(value).unwrap_or_else(|error| panic!("{error}"))
    }

    struct Record {
        tenant: TenantId,
    }

    impl TenantScoped for Record {
        fn tenant_id(&self) -> &TenantId {
            &self.tenant
        }
    }

    #[test]
    fn tenant_ids_are_restricted() {
        assert!(TenantId::new("acme").is_ok());
        assert!(TenantId::new("acme-01").is_ok());
        assert!(TenantId::new("").is_err());
        assert!(TenantId::new("Acme").is_err());
        assert!(TenantId::new("acme/../other").is_err());
    }

    #[test]
    fn store_requires_active_tenants() {
        let mut store = TenantStore::new();
        let acme = tenant_id("acme");
        store.insert(Tenant::new(acme.clone(), "Acme"));
        assert!(store.require_active(&acme).is_ok());

        store.insert(Tenant::new(acme.clone(), "Acme").with_status(TenantStatus::Suspended));
        assert!(matches!(
            store.require_active(&acme),
            Err(TenancyError::InactiveTenant { .. })
        ));
    }

    #[test]
    fn header_resolution_requires_the_configured_header() {
        let resolver = HeaderTenantResolver::default_header();
        let metadata = BTreeMap::from([("x-axvora-tenant".to_owned(), "acme".to_owned())]);
        assert_eq!(
            resolver
                .resolve(&metadata)
                .unwrap_or_else(|error| panic!("{error}"))
                .as_str(),
            "acme"
        );
        assert_eq!(
            resolver.resolve(&BTreeMap::new()),
            Err(TenancyError::MissingTenant)
        );
    }

    #[test]
    fn cross_tenant_records_are_rejected() {
        let acme = TenantContext::new(tenant_id("acme"));
        let same = Record {
            tenant: tenant_id("acme"),
        };
        let other = Record {
            tenant: tenant_id("other"),
        };
        assert!(ensure_tenant(&acme, &same).is_ok());
        assert!(matches!(
            ensure_tenant(&acme, &other),
            Err(TenancyError::CrossTenant { .. })
        ));
    }
}
