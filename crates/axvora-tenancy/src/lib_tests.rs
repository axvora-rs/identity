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
    assert!(TenantId::new("a".repeat(64)).is_ok());
    assert!(TenantId::new("a".repeat(65)).is_err());
}

#[test]
fn tenant_id_conversions_preserve_the_identifier() {
    let id = tenant_id("acme_01");
    assert_eq!(id.to_string(), "acme_01");
    assert_eq!(String::from(id), "acme_01");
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
fn store_iteration_and_removal_reflect_membership() {
    let mut store = TenantStore::new();
    let acme = tenant_id("acme");
    let other = tenant_id("other");
    store.insert(Tenant::new(acme.clone(), "Acme"));
    store.insert(Tenant::new(other.clone(), "Other"));
    assert_eq!(store.iter().count(), 2);
    assert_eq!(
        store.remove(&acme).map(|tenant| tenant.id),
        Some(acme.clone())
    );
    assert!(store.get(&acme).is_none());
    assert_eq!(
        store.iter().map(|tenant| &tenant.id).collect::<Vec<_>>(),
        vec![&other]
    );
}

#[test]
fn header_resolution_requires_the_configured_header() {
    let resolver = HeaderTenantResolver::default_header();
    assert_eq!(resolver.header(), "x-axvora-tenant");
    assert_eq!(
        HeaderTenantResolver::new("x-custom-tenant").header(),
        "x-custom-tenant"
    );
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

#[test]
fn tenancy_errors_redact_identifiers_from_diagnostics() {
    let tenant = tenant_id("secret-marker");
    let errors = [
        TenancyError::InvalidTenantId("secret-marker!".to_owned()),
        TenancyError::UnknownTenant(tenant.clone()),
        TenancyError::InactiveTenant {
            tenant: tenant.clone(),
            status: TenantStatus::Suspended,
        },
        TenancyError::CrossTenant {
            active: tenant.clone(),
            record: tenant,
        },
    ];
    for error in &errors {
        assert!(!format!("{error} {error:?} {error:#?}").contains("secret-marker"));
        assert!(format!("{error:?}").contains(&error.to_string()));
    }
    assert!(matches!(&errors[0], TenancyError::InvalidTenantId(id) if id == "secret-marker!"));
}
