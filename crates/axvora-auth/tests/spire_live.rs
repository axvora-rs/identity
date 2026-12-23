//! Live SPIFFE Workload API conformance.
//!
//! Requires a disposable SPIRE agent and `SPIFFE_ENDPOINT_SOCKET`.

#![cfg(feature = "spiffe")]

use std::error::Error;

use axvora_auth::WorkloadIdentity;
use spiffe::TrustDomain;

#[tokio::test]
#[ignore = "requires a disposable SPIRE agent"]
async fn spire_issues_x509_and_jwt_svids_and_trust_bundles() -> Result<(), Box<dyn Error>> {
    let identity = WorkloadIdentity::connect().await?;
    let svid = identity.x509_svid()?;
    assert_eq!(svid.spiffe_id().trust_domain().to_string(), "axvora.test");
    assert!(
        svid.spiffe_id()
            .to_string()
            .starts_with("spiffe://axvora.test/workload/")
    );
    assert!(!svid.cert_chain().is_empty());
    let bundle = identity.trust_bundle(&TrustDomain::new("axvora.test")?)?;
    assert!(bundle.is_some());

    let jwt_svid = identity.jwt_svid(&["axvora-test-audience"]).await?;
    assert_eq!(
        jwt_svid.spiffe_id().trust_domain().to_string(),
        "axvora.test"
    );
    assert!(!jwt_svid.token().is_empty());
    identity.shutdown().await;
    Ok(())
}
