//! Live LDAP conformance against a disposable loopback directory.
//!
//! Requires AXVORA_LDAP_TEST_URL, AXVORA_LDAP_TEST_BIND_DN and
//! AXVORA_LDAP_TEST_BIND_PASSWORD. The directory must contain the synthetic
//! entries described below the test. Run with
//! cargo test -p axvora-auth --features ldap --test ldap_live -- --ignored.

#![cfg(feature = "ldap")]

use std::net::SocketAddr;

use axvora_auth::{AuthError, LdapAuthenticator, LdapConfig};

fn required_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("missing required environment variable {name}"))
}

#[tokio::test]
#[ignore = "requires a disposable LDAP directory with the synthetic fixture"]
async fn authenticates_against_disposable_ldap() {
    let url = required_env("AXVORA_LDAP_TEST_URL");
    let address: SocketAddr = url
        .strip_prefix("ldap://")
        .and_then(|address| address.parse().ok())
        .unwrap_or_else(|| panic!("LDAP test URL must contain a loopback socket address"));
    assert!(address.ip().is_loopback(), "LDAP test must use loopback");

    let config = LdapConfig::new(url, "ou=people,dc=example,dc=test")
        .unwrap_or_else(|error| panic!("invalid LDAP configuration: {error}"))
        .with_service_account(
            required_env("AXVORA_LDAP_TEST_BIND_DN"),
            required_env("AXVORA_LDAP_TEST_BIND_PASSWORD"),
        )
        .with_user_filter("(&(objectClass=person)(uid={user})(uid=alice))");
    let authenticator = LdapAuthenticator::new(config).unwrap_or_else(|error| panic!("{error}"));

    let principal = authenticator
        .authenticate("alice", "fixture-alice-password")
        .await
        .unwrap_or_else(|error| panic!("valid login failed: {error}"));
    assert_eq!(principal.subject, "alice");
    assert_eq!(
        principal.attributes.get("email"),
        Some(&serde_json::json!("alice@example.test"))
    );
    assert_eq!(
        principal.attributes.get("name"),
        Some(&serde_json::json!("Alice Example"))
    );
    assert!(matches!(
        authenticator.authenticate("alice", "incorrect").await,
        Err(AuthError::InvalidCredentials)
    ));
    // An unescaped '*' would match Alice's uid and accept her password.
    assert!(matches!(
        authenticator
            .authenticate("*", "fixture-alice-password")
            .await,
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        authenticator
            .authenticate("alice)(uid=*", "fixture-alice-password")
            .await,
        Err(AuthError::InvalidCredentials)
    ));
}

// Fixture contract
//
// Base DN: ou=people,dc=example,dc=test
// Entry DN: uid=alice,ou=people,dc=example,dc=test
// objectClass: person (or a subclass)
// uid: alice
// cn: Alice Example
// sn: Example
// displayName: Alice Example
// mail: alice@example.test
// userPassword: fixture-alice-password
