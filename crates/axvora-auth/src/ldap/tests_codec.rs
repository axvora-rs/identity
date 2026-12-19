use super::super::*;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn filter_values_are_escaped_per_rfc_4515() {
    assert_eq!(escape_filter_value("*"), "\\2a");
    assert_eq!(escape_filter_value("("), "\\28");
    assert_eq!(escape_filter_value(")"), "\\29");
    assert_eq!(escape_filter_value("\\"), "\\5c");
    assert_eq!(escape_filter_value("\0"), "\\00");
    assert_eq!(escape_filter_value("a*b(c)d\\e"), "a\\2ab\\28c\\29d\\5ce");
    assert_eq!(escape_filter_value("plain-value"), "plain-value");
    assert_eq!(escape_filter_value("ümlaut"), "ümlaut");
}

#[test]
fn bind_request_encoding_matches_the_ldap_layout() {
    assert_eq!(
        hex(&bind_request(1, "", "")),
        "300c020101600702010304008000"
    );
    let admin = bind_request(2, "cn=admin", "secret");
    assert!(hex(&admin).starts_with("301a0201026015"));
    assert!(hex(&admin).ends_with("8006736563726574"));
}

#[test]
fn filters_parse_and_encode() {
    let filter = Filter::parse("(uid=alice)").unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        filter,
        Filter::Equality {
            attribute: "uid".to_owned(),
            value: "alice".to_owned()
        }
    );
    assert_eq!(hex(&filter.encode()), "a30c04037569640405616c696365");

    let presence = Filter::parse("(mail=*)").unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(presence, Filter::Presence("mail".to_owned()));
    assert_eq!(hex(&presence.encode()), "87046d61696c");

    let compound = Filter::parse("(&(objectClass=person)(|(uid=a)(uid=b))(!(disabled=TRUE)))")
        .unwrap_or_else(|error| panic!("{error}"));
    let encoded = hex(&compound.encode());
    assert!(encoded.starts_with("a0"));
    assert!(encoded.contains("a1"));
    assert!(encoded.contains("a2"));

    assert!(Filter::parse("uid=alice").is_err());
    assert!(Filter::parse("(uid=alice").is_err());
    assert!(Filter::parse("(uid=\\zz)").is_err());
    assert!(Filter::parse("(&)").is_err());
}

#[test]
fn escaped_values_round_trip() {
    let injected = escape_filter_value("alice)(uid=*");
    assert!(!injected.contains('(') && !injected.contains(')') && !injected.contains('*'));
    let filter =
        Filter::parse(&format!("(uid={injected})")).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        filter,
        Filter::Equality {
            attribute: "uid".to_owned(),
            value: "alice)(uid=*".to_owned()
        }
    );
    assert!(hex(&filter.encode()).starts_with("a3130403756964"));
}

#[test]
fn attribute_map_builds_a_principal() {
    let attributes = BTreeMap::from([
        ("uid".to_owned(), vec!["alice".to_owned()]),
        ("mail".to_owned(), vec!["alice@example.test".to_owned()]),
        ("displayname".to_owned(), vec!["Alice".to_owned()]),
        (
            "memberof".to_owned(),
            vec!["cn=admins,ou=groups,dc=example,dc=test".to_owned()],
        ),
    ]);
    let principal = LdapAttributeMap::default()
        .principal("uid=alice,ou=people,dc=example,dc=test", &attributes)
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(principal.subject, "alice");
    assert_eq!(
        principal.attributes.get("email"),
        Some(&serde_json::json!("alice@example.test"))
    );
    assert_eq!(
        principal.attributes.get("name"),
        Some(&serde_json::json!("Alice"))
    );
    assert!(
        principal
            .roles
            .contains("cn=admins,ou=groups,dc=example,dc=test")
    );
    assert_eq!(
        principal.attributes.get("dn"),
        Some(&serde_json::json!("uid=alice,ou=people,dc=example,dc=test"))
    );

    // The subject falls back to the DN and a tenant attribute is honored.
    let map = LdapAttributeMap {
        tenant: Some("division".to_owned()),
        ..LdapAttributeMap::default()
    };
    let attributes = BTreeMap::from([("division".to_owned(), vec!["acme".to_owned()])]);
    let principal = map
        .principal("cn=service,dc=example", &attributes)
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(principal.subject, "cn=service,dc=example");
    assert_eq!(principal.tenant.as_deref(), Some("acme"));
}

#[test]
fn configuration_is_validated_and_redacted() {
    let config = LdapConfig::new("ldap://127.0.0.1:389", "dc=example")
        .unwrap_or_else(|error| panic!("{error}"))
        .with_service_account("cn=admin,dc=example", "admin-secret");
    assert!(!format!("{config:?}").contains("admin-secret"));
    assert!(format!("{config:?}").contains("[REDACTED]"));

    let mut credential_url = LdapConfig::new("ldap://directory.example", "dc=example")
        .unwrap_or_else(|error| panic!("{error}"));
    credential_url.url = "ldap://service:directory-secret@directory.example".to_owned();
    credential_url.bind_dn = Some("cn=service,directory-secret".to_owned());
    credential_url.base_dn = "dc=directory-secret".to_owned();
    credential_url.user_filter = "(uid=directory-secret{user})".to_owned();
    let debug = format!("{credential_url:?}");
    let error = credential_url
        .address()
        .err()
        .map(|error| format!("{error:?} {error}"))
        .unwrap_or_default();
    assert!(!debug.contains("directory-secret"));
    assert!(!error.contains("directory-secret"));
    assert!(debug.contains("[REDACTED]"));

    assert!(LdapConfig::new("ldaps://directory.example", "dc=example").is_err());
    assert!(
        LdapConfig::new(
            "ldap://service:directory-secret@directory.example",
            "dc=example"
        )
        .err()
        .is_some_and(|error| !format!("{error:?} {error}").contains("directory-secret"))
    );
    assert!(LdapConfig::new("http://directory.example", "dc=example").is_err());
    assert!(LdapConfig::new("ldap://directory.example", "").is_err());
    assert!(
        LdapConfig::new("ldap://directory.example", "dc=example")
            .map(|config| config.validate())
            .unwrap_or(Ok(()))
            .is_err()
    );
    let remote = LdapConfig::new("ldap://directory.example", "dc=example")
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(LdapAuthenticator::new(remote.clone()).is_err());
    assert!(LdapAuthenticator::new(remote.with_insecure_plaintext()).is_ok());
    assert!(
        LdapConfig::new("ldap://127.0.0.1", "dc=example")
            .and_then(|config| config.with_user_filter("(uid=alice)").validate())
            .is_err(),
        "the user filter needs a {{user}} placeholder"
    );
}
