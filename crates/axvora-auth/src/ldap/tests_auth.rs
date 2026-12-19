use super::super::*;
use std::sync::Arc;
use tokio::{io::AsyncWriteExt, net::TcpListener};

#[tokio::test]
async fn empty_passwords_never_connect() {
    // Port 1 has no listener: reaching the network would produce a
    // different error than MissingCredentials.
    let config = LdapConfig::new("ldap://127.0.0.1:1", "dc=example")
        .unwrap_or_else(|error| panic!("{error}"));
    let authenticator = LdapAuthenticator::new(config).unwrap_or_else(|error| panic!("{error}"));
    assert!(matches!(
        authenticator.authenticate("alice", "").await,
        Err(AuthError::MissingCredentials)
    ));
    assert!(matches!(
        authenticator.authenticate("", "secret").await,
        Err(AuthError::MissingCredentials)
    ));
}

type Directory = Arc<BTreeMap<String, BTreeMap<String, Vec<String>>>>;

fn attribute_values(attributes: &BTreeMap<String, Vec<String>>, name: &str) -> String {
    attributes
        .get(name)
        .and_then(|values| values.first())
        .cloned()
        .unwrap_or_default()
}

fn bind_response(id: i64, code: u8) -> Vec<u8> {
    sequence(&[
        integer(id),
        tlv(
            0x61,
            &[enumerated(code), octet_string(b""), octet_string(b"")].concat(),
        ),
    ])
}

fn search_entry(id: i64, dn: &str, attributes: &BTreeMap<String, Vec<String>>) -> Vec<u8> {
    let mut list = Vec::new();
    for (name, values) in attributes {
        if name == "userpassword" {
            continue;
        }
        let values = tlv(
            0x31,
            &values
                .iter()
                .map(|value| octet_string(value.as_bytes()))
                .collect::<Vec<_>>()
                .concat(),
        );
        list.push(sequence(&[octet_string(name.as_bytes()), values]));
    }
    sequence(&[
        integer(id),
        tlv(
            0x64,
            &[octet_string(dn.as_bytes()), sequence(&list)].concat(),
        ),
    ])
}

fn search_done(id: i64, code: u8) -> Vec<u8> {
    sequence(&[
        integer(id),
        tlv(
            0x65,
            &[enumerated(code), octet_string(b""), octet_string(b"")].concat(),
        ),
    ])
}

fn decode_filter(tag: u8, content: &[u8]) -> Filter {
    let mut reader = BerReader::new(content);
    match tag {
        0xa3 => {
            let (_, attribute) = reader.read_tlv().unwrap_or((0, b""));
            let (_, value) = reader.read_tlv().unwrap_or((0, b""));
            Filter::Equality {
                attribute: String::from_utf8_lossy(attribute).into_owned(),
                value: String::from_utf8_lossy(value).into_owned(),
            }
        }
        0x87 => Filter::Presence(String::from_utf8_lossy(content).into_owned()),
        0xa0 | 0xa1 => {
            let mut filters = Vec::new();
            while let Some((tag, content)) = reader.read_tlv() {
                filters.push(decode_filter(tag, content));
            }
            if tag == 0xa0 {
                Filter::And(filters)
            } else {
                Filter::Or(filters)
            }
        }
        _ => {
            let (tag, content) = reader.read_tlv().unwrap_or((0, b""));
            Filter::Not(Box::new(decode_filter(tag, content)))
        }
    }
}

async fn handle_connection(
    stream: &mut TcpStream,
    directory: &BTreeMap<String, BTreeMap<String, Vec<String>>>,
    service: &(String, String),
) -> Result<(), AuthError> {
    loop {
        let (id, tag, content) = read_message(stream).await?;
        let mut reader = BerReader::new(&content);
        match tag {
            0x60 => {
                let _version = reader.read_integer();
                let (_, dn) = reader.read_tlv().unwrap_or((0, b""));
                let (_, password) = reader.read_tlv().unwrap_or((0, b""));
                let dn = String::from_utf8_lossy(dn).into_owned();
                let password = String::from_utf8_lossy(password).into_owned();
                let service_ok = dn == service.0 && password == service.1;
                let user_ok = directory.get(&dn).is_some_and(|attributes| {
                    attribute_values(attributes, "userpassword") == password
                });
                let code = if service_ok || user_ok { 0 } else { 49 };
                stream
                    .write_all(&bind_response(id, code))
                    .await
                    .map_err(|source| {
                        AuthError::provider_failure(source, "write fake LDAP response")
                    })?;
            }
            0x63 => {
                let (_, base) = reader.read_tlv().unwrap_or((0, b""));
                let base = String::from_utf8_lossy(base).into_owned();
                reader.read_tlv(); // scope
                reader.read_tlv(); // derefAliases
                reader.read_tlv(); // sizeLimit
                reader.read_tlv(); // timeLimit
                reader.read_tlv(); // typesOnly
                let (tag, filter) = reader.read_tlv().unwrap_or((0, b""));
                let filter = decode_filter(tag, filter);
                for (dn, attributes) in directory {
                    if dn.ends_with(&base) && filter.matches(attributes) {
                        stream
                            .write_all(&search_entry(id, dn, attributes))
                            .await
                            .map_err(|source| {
                                AuthError::provider_failure(source, "write fake LDAP response")
                            })?;
                    }
                }
                stream
                    .write_all(&search_done(id, 0))
                    .await
                    .map_err(|source| {
                        AuthError::provider_failure(source, "write fake LDAP response")
                    })?;
            }
            _ => return Ok(()),
        }
    }
}

async fn serve(listener: TcpListener, directory: Directory, service: (String, String)) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let directory = Arc::clone(&directory);
        let service = service.clone();
        tokio::spawn(async move {
            let _ = handle_connection(&mut stream, &directory, &service).await;
        });
    }
}

#[tokio::test]
async fn authenticates_against_a_mock_ldap_directory() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|error| panic!("{error}"))
        .port();
    let directory: Directory = Arc::new(BTreeMap::from([
        (
            "uid=alice,ou=people,dc=example,dc=test".to_owned(),
            BTreeMap::from([
                ("objectclass".to_owned(), vec!["person".to_owned()]),
                ("uid".to_owned(), vec!["alice".to_owned()]),
                ("mail".to_owned(), vec!["alice@example.test".to_owned()]),
                (
                    "memberof".to_owned(),
                    vec!["cn=admins,ou=groups,dc=example,dc=test".to_owned()],
                ),
                ("userpassword".to_owned(), vec!["alice-pass".to_owned()]),
            ]),
        ),
        (
            "uid=bob,ou=people,dc=example,dc=test".to_owned(),
            BTreeMap::from([
                ("objectclass".to_owned(), vec!["person".to_owned()]),
                ("uid".to_owned(), vec!["bob".to_owned()]),
                ("userpassword".to_owned(), vec!["bob-pass".to_owned()]),
            ]),
        ),
    ]));
    tokio::spawn(serve(
        listener,
        Arc::clone(&directory),
        (
            "cn=admin,dc=example,dc=test".to_owned(),
            "admin-pass".to_owned(),
        ),
    ));

    let config = LdapConfig::new(
        format!("ldap://127.0.0.1:{port}"),
        "ou=people,dc=example,dc=test",
    )
    .unwrap_or_else(|error| panic!("{error}"))
    .with_service_account("cn=admin,dc=example,dc=test", "admin-pass")
    .with_user_filter("(&(objectClass=person)(uid={user}))");
    let authenticator = LdapAuthenticator::new(config).unwrap_or_else(|error| panic!("{error}"));

    let principal = authenticator
        .authenticate("alice", "alice-pass")
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(principal.subject, "alice");
    assert!(
        principal
            .roles
            .contains("cn=admins,ou=groups,dc=example,dc=test")
    );
    assert_eq!(
        principal.attributes.get("email"),
        Some(&serde_json::json!("alice@example.test"))
    );

    assert!(matches!(
        authenticator.authenticate("alice", "wrong").await,
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        authenticator.authenticate("mallory", "x").await,
        Err(AuthError::InvalidCredentials)
    ));
    // Escaped filter input cannot widen the search.
    assert!(matches!(
        authenticator.authenticate("alice)(uid=*", "x").await,
        Err(AuthError::InvalidCredentials)
    ));
    assert_eq!(
        authenticator
            .authenticate("bob", "bob-pass")
            .await
            .unwrap_or_else(|error| panic!("{error}"))
            .subject,
        "bob"
    );
}
