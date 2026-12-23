use super::*;

#[test]
fn challenge_mismatch_is_rejected() {
    let rp = relying_party();
    let challenge = challenge();
    let credential = credential_with(PublicKey::Ed25519([9u8; 32]), 0);
    let assertion_auth = assertion_auth_data(RP_ID, FLAG_UP | FLAG_UV, 1);
    let client_data_json = get_client_data(b"a-different-challenge", ORIGIN);
    let result = assert_assertion(
        &rp,
        Some(TENANT),
        &challenge,
        &credential,
        &assertion_auth,
        &client_data_json,
        b"signature",
        PasskeyPolicy::default(),
    );
    assert!(matches!(result, Err(PasskeyError::ChallengeMismatch)));
}

#[test]
fn origin_mismatch_is_rejected() {
    let rp = relying_party();
    let challenge = challenge();
    let credential = credential_with(PublicKey::Ed25519([9u8; 32]), 0);
    let assertion_auth = assertion_auth_data(RP_ID, FLAG_UP | FLAG_UV, 1);
    let client_data_json = get_client_data(&challenge, "https://evil.test");
    let result = assert_assertion(
        &rp,
        Some(TENANT),
        &challenge,
        &credential,
        &assertion_auth,
        &client_data_json,
        b"signature",
        PasskeyPolicy::default(),
    );
    assert!(matches!(result, Err(PasskeyError::OriginMismatch)));
}

#[test]
fn rp_id_hash_mismatch_is_rejected() {
    let rp = relying_party();
    let challenge = challenge();
    let credential = credential_with(PublicKey::Ed25519([9u8; 32]), 0);
    let assertion_auth = assertion_auth_data("other.test", FLAG_UP | FLAG_UV, 1);
    let client_data_json = get_client_data(&challenge, ORIGIN);
    let result = assert_assertion(
        &rp,
        Some(TENANT),
        &challenge,
        &credential,
        &assertion_auth,
        &client_data_json,
        b"signature",
        PasskeyPolicy::default(),
    );
    assert!(matches!(result, Err(PasskeyError::RpIdMismatch)));
}

#[test]
fn tampered_signature_is_rejected() {
    let rp = relying_party();
    let challenge = challenge();
    let key_pair = Ed25519KeyPair::generate().unwrap_or_else(|error| panic!("key: {error:?}"));
    let public: [u8; 32] = key_pair
        .public_key()
        .as_ref()
        .try_into()
        .unwrap_or_else(|_| panic!("len"));
    let credential = credential_with(PublicKey::Ed25519(public), 0);
    let assertion_auth = assertion_auth_data(RP_ID, FLAG_UP | FLAG_UV, 1);
    let client_data_json = get_client_data(&challenge, ORIGIN);
    let mut signature = key_pair
        .sign(&signed_message(&assertion_auth, &client_data_json))
        .as_ref()
        .to_vec();
    signature[0] ^= 0xff;
    let result = assert_assertion(
        &rp,
        Some(TENANT),
        &challenge,
        &credential,
        &assertion_auth,
        &client_data_json,
        &signature,
        PasskeyPolicy::default(),
    );
    assert!(matches!(result, Err(PasskeyError::InvalidSignature)));
}

#[test]
fn credential_id_mismatch_is_rejected() {
    let rp = relying_party();
    let challenge = challenge();
    let credential = credential_with(PublicKey::Ed25519([9u8; 32]), 0);
    let assertion_auth = assertion_auth_data(RP_ID, FLAG_UP | FLAG_UV, 1);
    let client_data_json = get_client_data(&challenge, ORIGIN);
    let result = verify_assertion(
        &rp,
        Some(TENANT),
        &challenge,
        &credential,
        &Assertion {
            credential_id: b"a-different-credential-id",
            authenticator_data: &assertion_auth,
            client_data_json: &client_data_json,
            signature: b"signature",
        },
        PasskeyPolicy::default(),
    );
    assert!(matches!(result, Err(PasskeyError::CredentialIdMismatch)));
}

#[test]
fn user_verification_and_presence_are_enforced() {
    let rp = relying_party();
    let challenge = challenge();
    let credential = credential_with(PublicKey::Ed25519([9u8; 32]), 0);
    let client_data_json = get_client_data(&challenge, ORIGIN);

    let presence_only = assertion_auth_data(RP_ID, FLAG_UP, 1);
    let result = assert_assertion(
        &rp,
        Some(TENANT),
        &challenge,
        &credential,
        &presence_only,
        &client_data_json,
        b"signature",
        PasskeyPolicy::default(),
    );
    assert!(matches!(
        result,
        Err(PasskeyError::UserVerificationRequired)
    ));

    let no_presence = assertion_auth_data(RP_ID, FLAG_UV, 1);
    let result = assert_assertion(
        &rp,
        Some(TENANT),
        &challenge,
        &credential,
        &no_presence,
        &client_data_json,
        b"signature",
        PasskeyPolicy {
            require_user_verification: false,
        },
    );
    assert!(matches!(result, Err(PasskeyError::UserPresenceRequired)));
}

#[test]
fn counter_regression_is_rejected() {
    let rp = relying_party();
    let challenge = challenge();
    let key_pair = Ed25519KeyPair::generate().unwrap_or_else(|error| panic!("key: {error:?}"));
    let public: [u8; 32] = key_pair
        .public_key()
        .as_ref()
        .try_into()
        .unwrap_or_else(|_| panic!("len"));
    let credential = credential_with(PublicKey::Ed25519(public), 5);
    let assertion_auth = assertion_auth_data(RP_ID, FLAG_UP | FLAG_UV, 5);
    let client_data_json = get_client_data(&challenge, ORIGIN);
    let signature = key_pair.sign(&signed_message(&assertion_auth, &client_data_json));
    let result = assert_assertion(
        &rp,
        Some(TENANT),
        &challenge,
        &credential,
        &assertion_auth,
        &client_data_json,
        signature.as_ref(),
        PasskeyPolicy::default(),
    );
    assert!(matches!(result, Err(PasskeyError::CounterRegression)));

    let mut credential = credential;
    assert!(matches!(
        credential.update_sign_count(5),
        Err(PasskeyError::CounterRegression)
    ));
    assert_eq!(credential.sign_count(), 5);
    assert!(credential.update_sign_count(6).is_ok());
    assert_eq!(credential.sign_count(), 6);
}

#[test]
fn cross_origin_client_data_is_rejected() {
    let rp = relying_party();
    let challenge = challenge();
    let credential = credential_with(PublicKey::Ed25519([9u8; 32]), 0);
    let assertion_auth = assertion_auth_data(RP_ID, FLAG_UP | FLAG_UV, 1);
    let client_data_json = client_data("webauthn.get", &challenge, ORIGIN, true);
    let result = assert_assertion(
        &rp,
        Some(TENANT),
        &challenge,
        &credential,
        &assertion_auth,
        &client_data_json,
        b"signature",
        PasskeyPolicy::default(),
    );
    assert!(matches!(result, Err(PasskeyError::CrossOriginNotAllowed)));
}

#[test]
fn credentials_are_isolated_by_tenant() {
    let rp = relying_party();
    let challenge = challenge();
    let credential = credential_with(PublicKey::Ed25519([9u8; 32]), 0);
    let assertion_auth = assertion_auth_data(RP_ID, FLAG_UP | FLAG_UV, 1);
    let client_data_json = get_client_data(&challenge, ORIGIN);
    for tenant in [Some("other"), None] {
        let result = assert_assertion(
            &rp,
            tenant,
            &challenge,
            &credential,
            &assertion_auth,
            &client_data_json,
            b"signature",
            PasskeyPolicy::default(),
        );
        assert!(matches!(result, Err(PasskeyError::TenantMismatch)));
    }
}

#[test]
fn client_data_type_is_enforced() {
    let rp = relying_party();
    let challenge = challenge();
    let credential = credential_with(PublicKey::Ed25519([9u8; 32]), 0);
    let assertion_auth = assertion_auth_data(RP_ID, FLAG_UP | FLAG_UV, 1);
    let client_data_json = create_client_data(&challenge, ORIGIN);
    let result = assert_assertion(
        &rp,
        Some(TENANT),
        &challenge,
        &credential,
        &assertion_auth,
        &client_data_json,
        b"signature",
        PasskeyPolicy::default(),
    );
    assert!(matches!(
        result,
        Err(PasskeyError::UnexpectedClientDataType)
    ));
}

#[test]
fn oversized_inputs_are_rejected() {
    let rp = relying_party();
    let challenge = challenge();
    let credential = credential_with(PublicKey::Ed25519([9u8; 32]), 0);
    let assertion_auth = assertion_auth_data(RP_ID, FLAG_UP | FLAG_UV, 1);
    let client_data_json = get_client_data(&challenge, ORIGIN);
    let oversized = vec![0u8; 5000];
    let result = assert_assertion(
        &rp,
        Some(TENANT),
        &challenge,
        &credential,
        &oversized,
        &client_data_json,
        b"signature",
        PasskeyPolicy::default(),
    );
    assert!(matches!(result, Err(PasskeyError::InputTooLarge)));

    let malformed = b"not-json";
    let result = assert_assertion(
        &rp,
        Some(TENANT),
        &challenge,
        &credential,
        &assertion_auth,
        malformed,
        b"signature",
        PasskeyPolicy::default(),
    );
    assert!(matches!(result, Err(PasskeyError::MalformedClientData)));
}

#[test]
fn credential_debug_redacts_identifiers() {
    let credential = credential_with(PublicKey::Ed25519([9u8; 32]), 0);
    let rendered = format!("{credential:?}");
    assert!(!rendered.contains(TENANT));
    assert!(!rendered.contains("user-handle"));
    assert!(!rendered.contains("credential-id"));
    assert!(rendered.contains("Ed25519"));
}
