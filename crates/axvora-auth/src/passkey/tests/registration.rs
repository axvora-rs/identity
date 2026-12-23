use super::*;

#[test]
fn packed_self_attestation_is_verified() {
    let rp = relying_party();
    let challenge = challenge();
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .unwrap_or_else(|error| panic!("pkcs8: {error:?}"));
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
        .unwrap_or_else(|error| panic!("key: {error:?}"));
    let PublicKey::Es256 { x, y } = p256_public_key(&key_pair) else {
        panic!("expected ES256");
    };
    let registration_auth = registration_auth_data(
        RP_ID,
        FLAG_UP | FLAG_UV | FLAG_AT,
        0,
        CREDENTIAL_ID,
        &cose_es256(&x, &y),
    );
    let client_data_json = create_client_data(&challenge, ORIGIN);
    let signature = key_pair
        .sign(&rng, &signed_message(&registration_auth, &client_data_json))
        .unwrap_or_else(|error| panic!("sign: {error:?}"));
    let statement = cbor_map(&[
        (cbor_text("alg"), cbor_int(-7)),
        (cbor_text("sig"), cbor_bytes(signature.as_ref())),
    ]);
    let attestation = attestation_object("packed", statement, &registration_auth);
    let result = verify_registration(
        &rp,
        Some(TENANT),
        b"user-handle",
        &challenge,
        &Registration {
            attestation_object: &attestation,
            client_data_json: &client_data_json,
        },
        PasskeyPolicy::default(),
    );
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn packed_attestation_with_malformed_certificate_chain_is_rejected() {
    let rp = relying_party();
    let challenge = challenge();
    let key_pair = Ed25519KeyPair::generate().unwrap_or_else(|error| panic!("key: {error:?}"));
    let public = key_pair.public_key().as_ref().to_vec();
    let registration_auth = registration_auth_data(
        RP_ID,
        FLAG_UP | FLAG_UV | FLAG_AT,
        0,
        CREDENTIAL_ID,
        &cose_ed25519(&public),
    );
    // `x5c` must be an array of certificate byte strings, not one blob.
    let statement = cbor_map(&[
        (cbor_text("alg"), cbor_int(-8)),
        (cbor_text("sig"), cbor_bytes(b"signature")),
        (cbor_text("x5c"), cbor_bytes(b"certificate")),
    ]);
    let result = register(
        &rp,
        &challenge,
        ORIGIN,
        &registration_auth,
        "packed",
        statement,
    );
    assert!(matches!(result, Err(PasskeyError::InvalidAttestation)));
}

#[test]
fn unsupported_cose_algorithm_fails_closed() {
    let rp = relying_party();
    let challenge = challenge();
    let cose = cbor_map(&[
        (cbor_int(1), cbor_int(3)),
        (cbor_int(3), cbor_int(-257)),
        (cbor_int(-1), cbor_int(1)),
        (cbor_int(-2), cbor_bytes(&[0u8; 32])),
        (cbor_int(-3), cbor_bytes(&[0u8; 32])),
    ]);
    let registration_auth =
        registration_auth_data(RP_ID, FLAG_UP | FLAG_UV | FLAG_AT, 0, CREDENTIAL_ID, &cose);
    let result = register(
        &rp,
        &challenge,
        ORIGIN,
        &registration_auth,
        "none",
        cbor_map(&[]),
    );
    assert!(matches!(result, Err(PasskeyError::UnsupportedAlgorithm)));
}

#[test]
fn large_credential_id_is_accepted() {
    let rp = relying_party();
    let challenge = challenge();
    let key_pair = Ed25519KeyPair::generate().unwrap_or_else(|error| panic!("key: {error:?}"));
    let public = key_pair.public_key().as_ref().to_vec();
    let credential_id = vec![7u8; 1000];
    let registration_auth = registration_auth_data(
        RP_ID,
        FLAG_UP | FLAG_UV | FLAG_AT,
        0,
        &credential_id,
        &cose_ed25519(&public),
    );
    let credential = register(
        &rp,
        &challenge,
        ORIGIN,
        &registration_auth,
        "none",
        cbor_map(&[]),
    )
    .unwrap_or_else(|error| panic!("register: {error}"));
    assert_eq!(credential.credential_id(), credential_id);
}
