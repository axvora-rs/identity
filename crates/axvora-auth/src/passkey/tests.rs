use super::*;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
use base64ct::{Base64UrlUnpadded, Encoding};
use sha2::{Digest, Sha256};

const RP_ID: &str = "example.test";
const ORIGIN: &str = "https://example.test";
const TENANT: &str = "acme";
const CREDENTIAL_ID: &[u8] = b"credential-id-0123456789";

fn relying_party() -> RelyingParty {
    RelyingParty::new(RP_ID, [ORIGIN]).unwrap_or_else(|error| panic!("rp: {error}"))
}

fn challenge() -> Vec<u8> {
    b"challenge-value-0123456789abcdef".to_vec()
}

fn encode_challenge(challenge: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(challenge)
}

fn client_data(kind: &str, challenge: &[u8], origin: &str, cross_origin: bool) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{}","origin":"{origin}","crossOrigin":{cross_origin}}}"#,
        encode_challenge(challenge)
    )
    .into_bytes()
}

fn create_client_data(challenge: &[u8], origin: &str) -> Vec<u8> {
    client_data("webauthn.create", challenge, origin, false)
}

fn get_client_data(challenge: &[u8], origin: &str) -> Vec<u8> {
    client_data("webauthn.get", challenge, origin, false)
}

fn auth_data(rp_id: &str, flags: u8, sign_count: u32, tail: &[u8]) -> Vec<u8> {
    let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
    data.push(flags);
    data.extend_from_slice(&sign_count.to_be_bytes());
    data.extend_from_slice(tail);
    data
}

fn registration_auth_data(
    rp_id: &str,
    flags: u8,
    sign_count: u32,
    credential_id: &[u8],
    cose_key: &[u8],
) -> Vec<u8> {
    let mut tail = vec![0u8; 16]; // AAGUID
    tail.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    tail.extend_from_slice(credential_id);
    tail.extend_from_slice(cose_key);
    auth_data(rp_id, flags, sign_count, &tail)
}

fn assertion_auth_data(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
    auth_data(rp_id, flags, sign_count, &[])
}

// --- Minimal CBOR encoder for test fixtures ---------------------------------

fn cbor_head(major: u8, value: u64) -> Vec<u8> {
    let tag = major << 5;
    if value < 24 {
        vec![tag | value as u8]
    } else if value <= u64::from(u8::MAX) {
        vec![tag | 24, value as u8]
    } else if value <= u64::from(u16::MAX) {
        let bytes = (value as u16).to_be_bytes();
        vec![tag | 25, bytes[0], bytes[1]]
    } else {
        panic!("test CBOR encoder only supports values up to u16")
    }
}

fn cbor_int(value: i64) -> Vec<u8> {
    if value >= 0 {
        cbor_head(0, value as u64)
    } else {
        cbor_head(1, (-1 - value) as u64)
    }
}

fn cbor_bytes(value: &[u8]) -> Vec<u8> {
    let mut encoded = cbor_head(2, value.len() as u64);
    encoded.extend_from_slice(value);
    encoded
}

fn cbor_text(value: &str) -> Vec<u8> {
    let mut encoded = cbor_head(3, value.len() as u64);
    encoded.extend_from_slice(value.as_bytes());
    encoded
}

fn cbor_map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut encoded = cbor_head(5, entries.len() as u64);
    for (key, value) in entries {
        encoded.extend_from_slice(key);
        encoded.extend_from_slice(value);
    }
    encoded
}

fn cose_es256(x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    cbor_map(&[
        (cbor_int(1), cbor_int(2)),
        (cbor_int(3), cbor_int(-7)),
        (cbor_int(-1), cbor_int(1)),
        (cbor_int(-2), cbor_bytes(x)),
        (cbor_int(-3), cbor_bytes(y)),
    ])
}

fn cose_ed25519(public: &[u8]) -> Vec<u8> {
    cbor_map(&[
        (cbor_int(1), cbor_int(1)),
        (cbor_int(3), cbor_int(-8)),
        (cbor_int(-1), cbor_int(6)),
        (cbor_int(-2), cbor_bytes(public)),
    ])
}

fn p256_public_key(key_pair: &EcdsaKeyPair) -> PublicKey {
    let encoded = key_pair.public_key().as_ref();
    assert_eq!(encoded.len(), 65);
    assert_eq!(encoded[0], 0x04);
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x.copy_from_slice(&encoded[1..33]);
    y.copy_from_slice(&encoded[33..65]);
    PublicKey::Es256 { x, y }
}

fn attestation_object(format: &str, statement: Vec<u8>, auth_data: &[u8]) -> Vec<u8> {
    cbor_map(&[
        (cbor_text("fmt"), cbor_text(format)),
        (cbor_text("attStmt"), statement),
        (cbor_text("authData"), cbor_bytes(auth_data)),
    ])
}

fn signed_message(auth_data: &[u8], client_data_json: &[u8]) -> Vec<u8> {
    let mut message = auth_data.to_vec();
    message.extend_from_slice(&Sha256::digest(client_data_json));
    message
}

fn register(
    rp: &RelyingParty,
    challenge: &[u8],
    origin: &str,
    auth_data: &[u8],
    format: &str,
    statement: Vec<u8>,
) -> Result<PasskeyCredential, PasskeyError> {
    let client_data_json = create_client_data(challenge, origin);
    let attestation = attestation_object(format, statement, auth_data);
    verify_registration(
        rp,
        Some(TENANT),
        b"user-handle",
        challenge,
        &Registration {
            attestation_object: &attestation,
            client_data_json: &client_data_json,
        },
        PasskeyPolicy::default(),
    )
}

fn credential_with(public_key: PublicKey, sign_count: u32) -> PasskeyCredential {
    PasskeyCredential::new(
        Some(TENANT.to_owned()),
        b"user-handle".to_vec(),
        CREDENTIAL_ID.to_vec(),
        public_key,
        sign_count,
        true,
    )
    .unwrap_or_else(|error| panic!("credential: {error}"))
}

// A test-only convenience wrapper; the arguments mirror the ceremony inputs.
#[allow(clippy::too_many_arguments)]
fn assert_assertion(
    rp: &RelyingParty,
    tenant: Option<&str>,
    challenge: &[u8],
    credential: &PasskeyCredential,
    auth_data: &[u8],
    client_data_json: &[u8],
    signature: &[u8],
    policy: PasskeyPolicy,
) -> Result<VerifiedAssertion, PasskeyError> {
    verify_assertion(
        rp,
        tenant,
        challenge,
        credential,
        &Assertion {
            credential_id: credential.credential_id(),
            authenticator_data: auth_data,
            client_data_json,
            signature,
        },
        policy,
    )
}

// --- Tests -----------------------------------------------------------------

#[test]
fn es256_registration_and_assertion_round_trip() {
    let rp = relying_party();
    let challenge = challenge();
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .unwrap_or_else(|error| panic!("pkcs8: {error:?}"));
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
        .unwrap_or_else(|error| panic!("key: {error:?}"));
    let public_key = p256_public_key(&key_pair);
    let PublicKey::Es256 { x, y } = public_key else {
        panic!("expected ES256");
    };
    let registration_auth = registration_auth_data(
        RP_ID,
        FLAG_UP | FLAG_UV | FLAG_AT,
        0,
        CREDENTIAL_ID,
        &cose_es256(&x, &y),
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
    assert_eq!(credential.credential_id(), CREDENTIAL_ID);
    assert_eq!(credential.tenant(), Some(TENANT));
    assert!(credential.user_verified());
    assert_eq!(credential.public_key(), &public_key);

    let assertion_auth = assertion_auth_data(RP_ID, FLAG_UP | FLAG_UV, 1);
    let client_data_json = get_client_data(&challenge, ORIGIN);
    let signature = key_pair
        .sign(&rng, &signed_message(&assertion_auth, &client_data_json))
        .unwrap_or_else(|error| panic!("sign: {error:?}"));
    let verified = assert_assertion(
        &rp,
        Some(TENANT),
        &challenge,
        &credential,
        &assertion_auth,
        &client_data_json,
        signature.as_ref(),
        PasskeyPolicy::default(),
    )
    .unwrap_or_else(|error| panic!("assert: {error}"));
    assert_eq!(verified.sign_count, 1);
    assert!(verified.user_verified);
}

#[test]
fn ed25519_assertion_round_trip() {
    let rp = relying_party();
    let challenge = challenge();
    let key_pair = Ed25519KeyPair::generate().unwrap_or_else(|error| panic!("key: {error:?}"));
    let public = key_pair.public_key().as_ref().to_vec();
    let public_key =
        PublicKey::Ed25519(public.clone().try_into().unwrap_or_else(|_| panic!("len")));

    let registration_auth = registration_auth_data(
        RP_ID,
        FLAG_UP | FLAG_UV | FLAG_AT,
        0,
        CREDENTIAL_ID,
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
    assert_eq!(credential.public_key(), &public_key);

    let assertion_auth = assertion_auth_data(RP_ID, FLAG_UP | FLAG_UV, 7);
    let client_data_json = get_client_data(&challenge, ORIGIN);
    let signature = key_pair.sign(&signed_message(&assertion_auth, &client_data_json));
    let verified = assert_assertion(
        &rp,
        Some(TENANT),
        &challenge,
        &credential,
        &assertion_auth,
        &client_data_json,
        signature.as_ref(),
        PasskeyPolicy::default(),
    )
    .unwrap_or_else(|error| panic!("assert: {error}"));
    assert_eq!(verified.sign_count, 7);
}

#[test]
fn relying_party_configuration_is_strict() {
    assert!(RelyingParty::new(RP_ID, [ORIGIN]).is_ok());
    assert!(RelyingParty::new(RP_ID, ["https://login.example.test"]).is_ok());
    assert!(RelyingParty::new("localhost", ["http://localhost:3000"]).is_ok());
    assert!(RelyingParty::new("https://example.test", [ORIGIN]).is_err());
    assert!(RelyingParty::new(RP_ID, ["http://example.test"]).is_err());
    assert!(RelyingParty::new(RP_ID, ["https://evil.test"]).is_err());
    assert!(RelyingParty::new(RP_ID, [ORIGIN, "https://evil.test"]).is_err());
    assert!(RelyingParty::new(RP_ID, std::iter::empty::<&str>()).is_err());
    let rp = relying_party();
    assert_eq!(rp.rp_id(), RP_ID);
    assert_eq!(rp.origins().collect::<Vec<_>>(), vec![ORIGIN]);
}

#[path = "tests/assertion.rs"]
mod assertion_tests;

#[path = "tests/attestation.rs"]
mod attestation_tests;

#[path = "tests/registration.rs"]
mod registration_tests;
