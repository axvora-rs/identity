use super::*;
use aws_lc_rs::signature::KeyPair as _;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};

const AAGUID_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4];

struct TestAttestation {
    root_der: Vec<u8>,
    leaf_der: Vec<u8>,
    leaf_key: KeyPair,
}

fn generate_attestation(aaguid: &[u8; 16]) -> TestAttestation {
    let fail = |error: rcgen::Error| panic!("rcgen: {error}");
    let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap_or_else(|e| panic!("{e}"));
    let mut root_params =
        CertificateParams::new(Vec::<String>::new()).unwrap_or_else(|e| panic!("{e}"));
    root_params
        .distinguished_name
        .push(DnType::CommonName, "AXVORA Test FIDO Root");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root_certificate = root_params.self_signed(&root_key).unwrap_or_else(fail);

    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap_or_else(|e| panic!("{e}"));
    let mut leaf_params =
        CertificateParams::new(Vec::<String>::new()).unwrap_or_else(|e| panic!("{e}"));
    leaf_params
        .distinguished_name
        .push(DnType::CountryName, "US");
    leaf_params
        .distinguished_name
        .push(DnType::OrganizationName, "AXVORA Test");
    leaf_params
        .distinguished_name
        .push(DnType::OrganizationalUnitName, "Authenticator Attestation");
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "AXVORA Test Authenticator");
    leaf_params.is_ca = IsCa::ExplicitNoCa;
    let mut extension_value = vec![0x04, 0x10];
    extension_value.extend_from_slice(aaguid);
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            AAGUID_OID,
            extension_value,
        ));
    let issuer = Issuer::from_params(&root_params, root_key);
    let leaf_certificate = leaf_params
        .signed_by(&leaf_key, &issuer)
        .unwrap_or_else(fail);

    TestAttestation {
        root_der: root_certificate.der().to_vec(),
        leaf_der: leaf_certificate.der().to_vec(),
        leaf_key,
    }
}

fn attestation_signature(key: &KeyPair, message: &[u8]) -> Vec<u8> {
    let rng = SystemRandom::new();
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key.serialize_der())
        .unwrap_or_else(|error| panic!("leaf key: {error:?}"));
    key_pair
        .sign(&rng, message)
        .unwrap_or_else(|error| panic!("sign: {error:?}"))
        .as_ref()
        .to_vec()
}

fn registration_auth_data_with_aaguid(
    aaguid: &[u8; 16],
    credential_id: &[u8],
    cose_key: &[u8],
) -> Vec<u8> {
    let mut tail = aaguid.to_vec();
    tail.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    tail.extend_from_slice(credential_id);
    tail.extend_from_slice(cose_key);
    auth_data(RP_ID, FLAG_UP | FLAG_UV | FLAG_AT, 0, &tail)
}

fn cbor_array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut encoded = cbor_head(4, items.len() as u64);
    for item in items {
        encoded.extend_from_slice(item);
    }
    encoded
}

fn packed_statement(algorithm: i64, signature: &[u8], certificates: &[Vec<u8>]) -> Vec<u8> {
    let x5c = cbor_array(
        &certificates
            .iter()
            .map(|cert| cbor_bytes(cert))
            .collect::<Vec<_>>(),
    );
    cbor_map(&[
        (cbor_text("alg"), cbor_int(algorithm)),
        (cbor_text("sig"), cbor_bytes(signature)),
        (cbor_text("x5c"), x5c),
    ])
}

fn register_with_trust(
    rp: &RelyingParty,
    challenge: &[u8],
    auth_data: &[u8],
    statement: Vec<u8>,
    trust: &AttestationTrust,
) -> Result<PasskeyCredential, PasskeyError> {
    let client_data_json = create_client_data(challenge, ORIGIN);
    let attestation = attestation_object("packed", statement, auth_data);
    verify_registration_with_attestation(
        rp,
        Some(TENANT),
        b"user-handle",
        challenge,
        &Registration {
            attestation_object: &attestation,
            client_data_json: &client_data_json,
        },
        PasskeyPolicy::default(),
        trust,
    )
}

fn credential_key() -> Vec<u8> {
    let key_pair = Ed25519KeyPair::generate().unwrap_or_else(|error| panic!("key: {error:?}"));
    cose_ed25519(key_pair.public_key().as_ref())
}

#[test]
fn packed_attestation_with_trusted_chain_is_accepted() {
    let rp = relying_party();
    let challenge = challenge();
    let aaguid = [0x11; 16];
    let auth_data = registration_auth_data_with_aaguid(&aaguid, CREDENTIAL_ID, &credential_key());
    let attestation = generate_attestation(&aaguid);
    let signature = attestation_signature(
        &attestation.leaf_key,
        &signed_message(&auth_data, &create_client_data(&challenge, ORIGIN)),
    );
    let statement = packed_statement(-7, &signature, std::slice::from_ref(&attestation.leaf_der));
    let trust = AttestationTrust::from_der_certificates([attestation.root_der.clone()])
        .unwrap_or_else(|error| panic!("trust: {error}"));

    let credential = register_with_trust(&rp, &challenge, &auth_data, statement, &trust)
        .unwrap_or_else(|error| panic!("register: {error}"));
    assert_eq!(credential.credential_id(), CREDENTIAL_ID);
    assert_eq!(credential.tenant(), Some(TENANT));
}

#[test]
fn packed_attestation_with_wrong_root_is_rejected() {
    let rp = relying_party();
    let challenge = challenge();
    let aaguid = [0x11; 16];
    let auth_data = registration_auth_data_with_aaguid(&aaguid, CREDENTIAL_ID, &credential_key());
    let attestation = generate_attestation(&aaguid);
    let signature = attestation_signature(
        &attestation.leaf_key,
        &signed_message(&auth_data, &create_client_data(&challenge, ORIGIN)),
    );
    let statement = packed_statement(-7, &signature, std::slice::from_ref(&attestation.leaf_der));
    let other_root = generate_attestation(&aaguid).root_der;
    let trust = AttestationTrust::from_der_certificates([other_root])
        .unwrap_or_else(|error| panic!("trust: {error}"));

    assert!(matches!(
        register_with_trust(&rp, &challenge, &auth_data, statement, &trust),
        Err(PasskeyError::InvalidAttestation)
    ));
}

#[test]
fn packed_attestation_with_tampered_signature_is_rejected() {
    let rp = relying_party();
    let challenge = challenge();
    let aaguid = [0x11; 16];
    let auth_data = registration_auth_data_with_aaguid(&aaguid, CREDENTIAL_ID, &credential_key());
    let attestation = generate_attestation(&aaguid);
    let mut signature = attestation_signature(
        &attestation.leaf_key,
        &signed_message(&auth_data, &create_client_data(&challenge, ORIGIN)),
    );
    let last = signature.len() - 1;
    signature[last] ^= 0xff;
    let statement = packed_statement(-7, &signature, std::slice::from_ref(&attestation.leaf_der));
    let trust = AttestationTrust::from_der_certificates([attestation.root_der.clone()])
        .unwrap_or_else(|error| panic!("trust: {error}"));

    assert!(matches!(
        register_with_trust(&rp, &challenge, &auth_data, statement, &trust),
        Err(PasskeyError::InvalidAttestation)
    ));
}

#[test]
fn packed_attestation_with_aaguid_mismatch_is_rejected() {
    let rp = relying_party();
    let challenge = challenge();
    let aaguid = [0x11; 16];
    let auth_data = registration_auth_data_with_aaguid(&aaguid, CREDENTIAL_ID, &credential_key());
    let attestation = generate_attestation(&[0x22; 16]);
    let signature = attestation_signature(
        &attestation.leaf_key,
        &signed_message(&auth_data, &create_client_data(&challenge, ORIGIN)),
    );
    let statement = packed_statement(-7, &signature, std::slice::from_ref(&attestation.leaf_der));
    let trust = AttestationTrust::from_der_certificates([attestation.root_der.clone()])
        .unwrap_or_else(|error| panic!("trust: {error}"));

    assert!(matches!(
        register_with_trust(&rp, &challenge, &auth_data, statement, &trust),
        Err(PasskeyError::InvalidAttestation)
    ));
}

#[test]
fn unsupported_attestation_formats_fail_closed() {
    let rp = relying_party();
    let challenge = challenge();
    let auth_data =
        registration_auth_data_with_aaguid(&[0u8; 16], CREDENTIAL_ID, &credential_key());
    for (format, expected) in [
        ("tpm", AttestationFormat::Tpm),
        ("android-key", AttestationFormat::AndroidKey),
        ("apple", AttestationFormat::Apple),
        ("fido-u2f", AttestationFormat::FidoU2f),
        ("something-else", AttestationFormat::Unknown),
    ] {
        let result = register(&rp, &challenge, ORIGIN, &auth_data, format, cbor_map(&[]));
        assert!(
            matches!(
                result,
                Err(PasskeyError::UnsupportedAttestationFormat(actual)) if actual == expected
            ),
            "{format}: {result:?}"
        );
    }
}

#[test]
fn packed_attestation_without_x5c_is_rejected_when_trust_is_configured() {
    let rp = relying_party();
    let challenge = challenge();
    let auth_data =
        registration_auth_data_with_aaguid(&[0u8; 16], CREDENTIAL_ID, &credential_key());
    let attestation = generate_attestation(&[0u8; 16]);
    let statement = cbor_map(&[
        (cbor_text("alg"), cbor_int(-7)),
        (cbor_text("sig"), cbor_bytes(b"signature")),
    ]);
    let trust = AttestationTrust::from_der_certificates([attestation.root_der])
        .unwrap_or_else(|error| panic!("trust: {error}"));

    assert!(matches!(
        register_with_trust(&rp, &challenge, &auth_data, statement, &trust),
        Err(PasskeyError::InvalidAttestation)
    ));
}

#[test]
fn packed_attestation_with_x5c_is_rejected_without_trust() {
    let rp = relying_party();
    let challenge = challenge();
    let aaguid = [0x11; 16];
    let auth_data = registration_auth_data_with_aaguid(&aaguid, CREDENTIAL_ID, &credential_key());
    let attestation = generate_attestation(&aaguid);
    let signature = attestation_signature(
        &attestation.leaf_key,
        &signed_message(&auth_data, &create_client_data(&challenge, ORIGIN)),
    );
    let statement = packed_statement(-7, &signature, &[attestation.leaf_der]);

    assert!(matches!(
        register(&rp, &challenge, ORIGIN, &auth_data, "packed", statement),
        Err(PasskeyError::InvalidAttestation)
    ));
}

#[test]
fn attestation_trust_is_bounded_and_redacted() {
    assert!(AttestationTrust::from_der_certificates(Vec::new()).is_err());
    assert!(AttestationTrust::from_der_certificates([Vec::new()]).is_err());
    let trust = AttestationTrust::from_der_certificates([vec![0x30, 0x00]])
        .unwrap_or_else(|error| panic!("trust: {error}"));
    assert_eq!(trust.len(), 1);
    assert!(!trust.is_empty());
    assert_eq!(format!("{trust:?}"), "AttestationTrust { anchors: 1 }");
}
