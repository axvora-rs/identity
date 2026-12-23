//! Registration verification for `none` and packed attestation.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::{
    FLAG_AT, FLAG_ED, PasskeyCredential, PasskeyError, PasskeyPolicy, PublicKey, RelyingParty,
    attestation::{self, AttestationFormat, AttestationTrust},
    cbor::{self, Item},
    client_data::ClientData,
    client_data::ClientDataType,
    parse_auth_data, verify_rp_id_hash,
};

const MAX_ATTESTATION_OBJECT_BYTES: usize = 8192;
const CREDENTIAL_ID_MIN_BYTES: usize = 16;
const CREDENTIAL_ID_MAX_BYTES: usize = 1023;
const AAGUID_AND_LENGTH_BYTES: usize = 18;

/// The untrusted parts of a registration response.
#[derive(Clone, Copy, Debug)]
pub struct Registration<'a> {
    pub attestation_object: &'a [u8],
    pub client_data_json: &'a [u8],
}

/// Verifies a registration ceremony and returns the new credential.
///
/// The authenticator data is validated and the credential public key is taken
/// from the attested credential data itself, so the returned key is bound to
/// the signed structure. `none` attestation is accepted (it proves nothing
/// about the authenticator), and packed attestation is verified either with
/// the new credential key (self-attestation) or, when `x5c` is present,
/// against the configured trust anchors of
/// [`verify_registration_with_attestation`].
pub fn verify_registration(
    relying_party: &RelyingParty,
    tenant: Option<&str>,
    user_handle: &[u8],
    expected_challenge: &[u8],
    registration: &Registration<'_>,
    policy: PasskeyPolicy,
) -> Result<PasskeyCredential, PasskeyError> {
    verify_registration_attested(
        relying_party,
        tenant,
        user_handle,
        expected_challenge,
        registration,
        policy,
        &AttestationTrust::empty(),
    )
}

/// Verifies a registration ceremony with attestation trust anchors.
///
/// Identical to [`verify_registration`], except that packed attestation
/// carrying `x5c` is validated: the certificate chain must end at one of
/// `trust`'s FIDO metadata roots, the leaf must satisfy the WebAuthn
/// attestation-certificate requirements (subject `C`/`O`/`OU`/`CN`, non-CA,
/// matching AAGUID extension), and the statement signature must verify over
/// `authData || SHA-256(clientDataJSON)` with the attestation key.
pub fn verify_registration_with_attestation(
    relying_party: &RelyingParty,
    tenant: Option<&str>,
    user_handle: &[u8],
    expected_challenge: &[u8],
    registration: &Registration<'_>,
    policy: PasskeyPolicy,
    trust: &AttestationTrust,
) -> Result<PasskeyCredential, PasskeyError> {
    verify_registration_attested(
        relying_party,
        tenant,
        user_handle,
        expected_challenge,
        registration,
        policy,
        trust,
    )
}

fn verify_registration_attested(
    relying_party: &RelyingParty,
    tenant: Option<&str>,
    user_handle: &[u8],
    expected_challenge: &[u8],
    registration: &Registration<'_>,
    policy: PasskeyPolicy,
    trust: &AttestationTrust,
) -> Result<PasskeyCredential, PasskeyError> {
    if expected_challenge.is_empty() || expected_challenge.len() > ClientData::MAX_CHALLENGE_BYTES {
        return Err(PasskeyError::ChallengeMismatch);
    }
    if registration.attestation_object.is_empty()
        || registration.attestation_object.len() > MAX_ATTESTATION_OBJECT_BYTES
    {
        return Err(PasskeyError::InputTooLarge);
    }

    let client = ClientData::parse(registration.client_data_json)?;
    if client.kind() != ClientDataType::Create {
        return Err(PasskeyError::UnexpectedClientDataType);
    }
    if !bool::from(client.challenge().ct_eq(expected_challenge)) {
        return Err(PasskeyError::ChallengeMismatch);
    }
    if client.cross_origin() {
        return Err(PasskeyError::CrossOriginNotAllowed);
    }
    relying_party.check_origin(client.origin())?;

    let attestation = cbor::parse(registration.attestation_object)
        .map_err(|_| PasskeyError::MalformedAuthenticatorData)?;
    let format = attestation
        .map_get_text("fmt")
        .and_then(Item::as_text)
        .ok_or(PasskeyError::MalformedAuthenticatorData)?;
    let authenticator_data = attestation
        .map_get_text("authData")
        .and_then(Item::as_bytes)
        .ok_or(PasskeyError::MalformedAuthenticatorData)?;
    let statement = attestation
        .map_get_text("attStmt")
        .ok_or(PasskeyError::MalformedAuthenticatorData)?;

    let header = parse_auth_data(authenticator_data)?;
    verify_rp_id_hash(relying_party, &header.rp_id_hash)?;
    if !header.user_present() {
        return Err(PasskeyError::UserPresenceRequired);
    }
    let user_verified = header.user_verified();
    if policy.require_user_verification && !user_verified {
        return Err(PasskeyError::UserVerificationRequired);
    }
    if header.flags & FLAG_AT == 0 {
        return Err(PasskeyError::MalformedAuthenticatorData);
    }

    let rest = header.rest;
    if rest.len() < AAGUID_AND_LENGTH_BYTES {
        return Err(PasskeyError::MalformedAuthenticatorData);
    }
    let aaguid: [u8; 16] = rest[..16]
        .try_into()
        .map_err(|_| PasskeyError::MalformedAuthenticatorData)?;
    let credential_id_len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
    if !(CREDENTIAL_ID_MIN_BYTES..=CREDENTIAL_ID_MAX_BYTES).contains(&credential_id_len) {
        return Err(PasskeyError::MalformedAuthenticatorData);
    }
    let credential_start = AAGUID_AND_LENGTH_BYTES;
    let credential_end = credential_start
        .checked_add(credential_id_len)
        .ok_or(PasskeyError::MalformedAuthenticatorData)?;
    let credential_id = rest
        .get(credential_start..credential_end)
        .ok_or(PasskeyError::MalformedAuthenticatorData)?;
    let key_and_extensions = rest
        .get(credential_end..)
        .ok_or(PasskeyError::MalformedAuthenticatorData)?;
    let (cose_key, consumed) = cbor::parse_prefix(key_and_extensions)
        .map_err(|_| PasskeyError::MalformedAuthenticatorData)?;
    let public_key = parse_cose_key(&cose_key)?;

    let extensions = &key_and_extensions[consumed..];
    if header.flags & FLAG_ED != 0 {
        if extensions.is_empty() {
            return Err(PasskeyError::MalformedAuthenticatorData);
        }
        cbor::parse(extensions).map_err(|_| PasskeyError::MalformedAuthenticatorData)?;
    } else if !extensions.is_empty() {
        return Err(PasskeyError::MalformedAuthenticatorData);
    }

    verify_attestation(
        format,
        statement,
        authenticator_data,
        registration.client_data_json,
        &public_key,
        &aaguid,
        trust,
    )?;

    PasskeyCredential::new(
        tenant.map(str::to_owned),
        user_handle.to_vec(),
        credential_id.to_vec(),
        public_key,
        header.sign_count,
        user_verified,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_attestation(
    format: &str,
    statement: &Item<'_>,
    authenticator_data: &[u8],
    client_data_json: &[u8],
    public_key: &PublicKey,
    aaguid: &[u8; 16],
    trust: &AttestationTrust,
) -> Result<(), PasskeyError> {
    match format {
        "none" => {
            if statement.is_empty_map() {
                Ok(())
            } else {
                Err(PasskeyError::InvalidAttestation)
            }
        }
        "packed" => {
            let client_data_hash = Sha256::digest(client_data_json);
            attestation::verify_packed(
                statement,
                authenticator_data,
                &client_data_hash,
                aaguid,
                public_key,
                trust,
            )
        }
        other => Err(PasskeyError::UnsupportedAttestationFormat(
            AttestationFormat::from_name(other),
        )),
    }
}

/// Parses a COSE_Key for ES256 or Ed25519. Every other algorithm fails
/// closed rather than being treated as an opaque key.
fn parse_cose_key(item: &Item<'_>) -> Result<PublicKey, PasskeyError> {
    let key_type = item.map_get_int(1).and_then(Item::as_int);
    let algorithm = item.map_get_int(3).and_then(Item::as_int);
    let curve = item.map_get_int(-1).and_then(Item::as_int);
    match (key_type, algorithm, curve) {
        (Some(2), Some(-7), Some(1)) => Ok(PublicKey::Es256 {
            x: fixed_32(item.map_get_int(-2))?,
            y: fixed_32(item.map_get_int(-3))?,
        }),
        (Some(1), Some(-8), Some(6)) => Ok(PublicKey::Ed25519(fixed_32(item.map_get_int(-2))?)),
        _ => Err(PasskeyError::UnsupportedAlgorithm),
    }
}

fn fixed_32(item: Option<&Item<'_>>) -> Result<[u8; 32], PasskeyError> {
    item.and_then(Item::as_bytes)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(PasskeyError::MalformedAuthenticatorData)
}
