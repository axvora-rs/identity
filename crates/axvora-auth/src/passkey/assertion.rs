//! Assertion (login) verification.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::{
    PasskeyCredential, PasskeyError, PasskeyPolicy, RelyingParty, client_data::ClientData,
    client_data::ClientDataType, counter_ok, parse_auth_data, verify_rp_id_hash,
};

const MAX_AUTH_DATA_BYTES: usize = 4096;
const MAX_SIGNATURE_BYTES: usize = 1024;

/// The untrusted parts of an assertion response.
#[derive(Clone, Copy, Debug)]
pub struct Assertion<'a> {
    pub credential_id: &'a [u8],
    pub authenticator_data: &'a [u8],
    pub client_data_json: &'a [u8],
    pub signature: &'a [u8],
}

/// Result of a successful assertion. The caller must persist the new counter
/// with [`PasskeyCredential::update_sign_count`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedAssertion {
    pub sign_count: u32,
    pub user_verified: bool,
}

/// Verifies an assertion against a stored credential.
///
/// Everything is checked here: tenant scope, client data, origin, RP ID hash,
/// presence, optional user verification, credential ID, signature, and the
/// signature counter. A failure never updates the stored credential.
pub fn verify_assertion(
    relying_party: &RelyingParty,
    tenant: Option<&str>,
    expected_challenge: &[u8],
    credential: &PasskeyCredential,
    assertion: &Assertion<'_>,
    policy: PasskeyPolicy,
) -> Result<VerifiedAssertion, PasskeyError> {
    if !credential.matches_tenant(tenant) {
        return Err(PasskeyError::TenantMismatch);
    }
    if expected_challenge.is_empty() || expected_challenge.len() > ClientData::MAX_CHALLENGE_BYTES {
        return Err(PasskeyError::ChallengeMismatch);
    }
    if assertion.authenticator_data.len() > MAX_AUTH_DATA_BYTES
        || assertion.signature.len() > MAX_SIGNATURE_BYTES
    {
        return Err(PasskeyError::InputTooLarge);
    }

    let client = ClientData::parse(assertion.client_data_json)?;
    if client.kind() != ClientDataType::Get {
        return Err(PasskeyError::UnexpectedClientDataType);
    }
    if !bool::from(client.challenge().ct_eq(expected_challenge)) {
        return Err(PasskeyError::ChallengeMismatch);
    }
    if client.cross_origin() {
        return Err(PasskeyError::CrossOriginNotAllowed);
    }
    relying_party.check_origin(client.origin())?;

    let header = parse_auth_data(assertion.authenticator_data)?;
    verify_rp_id_hash(relying_party, &header.rp_id_hash)?;
    if !header.user_present() {
        return Err(PasskeyError::UserPresenceRequired);
    }
    let user_verified = header.user_verified();
    if policy.require_user_verification && !user_verified {
        return Err(PasskeyError::UserVerificationRequired);
    }
    if !bool::from(credential.credential_id().ct_eq(assertion.credential_id)) {
        return Err(PasskeyError::CredentialIdMismatch);
    }

    let client_data_hash = Sha256::digest(assertion.client_data_json);
    let mut signed =
        Vec::with_capacity(assertion.authenticator_data.len() + client_data_hash.len());
    signed.extend_from_slice(assertion.authenticator_data);
    signed.extend_from_slice(&client_data_hash);
    credential
        .public_key()
        .verify(&signed, assertion.signature)?;
    counter_ok(credential.sign_count(), header.sign_count)?;

    Ok(VerifiedAssertion {
        sign_count: header.sign_count,
        user_verified,
    })
}
