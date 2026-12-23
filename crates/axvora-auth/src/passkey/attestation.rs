//! Packed attestation with X.509 certificate chains.
//!
//! The chain is validated with `rustls-webpki` against FIDO metadata trust
//! anchors supplied by the caller, and the leaf certificate's fields are
//! inspected with `x509-parser`. No certificate or signature logic is
//! implemented here.

use std::fmt;

use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use webpki::{
    EndEntityCert, Error as WebpkiError, ExtendedKeyUsageValidator, KeyPurposeIdIter,
    anchor_from_trusted_cert,
};
use x509_parser::prelude::{FromDer, X509Certificate, X509Version};

use super::{PasskeyError, PublicKey, cbor::Item};

const MAX_X5C_CERTIFICATES: usize = 8;
const MAX_CERTIFICATE_BYTES: usize = 16 * 1024;
const AAGUID_OID: &str = "1.3.6.1.4.1.45724.1.1.4";
const ATTESTATION_OU: &str = "Authenticator Attestation";

/// Attestation formats recognised by name. Only packed attestation is
/// verified; every other format fails closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttestationFormat {
    Packed,
    Tpm,
    AndroidKey,
    Apple,
    FidoU2f,
    AndroidSafetyNet,
    Unknown,
}

impl AttestationFormat {
    pub fn from_name(name: &str) -> Self {
        match name {
            "packed" => Self::Packed,
            "tpm" => Self::Tpm,
            "android-key" => Self::AndroidKey,
            "apple" => Self::Apple,
            "fido-u2f" => Self::FidoU2f,
            "android-safetynet" => Self::AndroidSafetyNet,
            _ => Self::Unknown,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Packed => "packed",
            Self::Tpm => "tpm",
            Self::AndroidKey => "android-key",
            Self::Apple => "apple",
            Self::FidoU2f => "fido-u2f",
            Self::AndroidSafetyNet => "android-safetynet",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for AttestationFormat {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Trusted attestation root certificates, normally from FIDO metadata.
///
/// The certificates are public, but they are not printed by `Debug`; only the
/// anchor count appears.
#[derive(Clone, Default)]
pub struct AttestationTrust {
    anchors: Vec<CertificateDer<'static>>,
}

impl AttestationTrust {
    pub const MAX_ANCHORS: usize = 32;

    /// No trust anchors. Packed attestation carrying `x5c` is then rejected.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Builds the trust store from DER-encoded root certificates.
    pub fn from_der_certificates(
        certificates: impl IntoIterator<Item = Vec<u8>>,
    ) -> Result<Self, PasskeyError> {
        let mut anchors = Vec::new();
        for certificate in certificates {
            if certificate.is_empty()
                || certificate.len() > MAX_CERTIFICATE_BYTES
                || anchors.len() >= Self::MAX_ANCHORS
            {
                return Err(PasskeyError::InvalidAttestationTrust);
            }
            anchors.push(CertificateDer::from(certificate));
        }
        if anchors.is_empty() {
            return Err(PasskeyError::InvalidAttestationTrust);
        }
        Ok(Self { anchors })
    }

    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }
}

impl fmt::Debug for AttestationTrust {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AttestationTrust")
            .field("anchors", &self.anchors.len())
            .finish()
    }
}

/// Verifies a packed attestation statement.
///
/// With `x5c`, the chain must end at a configured trust anchor, the leaf must
/// satisfy the WebAuthn attestation-certificate requirements, and the
/// statement signature must verify with the leaf key. Without `x5c` the
/// statement is self-attestation and is verified with the new credential key.
pub(super) fn verify_packed(
    statement: &Item<'_>,
    auth_data: &[u8],
    client_data_hash: &[u8],
    aaguid: &[u8; 16],
    credential_key: &PublicKey,
    trust: &AttestationTrust,
) -> Result<(), PasskeyError> {
    if statement.map_get_text("ecdaaKeyId").is_some() {
        // ECDAA attestation is not supported.
        return Err(PasskeyError::UnsupportedAttestationFormat(
            AttestationFormat::Packed,
        ));
    }
    let algorithm = statement
        .map_get_text("alg")
        .and_then(Item::as_int)
        .ok_or(PasskeyError::InvalidAttestation)?;
    let signature = statement
        .map_get_text("sig")
        .and_then(Item::as_bytes)
        .ok_or(PasskeyError::InvalidAttestation)?;
    let mut signed = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    signed.extend_from_slice(auth_data);
    signed.extend_from_slice(client_data_hash);

    match statement.map_get_text("x5c") {
        Some(x5c) => verify_chain(x5c, algorithm, signature, &signed, aaguid, trust),
        None => {
            // A caller that configured trust anchors requires attested
            // certificate chains; self-attestation cannot satisfy them.
            if !trust.is_empty() {
                return Err(PasskeyError::InvalidAttestation);
            }
            if algorithm != credential_key.cose_algorithm() {
                return Err(PasskeyError::InvalidAttestation);
            }
            credential_key
                .verify(&signed, signature)
                .map_err(|_| PasskeyError::InvalidAttestation)
        }
    }
}

fn verify_chain(
    x5c: &Item<'_>,
    algorithm: i64,
    signature: &[u8],
    signed: &[u8],
    aaguid: &[u8; 16],
    trust: &AttestationTrust,
) -> Result<(), PasskeyError> {
    let Item::Array(certificates) = x5c else {
        return Err(PasskeyError::InvalidAttestation);
    };
    if certificates.is_empty() || certificates.len() > MAX_X5C_CERTIFICATES || trust.is_empty() {
        return Err(PasskeyError::InvalidAttestation);
    }
    let mut chain = Vec::with_capacity(certificates.len());
    for certificate in certificates {
        let der = certificate
            .as_bytes()
            .ok_or(PasskeyError::InvalidAttestation)?;
        if der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES {
            return Err(PasskeyError::InvalidAttestation);
        }
        chain.push(CertificateDer::from(der.to_vec()));
    }

    check_attestation_certificate(&chain[0], aaguid)?;

    let anchors = trust
        .anchors
        .iter()
        .map(anchor_from_trusted_cert)
        .collect::<Result<Vec<TrustAnchor<'_>>, _>>()
        .map_err(|_| PasskeyError::InvalidAttestation)?;
    let leaf = EndEntityCert::try_from(&chain[0]).map_err(|_| PasskeyError::InvalidAttestation)?;
    leaf.verify_for_usage(
        SIGNATURE_ALGORITHMS,
        &anchors,
        &chain[1..],
        UnixTime::now(),
        AttestationKeyUsage,
        None,
        None,
    )
    .map_err(|_| PasskeyError::InvalidAttestation)?;

    let algorithm = attestation_signature_algorithm(algorithm)?;
    leaf.verify_signature(algorithm, signed, signature)
        .map_err(|_| PasskeyError::InvalidAttestation)
}

/// Chain signatures may use any algorithm FIDO roots are issued with. The
/// attestation statement itself is restricted to ES256 and EdDSA below.
static SIGNATURE_ALGORITHMS: &[&dyn SignatureVerificationAlgorithm] = &[
    webpki::aws_lc_rs::ECDSA_P256_SHA256,
    webpki::aws_lc_rs::ECDSA_P384_SHA384,
    webpki::aws_lc_rs::ED25519,
    webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA256,
    webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA384,
];

fn attestation_signature_algorithm(
    algorithm: i64,
) -> Result<&'static dyn SignatureVerificationAlgorithm, PasskeyError> {
    match algorithm {
        -7 => Ok(webpki::aws_lc_rs::ECDSA_P256_SHA256),
        -8 => Ok(webpki::aws_lc_rs::ED25519),
        _ => Err(PasskeyError::UnsupportedAlgorithm),
    }
}

/// WebAuthn attestation certificates are end entities with no EKU policy
/// beyond the chain itself. Any EKU, including the FIDO one, is accepted, but
/// a malformed EKU extension still fails.
struct AttestationKeyUsage;

impl ExtendedKeyUsageValidator for AttestationKeyUsage {
    fn validate(&self, purposes: KeyPurposeIdIter<'_, '_>) -> Result<(), WebpkiError> {
        for purpose in purposes {
            purpose?;
        }
        Ok(())
    }
}

/// WebAuthn §8.2.1 certificate requirements for packed attestation.
fn check_attestation_certificate(
    certificate: &CertificateDer<'_>,
    aaguid: &[u8; 16],
) -> Result<(), PasskeyError> {
    let (rest, parsed) = X509Certificate::from_der(certificate.as_ref())
        .map_err(|_| PasskeyError::InvalidAttestation)?;
    if !rest.is_empty() || parsed.version() != X509Version(2) {
        return Err(PasskeyError::InvalidAttestation);
    }

    let subject = parsed.subject();
    if subject.iter_country().next().is_none()
        || subject.iter_organization().next().is_none()
        || subject.iter_common_name().next().is_none()
    {
        return Err(PasskeyError::InvalidAttestation);
    }
    let attestation_ou = subject
        .iter_organizational_unit()
        .any(|value| value.as_str().ok() == Some(ATTESTATION_OU));
    if !attestation_ou {
        return Err(PasskeyError::InvalidAttestation);
    }

    if parsed
        .basic_constraints()
        .map_err(|_| PasskeyError::InvalidAttestation)?
        .is_none_or(|constraints| constraints.value.ca)
    {
        return Err(PasskeyError::InvalidAttestation);
    }

    check_aaguid_extension(&parsed, aaguid)
}

/// The AAGUID extension, when present, must be non-critical and carry the
/// same AAGUID as the authenticator data. It may be omitted only when the
/// authenticator data AAGUID is all zeroes.
fn check_aaguid_extension(
    certificate: &X509Certificate<'_>,
    aaguid: &[u8; 16],
) -> Result<(), PasskeyError> {
    let extension = certificate
        .extensions()
        .iter()
        .find(|extension| extension.oid.to_id_string() == AAGUID_OID);
    let Some(extension) = extension else {
        return if *aaguid == [0u8; 16] {
            Ok(())
        } else {
            Err(PasskeyError::InvalidAttestation)
        };
    };
    if extension.critical {
        return Err(PasskeyError::InvalidAttestation);
    }
    // The extension value is a DER OCTET STRING holding the 16-byte AAGUID.
    let value = extension.value;
    if value.len() != 18 || value[0] != 0x04 || value[1] != 0x10 || value[2..] != aaguid[..] {
        return Err(PasskeyError::InvalidAttestation);
    }
    Ok(())
}
