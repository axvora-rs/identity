use super::*;

const SHA1_SECRET: &[u8] = b"12345678901234567890";
const SHA256_SECRET: &[u8] = b"12345678901234567890123456789012";
const SHA512_SECRET: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

fn code(secret: &[u8], time: u64, digits: u32, algorithm: TotpAlgorithm) -> String {
    let step = time / 30;
    format!(
        "{:0width$}",
        hotp(secret, step, digits, algorithm),
        width = digits as usize
    )
}

#[test]
fn rfc6238_sha1_vectors_match() {
    let vectors = [
        (59, "94287082"),
        (1_111_111_109, "07081804"),
        (1_111_111_111, "14050471"),
        (1_234_567_890, "89005924"),
        (2_000_000_000, "69279037"),
        (20_000_000_000, "65353130"),
    ];
    for (time, expected) in vectors {
        assert_eq!(code(SHA1_SECRET, time, 8, TotpAlgorithm::Sha1), expected);
        let config = TotpConfig::new(8, 30, 0, TotpAlgorithm::Sha1)
            .unwrap_or_else(|error| panic!("config: {error}"));
        let secret = TotpSecret::new(SHA1_SECRET).unwrap_or_else(|error| panic!("secret: {error}"));
        let mut verifier = TotpVerifier::new(secret, config);
        assert_eq!(
            verifier.verify_at(expected, time),
            Ok(time / 30),
            "vector at {time}"
        );
    }
}

#[test]
fn rfc6238_sha256_and_sha512_vectors_match() {
    assert_eq!(
        code(SHA256_SECRET, 59, 8, TotpAlgorithm::Sha256),
        "46119246"
    );
    assert_eq!(
        code(SHA512_SECRET, 59, 8, TotpAlgorithm::Sha512),
        "90693936"
    );
}

#[test]
fn invalid_codes_are_rejected() {
    let config = TotpConfig::default();
    let secret = TotpSecret::new(SHA1_SECRET).unwrap_or_else(|error| panic!("secret: {error}"));
    let mut verifier = TotpVerifier::new(secret, config);
    let valid = code(SHA1_SECRET, 1_234_567_890, 6, TotpAlgorithm::Sha1);
    assert!(matches!(
        verifier.verify_at("12345", 1_234_567_890),
        Err(MfaError::InvalidCode)
    ));
    assert!(matches!(
        verifier.verify_at("12a456", 1_234_567_890),
        Err(MfaError::InvalidCode)
    ));
    let wrong = if valid == "000000" {
        "111111"
    } else {
        "000000"
    };
    assert!(matches!(
        verifier.verify_at(wrong, 1_234_567_890),
        Err(MfaError::InvalidCode)
    ));
}

#[test]
fn a_code_cannot_be_replayed() {
    let config = TotpConfig::default();
    let secret = TotpSecret::new(SHA1_SECRET).unwrap_or_else(|error| panic!("secret: {error}"));
    let mut verifier = TotpVerifier::new(secret, config);
    let time = 1_700_000_000;
    let valid = code(SHA1_SECRET, time, 6, TotpAlgorithm::Sha1);
    assert_eq!(verifier.verify_at(&valid, time), Ok(time / 30));
    assert!(matches!(
        verifier.verify_at(&valid, time),
        Err(MfaError::ReplayedCode)
    ));
    // An earlier step stays rejected after a later step was accepted.
    let earlier = code(SHA1_SECRET, time - 30, 6, TotpAlgorithm::Sha1);
    assert!(matches!(
        verifier.verify_at(&earlier, time),
        Err(MfaError::ReplayedCode)
    ));
    // The next step is still accepted.
    let next = code(SHA1_SECRET, time + 30, 6, TotpAlgorithm::Sha1);
    assert!(verifier.verify_at(&next, time).is_ok());
}

#[test]
fn replay_state_is_monotonic_when_restored() {
    let config = TotpConfig::default();
    let secret = TotpSecret::new(SHA1_SECRET).unwrap_or_else(|error| panic!("secret: {error}"));
    let mut verifier = TotpVerifier::new(secret, config);
    verifier.restore_last_accepted_step(Some(100));
    verifier.restore_last_accepted_step(Some(50));
    assert_eq!(verifier.last_accepted_step(), Some(100));
    let time = 100 * 30;
    let used = code(SHA1_SECRET, time, 6, TotpAlgorithm::Sha1);
    assert!(matches!(
        verifier.verify_at(&used, time),
        Err(MfaError::ReplayedCode)
    ));
}

#[test]
fn secrets_are_bounded_and_redacted() {
    assert!(matches!(
        TotpSecret::new([0u8; 15]),
        Err(MfaError::InvalidSecretLength)
    ));
    assert!(matches!(
        TotpSecret::new([0u8; 65]),
        Err(MfaError::InvalidSecretLength)
    ));
    let secret = TotpSecret::new(b"supersecret-value-1234")
        .unwrap_or_else(|error| panic!("secret: {error}"));
    let rendered = format!("{secret:?}");
    assert!(!rendered.contains("supersecret"));
    assert!(rendered.contains("REDACTED"));
}

#[test]
fn invalid_configuration_is_rejected() {
    assert!(TotpConfig::new(7, 30, 1, TotpAlgorithm::Sha1).is_err());
    assert!(TotpConfig::new(6, 10, 1, TotpAlgorithm::Sha1).is_err());
    assert!(TotpConfig::new(6, 30, 11, TotpAlgorithm::Sha1).is_err());
    assert!(TotpConfig::new(6, 30, 1, TotpAlgorithm::Sha1).is_ok());
}

#[test]
fn recovery_codes_are_single_use() {
    let (mut set, codes) =
        RecoveryCodeSet::generate(3).unwrap_or_else(|error| panic!("generate: {error}"));
    assert_eq!(set.remaining(), 3);
    let first = codes[0].expose().to_owned();
    assert!(set.redeem(&first).is_ok());
    assert_eq!(set.remaining(), 2);
    assert!(matches!(
        set.redeem(&first),
        Err(MfaError::InvalidRecoveryCode)
    ));
    assert_eq!(set.remaining(), 2);
    assert!(matches!(
        set.redeem("not-a-real-code"),
        Err(MfaError::InvalidRecoveryCode)
    ));
    assert_eq!(set.remaining(), 2);
    let second = codes[1].expose().to_owned();
    assert!(set.redeem(&second).is_ok());
    assert_eq!(set.remaining(), 1);
}

#[test]
fn recovery_codes_round_trip_as_digests() {
    let (mut set, codes) =
        RecoveryCodeSet::generate(2).unwrap_or_else(|error| panic!("generate: {error}"));
    let entries: Vec<_> = set
        .entries()
        .map(|(digest, used)| (*digest, used))
        .collect();
    let first = codes[0].expose().to_owned();
    set.redeem(&first)
        .unwrap_or_else(|error| panic!("redeem: {error}"));
    let entries_after: Vec<_> = set
        .entries()
        .map(|(digest, used)| (*digest, used))
        .collect();
    let mut restored = RecoveryCodeSet::from_entries(entries_after.clone())
        .unwrap_or_else(|error| panic!("restore: {error}"));
    assert_eq!(restored.remaining(), 1);
    assert!(matches!(
        restored.redeem(&first),
        Err(MfaError::InvalidRecoveryCode)
    ));
    assert_eq!(entries[0].0, entries_after[0].0);
}

#[test]
fn recovery_code_debug_is_redacted() {
    let (_set, codes) =
        RecoveryCodeSet::generate(1).unwrap_or_else(|error| panic!("generate: {error}"));
    let rendered = format!("{:?}", codes[0]);
    assert!(!rendered.contains(codes[0].expose()));
    assert!(rendered.contains("REDACTED"));
}

#[test]
fn enrollments_are_isolated_by_tenant() {
    let mut registry = MfaRegistry::new();
    let secret = TotpSecret::new(SHA1_SECRET).unwrap_or_else(|error| panic!("secret: {error}"));
    registry
        .enroll(Some("acme"), "alice", secret, TotpConfig::default(), 2)
        .unwrap_or_else(|error| panic!("enroll: {error}"));
    let time = 1_700_000_000;
    let valid = code(SHA1_SECRET, time, 6, TotpAlgorithm::Sha1);

    assert!(matches!(
        registry.verify_totp(Some("other"), "alice", &valid, time),
        Err(MfaError::UnknownEnrollment)
    ));
    assert!(matches!(
        registry.verify_totp(None, "alice", &valid, time),
        Err(MfaError::UnknownEnrollment)
    ));
    assert!(
        registry
            .verify_totp(Some("acme"), "alice", &valid, time)
            .is_ok()
    );
    assert_eq!(registry.len(), 1);
    assert!(!registry.reset(Some("other"), "alice"));
    assert!(registry.reset(Some("acme"), "alice"));
    assert!(registry.is_empty());
}

#[test]
fn same_subject_in_two_tenants_has_independent_factors() {
    let mut registry = MfaRegistry::new();
    let secret = TotpSecret::new(SHA1_SECRET).unwrap_or_else(|error| panic!("secret: {error}"));
    let acme_codes = registry
        .enroll(Some("acme"), "alice", secret, TotpConfig::default(), 1)
        .unwrap_or_else(|error| panic!("enroll: {error}"));
    let other_secret =
        TotpSecret::new(SHA256_SECRET).unwrap_or_else(|error| panic!("secret: {error}"));
    registry
        .enroll(
            Some("other"),
            "alice",
            other_secret,
            TotpConfig::default(),
            1,
        )
        .unwrap_or_else(|error| panic!("enroll: {error}"));
    assert_eq!(registry.len(), 2);
    let acme_code = acme_codes[0].expose().to_owned();
    assert!(
        registry
            .redeem_recovery(Some("acme"), "alice", &acme_code)
            .is_ok()
    );
    assert!(matches!(
        registry.redeem_recovery(Some("other"), "alice", &acme_code),
        Err(MfaError::InvalidRecoveryCode)
    ));
}

#[test]
fn enrollment_debug_never_contains_identifiers() {
    let mut registry = MfaRegistry::new();
    let secret = TotpSecret::new(SHA1_SECRET).unwrap_or_else(|error| panic!("secret: {error}"));
    registry
        .enroll(
            Some("tenant-secret"),
            "user-secret",
            secret,
            TotpConfig::default(),
            1,
        )
        .unwrap_or_else(|error| panic!("enroll: {error}"));
    let enrollment = registry
        .enrollment(Some("tenant-secret"), "user-secret")
        .unwrap_or_else(|| panic!("enrollment missing"));
    let rendered = format!("{enrollment:?}");
    assert!(!rendered.contains("tenant-secret"));
    assert!(!rendered.contains("user-secret"));
    let registry_rendered = format!("{registry:?}");
    assert!(!registry_rendered.contains("tenant-secret"));
}

#[test]
fn duplicate_enrollment_requires_an_explicit_reset() {
    let mut registry = MfaRegistry::new();
    let secret = TotpSecret::new(SHA1_SECRET).unwrap_or_else(|error| panic!("secret: {error}"));
    registry
        .enroll(Some("acme"), "alice", secret, TotpConfig::default(), 1)
        .unwrap_or_else(|error| panic!("enroll: {error}"));
    let second = TotpSecret::new(SHA1_SECRET).unwrap_or_else(|error| panic!("secret: {error}"));
    assert!(matches!(
        registry.enroll(Some("acme"), "alice", second, TotpConfig::default(), 1),
        Err(MfaError::InvalidEnrollment)
    ));
}
