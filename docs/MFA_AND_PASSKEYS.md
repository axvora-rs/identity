# MFA, passkeys, and recovery

This document describes the `mfa` and `passkeys` features of `axvora-auth`
(requirement V-IAM-05). Both are opt-in:

```toml
axvora-auth = { version = "0.0.1", features = ["mfa", "passkeys"] }
```

Neither feature performs storage. The caller persists secrets, counters, and
recovery-code digests under the same tenant boundary it uses for the account,
and must re-check that boundary on every read.

## MFA factors

### TOTP (RFC 6238)

`mfa::TotpVerifier` supports SHA-1, SHA-256, and SHA-512 HMACs with 6- or
8-digit codes and 15-300 second steps. Defaults are RFC 6238's 6 digits,
30 seconds, SHA-1, and one step of clock skew.

- Secrets are bounded to 16-64 bytes, redacted in `Debug`, and zeroized on
  drop.
- Every candidate step in the skew window is checked, and the code comparison
  is constant time.
- A time step that has been accepted is recorded. The same step, or any older
  step, is rejected afterwards with `MfaError::ReplayedCode`, so a code
  observed by an attacker cannot be reused even within its validity window.
- `last_accepted_step` should be persisted with the secret and restored on
  restart. Restoring a lower value is ignored.

### Recovery codes

`mfa::RecoveryCodeSet` issues 1-20 codes of 160 bits from the OS CSPRNG.

- Plaintext codes are returned once and are wrapped in `RecoveryCode`, whose
  `Debug` output is redacted and whose value is zeroized on drop.
- Only a domain-separated SHA-256 digest is retained. Persist
  `RecoveryCodeSet::entries()` and restore with `from_entries`.
- Redemption marks the digest used before returning success. Every entry is
  compared in constant time, and invalid and already-used codes return the
  same `InvalidRecoveryCode` error, so a code is single-use and the error does
  not reveal whether it ever existed.

### Tenant scoping

`mfa::MfaRegistry` is an in-memory reference implementation keyed by the exact
`(tenant, subject)` pair. There is no fallback: an enrollment for
`Some("acme")` is invisible to `None` or `Some("other")`, even for the same
subject. A SQL-backed store must use the same null-safe predicate
(`tenant IS NOT DISTINCT FROM ?` or equivalent) rather than a default tenant.

## Recovery and reset

Two recovery routes exist, and both require fresh proof of identity before the
old factors are removed:

1. **Recovery code (self-service).** The user signs in with their password (or
   another still-valid factor), submits one unused recovery code, and is
   prompted to enroll a new TOTP secret. The redeemed code is burned even if
   enrollment is abandoned. Remaining codes stay valid until replaced; users
   should regenerate the whole set after any code is used.
2. **Administrative reset (support).** An operator first re-authenticates the
   user through the documented identity-proofing process, then calls
   `MfaRegistry::reset` for that exact tenant and subject. The reset removes
   the TOTP secret and all recovery codes. The user must enroll again on the
   next login. The registry only performs the removal; the caller is
   responsible for the re-authentication, authorization, and audit record.

Rules that must hold in any implementation:

- Never show or transmit an existing TOTP secret or recovery code. A reset
  creates a new secret and a new recovery set.
- A reset must not be possible from unauthenticated input alone, and an
  administrator must not be able to reset an account in another tenant.
- Burn a recovery code on every attempt that reaches redemption, not only on
  a successful re-enrollment.
- Log the reset event (actor, tenant, subject, reason) without logging
  secrets or codes.

## Passkeys (WebAuthn)

`passkey` verifies the security-critical parts of a ceremony:

| Check | Registration | Assertion |
|---|---|---|
| Client-data JSON shape and `type` | `webauthn.create` | `webauthn.get` |
| Challenge (constant-time) | yes | yes |
| Origin against the RP allow-list | yes | yes |
| `crossOrigin: true` rejected | yes | yes |
| RP ID hash = SHA-256(RP ID) | yes | yes |
| User presence flag | yes | yes |
| User verification flag (policy) | yes | yes |
| Credential ID binding | taken from auth data | yes |
| Signature over `authData \|\| SHA-256(clientDataJSON)` | packed (self or X.509) | always |
| Attestation certificate chain | packed with `x5c` (opt-in) | — |
| Signature counter | stored | checked and updated |

Supported algorithms are ES256 (ECDSA P-256/SHA-256) and Ed25519. Any other
COSE algorithm fails closed with `UnsupportedAlgorithm`.

`RelyingParty` requires a bare, lower-case RP ID and explicit HTTPS origins
(HTTP is allowed only for loopback development origins). An origin must be the
RP ID or a subdomain of it, and origins are compared after URL normalization so
casing or a default port cannot smuggle in a different origin.

Credentials are scoped to an optional tenant. Verification rejects a
credential presented under a different tenant with `TenantMismatch`; callers
should also key storage by tenant.

### Attestation trust

`verify_registration` accepts `none` attestation (it proves nothing about the
authenticator) and packed self-attestation, which is verified with the new
credential key. Packed attestation that carries an `x5c` certificate chain is
only accepted through `verify_registration_with_attestation`, which takes an
`AttestationTrust` built from FIDO metadata root certificates:

```rust
let trust = AttestationTrust::from_der_certificates(metadata_root_ders)?;
let credential = verify_registration_with_attestation(
    &rp, Some("acme"), &user_handle, &challenge, &registration, policy, &trust,
)?;
```

With trust anchors configured, a packed statement is verified as follows:

1. `x5c` must be a bounded array (1-8 certificates, 16 KiB each) of DER
   certificates, and the chain must validate with `rustls-webpki` up to one of
   the configured anchors at the current time.
2. The leaf certificate must be X.509 v3, non-CA (`basicConstraints` present
   with `CA:FALSE`), and have non-empty subject `C`, `O`, and `CN`, with
   `OU = "Authenticator Attestation"`.
3. The AAGUID extension (`1.3.6.1.4.1.45724.1.1.4`) must be non-critical and
   equal the AAGUID in the authenticator data. It may be absent only when that
   AAGUID is all zeroes.
4. The statement signature must verify over
   `authData || SHA-256(clientDataJSON)` with the leaf certificate key, using
   ES256 or EdDSA.

If trust anchors are configured, packed attestation without `x5c` is rejected
rather than silently downgraded to self-attestation. If no anchors are
configured, any `x5c` chain is rejected. TPM, Android Key, Apple, FIDO-U2F,
Android SafetyNet, and unknown formats always fail closed with
`UnsupportedAttestationFormat(AttestationFormat)`; ECDAA packed attestation is
also rejected.

The trust anchors are FIDO metadata roots supplied by the caller; no metadata
service (MDS) fetching, BLOB parsing, or authenticator allow-listing is done
here. Certificates are public but `AttestationTrust`'s `Debug` shows only the
anchor count.

### What is explicitly not implemented

- **Non-packed attestation.** TPM, Android Key, Apple, FIDO-U2F, and Android
  SafetyNet statements are rejected, not verified.
- **FIDO metadata service.** Anchors must be supplied by the caller; MDS BLOB
  download, signature checking, and AAGUID allow-listing are out of scope.
- **Real authenticator interop.** No hardware authenticator or platform
  passkey has been exercised; the tests use generated certificates.
- **Authenticator extensions.** Extension data is checked for well-formed CBOR
  but is never interpreted.
- **Browser transport.** Creating `PublicKeyCredential` options, serving the
  ceremony over HTTP, session binding, user-handle discovery, and persistence
  are the caller's responsibility.
- **Credential backup state.** The backup-eligibility and backup-state flags
  are not surfaced or enforced.

Do not describe a deployment as "full WebAuthn" or "attestation-verified"
unless the caller also supplies real FIDO metadata anchors and has verified
the browser ceremony and authenticator interoperability.
