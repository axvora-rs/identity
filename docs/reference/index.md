# Reference and validation documents

Authoritative interfaces, long-form reference material, and recorded
validation evidence for `identity`.

## Public API reference

The crate-level API reference is generated from the source and hosted on
docs.rs:

- [axvora-auth](https://docs.rs/axvora-auth) - authentication primitives,
  providers, MFA, passkeys, workload identity.
- [axvora-authz](https://docs.rs/axvora-authz) - authorization decisions and the
  privileged-action workflow.
- [axvora-tenancy](https://docs.rs/axvora-tenancy) - tenant identifiers,
  resolution, guards, and cache.

The manifests in `crates/*/Cargo.toml` are authoritative for features,
dependencies, and MSRV (`1.94`).

## Long-form documents

These documents keep their original UPPERCASE filenames at the `docs/` root.
They were not renamed or moved; links below point to their current location.

Reference material:

- [JWT_KEY_LIFECYCLE.md](../JWT_KEY_LIFECYCLE.md) - expected JWT/OIDC key
  lifecycle, operational rotation checklist, and emergency revocation.
- [MFA_AND_PASSKEYS.md](../MFA_AND_PASSKEYS.md) - MFA factors, recovery and
  reset rules, passkey ceremony checks, and attestation trust.
- [SPIFFE_WORKLOAD_IDENTITY.md](../SPIFFE_WORKLOAD_IDENTITY.md) - SPIFFE crate
  choice, capabilities, and revocation semantics.

Validation evidence:

- [V-COMP-04_PROVIDER_EXCHANGEABILITY.md](../V-COMP-04_PROVIDER_EXCHANGEABILITY.md)
  - provider exchangeability evidence (Keycloak helpers, live Keycloak run,
  Mailgun/SMTP mail transport), with commands, results, and remaining gaps.

## Related routes

- [../index.md](../index.md) - documentation entry point.
- [../security/index.md](../security/index.md) - threat model and security
  context.
- [../implementation-status.md](../implementation-status.md) - current
  implementation and verification state.

## Implementation and verification sources

- Source: `crates/axvora-auth/src/`, `crates/axvora-authz/src/`,
  `crates/axvora-tenancy/src/`.
- Tests: module tests beside the source and `crates/axvora-auth/tests/` for
  ignored live runs.
- Verification commands: the [README](../../README.md).
