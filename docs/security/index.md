# Security documentation

Security-specific documentation for the `identity` repository: what is
protected, where the trust boundaries are, which controls exist, and what
residual risk remains.

## Authority

- [threat-model.md](threat-model.md) is authoritative for this repository's
  assets, trust boundaries, STRIDE threats, implemented controls, and residual
  risks.
- [SECURITY.md](../../SECURITY.md) is authoritative for vulnerability
  reporting, supported versions, and the dependency exception register.
- Ecosystem-wide security policy and architecture standards are owned by the
  coordinator checkout; this repository references them by name instead of
  copying them.
- [../AGENTS.md](../../AGENTS.md) records the repository's security constraints
  (fail closed, redact secrets, keep trusted principal/tenant context separate
  from untrusted metadata, no global identity or tenant context).

## Documents

Primary:

- [threat-model.md](threat-model.md) - assets, trust boundaries, threats,
  controls with test evidence, and residual risks.

Related long-form documents (legacy names preserved at the `docs/` root):

- [../JWT_KEY_LIFECYCLE.md](../JWT_KEY_LIFECYCLE.md) - key sources, rotation,
  refresh bounds, algorithm allowlisting, and emergency revocation.
- [../SPIFFE_WORKLOAD_IDENTITY.md](../SPIFFE_WORKLOAD_IDENTITY.md) - workload
  identity and revocation semantics for SPIFFE SVIDs.
- [../MFA_AND_PASSKEYS.md](../MFA_AND_PASSKEYS.md) - MFA factor handling,
  recovery/reset rules, and passkey attestation trust.

## Related standards

- `ARCHITECTURE_STANDARDS.md` and `QUALITY_GATES.md` in the coordinator
  checkout - error handling, tenancy, persistence, and gate requirements.
- `SECURITY.md` - repository security policy (linked above).
- `documentation-architecture.md` in the coordinator checkout - documentation
  ownership and validation rules.

## Implementation sources

- Credential verification and redaction: `crates/axvora-auth/src/jwt.rs`,
  `oidc.rs`, `http.rs`, `ldap/`, `mfa/`, `passkey/`.
- Agent, plugin, and workload identity binding:
  `crates/axvora-auth/src/agent.rs`, `plugin.rs`, `workload.rs`,
  `workload_mtls.rs`.
- Authorization and audit: `crates/axvora-authz/src/policy.rs`,
  `privileged/`.
- Tenant isolation: `crates/axvora-tenancy/src/` (`lib.rs`, `cache.rs`).

## Verification

- Test names cited in the threat-model control table (for example
  `rejects_a_tenant_mismatch_instead_of_relabelling`,
  `anonymous_subjects_are_always_denied`, `audit_chain_tamper_is_detected`).
- Ignored live tests under `crates/axvora-auth/tests/` for external providers.
- `tools/docs-check/check_docs.py` for documentation link and reachability
  checks (from the coordinator checkout).

## Known limitations

- Issuer and audience pinning are optional; a deployment that omits them keeps
  the weaker default (threat model, residual risks).
- Provider trust after HTTPS and issuer checks is assumed; live identity
  provider behavior is not exercised in unit tests.
- Passkey attestation requires caller-supplied FIDO metadata anchors; no
  hardware authenticator interop is claimed.
