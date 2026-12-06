# Identity repository instructions

- Purpose: authentication, deny-by-default authorization, and tenant isolation.
- Keep trusted principal and tenant context separate from untrusted caller metadata.
- Enforce authorization in use cases and persistence boundaries; never rely on middleware alone.
- Preserve fail-closed behavior, secret redaction, bounded parsing, and explicit feature opt-ins.
- Do not add a global identity or tenant context.
- Keep JWT, LDAP, and OIDC HTTP dependencies optional; test features independently and together.
- For changes run formatting, workspace check, strict clippy, tests, and rustdoc with both default and all features.
- No real credentials, production data, publishing, or release tags in this repository.
