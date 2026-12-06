# AXVORA Identity

Authentication, authorization, and tenant-isolation contracts for AXVORA. The repository contains `axvora-auth`, `axvora-authz`, and `axvora-tenancy`; JWT, LDAP, and OIDC HTTP support remain opt-in features.

Each package is independently consumable after its authorized crates.io release. None has been published yet.

## Verification

```sh
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo check --workspace --all-targets --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
```
