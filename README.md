<div align="center">

# AXVORA Identity

**Authentication, authorization, and tenant-isolation contracts for AXVORA.**

[![crates.io](https://img.shields.io/crates/v/axvora-auth?style=flat-square)](https://crates.io/crates/axvora-auth)
[![docs.rs](https://img.shields.io/docsrs/axvora-auth?style=flat-square)](https://docs.rs/axvora-auth)
[![License](https://img.shields.io/badge/License-Apache%202.0-2563eb?style=flat-square)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.94-d97706?style=flat-square)](Cargo.toml)

[Framework](https://github.com/axvora-rs/axvora) · [Examples](https://github.com/axvora-rs/integration) · [Implementation status](https://github.com/axvora-rs/axvora/blob/master/docs/implementation-status.md)

</div>

---

Authentication, authorization, and tenant-isolation contracts for AXVORA. The repository contains `axvora-auth`, `axvora-authz`, and `axvora-tenancy`; JWT, LDAP, and OIDC HTTP support remain opt-in features.

## Install (pin 0.2.1 explicitly)

```toml
[dependencies]
axvora-auth = "0.2.1"      # features: jwt, ldap, oidc-http, mfa, passkeys, spiffe, spiffe-mtls
axvora-authz = "0.2.1"     # deny-by-default RBAC/ABAC decisions
axvora-tenancy = "0.2.1"   # tenant identifiers, resolution, isolation guards
```

Requires Rust 1.94 or newer. Pre-1.0: APIs may change between minor releases.
Each package is independently consumable from crates.io. The authoritative
ecosystem line is `0.2.1`; pin it explicitly — a bare `cargo add` resolves the
historical `0.2.0` artifact, a premature release kept only for transparency.
Until `0.2.1` is published (publication requires separate authorization), pin
the Git revision. This checkout's history carries the local `v0.0.1` tag; see
[CHANGELOG.md](CHANGELOG.md) and the
[version policy](https://github.com/axvora-rs/axvora/blob/master/docs/version-policy.md)
(branch `master`, unreleased).

## Verification

```sh
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo check --workspace --all-targets --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
```

## Support & community

- Questions and ideas: [GitHub Discussions on axvora](https://github.com/axvora-rs/axvora/discussions)
- Bugs and docs fixes: reporting guidance in the [axvora repository](https://github.com/axvora-rs/axvora/blob/master/CONTRIBUTING.md#reporting-bugs); please check the repository-local `AGENTS.md` and the [contribution guide](https://github.com/axvora-rs/axvora/blob/master/CONTRIBUTING.md) first.
- Security issues: follow the [security policy](https://github.com/axvora-rs/axvora/blob/master/SECURITY.md); do not open a public issue with exploit details.

## License

Apache-2.0. See [LICENSE](LICENSE).

## Release notes

See [CHANGELOG.md](CHANGELOG.md) for version changes.
