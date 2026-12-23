# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Release target

- `0.2.1` - Stabilization & Hardening (supersedes the unpublished `0.0.2`).

### Added

- Auth core: HTTP sessions, OAuth2 and OIDC primitives (`101e425`)
- OIDC browser login and Keycloak exchangeability (`5ececce`)
- Agent and workload identity, SPIFFE/mTLS (`0c0729c`)
- MFA and passkeys (`d0e5052`)
- Privileged authorization and negative tests (`4ed99cc`)
- Tenancy boundary and cache (`fcc8257`)

### Changed

- Workspace dependency lockfile refresh (`5e1c26b`)
- Coordinated workspace version bump to `0.0.2` (superseded by the `0.2.1` stabilization release) (`463041b`)
- Version policy: `0.0.1 -> 0.0.2 -> 0.2.1` is authoritative; the crates.io `0.1.0`/`0.2.0` artifacts are premature and preserved, never yanked.

## [0.0.1] - 2026-12-19

### Added

- Initial `0.0.1` release.
- Packages: `axvora-auth`, `axvora-authz`, `axvora-tenancy`.
- Initial commit (`7121bc6`).

### Changed

- Rename default branch from main to master (`51179a2`).

## Published crates.io artifacts (no matching tag)

- `0.1.0` - published 2026-12-06.
- `0.2.0` - published 2026-12-16.

These artifacts predate the corrected version policy. No `v0.1.0` or `v0.2.0` tag exists in this repository, and they are preserved for transparency - never yanked or deleted without explicit maintainer authorization. Their archive `.cargo_vcs_info.json` commits do not exist in this history (see `release/historical-archives.json`).

[Unreleased]: https://github.com/axvora-rs/identity/compare/v0.0.1...HEAD
[0.0.1]: https://github.com/axvora-rs/identity/releases/tag/v0.0.1
