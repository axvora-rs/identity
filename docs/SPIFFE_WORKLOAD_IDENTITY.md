# SPIFFE workload identity

## Decision

`axvora-auth` uses established SPIFFE crates instead of implementing the
Workload API or TLS integration itself:

| Crate | Version | License | Purpose |
| --- | --- | --- | --- |
| `spiffe` | 0.19.0 | Apache-2.0 | SPIFFE types, Workload API client, X.509 and JWT sources |
| `spiffe-rustls` | 0.11.0 | Apache-2.0 | rustls client/server configuration with SPIFFE authorization |
| `spiffe-rustls-tokio` | 0.7.0 | Apache-2.0 | Tokio accept/connect helpers that expose the peer SPIFFE ID |

Upstream: <https://github.com/maxlambrecht/rust-spiffe>. All three declare
Rust 1.88 or newer, below AXVORA's 1.94 MSRV. Their cryptography is provided by
`rustls`, `aws-lc-rs`, and the SPIRE Workload API; AXVORA implements no
cryptographic primitive or protocol.

`cargo deny check` and `cargo audit` pass for the resulting dependency graph.

## Capabilities

Feature `spiffe` provides `WorkloadIdentity`:

- X.509-SVID acquisition through `X509Source`
- JWT-SVID acquisition through `JwtSource`
- X.509 trust bundles per trust domain
- background renewal and trust-bundle rotation handled by the sources
- explicit `shutdown`

Feature `spiffe-mtls` adds `workload_mtls`:

- `client_config` and `server_config` authorize an exact SPIFFE ID allow-list
- trust-domain policy is restricted to the local trust domain
- `TlsConnector`/`TlsAcceptor` expose the authenticated peer identity

## Revocation semantics

SPIFFE SVIDs are short-lived credentials. AXVORA does not claim immediate
remote revocation:

- Deleting a SPIRE registration entry stops renewal; an already issued SVID
  remains valid until its TTL expires.
- The Workload API can withdraw material on permission denial, and the
  sources then fail closed instead of returning stale credentials.
- Callers must bound SVID TTLs and must not treat a cached credential as
  valid after the source reports withdrawal or shutdown.

## Verification

`identity/crates/axvora-auth/tests/spire_live.rs` verifies X.509-SVID,
JWT-SVID, and trust-bundle acquisition. `spire_mtls_live.rs` verifies mutual
TLS with an exact SPIFFE ID allow-list and rejects an unlisted server
identity.

The tests run in a Linux workload container that shares the SPIRE agent's
Workload API socket volume, because Unix sockets do not cross the Docker
Desktop VM boundary on macOS:

```sh
SPIFFE_ENDPOINT_SOCKET=unix:/run/spire/socket/api.sock \
  cargo test -p axvora-auth --features spiffe-mtls \
  --test spire_live --test spire_mtls_live -- --ignored
```

Disposable SPIRE server and agent configuration is intentionally outside the
repository; no production trust domain, join token, or key is checked in.
