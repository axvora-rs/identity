# V-COMP-04 — Provider exchangeability (Keycloak, Mailgun)

Requirement: V-COMP-04 (§7.1), repo `identity`, secondary `enterprise`.

Acceptance criteria:

1. Providers implement explicit traits
2. Keycloak helpers exist
3. Mail delivery is replaceable

Status after this session: all three criteria are covered by executable evidence.
The registry entry was not edited; its `external_blockers` ("No Mailgun API
transport and no live Keycloak") are both addressed below.

## Scope note

The Keycloak helpers live in `identity/crates/axvora-auth`. Mail delivery
lives in the secondary repo `enterprise/crates/axvora-notifications`, where the
explicit `Transport` trait already exists; the new Mailgun transport is added
there rather than duplicating the trait in `identity`.

## 1. Explicit provider traits

- `axvora_auth::TokenVerifier` / `OidcVerifier` (identity) for token validation.
- `axvora_notifications::Transport` (enterprise) for delivery. Implementors:
  `MemoryTransport`, `SmtpTransport` (feature `smtp`), and the new
  `MailgunTransport` (feature `mailgun`). `NotificationRouter<T: Transport>`
  renders and routes independently of the provider, so transports are
  interchangeable without changing callers.

## 2. Keycloak helpers and live Keycloak

Helpers already present in `identity/crates/axvora-auth/src/keycloak.rs`:
`KeycloakRealm` (realm/discovery URLs, discovery bound to the configured
realm and origin), `KeycloakEndpoints` (endpoints, back-channel flags,
RP-initiated logout URL), and `KeycloakClaims` (realm/client roles, groups,
nested tenant claim, principal mapping). Unit tests cover realm binding,
logout encoding, and claim mapping.

Live verification used the pre-existing ignored integration tests
`tests/keycloak_live.rs` and `tests/keycloak_browser_live.rs` against a
disposable Keycloak container:

- Container: `axvora-live-keycloak-vcomp04`, image
  `quay.io/keycloak/keycloak:26.1`, `start-dev --import-realm`, published on
  `127.0.0.1` with a Docker-assigned ephemeral port (loopback only).
- Imported a synthetic realm `axvora` with one confidential client and one
  synthetic user; all secrets were synthetic placeholders.
- Environment (names only): `AXVORA_TEST_KEYCLOAK_ISSUER`,
  `AXVORA_TEST_KEYCLOAK_CLIENT_ID`, `AXVORA_TEST_KEYCLOAK_CLIENT_SECRET`,
  `AXVORA_TEST_KEYCLOAK_USERNAME`, `AXVORA_TEST_KEYCLOAK_PASSWORD`.

Commands (from `identity/`):

```sh
cargo test -p axvora-auth --features oidc-http --test keycloak_live -- --ignored --test-threads=1
cargo test -p axvora-auth --features oidc-http --test keycloak_browser_live -- --ignored --test-threads=1
```

Results:

- `keycloak_live`: 2 passed, 0 failed
  (`keycloak_id_token_is_verified_with_issuer_and_audience`,
  `keycloak_rejects_issuer_and_audience_substitution`). Discovery, JWKS fetch,
  ID-token validation with the real issuer and client audience succeeded, and
  tokens were rejected when verified against a wrong issuer or a wrong
  audience.
- `keycloak_browser_live`: 1 passed, 0 failed
  (`keycloak_browser_code_flow_with_pkce`): authorization redirect, login form,
  PKCE callback, token exchange, and ID-token verification.

No defect was found, so no production code in the Keycloak path was changed.
The container was removed after the run.

## 3. Replaceable mail delivery (Mailgun + SMTP)

New file `enterprise/crates/axvora-notifications/src/mailgun.rs`:

- `MailgunTransport` implements the existing `Transport` trait for
  `Channel::Email`.
- `MailgunConfig`: domain, API key (redacted in `Debug`), sender, API origin
  (default `https://api.mailgun.net`), timeout, and an explicit
  loopback-only plaintext opt-in for local mocks.
- Sends `POST {origin}/v3/{domain}/messages` with HTTP Basic auth
  (`api:<key>`) and form fields `from`, `to`, `text`, optional `subject`, and
  optional `v:tenant`.
- Rejects header-injection characters, invalid domains/addresses, non-HTTPS
  origins (unless loopback plaintext is explicitly enabled), and unsupported
  channels. Non-2xx responses become `NotificationError::Delivery` with a
  bounded operation label and only the status code (never the response body).
- Tests use a local mock HTTP server over a loopback `TcpListener`; no real
  Mailgun credentials or network calls are involved.

Feature wiring: `mailgun = ["dep:reqwest", "dep:tokio"]` in
`axvora-notifications`; `reqwest` added to the enterprise workspace with
`default-features = false, features = ["rustls", "form"]`. `smtp` remains a
separate feature and implementation of the same trait.

Commands and results (from `enterprise/`):

```sh
cargo fmt --all -- --check                     # clean
cargo clippy -p axvora-notifications --all-targets --all-features -- -D warnings   # 0 errors
cargo clippy -p axvora-notifications --all-targets --no-default-features --features mailgun -- -D warnings  # 0 errors
cargo test -p axvora-notifications                          # 4 passed
cargo test -p axvora-notifications --features mailgun        # 9 passed
cargo test -p axvora-notifications --features smtp           # 15 passed, 1 ignored (live SMTP)
cargo test -p axvora-notifications --all-features            # 20 passed, 1 ignored (live SMTP)
cargo test -p axvora-notifications --all-features --lib mailgun   # 5 passed
cargo doc -p axvora-notifications --all-features --no-deps   # ok
```

Live SMTP replacement check against a disposable Mailpit
(`axllent/mailpit:v1.22`, loopback ephemeral port, removed afterwards):

```sh
AXVORA_TEST_SMTP_PORT=<port> cargo test -p axvora-notifications --features smtp --test smtp_live -- --ignored
# 1 passed
```

Identity gates (from `identity/`):

```sh
cargo fmt --all -- --check                                  # clean
cargo clippy -p axvora-auth --all-targets --all-features -- -D warnings   # 0 errors
cargo test -p axvora-auth                                  # 36 passed, 1 ignored
cargo test -p axvora-auth --features oidc-http             # 78 passed, 5 ignored
```

## Remaining gaps

- `KeycloakRealm` intentionally requires an HTTPS base URL, so it cannot be
  pointed directly at a plaintext loopback dev realm; live Keycloak validation
  used `OidcHttpClient::with_insecure_loopback` instead. This is a deliberate
  security constraint, not a defect.
- The Mailgun transport is verified against a local mock only. It has not been
  exercised against the real Mailgun service (no real credentials by policy).
- TLS SMTP/STARTTLS is still unimplemented in `SmtpTransport`; plaintext is
  loopback-only. This is unchanged by this work.
- `enterprise/Cargo.lock` gained the `reqwest`/tokio dependency entries as a
  direct consequence of the new optional feature. `identity/Cargo.lock` was
  already modified before this session and was left as found.
