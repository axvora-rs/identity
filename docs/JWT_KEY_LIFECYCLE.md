# JWT / OIDC Key Lifecycle (Hardening)

This document describes the expected key lifecycle for JWT/OIDC validation in `axvora-auth`.

## Requirements
- **Algorithm allowlist**: accept only explicitly configured algorithms; reject `none` and unexpected algs.
- **Key source**: load signing keys from trusted issuer JWKS/configured key material; never from untrusted request input.
- **`kid` handling**: select keys by `kid`; fail closed on unknown `kid` (no fallback to arbitrary keys).
- **Rotation**: support overlapping active keys (current + previous) during rotation window; remove retired keys after max token TTL + skew.
- **Refresh**: JWKS refresh must be bounded (timeout, size limit, cache TTL) and failure-tolerant (stale-while-valid within bounded window only when explicitly configured).
- **Validation**: always validate `iss`, `aud` (when configured), `exp`, `nbf`, and clock skew bounds.
- **Secrets/private keys**: never log key material, tokens, or raw claims containing secrets.
- **HS256 keys**: `JwtVerifier::hs256` rejects keys shorter than 32 bytes, as required by [RFC 7518 §3.2](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.2). Generate at least 32 random bytes with a cryptographically secure source. If an existing deployment uses a shorter key, rotate the issuer and verifier together and allow for the expiry of old tokens before removing the old validation path. Length alone does not ensure entropy.

The verifier delegates signature validation to `jsonwebtoken`; its `DecodingKey::from_secret` accepts arbitrary lengths. AXVORA checks the minimum at configuration time. See [upstream key construction](https://github.com/Keats/jsonwebtoken/blob/abbc3076742c4161347bc6b8bf4aa5eb86e1dc01/src/decoding.rs#L92) and [HMAC verification](https://github.com/Keats/jsonwebtoken/blob/abbc3076742c4161347bc6b8bf4aa5eb86e1dc01/src/crypto/aws_lc/hmac.rs).
- **Emergency revoke**: provide config path to disable a compromised `kid`/issuer and force JWKS refresh.

## Operational checklist
1. Rotate signing key: publish new key in JWKS, keep old key until all issued tokens expire.
2. Deploy validators with refreshed JWKS/cache.
3. Remove old key after TTL+skew window.
4. For compromise: remove key from JWKS, disable `kid`, invalidate sessions/tokens as policy requires, audit affected window.
