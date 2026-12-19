use crate::AuthError;
use base64ct::{Base64UrlUnpadded, Encoding};
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;

/// Validates the `state` returned on the callback.
pub fn validate_state(expected: &str, returned: Option<&str>) -> Result<(), AuthError> {
    match returned {
        Some(returned)
            if !expected.is_empty()
                && bool::from(expected.as_bytes().ct_eq(returned.as_bytes())) =>
        {
            Ok(())
        }
        _ => Err(AuthError::InvalidCredentials),
    }
}

/// Validates the `nonce` claim of a verified ID token.
///
/// The OIDC verifier stores unrecognized claims as principal attributes, so
/// the `nonce` claim is read from there. A missing nonce is rejected.
pub fn validate_nonce(principal: &crate::Principal, expected: &str) -> Result<(), AuthError> {
    let actual = principal
        .attributes
        .get("nonce")
        .and_then(|value| value.as_str())
        .ok_or(AuthError::InvalidCredentials)?;
    if expected.is_empty() || !bool::from(expected.as_bytes().ct_eq(actual.as_bytes())) {
        return Err(AuthError::InvalidCredentials);
    }
    Ok(())
}

/// 32 bytes from the OS CSPRNG as unpadded base64url.
pub(crate) fn random_token() -> Result<String, AuthError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| AuthError::NotConfigured)?;
    Ok(base64url(&bytes))
}

/// Generates a valid PKCE code verifier.
pub fn pkce_verifier() -> Result<String, AuthError> {
    random_token()
}

/// Computes the `S256` challenge: base64url(SHA-256(verifier)) without padding.
pub fn pkce_challenge(verifier: &str) -> String {
    base64url(&Sha256::digest(verifier.as_bytes()))
}

pub(crate) fn validate_verifier(verifier: &str) -> Result<(), AuthError> {
    if !(43..=128).contains(&verifier.len())
        || !verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
    {
        return Err(AuthError::MalformedCredentials);
    }
    Ok(())
}

/// Extracts the host from a URL authority after validating its port suffix.
pub(crate) fn endpoint_host(authority: &str) -> Option<&str> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']')?;
        host.parse::<std::net::Ipv6Addr>().ok()?;
        if !suffix.is_empty() {
            let port = suffix.strip_prefix(':')?;
            if port.is_empty() || port.parse::<u16>().is_err() {
                return None;
            }
        }
        return Some(host);
    }

    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if host.is_empty() || host.contains(['[', ']']) {
        return None;
    }
    if let Some(port) = port
        && (port.is_empty() || port.parse::<u16>().is_err())
    {
        return None;
    }
    Some(host)
}

/// Unpadded base64url per RFC 4648 §5.
pub fn base64url(bytes: &[u8]) -> String {
    // base64ct multiplies the input length by four. Split only at full triplets.
    const MAX_CHUNK: usize = usize::MAX / 4 / 3 * 3;
    bytes
        .chunks(MAX_CHUNK)
        .map(Base64UrlUnpadded::encode_string)
        .collect()
}

/// RFC 3986 percent-encoding for query components.
pub fn encode_component(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(char::from(byte));
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

pub(crate) fn encode_pairs(pairs: &[(&str, String)]) -> String {
    pairs
        .iter()
        .map(|(name, value)| format!("{}={}", encode_component(name), encode_component(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Parses a form-encoded token request body (used by transports and tests).
#[cfg(test)]
pub(crate) fn decode_form(body: &str) -> Option<BTreeMap<String, String>> {
    let mut decoded = BTreeMap::new();
    for pair in body.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = percent_decode(name)?;
        let value = percent_decode(value)?;
        if decoded.insert(name, value).is_some() {
            return None;
        }
    }
    Some(decoded)
}

#[cfg(test)]
pub(crate) fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                let high = *bytes.get(index + 1)?;
                let low = *bytes.get(index + 2)?;
                decoded.push(hex_digit(high)?.checked_mul(16)? + hex_digit(low)?);
                index += 3;
            }
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(decoded).ok()
}

#[cfg(test)]
pub(crate) fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
