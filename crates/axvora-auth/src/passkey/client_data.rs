//! Bounded parsing of WebAuthn `clientDataJSON`.

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::Deserialize;

use super::PasskeyError;

/// The ceremony a client-data blob belongs to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientDataType {
    Create,
    Get,
}

#[derive(Deserialize)]
struct Fields {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default, rename = "crossOrigin")]
    cross_origin: bool,
}

/// Validated client data. The challenge is decoded from base64url and kept as
/// bytes so callers can compare it in constant time.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientData {
    kind: ClientDataType,
    challenge: Vec<u8>,
    origin: String,
    cross_origin: bool,
}

impl ClientData {
    /// Refuse anything larger; client data is normally a few hundred bytes.
    pub const MAX_BYTES: usize = 4096;
    /// Refuse oversized challenges.
    pub const MAX_CHALLENGE_BYTES: usize = 128;
    /// Bound for the origin string before URL parsing.
    pub const MAX_ORIGIN_BYTES: usize = 2048;
    /// Bound for the encoded challenge before decoding.
    const MAX_ENCODED_CHALLENGE_BYTES: usize = 256;

    /// Parses and structurally validates client data. Origin allow-listing
    /// and challenge comparison happen in the ceremony functions.
    pub fn parse(raw: &[u8]) -> Result<Self, PasskeyError> {
        if raw.is_empty() {
            return Err(PasskeyError::MalformedClientData);
        }
        if raw.len() > Self::MAX_BYTES {
            return Err(PasskeyError::InputTooLarge);
        }
        let fields: Fields =
            serde_json::from_slice(raw).map_err(|_| PasskeyError::MalformedClientData)?;
        let kind = match fields.kind.as_str() {
            "webauthn.create" => ClientDataType::Create,
            "webauthn.get" => ClientDataType::Get,
            _ => return Err(PasskeyError::UnexpectedClientDataType),
        };
        if fields.challenge.is_empty() || fields.challenge.len() > Self::MAX_ENCODED_CHALLENGE_BYTES
        {
            return Err(PasskeyError::MalformedClientData);
        }
        let challenge = Base64UrlUnpadded::decode_vec(&fields.challenge)
            .map_err(|_| PasskeyError::MalformedClientData)?;
        if challenge.is_empty() || challenge.len() > Self::MAX_CHALLENGE_BYTES {
            return Err(PasskeyError::MalformedClientData);
        }
        if fields.origin.is_empty() || fields.origin.len() > Self::MAX_ORIGIN_BYTES {
            return Err(PasskeyError::MalformedClientData);
        }
        Ok(Self {
            kind,
            challenge,
            origin: fields.origin,
            cross_origin: fields.cross_origin,
        })
    }

    pub fn kind(&self) -> ClientDataType {
        self.kind
    }

    pub fn challenge(&self) -> &[u8] {
        &self.challenge
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn cross_origin(&self) -> bool {
        self.cross_origin
    }
}
