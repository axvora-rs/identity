use std::collections::BTreeMap;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::{MAX_RESPONSE_BYTES, filter::Filter};
use crate::AuthError;

pub(super) const BIND_REQUEST: u8 = 0x60;
pub(super) const BIND_RESPONSE: u8 = 0x61;
pub(crate) const UNBIND_REQUEST: u8 = 0x42;
pub(super) const SEARCH_REQUEST: u8 = 0x63;
pub(super) const SEARCH_ENTRY: u8 = 0x64;
pub(super) const SEARCH_DONE: u8 = 0x65;

pub(super) fn protocol(message: &'static str) -> AuthError {
    AuthError::ProviderMetadata(message.to_owned())
}

pub(super) async fn write(stream: &mut TcpStream, pdu: &[u8]) -> Result<(), AuthError> {
    stream
        .write_all(pdu)
        .await
        .map_err(|source| AuthError::provider_failure(source, "write LDAP request"))
}

/// Reads one complete LDAPMessage.
pub(crate) async fn read_message(stream: &mut TcpStream) -> Result<(i64, u8, Vec<u8>), AuthError> {
    let mut header = [0u8; 2];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|source| AuthError::provider_failure(source, "read LDAP response"))?;
    if header[0] != 0x30 {
        return Err(protocol("LDAP message is not a sequence"));
    }
    let mut length = usize::from(header[1]);
    if length & 0x80 != 0 {
        let count = length & 0x7f;
        if count == 0 || count > 4 {
            return Err(protocol("LDAP length is unsupported"));
        }
        let mut bytes = vec![0u8; count];
        stream
            .read_exact(&mut bytes)
            .await
            .map_err(|source| AuthError::provider_failure(source, "read LDAP response"))?;
        length = 0;
        for byte in bytes {
            length = (length << 8) | usize::from(byte);
        }
    }
    if length > MAX_RESPONSE_BYTES {
        return Err(protocol("LDAP response exceeds the size limit"));
    }
    let mut content = vec![0u8; length];
    stream
        .read_exact(&mut content)
        .await
        .map_err(|source| AuthError::provider_failure(source, "read LDAP response"))?;
    let mut reader = BerReader::new(&content);
    let id = reader
        .read_integer()
        .ok_or_else(|| protocol("LDAP message id is missing"))?;
    let (tag, operation) = reader
        .read_tlv()
        .ok_or_else(|| protocol("LDAP operation is missing"))?;
    if !reader.is_empty() {
        return Err(protocol("LDAP message contains trailing data"));
    }
    Ok((id, tag, operation.to_vec()))
}

pub(super) fn result_code(content: &[u8]) -> Result<u8, AuthError> {
    let mut reader = BerReader::new(content);
    let (tag, value) = reader
        .read_tlv()
        .ok_or_else(|| protocol("LDAP result code is missing"))?;
    if tag != 0x0a || value.len() != 1 {
        return Err(protocol("LDAP result code is malformed"));
    }
    Ok(value[0])
}

/// Parses a SearchResultEntry into its DN and lowercased attributes.
pub(crate) fn parse_search_entry(
    content: &[u8],
) -> Result<(String, BTreeMap<String, Vec<String>>), AuthError> {
    let mut reader = BerReader::new(content);
    let (tag, dn) = reader
        .read_tlv()
        .ok_or_else(|| protocol("LDAP entry DN is missing"))?;
    if tag != 0x04 {
        return Err(protocol("LDAP entry DN is malformed"));
    }
    let dn = String::from_utf8(dn.to_vec()).map_err(|_| protocol("LDAP entry DN is not UTF-8"))?;
    let (tag, attributes) = reader
        .read_tlv()
        .ok_or_else(|| protocol("LDAP entry attributes are missing"))?;
    if tag != 0x30 {
        return Err(protocol("LDAP entry attributes are malformed"));
    }
    if !reader.is_empty() {
        return Err(protocol("LDAP entry contains trailing data"));
    }
    let mut parsed = BTreeMap::new();
    let mut attributes = BerReader::new(attributes);
    while !attributes.is_empty() {
        let (tag, attribute) = attributes
            .read_tlv()
            .ok_or_else(|| protocol("LDAP attribute is truncated"))?;
        if tag != 0x30 {
            return Err(protocol("LDAP attribute is malformed"));
        }
        let mut attribute = BerReader::new(attribute);
        let (tag, name) = attribute
            .read_tlv()
            .ok_or_else(|| protocol("LDAP attribute name is missing"))?;
        if tag != 0x04 {
            return Err(protocol("LDAP attribute name is malformed"));
        }
        let name = String::from_utf8(name.to_vec())
            .map_err(|_| protocol("LDAP attribute name is not UTF-8"))?
            .to_ascii_lowercase();
        let (tag, values) = attribute
            .read_tlv()
            .ok_or_else(|| protocol("LDAP attribute values are missing"))?;
        if tag != 0x31 {
            return Err(protocol("LDAP attribute values are malformed"));
        }
        if !attribute.is_empty() {
            return Err(protocol("LDAP attribute contains trailing data"));
        }
        let mut values = BerReader::new(values);
        let mut collected = Vec::new();
        while !values.is_empty() {
            let (tag, value) = values
                .read_tlv()
                .ok_or_else(|| protocol("LDAP attribute value is truncated"))?;
            if tag != 0x04 {
                return Err(protocol("LDAP attribute value is malformed"));
            }
            collected.push(
                String::from_utf8(value.to_vec())
                    .map_err(|_| protocol("LDAP attribute value is not UTF-8"))?,
            );
        }
        if parsed.contains_key(&name) {
            return Err(protocol("LDAP entry contains a duplicate attribute"));
        }
        parsed.insert(name, collected);
    }
    Ok((dn, parsed))
}

/// Minimal BER reader for LDAP messages.
pub(crate) struct BerReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> BerReader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.position == self.bytes.len()
    }

    pub(crate) fn read_tlv(&mut self) -> Option<(u8, &'a [u8])> {
        let tag = *self.bytes.get(self.position)?;
        let first = *self.bytes.get(self.position + 1)?;
        let mut position = self.position + 2;
        let length = if first & 0x80 == 0 {
            usize::from(first)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return None;
            }
            let mut length = 0usize;
            for index in 0..count {
                length = (length << 8) | usize::from(*self.bytes.get(position + index)?);
            }
            position += count;
            length
        };
        let end = position.checked_add(length)?;
        let content = self.bytes.get(position..end)?;
        self.position = end;
        Some((tag, content))
    }

    pub(crate) fn read_integer(&mut self) -> Option<i64> {
        let (tag, value) = self.read_tlv()?;
        if tag != 0x02 || value.is_empty() || value.len() > 8 {
            return None;
        }
        let mut number = i64::from(value[0] as i8);
        for byte in &value[1..] {
            number = (number << 8) | i64::from(*byte);
        }
        Some(number)
    }
}

/// Encodes a BER length.
pub fn encode_length(length: usize) -> Vec<u8> {
    if length < 0x80 {
        return vec![length as u8];
    }
    let mut bytes = Vec::new();
    let mut value = length;
    while value > 0 {
        bytes.insert(0, (value & 0xff) as u8);
        value >>= 8;
    }
    let mut encoded = vec![0x80 | bytes.len() as u8];
    encoded.extend(bytes);
    encoded
}

/// Encodes one BER TLV.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut encoded = vec![tag];
    encoded.extend(encode_length(content.len()));
    encoded.extend_from_slice(content);
    encoded
}

/// Minimal two's-complement BER INTEGER.
pub fn integer(value: i64) -> Vec<u8> {
    let mut bytes = value.to_be_bytes().to_vec();
    while bytes.len() > 1
        && ((bytes[0] == 0 && bytes[1] & 0x80 == 0) || (bytes[0] == 0xff && bytes[1] & 0x80 != 0))
    {
        bytes.remove(0);
    }
    tlv(0x02, &bytes)
}

pub fn enumerated(value: u8) -> Vec<u8> {
    tlv(0x0a, &[value])
}

pub fn boolean(value: bool) -> Vec<u8> {
    tlv(0x01, &[if value { 0xff } else { 0x00 }])
}

pub fn octet_string(value: &[u8]) -> Vec<u8> {
    tlv(0x04, value)
}

pub fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// Encodes a simple bind request.
pub fn bind_request(message_id: i64, dn: &str, password: &str) -> Vec<u8> {
    let operation = tlv(
        BIND_REQUEST,
        &[
            integer(3),
            octet_string(dn.as_bytes()),
            tlv(0x80, password.as_bytes()),
        ]
        .concat(),
    );
    sequence(&[integer(message_id), operation])
}

/// Encodes an unbind request.
pub fn unbind_request(message_id: i64) -> Vec<u8> {
    sequence(&[integer(message_id), tlv(UNBIND_REQUEST, &[])])
}

/// Encodes a subtree search request for `attributes`.
pub fn search_request(
    message_id: i64,
    base_dn: &str,
    filter: &Filter,
    attributes: &[&str],
) -> Vec<u8> {
    let operation = tlv(
        SEARCH_REQUEST,
        &[
            octet_string(base_dn.as_bytes()),
            enumerated(2), // wholeSubtree
            enumerated(0), // neverDerefAliases
            integer(0),    // sizeLimit: the client rejects ambiguity
            integer(10),   // timeLimit seconds
            boolean(false),
            filter.encode(),
            sequence(
                &attributes
                    .iter()
                    .map(|attribute| octet_string(attribute.as_bytes()))
                    .collect::<Vec<_>>(),
            ),
        ]
        .concat(),
    );
    sequence(&[integer(message_id), operation])
}
