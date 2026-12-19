use super::codec::{octet_string, protocol, tlv};
use crate::AuthError;
use std::collections::BTreeMap;

/// Escapes a value for use inside an LDAP filter (RFC 4515).
///
/// `*`, `(`, `)`, `\`, and NUL are escaped; every other character is valid
/// UTF-8 and may appear literally.
pub fn escape_filter_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '*' => escaped.push_str("\\2a"),
            '(' => escaped.push_str("\\28"),
            ')' => escaped.push_str("\\29"),
            '\\' => escaped.push_str("\\5c"),
            '\0' => escaped.push_str("\\00"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// A supported LDAP search filter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Filter {
    Equality { attribute: String, value: String },
    Presence(String),
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Box<Filter>),
}

impl Filter {
    /// Parses `(attr=value)`, `(attr=*)`, and `&`/`|`/`!` compositions.
    pub fn parse(input: &str) -> Result<Self, AuthError> {
        let (filter, rest) = parse_filter(input)?;
        if !rest.is_empty() {
            return Err(protocol("trailing LDAP filter input"));
        }
        Ok(filter)
    }

    /// Encodes the filter using the LDAP filter tags.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Equality { attribute, value } => tlv(
                0xa3,
                &[
                    octet_string(attribute.as_bytes()),
                    octet_string(value.as_bytes()),
                ]
                .concat(),
            ),
            Self::Presence(attribute) => tlv(0x87, attribute.as_bytes()),
            Self::And(filters) => tlv(
                0xa0,
                &filters
                    .iter()
                    .map(Self::encode)
                    .collect::<Vec<_>>()
                    .concat(),
            ),
            Self::Or(filters) => tlv(
                0xa1,
                &filters
                    .iter()
                    .map(Self::encode)
                    .collect::<Vec<_>>()
                    .concat(),
            ),
            Self::Not(filter) => tlv(0xa2, &filter.encode()),
        }
    }

    /// Evaluates the filter against lowercased attributes (used by tests and
    /// local directory mocks).
    pub fn matches(&self, attributes: &BTreeMap<String, Vec<String>>) -> bool {
        match self {
            Self::Equality { attribute, value } => attributes
                .get(&attribute.to_ascii_lowercase())
                .is_some_and(|values| values.iter().any(|candidate| candidate == value)),
            Self::Presence(attribute) => attributes.contains_key(&attribute.to_ascii_lowercase()),
            Self::And(filters) => filters.iter().all(|filter| filter.matches(attributes)),
            Self::Or(filters) => filters.iter().any(|filter| filter.matches(attributes)),
            Self::Not(filter) => !filter.matches(attributes),
        }
    }
}

fn parse_filter(input: &str) -> Result<(Filter, &str), AuthError> {
    let rest = input
        .strip_prefix('(')
        .ok_or_else(|| protocol("LDAP filter must start with `(`"))?;
    if let Some(rest) = rest.strip_prefix('&') {
        let (filters, rest) = parse_filter_list(rest)?;
        return Ok((Filter::And(filters), rest));
    }
    if let Some(rest) = rest.strip_prefix('|') {
        let (filters, rest) = parse_filter_list(rest)?;
        return Ok((Filter::Or(filters), rest));
    }
    if let Some(rest) = rest.strip_prefix('!') {
        let (filter, rest) = parse_filter(rest)?;
        let rest = rest
            .strip_prefix(')')
            .ok_or_else(|| protocol("LDAP filter is not closed"))?;
        return Ok((Filter::Not(Box::new(filter)), rest));
    }
    let end = rest
        .find(')')
        .ok_or_else(|| protocol("LDAP filter is not closed"))?;
    let item = &rest[..end];
    let rest = &rest[end + 1..];
    let (attribute, value) = item
        .split_once('=')
        .ok_or_else(|| protocol("LDAP filter item has no `=`"))?;
    if attribute.is_empty() {
        return Err(protocol("LDAP filter attribute is empty"));
    }
    let filter = if value == "*" {
        Filter::Presence(attribute.to_owned())
    } else {
        Filter::Equality {
            attribute: attribute.to_owned(),
            value: unescape_filter_value(value)?,
        }
    };
    Ok((filter, rest))
}

fn parse_filter_list(mut input: &str) -> Result<(Vec<Filter>, &str), AuthError> {
    let mut filters = Vec::new();
    while input.starts_with('(') {
        let (filter, rest) = parse_filter(input)?;
        filters.push(filter);
        input = rest;
    }
    let rest = input
        .strip_prefix(')')
        .ok_or_else(|| protocol("LDAP filter is not closed"))?;
    if filters.is_empty() {
        return Err(protocol("LDAP filter list is empty"));
    }
    Ok((filters, rest))
}

fn unescape_filter_value(value: &str) -> Result<String, AuthError> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            let hex = bytes
                .get(index + 1..index + 3)
                .and_then(|hex| std::str::from_utf8(hex).ok())
                .ok_or_else(|| protocol("LDAP filter escape is truncated"))?;
            decoded.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| protocol("LDAP filter escape is invalid"))?,
            );
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| protocol("LDAP filter value is not UTF-8"))
}
