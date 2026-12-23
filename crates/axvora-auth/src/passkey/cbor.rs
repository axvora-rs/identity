//! Minimal, bounded CBOR reader for WebAuthn structures.
//!
//! Only definite-length items are accepted. Tags, floats, indefinite lengths,
//! and nested input beyond the depth/item limits are rejected, which keeps a
//! hostile attestation object from causing unbounded work or allocation.

const MAX_DEPTH: usize = 8;
const MAX_ITEMS: usize = 256;
const MAX_BYTE_STRING: usize = 8192;

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Item<'a> {
    Unsigned(u64),
    Negative(i64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Item<'a>>),
    Map(Vec<(Item<'a>, Item<'a>)>),
    Bool(bool),
    Null,
}

impl<'a> Item<'a> {
    pub(crate) fn as_bytes(&self) -> Option<&'a [u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub(crate) fn as_text(&self) -> Option<&'a str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn as_int(&self) -> Option<i64> {
        match self {
            Self::Unsigned(value) => i64::try_from(*value).ok(),
            Self::Negative(value) => Some(*value),
            _ => None,
        }
    }

    pub(crate) fn map_get_text(&self, key: &str) -> Option<&Item<'a>> {
        let Self::Map(entries) = self else {
            return None;
        };
        entries
            .iter()
            .find(|(entry_key, _)| entry_key.as_text() == Some(key))
            .map(|(_, value)| value)
    }

    pub(crate) fn map_get_int(&self, key: i64) -> Option<&Item<'a>> {
        let Self::Map(entries) = self else {
            return None;
        };
        entries
            .iter()
            .find(|(entry_key, _)| entry_key.as_int() == Some(key))
            .map(|(_, value)| value)
    }

    pub(crate) fn is_empty_map(&self) -> bool {
        matches!(self, Self::Map(entries) if entries.is_empty())
    }
}

/// Parses exactly one item and rejects trailing bytes.
pub(crate) fn parse(input: &[u8]) -> Result<Item<'_>, ()> {
    let (item, consumed) = parse_prefix(input)?;
    if consumed != input.len() {
        return Err(());
    }
    Ok(item)
}

/// Parses one item and returns it with the number of bytes consumed.
pub(crate) fn parse_prefix(input: &[u8]) -> Result<(Item<'_>, usize), ()> {
    let mut reader = Reader {
        input,
        offset: 0,
        items: 0,
    };
    let item = reader.read(0)?;
    Ok((item, reader.offset))
}

struct Reader<'a> {
    input: &'a [u8],
    offset: usize,
    items: usize,
}

impl<'a> Reader<'a> {
    fn read(&mut self, depth: usize) -> Result<Item<'a>, ()> {
        if depth > MAX_DEPTH {
            return Err(());
        }
        self.items += 1;
        if self.items > MAX_ITEMS {
            return Err(());
        }
        let initial = self.byte()?;
        let major = initial >> 5;
        let additional = initial & 0x1f;
        match major {
            0 => Ok(Item::Unsigned(self.length(additional)?)),
            1 => {
                let value = i64::try_from(self.length(additional)?).map_err(|_| ())?;
                let negative = value.checked_add(1).and_then(i64::checked_neg).ok_or(())?;
                Ok(Item::Negative(negative))
            }
            2 => {
                let length = self.byte_length(additional)?;
                Ok(Item::Bytes(self.take(length)?))
            }
            3 => {
                let length = self.byte_length(additional)?;
                let bytes = self.take(length)?;
                Ok(Item::Text(std::str::from_utf8(bytes).map_err(|_| ())?))
            }
            4 => {
                let length = self.item_length(additional)?;
                let mut items = Vec::with_capacity(length);
                for _ in 0..length {
                    items.push(self.read(depth + 1)?);
                }
                Ok(Item::Array(items))
            }
            5 => {
                let length = self.item_length(additional)?;
                let mut entries = Vec::with_capacity(length);
                for _ in 0..length {
                    let key = self.read(depth + 1)?;
                    let value = self.read(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(Item::Map(entries))
            }
            7 => match additional {
                20 => Ok(Item::Bool(false)),
                21 => Ok(Item::Bool(true)),
                22 => Ok(Item::Null),
                _ => Err(()),
            },
            // Tags (6) are not expected in WebAuthn data and are rejected.
            _ => Err(()),
        }
    }

    fn byte(&mut self) -> Result<u8, ()> {
        let byte = *self.input.get(self.offset).ok_or(())?;
        self.offset += 1;
        Ok(byte)
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], ()> {
        let end = self.offset.checked_add(length).ok_or(())?;
        let slice = self.input.get(self.offset..end).ok_or(())?;
        self.offset = end;
        Ok(slice)
    }

    fn byte_length(&mut self, additional: u8) -> Result<usize, ()> {
        let length = usize::try_from(self.length(additional)?).map_err(|_| ())?;
        if length > MAX_BYTE_STRING {
            return Err(());
        }
        Ok(length)
    }

    fn item_length(&mut self, additional: u8) -> Result<usize, ()> {
        let length = usize::try_from(self.length(additional)?).map_err(|_| ())?;
        if length > MAX_ITEMS {
            return Err(());
        }
        Ok(length)
    }

    fn length(&mut self, additional: u8) -> Result<u64, ()> {
        match additional {
            0..=23 => Ok(u64::from(additional)),
            24 => Ok(u64::from(self.byte()?)),
            25 => {
                let bytes = self.take(2)?;
                Ok(u64::from(u16::from_be_bytes([bytes[0], bytes[1]])))
            }
            26 => {
                let bytes = self.take(4)?;
                Ok(u64::from(u32::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3],
                ])))
            }
            27 => {
                let bytes = self.take(8)?;
                let mut array = [0u8; 8];
                array.copy_from_slice(bytes);
                Ok(u64::from_be_bytes(array))
            }
            _ => Err(()),
        }
    }
}
