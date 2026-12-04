use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use crate::{Error, Primitive, Tag};

/// An OBJECT IDENTIFIER, held as its DER contents octets in a fixed buffer
/// so that a `const` can declare one:
///
/// ```
/// use oxi_ssl_asn1::ObjectIdentifier;
///
/// const ML_KEM_768: ObjectIdentifier = ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.4.2");
/// assert_eq!(ML_KEM_768.to_string(), "2.16.840.1.101.3.4.4.2");
/// ```
///
/// Each arc is at most `u128::MAX`, and the contents octets are at most
/// [`ObjectIdentifier::MAX_LEN`]. DER makes the encoding unique, so two
/// identifiers are equal when their contents octets are.
#[derive(Clone)]
pub struct ObjectIdentifier {
    len: u8,
    bytes: [u8; Self::MAX_LEN],
}

impl ObjectIdentifier {
    /// The most contents octets an identifier holds. The longest identifiers
    /// in X.509 use stay under 40.
    pub const MAX_LEN: usize = 127;

    /// Parses dotted decimal text such as `"1.2.840.113549"` at compile time.
    ///
    /// # Panics
    ///
    /// When `text` is not a valid identifier. In a `const` that is a compile
    /// error. Parse text from input with [`str::parse`] instead.
    pub const fn from_dotted(text: &str) -> Self {
        match parse_dotted(text.as_bytes()) {
            Ok(oid) => oid,
            Err(_) => panic!("not a valid dotted object identifier"),
        }
    }

    /// The DER contents octets.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    const fn empty() -> Self {
        Self {
            len: 0,
            bytes: [0; Self::MAX_LEN],
        }
    }
}

impl PartialEq for ObjectIdentifier {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for ObjectIdentifier {}

impl fmt::Display for ObjectIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut subidentifiers = self
            .as_bytes()
            .split_inclusive(|octet| octet & 0x80 == 0)
            .map(|septets| {
                septets
                    .iter()
                    .fold(0u128, |value, &octet| value << 7 | u128::from(octet & 0x7f))
            });
        let Some(first) = subidentifiers.next() else {
            return Ok(());
        };
        let (root, second) = match first {
            0..40 => (0, first),
            40..80 => (1, first - 40),
            _ => (2, first - 80),
        };
        write!(f, "{root}.{second}")?;
        subidentifiers.try_for_each(|arc| write!(f, ".{arc}"))
    }
}

impl fmt::Debug for ObjectIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ObjectIdentifier({self})")
    }
}

impl FromStr for ObjectIdentifier {
    type Err = Error;

    /// Parses dotted decimal text: at least two arcs, a first arc of 0, 1,
    /// or 2, a second arc below 40 under 0 and 1, and no leading zeros.
    fn from_str(text: &str) -> Result<Self, Error> {
        parse_dotted(text.as_bytes())
    }
}

impl Primitive<'_> for ObjectIdentifier {
    const TAG: Tag = Tag::OBJECT_IDENTIFIER;

    fn decode(contents: &[u8]) -> Result<Self, Error> {
        if contents.last().is_none_or(|last| last & 0x80 != 0) {
            return Err(Error::InvalidOid);
        }
        for septets in contents.split_inclusive(|octet| octet & 0x80 == 0) {
            if septets.first() == Some(&0x80) {
                return Err(Error::InvalidOid);
            }
            septets
                .iter()
                .try_fold(0u128, |value, &octet| {
                    value
                        .checked_mul(128)?
                        .checked_add(u128::from(octet & 0x7f))
                })
                .ok_or(Error::InvalidOid)?;
        }
        let mut oid = Self::empty();
        let slot = oid
            .bytes
            .get_mut(..contents.len())
            .ok_or(Error::InvalidOid)?;
        slot.copy_from_slice(contents);
        oid.len = contents.len() as u8;
        Ok(oid)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_bytes());
    }
}

/// Parses dotted decimal text into DER contents octets. A `const fn` cannot
/// use `?`, so each step matches on its result.
const fn parse_dotted(text: &[u8]) -> Result<ObjectIdentifier, Error> {
    let (root, mut pos) = match parse_arc(text, 0) {
        Ok(arc) => arc,
        Err(error) => return Err(error),
    };
    if root > 2 || pos >= text.len() || text[pos] != b'.' {
        return Err(Error::InvalidOid);
    }
    let second;
    (second, pos) = match parse_arc(text, pos + 1) {
        Ok(arc) => arc,
        Err(error) => return Err(error),
    };
    if root < 2 && second >= 40 {
        return Err(Error::InvalidOid);
    }
    let Some(first) = second.checked_add(root * 40) else {
        return Err(Error::InvalidOid);
    };
    let mut oid = match push_subidentifier(ObjectIdentifier::empty(), first) {
        Ok(oid) => oid,
        Err(error) => return Err(error),
    };
    while pos < text.len() {
        if text[pos] != b'.' {
            return Err(Error::InvalidOid);
        }
        let arc;
        (arc, pos) = match parse_arc(text, pos + 1) {
            Ok(arc) => arc,
            Err(error) => return Err(error),
        };
        oid = match push_subidentifier(oid, arc) {
            Ok(oid) => oid,
            Err(error) => return Err(error),
        };
    }
    Ok(oid)
}

/// Parses the decimal arc that starts at `start` and returns it with the
/// position after it.
const fn parse_arc(text: &[u8], start: usize) -> Result<(u128, usize), Error> {
    let mut pos = start;
    let mut value: u128 = 0;
    while pos < text.len() && text[pos].is_ascii_digit() {
        if pos > start && text[start] == b'0' {
            return Err(Error::InvalidOid);
        }
        let digit = (text[pos] - b'0') as u128;
        value = match value.checked_mul(10) {
            Some(tens) => match tens.checked_add(digit) {
                Some(value) => value,
                None => return Err(Error::InvalidOid),
            },
            None => return Err(Error::InvalidOid),
        };
        pos += 1;
    }
    if pos == start {
        return Err(Error::InvalidOid);
    }
    Ok((value, pos))
}

/// Appends `value` as a base-128 subidentifier (X.690 8.19.2).
const fn push_subidentifier(
    mut oid: ObjectIdentifier,
    value: u128,
) -> Result<ObjectIdentifier, Error> {
    let mut septets = 1;
    while septets < 19 && value >> (7 * septets) != 0 {
        septets += 1;
    }
    if oid.len as usize + septets > ObjectIdentifier::MAX_LEN {
        return Err(Error::InvalidOid);
    }
    while septets > 0 {
        septets -= 1;
        let septet = (value >> (7 * septets)) as u8 & 0x7f;
        oid.bytes[oid.len as usize] = if septets == 0 { septet } else { septet | 0x80 };
        oid.len += 1;
    }
    Ok(oid)
}
