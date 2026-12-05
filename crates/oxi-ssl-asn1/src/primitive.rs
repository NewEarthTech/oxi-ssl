use alloc::vec::Vec;
use core::fmt;

use crate::{Error, Tag};

/// A primitive ASN.1 type: one universal tag and a DER codec for its
/// contents octets.
///
/// [`Reader::read`](crate::Reader::read) and
/// [`Writer::write`](crate::Writer::write) take any type that implements it,
/// and the `implicit` and `optional` variants of both apply the tagging rules
/// for free.
pub trait Primitive<'a>: Sized {
    /// The type's universal tag.
    const TAG: Tag;

    /// Parses DER contents octets.
    ///
    /// # Errors
    ///
    /// The error variant for the type when `contents` are not its DER
    /// encoding.
    fn decode(contents: &'a [u8]) -> Result<Self, Error>;

    /// Appends the DER contents octets.
    fn encode(&self, out: &mut Vec<u8>);
}

impl Primitive<'_> for bool {
    const TAG: Tag = Tag::BOOLEAN;

    fn decode(contents: &[u8]) -> Result<Self, Error> {
        match contents {
            [0x00] => Ok(false),
            [0xff] => Ok(true),
            _ => Err(Error::InvalidBoolean),
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.push(if *self { 0xff } else { 0x00 });
    }
}

/// The ASN.1 NULL value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Null;

impl Primitive<'_> for Null {
    const TAG: Tag = Tag::NULL;

    fn decode(contents: &[u8]) -> Result<Self, Error> {
        if contents.is_empty() {
            Ok(Self)
        } else {
            Err(Error::InvalidNull)
        }
    }

    fn encode(&self, _out: &mut Vec<u8>) {}
}

/// An OCTET STRING borrowed from the input.
///
/// Its octets may be a private key, so `Debug` prints only their length.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OctetString<'a>(&'a [u8]);

impl fmt::Debug for OctetString<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OctetString")
            .field(&Redacted(self.0))
            .finish()
    }
}

impl<'a> OctetString<'a> {
    /// An OCTET STRING holding `bytes`.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// The octets.
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

impl<'a> Primitive<'a> for OctetString<'a> {
    const TAG: Tag = Tag::OCTET_STRING;

    fn decode(contents: &'a [u8]) -> Result<Self, Error> {
        Ok(Self(contents))
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.0);
    }
}

/// Prints the length of a byte string in place of its bytes, for the
/// `Debug` of types whose bytes may be secret.
pub(crate) struct Redacted<'a>(pub(crate) &'a [u8]);

impl fmt::Debug for Redacted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{} bytes]", self.0.len())
    }
}
