use alloc::vec::Vec;
use core::fmt;

use crate::primitive::Redacted;
use crate::{Error, Primitive, Tag};

/// A BIT STRING borrowed from the input: the bits in `bytes`, most
/// significant first, less `unused_bits` zero bits at the end
/// (X.690 8.6 and 11.2).
///
/// It may hold a key, so `Debug` prints only the length of its bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BitString<'a> {
    unused_bits: u8,
    bytes: &'a [u8],
}

impl fmt::Debug for BitString<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitString")
            .field("unused_bits", &self.unused_bits)
            .field("bytes", &Redacted(self.bytes))
            .finish()
    }
}

impl<'a> BitString<'a> {
    /// A BIT STRING of the bits in `bytes` less the last `unused_bits`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidBitString`] when `unused_bits` is above 7, when it is
    /// not 0 for empty `bytes`, or when one of the unused bits is set.
    pub fn new(unused_bits: u8, bytes: &'a [u8]) -> Result<Self, Error> {
        if unused_bits > 7 {
            return Err(Error::InvalidBitString);
        }
        let unused_mask = (1u8 << unused_bits) - 1;
        match bytes.last() {
            None if unused_bits != 0 => Err(Error::InvalidBitString),
            Some(last) if last & unused_mask != 0 => Err(Error::InvalidBitString),
            _ => Ok(Self { unused_bits, bytes }),
        }
    }

    /// How many bits at the end of the last byte are not part of the value.
    pub const fn unused_bits(&self) -> u8 {
        self.unused_bits
    }

    /// The bytes that hold the bits.
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

impl<'a> Primitive<'a> for BitString<'a> {
    const TAG: Tag = Tag::BIT_STRING;

    fn decode(contents: &'a [u8]) -> Result<Self, Error> {
        let (&unused_bits, bytes) = contents.split_first().ok_or(Error::InvalidBitString)?;
        Self::new(unused_bits, bytes)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.unused_bits);
        out.extend_from_slice(self.bytes);
    }
}
