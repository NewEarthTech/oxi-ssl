use alloc::vec::Vec;
use core::fmt;

use crate::primitive::Redacted;
use crate::writer::push_unsigned;
use crate::{Error, Primitive, Tag};

/// An INTEGER borrowed from the input: minimal big-endian two's-complement
/// bytes (X.690 8.3).
///
/// Use it for values that may not fit a machine integer, such as serial
/// numbers and RSA key components. [`u64`] also implements [`Primitive`] for
/// small non-negative values.
///
/// It may be part of a private key, so `Debug` prints only its length.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Integer<'a> {
    bytes: &'a [u8],
}

impl fmt::Debug for Integer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Integer")
            .field("bytes", &Redacted(self.bytes))
            .finish()
    }
}

impl<'a> Integer<'a> {
    /// Checks that `bytes` are a minimal two's-complement encoding.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInteger`] when `bytes` are empty or start with an octet
    /// that only repeats the sign of the next.
    pub fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        match bytes {
            [] => Err(Error::InvalidInteger),
            [0x00, next, ..] if *next < 0x80 => Err(Error::InvalidInteger),
            [0xff, next, ..] if *next >= 0x80 => Err(Error::InvalidInteger),
            _ => Ok(Self { bytes }),
        }
    }

    /// The minimal big-endian two's-complement bytes.
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Whether the value is below zero.
    pub fn is_negative(&self) -> bool {
        self.bytes.first().is_some_and(|&top| top >= 0x80)
    }
}

impl<'a> Primitive<'a> for Integer<'a> {
    const TAG: Tag = Tag::INTEGER;

    fn decode(contents: &'a [u8]) -> Result<Self, Error> {
        Self::new(contents)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.bytes);
    }
}

impl Primitive<'_> for u64 {
    const TAG: Tag = Tag::INTEGER;

    fn decode(contents: &[u8]) -> Result<Self, Error> {
        let integer = Integer::new(contents)?;
        if integer.is_negative() {
            return Err(Error::IntegerOverflow);
        }
        let magnitude = match integer.as_bytes() {
            [0x00, rest @ ..] if !rest.is_empty() => rest,
            bytes => bytes,
        };
        if magnitude.len() > 8 {
            return Err(Error::IntegerOverflow);
        }
        Ok(magnitude
            .iter()
            .fold(0, |value, &octet| value << 8 | u64::from(octet)))
    }

    fn encode(&self, out: &mut Vec<u8>) {
        push_unsigned(out, &self.to_be_bytes());
    }
}
