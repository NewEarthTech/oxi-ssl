use alloc::vec::Vec;

use crate::{Error, Primitive, Tag};

/// A UTF8String borrowed from the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Utf8String<'a>(&'a str);

impl<'a> Utf8String<'a> {
    /// A UTF8String holding `text`.
    pub const fn new(text: &'a str) -> Self {
        Self(text)
    }

    /// The text.
    pub const fn as_str(&self) -> &'a str {
        self.0
    }
}

impl<'a> Primitive<'a> for Utf8String<'a> {
    const TAG: Tag = Tag::UTF8_STRING;

    fn decode(contents: &'a [u8]) -> Result<Self, Error> {
        core::str::from_utf8(contents)
            .map(Self)
            .map_err(|_| Error::InvalidString)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.0.as_bytes());
    }
}

/// A PrintableString borrowed from the input: letters, digits, space, and
/// `'()+,-./:=?` (X.680 Table 10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrintableString<'a>(&'a str);

impl<'a> PrintableString<'a> {
    /// A PrintableString holding `text`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidString`] when `text` holds another character.
    pub fn new(text: &'a str) -> Result<Self, Error> {
        let printable = |byte: &u8| byte.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(byte);
        if text.as_bytes().iter().all(printable) {
            Ok(Self(text))
        } else {
            Err(Error::InvalidString)
        }
    }

    /// The text.
    pub const fn as_str(&self) -> &'a str {
        self.0
    }
}

impl<'a> Primitive<'a> for PrintableString<'a> {
    const TAG: Tag = Tag::PRINTABLE_STRING;

    fn decode(contents: &'a [u8]) -> Result<Self, Error> {
        let text = core::str::from_utf8(contents).map_err(|_| Error::InvalidString)?;
        Self::new(text)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.0.as_bytes());
    }
}

/// An IA5String borrowed from the input: ASCII, 0x00 to 0x7F.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ia5String<'a>(&'a str);

impl<'a> Ia5String<'a> {
    /// An IA5String holding `text`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidString`] when `text` holds a character outside ASCII.
    pub fn new(text: &'a str) -> Result<Self, Error> {
        if text.is_ascii() {
            Ok(Self(text))
        } else {
            Err(Error::InvalidString)
        }
    }

    /// The text.
    pub const fn as_str(&self) -> &'a str {
        self.0
    }
}

impl<'a> Primitive<'a> for Ia5String<'a> {
    const TAG: Tag = Tag::IA5_STRING;

    fn decode(contents: &'a [u8]) -> Result<Self, Error> {
        let text = core::str::from_utf8(contents).map_err(|_| Error::InvalidString)?;
        Self::new(text)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.0.as_bytes());
    }
}
