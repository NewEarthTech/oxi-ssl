//! The presentation language of RFC 9846 §3 on the wire: big-endian
//! integers and vectors with a length prefix of one, two, or three bytes.
//!
//! [`Reader`] is strict: every read past the end, every vector length
//! outside its range or not a whole number of elements, and every byte
//! left after the last field is [`Error::DecodeError`]. [`Writer`] records
//! a vector that outgrows its length field and refuses it at
//! [`Writer::finish`], so a call site needs no check per field.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::Error;

/// Reads the fields of one structure from a byte slice.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The next `len` bytes.
    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        if len > self.bytes.len() {
            return Err(Error::DecodeError);
        }
        let (head, rest) = self.bytes.split_at(len);
        self.bytes = rest;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], Error> {
        let (head, rest) = self
            .bytes
            .split_first_chunk::<N>()
            .ok_or(Error::DecodeError)?;
        self.bytes = rest;
        Ok(head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        self.array::<1>().map(|&[byte]| byte)
    }

    pub(crate) fn u16(&mut self) -> Result<u16, Error> {
        self.array::<2>().map(|bytes| u16::from_be_bytes(*bytes))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Error> {
        self.array::<4>().map(|bytes| u32::from_be_bytes(*bytes))
    }

    fn length(&mut self, prefix: usize) -> Result<usize, Error> {
        let bytes = self.take(prefix)?;
        Ok(bytes
            .iter()
            .fold(0usize, |len, &byte| len << 8 | usize::from(byte)))
    }

    /// A vector `<min..max>` whose length takes `prefix` bytes.
    fn vector(&mut self, prefix: usize, min: usize, max: usize) -> Result<&'a [u8], Error> {
        let len = self.length(prefix)?;
        if len < min || len > max {
            return Err(Error::DecodeError);
        }
        self.take(len)
    }

    /// `opaque x<min..max>` with a one-byte length, `max` at most 255.
    pub(crate) fn vec8(&mut self, min: usize, max: usize) -> Result<&'a [u8], Error> {
        self.vector(1, min, max)
    }

    /// `opaque x<min..max>` with a two-byte length.
    pub(crate) fn vec16(&mut self, min: usize, max: usize) -> Result<&'a [u8], Error> {
        self.vector(2, min, max)
    }

    /// `opaque x<min..max>` with a three-byte length.
    pub(crate) fn vec24(&mut self, min: usize, max: usize) -> Result<&'a [u8], Error> {
        self.vector(3, min, max)
    }

    /// A vector of two-byte values, `T x<min..max>` with a two-byte length:
    /// its length must be even.
    pub(crate) fn u16_list(&mut self, min: usize, max: usize) -> Result<U16List<'a>, Error> {
        let bytes = self.vec16(min, max)?;
        U16List::new(bytes)
    }

    /// Checks that every byte was read.
    pub(crate) fn finish(self) -> Result<(), Error> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(Error::DecodeError)
        }
    }
}

/// A vector of two-byte values on the wire, such as a list of cipher
/// suites, groups, or signature schemes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct U16List<'a> {
    bytes: &'a [u8],
}

impl<'a> U16List<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len().is_multiple_of(2) {
            Ok(Self { bytes })
        } else {
            Err(Error::DecodeError)
        }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = u16> + 'a {
        self.bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_be_bytes(*pair))
    }
}

/// A set of two-byte values, such as extension types or the code points of
/// a peer's groups: one bit for each of the 65,536, so adding or finding a
/// value costs the same however long the list a peer sent.
pub(crate) struct CodeSet {
    words: Box<[u64; 1024]>,
}

impl CodeSet {
    pub(crate) fn new() -> Self {
        Self {
            words: Box::new([0; 1024]),
        }
    }

    /// The word and the bit of `value`.
    fn place(value: u16) -> (usize, u64) {
        (usize::from(value >> 6), 1 << (value & 63))
    }

    /// Adds `value`, and returns whether it was new.
    pub(crate) fn insert(&mut self, value: u16) -> bool {
        let (word, bit) = Self::place(value);
        let new = self.words[word] & bit == 0;
        self.words[word] |= bit;
        new
    }

    pub(crate) fn remove(&mut self, value: u16) {
        let (word, bit) = Self::place(value);
        self.words[word] &= !bit;
    }

    pub(crate) fn contains(&self, value: u16) -> bool {
        let (word, bit) = Self::place(value);
        self.words[word] & bit != 0
    }
}

impl FromIterator<u16> for CodeSet {
    fn from_iter<I: IntoIterator<Item = u16>>(values: I) -> Self {
        let mut set = Self::new();
        for value in values {
            set.insert(value);
        }
        set
    }
}

impl core::fmt::Debug for CodeSet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let len: u32 = self.words.iter().map(|word| word.count_ones()).sum();
        f.debug_struct("CodeSet").field("len", &len).finish()
    }
}

/// Writes the fields of one structure.
#[derive(Debug, Default)]
pub(crate) struct Writer {
    buf: Vec<u8>,
    /// Set when a vector outgrew its length field.
    overflow: bool,
}

impl Writer {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    pub(crate) fn u16(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    pub(crate) fn u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    pub(crate) fn bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// A vector whose content `body` writes, after a length of `prefix`
    /// bytes that may count at most `max` bytes.
    fn vector(&mut self, prefix: usize, max: usize, body: impl FnOnce(&mut Self)) {
        let at = self.buf.len();
        self.buf.resize(at + prefix, 0);
        body(self);
        let len = self.buf.len() - at - prefix;
        if len > max {
            self.overflow = true;
            return;
        }
        for (index, slot) in self.buf[at..at + prefix].iter_mut().enumerate() {
            let shift = 8 * (prefix - 1 - index);
            *slot = (len >> shift) as u8;
        }
    }

    pub(crate) fn vec8(&mut self, body: impl FnOnce(&mut Self)) {
        self.vector(1, 0xff, body);
    }

    pub(crate) fn vec16(&mut self, body: impl FnOnce(&mut Self)) {
        self.vector(2, 0xffff, body);
    }

    pub(crate) fn vec24(&mut self, body: impl FnOnce(&mut Self)) {
        self.vector(3, 0xff_ffff, body);
    }

    /// The bytes written.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] if a vector outgrew its length field, which
    /// only configured values (ALPN names, certificate chains) can make
    /// happen.
    pub(crate) fn finish(self) -> Result<Vec<u8>, Error> {
        if self.overflow {
            Err(Error::InvalidConfig)
        } else {
            Ok(self.buf)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Reader, Writer};
    use crate::Error;

    #[test]
    fn vectors_round_trip_with_each_prefix_length() {
        let mut writer = Writer::new();
        writer.vec8(|w| w.bytes(b"ab"));
        writer.vec16(|w| w.bytes(b"cde"));
        writer.vec24(|w| w.bytes(b""));
        let bytes = writer.finish().expect("fits");
        assert_eq!(bytes, b"\x02ab\x00\x03cde\x00\x00\x00");
        let mut reader = Reader::new(&bytes);
        assert_eq!(reader.vec8(0, 255), Ok(&b"ab"[..]));
        assert_eq!(reader.vec16(0, 65535), Ok(&b"cde"[..]));
        assert_eq!(reader.vec24(0, 10), Ok(&b""[..]));
        assert_eq!(reader.finish(), Ok(()));
    }

    #[test]
    fn a_vector_length_outside_its_range_is_a_decode_error() {
        assert_eq!(Reader::new(b"\x01a").vec8(2, 10), Err(Error::DecodeError));
        assert_eq!(Reader::new(b"\x03abc").vec8(0, 2), Err(Error::DecodeError));
        assert_eq!(Reader::new(b"\x05abc").vec8(0, 10), Err(Error::DecodeError));
    }

    #[test]
    fn trailing_bytes_are_a_decode_error() {
        let mut reader = Reader::new(b"\x01\x02");
        assert_eq!(reader.u8(), Ok(1));
        assert_eq!(reader.finish(), Err(Error::DecodeError));
    }

    #[test]
    fn an_odd_list_of_two_byte_values_is_a_decode_error() {
        assert_eq!(
            Reader::new(b"\x00\x03\x13\x01\x13").u16_list(2, 100),
            Err(Error::DecodeError)
        );
    }

    #[test]
    fn a_vector_too_long_for_its_length_field_is_refused_at_finish() {
        let mut writer = Writer::new();
        writer.vec8(|w| w.bytes(&[0; 256]));
        assert_eq!(writer.finish(), Err(Error::InvalidConfig));
    }
}
