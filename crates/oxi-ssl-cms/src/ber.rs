//! A BER reader that keeps every element's bytes as read (X.690 section 8).
//!
//! CMS is BER: a streaming signer writes indefinite lengths and cuts the
//! content into a constructed OCTET STRING, and a signature still has to be
//! checked over what was sent. [`BerReader`] walks such input one element
//! at a time, copies nothing, and gives each element's whole encoding and
//! its contents. An indefinite length is found by walking the elements
//! inside it to their end-of-contents octets. Constructed elements nest at
//! most [`Limits::max_depth`](crate::Limits::max_depth) deep, which bounds
//! the stack and the work of finding an indefinite element's end.

use alloc::vec::Vec;

use oxi_ssl_asn1::{Class, Error, Primitive, Tag, Writer};

/// One element as read.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tlv<'a> {
    tag: Tag,
    encoding: &'a [u8],
    contents: &'a [u8],
}

impl<'a> Tlv<'a> {
    /// The element's tag.
    pub(crate) const fn tag(&self) -> Tag {
        self.tag
    }

    /// The whole element: identifier, length, contents, and the
    /// end-of-contents octets of an indefinite length.
    pub(crate) const fn encoding(&self) -> &'a [u8] {
        self.encoding
    }

    /// The contents octets; for an indefinite length, the elements before
    /// the end-of-contents octets.
    pub(crate) const fn contents(&self) -> &'a [u8] {
        self.contents
    }
}

/// A cursor over BER input that reads one element at a time.
#[derive(Clone, Debug)]
pub(crate) struct BerReader<'a> {
    input: &'a [u8],
    depth: usize,
    max_depth: usize,
}

impl<'a> BerReader<'a> {
    /// A reader over `input` at depth zero that descends at most
    /// `max_depth` constructed elements.
    pub(crate) const fn new(input: &'a [u8], max_depth: usize) -> Self {
        Self {
            input,
            depth: 0,
            max_depth,
        }
    }

    /// Whether every element has been read.
    pub(crate) const fn is_empty(&self) -> bool {
        self.input.is_empty()
    }

    /// The tag of the next element, or `None` at the end.
    pub(crate) fn peek_tag(&self) -> Result<Option<Tag>, Error> {
        if self.input.is_empty() {
            return Ok(None);
        }
        parse_tag(self.input).map(|(tag, _)| Some(tag))
    }

    /// Reads the next element, whatever its tag.
    pub(crate) fn read_any(&mut self) -> Result<Tlv<'a>, Error> {
        let (tlv, rest) = split(self.input, self.depth, self.max_depth)?;
        self.input = rest;
        Ok(tlv)
    }

    /// Reads the next element, which must have tag `tag`.
    pub(crate) fn read(&mut self, tag: Tag) -> Result<Tlv<'a>, Error> {
        let (tlv, rest) = split(self.input, self.depth, self.max_depth)?;
        if tlv.tag != tag {
            return Err(Error::UnexpectedTag {
                expected: tag,
                found: tlv.tag,
            });
        }
        self.input = rest;
        Ok(tlv)
    }

    /// Reads the next element when it has tag `tag`.
    pub(crate) fn read_optional(&mut self, tag: Tag) -> Result<Option<Tlv<'a>>, Error> {
        if self.peek_tag()? == Some(tag) {
            self.read(tag).map(Some)
        } else {
            Ok(None)
        }
    }

    /// A reader over the elements inside `tlv`, one level deeper.
    pub(crate) fn enter(&self, tlv: &Tlv<'a>) -> Result<Self, Error> {
        if !tlv.tag.is_constructed() {
            return Err(Error::InvalidTag);
        }
        if self.depth >= self.max_depth {
            return Err(Error::NestingLimit);
        }
        Ok(Self {
            input: tlv.contents,
            depth: self.depth + 1,
            max_depth: self.max_depth,
        })
    }

    /// Reads a SEQUENCE and gives a reader over its components.
    pub(crate) fn sequence(&mut self) -> Result<Self, Error> {
        let tlv = self.read(Tag::SEQUENCE)?;
        self.enter(&tlv)
    }

    /// Reads a SET and gives a reader over its components, in the order
    /// read: BER does not sort a SET OF.
    pub(crate) fn set(&mut self) -> Result<Self, Error> {
        let tlv = self.read(Tag::SET)?;
        self.enter(&tlv)
    }

    /// Reads a primitive value under its universal tag.
    pub(crate) fn primitive<T: Primitive<'a>>(&mut self) -> Result<T, Error> {
        let tlv = self.read(T::TAG)?;
        T::decode(tlv.contents)
    }

    /// Reads an INTEGER that fits a `u64`, as a version number is.
    pub(crate) fn small_integer(&mut self) -> Result<u64, Error> {
        self.primitive::<u64>()
    }

    /// Reads an OCTET STRING, or `[number] IMPLICIT OCTET STRING` when
    /// `number` is given, in either form: primitive, or constructed from
    /// segments (X.690 8.7), which are joined.
    pub(crate) fn octets(&mut self, number: Option<u32>) -> Result<Vec<u8>, Error> {
        let (primitive, constructed) = match number {
            None => (Tag::OCTET_STRING, Tag::new(Class::Universal, true, 4)),
            Some(n) => (Tag::context(n), Tag::context_constructed(n)),
        };
        match self.peek_tag()? {
            Some(tag) if tag == primitive => Ok(self.read(primitive)?.contents.to_vec()),
            Some(tag) if tag == constructed => {
                let tlv = self.read(constructed)?;
                let mut out = Vec::new();
                self.join_segments(&tlv, &mut out)?;
                Ok(out)
            }
            Some(found) => Err(Error::UnexpectedTag {
                expected: primitive,
                found,
            }),
            None => Err(Error::Truncated),
        }
    }

    /// Like [`BerReader::octets`], when the next element has one of the
    /// two tags.
    pub(crate) fn optional_octets(
        &mut self,
        number: Option<u32>,
    ) -> Result<Option<Vec<u8>>, Error> {
        let number_of = match number {
            None => (Class::Universal, 4),
            Some(n) => (Class::ContextSpecific, n),
        };
        match self.peek_tag()? {
            Some(tag) if (tag.class(), tag.number()) == number_of => self.octets(number).map(Some),
            _ => Ok(None),
        }
    }

    /// Appends the segments of a constructed OCTET STRING to `out`.
    fn join_segments(&self, tlv: &Tlv<'a>, out: &mut Vec<u8>) -> Result<(), Error> {
        let mut segments = self.enter(tlv)?;
        while !segments.is_empty() {
            let segment = segments.read_any()?;
            match segment.tag {
                Tag::OCTET_STRING => out.extend_from_slice(segment.contents),
                tag if tag == Tag::new(Class::Universal, true, 4) => {
                    segments.join_segments(&segment, out)?;
                }
                found => {
                    return Err(Error::UnexpectedTag {
                        expected: Tag::OCTET_STRING,
                        found,
                    });
                }
            }
        }
        Ok(())
    }

    /// Checks that every element has been read.
    pub(crate) fn finish(self) -> Result<(), Error> {
        if self.input.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingData)
        }
    }
}

/// Appends the DER elements in `der` to `writer`, each as it is.
pub(crate) fn write_der(writer: &mut Writer, der: &[u8]) {
    let mut reader = oxi_ssl_asn1::Reader::new(der);
    while let Ok(element) = reader.read_element() {
        writer.element(element.tag(), element.contents());
    }
}

/// Splits the first element off `input`, an element at nesting `depth`.
fn split(input: &[u8], depth: usize, max_depth: usize) -> Result<(Tlv<'_>, &[u8]), Error> {
    let (tag, after_tag) = parse_tag(input)?;
    if tag.class() == Class::Universal && tag.number() == 0 {
        return Err(Error::InvalidTag);
    }
    let (length, body) = parse_length(after_tag)?;
    let header = input.len() - body.len();
    let (contents_len, total) = match length {
        Some(len) => (len, len),
        None => {
            if !tag.is_constructed() {
                return Err(Error::IndefiniteLength);
            }
            if depth >= max_depth {
                return Err(Error::NestingLimit);
            }
            let end = indefinite_end(body, depth + 1, max_depth)?;
            (end, end + 2)
        }
    };
    let contents = body.get(..contents_len).ok_or(Error::Truncated)?;
    let total = header.checked_add(total).ok_or(Error::Truncated)?;
    let (encoding, rest) = input.split_at_checked(total).ok_or(Error::Truncated)?;
    Ok((
        Tlv {
            tag,
            encoding,
            contents,
        },
        rest,
    ))
}

/// Where the end-of-contents octets of an indefinite length are in `body`,
/// the input after its length octets, whose elements sit at `depth`.
fn indefinite_end(body: &[u8], depth: usize, max_depth: usize) -> Result<usize, Error> {
    let mut at = 0;
    loop {
        let rest = body.get(at..).ok_or(Error::Truncated)?;
        if rest.starts_with(&[0, 0]) {
            return Ok(at);
        }
        let (_, after) = split(rest, depth, max_depth)?;
        at += rest.len() - after.len();
    }
}

/// The tag at the start of `input` and the input after it.
fn parse_tag(input: &[u8]) -> Result<(Tag, &[u8]), Error> {
    let (&first, mut rest) = input.split_first().ok_or(Error::Truncated)?;
    let class = match first >> 6 {
        0 => Class::Universal,
        1 => Class::Application,
        2 => Class::ContextSpecific,
        _ => Class::Private,
    };
    let constructed = first & 0x20 != 0;
    let low = first & 0x1f;
    if low != 0x1f {
        return Ok((Tag::new(class, constructed, u32::from(low)), rest));
    }
    let mut number: u32 = 0;
    loop {
        let (&octet, next) = rest.split_first().ok_or(Error::Truncated)?;
        rest = next;
        if number == 0 && octet == 0x80 {
            return Err(Error::InvalidTag);
        }
        if number > u32::MAX >> 7 {
            return Err(Error::InvalidTag);
        }
        number = number << 7 | u32::from(octet & 0x7f);
        if octet & 0x80 == 0 {
            break;
        }
    }
    if number < 31 {
        return Err(Error::InvalidTag);
    }
    Ok((Tag::new(class, constructed, number), rest))
}

/// A length: `Some` for a definite one in any form BER allows (leading
/// zero octets included, X.690 8.1.3.5), `None` for an indefinite one.
/// The reserved first octet 0xFF is refused.
fn parse_length(input: &[u8]) -> Result<(Option<usize>, &[u8]), Error> {
    let (&first, rest) = input.split_first().ok_or(Error::Truncated)?;
    if first < 0x80 {
        return Ok((Some(usize::from(first)), rest));
    }
    if first == 0x80 {
        return Ok((None, rest));
    }
    if first == 0xff {
        return Err(Error::Truncated);
    }
    let (octets, rest) = rest
        .split_at_checked(usize::from(first & 0x7f))
        .ok_or(Error::Truncated)?;
    let zeros = octets.iter().take_while(|&&octet| octet == 0).count();
    let significant = octets.get(zeros..).unwrap_or_default();
    if significant.len() > size_of::<usize>() {
        return Err(Error::Truncated);
    }
    let len = significant
        .iter()
        .fold(0, |len, &octet| len << 8 | usize::from(octet));
    Ok((Some(len), rest))
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    const DEPTH: usize = 32;

    #[test]
    fn reads_an_indefinite_length_and_keeps_its_bytes() {
        let ber = [
            0x30, 0x80, 0x24, 0x80, 0x04, 0x01, 0xaa, 0x04, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x00,
            0x05,
        ];
        let mut reader = BerReader::new(&ber, DEPTH);
        let outer = reader.read(Tag::SEQUENCE).expect("SEQUENCE");
        assert_eq!(outer.encoding(), &ber[..14]);
        let mut inner = reader.enter(&outer).expect("enter");
        assert_eq!(inner.octets(None).expect("octets"), vec![0xaa, 0xbb]);
        inner.finish().expect("finish");
        assert_eq!(reader.finish(), Err(Error::TrailingData));
    }

    #[test]
    fn refuses_an_indefinite_primitive_and_a_missing_end() {
        let mut reader = BerReader::new(&[0x04, 0x80, 0x00, 0x00], DEPTH);
        assert_eq!(reader.read_any().err(), Some(Error::IndefiniteLength));
        let mut reader = BerReader::new(&[0x30, 0x80, 0x05, 0x00], DEPTH);
        assert_eq!(reader.read_any().err(), Some(Error::Truncated));
    }

    #[test]
    fn stops_at_the_depth_limit() {
        let mut deep = Vec::new();
        for _ in 0..40 {
            deep.extend_from_slice(&[0x30, 0x80]);
        }
        for _ in 0..40 {
            deep.extend_from_slice(&[0x00, 0x00]);
        }
        let mut reader = BerReader::new(&deep, DEPTH);
        assert_eq!(reader.read_any().err(), Some(Error::NestingLimit));
        let mut reader = BerReader::new(&deep, 64);
        assert!(reader.read_any().is_ok());
    }

    #[test]
    fn reads_long_lengths_with_leading_zeros() {
        let ber = [0x04, 0x82, 0x00, 0x01, 0x07];
        let mut reader = BerReader::new(&ber, DEPTH);
        assert_eq!(reader.octets(None).expect("octets"), vec![0x07]);
    }
}
