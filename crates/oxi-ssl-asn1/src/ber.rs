use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::reader::{check_form, parse_tag};
use crate::writer::{length_len, tag_len};
use crate::{Class, Error, Reader, Tag, Writer};

/// Rewrites one BER element as its DER encoding (X.690 sections 8, 10, and
/// 11), for the formats whose specification makes a receiver accept BER,
/// such as a PKCS#8 key (RFC 5958 section 2). Read the result with
/// [`Reader`].
///
/// It makes every length definite and minimal, joins the segments of a
/// constructed BIT STRING, OCTET STRING, or character string into one
/// primitive value, writes TRUE as 0xFF, zeroes the unused bits of a BIT
/// STRING, and sorts the components of a SET into the order DER gives a
/// SET OF. Every SET is taken for a SET OF, as in the key formats. Other
/// primitive contents are copied as they are, so a value whose BER contents
/// differ from its DER contents in some other way, such as a UTCTime without
/// seconds, still fails when [`Reader`] reads it. The contents of an OCTET
/// STRING or BIT STRING are not looked into.
///
/// `implicit` names the context-specific tags among the outermost element's
/// components that stand for a universal type under IMPLICIT tagging, such
/// as `(1, Tag::BIT_STRING)` for OneAsymmetricKey's
/// `publicKey [1] IMPLICIT BIT STRING`. The tag alone does not say whether
/// such a component in constructed form is a string in segments or a
/// wrapper around one element. Every other tag outside the universal class
/// is read as its form says.
///
/// Constructed elements nest at most [`Reader::MAX_DEPTH`] deep, as in
/// [`Reader`]. The DER is measured before any of it is written, so input
/// whose DER would be longer than `max_len` bytes fails before anything is
/// allocated, and the DER is built in one buffer of its exact size, zeroized
/// on drop.
///
/// Never use it on signed data, such as a certificate: a signature covers
/// the bytes as sent, and DER is what makes those bytes unique.
///
/// ```
/// use oxi_ssl_asn1::{Tag, ber_to_der};
///
/// // SEQUENCE { OCTET STRING 'aabb'H } with an indefinite length, and the
/// // OCTET STRING sent as two segments.
/// let ber = [0x30, 0x80, 0x24, 0x80, 0x04, 0x01, 0xaa, 0x04, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x00];
/// let der = ber_to_der(&ber, &[], 1024)?;
/// assert_eq!(der.as_slice(), [0x30, 0x04, 0x04, 0x02, 0xaa, 0xbb]);
/// # Ok::<(), oxi_ssl_asn1::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::TooLarge`] when the DER would be longer than `max_len`,
/// [`Error::TrailingData`] when bytes follow the element,
/// [`Error::NestingLimit`] past [`Reader::MAX_DEPTH`],
/// [`Error::UnexpectedTag`] for a segment of a constructed string that has
/// another tag, [`Error::InvalidBitString`] or [`Error::InvalidBoolean`] for
/// a value BER does not allow, and the reader's errors for identifier and
/// length octets that are not BER, which include a primitive element of
/// indefinite length and a constructed element of a type that is primitive.
pub fn ber_to_der(
    ber: &[u8],
    implicit: &[(u32, Tag)],
    max_len: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut len = Count(0);
    if !element(ber, 0, implicit, &mut len)?.is_empty() {
        return Err(Error::TrailingData);
    }
    if len.0 > max_len {
        return Err(Error::TooLarge);
    }
    let mut writer = Writer::with_capacity(len.0);
    element(ber, 0, implicit, &mut writer)?;
    Ok(Zeroizing::new(writer.into_vec()))
}

/// [`ber_to_der`] of the element at the start of `ber`, which may have
/// bytes after it, and how many bytes of `ber` the element takes: as many
/// as its own length octets say, or up to its end-of-contents octets for an
/// indefinite length. The bytes after it are never read, so a reader of
/// decrypted bytes can parse them as far as their own encoding goes and
/// then compare where that ends with where their padding says they end.
///
/// ```
/// use oxi_ssl_asn1::ber_to_der_prefix;
///
/// // SEQUENCE { NULL } with an indefinite length, then two bytes of padding.
/// let ber = [0x30, 0x80, 0x05, 0x00, 0x00, 0x00, 0x02, 0x02];
/// let (der, read) = ber_to_der_prefix(&ber, &[], 1024)?;
/// assert_eq!(der.as_slice(), [0x30, 0x02, 0x05, 0x00]);
/// assert_eq!(read, 6);
/// // With a definite length, then bytes that are not BER.
/// let (der, read) = ber_to_der_prefix(&[0x04, 0x01, 0xaa, 0xff], &[], 1024)?;
/// assert_eq!((der.as_slice(), read), ([0x04, 0x01, 0xaa].as_slice(), 3));
/// # Ok::<(), oxi_ssl_asn1::Error>(())
/// ```
///
/// # Errors
///
/// The errors of [`ber_to_der`] other than [`Error::TrailingData`].
pub fn ber_to_der_prefix(
    ber: &[u8],
    implicit: &[(u32, Tag)],
    max_len: usize,
) -> Result<(Zeroizing<Vec<u8>>, usize), Error> {
    let mut len = Count(0);
    let read = ber.len() - element(ber, 0, implicit, &mut len)?.len();
    if len.0 > max_len {
        return Err(Error::TooLarge);
    }
    let mut writer = Writer::with_capacity(len.0);
    element(&ber[..read], 0, implicit, &mut writer)?;
    Ok((Zeroizing::new(writer.into_vec()), read))
}

/// Where the DER goes: a byte count on the first pass, a [`Writer`] on the
/// second. Both passes run the same code over the same input.
trait Sink {
    /// Writes an element with tag `tag` whose contents `f` writes, sorted as
    /// a SET OF when `sorted` is set.
    fn tlv<R>(
        &mut self,
        tag: Tag,
        sorted: bool,
        f: impl FnOnce(&mut Self) -> Result<R, Error>,
    ) -> Result<R, Error>;

    /// Writes contents octets.
    fn bytes(&mut self, bytes: &[u8]);
}

/// Counts the bytes of DER without writing them.
struct Count(usize);

impl Sink for Count {
    fn tlv<R>(
        &mut self,
        tag: Tag,
        _sorted: bool,
        f: impl FnOnce(&mut Self) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let start = self.0;
        let result = f(self)?;
        let len = self.0.saturating_sub(start);
        self.0 = self
            .0
            .saturating_add(tag_len(tag))
            .saturating_add(length_len(len));
        Ok(result)
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.0 = self.0.saturating_add(bytes.len());
    }
}

impl Sink for Writer {
    fn tlv<R>(
        &mut self,
        tag: Tag,
        sorted: bool,
        f: impl FnOnce(&mut Self) -> Result<R, Error>,
    ) -> Result<R, Error> {
        if sorted {
            self.sorted(tag, f)
        } else {
            self.constructed(tag, f)
        }
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.extend(bytes);
    }
}

/// The contents of an element: exactly its contents octets for a definite
/// length, or all the input after its length octets for an indefinite one,
/// whose contents end at the end-of-contents octets.
#[derive(Clone, Copy)]
struct Body<'a> {
    input: &'a [u8],
    indefinite: bool,
}

/// Writes the DER of the element at the start of `input`, which sits inside
/// `depth` constructed elements, and returns the input after it.
fn element<'a, S: Sink>(
    input: &'a [u8],
    depth: usize,
    implicit: &[(u32, Tag)],
    sink: &mut S,
) -> Result<&'a [u8], Error> {
    split(input, |tag, body| {
        let universal = match tag.class() {
            Class::Universal => Some(tag.number()),
            Class::ContextSpecific if depth == 1 => implicit
                .iter()
                .find(|(number, _)| *number == tag.number())
                .map(|(_, universal)| universal.number()),
            _ => None,
        };
        let constructed = tag.is_constructed();
        let primitive = Tag::new(tag.class(), false, tag.number());
        match universal {
            Some(3) => bit_string(primitive, constructed, body, depth, sink),
            Some(number) if is_string(number) => sink.tlv(primitive, false, |s| {
                segments(
                    constructed,
                    body,
                    Tag::OCTET_STRING,
                    depth,
                    &mut |segment| {
                        s.bytes(segment);
                        Ok(())
                    },
                )
            }),
            Some(number) => {
                check_form(Tag::new(Class::Universal, constructed, number))?;
                match number {
                    1 => boolean(tag, body, sink),
                    17 => components(tag, true, body, depth, implicit, sink),
                    _ if constructed => components(tag, false, body, depth, implicit, sink),
                    _ => copy(tag, body, sink),
                }
            }
            None if constructed => components(tag, false, body, depth, implicit, sink),
            None => copy(tag, body, sink),
        }
    })
}

/// Whether a universal type is a string whose BER encoding may be
/// constructed, as `[UNIVERSAL n] IMPLICIT OCTET STRING` (X.690 8.7, 8.23,
/// 8.25): OCTET STRING, ObjectDescriptor, the character strings, and
/// UTCTime and GeneralizedTime. BIT STRING is handled on its own.
const fn is_string(number: u32) -> bool {
    matches!(number, 4 | 7 | 12 | 18..=28 | 30)
}

/// Reads the identifier and length octets at the start of `input`, passes
/// the tag and body to `read`, and returns the input after the element.
/// `read` returns the input after the body, which for an indefinite length
/// is the input after the end-of-contents octets.
fn split<'a>(
    input: &'a [u8],
    read: impl FnOnce(Tag, Body<'a>) -> Result<&'a [u8], Error>,
) -> Result<&'a [u8], Error> {
    let (tag, rest) = parse_tag(input)?;
    let (&first, rest) = rest.split_first().ok_or(Error::Truncated)?;
    if first == 0x80 {
        if !tag.is_constructed() {
            return Err(Error::IndefiniteLength);
        }
        let body = Body {
            input: rest,
            indefinite: true,
        };
        return read(tag, body);
    }
    let (len, rest) = definite_length(first, rest)?;
    let (contents, rest) = rest.split_at_checked(len).ok_or(Error::Truncated)?;
    let body = Body {
        input: contents,
        indefinite: false,
    };
    read(tag, body)?;
    Ok(rest)
}

/// A definite length after its first octet `first`: the short form, or the
/// long form in any number of octets, leading zeros included
/// (X.690 8.1.3.4 and 8.1.3.5). The reserved first octet 0xFF is refused.
fn definite_length(first: u8, rest: &[u8]) -> Result<(usize, &[u8]), Error> {
    if first < 0x80 {
        return Ok((usize::from(first), rest));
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
    Ok((len, rest))
}

/// Calls `read` on each element of a constructed body, which returns the
/// input after it, and returns the input after the body.
fn each<'a>(
    body: Body<'a>,
    mut read: impl FnMut(&'a [u8]) -> Result<&'a [u8], Error>,
) -> Result<&'a [u8], Error> {
    let mut input = body.input;
    loop {
        if body.indefinite {
            if let [0, 0, rest @ ..] = input {
                return Ok(rest);
            }
        } else if input.is_empty() {
            return Ok(input);
        }
        input = read(input)?;
    }
}

/// Writes a constructed element and the DER of each of its components.
fn components<'a, S: Sink>(
    tag: Tag,
    sorted: bool,
    body: Body<'a>,
    depth: usize,
    implicit: &[(u32, Tag)],
    sink: &mut S,
) -> Result<&'a [u8], Error> {
    if depth >= Reader::MAX_DEPTH {
        return Err(Error::NestingLimit);
    }
    sink.tlv(tag, sorted, |s| {
        each(body, |input| element(input, depth + 1, implicit, s))
    })
}

/// Writes a primitive element as it is.
fn copy<'a, S: Sink>(tag: Tag, body: Body<'a>, sink: &mut S) -> Result<&'a [u8], Error> {
    sink.tlv(tag, false, |s| {
        s.bytes(body.input);
        Ok(&[][..])
    })
}

/// Writes a BOOLEAN, TRUE as 0xFF (X.690 8.2 and 11.1).
fn boolean<'a, S: Sink>(tag: Tag, body: Body<'a>, sink: &mut S) -> Result<&'a [u8], Error> {
    let value = match body.input {
        [0] => 0x00,
        [_] => 0xff,
        _ => return Err(Error::InvalidBoolean),
    };
    sink.tlv(tag, false, |s| {
        s.bytes(&[value]);
        Ok(&[][..])
    })
}

/// Calls `each` on the contents of every primitive segment of a string, in
/// order, and returns the input after the body. A constructed string holds
/// segments tagged `segment`, each primitive or itself constructed
/// (X.690 8.6.4 and 8.7.3).
fn segments<'a, F: FnMut(&'a [u8]) -> Result<(), Error>>(
    constructed: bool,
    body: Body<'a>,
    segment: Tag,
    depth: usize,
    each_segment: &mut F,
) -> Result<&'a [u8], Error> {
    if !constructed {
        each_segment(body.input)?;
        return Ok(&[]);
    }
    if depth >= Reader::MAX_DEPTH {
        return Err(Error::NestingLimit);
    }
    each(body, |input| {
        split(input, |tag, inner| {
            if tag.class() != Class::Universal || tag.number() != segment.number() {
                return Err(Error::UnexpectedTag {
                    expected: segment,
                    found: tag,
                });
            }
            segments(
                tag.is_constructed(),
                inner,
                segment,
                depth + 1,
                each_segment,
            )
        })
    })
}

/// Writes a BIT STRING as one primitive value with its unused bits zeroed
/// (X.690 8.6 and 11.2.1). Every segment but the last holds whole octets.
fn bit_string<'a, S: Sink>(
    tag: Tag,
    constructed: bool,
    body: Body<'a>,
    depth: usize,
    sink: &mut S,
) -> Result<&'a [u8], Error> {
    let mut len = 0usize;
    let mut unused = 0u8;
    segments(constructed, body, Tag::BIT_STRING, depth, &mut |segment| {
        let (&bits, data) = segment.split_first().ok_or(Error::InvalidBitString)?;
        if unused != 0 || bits > 7 || (data.is_empty() && bits != 0) {
            return Err(Error::InvalidBitString);
        }
        unused = bits;
        len += data.len();
        Ok(())
    })?;
    let kept = 0xffu8 << unused;
    sink.tlv(tag, false, |s| {
        s.bytes(&[unused]);
        let mut written = 0;
        segments(constructed, body, Tag::BIT_STRING, depth, &mut |segment| {
            let data = segment.get(1..).unwrap_or_default();
            written += data.len();
            match data.split_last() {
                Some((&last, rest)) if written == len => {
                    s.bytes(rest);
                    s.bytes(&[last & kept]);
                }
                _ => s.bytes(data),
            }
            Ok(())
        })
    })
}
