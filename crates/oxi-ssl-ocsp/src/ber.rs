//! BER as OpenSSL 4.1.1 reads OCSP, and the bytes its signatures cover.
//!
//! RFC 6960 signs the DER of tbsResponseData and of TBSRequest. A message
//! read from BER is checked the way both oracles check it: over the DER
//! they write back from what they parsed, which is not the DER rewriting
//! of the bytes as read in three places (docs/research/ocsp-oracle.md,
//! "BER"):
//!
//! - a Name keeps its bytes as read, BER header included;
//! - an extension's critical BOOLEAN keeps its contents octet when it is
//!   not zero, and is left out when it is zero, as DER leaves out a
//!   DEFAULT;
//! - everything else is rewritten as DER: minimal definite lengths, joined
//!   string segments, TRUE as 0xFF, an explicit version kept.
//!
//! [`split`] walks BER one element at a time and finds an indefinite
//! length's end by walking what it holds, at most [`MAX_DEPTH`]
//! constructed elements deep, which bounds the stack and the work.

use alloc::vec::Vec;

use oxi_ssl_asn1::{Class, Error, Tag, Writer, ber_to_der};

/// How deep constructed elements may nest. OCSP nests nine deep at most
/// where this crate walks it; extension values are not walked.
pub(crate) const MAX_DEPTH: usize = 32;

/// One element as read.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tlv<'a> {
    pub(crate) tag: Tag,
    /// Identifier, length, contents, and an indefinite length's
    /// end-of-contents octets.
    pub(crate) whole: &'a [u8],
    /// The contents; for an indefinite length, the elements before the
    /// end-of-contents octets.
    pub(crate) contents: &'a [u8],
}

/// Reads the identifier octets.
fn identifier(input: &[u8]) -> Result<(Tag, usize), Error> {
    let first = *input.first().ok_or(Error::Truncated)?;
    let class = match first >> 6 {
        0 => Class::Universal,
        1 => Class::Application,
        2 => Class::ContextSpecific,
        _ => Class::Private,
    };
    let constructed = first & 0x20 != 0;
    if first & 0x1f != 0x1f {
        return Ok((Tag::new(class, constructed, u32::from(first & 0x1f)), 1));
    }
    let mut number: u32 = 0;
    for (index, byte) in input.iter().enumerate().skip(1) {
        if index > 5 || (index == 1 && *byte == 0x80) {
            return Err(Error::InvalidTag);
        }
        number = number
            .checked_mul(128)
            .and_then(|n| n.checked_add(u32::from(byte & 0x7f)))
            .ok_or(Error::InvalidTag)?;
        if byte & 0x80 == 0 {
            return Ok((Tag::new(class, constructed, number), index + 1));
        }
    }
    Err(Error::Truncated)
}

/// Reads the length octets: `None` for an indefinite length.
fn length(input: &[u8]) -> Result<(Option<usize>, usize), Error> {
    let first = *input.first().ok_or(Error::Truncated)?;
    match first {
        0..=0x7f => Ok((Some(usize::from(first)), 1)),
        0x80 => Ok((None, 1)),
        0xff => Err(Error::NonMinimalLength),
        _ => {
            let count = usize::from(first & 0x7f);
            let octets = input.get(1..=count).ok_or(Error::Truncated)?;
            let mut value: usize = 0;
            for octet in octets {
                value = value
                    .checked_mul(256)
                    .and_then(|v| v.checked_add(usize::from(*octet)))
                    .ok_or(Error::TooLarge)?;
            }
            Ok((Some(value), count + 1))
        }
    }
}

/// Splits the first element off `input`, `depth` constructed elements
/// down.
pub(crate) fn split(input: &[u8], depth: usize) -> Result<(Tlv<'_>, &[u8]), Error> {
    let (tag, tag_len) = identifier(input)?;
    let rest = input.get(tag_len..).ok_or(Error::Truncated)?;
    let (len, len_len) = length(rest)?;
    let header = tag_len + len_len;
    let body = input.get(header..).ok_or(Error::Truncated)?;
    let (contents, total) = match len {
        Some(len) => (body.get(..len).ok_or(Error::Truncated)?, header + len),
        None => {
            if !tag.is_constructed() {
                return Err(Error::IndefiniteLength);
            }
            if depth >= MAX_DEPTH {
                return Err(Error::NestingLimit);
            }
            let mut cursor = body;
            loop {
                if cursor.starts_with(&[0, 0]) {
                    break;
                }
                let (_, after) = split(cursor, depth + 1)?;
                cursor = after;
            }
            let used = body.len() - cursor.len();
            (body.get(..used).ok_or(Error::Truncated)?, header + used + 2)
        }
    };
    if tag.is_constructed() && len.is_some() && depth >= MAX_DEPTH {
        return Err(Error::NestingLimit);
    }
    let whole = input.get(..total).ok_or(Error::Truncated)?;
    let after = input.get(total..).ok_or(Error::Truncated)?;
    Ok((
        Tlv {
            tag,
            whole,
            contents,
        },
        after,
    ))
}

/// The elements of a constructed element's contents.
pub(crate) fn children<'a>(tlv: &Tlv<'a>, depth: usize) -> Result<Vec<Tlv<'a>>, Error> {
    let mut out = Vec::new();
    let mut cursor = tlv.contents;
    while !cursor.is_empty() {
        let (child, rest) = split(cursor, depth + 1)?;
        out.push(child);
        cursor = rest;
    }
    Ok(out)
}

/// Reads the one element `input` holds.
pub(crate) fn whole(input: &[u8]) -> Result<Tlv<'_>, Error> {
    let (tlv, rest) = split(input, 0)?;
    if rest.is_empty() {
        Ok(tlv)
    } else {
        Err(Error::TrailingData)
    }
}

/// The DER rewriting of one BER element.
pub(crate) fn der(element: &[u8]) -> Result<Vec<u8>, Error> {
    let limit = element.len().saturating_mul(2).saturating_add(64);
    Ok(ber_to_der(element, &[], limit)?.to_vec())
}

/// `parts` inside one element of `tag`, as DER.
fn wrap(tag: Tag, parts: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.element(tag, parts);
    writer.into_vec()
}

/// What both oracles sign and check for a tbsResponseData read as
/// `tbs`.
pub(crate) fn response_data(tbs: &[u8]) -> Result<Vec<u8>, Error> {
    let tlv = whole(tbs)?;
    let mut parts = Vec::new();
    let mut before_produced_at = true;
    for child in children(&tlv, 0)? {
        let encoded = match child.tag.number() {
            1 if child.tag.class() == Class::ContextSpecific && before_produced_at => {
                explicit_name(&child)?
            }
            1 if child.tag.class() == Class::ContextSpecific => extensions(&child, 1)?,
            16 if child.tag == Tag::SEQUENCE => {
                let mut singles = Vec::new();
                for single in children(&child, 1)? {
                    singles.extend(single_response(&single)?);
                }
                wrap(Tag::SEQUENCE, &singles)
            }
            _ => {
                if child.tag == Tag::GENERALIZED_TIME {
                    before_produced_at = false;
                }
                der(child.whole)?
            }
        };
        parts.extend(encoded);
    }
    Ok(wrap(Tag::SEQUENCE, &parts))
}

/// A SingleResponse: its singleExtensions `[1]` as extensions, the rest
/// as DER.
fn single_response(single: &Tlv<'_>) -> Result<Vec<u8>, Error> {
    if single.tag != Tag::SEQUENCE {
        return der(single.whole);
    }
    let mut parts = Vec::new();
    for child in children(single, 2)? {
        if child.tag == Tag::context_constructed(1) {
            parts.extend(extensions(&child, 3)?);
        } else {
            parts.extend(der(child.whole)?);
        }
    }
    Ok(wrap(Tag::SEQUENCE, &parts))
}

/// What a signed request's signature covers for a TBSRequest read as
/// `tbs`.
pub(crate) fn tbs_request(tbs: &[u8]) -> Result<Vec<u8>, Error> {
    let tlv = whole(tbs)?;
    let mut parts = Vec::new();
    for child in children(&tlv, 0)? {
        let encoded = if child.tag == Tag::context_constructed(1) {
            requestor_name(&child)?
        } else if child.tag == Tag::context_constructed(2) {
            extensions(&child, 1)?
        } else if child.tag == Tag::SEQUENCE {
            let mut requests = Vec::new();
            for request in children(&child, 1)? {
                requests.extend(single_request(&request)?);
            }
            wrap(Tag::SEQUENCE, &requests)
        } else {
            der(child.whole)?
        };
        parts.extend(encoded);
    }
    Ok(wrap(Tag::SEQUENCE, &parts))
}

/// A Request: its singleRequestExtensions `[0]` as extensions.
fn single_request(request: &Tlv<'_>) -> Result<Vec<u8>, Error> {
    if request.tag != Tag::SEQUENCE {
        return der(request.whole);
    }
    let mut parts = Vec::new();
    for child in children(request, 2)? {
        if child.tag == Tag::context_constructed(0) {
            parts.extend(extensions(&child, 3)?);
        } else {
            parts.extend(der(child.whole)?);
        }
    }
    Ok(wrap(Tag::SEQUENCE, &parts))
}

/// `[1] EXPLICIT GeneralName`: a directoryName `[4]` keeps its Name as
/// read.
fn requestor_name(tlv: &Tlv<'_>) -> Result<Vec<u8>, Error> {
    let mut inner = Vec::new();
    for child in children(tlv, 1)? {
        if child.tag == Tag::context_constructed(4) {
            inner.extend(explicit_name(&child)?);
        } else {
            inner.extend(der(child.whole)?);
        }
    }
    Ok(wrap(tlv.tag, &inner))
}

/// An explicit tag around a Name, the Name kept as read.
fn explicit_name(tlv: &Tlv<'_>) -> Result<Vec<u8>, Error> {
    let mut inner = Vec::new();
    for child in children(tlv, 1)? {
        inner.extend_from_slice(child.whole);
    }
    Ok(wrap(tlv.tag, &inner))
}

/// `[n] EXPLICIT Extensions`, `depth` elements down.
fn extensions(tlv: &Tlv<'_>, depth: usize) -> Result<Vec<u8>, Error> {
    let mut lists = Vec::new();
    for list in children(tlv, depth)? {
        if list.tag != Tag::SEQUENCE {
            lists.extend(der(list.whole)?);
            continue;
        }
        let mut each = Vec::new();
        for extension in children(&list, depth + 1)? {
            each.extend(self::extension(&extension, depth + 2)?);
        }
        lists.extend(wrap(Tag::SEQUENCE, &each));
    }
    Ok(wrap(tlv.tag, &lists))
}

/// One Extension: a zero critical octet left out, another kept.
fn extension(tlv: &Tlv<'_>, depth: usize) -> Result<Vec<u8>, Error> {
    if tlv.tag != Tag::SEQUENCE {
        return der(tlv.whole);
    }
    let mut parts = Vec::new();
    for child in children(tlv, depth)? {
        if child.tag == Tag::BOOLEAN {
            match child.contents {
                [0] => {}
                [octet] => parts.extend(wrap(Tag::BOOLEAN, &[*octet])),
                _ => return Err(Error::InvalidBoolean),
            }
        } else {
            parts.extend(der(child.whole)?);
        }
    }
    Ok(wrap(Tag::SEQUENCE, &parts))
}

#[cfg(test)]
mod tests {
    use super::{response_data, split, whole};
    use alloc::vec;

    #[test]
    fn an_indefinite_length_ends_at_its_end_of_contents() {
        let ber = [0x30, 0x80, 0x04, 0x01, 0xaa, 0x00, 0x00, 0x05, 0x00];
        let (tlv, rest) = split(&ber, 0).expect("element");
        assert_eq!(tlv.contents, [0x04, 0x01, 0xaa]);
        assert_eq!(rest, [0x05, 0x00]);
        assert!(whole(&ber).is_err());
    }

    #[test]
    fn a_name_keeps_its_bytes_and_a_zero_critical_octet_goes() {
        // ResponseData { [1] { Name with a long-form length }, producedAt,
        // responses {}, [1] { { Extension { oid, FALSE, OCTET STRING } } } }
        let name = [0x30, 0x81, 0x00];
        let time = b"20260101000000Z";
        let mut tbs = vec![0x30, 0x80, 0xa1, 0x03];
        tbs.extend_from_slice(&name);
        tbs.extend_from_slice(&[0x18, 0x0f]);
        tbs.extend_from_slice(time);
        tbs.extend_from_slice(&[0x30, 0x00, 0xa1, 0x0c, 0x30, 0x0a, 0x30, 0x08]);
        tbs.extend_from_slice(&[0x06, 0x01, 0x2a, 0x01, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00]);
        let signed = response_data(&tbs).expect("re-encoding");
        let mut expected = vec![0x30, 0x23, 0xa1, 0x03, 0x30, 0x81, 0x00, 0x18, 0x0f];
        expected.extend_from_slice(time);
        expected.extend_from_slice(&[0x30, 0x00, 0xa1, 0x09, 0x30, 0x07, 0x30, 0x05]);
        expected.extend_from_slice(&[0x06, 0x01, 0x2a, 0x04, 0x00]);
        assert_eq!(signed, expected);
    }
}
