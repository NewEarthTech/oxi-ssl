//! The form `-stream` writes: BER with an indefinite length on every
//! constructed element from the ContentInfo down to the content, and the
//! content as a constructed OCTET STRING of segments.
//!
//! The oracle writes content as it reads it, 4,096 bytes at a time, so
//! data, DigestedData, and SignedData carry segments of 4,096 bytes and a
//! shorter last one. Encrypted content comes out of the cipher a piece per
//! 4,096 bytes of plaintext: a block cipher holds the last partial block
//! back and pads it into a block of its own at the end, so the segments of
//! a CBC ciphertext are 4,096 bytes, the whole blocks of the rest, then the
//! last block; an authenticated cipher gives as much as it takes.
//! Everything else keeps its DER.

/// One element: its tag byte, its contents, and its whole encoding.
struct Tlv<'a> {
    tag: u8,
    contents: &'a [u8],
    encoding: &'a [u8],
}

/// The first DER element of `bytes`.
fn tlv(bytes: &[u8]) -> Option<Tlv<'_>> {
    let tag = *bytes.first()?;
    let first = *bytes.get(1)?;
    let (head, length) = if first < 0x80 {
        (2, usize::from(first))
    } else {
        let count = usize::from(first & 0x7f);
        let mut length = 0usize;
        for index in 0..count {
            length = length.checked_mul(256)? | usize::from(*bytes.get(2 + index)?);
        }
        (2 + count, length)
    };
    let end = head.checked_add(length)?;
    Some(Tlv {
        tag,
        contents: bytes.get(head..end)?,
        encoding: bytes.get(..end)?,
    })
}

/// The elements `contents` holds, in order.
fn children(contents: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut rest = contents;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let child = tlv(rest)?;
        rest = &rest[child.encoding.len()..];
        out.push(child);
    }
    Some(out)
}

const SEQUENCE: u8 = 0x30;
const CONTEXT_0: u8 = 0xa0;
const OCTETS: u8 = 0x04;
const CONSTRUCTED_OCTETS: u8 = 0x24;

/// An indefinite-length element of `tag` around what `body` writes.
fn indefinite_element(out: &mut Vec<u8>, tag: u8, body: impl FnOnce(&mut Vec<u8>)) {
    out.extend_from_slice(&[tag, 0x80]);
    body(out);
    out.extend_from_slice(&[0, 0]);
}

/// A primitive OCTET STRING of `bytes`.
fn octets(out: &mut Vec<u8>, bytes: &[u8]) {
    der_header(out, OCTETS, bytes.len());
    out.extend_from_slice(bytes);
}

/// The segment lengths of `total` bytes of content or ciphertext:
/// 4,096-byte pieces, and for a block cipher of `block` bytes, the last
/// block on its own.
fn segments(total: usize, block: usize) -> Vec<usize> {
    const SEGMENT: usize = 4096;
    let (body, last) = if block > 0 && total >= block {
        (total - block, Some(block))
    } else {
        (total, None)
    };
    let mut lengths: Vec<usize> = (0..body / SEGMENT).map(|_| SEGMENT).collect();
    if body % SEGMENT != 0 {
        lengths.push(body % SEGMENT);
    }
    lengths.extend(last);
    lengths
}

/// `bytes` as segments of a constructed OCTET STRING's contents.
fn segmented(out: &mut Vec<u8>, bytes: &[u8], block: usize) {
    let mut rest = bytes;
    for length in segments(bytes.len(), block) {
        let (segment, tail) = rest.split_at(length);
        octets(out, segment);
        rest = tail;
    }
}

/// An EncapsulatedContentInfo with its content in segments.
fn encapsulated(out: &mut Vec<u8>, info: &Tlv<'_>) -> Option<()> {
    let fields = children(info.contents)?;
    indefinite_element(out, SEQUENCE, |out| {
        for field in &fields {
            if field.tag == CONTEXT_0 {
                let content = tlv(field.contents)
                    .map(|octet| octet.contents)
                    .unwrap_or_default();
                indefinite_element(out, CONTEXT_0, |out| {
                    indefinite_element(out, CONSTRUCTED_OCTETS, |out| segmented(out, content, 0));
                });
            } else {
                out.extend_from_slice(field.encoding);
            }
        }
    });
    Some(())
}

/// The block size of a content cipher, by its identifier, or 0 for one
/// that gives as much as it takes.
fn block_of(algorithm: &Tlv<'_>) -> usize {
    const DES_EDE3_CBC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07];
    let oid = children(algorithm.contents)
        .and_then(|fields| fields.into_iter().next())
        .map(|oid| oid.contents)
        .unwrap_or_default();
    match oid {
        DES_EDE3_CBC => 8,
        // aes: 2.16.840.1.101.3.4.1.x, x = 2, 22 and 42 for CBC.
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 2 | 22 | 42] => 16,
        _ => 0,
    }
}

/// An EncryptedContentInfo with its ciphertext in segments.
fn encrypted(out: &mut Vec<u8>, info: &Tlv<'_>) -> Option<()> {
    let fields = children(info.contents)?;
    let block = fields.get(1).map_or(0, block_of);
    indefinite_element(out, SEQUENCE, |out| {
        for field in &fields {
            if field.tag == 0x80 {
                indefinite_element(out, CONTEXT_0, |out| segmented(out, field.contents, block));
            } else {
                out.extend_from_slice(field.encoding);
            }
        }
    });
    Some(())
}

/// The content of the ContentInfo of type `oid`, streamed.
fn content(out: &mut Vec<u8>, oid: &[u8], content: &Tlv<'_>) -> Option<()> {
    const PKCS7: [u8; 8] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07];
    const AUTH_ENVELOPED: [u8; 11] = [
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x17,
    ];
    let kind = if oid == AUTH_ENVELOPED {
        3
    } else {
        match oid.strip_prefix(&PKCS7[..]) {
            Some([number]) => *number,
            _ => return None,
        }
    };
    if kind == 1 {
        indefinite_element(out, CONSTRUCTED_OCTETS, |out| {
            segmented(out, content.contents, 0);
        });
        return Some(());
    }
    let fields = children(content.contents)?;
    let mut result = Some(());
    indefinite_element(out, SEQUENCE, |out| {
        for (index, field) in fields.iter().enumerate() {
            let streamed = match (kind, index, field.tag) {
                (2 | 5, _, SEQUENCE) if index == 2 => encapsulated(out, field),
                (3 | 6, _, SEQUENCE) => encrypted(out, field),
                _ => {
                    out.extend_from_slice(field.encoding);
                    Some(())
                }
            };
            if streamed.is_none() {
                result = None;
            }
        }
    });
    result
}

/// The streamed form of the DER message `der`, or `der` itself for a type
/// the oracle does not stream.
pub fn indefinite(der: &[u8]) -> Vec<u8> {
    let streamed = (|| {
        let info = tlv(der)?;
        let fields = children(info.contents)?;
        let [oid, explicit] = fields.as_slice() else {
            return None;
        };
        let inner = tlv(explicit.contents)?;
        let mut out = Vec::with_capacity(der.len() + 64);
        let mut result = Some(());
        indefinite_element(&mut out, SEQUENCE, |out| {
            out.extend_from_slice(oid.encoding);
            indefinite_element(out, CONTEXT_0, |out| {
                result = content(out, oid.contents, &inner);
            });
        });
        result.map(|()| out)
    })();
    streamed.unwrap_or_else(|| der.to_vec())
}

/// A message written around content that is not in it: the bytes before
/// the content and the bytes after it.
#[derive(Debug, PartialEq, Eq)]
pub struct Frame {
    /// Everything before the content.
    pub head: Vec<u8>,
    /// Everything after it.
    pub tail: Vec<u8>,
}

/// The identifier and length octets of a DER element of `tag` holding
/// `length` bytes.
fn der_header(out: &mut Vec<u8>, tag: u8, length: usize) {
    out.push(tag);
    octets_length(out, length);
}

/// A DER length.
fn octets_length(out: &mut Vec<u8>, length: usize) {
    if length < 0x80 {
        out.push(length as u8);
    } else {
        let digits: Vec<u8> = length
            .to_be_bytes()
            .into_iter()
            .skip_while(|&byte| byte == 0)
            .collect();
        out.push(0x80 | digits.len() as u8);
        out.extend_from_slice(&digits);
    }
}

/// Where the content of a SignedData, EnvelopedData or AuthEnvelopedData
/// written without it goes: the parts of the DER message `der` around the
/// element that holds the content, which must be absent, and whether the
/// content is signed (an eContent) rather than encrypted.
struct Slot<'a> {
    oid: &'a [u8],
    before: &'a [u8],
    target: &'a [u8],
    after: &'a [u8],
    signed: bool,
}

fn slot(der: &[u8]) -> Option<Slot<'_>> {
    const SIGNED: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    const ENVELOPED: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03];
    const AUTH_ENVELOPED: [u8; 11] = [
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x17,
    ];
    let info = tlv(der)?;
    let [oid, explicit] = <[Tlv<'_>; 2]>::try_from(children(info.contents)?).ok()?;
    let inner = tlv(explicit.contents)?;
    let fields = children(inner.contents)?;
    let signed = oid.contents == SIGNED;
    let index = if signed {
        2
    } else if oid.contents == ENVELOPED || oid.contents == AUTH_ENVELOPED {
        fields.iter().position(|field| field.tag == SEQUENCE)?
    } else {
        return None;
    };
    let target = fields.get(index).filter(|field| field.tag == SEQUENCE)?;
    let present = children(target.contents)?
        .iter()
        .any(|field| field.tag == if signed { CONTEXT_0 } else { 0x80 });
    if present {
        return None;
    }
    let start: usize = fields[..index]
        .iter()
        .map(|field| field.encoding.len())
        .sum();
    let end = start + target.encoding.len();
    Some(Slot {
        oid: oid.encoding,
        before: &inner.contents[..start],
        target: target.contents,
        after: &inner.contents[end..],
        signed,
    })
}

/// The DER message `der`, written without its content, with `length`
/// bytes of content attached, as the oracle writes it without `-stream`:
/// a signed content as the eContent's OCTET STRING, an encrypted one as
/// the encryptedContent.
pub fn attached(der: &[u8], length: usize) -> Option<Frame> {
    let slot = slot(der)?;
    let mut inserted = Vec::new();
    if slot.signed {
        let mut octets = Vec::new();
        der_header(&mut octets, OCTETS, length);
        der_header(&mut inserted, CONTEXT_0, octets.len() + length);
        inserted.extend_from_slice(&octets);
    } else {
        der_header(&mut inserted, 0x80, length);
    }
    let mut target = Vec::new();
    der_header(
        &mut target,
        SEQUENCE,
        slot.target.len() + inserted.len() + length,
    );
    let target_len = target.len() + slot.target.len() + inserted.len() + length;
    let inner_len = slot.before.len() + target_len + slot.after.len();
    let mut inner = Vec::new();
    der_header(&mut inner, SEQUENCE, inner_len);
    let explicit_len = inner.len() + inner_len;
    let mut explicit = Vec::new();
    der_header(&mut explicit, CONTEXT_0, explicit_len);
    let mut head = Vec::new();
    der_header(
        &mut head,
        SEQUENCE,
        slot.oid.len() + explicit.len() + explicit_len,
    );
    head.extend_from_slice(slot.oid);
    head.extend_from_slice(&explicit);
    head.extend_from_slice(&inner);
    head.extend_from_slice(slot.before);
    head.extend_from_slice(&target);
    head.extend_from_slice(slot.target);
    head.extend_from_slice(&inserted);
    Some(Frame {
        head,
        tail: slot.after.to_vec(),
    })
}

/// The DER message `der`, written without its content, in the form
/// `-stream` writes (the module's doc), with the content's segments to go
/// between the head and the tail.
pub fn streamed(der: &[u8]) -> Option<Frame> {
    let slot = slot(der)?;
    let mut head = vec![SEQUENCE, 0x80];
    head.extend_from_slice(slot.oid);
    head.extend_from_slice(&[CONTEXT_0, 0x80, SEQUENCE, 0x80]);
    head.extend_from_slice(slot.before);
    head.extend_from_slice(&[SEQUENCE, 0x80]);
    head.extend_from_slice(slot.target);
    head.extend_from_slice(&[CONTEXT_0, 0x80]);
    let mut tail = Vec::new();
    if slot.signed {
        head.extend_from_slice(&[CONSTRUCTED_OCTETS, 0x80]);
        tail.extend_from_slice(&[0, 0]);
    }
    tail.extend_from_slice(&[0, 0, 0, 0]);
    tail.extend_from_slice(slot.after);
    tail.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    Some(Frame { head, tail })
}

/// One segment of streamed content: a primitive OCTET STRING.
#[cfg(test)]
fn segment(out: &mut Vec<u8>, bytes: &[u8]) {
    octets(out, bytes);
}

/// The identifier and length of one segment of `length` bytes.
pub fn segment_header(out: &mut Vec<u8>, length: usize) {
    der_header(out, OCTETS, length);
}

#[cfg(test)]
mod tests {
    use super::{attached, indefinite, segment, segments, streamed};

    #[test]
    fn cbc_ciphertext_ends_in_its_own_block() {
        assert_eq!(segments(9216, 16), vec![4096, 4096, 1008, 16]);
        assert_eq!(segments(16, 16), vec![16]);
        assert_eq!(segments(8208, 16), vec![4096, 4096, 16]);
        assert_eq!(segments(10000, 0), vec![4096, 4096, 1808]);
    }

    /// A SignedData with no signer and no content: ContentInfo {
    /// signedData, [0] { SEQUENCE { 1, {}, { data }, {} } } }.
    fn signed_detached() -> Vec<u8> {
        vec![
            0x30, 0x23, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02, 0xa0,
            0x16, 0x30, 0x14, 0x02, 0x01, 0x01, 0x31, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86,
            0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0x31, 0x00,
        ]
    }

    #[test]
    fn signed_content_attaches_as_the_library_writes_it() {
        let detached = signed_detached();
        let frame = attached(&detached, 2).expect("a frame");
        let mut der = frame.head.clone();
        der.extend_from_slice(b"hi");
        der.extend_from_slice(&frame.tail);
        let expected = [
            0x30, 0x29, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02, 0xa0,
            0x1c, 0x30, 0x1a, 0x02, 0x01, 0x01, 0x31, 0x00, 0x30, 0x11, 0x06, 0x09, 0x2a, 0x86,
            0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x04, 0x04, 0x02, b'h', b'i', 0x31,
            0x00,
        ];
        assert_eq!(der, expected);
        let mut streamed_form = streamed(&detached).expect("a frame").head;
        segment(&mut streamed_form, b"hi");
        streamed_form.extend_from_slice(&streamed(&detached).expect("a frame").tail);
        assert_eq!(streamed_form, indefinite(&expected));
        assert!(attached(&expected, 2).is_none(), "content is there already");
    }

    #[test]
    fn encrypted_content_attaches_as_the_encrypted_content() {
        // ContentInfo { envelopedData, [0] { SEQUENCE { 0, {}, { data,
        // { aes-128-cbc } } } } }, without the ciphertext.
        let detached = [
            0x30, 0x2e, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03, 0xa0,
            0x21, 0x30, 0x1f, 0x02, 0x01, 0x00, 0x31, 0x00, 0x30, 0x18, 0x06, 0x09, 0x2a, 0x86,
            0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
            0x01, 0x65, 0x03, 0x04, 0x01, 0x02,
        ];
        let ciphertext = [0x55; 16];
        let frame = attached(&detached, ciphertext.len()).expect("a frame");
        let mut der = frame.head.clone();
        der.extend_from_slice(&ciphertext);
        der.extend_from_slice(&frame.tail);
        let mut expected = detached.to_vec();
        expected.extend_from_slice(&[0x80, 0x10]);
        expected.extend_from_slice(&ciphertext);
        for at in [1, 14, 16, 23] {
            expected[at] += 18;
        }
        assert_eq!(der, expected);
        let frame = streamed(&detached).expect("a frame");
        let mut streamed_form = frame.head;
        segment(&mut streamed_form, &ciphertext);
        streamed_form.extend_from_slice(&frame.tail);
        assert_eq!(streamed_form, indefinite(&expected));
    }

    #[test]
    fn data_streams_as_segments() {
        let der = [
            0x30, 0x0f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0,
            0x02, 0x04, 0x00,
        ];
        let streamed = indefinite(&der);
        assert_eq!(
            streamed,
            vec![
                0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0,
                0x80, 0x24, 0x80, 0, 0, 0, 0, 0, 0
            ]
        );
    }
}
