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
    out.push(OCTETS);
    let length = bytes.len();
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

#[cfg(test)]
mod tests {
    use super::{indefinite, segments};

    #[test]
    fn cbc_ciphertext_ends_in_its_own_block() {
        assert_eq!(segments(9216, 16), vec![4096, 4096, 1008, 16]);
        assert_eq!(segments(16, 16), vec![16]);
        assert_eq!(segments(8208, 16), vec![4096, 4096, 16]);
        assert_eq!(segments(10000, 0), vec![4096, 4096, 1808]);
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
