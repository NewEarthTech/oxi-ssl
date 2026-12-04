//! The DER encoding of an ECDSA signature, `SEQUENCE { INTEGER r, INTEGER s }`
//! (SEC 1 v2, appendix C.8; RFC 5480, section 2.2). The shared DER crate will
//! replace this.

use alloc::vec::Vec;

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;

/// Encodes two non-negative big-endian magnitudes.
pub(super) fn encode_signature(r: &[u8], s: &[u8]) -> Vec<u8> {
    let body = [integer(r), integer(s)].concat();
    let mut out = Vec::with_capacity(body.len() + 3);
    out.push(SEQUENCE);
    push_length(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

/// Decodes strict DER into the magnitudes of `r` and `s`, without leading
/// zero bytes. Rejects other tags, long-form lengths a short form could
/// carry, non-minimal or negative integers, and trailing bytes.
pub(super) fn decode_signature(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (body, rest) = read(der, SEQUENCE)?;
    if !rest.is_empty() {
        return None;
    }
    let (r, body) = read(body, INTEGER)?;
    let (s, body) = read(body, INTEGER)?;
    if !body.is_empty() {
        return None;
    }
    Some((magnitude(r)?, magnitude(s)?))
}

fn integer(value: &[u8]) -> Vec<u8> {
    let start = value.iter().position(|&b| b != 0).unwrap_or(value.len());
    let trimmed = &value[start..];
    let pad = trimmed.first().is_none_or(|&b| b & 0x80 != 0);
    let mut out = Vec::with_capacity(trimmed.len() + 3);
    out.push(INTEGER);
    push_length(&mut out, trimmed.len() + usize::from(pad));
    if pad {
        out.push(0);
    }
    out.extend_from_slice(trimmed);
    out
}

fn push_length(out: &mut Vec<u8>, len: usize) {
    match u8::try_from(len) {
        Ok(short) if short < 0x80 => out.push(short),
        Ok(long) => out.extend_from_slice(&[0x81, long]),
        Err(_) => out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]),
    }
}

/// One element with tag `tag`: its contents and the bytes after it.
fn read(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&found, rest) = input.split_first()?;
    if found != tag {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = match first {
        0x00..=0x7f => (usize::from(first), rest),
        0x81 => {
            let (&len, rest) = rest.split_first()?;
            if len < 0x80 {
                return None;
            }
            (usize::from(len), rest)
        }
        _ => return None,
    };
    rest.split_at_checked(len)
}

/// The magnitude of a DER INTEGER's contents, or None when the encoding is
/// empty, negative, or not minimal.
fn magnitude(contents: &[u8]) -> Option<&[u8]> {
    match contents {
        [] => None,
        [first, ..] if first & 0x80 != 0 => None,
        [0, second, ..] if second & 0x80 == 0 => None,
        [0, rest @ ..] if !rest.is_empty() => Some(rest),
        _ => Some(contents),
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_signature, encode_signature};

    #[test]
    fn small_values_encode_minimally() {
        assert_eq!(
            encode_signature(&[0, 0, 1], &[0x7f]),
            [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x7f]
        );
    }

    #[test]
    fn high_bit_gets_a_zero_byte() {
        assert_eq!(
            encode_signature(&[0x80], &[0x01]),
            [0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x01]
        );
    }

    #[test]
    fn long_signature_uses_one_length_byte() {
        let encoded = encode_signature(&[0xff; 66], &[0xff; 66]);
        assert_eq!(encoded[..3], [0x30, 0x81, 138]);
    }

    #[test]
    fn decode_round_trips() {
        let encoded = encode_signature(&[0x80, 1], &[0x05]);
        assert_eq!(
            decode_signature(&encoded),
            Some((&[0x80, 1][..], &[0x05][..]))
        );
    }

    #[test]
    fn decode_rejects_a_redundant_zero_byte() {
        let der = [0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01];
        assert_eq!(decode_signature(&der), None);
    }

    #[test]
    fn decode_rejects_a_negative_integer() {
        let der = [0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01];
        assert_eq!(decode_signature(&der), None);
    }

    #[test]
    fn decode_rejects_a_long_form_short_length() {
        let der = [0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
        assert_eq!(decode_signature(&der), None);
    }

    #[test]
    fn decode_rejects_trailing_bytes() {
        let der = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00];
        assert_eq!(decode_signature(&der), None);
    }

    #[test]
    fn decode_rejects_a_third_integer() {
        let der = [
            0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01,
        ];
        assert_eq!(decode_signature(&der), None);
    }
}
