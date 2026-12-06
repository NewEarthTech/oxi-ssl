//! Passwords as PKCS #12 takes them, formed the way OpenSSL forms them, in
//! constant time over the password's bytes.
//!
//! Appendix B.1 of RFC 7292 makes the password a BMPString with a two-byte
//! zero terminator. OpenSSL reads the bytes it is given as UTF-8 and writes
//! them as UTF-16, so a character outside the BMP becomes a surrogate pair;
//! bytes that are not strict UTF-8 (RFC 3629: no overlong form, no surrogate,
//! nothing above U+10FFFF) are read as ISO 8859-1 instead, each byte one
//! code unit. Both oracles agree on every case in `pkcs12_password.rs`.
//!
//! The password is secret, so which characters it holds decides no branch,
//! loop bound, or memory index here. Each input byte gives up to two code
//! units in two fixed slots; the slots are then compacted by an oblivious
//! network ([`compact`]), and only the length of the result, which the key
//! derivation's work reveals anyway, depends on the characters: it is
//! counted beside the units and taken as public in one place,
//! [`super::release_len`].

use alloc::vec;
use alloc::vec::Vec;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};
use zeroize::Zeroizing;

/// A slot of the compaction network: bit 63 marks a real code unit, bits 32
/// to 62 hold how far left it moves, and bits 0 to 15 hold the unit.
const REAL: u64 = 1 << 63;
const SHIFT_AT: u32 = 32;

/// Moves every real slot left by its shift, keeping the order, with no
/// branch or index that depends on a slot. Shifts must be non-decreasing
/// over the real slots, and each real slot's destination must lie after the
/// one before it, which holds when the destinations are a running count.
///
/// Step `k` moves the slots whose shift has bit `k` set left by 2^k, from
/// the least significant bit up. Two real slots never land on one place:
/// if slots `i < j` met after step `k`, then `j - i` would equal the
/// difference of their shifts modulo 2^k, which is below 2^k, while their
/// destinations being ordered gives `j - i` greater than the difference of
/// the shifts, a multiple of 2^k away from it.
#[inline(never)]
fn compact(slots: &mut [u64]) {
    let mut step = 1;
    let mut bit = SHIFT_AT;
    while step < slots.len() {
        for at in 0..slots.len() {
            let here = slots[at];
            let from = slots.get(at + step).copied().unwrap_or(0);
            let moves = |slot: u64| Choice::from(((slot >> 63) & (slot >> bit) & 1) as u8);
            let kept = u64::conditional_select(&here, &0, moves(here));
            slots[at] = u64::conditional_select(&kept, &from, moves(from));
        }
        step <<= 1;
        bit += 1;
    }
}

/// A real slot holding `unit` that must move left by `shift`, or an empty
/// slot when `real` is false.
fn slot(unit: u16, shift: u64, real: Choice) -> u64 {
    u64::conditional_select(&0, &(REAL | shift << SHIFT_AT | u64::from(unit)), real)
}

fn in_range(byte: u8, low: u8, high: u8) -> Choice {
    !byte.ct_lt(&low) & !high.ct_lt(&byte)
}

/// Writes the password's code units into `out`, which holds one unit per
/// byte of `password`, and returns how many there are: UTF-16 when the bytes
/// are strict UTF-8 and one unit per byte otherwise. The units past that
/// count are zero. Kept out of line so that a constant-time scan can start
/// at it.
#[inline(never)]
fn code_units(password: &[u8], out: &mut [u16]) -> u64 {
    let len = password.len();
    // Three zero bytes after the end: zero is no continuation byte, so a
    // sequence cut off by the end fails like any other bad sequence.
    let mut padded = Zeroizing::new(vec![0u8; len + 3]);
    padded[..len].copy_from_slice(password);
    let mut slots = Zeroizing::new(vec![0u64; 2 * len]);
    let mut remaining = 0u8;
    let mut valid = Choice::from(1);
    let mut count = 0u64;
    for at in 0..len {
        let [b0, b1, b2, b3] = [padded[at], padded[at + 1], padded[at + 2], padded[at + 3]];
        let start = remaining.ct_eq(&0);
        let ascii = b0.ct_lt(&0x80);
        let lead2 = in_range(b0, 0xc2, 0xdf);
        let lead3 = in_range(b0, 0xe0, 0xef);
        let lead4 = in_range(b0, 0xf0, 0xf4);
        // The second byte's range rules out overlong forms (E0, F0),
        // surrogates (ED), and code points above U+10FFFF (F4).
        let low = u8::conditional_select(
            &u8::conditional_select(&0x80, &0xa0, b0.ct_eq(&0xe0)),
            &0x90,
            b0.ct_eq(&0xf0),
        );
        let high = u8::conditional_select(
            &u8::conditional_select(&0xbf, &0x9f, b0.ct_eq(&0xed)),
            &0x8f,
            b0.ct_eq(&0xf4),
        );
        let second = in_range(b1, low, high);
        let third = in_range(b2, 0x80, 0xbf);
        let fourth = in_range(b3, 0x80, 0xbf);
        let sequence =
            ascii | (lead2 & second) | (lead3 & second & third) | (lead4 & second & third & fourth);
        valid &= !start | sequence;
        let width = u8::conditional_select(
            &u8::conditional_select(&u8::conditional_select(&1, &2, lead2), &3, lead3),
            &4,
            lead4,
        );
        remaining = u8::conditional_select(&remaining.wrapping_sub(1), &(width - 1), start);

        let [c1, c2, c3] = [b1, b2, b3].map(|byte| u32::from(byte & 0x3f));
        let point = u32::conditional_select(
            &u32::conditional_select(
                &u32::conditional_select(&u32::from(b0), &(u32::from(b0 & 0x1f) << 6 | c1), lead2),
                &(u32::from(b0 & 0x0f) << 12 | c1 << 6 | c2),
                lead3,
            ),
            &(u32::from(b0 & 0x07) << 18 | c1 << 12 | c2 << 6 | c3),
            lead4,
        );
        let above = point.wrapping_sub(0x1_0000);
        let first = u32::conditional_select(&point, &(0xd800 | (above >> 10 & 0x3ff)), lead4);
        let second_unit = 0xdc00 | (point & 0x3ff);
        let pair = start & lead4;
        let index = 2 * at as u64;
        slots[2 * at] = slot(first as u16, index - count, start);
        count += u64::from(start.unwrap_u8());
        slots[2 * at + 1] = slot(second_unit as u16, index + 1 - count, pair);
        count += u64::from(pair.unwrap_u8());
    }
    valid &= remaining.ct_eq(&0);
    compact(&mut slots);
    // Every position a UTF-16 unit could take, the unit when the bytes are
    // UTF-8 and the byte when they are not. Compaction left the slots past
    // the count empty.
    for ((unit, slot), &byte) in out.iter_mut().zip(slots.iter()).zip(password) {
        *unit = u16::conditional_select(&u16::from(byte), &(*slot as u16), valid);
    }
    u64::conditional_select(&(len as u64), &count, valid)
}

/// Shortens `bytes` to `len`: the one place the legacy form's length, which
/// the characters decide, decides anything. It reads no byte, and
/// `scripts/ct-scans/pkcs12.scan` names it public.
#[inline(never)]
fn cut_bytes(bytes: &mut Vec<u8>, len: u64) {
    bytes.truncate(usize::try_from(len).unwrap_or(usize::MAX));
}

/// The BMPString form of a password, with its two-byte zero terminator, that
/// appendix B of RFC 7292 derives keys from, in a wiped buffer.
pub(crate) struct Bmp {
    bytes: Zeroizing<Vec<u8>>,
    len: usize,
}

impl Bmp {
    /// The form of `password`. An absent password gives the empty string,
    /// without even a terminator, as OpenSSL's absent password does.
    pub(crate) fn new(password: Option<&[u8]>) -> Self {
        let Some(password) = password else {
            return Self {
                bytes: Zeroizing::new(Vec::new()),
                len: 0,
            };
        };
        let mut bytes = Zeroizing::new(vec![0u8; 2 * password.len() + 2]);
        let len = bmp_into(password, &mut bytes);
        Self { bytes, len }
    }

    /// The BMPString's bytes, its terminator included.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Writes the BMPString form of `password` into `out`, which holds
/// `2 * password.len() + 2` zero bytes, and returns how many of them it
/// takes, its terminator included. The bytes past the units are left zero,
/// so the terminator needs no write at a place the characters decide. Kept
/// out of line so that a constant-time scan can start at it.
#[inline(never)]
fn bmp_into(password: &[u8], out: &mut [u8]) -> usize {
    let mut units = Zeroizing::new(vec![0u16; password.len()]);
    let count = code_units(password, &mut units);
    for (pair, unit) in out.as_chunks_mut::<2>().0.iter_mut().zip(units.iter()) {
        *pair = unit.to_be_bytes();
    }
    super::release_len(&usize::try_from(2 * count + 2).unwrap_or(usize::MAX))
}

/// The password OpenSSL tries after a MAC fails to verify, so that it reads
/// files from versions before 1.1.0, which took the password's bytes as ISO
/// 8859-1: each byte read as a Latin-1 character and written as UTF-8. For
/// a password that is all ASCII it is the password itself. Kept out of line
/// so that a constant-time scan can start at it.
#[inline(never)]
pub(crate) fn latin1_as_utf8(password: &[u8]) -> Zeroizing<Vec<u8>> {
    let len = password.len();
    let mut slots = Zeroizing::new(vec![0u64; 2 * len]);
    let mut count = 0u64;
    for (at, &byte) in password.iter().enumerate() {
        let high = !byte.ct_lt(&0x80);
        let first = u8::conditional_select(&byte, &(0xc0 | byte >> 6), high);
        let index = 2 * at as u64;
        slots[2 * at] = slot(u16::from(first), index - count, Choice::from(1));
        count += 1;
        slots[2 * at + 1] = slot(u16::from(0x80 | (byte & 0x3f)), index + 1 - count, high);
        count += u64::from(high.unwrap_u8());
    }
    compact(&mut slots);
    let mut out = Zeroizing::new(vec![0u8; 2 * len]);
    for (byte, slot) in out.iter_mut().zip(slots.iter()) {
        *byte = *slot as u8;
    }
    cut_bytes(&mut out, count);
    out
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::{Bmp, latin1_as_utf8};

    fn bmp(password: Option<&[u8]>) -> Vec<u8> {
        Bmp::new(password).as_bytes().to_vec()
    }

    /// What OpenSSL forms, written the plain way.
    fn expected(password: &[u8]) -> Vec<u8> {
        let units: Vec<u16> = match core::str::from_utf8(password) {
            Ok(text) => text.encode_utf16().collect(),
            Err(_) => password.iter().map(|&byte| u16::from(byte)).collect(),
        };
        let mut out: Vec<u8> = units.iter().flat_map(|unit| unit.to_be_bytes()).collect();
        out.extend_from_slice(&[0, 0]);
        out
    }

    #[test]
    fn every_string_of_up_to_two_bytes() {
        assert_eq!(bmp(None), b"");
        assert_eq!(bmp(Some(b"")), [0, 0]);
        for first in 0..=255u8 {
            assert_eq!(bmp(Some(&[first])), expected(&[first]));
            for second in 0..=255u8 {
                let password = [first, second];
                assert_eq!(bmp(Some(&password)), expected(&password));
            }
        }
    }

    #[test]
    fn sequences_of_every_width_and_their_edges() {
        let cases: [&[u8]; 18] = [
            b"pass",
            "na\u{ef}ve \u{20ac}\u{1d11e}".as_bytes(),
            b"\xe0\xa0\x80",
            b"\xe0\x9f\xbf",
            b"\xed\x9f\xbf",
            b"\xed\xa0\x80",
            b"\xef\xbf\xbf",
            b"\xf0\x90\x80\x80",
            b"\xf0\x8f\xbf\xbf",
            b"\xf4\x8f\xbf\xbf",
            b"\xf4\x90\x80\x80",
            b"\xf5\x80\x80\x80",
            b"ab\xe9cd",
            b"\xc3",
            b"x\xe2\x82",
            b"\xf0\x9d\x84",
            b"\xf0\x9d\x84\x9e\xf0\x9d\x84\x9e\xc3\xa9",
            b"\x80\xbf\xc0\x80",
        ];
        for password in cases {
            assert_eq!(bmp(Some(password)), expected(password), "{password:x?}");
        }
        // A pseudorandom walk over longer strings, mostly multi-byte.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for len in 0..200 {
            let password: Vec<u8> = (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    [
                        0x41, 0xc3, 0xa9, 0xe2, 0x82, 0xac, 0xf0, 0x9f, 0x98, 0x80, 0xff,
                    ][state as usize % 11]
                })
                .collect();
            assert_eq!(bmp(Some(&password)), expected(&password));
        }
    }

    #[test]
    fn latin1_is_written_as_utf8() {
        for len in 0..4 {
            for seed in 0..=255u8 {
                let password: Vec<u8> = (0..len).map(|i| seed.wrapping_mul(i as u8 + 1)).collect();
                let text: String = password.iter().map(|&byte| char::from(byte)).collect();
                assert_eq!(latin1_as_utf8(&password).as_slice(), text.as_bytes());
            }
        }
    }
}
