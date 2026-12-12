//! Base64 with the standard alphabet and `=` padding (RFC 4648 section 4).
//!
//! PEM bodies carry private keys, so neither direction looks up a table or
//! branches on the value of a symbol or a byte. Both work on eight symbols
//! at a time, held as the bytes of a `u64`, and find each symbol's class
//! with additions that carry nothing from one byte into the next. The
//! encoder spreads six bytes into eight values by shifts and adds to each
//! value the offset of its class. The decoder finds the class and value of
//! eight symbols the same way and packs the values by shifts. Its
//! only branches are on where whitespace and `=` stand, which no alphabet
//! symbol equals: `run_length` and `split_padding` find them and release
//! them, as they reveal the layout of the text and not its contents.
//! Whether every symbol was in the alphabet is released once, at the end,
//! by `released`. The constant-time scan `scripts/ct-scans/pem.scan`
//! checks the compiled encoder and decoder for anything else.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;

/// A 1 in each of a word's eight bytes.
const ONES: u64 = 0x0101_0101_0101_0101;
/// Bit 7 of each byte.
const HIGH: u64 = 0x80 * ONES;
/// Bits 0 to 6 of each byte.
const LOW: u64 = 0x7f * ONES;

/// Encodes `data` as base64 with padding and no line breaks.
#[inline(never)]
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    encode_into(data, &mut out);
    out
}

/// Decodes base64 text, skipping spaces, tabs, carriage returns, and line
/// feeds anywhere in it, as RFC 7468 asks of PEM parsers.
///
/// The output buffer is sized once, so no reallocation leaves a copy of the
/// decoded bytes behind, and a failed decode zeroizes what it wrote.
///
/// # Errors
///
/// [`Error::InvalidBase64`] for a character outside the alphabet and that
/// whitespace, a symbol after `=`, a third `=`, or padding that does not
/// complete the last group of four symbols. Bits that padding discards may
/// be set, as OpenSSL allows.
#[inline(never)]
pub fn decode(text: &[u8]) -> Result<Vec<u8>, Error> {
    // The text is its symbols, then the whitespace and `=` it ends with. An
    // `=` among the symbols is outside the alphabet, so a symbol after
    // padding fails the decode there.
    let (symbols_end, padding) = split_padding(text);
    let mut rest = text.get(..symbols_end).unwrap_or_default();
    let mut out = Output::for_symbols(rest.len());
    let mut outside = 0;
    let mut symbols = 0;
    while !rest.is_empty() {
        let (run, after) = rest.split_at(run_length(rest));
        rest = after.get(1..).unwrap_or_default();
        symbols += run.len();
        let (words, tail) = run.as_chunks::<8>();
        for word in words {
            let (values, invalid) = sextets(u64::from_le_bytes(*word));
            outside |= invalid;
            out.push(values, 48);
        }
        if !tail.is_empty() {
            let (values, invalid) = sextets(tail_word(tail));
            outside |= invalid & ((1 << (8 * tail.len())) - 1);
            let width = 6 * tail.len() as u32;
            out.push(values >> (48 - width), width);
        }
    }
    let layout = matches!((symbols % 4, padding), (0, 0) | (2, 2) | (3, 1));
    if layout & released(outside.ct_eq(&0)) {
        Ok(out.finish())
    } else {
        Err(Error::InvalidBase64)
    }
}

/// Decoded bytes as they are written, into a buffer sized once and
/// zeroized on drop: the whole bytes in `bytes[..len]`, zeros after them,
/// and the last `count` bits decoded, fewer than eight, in `pending`.
struct Output {
    bytes: Zeroizing<Vec<u8>>,
    len: usize,
    pending: u64,
    count: u32,
}

impl Output {
    /// The buffer for `symbols` symbols, which decode to at most
    /// `symbols / 4 * 3 + 2` bytes. Each write is a word of eight bytes
    /// where the written bytes end, so the buffer has a word's room past
    /// that.
    fn for_symbols(symbols: usize) -> Self {
        Self {
            bytes: Zeroizing::new(vec![0; symbols / 4 * 3 + 2 + 8]),
            len: 0,
            pending: 0,
            count: 0,
        }
    }

    /// Appends the `width` low bits of `bits`, `width` from 6 to 48. The
    /// whole bytes of the pending bits and these are written as one word
    /// where the written bytes end, first bit highest and zeros after, and
    /// the bits left over are kept pending.
    fn push(&mut self, bits: u64, width: u32) {
        let total = self.count + width;
        let joined = self.pending << width | bits;
        self.count = total % 8;
        let whole = total - self.count;
        let word = (joined >> self.count).checked_shl(64 - whole).unwrap_or(0);
        let at = self.len;
        self.bytes[at..at + 8].copy_from_slice(&word.to_be_bytes());
        self.len += (whole / 8) as usize;
        self.pending = joined & ((1 << self.count) - 1);
    }

    /// The whole bytes written. The bits still pending are the ones
    /// padding discards.
    fn finish(mut self) -> Vec<u8> {
        self.bytes.truncate(self.len);
        core::mem::take(&mut *self.bytes)
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        self.pending.zeroize();
    }
}

/// The values of the eight symbols in `word`, the first in its low byte,
/// packed into 48 bits with the first symbol's highest; and a word with
/// bit 7 set in each byte whose symbol is outside the alphabet.
///
/// Each byte is classed by its low seven bits `x` ([`at_least`]), and one
/// with bit 7 set is outside the alphabet. A symbol's value is `x + 19`,
/// less 15 from `0` up, 69 more from `A` up, and 6 more from `a` up, which
/// takes `0`-`9`, `A`-`Z`, and `a`-`z` to 52-61, 0-25, and 26-51, and `+`
/// to 62. `/`, four above `+`, has 3 more taken off for its bit 2, which
/// counts only below `0`. No byte's subtraction borrows from the next, as
/// none takes off more than its `x + 19`.
fn sextets(word: u64) -> (u64, u64) {
    let x = word & LOW;
    let from_digit = at_least(x, b'0');
    let from_upper = at_least(x, b'A');
    let from_lower = at_least(x, b'a');
    let digit = from_digit & !at_least(x, b'9' + 1);
    let upper = from_upper & !at_least(x, b'Z' + 1);
    let lower = from_lower & !at_least(x, b'z' + 1);
    // `+` and `/` differ only in bit 2.
    let sign = equal(word | (4 * ONES), b'/');
    let outside = (!(digit | upper | lower | sign) | word) & HIGH;
    let slash = (x >> 2) & !(from_digit >> 7) & ONES;
    let less = (from_digit >> 7) * 15 + (from_upper >> 7) * 69 + (from_lower >> 7) * 6 + slash * 3;
    let values = (x + 19 * ONES - less) & (0x3f * ONES);
    // Join neighbours into 12 bits per 16, then 24 per 32, then 48.
    let pairs = (values & 0x00ff_00ff_00ff_00ff) << 6 | (values >> 8) & 0x00ff_00ff_00ff_00ff;
    let quads = (pairs & 0x0000_ffff_0000_ffff) << 12 | (pairs >> 16) & 0x0000_ffff_0000_ffff;
    ((quads & 0x00ff_ffff) << 24 | quads >> 32, outside)
}

/// Bit 7 set in each byte of `x` that is at least `bound`, for `x` holding
/// bytes below 0x80 and `bound` at most 0x80: adding `0x80 - bound` sets
/// bit 7 exactly then, and carries nothing out of the byte.
fn at_least(x: u64, bound: u8) -> u64 {
    (x + u64::from(0x80 - bound) * ONES) & HIGH
}

/// Bit 7 set in each byte of `word` that is `byte`, which is below 0x80.
fn equal(word: u64, byte: u8) -> u64 {
    !at_least((word & LOW) ^ (u64::from(byte) * ONES), 1) & !word & HIGH
}

/// Bit 7 set in each byte of `word` that is a space, a tab, a carriage
/// return, or a line feed.
fn whitespace(word: u64) -> u64 {
    equal(word, b' ') | equal(word, b'\t') | equal(word, b'\r') | equal(word, b'\n')
}

/// The bytes of `tail`, at most eight, as a word with the first in its low
/// byte and zeros after the last.
fn tail_word(tail: &[u8]) -> u64 {
    tail.iter()
        .rev()
        .fold(0, |word, &byte| word << 8 | u64::from(byte))
}

/// How many bytes `text` holds before its first whitespace, released:
/// where whitespace stands is the layout of the text, not its contents.
#[inline(never)]
fn run_length(text: &[u8]) -> usize {
    let (words, tail) = text.as_chunks::<8>();
    let mut length = 0;
    for word in words {
        let found = whitespace(u64::from_le_bytes(*word));
        if found != 0 {
            return length + (found.trailing_zeros() / 8) as usize;
        }
        length += 8;
    }
    let found = whitespace(tail_word(tail));
    if found != 0 {
        return length + (found.trailing_zeros() / 8) as usize;
    }
    text.len()
}

/// How many bytes `text` holds before the whitespace and `=` it ends with,
/// and how many `=` those hold, released: where they stand is the layout
/// of the text, not its contents.
#[inline(never)]
fn split_padding(text: &[u8]) -> (usize, usize) {
    let mut symbols = text;
    let mut padding = 0;
    while let [rest @ .., last] = symbols {
        let byte = u64::from(*last);
        let pad = equal(byte, b'=') != 0;
        if !pad && whitespace(byte) == 0 {
            break;
        }
        padding += usize::from(pad);
        symbols = rest;
    }
    (symbols.len(), padding)
}

/// Whether every symbol was in the alphabet, released: the caller learns
/// it from the result.
#[inline(never)]
fn released(valid: Choice) -> bool {
    bool::from(valid)
}

/// Appends the base64 encoding of `data`, with padding, to `out`.
///
/// Six bytes at a time make eight symbols in the bytes of a `u64`
/// ([`symbols`]). The bytes left over, fewer than six, are encoded as six
/// with zeros after them, of whose symbols the ones they fill are kept.
pub(crate) fn encode_into(data: &[u8], out: &mut String) {
    let (groups, tail) = data.as_chunks::<6>();
    for group in groups {
        push_symbols(out, &symbols(sextets_of(group)));
    }
    if !tail.is_empty() {
        let mut group = [0; 6];
        group[..tail.len()].copy_from_slice(tail);
        let kept = (tail.len() * 4).div_ceil(3);
        push_symbols(out, &symbols(sextets_of(&group))[..kept]);
        group.zeroize();
        out.push_str(&"=="[..(3 - tail.len() % 3) % 3]);
    }
}

/// The eight 6-bit values of six bytes read as a 48-bit number, first byte
/// highest, one per byte of a word, the first value in its low byte: the
/// decoder's packing in [`sextets`] run backwards.
fn sextets_of(group: &[u8; 6]) -> u64 {
    let mut be = [0; 8];
    be[2..].copy_from_slice(group);
    let bits = u64::from_be_bytes(be);
    let halves = bits >> 24 | (bits & 0x00ff_ffff) << 32;
    let pairs = (halves >> 12) & 0x0000_0fff_0000_0fff | (halves & 0x0000_0fff_0000_0fff) << 16;
    (pairs >> 6) & 0x003f_003f_003f_003f | (pairs & 0x003f_003f_003f_003f) << 8
}

/// The symbols of the eight values below 64 in the bytes of `values`, in
/// the same bytes: `A`-`Z` for 0-25, `a`-`z` for 26-51, `0`-`9` for 52-61,
/// `+` for 62, and `/` for 63. A value's symbol is the value plus 65, 6
/// more from 26 up and 3 more for 63, less 75 from 52 up and 15 more from
/// 62 up, each class found by [`at_least`]. The additions take no byte past
/// 137 and the subtractions none below 43, so nothing carries from one
/// byte into the next.
fn symbols(values: u64) -> [u8; 8] {
    let from = |bound| at_least(values, bound) >> 7;
    let up = values + 65 * ONES + 6 * from(26) + 3 * from(63);
    (up - 75 * from(52) - 15 * from(62)).to_le_bytes()
}

/// Appends `symbols`, all below 0x80. Masking each to seven bits tells the
/// compiler it is one byte of UTF-8, so pushing it never branches on its
/// value.
fn push_symbols(out: &mut String, symbols: &[u8]) {
    for &symbol in symbols {
        out.push(char::from(symbol & 0x7f));
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{sextets, sextets_of, symbols, whitespace};

    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    #[test]
    fn symbols_match_the_rfc_4648_alphabet_for_every_value_in_every_lane() {
        for lane in 0..8 {
            let found: Vec<u8> = (0..64)
                .map(|value| symbols(value << (8 * lane))[lane])
                .collect();
            assert_eq!(found, ALPHABET, "lane {lane}");
        }
        let mixed = u64::from_le_bytes([0, 25, 26, 51, 52, 61, 62, 63]);
        assert_eq!(&symbols(mixed), b"AZaz09+/");
    }

    /// Each of the 48 bits of a group lands in its value's place: the
    /// decoder's packing of those values gives the group back.
    #[test]
    fn sextets_of_inverts_the_decoders_packing_for_every_bit() {
        for bit in 0..48 {
            let mut group = [0u8; 6];
            group[bit / 8] = 0x80 >> (bit % 8);
            let symbols = u64::from_le_bytes(symbols(sextets_of(&group)));
            let (packed, outside) = sextets(symbols);
            assert_eq!(outside, 0);
            assert_eq!(packed.to_be_bytes()[2..], group, "bit {bit}");
        }
    }

    /// Every byte value in every lane of a word of `A`s, whose value is 0:
    /// its value in its six bits, or its lane marked outside the alphabet.
    #[test]
    fn sextets_invert_symbol_in_every_lane_and_reject_every_other_byte() {
        for lane in 0..8 {
            let decoded: Vec<Option<u64>> = (0..=255)
                .map(|byte| {
                    let mut word = *b"AAAAAAAA";
                    word[lane] = byte;
                    let (values, outside) = sextets(u64::from_le_bytes(word));
                    match outside {
                        0 => Some(values >> (42 - 6 * lane)),
                        mark if mark == 0x80 << (8 * lane) => None,
                        mark => panic!("lane {lane}, byte {byte:#04x}: marks {mark:#x}"),
                    }
                })
                .collect();
            let expected: Vec<Option<u64>> = (0..=255u8)
                .map(|byte| ALPHABET.iter().position(|&s| s == byte).map(|i| i as u64))
                .collect();
            assert_eq!(decoded, expected, "lane {lane}");
        }
    }

    #[test]
    fn whitespace_marks_space_tab_cr_and_lf_in_every_lane() {
        for lane in 0..8 {
            let marked: Vec<u8> = (0..=255u8)
                .filter(|&byte| {
                    let mut word = *b"AAAAAAAA";
                    word[lane] = byte;
                    whitespace(u64::from_le_bytes(word)) == 0x80 << (8 * lane)
                })
                .collect();
            assert_eq!(marked, b"\t\n\r ", "lane {lane}");
        }
    }
}
