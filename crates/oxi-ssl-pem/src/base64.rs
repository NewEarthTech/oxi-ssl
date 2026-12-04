//! Base64 with the standard alphabet and `=` padding (RFC 4648 section 4).
//!
//! PEM bodies carry private keys, so neither direction looks up a table or
//! branches on the value of a symbol or a byte. Each symbol maps to its value
//! through constant-time comparisons and selects from `subtle`. The only
//! branches test for whitespace and `=`, which no alphabet symbol equals, so
//! they reveal the layout of the text and not its contents.

use alloc::string::String;
use alloc::vec::Vec;

use subtle::{
    Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater, ConstantTimeLess,
};
use zeroize::Zeroizing;

use crate::Error;

/// Encodes `data` as base64 with padding and no line breaks.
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
pub fn decode(text: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() / 4 * 3 + 3));
    let mut group = Zeroizing::new(0u32);
    let mut symbols = 0;
    let mut padding: u8 = 0;
    let mut valid = Choice::from(1);
    for &symbol in text {
        if bool::from(is_whitespace(symbol)) {
            continue;
        }
        if bool::from(symbol.ct_eq(&b'=')) {
            if padding == 2 {
                return Err(Error::InvalidBase64);
            }
            padding += 1;
            continue;
        }
        if padding > 0 {
            return Err(Error::InvalidBase64);
        }
        let (value, in_alphabet) = sextet(symbol);
        valid &= in_alphabet;
        *group = *group << 6 | u32::from(value);
        symbols += 1;
        if symbols == 4 {
            let [_, first, second, third] = group.to_be_bytes();
            out.extend_from_slice(&[first, second, third]);
            *group = 0;
            symbols = 0;
        }
    }
    match (symbols, padding) {
        (0, 0) => {}
        (2, 2) => out.push((*group >> 4) as u8),
        (3, 1) => {
            let [_, _, first, second] = (*group >> 2).to_be_bytes();
            out.extend_from_slice(&[first, second]);
        }
        _ => return Err(Error::InvalidBase64),
    }
    if bool::from(valid) {
        Ok(core::mem::take(&mut *out))
    } else {
        Err(Error::InvalidBase64)
    }
}

/// Appends the base64 encoding of `data`, with padding, to `out`.
pub(crate) fn encode_into(data: &[u8], out: &mut String) {
    let (groups, tail) = data.as_chunks::<3>();
    for &[a, b, c] in groups {
        push_symbols(
            out,
            &[
                a >> 2,
                (a & 0x03) << 4 | b >> 4,
                (b & 0x0f) << 2 | c >> 6,
                c & 0x3f,
            ],
        );
    }
    match *tail {
        [a] => {
            push_symbols(out, &[a >> 2, (a & 0x03) << 4]);
            out.push_str("==");
        }
        [a, b] => {
            push_symbols(out, &[a >> 2, (a & 0x03) << 4 | b >> 4, (b & 0x0f) << 2]);
            out.push('=');
        }
        _ => {}
    }
}

fn push_symbols(out: &mut String, sextets: &[u8]) {
    for &value in sextets {
        out.push(char::from(symbol(value)));
    }
}

/// The symbol for a value below 64: `A`-`Z` for 0-25, `a`-`z` for 26-51,
/// `0`-`9` for 52-61, `+` for 62, and `/` for 63.
fn symbol(value: u8) -> u8 {
    let mut symbol = value.wrapping_add(b'A');
    symbol.conditional_assign(&value.wrapping_add(b'a' - 26), value.ct_gt(&25));
    symbol.conditional_assign(&value.wrapping_sub(52 - b'0'), value.ct_gt(&51));
    symbol.conditional_assign(&b'+', value.ct_eq(&62));
    symbol.conditional_assign(&b'/', value.ct_eq(&63));
    symbol
}

/// The value of a symbol, and whether the symbol is in the alphabet.
fn sextet(symbol: u8) -> (u8, Choice) {
    let upper = symbol.ct_gt(&(b'A' - 1)) & symbol.ct_lt(&(b'Z' + 1));
    let lower = symbol.ct_gt(&(b'a' - 1)) & symbol.ct_lt(&(b'z' + 1));
    let digit = symbol.ct_gt(&(b'0' - 1)) & symbol.ct_lt(&(b'9' + 1));
    let plus = symbol.ct_eq(&b'+');
    let slash = symbol.ct_eq(&b'/');
    let mut value = 0;
    value.conditional_assign(&symbol.wrapping_sub(b'A'), upper);
    value.conditional_assign(&symbol.wrapping_sub(b'a' - 26), lower);
    value.conditional_assign(&symbol.wrapping_add(52 - b'0'), digit);
    value.conditional_assign(&62, plus);
    value.conditional_assign(&63, slash);
    (value, upper | lower | digit | plus | slash)
}

fn is_whitespace(symbol: u8) -> Choice {
    symbol.ct_eq(&b' ') | symbol.ct_eq(&b'\t') | symbol.ct_eq(&b'\r') | symbol.ct_eq(&b'\n')
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{sextet, symbol};

    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    #[test]
    fn symbol_matches_the_rfc_4648_alphabet_for_every_value() {
        let symbols: Vec<u8> = (0..64).map(symbol).collect();
        assert_eq!(symbols, ALPHABET);
    }

    #[test]
    fn sextet_inverts_symbol_and_rejects_every_other_byte() {
        let decoded: Vec<Option<u8>> = (0..=255)
            .map(|byte| {
                let (value, in_alphabet) = sextet(byte);
                bool::from(in_alphabet).then_some(value)
            })
            .collect();
        let expected: Vec<Option<u8>> = (0..=255u8)
            .map(|byte| ALPHABET.iter().position(|&s| s == byte).map(|i| i as u8))
            .collect();
        assert_eq!(decoded, expected);
    }
}
