//! What `genpkey`, `pkey`, `pkeyutl`, and `dgst -sign` share: the table of
//! key algorithms, reading and writing key files, encrypted or not, the
//! passphrases that unlock them, the `-text` dump, the ML-KEM and ML-DSA
//! key-file settings, and the values `-pkeyopt` takes.

pub mod codec;
pub mod file;
pub mod pass;
pub mod signature;
pub mod table;
pub mod text;
pub mod write;

use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::rand::SystemRng;
use zeroize::Zeroizing;

/// Whether an RSA or RSA-PSS key passes `rsa -check` and `pkey -check`: its
/// parts fit together as RFC 8017 says, with no more primes than its size
/// allows, and each prime passes 64 rounds of Miller-Rabin; `None` for a
/// key of another algorithm. oxi-ssl reads a key whose parts do not fit
/// together, as the oracle reads it, and judges it here.
pub fn rsa_key_is_valid(key: &PrivateKey) -> Option<bool> {
    match key {
        PrivateKey::Rsa(key) | PrivateKey::RsaPss { key, .. } => {
            Some(key.check(&mut SystemRng).is_ok())
        }
        _ => None,
    }
}

/// A `-pkeyopt` value split at its first `:` into the parameter name and
/// its value. A value with no `:` has no value, which every parameter
/// refuses.
pub fn split_pkeyopt(text: &[u8]) -> (&[u8], Option<&[u8]>) {
    match text.iter().position(|&byte| byte == b':') {
        Some(colon) => (&text[..colon], text.get(colon + 1..)),
        None => (text, None),
    }
}

/// The bytes a `hex...` parameter names, decoded straight into a buffer
/// that is wiped when dropped. The oracle takes pairs of hex digits in
/// either case and nothing else: no separators, no `0x`, no odd digit.
/// The empty string is zero bytes.
pub fn hex_bytes(digits: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(digits.len() / 2));
    for [high, low] in digits.as_chunks::<2>().0 {
        let high = hex_digit(*high)?;
        let low = hex_digit(*low)?;
        bytes.push(high << 4 | low);
    }
    Some(bytes)
}

fn hex_digit(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// The bytes of a parameter given either as text (`name:`) or as hex
/// (`hexname:`), in a buffer wiped on drop. `None` when the hex is bad.
pub fn text_or_hex(hex: bool, value: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if hex {
        hex_bytes(value)
    } else {
        Some(Zeroizing::new(value.to_vec()))
    }
}

/// An integer parameter as the oracle reads it: an optional `-`, then
/// `0x` or `0X` and hex digits, or decimal digits, at least one, and
/// anything after the digits ignored. Its sign, and its magnitude, which
/// must fit in 64 bits.
pub fn signed_magnitude(text: &[u8]) -> Option<(bool, u64)> {
    let (negative, rest) = match text.strip_prefix(b"-") {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (radix, digits) = match rest
        .strip_prefix(b"0x")
        .or_else(|| rest.strip_prefix(b"0X"))
    {
        Some(digits) => (16, digits),
        None => (10, rest),
    };
    let end = digits
        .iter()
        .position(|&byte| !char::from(byte).is_digit(radix))
        .unwrap_or(digits.len());
    let digits = std::str::from_utf8(digits.get(..end)?).ok()?;
    Some((negative, u64::from_str_radix(digits, radix).ok()?))
}

/// An integer parameter as [`signed_magnitude`] reads it, which must fit
/// in 32 bits.
pub fn int_value(text: &[u8]) -> Option<i32> {
    let (negative, magnitude) = signed_magnitude(text)?;
    let magnitude = i64::try_from(magnitude).ok()?;
    i32::try_from(if negative { -magnitude } else { magnitude }).ok()
}

/// An unsigned integer parameter as [`signed_magnitude`] reads it, with no
/// sign, which must fit in 32 bits.
pub fn uint_value(text: &[u8]) -> Option<u32> {
    match signed_magnitude(text)? {
        (false, magnitude) => u32::try_from(magnitude).ok(),
        (true, _) => None,
    }
}

/// A switch the signature parameters take as an integer: on for every
/// value but 0 and -1, which the oracle treats alike.
pub fn switch(value: i32) -> bool {
    value != 0 && value != -1
}

#[cfg(test)]
mod tests {
    use super::{hex_bytes, int_value, split_pkeyopt, switch, uint_value};

    #[test]
    fn hex_takes_pairs_of_digits_only() {
        let decoded = |text: &str| hex_bytes(text.as_bytes()).map(|bytes| bytes.to_vec());
        assert_eq!(decoded("00aAfF"), Some(vec![0x00, 0xaa, 0xff]));
        assert_eq!(decoded(""), Some(Vec::new()));
        assert_eq!(decoded("0"), None);
        assert_eq!(decoded("0x00"), None);
        assert_eq!(decoded("00:11"), None);
        assert_eq!(decoded("zz"), None);
    }

    #[test]
    fn integers_follow_the_oracle() {
        let parsed: Vec<Option<i32>> = [
            "1",
            "-1",
            "0x10",
            "0X1f",
            "1x",
            "010",
            "",
            " 1",
            "+1",
            "yes",
            "-",
            "0x",
            "2147483647",
            "2147483648",
            "-2147483648",
        ]
        .into_iter()
        .map(|text| int_value(text.as_bytes()))
        .collect();
        assert_eq!(
            parsed,
            [
                Some(1),
                Some(-1),
                Some(16),
                Some(31),
                Some(1),
                Some(10),
                None,
                None,
                None,
                None,
                None,
                None,
                Some(i32::MAX),
                None,
                Some(i32::MIN),
            ]
        );
    }

    #[test]
    fn unsigned_integers_take_no_sign_and_all_32_bits() {
        let parsed: Vec<Option<u32>> = [
            "1",
            "0x1",
            "1x",
            "01",
            "4294967295",
            "4294967296",
            "-1",
            "+1",
            " 1",
            "",
        ]
        .into_iter()
        .map(|text| uint_value(text.as_bytes()))
        .collect();
        assert_eq!(
            parsed,
            [
                Some(1),
                Some(1),
                Some(1),
                Some(1),
                Some(u32::MAX),
                None,
                None,
                None,
                None,
                None
            ]
        );
    }

    #[test]
    fn a_pkeyopt_splits_at_its_first_colon() {
        assert_eq!(
            split_pkeyopt(b"context-string:a:b"),
            (&b"context-string"[..], Some(&b"a:b"[..]))
        );
        assert_eq!(split_pkeyopt(b"hexseed"), (&b"hexseed"[..], None));
    }

    #[test]
    fn minus_one_switches_off_like_zero() {
        let on: Vec<i32> = (-3..=3).filter(|v| switch(*v)).collect();
        assert_eq!(on, [-3, -2, 1, 2, 3]);
    }
}
