//! Decimal and hexadecimal text for public values.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::{Error, Uint};

/// `10^19`, the largest power of ten in a word.
const DECIMAL_CHUNK: u64 = 10_000_000_000_000_000_000;

impl Uint {
    /// Parses a public, unsigned number in radix 10 or 16, without a sign or
    /// a prefix, into as many limbs as it needs.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedRadix`] for any other radix, and
    /// [`Error::InvalidDigit`] for an empty string or a character that is not
    /// a digit of the radix.
    pub fn from_str_radix_vartime(text: &str, radix: u32) -> Result<Self, Error> {
        if radix != 10 && radix != 16 {
            return Err(Error::UnsupportedRadix);
        }
        if text.is_empty() {
            return Err(Error::InvalidDigit);
        }
        let mut limbs: Vec<u64> = vec![0];
        for c in text.chars() {
            let digit = c.to_digit(radix).ok_or(Error::InvalidDigit)?;
            let mut carry = u64::from(digit);
            for limb in &mut limbs {
                let t = u128::from(*limb) * u128::from(radix) + u128::from(carry);
                *limb = t as u64;
                carry = (t >> 64) as u64;
            }
            if carry != 0 {
                limbs.push(carry);
            }
        }
        Ok(Self::from_limbs(&limbs))
    }

    /// The decimal digits of a public value, with no leading zeros ("0" for
    /// zero).
    pub fn to_decimal_vartime(&self) -> String {
        let mut limbs = self.as_limbs().to_vec();
        let mut chunks = Vec::new();
        while limbs.iter().any(|&x| x != 0) {
            let mut remainder = 0u128;
            for limb in limbs.iter_mut().rev() {
                let t = (remainder << 64) | u128::from(*limb);
                *limb = (t / u128::from(DECIMAL_CHUNK)) as u64;
                remainder = t % u128::from(DECIMAL_CHUNK);
            }
            chunks.push(remainder as u64);
        }
        let mut out = String::new();
        let mut parts = chunks.iter().rev();
        match parts.next() {
            Some(first) => out.push_str(&alloc::format!("{first}")),
            None => out.push('0'),
        }
        for part in parts {
            out.push_str(&alloc::format!("{part:019}"));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_round_trips_a_three_limb_value() {
        let text = "6277101735386680763835789423207666416102355444464034512895";
        let value = Uint::from_str_radix_vartime(text, 10).unwrap_or_else(|_| Uint::zero(1));
        assert_eq!(value.to_decimal_vartime(), text);
    }

    #[test]
    fn to_decimal_of_zero() {
        assert_eq!(Uint::zero(3).to_decimal_vartime(), "0");
    }

    #[test]
    fn to_decimal_pads_inner_chunks() {
        let value = Uint::from_str_radix_vartime("10000000000000000000000000000001", 10)
            .unwrap_or_else(|_| Uint::zero(1));
        assert_eq!(
            value.to_decimal_vartime(),
            "10000000000000000000000000000001"
        );
    }

    #[test]
    fn from_str_radix_reads_hex() {
        let value =
            Uint::from_str_radix_vartime("1fFfFfFfFfFfFfFfF", 16).unwrap_or_else(|_| Uint::zero(1));
        assert_eq!(value.as_limbs(), &[u64::MAX, 1]);
    }

    #[test]
    fn from_str_radix_rejects_a_letter_in_decimal() {
        assert_eq!(
            Uint::from_str_radix_vartime("12a", 10).err(),
            Some(Error::InvalidDigit)
        );
    }

    #[test]
    fn from_str_radix_rejects_empty_text() {
        assert_eq!(
            Uint::from_str_radix_vartime("", 16).err(),
            Some(Error::InvalidDigit)
        );
    }
}
