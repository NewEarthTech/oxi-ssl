//! [`Uint`], an unsigned integer of a fixed number of 64-bit limbs.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use subtle::{Choice, ConstantTimeEq, ConstantTimeGreater, ConstantTimeLess};
use zeroize::Zeroize;

use crate::Error;
use crate::limb;

/// An unsigned integer stored in a fixed number of 64-bit limbs.
///
/// The limb count is chosen at run time and is public: every operation runs
/// in time that depends on the limb counts of its operands, never on their
/// values. Methods whose names end in `_vartime` are the exception; they
/// take public values only.
///
/// The limbs are wiped when the value is dropped. [`Debug`](core::fmt::Debug)
/// prints the limb count only.
#[derive(Clone)]
pub struct Uint {
    limbs: Box<[u64]>,
}

impl Uint {
    /// Zero in `nlimbs` limbs (at least one).
    pub fn zero(nlimbs: usize) -> Self {
        Self {
            limbs: vec![0; nlimbs.max(1)].into_boxed_slice(),
        }
    }

    /// One in `nlimbs` limbs (at least one).
    pub fn one(nlimbs: usize) -> Self {
        Self::from_u64(1, nlimbs)
    }

    /// `value` in `nlimbs` limbs (at least one).
    pub fn from_u64(value: u64, nlimbs: usize) -> Self {
        let mut out = Self::zero(nlimbs);
        if let Some(low) = out.limbs.first_mut() {
            *low = value;
        }
        out
    }

    /// OS2IP (RFC 8017 §4.2): the integer whose big-endian bytes are
    /// `bytes`, in as many limbs as the byte length needs (at least one).
    pub fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut out = Self::zero(bytes.len().div_ceil(8));
        for (limb, chunk) in out.limbs.iter_mut().zip(bytes.rchunks(8)) {
            let mut word = [0u8; 8];
            if let Some(tail) = word.get_mut(8 - chunk.len()..) {
                tail.copy_from_slice(chunk);
            }
            *limb = u64::from_be_bytes(word);
            word.zeroize();
        }
        out
    }

    /// OS2IP into exactly `nlimbs` limbs.
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] when the value needs more than `nlimbs` limbs.
    /// Only that outcome depends on the value.
    pub fn from_be_bytes_with_limbs(bytes: &[u8], nlimbs: usize) -> Result<Self, Error> {
        Self::from_be_bytes(bytes).resize(nlimbs)
    }

    /// I2OSP (RFC 8017 §4.1): the value as exactly `len` big-endian bytes.
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] when the value is at least 256^`len`. Only that
    /// outcome depends on the value.
    pub fn to_be_bytes(&self, len: usize) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; len];
        self.write_be_bytes(&mut out)?;
        Ok(out)
    }

    /// I2OSP into `out`, which sets the output length.
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] when the value is at least 256^`out.len()`; `out`
    /// then holds the low bytes. Only that outcome depends on the value.
    pub fn write_be_bytes(&self, out: &mut [u8]) -> Result<(), Error> {
        let mut overflow = 0u64;
        for (i, limb) in self.limbs.iter().enumerate() {
            for (j, byte) in limb.to_le_bytes().into_iter().enumerate() {
                let index = 8 * i + j;
                match out
                    .len()
                    .checked_sub(index + 1)
                    .and_then(|k| out.get_mut(k))
                {
                    Some(slot) => *slot = byte,
                    None => overflow |= u64::from(byte),
                }
            }
        }
        if let Some(head) = out
            .len()
            .checked_sub(8 * self.limbs.len())
            .and_then(|n| out.get_mut(..n))
        {
            head.fill(0);
        }
        fit_outcome(overflow.ct_eq(&0))
    }

    /// The number of limbs.
    pub fn nlimbs(&self) -> usize {
        self.limbs.len()
    }

    /// The same value in `nlimbs` limbs (at least one).
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] when the value does not fit. Only that outcome
    /// depends on the value.
    pub fn resize(&self, nlimbs: usize) -> Result<Self, Error> {
        let mut out = Self::zero(nlimbs);
        let keep = out.limbs.len().min(self.limbs.len());
        if let (Some(dst), Some(src)) = (out.limbs.get_mut(..keep), self.limbs.get(..keep)) {
            dst.copy_from_slice(src);
        }
        let dropped = self
            .limbs
            .get(keep..)
            .unwrap_or_default()
            .iter()
            .fold(0, |acc, &x| acc | x);
        if bool::from(dropped.ct_eq(&0)) {
            Ok(out)
        } else {
            Err(Error::TooLarge)
        }
    }

    /// The number of significant bits, in time that depends on the width
    /// only.
    pub fn bits(&self) -> usize {
        limb::bits(self.limbs.iter().copied()) as usize
    }

    /// The number of significant bits, for a public value.
    pub fn bits_vartime(&self) -> usize {
        self.limbs
            .iter()
            .rposition(|&x| x != 0)
            .map_or(0, |i| 64 * i + 64 - self.limbs[i].leading_zeros() as usize)
    }

    /// Bit `index` (0 is the least significant); false past the top limb.
    /// The index is public.
    pub fn bit(&self, index: usize) -> Choice {
        let word = self.limbs.get(index / 64).copied().unwrap_or(0);
        limb::choice(word >> (index % 64))
    }

    /// Whether the value is zero.
    pub fn is_zero(&self) -> Choice {
        limb::is_zero(&self.limbs)
    }

    /// Whether the value is odd.
    pub fn is_odd(&self) -> Choice {
        limb::choice(self.limbs.first().copied().unwrap_or(0))
    }

    /// `self += rhs` modulo 2^(64 · `self.nlimbs()`). Returns whether the
    /// true sum did not fit.
    pub fn add_assign(&mut self, rhs: &Uint) -> Choice {
        let n = self.limbs.len().min(rhs.limbs.len());
        let mut carry = limb::add_assign(&mut self.limbs[..n], &rhs.limbs[..n]);
        for x in self.limbs.iter_mut().skip(n) {
            (*x, carry) = limb::adc(*x, 0, carry);
        }
        limb::choice(carry) | !rhs.high_or(n).ct_eq(&0)
    }

    /// `self -= rhs` modulo 2^(64 · `self.nlimbs()`). Returns whether
    /// `rhs > self`.
    pub fn sub_assign(&mut self, rhs: &Uint) -> Choice {
        let n = self.limbs.len().min(rhs.limbs.len());
        let mut borrow = limb::sub_assign(&mut self.limbs[..n], &rhs.limbs[..n]);
        for x in self.limbs.iter_mut().skip(n) {
            (*x, borrow) = limb::sbb(*x, 0, borrow);
        }
        limb::choice(borrow) | !rhs.high_or(n).ct_eq(&0)
    }

    /// The full product, in `self.nlimbs() + rhs.nlimbs()` limbs.
    pub fn mul(&self, rhs: &Uint) -> Uint {
        let mut out = Self::zero(self.limbs.len() + rhs.limbs.len());
        limb::mul(&mut out.limbs, &self.limbs, &rhs.limbs);
        out
    }

    /// `self mod m` at `m`'s width, for any `m > 0`, by shift-and-subtract
    /// over the bits of `self`. When the top limb of `m` is not zero, any
    /// `L - 1` limbs are below `m`, so the top `L - 1` limbs of `self` start
    /// the remainder and only the bits below them are shifted in. The time
    /// depends on the widths of `self` and `m` and on whether the top limb of
    /// `m` is zero only, so `m` may be even and secret (`p - 1`). For `m = 0`
    /// the result is the low limbs of `self`.
    pub fn rem(&self, m: &Uint) -> Uint {
        limb::by_top_word(
            &m.limbs,
            || self.rem_from::<true>(m),
            || self.rem_from::<false>(m),
        )
    }

    /// [`Uint::rem`], with the top `L - 1` limbs of `self` taken as the first
    /// remainder unreduced when `SKIP` is set, which needs them below `m`.
    /// Two copies rather than one with a `skip` argument, so that the branch
    /// on `m`'s top limb picks code and not a loop bound.
    fn rem_from<const SKIP: bool>(&self, m: &Uint) -> Uint {
        // r < 2m after each shift, so it fits one word above m's width.
        let len = m.limbs.len();
        let skip = if SKIP {
            (len - 1).min(self.limbs.len())
        } else {
            0
        };
        let mut r = limb::scratch(len + 1);
        let mut reduced = limb::scratch(len + 1);
        let modulus = limb::widened(&m.limbs, len + 1);
        let rest = self.limbs.len() - skip;
        for (dst, &src) in r.iter_mut().zip(self.limbs.get(rest..).unwrap_or_default()) {
            *dst = src;
        }
        for index in (0..64 * rest).rev() {
            // r = 2 r + bit, and its difference with m, in one pass.
            let mut carry = u64::from(self.bit(index).unwrap_u8());
            let mut borrow = 0;
            for ((x, d), &y) in r.iter_mut().zip(reduced.iter_mut()).zip(modulus.iter()) {
                let shifted = (*x << 1) | carry;
                carry = *x >> 63;
                *x = shifted;
                (*d, borrow) = limb::sbb(shifted, y, borrow);
            }
            limb::cond_assign(&mut r, &reduced, !limb::choice(borrow));
        }
        Self::from_limbs(&r[..len])
    }

    /// `self` when `choice` is false, `other` when it is true; the result
    /// has `self`'s width and `other` must have the same width.
    pub fn select(&self, other: &Uint, choice: Choice) -> Uint {
        let mut out = self.clone();
        out.conditional_assign(other, choice);
        out
    }

    /// Sets `self = other` when `choice` is true. Both have the same width.
    pub fn conditional_assign(&mut self, other: &Uint, choice: Choice) {
        limb::cond_assign(&mut self.limbs, &other.limbs, choice);
    }

    /// Swaps `a` and `b` when `choice` is true. Both have the same width.
    pub fn conditional_swap(a: &mut Uint, b: &mut Uint, choice: Choice) {
        limb::cond_swap(&mut a.limbs, &mut b.limbs, choice);
    }

    /// The limbs, least significant first.
    pub fn as_limbs(&self) -> &[u64] {
        &self.limbs
    }

    pub(crate) fn as_limbs_mut(&mut self) -> &mut [u64] {
        &mut self.limbs
    }

    /// A copy of `limbs` (at least one) in a new value.
    pub(crate) fn from_limbs(limbs: &[u64]) -> Self {
        let mut out = Self::zero(limbs.len());
        out.limbs[..limbs.len()].copy_from_slice(limbs);
        out
    }

    /// OR of the limbs at index `from` and above.
    fn high_or(&self, from: usize) -> u64 {
        self.limbs
            .get(from..)
            .unwrap_or_default()
            .iter()
            .fold(0, |acc, &x| acc | x)
    }

    /// The limb at `index`, zero past the top.
    fn limb(&self, index: usize) -> u64 {
        self.limbs.get(index).copied().unwrap_or(0)
    }

    /// Borrow out of `self - rhs` over the wider of the two widths.
    fn borrow_of_sub(&self, rhs: &Uint) -> u64 {
        let n = self.limbs.len().max(rhs.limbs.len());
        let mut borrow = 0;
        for i in 0..n {
            (_, borrow) = limb::sbb(self.limb(i), rhs.limb(i), borrow);
        }
        borrow
    }
}

/// Whether a value fit the bytes it was written to, as I2OSP reports it: the
/// one outcome of [`Uint::write_be_bytes`] that depends on the value. Out of
/// line, so the constant-time scan (scripts/ct-scans/rsa-bignum.scan) can
/// name it public and still scan the rest of the export.
#[inline(never)]
fn fit_outcome(fits: Choice) -> Result<(), Error> {
    if bool::from(fits) {
        Ok(())
    } else {
        Err(Error::TooLarge)
    }
}

impl Drop for Uint {
    fn drop(&mut self) {
        self.limbs.as_mut().zeroize();
    }
}

impl core::fmt::Debug for Uint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Uint")
            .field("nlimbs", &self.limbs.len())
            .finish_non_exhaustive()
    }
}

/// Equality of integer values; operands may differ in width.
impl ConstantTimeEq for Uint {
    fn ct_eq(&self, other: &Self) -> Choice {
        let n = self.limbs.len().max(other.limbs.len());
        let diff = (0..n).fold(0, |acc, i| acc | (self.limb(i) ^ other.limb(i)));
        diff.ct_eq(&0)
    }
}

/// Order of integer values; operands may differ in width.
impl ConstantTimeGreater for Uint {
    fn ct_gt(&self, other: &Self) -> Choice {
        limb::choice(other.borrow_of_sub(self))
    }
}

impl ConstantTimeLess for Uint {}

/// Equality in constant time; see [`ConstantTimeEq`].
impl PartialEq for Uint {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for Uint {}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(value: &Uint) -> alloc::string::String {
        let bytes = value.to_be_bytes(8 * value.nlimbs()).unwrap_or_default();
        bytes.iter().map(|b| alloc::format!("{b:02x}")).collect()
    }

    #[test]
    fn from_be_bytes_reads_a_partial_top_limb() {
        let value = Uint::from_be_bytes(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(value.as_limbs(), &[0x0203_0405_0607_0809, 1]);
    }

    #[test]
    fn from_be_bytes_of_empty_input_is_one_zero_limb() {
        assert_eq!(Uint::from_be_bytes(&[]).as_limbs(), &[0]);
    }

    #[test]
    fn to_be_bytes_pads_with_leading_zeros() {
        let value = Uint::from_u64(0x0102, 1);
        assert_eq!(value.to_be_bytes(4), Ok(alloc::vec![0, 0, 1, 2]));
    }

    #[test]
    fn to_be_bytes_rejects_a_value_that_does_not_fit() {
        let value = Uint::from_u64(0x0100, 1);
        assert_eq!(value.to_be_bytes(1), Err(Error::TooLarge));
    }

    #[test]
    fn to_be_bytes_accepts_leading_zero_bytes_beyond_the_length() {
        let value = Uint::from_u64(0xff, 3);
        assert_eq!(value.to_be_bytes(1), Ok(alloc::vec![0xff]));
    }

    #[test]
    fn resize_rejects_a_value_that_needs_the_dropped_limbs() {
        let value = Uint::from_be_bytes(&[1, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(value.resize(1).err(), Some(Error::TooLarge));
    }

    #[test]
    fn add_assign_carries_across_129_all_ones_limbs() {
        let mut value = Uint::from_limbs(&[u64::MAX; 129]);
        let overflow = value.add_assign(&Uint::one(1));
        assert_eq!(
            (bool::from(value.is_zero()), bool::from(overflow)),
            (true, true)
        );
    }

    #[test]
    fn sub_assign_reports_a_wider_larger_operand() {
        let mut value = Uint::from_u64(5, 1);
        let borrow = value.sub_assign(&Uint::from_limbs(&[0, 1]));
        assert!(bool::from(borrow));
    }

    #[test]
    fn mul_of_one_limb_values() {
        let product = Uint::from_u64(u64::MAX, 1).mul(&Uint::from_u64(u64::MAX, 1));
        assert_eq!(hex(&product), "fffffffffffffffe0000000000000001");
    }

    #[test]
    fn ct_gt_compares_values_of_different_widths() {
        let small = Uint::from_u64(7, 3);
        let large = Uint::from_limbs(&[0, 1]);
        assert!(bool::from(large.ct_gt(&small)));
    }

    #[test]
    fn write_be_bytes_clears_the_bytes_above_the_value() {
        let mut out = [0xff; 12];
        assert_eq!(Uint::from_u64(0x0102, 1).write_be_bytes(&mut out), Ok(()));
        assert_eq!(out, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2]);
    }

    #[test]
    fn ct_eq_ignores_leading_zero_limbs() {
        assert_eq!(Uint::from_u64(9, 1), Uint::from_u64(9, 4));
    }

    #[test]
    fn bits_vartime_counts_the_top_limb() {
        let value = Uint::from_limbs(&[0, 0x10]);
        assert_eq!(value.bits_vartime(), 69);
    }

    #[test]
    fn rem_reduces_by_an_even_modulus_of_another_width() {
        // 2^128 - 1 = (2^64 - 2)(2^64 + 2) + 3.
        let x = Uint::from_limbs(&[u64::MAX, u64::MAX]);
        let m = Uint::from_limbs(&[2, 1]);
        assert_eq!(x.rem(&m).as_limbs(), &[3, 0]);
    }

    #[test]
    fn rem_of_a_narrower_value_is_the_value() {
        let x = Uint::from_u64(41, 1);
        let m = Uint::from_limbs(&[0, 1, 1]);
        assert_eq!(x.rem(&m).as_limbs(), &[41, 0, 0]);
    }

    #[test]
    fn rem_by_one_limb_of_an_all_ones_value() {
        let x = Uint::from_limbs(&[u64::MAX; 3]);
        assert_eq!(x.rem(&Uint::from_u64(10, 1)).as_limbs(), &[5]);
    }

    /// The remainder by shift-and-subtract over every bit of `x`, as
    /// 14fe3e8 computed it: the reference for [`Uint::rem`].
    fn reference_rem(x: &Uint, m: &Uint) -> Uint {
        let len = m.limbs.len();
        let mut r = alloc::vec![0u64; len + 1];
        for index in (0..64 * x.limbs.len()).rev() {
            limb::shl1(&mut r);
            r[0] |= u64::from(x.bit(index).unwrap_u8());
            let mut reduced = r.clone();
            let borrow = limb::sub_assign(&mut reduced[..len], &m.limbs);
            let (top, borrow) = limb::sbb(reduced[len], 0, borrow);
            reduced[len] = top;
            if borrow == 0 {
                r = reduced;
            }
        }
        Uint::from_limbs(&r[..len])
    }

    #[test]
    fn rem_matches_the_reference_at_every_width_to_64() {
        let mut state = 0x7e57_0000_0000_0001u64;
        let mut word = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for len in 1..=64 {
            for kind in 0..5 {
                let mut m: alloc::vec::Vec<u64> = (0..len).map(|_| word()).collect();
                match kind {
                    0 => {}
                    1 => m.fill(u64::MAX),
                    2 => m[len - 1] = 1,
                    3 => m[len - 1] = 0,
                    _ => m[0] &= !1,
                }
                if m.iter().all(|&w| w == 0) {
                    m[0] = 1;
                }
                let m = Uint::from_limbs(&m);
                for width in [1, len.saturating_sub(1).max(1), len, len + 1, 2 * len + 1] {
                    let x: alloc::vec::Vec<u64> = (0..width).map(|_| word()).collect();
                    for x in [
                        Uint::from_limbs(&x),
                        Uint::from_limbs(&alloc::vec![u64::MAX; width]),
                    ] {
                        assert_eq!(
                            x.rem(&m),
                            reference_rem(&x, &m),
                            "{width} limbs mod {len}, kind {kind}"
                        );
                    }
                }
                let mut minus_one = m.clone();
                minus_one.sub_assign(&Uint::one(1));
                assert_eq!(minus_one.rem(&m), minus_one, "m - 1, {len} limbs");
                assert!(bool::from(m.rem(&m).is_zero()), "m mod m, {len} limbs");
            }
        }
    }

    #[test]
    fn rem_by_zero_keeps_the_low_limbs() {
        let x = Uint::from_limbs(&[1, 2, 3]);
        assert_eq!(x.rem(&Uint::zero(2)).as_limbs(), &[1, 2]);
    }
}
