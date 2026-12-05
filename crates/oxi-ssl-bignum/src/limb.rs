//! Arithmetic on 64-bit words and on little-endian slices of them.
//!
//! Every function here runs in time that depends only on slice lengths.
//! Carries and borrows come out of 128-bit arithmetic, never out of a
//! comparison, and every decision is a [`Choice`] that selects through
//! `subtle`: no mask is made from a secret bit by arithmetic.

use alloc::vec;
use alloc::vec::Vec;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

/// `len` zero words in a buffer that is wiped when it drops. Every scratch
/// buffer in this crate is one: it is allocated once at its final size and
/// never cloned, grown, or shrunk, so no copy of what it held is freed
/// unwiped.
pub(crate) fn scratch(len: usize) -> Zeroizing<Vec<u64>> {
    Zeroizing::new(vec![0; len])
}

/// `words` zero-extended to `len` words in a [`scratch`] buffer.
pub(crate) fn widened(words: &[u64], len: usize) -> Zeroizing<Vec<u64>> {
    let mut out = scratch(len);
    for (o, &w) in out.iter_mut().zip(words) {
        *o = w;
    }
    out
}

/// `nonzero()` when the top word of `words` is not zero, `zero()` when it
/// is.
///
/// This is the one branch on a secret word the crate takes on purpose:
/// whether a modulus's top limb is zero decides how [`Modulus::new`]
/// finds `R mod n` and how far [`Uint::rem`] starts unreduced, and both
/// say that it shows in the timing. RSA reads its moduli and primes at
/// their fewest limbs, so for them it is always the same.
///
/// [`Modulus::new`]: crate::Modulus::new
/// [`Uint::rem`]: crate::Uint::rem
pub(crate) fn by_top_word<T>(
    words: &[u64],
    nonzero: impl FnOnce() -> T,
    zero: impl FnOnce() -> T,
) -> T {
    if bool::from(words.last().copied().unwrap_or(0).ct_eq(&0)) {
        zero()
    } else {
        nonzero()
    }
}

/// `a + b + carry`, as (low word, carry out).
pub(crate) const fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let t = a as u128 + b as u128 + carry as u128;
    (t as u64, (t >> 64) as u64)
}

/// `a - b - borrow`, as (low word, borrow out).
pub(crate) const fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let t = (a as u128).wrapping_sub(b as u128 + borrow as u128);
    (t as u64, (t >> 127) as u64)
}

/// `acc + a * b + carry`, as (low word, high word). Cannot overflow.
pub(crate) const fn mac(acc: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
    let t = acc as u128 + (a as u128) * (b as u128) + carry as u128;
    (t as u64, (t >> 64) as u64)
}

/// A [`Choice`] from the low bit of a word, such as a carry or a borrow.
pub(crate) fn choice(bit: u64) -> Choice {
    Choice::from((bit & 1) as u8)
}

/// The number of significant bits in `x`, 0 for 0.
pub(crate) fn word_bits(x: u64) -> u64 {
    let mut x = x;
    let mut bits = 0;
    for step in [32, 16, 8, 4, 2, 1] {
        let high = !(x >> step).ct_eq(&0);
        bits += u64::conditional_select(&0, &step, high);
        x = u64::conditional_select(&x, &(x >> step), high);
    }
    // x is now 0 or 1.
    bits + x
}

/// The number of significant bits in the little-endian words, 0 for 0.
pub(crate) fn bits(words: impl IntoIterator<Item = u64>) -> u64 {
    let (mut top, mut index) = (0u64, 0u64);
    for (i, word) in (0u64..).zip(words) {
        let nonzero = !word.ct_eq(&0);
        top.conditional_assign(&word, nonzero);
        index.conditional_assign(&i, nonzero);
    }
    64 * index + word_bits(top)
}

/// The number of trailing zero bits in `x`, 64 for 0.
pub(crate) fn word_trailing_zeros(x: u64) -> u64 {
    let below = word_bits(x.isolate_lowest_one()).wrapping_sub(1);
    u64::conditional_select(&below, &64, x.ct_eq(&0))
}

/// The number of trailing zero bits in the little-endian `words`, `64 *
/// words.len()` for zero.
pub(crate) fn trailing_zeros(words: &[u64]) -> u64 {
    let mut count = 0u64;
    let mut found = Choice::from(0);
    for &word in words {
        count += u64::conditional_select(&word_trailing_zeros(word), &0, found);
        found |= !word.ct_eq(&0);
    }
    count
}

/// `a += b` over equal lengths; returns the carry out.
pub(crate) fn add_assign(a: &mut [u64], b: &[u64]) -> u64 {
    let mut carry = 0;
    for (x, &y) in a.iter_mut().zip(b) {
        (*x, carry) = adc(*x, y, carry);
    }
    carry
}

/// `a -= b` over equal lengths; returns the borrow out.
pub(crate) fn sub_assign(a: &mut [u64], b: &[u64]) -> u64 {
    let mut borrow = 0;
    for (x, &y) in a.iter_mut().zip(b) {
        (*x, borrow) = sbb(*x, y, borrow);
    }
    borrow
}

/// The borrow out of `a - b` over equal lengths, leaving `a` unchanged.
pub(crate) fn borrow(a: &[u64], b: &[u64]) -> u64 {
    a.iter()
        .zip(b)
        .fold(0, |borrow, (&x, &y)| sbb(x, y, borrow).1)
}

/// `a += b` when `choice` is set, over equal lengths; returns the carry out.
pub(crate) fn cond_add_assign(a: &mut [u64], b: &[u64], choice: Choice) -> u64 {
    let m = u64::conditional_select(&0, &u64::MAX, choice);
    let mut carry = 0;
    for (x, &y) in a.iter_mut().zip(b) {
        (*x, carry) = adc(*x, y & m, carry);
    }
    carry
}

/// `a -= b` when `choice` is set, over equal lengths.
pub(crate) fn cond_sub_assign(a: &mut [u64], b: &[u64], choice: Choice) {
    let m = u64::conditional_select(&0, &u64::MAX, choice);
    let mut borrow = 0;
    for (x, &y) in a.iter_mut().zip(b) {
        (*x, borrow) = sbb(*x, y & m, borrow);
    }
}

/// `a = b` when `choice` is set, over equal lengths.
pub(crate) fn cond_assign(a: &mut [u64], b: &[u64], choice: Choice) {
    for (x, y) in a.iter_mut().zip(b) {
        x.conditional_assign(y, choice);
    }
}

/// Swaps `a` and `b` when `choice` is set, over equal lengths.
pub(crate) fn cond_swap(a: &mut [u64], b: &mut [u64], choice: Choice) {
    for (x, y) in a.iter_mut().zip(b.iter_mut()) {
        u64::conditional_swap(x, y, choice);
    }
}

/// Negates `a` modulo 2^(64 len) when `choice` is set.
pub(crate) fn cond_negate(a: &mut [u64], choice: Choice) {
    let m = u64::conditional_select(&0, &u64::MAX, choice);
    let mut carry = m & 1;
    for x in a.iter_mut() {
        (*x, carry) = adc(*x ^ m, 0, carry);
    }
}

/// Whether every word of `a` is zero.
pub(crate) fn is_zero(a: &[u64]) -> Choice {
    a.iter().fold(0, |acc, &x| acc | x).ct_eq(&0)
}

/// Whether `a == b`; false for slices of different lengths. The words'
/// differences are folded into one before a single comparison, so one
/// `Choice` is made per call, not one per word.
pub(crate) fn eq(a: &[u64], b: &[u64]) -> Choice {
    let diff = a.iter().zip(b).fold(0, |acc, (&x, &y)| acc | (x ^ y));
    diff.ct_eq(&0) & Choice::from(u8::from(a.len() == b.len()))
}

/// Shifts `a` left by one bit. Returns the bit shifted out.
pub(crate) fn shl1(a: &mut [u64]) -> u64 {
    let mut carry = 0;
    for x in a.iter_mut() {
        let out = *x >> 63;
        *x = (*x << 1) | carry;
        carry = out;
    }
    carry
}

/// Shifts `a` right by one bit, dropping the bit shifted out.
pub(crate) fn shr1(a: &mut [u64]) {
    let mut carry = 0;
    for x in a.iter_mut().rev() {
        let out = *x << 63;
        *x = (*x >> 1) | carry;
        carry = out;
    }
}

/// Shifts `a` right by a secret number of bits below 64 * `a.len()`, in
/// time that depends only on `a.len()`: one public shift per bit of
/// `shift`, each kept or not by a select.
pub(crate) fn shr_secret(a: &mut [u64], shift: u64) {
    let mut shifted = scratch(a.len());
    for bit in 0..shift_bits(a.len()) {
        shr_public(&mut shifted, a, 1 << bit);
        cond_assign(a, &shifted, choice(shift >> bit));
    }
}

/// Shifts `a` left by a secret number of bits below 64 * `a.len()`,
/// discarding bits shifted out, in time that depends only on `a.len()`.
pub(crate) fn shl_secret(a: &mut [u64], shift: u64) {
    let mut shifted = scratch(a.len());
    for bit in 0..shift_bits(a.len()) {
        shl_public(&mut shifted, a, 1 << bit);
        cond_assign(a, &shifted, choice(shift >> bit));
    }
}

/// The number of bits in a shift below `64 * len`.
fn shift_bits(len: usize) -> u32 {
    (64 * len).next_power_of_two().trailing_zeros()
}

/// `out = a >> shift` for a public shift; `out` and `a` have equal lengths.
pub(crate) fn shr_public(out: &mut [u64], a: &[u64], shift: usize) {
    let words = shift / 64;
    let bits = shift % 64;
    for (i, o) in out.iter_mut().enumerate() {
        let lo = a.get(i + words).copied().unwrap_or(0);
        let hi = a.get(i + words + 1).copied().unwrap_or(0);
        *o = if bits == 0 {
            lo
        } else {
            (lo >> bits) | (hi << (64 - bits))
        };
    }
}

/// `out = a << shift` truncated to `out.len()` words, for a public shift.
pub(crate) fn shl_public(out: &mut [u64], a: &[u64], shift: usize) {
    let words = shift / 64;
    let bits = shift % 64;
    for (i, o) in out.iter_mut().enumerate() {
        let lo = i
            .checked_sub(words + 1)
            .and_then(|j| a.get(j))
            .copied()
            .unwrap_or(0);
        let hi = i
            .checked_sub(words)
            .and_then(|j| a.get(j))
            .copied()
            .unwrap_or(0);
        *o = if bits == 0 {
            hi
        } else {
            (hi << bits) | (lo >> (64 - bits))
        };
    }
}

/// `out = a * b`; `out` has `a.len() + b.len()` words.
pub(crate) fn mul(out: &mut [u64], a: &[u64], b: &[u64]) {
    out.fill(0);
    for (i, &x) in a.iter().enumerate() {
        let mut carry = 0;
        if let Some(row) = out.get_mut(i..) {
            let (body, rest) = row.split_at_mut(b.len().min(row.len()));
            for (o, &y) in body.iter_mut().zip(b) {
                (*o, carry) = mac(*o, x, y, carry);
            }
            if let Some(top) = rest.first_mut() {
                *top = carry;
            }
        }
    }
}

/// `-x^-1 mod 2^64` for odd `x`, by Newton iteration.
pub(crate) const fn neg_inv64(x: u64) -> u64 {
    // x * x == 1 mod 8 for odd x, so x is its own inverse to 3 bits; each
    // step doubles the number of correct bits.
    let mut y = x;
    let mut i = 0;
    while i < 5 {
        y = y.wrapping_mul(2u64.wrapping_sub(x.wrapping_mul(y)));
        i += 1;
    }
    y.wrapping_neg()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_bits_matches_leading_zeros() {
        for x in [0u64, 1, 2, 3, 0xff, 1 << 63, u64::MAX, 0x8000_0001, 12345] {
            assert_eq!(word_bits(x), u64::from(64 - x.leading_zeros()), "{x:#x}");
        }
    }

    #[test]
    fn word_trailing_zeros_matches_std() {
        for x in [0u64, 1, 2, 8, 0xf0, 1 << 63, u64::MAX, 0x8000_0000] {
            assert_eq!(
                word_trailing_zeros(x),
                u64::from(x.trailing_zeros()),
                "{x:#x}"
            );
        }
    }

    #[test]
    fn neg_inv64_inverts_odd_words() {
        for x in [1u64, 3, 5, 0xffff_ffff_ffff_ffff, 0x1234_5678_9abc_def1] {
            assert_eq!(x.wrapping_mul(neg_inv64(x)), u64::MAX, "{x:#x}");
        }
    }

    #[test]
    fn add_assign_carries_through_all_ones_limbs() {
        let mut a = [u64::MAX, u64::MAX, 0];
        let carry = add_assign(&mut a, &[1, 0, 0]);
        assert_eq!((a, carry), ([0, 0, 1], 0));
    }

    #[test]
    fn add_assign_reports_carry_out_of_the_top_limb() {
        let mut a = [u64::MAX, u64::MAX];
        let carry = add_assign(&mut a, &[1, 0]);
        assert_eq!((a, carry), ([0, 0], 1));
    }

    #[test]
    fn sub_assign_borrows_through_zero_limbs() {
        let mut a = [0, 0, 1];
        let borrow = sub_assign(&mut a, &[1, 0, 0]);
        assert_eq!((a, borrow), ([u64::MAX, u64::MAX, 0], 0));
    }

    #[test]
    fn sub_assign_reports_borrow_out_of_the_top_limb() {
        let mut a = [0, 0];
        let borrow = sub_assign(&mut a, &[1, 0]);
        assert_eq!((a, borrow), ([u64::MAX, u64::MAX], 1));
    }

    #[test]
    fn mul_of_all_ones_limbs() {
        let mut out = [0u64; 4];
        mul(&mut out, &[u64::MAX, u64::MAX], &[u64::MAX, u64::MAX]);
        // (2^128 - 1)^2 = 2^256 - 2^129 + 1
        assert_eq!(out, [1, 0, u64::MAX - 1, u64::MAX]);
    }

    #[test]
    fn shr_secret_matches_public_shift() {
        let a = [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x1111_2222_3333_4444,
        ];
        for shift in [0usize, 1, 31, 63, 64, 65, 127, 128, 191] {
            let mut secret = a;
            shr_secret(&mut secret, shift as u64);
            let mut public = [0u64; 3];
            shr_public(&mut public, &a, shift);
            assert_eq!(secret, public, "shift {shift}");
        }
    }

    #[test]
    fn shl_secret_matches_public_shift() {
        let a = [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x1111_2222_3333_4444,
        ];
        for shift in [0usize, 1, 31, 63, 64, 65, 127, 128, 191] {
            let mut secret = a;
            shl_secret(&mut secret, shift as u64);
            let mut public = [0u64; 3];
            shl_public(&mut public, &a, shift);
            assert_eq!(secret, public, "shift {shift}");
        }
    }

    #[test]
    fn eq_compares_every_word_and_the_lengths() {
        let a = [1u64, 2, 3];
        assert!(bool::from(eq(&a, &[1, 2, 3])));
        assert!(!bool::from(eq(&a, &[1, 2, 4])));
        assert!(!bool::from(eq(&a, &[0, 2, 3])));
        assert!(!bool::from(eq(&a, &[1, 2])));
    }

    #[test]
    fn cond_negate_negates_modulo_the_width() {
        let mut a = [1u64, 0];
        cond_negate(&mut a, Choice::from(1));
        assert_eq!(a, [u64::MAX, u64::MAX]);
    }
}
