//! Montgomery arithmetic modulo an odd integer (Montgomery 1985).
//!
//! Multiplication is the CIOS method of Koç, Acar, and Kaliski (1996), with
//! the multiplication and reduction loops fused: for an `L`-limb modulus `n`
//! and `R = 2^(64 L)`, it computes `a b / R mod n` for any `L`-limb `a` and
//! any `b < n`, with one final subtraction chosen by a mask.

use alloc::vec;
use alloc::vec::Vec;

use subtle::{Choice, ConstantTimeEq, CtOption};
use zeroize::Zeroize;

use crate::limb;
use crate::{Error, Uint};

/// Bits of exponent consumed per table lookup in [`Modulus::pow`].
const WINDOW: usize = 4;
const TABLE: usize = 1 << WINDOW;

/// An odd modulus `n >= 3` with its Montgomery constants.
///
/// The width of `n` (its limb count) is public and sets the width of every
/// [`Residue`] made from it. Building the constants takes time that depends
/// on that width only, so `n` may be secret (an RSA prime). The constants
/// are wiped on drop.
#[derive(Clone)]
pub struct Modulus {
    n: Uint,
    /// `-n^-1 mod 2^64`.
    n0inv: u64,
    /// `R mod n`, the Montgomery form of 1.
    one: Uint,
    /// `R^2 mod n`.
    r2: Uint,
}

/// An integer modulo a [`Modulus`], held in Montgomery form (`x R mod n`).
///
/// A residue is only meaningful with the modulus that made it. Mixing
/// residues of different moduli gives wrong results; it never panics.
#[derive(Clone, Debug)]
pub struct Residue {
    value: Uint,
}

impl Residue {
    /// The Montgomery-form limbs, `x R mod n`.
    pub fn as_montgomery(&self) -> &Uint {
        &self.value
    }
}

impl ConstantTimeEq for Residue {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.value.ct_eq(&other.value)
    }
}

impl Modulus {
    /// The Montgomery context for `n`, at `n`'s width.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidModulus`] when `n` is even or less than 3. The parity
    /// and that comparison are the only facts about `n` the timing shows.
    pub fn new(n: &Uint) -> Result<Self, Error> {
        let three = Uint::from_u64(3, 1);
        if !bool::from(n.is_odd()) || bool::from(subtle::ConstantTimeLess::ct_lt(n, &three)) {
            return Err(Error::InvalidModulus);
        }
        let len = n.nlimbs();
        let n0inv = limb::neg_inv64(n.as_limbs().first().copied().unwrap_or(1));

        let mut one = Uint::one(len);
        for _ in 0..64 * len {
            double_mod(one.as_limbs_mut(), n.as_limbs());
        }
        let mut modulus = Self {
            n: n.clone(),
            n0inv,
            one: one.clone(),
            r2: Uint::zero(len),
        };
        // 2^len R mod n is the Montgomery form of 2^len. Six Montgomery
        // squarings raise it to 2^(64 len) = R, whose Montgomery form is
        // R^2 mod n.
        let mut x = one;
        for _ in 0..len {
            double_mod(x.as_limbs_mut(), n.as_limbs());
        }
        let mut scratch = modulus.scratch();
        for _ in 0..6 {
            let square = x.clone();
            modulus.mont_mul(
                x.as_limbs_mut(),
                square.as_limbs(),
                square.as_limbs(),
                &mut scratch,
            );
        }
        modulus.r2 = x;
        Ok(modulus)
    }

    /// The modulus.
    pub fn modulus(&self) -> &Uint {
        &self.n
    }

    /// The width of the modulus and of its residues.
    pub fn nlimbs(&self) -> usize {
        self.n.nlimbs()
    }

    /// The residue 1.
    pub fn one(&self) -> Residue {
        Residue {
            value: self.one.clone(),
        }
    }

    /// The residue 0.
    pub fn zero(&self) -> Residue {
        Residue {
            value: Uint::zero(self.nlimbs()),
        }
    }

    /// `x mod n` in Montgomery form, for `x` of any width.
    ///
    /// The time depends on the widths of `x` and `n` only.
    pub fn to_residue(&self, x: &Uint) -> Residue {
        let len = self.nlimbs();
        let mut scratch = self.scratch();
        let mut acc = vec![0u64; len];
        let mut term = vec![0u64; len];
        let mut chunk = vec![0u64; len];
        let chunks = x.nlimbs().div_ceil(len);
        for index in (0..chunks).rev() {
            chunk.fill(0);
            let from = index * len;
            let to = (from + len).min(x.nlimbs());
            if let (Some(dst), Some(src)) = (chunk.get_mut(..to - from), x.as_limbs().get(from..to))
            {
                dst.copy_from_slice(src);
            }
            // acc = acc R + chunk R (mod n): Horner's rule over R-sized
            // chunks, each step a pair of Montgomery products with R^2.
            let previous = acc.clone();
            self.mont_mul(&mut acc, &previous, self.r2.as_limbs(), &mut scratch);
            self.mont_mul(&mut term, &chunk, self.r2.as_limbs(), &mut scratch);
            self.add_into(&mut acc, &term);
        }
        chunk.zeroize();
        term.zeroize();
        Residue {
            value: Uint::from_limbs(acc),
        }
    }

    /// Converts a residue out of Montgomery form: the integer in `[0, n)`.
    pub fn to_uint(&self, x: &Residue) -> Uint {
        let mut scratch = self.scratch();
        let mut out = vec![0u64; self.nlimbs()];
        let unit = Uint::one(self.nlimbs());
        self.mont_mul(&mut out, x.value.as_limbs(), unit.as_limbs(), &mut scratch);
        Uint::from_limbs(out)
    }

    /// `x mod n` for `x` of any width, at the modulus's width.
    pub fn reduce(&self, x: &Uint) -> Uint {
        self.to_uint(&self.to_residue(x))
    }

    /// `a b mod n`.
    pub fn mul(&self, a: &Residue, b: &Residue) -> Residue {
        let mut scratch = self.scratch();
        let mut out = vec![0u64; self.nlimbs()];
        self.mont_mul(
            &mut out,
            a.value.as_limbs(),
            b.value.as_limbs(),
            &mut scratch,
        );
        Residue {
            value: Uint::from_limbs(out),
        }
    }

    /// `a^2 mod n`.
    pub fn square(&self, a: &Residue) -> Residue {
        self.mul(a, a)
    }

    /// `a + b mod n`.
    pub fn add(&self, a: &Residue, b: &Residue) -> Residue {
        let mut out = a.value.as_limbs().to_vec();
        self.add_into(&mut out, b.value.as_limbs());
        Residue {
            value: Uint::from_limbs(out),
        }
    }

    /// `a - b mod n`.
    pub fn sub(&self, a: &Residue, b: &Residue) -> Residue {
        let mut out = a.value.as_limbs().to_vec();
        let borrow = limb::sub_assign(&mut out, b.value.as_limbs());
        limb::cond_add_assign(&mut out, self.n.as_limbs(), limb::choice(borrow));
        Residue {
            value: Uint::from_limbs(out),
        }
    }

    /// `base^exp mod n` in constant time.
    ///
    /// The exponent is read over all of its limbs, a fixed window of
    /// [`WINDOW`] bits at a time, and every table lookup reads every entry
    /// and keeps one with a mask. The time depends on the widths of `n` and
    /// `exp` only, so a secret exponent's bit length does not show.
    pub fn pow(&self, base: &Residue, exp: &Uint) -> Residue {
        self.pow_observed(base, exp.as_limbs(), |_, _| {})
    }

    /// `base^exp mod n` by square-and-multiply over the bits of a public
    /// exponent. The time depends on `exp`'s value.
    pub fn pow_vartime(&self, base: &Residue, exp: &Uint) -> Residue {
        let bits = exp.bits_vartime();
        let mut acc = self.one();
        for index in (0..bits).rev() {
            acc = self.square(&acc);
            if bool::from(exp.bit(index)) {
                acc = self.mul(&acc, base);
            }
        }
        acc
    }

    /// `x^-1 mod n` in constant time, when `x` and `n` are coprime.
    pub fn invert(&self, x: &Residue) -> CtOption<Residue> {
        // x holds x R. Its inverse modulo n is x^-1 R^-1; two Montgomery
        // products with R^2 turn that into x^-1 R.
        let inverse = x.value.inv_mod(&self.n);
        let is_some = inverse.is_some();
        let raw = Option::from(inverse).unwrap_or_else(|| Uint::zero(self.nlimbs()));
        let mut scratch = self.scratch();
        let mut once = vec![0u64; self.nlimbs()];
        let mut twice = vec![0u64; self.nlimbs()];
        self.mont_mul(&mut once, raw.as_limbs(), self.r2.as_limbs(), &mut scratch);
        self.mont_mul(&mut twice, &once, self.r2.as_limbs(), &mut scratch);
        once.zeroize();
        CtOption::new(
            Residue {
                value: Uint::from_limbs(twice),
            },
            is_some,
        )
    }

    /// The residue `-1`, that is `n - 1` in Montgomery form.
    pub(crate) fn minus_one(&self) -> Residue {
        self.sub(&self.zero(), &self.one())
    }

    /// Fixed-window exponentiation that reports intermediate values.
    ///
    /// After each of the first three squarings of a window, and after each
    /// window's multiplication, `observe(t, acc)` receives `acc` and `t`, the
    /// number of exponent bits below the ones consumed so far. Where the
    /// window being squared holds only zero bits, `acc` then equals
    /// `base^(exp >> t)`; `prime` relies on this for Miller-Rabin.
    pub(crate) fn pow_observed(
        &self,
        base: &Residue,
        exp: &[u64],
        mut observe: impl FnMut(usize, &[u64]),
    ) -> Residue {
        let len = self.nlimbs();
        let mut scratch = self.scratch();
        let mut table = vec![0u64; TABLE * len];
        for (index, entry) in table.chunks_exact_mut(len).enumerate() {
            match index {
                0 => copy(entry, self.one.as_limbs()),
                1 => copy(entry, base.value.as_limbs()),
                _ => {}
            }
        }
        for index in 2..TABLE {
            let (done, rest) = table.split_at_mut(index * len);
            if let (Some(previous), Some(entry)) =
                (done.chunks_exact(len).last(), rest.get_mut(..len))
            {
                self.mont_mul(entry, previous, base.value.as_limbs(), &mut scratch);
            }
        }

        let mut acc = self.one.as_limbs().to_vec();
        let mut square = vec![0u64; len];
        let mut factor = vec![0u64; len];
        let windows = exp.len() * 64 / WINDOW;
        for window in (0..windows).rev() {
            if window + 1 < windows {
                for step in 1..=WINDOW {
                    square.copy_from_slice(&acc);
                    self.mont_mul(&mut acc, &square, &square, &mut scratch);
                    if step < WINDOW {
                        observe(WINDOW * window + WINDOW - step, &acc);
                    }
                }
            }
            let bit = WINDOW * window;
            let word = exp.get(bit / 64).copied().unwrap_or(0);
            let digit = (word >> (bit % 64)) & (TABLE as u64 - 1);
            factor.fill(0);
            for (index, entry) in table.chunks_exact(len).enumerate() {
                limb::cond_assign(&mut factor, entry, (index as u64).ct_eq(&digit));
            }
            square.copy_from_slice(&acc);
            self.mont_mul(&mut acc, &square, &factor, &mut scratch);
            observe(bit, &acc);
        }
        table.zeroize();
        square.zeroize();
        factor.zeroize();
        Residue {
            value: Uint::from_limbs(acc),
        }
    }

    /// Scratch space for [`Self::mont_mul`].
    fn scratch(&self) -> Vec<u64> {
        vec![0u64; self.nlimbs() + 1]
    }

    /// `out = a b / R mod n` for `a < R` and `b < n`, all `L` limbs, with
    /// `t` scratch of `L + 1` limbs. `out` may not alias `a` or `b`.
    fn mont_mul(&self, out: &mut [u64], a: &[u64], b: &[u64], t: &mut [u64]) {
        let n = self.n.as_limbs();
        let len = n.len();
        // Only a residue of a modulus of another width can miss these.
        let (Some(b), Some(t), Some(out)) = (b.get(..len), t.get_mut(..=len), out.get_mut(..len))
        else {
            return;
        };
        t.fill(0);
        let (n0, b0) = (n[0], b[0]);
        for &ai in a {
            // t = (t + ai b + m n) / 2^64, where m makes the low word vanish.
            let (low, mut c1) = limb::mac(t[0], ai, b0, 0);
            let m = low.wrapping_mul(self.n0inv);
            let (_, mut c2) = limb::mac(low, m, n0, 0);
            for j in 1..len {
                let x;
                (x, c1) = limb::mac(t[j], ai, b[j], c1);
                (t[j - 1], c2) = limb::mac(x, m, n[j], c2);
            }
            let (x, top) = limb::adc(t[len], c1, 0);
            let (y, top2) = limb::adc(x, c2, 0);
            t[len - 1] = y;
            t[len] = top + top2;
        }
        // t < 2n; subtract n unless that borrows past t's top word.
        out.copy_from_slice(&t[..len]);
        let borrow = limb::sub_assign(out, n);
        let keep = limb::choice((1 ^ t[len]) & borrow);
        limb::cond_assign(out, &t[..len], keep);
    }

    /// `acc = acc + b mod n` for `acc, b < n`.
    fn add_into(&self, acc: &mut [u64], b: &[u64]) {
        let carry = limb::add_assign(acc, b);
        let mut reduced = acc.to_vec();
        let borrow = limb::sub_assign(&mut reduced, self.n.as_limbs());
        limb::cond_assign(acc, &reduced, limb::choice(carry | (1 ^ borrow)));
        reduced.zeroize();
    }
}

impl Drop for Modulus {
    fn drop(&mut self) {
        self.n0inv.zeroize();
    }
}

impl core::fmt::Debug for Modulus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Modulus")
            .field("nlimbs", &self.nlimbs())
            .finish_non_exhaustive()
    }
}

/// Copies the common prefix of `src` into `dst`.
fn copy(dst: &mut [u64], src: &[u64]) {
    for (d, &s) in dst.iter_mut().zip(src) {
        *d = s;
    }
}

/// `x = 2 x mod n` for `x < n`.
fn double_mod(x: &mut [u64], n: &[u64]) {
    let carry = limb::shl1(x);
    let mut reduced = x.to_vec();
    let borrow = limb::sub_assign(&mut reduced, n);
    limb::cond_assign(x, &reduced, limb::choice(carry | (1 ^ borrow)));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn modulus(n: u64) -> Modulus {
        Modulus::new(&Uint::from_u64(n, 1)).unwrap_or_else(|err| panic!("{err}"))
    }

    fn value(m: &Modulus, x: &Residue) -> u64 {
        m.to_uint(x).as_limbs()[0]
    }

    #[test]
    fn new_rejects_an_even_modulus() {
        assert_eq!(
            Modulus::new(&Uint::from_u64(10, 1)).err(),
            Some(Error::InvalidModulus)
        );
    }

    #[test]
    fn new_rejects_one() {
        assert_eq!(
            Modulus::new(&Uint::from_u64(1, 1)).err(),
            Some(Error::InvalidModulus)
        );
    }

    #[test]
    fn mul_matches_u128_arithmetic() {
        let n = 0xffff_ffff_ffff_ffc5u64; // the largest prime below 2^64
        let m = modulus(n);
        let (a, b) = (0xdead_beef_cafe_f00du64, 0x1234_5678_9abc_def0u64);
        let product = m.mul(
            &m.to_residue(&Uint::from_u64(a, 1)),
            &m.to_residue(&Uint::from_u64(b, 1)),
        );
        let expected = (u128::from(a) * u128::from(b) % u128::from(n)) as u64;
        assert_eq!(value(&m, &product), expected);
    }

    #[test]
    fn to_residue_reduces_a_wider_value() {
        let m = modulus(1_000_003);
        let wide = Uint::from_limbs(alloc::vec![5, 7, 11]);
        let expected =
            ((11u128 << 64 | 7) % 1_000_003 * ((1u128 << 64) % 1_000_003) + 5) % 1_000_003;
        assert_eq!(value(&m, &m.to_residue(&wide)), expected as u64);
    }

    #[test]
    fn pow_with_exponent_zero_is_one() {
        let m = modulus(97);
        let base = m.to_residue(&Uint::from_u64(5, 1));
        assert_eq!(value(&m, &m.pow(&base, &Uint::zero(2))), 1);
    }

    #[test]
    fn pow_with_exponent_one_is_the_base() {
        let m = modulus(97);
        let base = m.to_residue(&Uint::from_u64(5, 1));
        assert_eq!(value(&m, &m.pow(&base, &Uint::one(1))), 5);
    }

    #[test]
    fn pow_matches_pow_vartime() {
        let m = modulus(0xffff_ffff_ffff_ffc5);
        let base = m.to_residue(&Uint::from_u64(0x0123_4567_89ab_cdef, 1));
        let exp = Uint::from_limbs(alloc::vec![0xfedc_ba98_7654_3211, 0x55]);
        assert_eq!(
            m.pow(&base, &exp)
                .ct_eq(&m.pow_vartime(&base, &exp))
                .unwrap_u8(),
            1
        );
    }

    #[test]
    fn fermat_holds_for_a_prime_modulus() {
        let p = 0xffff_ffff_ffff_ffc5u64;
        let m = modulus(p);
        let base = m.to_residue(&Uint::from_u64(2, 1));
        assert_eq!(value(&m, &m.pow(&base, &Uint::from_u64(p - 1, 1))), 1);
    }

    #[test]
    fn sub_wraps_below_zero() {
        let m = modulus(97);
        let diff = m.sub(
            &m.to_residue(&Uint::from_u64(3, 1)),
            &m.to_residue(&Uint::from_u64(5, 1)),
        );
        assert_eq!(value(&m, &diff), 95);
    }

    #[test]
    fn invert_of_a_residue() {
        let m = modulus(97);
        let x = m.to_residue(&Uint::from_u64(5, 1));
        let inverse = Option::from(m.invert(&x)).unwrap_or_else(|| m.zero());
        assert_eq!(value(&m, &m.mul(&x, &inverse)), 1);
    }
}
