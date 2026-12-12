//! Montgomery arithmetic modulo an odd integer (Montgomery, "Modular
//! Multiplication Without Trial Division", 1985).
//!
//! For an `L`-limb modulus `n` and `R = 2^(64 L)`, every product is a
//! Montgomery product `a b / R mod n`, computed by the separated operand
//! scanning kernels of [`crate::kernel`] (Koç, Acar, and Kaliski, 1996),
//! with a dedicated square that computes each cross product once.
//!
//! [`Modulus::pow`] is the left-to-right `2^k`-ary method with a fixed
//! window (Menezes, van Oorschot, and Vanstone, Handbook of Applied
//! Cryptography, Algorithm 14.82): `k` squarings and one product per window,
//! each product by a table entry read with every entry scanned under a mask.
//! Modulo the widths [`crate::digits`] has a shape for, 1024-, 1536-,
//! 2048-, and 3072-bit moduli, every exponentiation runs in digits below
//! `2^64`, which take fewer instructions a product, and converts in and out
//! once.
//! The window widens with the exponent, as measured in
//! `docs/research/rsa-oracle.md`. [`Modulus::pow_vartime`] and
//! [`Modulus::pow_uint_vartime`] are left-to-right binary exponentiation
//! (Algorithm 14.79) from the top bit of a public exponent, which for
//! `e = 65537` is the shortest addition chain: 16 squarings and one product.
//! [`Modulus::pow2_vartime`] is the same over the base 2, doubling where
//! the others multiply.

use alloc::vec::Vec;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
use zeroize::Zeroizing;

use crate::digits::{self, Shape};
use crate::kernel::{mont_mul, mont_sqr};
use crate::limb;
use crate::{Error, Uint};

/// Window width of the exponentiation [`Modulus::pow_observed`] reports
/// from, which Miller-Rabin's exponent shift is built around.
const OBSERVED_WINDOW: usize = 4;

/// The widest window any exponentiation takes.
const MAX_WINDOW: usize = 6;

/// The window width for a secret exponent of `bits` bits modulo a modulus
/// of `words` words: the width that took the fewest instructions for RSA's
/// CRT exponents, 4 at 1024 bits and 5 at 1536 and 2048, trading the
/// products a wider window saves against the table it builds and scans, and
/// 5 for the 300- to 400-bit exponents of Diffie-Hellman modulo 4096 bits
/// and more, where a product costs more beside the table's scan. Six was
/// slower at every size.
fn window_for(bits: usize, words: usize) -> usize {
    if bits >= 1280 || (bits >= 300 && words >= 64) {
        5
    } else {
        4
    }
}

/// An odd modulus `n >= 3` with its Montgomery constants.
///
/// The width of `n` (its limb count) is public and sets the width of every
/// [`Residue`] made from it. Building the constants takes time that depends
/// on that width and on whether the top limb of `n` is zero only, so `n` may
/// be secret (an RSA prime). `n` and the constants live on the heap, so a
/// move copies pointers, and they are wiped on drop.
#[derive(Clone)]
pub struct Modulus {
    n: Uint,
    /// `R mod n` (the Montgomery form of 1), `R^2 mod n`, and `-n^-1 mod
    /// 2^64`, in that order: `2 L + 1` limbs. Then, for a width with a
    /// shape in digits, [`Digits`]'s values, in its fields' order.
    constants: Uint,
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
    /// [`Error::InvalidModulus`] when `n` is even or less than 3. The parity,
    /// that comparison, and whether the top limb is zero are the only facts
    /// about `n` the timing shows.
    pub fn new(n: &Uint) -> Result<Self, Error> {
        odd_and_at_least_three(n, || Self::with_constants(n))
    }

    /// The context for an odd `n >= 3`.
    fn with_constants(n: &Uint) -> Self {
        let len = n.nlimbs();
        let modulus = n.as_limbs();
        let shape = Shape::of(len);
        let in_digits = shape.map_or(0, |shape| 2 * shape.digits + 1);
        let mut constants = Uint::zero(2 * len + 1 + in_digits);
        let (words, in_digits) = constants.as_limbs_mut().split_at_mut(2 * len + 1);
        let (one, rest) = words.split_at_mut(len);
        let (r2, n0inv) = rest.split_at_mut(len);
        let inverse = limb::neg_inv64(modulus.first().copied().unwrap_or(1));
        if let Some(word) = n0inv.first_mut() {
            *word = inverse;
        }
        r_mod(one, modulus);
        // 2^k R mod n is the Montgomery form of 2^k. Six Montgomery
        // squarings raise it to 2^(64 k), whose Montgomery form is
        // 2^(64 (k - len)) R^2 mod n. With a shape in digits, k runs
        // `extra` words past `len`, so that R^2 mod n in 64-bit words and in
        // digits both come from the result by dividing by a power of two.
        let extra = shape.map_or(0, |shape| (2 * shape.excess()).div_ceil(64));
        copy(r2, one);
        let mut spare = limb::scratch(len);
        for _ in 0..len + extra {
            double_mod(r2, modulus, &mut spare);
        }
        let mut square = limb::scratch(len);
        let mut t = limb::scratch(2 * len);
        for _ in 0..6 {
            copy(&mut square, r2);
            mont_sqr(modulus, inverse, r2, &square, &mut t);
        }
        if let Some(shape) = shape {
            // R = 2^e R_w, so R^2 = 2^(2 e) R_w^2 = r2 / 2^(64 extra - 2 e).
            copy(&mut square, r2);
            div_pow2_mod(
                &mut square,
                modulus,
                inverse,
                64 * extra - 2 * shape.excess(),
            );
            digit_constants(shape, modulus, inverse, &square, in_digits);
            for _ in 0..extra {
                div_pow2_mod(r2, modulus, inverse, 64);
            }
        }
        Self {
            n: n.clone(),
            constants,
        }
    }

    /// The modulus in digits with its constants, when its width has a shape
    /// ([`crate::digits`]).
    fn digits(&self) -> Option<Digits<'_>> {
        let shape = Shape::of(self.nlimbs())?;
        let d = shape.digits;
        let rest = self.constants.as_limbs().get(2 * self.nlimbs() + 1..)?;
        let (n, rest) = rest.split_at_checked(d)?;
        let (n0inv, square) = rest.split_first()?;
        Some(Digits {
            shape,
            n,
            n0inv,
            square: square.get(..d)?,
            one_words: self.one_limbs(),
        })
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
            value: Uint::from_limbs(self.one_limbs()),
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
        let mut acc = Uint::zero(len);
        let mut previous = limb::scratch(len);
        let mut term = limb::scratch(len);
        let mut chunk = limb::scratch(len);
        let mut t = limb::scratch(2 * len);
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
            // chunks, each step a pair of Montgomery products with R^2. The
            // top chunk starts from acc = 0, so it needs one.
            if index + 1 == chunks {
                self.mont_mul(acc.as_limbs_mut(), &chunk, self.r2_limbs(), &mut t);
            } else {
                previous.copy_from_slice(acc.as_limbs());
                self.mont_mul(acc.as_limbs_mut(), &previous, self.r2_limbs(), &mut t);
                self.mont_mul(&mut term, &chunk, self.r2_limbs(), &mut t);
                self.add_into(acc.as_limbs_mut(), &term);
            }
        }
        Residue { value: acc }
    }

    /// Converts a residue out of Montgomery form: the integer in `[0, n)`.
    pub fn to_uint(&self, x: &Residue) -> Uint {
        let mut out = Uint::zero(self.nlimbs());
        let mut t = limb::scratch(2 * self.nlimbs());
        let unit = Uint::one(self.nlimbs());
        self.mont_mul(
            out.as_limbs_mut(),
            x.value.as_limbs(),
            unit.as_limbs(),
            &mut t,
        );
        out
    }

    /// `x mod n` for `x` of any width, at the modulus's width.
    pub fn reduce(&self, x: &Uint) -> Uint {
        self.to_uint(&self.to_residue(x))
    }

    /// `a b mod n`.
    pub fn mul(&self, a: &Residue, b: &Residue) -> Residue {
        let mut out = Uint::zero(self.nlimbs());
        let mut t = limb::scratch(2 * self.nlimbs());
        self.mont_mul(
            out.as_limbs_mut(),
            a.value.as_limbs(),
            b.value.as_limbs(),
            &mut t,
        );
        Residue { value: out }
    }

    /// `a^2 mod n`.
    pub fn square(&self, a: &Residue) -> Residue {
        let mut out = Uint::zero(self.nlimbs());
        let mut t = limb::scratch(2 * self.nlimbs());
        self.mont_sqr(out.as_limbs_mut(), a.value.as_limbs(), &mut t);
        Residue { value: out }
    }

    /// `a + b mod n`.
    pub fn add(&self, a: &Residue, b: &Residue) -> Residue {
        let mut out = a.value.clone();
        self.add_into(out.as_limbs_mut(), b.value.as_limbs());
        Residue { value: out }
    }

    /// `a - b mod n`.
    pub fn sub(&self, a: &Residue, b: &Residue) -> Residue {
        let mut out = a.value.clone();
        let borrow = limb::sub_assign(out.as_limbs_mut(), b.value.as_limbs());
        limb::cond_add_assign(out.as_limbs_mut(), self.n.as_limbs(), limb::choice(borrow));
        Residue { value: out }
    }

    /// `base^exp mod n` in constant time.
    ///
    /// The exponent is read over all of its limbs, a fixed window of four
    /// bits at a time up to 1279 limb bits and five from there, and every
    /// table lookup reads every entry and keeps one with a mask. The time
    /// depends on the widths of `n` and `exp` only, so a secret exponent's
    /// bit length does not show.
    pub fn pow(&self, base: &Residue, exp: &Uint) -> Residue {
        self.pow_bounded(base, exp, 64 * exp.nlimbs())
    }

    /// `base^exp mod n` in constant time, for an exponent below `2^bits`,
    /// as [`Modulus::pow`] computes it over the low `bits` bits of `exp`
    /// only: the bits above are not read. `bits` is public, such as the
    /// length a Diffie-Hellman private value was drawn below, and the time
    /// depends on it and on the width of `n` only.
    pub fn pow_bounded(&self, base: &Residue, exp: &Uint, bits: usize) -> Residue {
        let bits = bits.min(64 * exp.nlimbs());
        let window = window_for(bits, self.nlimbs());
        self.pow_window(base, exp.as_limbs(), bits, window)
    }

    /// [`Modulus::pow_bounded`] with windows of `window` bits, at most 6.
    fn pow_window(&self, base: &Residue, exp: &[u64], bits: usize, window: usize) -> Residue {
        let value = match self.digits() {
            Some(digits) => {
                let base = digits.enter(base.value.as_limbs());
                let unit = digits.with_one();
                unit.digits
                    .leave(&power_windowed(&unit, &base, exp, bits, window, |_, _| {}))
            }
            None => Uint::from_limbs(&power_windowed(
                self,
                base.value.as_limbs(),
                exp,
                bits,
                window,
                |_, _| {},
            )),
        };
        Residue { value }
    }

    /// `base^exp mod n` by square-and-multiply over the bits of a public
    /// exponent, from its top bit. The time depends on `exp`'s value.
    pub fn pow_vartime(&self, base: &Residue, exp: &Uint) -> Residue {
        let exp = exp.as_limbs();
        if bits_vartime(exp) == 0 {
            return self.one();
        }
        let value = match self.digits() {
            Some(digits) => digits.leave(&power_vartime(
                &digits,
                &digits.enter(base.value.as_limbs()),
                exp,
            )),
            None => Uint::from_limbs(&power_vartime(self, base.value.as_limbs(), exp)),
        };
        Residue { value }
    }

    /// `2^exp mod n` for a public exponent, by square-and-multiply from its
    /// top bit, where multiplying by 2 is a modular doubling, an addition,
    /// so that a Fermat test to base 2 costs its squarings and no products.
    /// The time depends on `exp`'s value.
    pub fn pow2_vartime(&self, exp: &Uint) -> Residue {
        let len = self.nlimbs();
        let exp = exp.as_limbs();
        let mut acc = Uint::from_limbs(self.one_limbs());
        let Some(top) = bits_vartime(exp).checked_sub(1) else {
            return Residue { value: acc };
        };
        let mut previous = limb::widened(self.one_limbs(), len);
        self.add_into(acc.as_limbs_mut(), &previous);
        let mut t = limb::scratch(2 * len);
        for index in (0..top).rev() {
            previous.copy_from_slice(acc.as_limbs());
            self.mont_sqr(acc.as_limbs_mut(), &previous, &mut t);
            if bit_vartime(exp, index) {
                previous.copy_from_slice(acc.as_limbs());
                self.add_into(acc.as_limbs_mut(), &previous);
            }
        }
        Residue { value: acc }
    }

    /// `x^exp mod n` as an integer, for an `x` of any width and a public
    /// exponent, by square-and-multiply from the exponent's top bit.
    ///
    /// When the exponent is odd, its last product takes `x` itself rather
    /// than its residue, which leaves Montgomery form in the same step:
    /// `x^(exp - 1) R` times `x`, over `R`, is `x^exp`. The time depends on
    /// `exp`'s value and on the widths of `x` and `n`.
    pub fn pow_uint_vartime(&self, x: &Uint, exp: &Uint) -> Uint {
        let len = self.nlimbs();
        let limbs = exp.as_limbs();
        let bits = bits_vartime(limbs);
        if bits < 2 || !bit_vartime(limbs, 0) {
            return self.to_uint(&self.pow_vartime(&self.to_residue(x), exp));
        }
        // x itself at the modulus's width, reduced only when it is wider.
        let plain = match x.resize(len) {
            Ok(plain) => plain,
            Err(_) => self.reduce(x),
        };
        match self.digits() {
            Some(digits) => {
                let plain = digits.digits_of(plain.as_limbs());
                let base = digits.product(&plain, digits.square);
                let acc = chain_but_last(&digits, &base, limbs, bits);
                digits.leave_plain(&plain, &acc)
            }
            None => {
                let base = self.to_residue(&plain);
                let acc = chain_but_last(self, base.value.as_limbs(), limbs, bits);
                let mut out = Uint::zero(len);
                let mut t = limb::scratch(2 * len);
                self.mont_mul(out.as_limbs_mut(), plain.as_limbs(), &acc, &mut t);
                out
            }
        }
    }

    /// `x^-1 mod n` in constant time, when `x` and `n` are coprime.
    pub fn invert(&self, x: &Residue) -> CtOption<Residue> {
        let (inverse, is_some) = self.invert_parts(x);
        CtOption::new(inverse, is_some)
    }

    /// [`Modulus::invert`]'s value and outcome apart: `x^-1 mod n`, and
    /// whether it exists, for a caller that combines several outcomes
    /// before it acts on one. The residue is meaningless when there is
    /// none. The time depends on the width of `n` only.
    pub fn invert_parts(&self, x: &Residue) -> (Residue, Choice) {
        // x holds x R. Its inverse modulo n is x^-1 R^-1; two Montgomery
        // products with R^2 turn that into x^-1 R. When there is none, the
        // same work runs on a meaningless value.
        let len = self.nlimbs();
        let mut inverse = Uint::zero(len);
        let is_some = x.value.inv_mod_odd(&self.n, &mut inverse);
        let mut once = limb::scratch(len);
        let mut out = Uint::zero(len);
        let mut t = limb::scratch(2 * len);
        self.mont_mul(&mut once, inverse.as_limbs(), self.r2_limbs(), &mut t);
        self.mont_mul(out.as_limbs_mut(), &once, self.r2_limbs(), &mut t);
        (Residue { value: out }, is_some)
    }

    /// The residue `-1`, that is `n - 1` in Montgomery form.
    pub(crate) fn minus_one(&self) -> Residue {
        self.sub(&self.zero(), &self.one())
    }

    /// Fixed-window exponentiation, four bits a window, that reports what
    /// it reaches.
    ///
    /// After each of the first three squarings of a window, and after each
    /// window's multiplication, `observe(t, is_one, is_minus_one)` receives
    /// whether the accumulator is 1 and whether it is -1, with `t` the
    /// number of exponent bits below the ones consumed so far. Where the
    /// window being squared holds only zero bits, the accumulator then
    /// equals `base^(exp >> t)`; `prime` relies on this for Miller-Rabin.
    pub(crate) fn pow_observed(
        &self,
        base: &Residue,
        exp: &[u64],
        mut observe: impl FnMut(usize, Choice, Choice),
    ) -> Residue {
        let bits = 64 * exp.len();
        let value = match self.digits() {
            Some(digits) => {
                let base = digits.enter(base.value.as_limbs());
                let unit = digits.with_one();
                let (n, digit_bits, d) = (
                    unit.digits.n,
                    unit.digits.shape.bits,
                    unit.digits.shape.digits,
                );
                // 1 and -1 in digits below n; below 2 n each has one other
                // form, itself plus n.
                let mut one = limb::widened(&unit.one, d);
                let mut spare = limb::scratch(d);
                digits::reduce_once(&mut one, n, digit_bits, &mut spare);
                let (mut minus_one, mut one_n, mut minus_one_n) =
                    (limb::scratch(d), limb::scratch(d), limb::scratch(d));
                digits::sub(&mut minus_one, n, &one, digit_bits);
                digits::add(&mut one_n, &one, n, digit_bits);
                digits::add(&mut minus_one_n, &minus_one, n, digit_bits);
                let acc = power_windowed(&unit, &base, exp, bits, OBSERVED_WINDOW, |t, acc| {
                    observe(
                        t,
                        digits::congruent(acc, &one, &one_n),
                        digits::congruent(acc, &minus_one, &minus_one_n),
                    );
                });
                unit.digits.leave(&acc)
            }
            None => {
                let minus_one = self.minus_one();
                let (one, minus_one) = (self.one_limbs(), minus_one.value.as_limbs());
                Uint::from_limbs(&power_windowed(
                    self,
                    base.value.as_limbs(),
                    exp,
                    bits,
                    OBSERVED_WINDOW,
                    |t, acc| observe(t, limb::eq(acc, one), limb::eq(acc, minus_one)),
                ))
            }
        };
        Residue { value }
    }

    /// `R mod n`.
    fn one_limbs(&self) -> &[u64] {
        &self.constants.as_limbs()[..self.nlimbs()]
    }

    /// `R^2 mod n`.
    fn r2_limbs(&self) -> &[u64] {
        &self.constants.as_limbs()[self.nlimbs()..2 * self.nlimbs()]
    }

    /// `-n^-1 mod 2^64`.
    fn n0inv(&self) -> u64 {
        self.constants.as_limbs()[2 * self.nlimbs()]
    }

    /// `out = a b / R mod n`; see [`mont_mul`].
    fn mont_mul(&self, out: &mut [u64], a: &[u64], b: &[u64], t: &mut [u64]) {
        mont_mul(self.n.as_limbs(), self.n0inv(), out, a, b, t);
    }

    /// `out = a^2 / R mod n`; see [`mont_sqr`].
    fn mont_sqr(&self, out: &mut [u64], a: &[u64], t: &mut [u64]) {
        mont_sqr(self.n.as_limbs(), self.n0inv(), out, a, t);
    }

    /// `acc = acc + b mod n` for `acc, b < n`.
    fn add_into(&self, acc: &mut [u64], b: &[u64]) {
        let carry = limb::add_assign(acc, b);
        let borrow = limb::borrow(acc, self.n.as_limbs());
        limb::cond_sub_assign(
            acc,
            self.n.as_limbs(),
            limb::choice(carry) | !limb::choice(borrow),
        );
    }
}

impl core::fmt::Debug for Modulus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Modulus")
            .field("nlimbs", &self.nlimbs())
            .finish_non_exhaustive()
    }
}

/// The products of a Montgomery representation: the modulus's 64-bit words,
/// or its digits ([`Digits`]).
trait Products {
    /// The length of a value.
    fn len(&self) -> usize;

    /// `out = a b`, with `t` scratch of twice the length.
    fn mul(&self, out: &mut [u64], a: &[u64], b: &[u64], t: &mut [u64]);

    /// `out = a^2`, with `t` scratch of twice the length.
    fn sqr(&self, out: &mut [u64], a: &[u64], t: &mut [u64]);
}

/// A representation a windowed exponentiation runs in, which starts from 1.
trait Domain: Products {
    /// The value 1.
    fn one(&self) -> &[u64];
}

impl Domain for Modulus {
    fn one(&self) -> &[u64] {
        self.one_limbs()
    }
}

impl Products for Modulus {
    fn len(&self) -> usize {
        self.nlimbs()
    }

    fn mul(&self, out: &mut [u64], a: &[u64], b: &[u64], t: &mut [u64]) {
        self.mont_mul(out, a, b, t);
    }

    fn sqr(&self, out: &mut [u64], a: &[u64], t: &mut [u64]) {
        self.mont_sqr(out, a, t);
    }
}

/// A modulus in digits ([`crate::digits`]), with `R = 2^(B D)` and `R_w =
/// 2^(64 W)` the 64-bit words' `R`: values are held below `2 n`, as `x R mod
/// n` plus 0 or `n`. Only `R^2 mod n` is kept with the modulus, which a
/// public exponentiation from an integer needs alone; the others take a
/// product each, at the start of an exponentiation that needs them.
struct Digits<'a> {
    shape: Shape,
    /// `n`.
    n: &'a [u64],
    /// `-n^-1 mod 2^B`, by reference: `scripts/ct-taint.py` counts a stack
    /// slot that holds a secret value as secret throughout, `n`'s length
    /// with it.
    n0inv: &'a u64,
    /// `R^2 mod n`: the product with an integer `x` is `x R`.
    square: &'a [u64],
    /// `R_w mod n` in 64-bit words: the product with `x R` is `x R_w`.
    one_words: &'a [u64],
}

impl Products for Digits<'_> {
    fn len(&self) -> usize {
        self.shape.digits
    }

    fn mul(&self, out: &mut [u64], a: &[u64], b: &[u64], _: &mut [u64]) {
        digits::mont_mul(self.n, *self.n0inv, out, a, b);
    }

    fn sqr(&self, out: &mut [u64], a: &[u64], _: &mut [u64]) {
        digits::mont_sqr(self.n, *self.n0inv, out, a);
    }
}

/// [`Digits`] with its value 1, `R mod n`, for the exponentiations that
/// start from it.
struct Unit<'a> {
    digits: Digits<'a>,
    one: Zeroizing<Vec<u64>>,
}

impl Products for Unit<'_> {
    fn len(&self) -> usize {
        self.digits.len()
    }

    fn mul(&self, out: &mut [u64], a: &[u64], b: &[u64], t: &mut [u64]) {
        self.digits.mul(out, a, b, t);
    }

    fn sqr(&self, out: &mut [u64], a: &[u64], t: &mut [u64]) {
        self.digits.sqr(out, a, t);
    }
}

impl Domain for Unit<'_> {
    fn one(&self) -> &[u64] {
        &self.one
    }
}

impl<'a> Digits<'a> {
    /// `words` in digits.
    fn digits_of(&self, words: &[u64]) -> Zeroizing<Vec<u64>> {
        let mut out = limb::scratch(self.shape.digits);
        digits::from_words(&mut out, words, self.shape.bits);
        out
    }

    /// `a b / R mod n`, below `2 n`, for `a < R` and `b < 2 n`.
    fn product(&self, a: &[u64], b: &[u64]) -> Zeroizing<Vec<u64>> {
        let mut out = limb::scratch(self.shape.digits);
        digits::mont_mul(self.n, *self.n0inv, &mut out, a, b);
        out
    }

    /// `x R mod n`, below `2 n`, for an integer `x` of 64-bit words below
    /// `R_w`.
    fn montgomery(&self, x: &[u64]) -> Zeroizing<Vec<u64>> {
        self.product(&self.digits_of(x), self.square)
    }

    /// These digits with their value 1, `R mod n`.
    fn with_one(self) -> Unit<'a> {
        let one = self.montgomery(&[1]);
        Unit { digits: self, one }
    }

    /// The residue `x R_w` of 64-bit words, below `n`, in digits: `x R`,
    /// as its product with `R^2 / R_w = 2^d R`.
    fn enter(&self, residue: &[u64]) -> Zeroizing<Vec<u64>> {
        let factor = self.montgomery(&[1u64 << self.shape.excess()]);
        self.product(&self.digits_of(residue), &factor)
    }

    /// `x R`, below `2 n`, as the residue `x R_w mod n` in 64-bit words.
    fn leave(&self, x: &[u64]) -> Uint {
        self.to_uint(&self.product(x, &self.digits_of(self.one_words)))
    }

    /// `x y / R mod n` as an integer, for an integer `x` in digits below
    /// `R_w` and `y` below `2 n`: with `y = z R`, the integer `x z mod n`.
    fn leave_plain(&self, x: &[u64], y: &[u64]) -> Uint {
        self.to_uint(&self.product(x, y))
    }

    /// `x mod n` in `W` 64-bit words, for `x` below `2 n` in digits.
    fn to_uint(&self, x: &[u64]) -> Uint {
        let mut reduced = limb::widened(x, self.shape.digits);
        let mut spare = limb::scratch(self.shape.digits);
        digits::reduce_once(&mut reduced, self.n, self.shape.bits, &mut spare);
        let mut out = Uint::zero(self.shape.words);
        digits::to_words(out.as_limbs_mut(), &reduced, self.shape.bits);
        out
    }
}

/// [`Digits`]'s values for the modulus `n` of 64-bit words in `shape`, into
/// `out` in its fields' order: `n`, `-n^-1 mod 2^B` from `inverse = -n^-1
/// mod 2^64`, and `R^2 mod n` from `square`, its 64-bit words.
fn digit_constants(shape: Shape, n: &[u64], inverse: u64, square: &[u64], out: &mut [u64]) {
    let (d, bits) = (shape.digits, shape.bits);
    let (n_digits, rest) = out.split_at_mut(d);
    let (n0inv, square_digits) = rest.split_at_mut(1);
    digits::from_words(n_digits, n, bits);
    if let Some(word) = n0inv.first_mut() {
        *word = inverse & shape.mask();
    }
    digits::from_words(square_digits, square, bits);
}

/// `x = x / 2^shift mod n` for `x < n` and `shift` from 0 to 64, with
/// `inverse = -n^-1 mod 2^64`: one step of Montgomery's reduction over
/// `shift` bits, which adds the multiple of `n` below `2^shift n` that
/// clears the low `shift` bits, shifts them out, and subtracts `n` once
/// when the quotient, below `2 n`, reaches it. At 2048 bits it takes the
/// instructions of three doublings (2.1k), whatever `shift` is.
fn div_pow2_mod(x: &mut [u64], n: &[u64], inverse: u64, shift: usize) {
    let unused = u32::try_from(shift)
        .ok()
        .and_then(|shift| 64u32.checked_sub(shift));
    let Some(mask) = unused.and_then(|unused| u64::MAX.checked_shr(unused)) else {
        return;
    };
    let len = n.len();
    let m = x.first().copied().unwrap_or(0).wrapping_mul(inverse) & mask;
    let mut sum = limb::scratch(len + 1);
    let mut carry = 0;
    for ((s, &a), &b) in sum.iter_mut().zip(x.iter()).zip(n) {
        (*s, carry) = limb::mac(a, m, b, carry);
    }
    if let Some(top) = sum.last_mut() {
        *top = carry;
    }
    let mut quotient = limb::scratch(len + 1);
    limb::shr_public(&mut quotient, &sum, shift);
    let wide = limb::widened(n, len + 1);
    let borrow = limb::borrow(&quotient, &wide);
    limb::cond_sub_assign(&mut quotient, &wide, !limb::choice(borrow));
    copy(x, &quotient);
}

/// Fixed-window exponentiation of `base`, in `domain`'s representation,
/// over the low `bits` bits of `exp`, with windows of `window` bits, at
/// most 6, reporting as [`Modulus::pow_observed`] describes:
/// `observe(t, acc)`.
fn power_windowed<D: Domain>(
    domain: &D,
    base: &[u64],
    exp: &[u64],
    bits: usize,
    window: usize,
    mut observe: impl FnMut(usize, &[u64]),
) -> Zeroizing<Vec<u64>> {
    let len = domain.len();
    let mut t = limb::scratch(2 * len);
    // Entry k holds base^k: entry 2k is the square of entry k, and entry
    // 2k + 1 is entry 2k times the base.
    let mut table = limb::scratch(len << window);
    for index in 0..1usize << window {
        let (done, rest) = table.split_at_mut(index * len);
        let Some(entry) = rest.get_mut(..len) else {
            break;
        };
        match index {
            0 => copy(entry, domain.one()),
            1 => copy(entry, base),
            _ if index % 2 == 0 => {
                if let Some(half) = done.chunks_exact(len).nth(index / 2) {
                    domain.sqr(entry, half, &mut t);
                }
            }
            _ => {
                if let Some(previous) = done.chunks_exact(len).last() {
                    domain.mul(entry, previous, base, &mut t);
                }
            }
        }
    }

    // Each product goes from `acc` into `next`, and the two swap.
    let mut acc = limb::widened(domain.one(), len);
    let mut next = limb::scratch(len);
    let mut factor = limb::scratch(len);
    let windows = bits.div_ceil(window);
    for index in (0..windows).rev() {
        let bit = window * index;
        let top = index + 1 == windows;
        if !top {
            for step in 1..=window {
                domain.sqr(&mut next, &acc, &mut t);
                core::mem::swap(&mut acc, &mut next);
                if step < window {
                    observe(bit + window - step, &acc);
                }
            }
        }
        if top {
            // The accumulator would be 1 here, so the product is the
            // entry. The top window may be narrower: it stops at `bits`.
            select(&mut acc, &table, digit(exp, bit, window.min(bits - bit)));
        } else {
            select(&mut factor, &table, digit(exp, bit, window));
            domain.mul(&mut next, &acc, &factor, &mut t);
            core::mem::swap(&mut acc, &mut next);
        }
        observe(bit, &acc);
    }
    acc
}

/// `base^exp` in `domain`'s representation by square-and-multiply over
/// the bits of a public exponent, from its top bit, for an exponent that is
/// not 0.
fn power_vartime<P: Products>(domain: &P, base: &[u64], exp: &[u64]) -> Zeroizing<Vec<u64>> {
    let len = domain.len();
    let top = bits_vartime(exp).saturating_sub(1);
    let mut acc = limb::widened(base, len);
    let mut next = limb::scratch(len);
    let mut t = limb::scratch(2 * len);
    for index in (0..top).rev() {
        domain.sqr(&mut next, &acc, &mut t);
        core::mem::swap(&mut acc, &mut next);
        if bit_vartime(exp, index) {
            domain.mul(&mut next, &acc, base, &mut t);
            core::mem::swap(&mut acc, &mut next);
        }
    }
    acc
}

/// `base^(exp - 1)` for an odd public exponent of `bits` bits, at least 2,
/// in `domain`'s representation: square-and-multiply over every bit but
/// bit 0, then the last squaring, so that the caller's last product, by
/// the base itself, finishes the power.
fn chain_but_last<P: Products>(
    domain: &P,
    base: &[u64],
    exp: &[u64],
    bits: usize,
) -> Zeroizing<Vec<u64>> {
    let len = domain.len();
    let mut acc = limb::widened(base, len);
    let mut next = limb::scratch(len);
    let mut t = limb::scratch(2 * len);
    for index in (1..bits - 1).rev() {
        domain.sqr(&mut next, &acc, &mut t);
        core::mem::swap(&mut acc, &mut next);
        if bit_vartime(exp, index) {
            domain.mul(&mut next, &acc, base, &mut t);
            core::mem::swap(&mut acc, &mut next);
        }
    }
    domain.sqr(&mut next, &acc, &mut t);
    next
}

/// `build()` when `n` is odd and at least 3, else
/// [`Error::InvalidModulus`]: the one branch [`Modulus::new`] takes on the
/// value of `n`.
fn odd_and_at_least_three<T>(n: &Uint, build: impl FnOnce() -> T) -> Result<T, Error> {
    let three = Uint::from_u64(3, 1);
    if !bool::from(n.is_odd()) || bool::from(subtle::ConstantTimeLess::ct_lt(n, &three)) {
        return Err(Error::InvalidModulus);
    }
    Ok(build())
}

/// The number of significant bits of a public exponent.
fn bits_vartime(exp: &[u64]) -> usize {
    let mut bits = 0;
    for (index, &word) in exp.iter().enumerate() {
        if word != 0 {
            bits = 64 * index + 64 - word.leading_zeros() as usize;
        }
    }
    bits
}

/// Bit `index` of a public exponent.
fn bit_vartime(exp: &[u64], index: usize) -> bool {
    match exp.get(index / 64) {
        Some(word) => (word >> (index % 64)) & 1 == 1,
        None => false,
    }
}

/// The `window` bits of `exp` from bit `bit` up, zero past its top. The
/// position is public; the bits are read with shifts, never an index that
/// depends on them.
fn digit(exp: &[u64], bit: usize, window: usize) -> u64 {
    let word = |index: usize| exp.get(index).copied().unwrap_or(0);
    let (index, shift) = (bit / 64, bit % 64);
    let low = word(index) >> shift;
    let high = if shift + window > 64 {
        word(index + 1) << (64 - shift)
    } else {
        0
    };
    (low | high) & ((1 << window) - 1)
}

/// `out = table entry `digit``, where the table holds entries of
/// `out.len()` limbs: every entry is read, and each is kept or dropped by
/// a mask that is all ones for the entry `digit` names and zero for every
/// other. The digits of RSA's primes with the table sizes of their windows
/// (4 bits, and 5 from 1280 exponent bits, which only 26 and 34 digits
/// reach) get their own copies, in which the table is an array of arrays
/// that the compiler reads a vector at a time.
fn select(out: &mut [u64], table: &[u64], digit: u64) {
    let fixed = select_fixed::<17, 16>(out, table, digit)
        || select_fixed::<26, 16>(out, table, digit)
        || select_fixed::<26, 32>(out, table, digit)
        || select_fixed::<34, 16>(out, table, digit)
        || select_fixed::<34, 32>(out, table, digit)
        || select_fixed::<51, 16>(out, table, digit);
    if !fixed {
        out.fill(0);
        for (index, entry) in (0u64..).zip(table.chunks_exact(out.len().max(1))) {
            let mask = u64::conditional_select(&0, &u64::MAX, index.ct_eq(&digit));
            for (o, &e) in out.iter_mut().zip(entry) {
                *o |= e & mask;
            }
        }
    }
}

/// [`select`] from a table of `E` entries of `N` limbs; false when the
/// table is another size.
fn select_fixed<const N: usize, const E: usize>(
    out: &mut [u64],
    table: &[u64],
    digit: u64,
) -> bool {
    let (Ok(out), Ok(entries)) = (
        <&mut [u64; N]>::try_from(out),
        <&[[u64; N]; E]>::try_from(table.as_chunks::<N>().0),
    ) else {
        return false;
    };
    #[cfg(test)]
    tables::record(N, E);
    let masks = entry_masks::<E>(digit);
    out.fill(0);
    for (entry, &mask) in entries.iter().zip(&masks) {
        for (o, &e) in out.iter_mut().zip(entry) {
            *o |= e & mask;
        }
    }
    true
}

/// The mask of each of `E` table entries, all ones for entry `digit` and
/// zero for the others. `subtle` makes one mask from each bit of the
/// digit, and an entry's mask is the AND, over the bits of its index, of
/// that bit's mask where the index's bit is 1 and its complement where it
/// is 0. The index is public, so its bits may make masks by arithmetic.
fn entry_masks<const E: usize>(digit: u64) -> [u64; E] {
    let mut ones = [0u64; MAX_WINDOW];
    for (bit, mask) in (0..).zip(ones.iter_mut()) {
        *mask = u64::conditional_select(&0, &u64::MAX, limb::choice(digit >> bit));
    }
    let mut masks = [0u64; E];
    for (index, mask) in (0u64..).zip(masks.iter_mut()) {
        *mask = (0..).zip(ones).fold(u64::MAX, |mask, (bit, one)| {
            mask & (one ^ ((index >> bit) & 1).wrapping_sub(1))
        });
    }
    masks
}

/// `out = R mod n`, with `out` of `n`'s width.
///
/// When the top limb of `n` is not zero, `R < 2^64 n`, so 64 steps of
/// binary long division find the remainder: subtract `2^i n`, for `i` from
/// 63 down to 0, wherever it fits. Otherwise `R` is reached from 1 by
/// `64 L` doublings modulo `n`. Either way the steps depend on the width
/// and on whether the top limb is zero only.
fn r_mod(out: &mut [u64], n: &[u64]) {
    let r = limb::by_top_word(n, || r_mod_by_division(n), || r_mod_by_doubling(n));
    copy(out, &r);
}

/// `R mod n` by 64 steps of binary long division, for `n` whose top limb
/// is not zero.
fn r_mod_by_division(n: &[u64]) -> Zeroizing<Vec<u64>> {
    let len = n.len();
    let mut x = limb::scratch(len + 1);
    if let Some(top) = x.last_mut() {
        *top = 1;
    }
    let wide = limb::widened(n, len + 1);
    let mut shifted = limb::scratch(len + 1);
    limb::shl_public(&mut shifted, &wide, 63);
    let mut diff = limb::scratch(len + 1);
    for _ in 0..64 {
        let mut borrow = 0;
        for ((d, &a), &b) in diff.iter_mut().zip(x.iter()).zip(shifted.iter()) {
            (*d, borrow) = limb::sbb(a, b, borrow);
        }
        limb::cond_assign(&mut x, &diff, !limb::choice(borrow));
        limb::shr1(&mut shifted);
    }
    x
}

/// `R mod n` by `64 L` doublings of 1 modulo `n`, for any `n`.
fn r_mod_by_doubling(n: &[u64]) -> Zeroizing<Vec<u64>> {
    let mut x = limb::scratch(n.len());
    if let Some(low) = x.first_mut() {
        *low = 1;
    }
    let mut spare = limb::scratch(n.len());
    for _ in 0..64 * n.len() {
        double_mod(&mut x, n, &mut spare);
    }
    x
}

/// Copies the common prefix of `src` into `dst`.
fn copy(dst: &mut [u64], src: &[u64]) {
    for (d, &s) in dst.iter_mut().zip(src) {
        *d = s;
    }
}

/// `x = 2 x mod n` for `x < n`, in place, with `spare` scratch of `n`'s
/// width: one pass doubles `x` and subtracts `n` from the double into
/// `spare`, and the difference is kept unless it borrowed past the bit the
/// doubling shifted out.
fn double_mod(x: &mut [u64], n: &[u64], spare: &mut [u64]) {
    let (mut shifted_out, mut borrow) = (0, 0);
    for ((word, s), &m) in x.iter_mut().zip(spare.iter_mut()).zip(n) {
        let doubled = (*word << 1) | shifted_out;
        shifted_out = *word >> 63;
        *word = doubled;
        (*s, borrow) = limb::sbb(doubled, m, borrow);
    }
    limb::cond_assign(x, spare, limb::choice(shifted_out) | !limb::choice(borrow));
}

/// The fixed-size table reads each thread makes, counted in this crate's
/// unit tests only, so that they hold the speed choice no output shows:
/// which copy of [`select`] a width and window reach.
#[cfg(test)]
mod tables {
    use core::cell::Cell;

    std::thread_local! {
        static LAST: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
    }

    pub(super) fn record(limbs: usize, entries: usize) {
        LAST.with(|last| last.set(Some((limbs, entries))));
    }

    /// The limbs and entries of the last fixed-size copy `work` reached on
    /// this thread, or `None` when it reached none.
    pub(super) fn of(work: impl FnOnce()) -> Option<(usize, usize)> {
        LAST.with(|last| last.set(None));
        work();
        LAST.with(Cell::get)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::tally::{self, Kernel, Tally};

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
        let wide = Uint::from_limbs(&[5, 7, 11]);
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
        let exp = Uint::from_limbs(&[0xfedc_ba98_7654_3211, 0x55]);
        assert_eq!(
            m.pow(&base, &exp)
                .ct_eq(&m.pow_vartime(&base, &exp))
                .unwrap_u8(),
            1
        );
    }

    /// Powers of 2 by doubling agree with square-and-multiply, for small
    /// and wide moduli and for exponents 0, 1, and with every bit set.
    #[test]
    fn pow2_matches_pow_vartime() {
        let wide = Uint::from_limbs(&[
            0x1234_5678_9abc_def1,
            0xffff_ffff_ffff_ffff,
            0,
            0x8000_0000_0000_0001,
        ]);
        for n in [Uint::from_u64(3, 1), Uint::from_u64(97, 1), wide] {
            let m = Modulus::new(&n).expect("odd");
            let two = m.to_residue(&Uint::from_u64(2, 1));
            for exp in [
                Uint::zero(1),
                Uint::one(1),
                Uint::from_u64(96, 1),
                Uint::from_limbs(&[u64::MAX, u64::MAX, 0x55]),
                n.clone(),
            ] {
                assert_eq!(
                    m.pow2_vartime(&exp)
                        .ct_eq(&m.pow_vartime(&two, &exp))
                        .unwrap_u8(),
                    1
                );
            }
        }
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

    /// `n` and the constants stay behind two pointers, so a move copies no
    /// secret.
    #[test]
    fn moving_a_modulus_copies_pointers_not_constants() {
        assert_eq!(size_of::<Uint>(), size_of::<alloc::boxed::Box<[u64]>>());
        assert_eq!(size_of::<Modulus>(), 2 * size_of::<Uint>());
    }

    #[test]
    fn invert_of_a_residue() {
        let m = modulus(97);
        let x = m.to_residue(&Uint::from_u64(5, 1));
        let inverse = Option::from(m.invert(&x)).unwrap_or_else(|| m.zero());
        assert_eq!(value(&m, &m.mul(&x, &inverse)), 1);
    }

    #[test]
    fn invert_parts_says_whether_there_is_an_inverse() {
        let m = modulus(15);
        let (inverse, ok) = m.invert_parts(&m.to_residue(&Uint::from_u64(7, 1)));
        assert!(bool::from(ok));
        assert_eq!(value(&m, &inverse), 13);
        let (_, ok) = m.invert_parts(&m.to_residue(&Uint::from_u64(5, 1)));
        assert!(!bool::from(ok));
    }

    /// A deterministic test generator (xorshift64).
    struct Xorshift(u64);

    impl Xorshift {
        fn word(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn uint(&mut self, len: usize) -> Uint {
            let limbs: alloc::vec::Vec<u64> = (0..len).map(|_| self.word()).collect();
            Uint::from_limbs(&limbs)
        }
    }

    /// Odd moduli of `len` limbs: random with the top bit set, all ones, a
    /// top limb of 1 (the smallest the fast `R mod n` takes), and a top
    /// limb of 0 (the doubling path).
    fn moduli(rng: &mut Xorshift, len: usize) -> alloc::vec::Vec<Uint> {
        let mut out = alloc::vec::Vec::new();
        for kind in 0..4 {
            let mut limbs: alloc::vec::Vec<u64> = (0..len).map(|_| rng.word()).collect();
            let top = len - 1;
            match kind {
                0 => limbs[top] |= 1 << 63,
                1 => limbs.fill(u64::MAX),
                2 => limbs[top] = 1,
                _ => limbs[top] = 0,
            }
            limbs[0] |= 1;
            if len == 1 && limbs[0] < 3 {
                limbs[0] = 3;
            }
            out.push(Uint::from_limbs(&limbs));
        }
        out
    }

    /// `R mod n` and `R^2 mod n` by doubling 1 modulo `n`, 64 L and then
    /// 128 L times: the constants as 14fe3e8 built them.
    fn reference_constants(n: &Uint) -> (alloc::vec::Vec<u64>, alloc::vec::Vec<u64>) {
        let len = n.nlimbs();
        let double = |x: &mut [u64]| {
            let carry = limb::shl1(x);
            let borrow = limb::borrow(x, n.as_limbs());
            if carry == 1 || borrow == 0 {
                limb::sub_assign(x, n.as_limbs());
            }
        };
        let mut x = alloc::vec![0u64; len];
        x[0] = 1;
        for _ in 0..64 * len {
            double(&mut x);
        }
        let r = x.clone();
        for _ in 0..64 * len {
            double(&mut x);
        }
        (r, x)
    }

    #[test]
    fn constants_match_doubling_at_every_width_to_64() {
        let mut rng = Xorshift(0x00c0_ffee_0000_0001);
        for len in 1..=64 {
            for n in moduli(&mut rng, len) {
                let m = Modulus::new(&n).unwrap_or_else(|err| panic!("{err}"));
                let (r, r2) = reference_constants(&n);
                assert_eq!(m.one_limbs(), r.as_slice(), "R mod n, {len} limbs");
                assert_eq!(m.r2_limbs(), r2.as_slice(), "R^2 mod n, {len} limbs");
            }
        }
    }

    /// `base^exp` by square-and-multiply from 1 over every bit: the
    /// exponentiation of 14fe3e8's `pow_vartime`.
    fn reference_pow(m: &Modulus, base: &Residue, exp: &Uint) -> Residue {
        let mut acc = m.one();
        for index in (0..64 * exp.nlimbs()).rev() {
            acc = m.mul(&acc, &acc);
            if bool::from(exp.bit(index)) {
                acc = m.mul(&acc, base);
            }
        }
        acc
    }

    /// Checks every exponentiation against [`reference_pow`] for `base`
    /// and `exp` modulo `m`.
    fn check_powers(m: &Modulus, base: &Residue, exp: &Uint) {
        let len = m.nlimbs();
        let expected = reference_pow(m, base, exp);
        for window in 4..=6 {
            let bits = 64 * exp.nlimbs();
            let got = m.pow_window(base, exp.as_limbs(), bits, window);
            assert_eq!(got.value, expected.value, "window {window}, {len} limbs");
        }
        assert_eq!(m.pow(base, exp).value, expected.value, "pow, {len} limbs");
        assert_eq!(
            m.pow_vartime(base, exp).value,
            expected.value,
            "pow_vartime, {len} limbs"
        );
        assert_eq!(
            m.pow_uint_vartime(&m.to_uint(base), exp),
            m.to_uint(&expected),
            "pow_uint_vartime, {len} limbs"
        );
    }

    #[test]
    fn every_power_matches_square_and_multiply_at_every_width_to_64() {
        let mut rng = Xorshift(0x0bad_cafe_f00d_0001);
        for len in 1..=64 {
            for n in moduli(&mut rng, len) {
                let m = Modulus::new(&n).unwrap_or_else(|err| panic!("{err}"));
                let base = m.to_residue(&rng.uint(len));
                check_powers(&m, &base, &Uint::from_u64(rng.word(), 1));
            }
        }
    }

    #[test]
    fn every_power_matches_square_and_multiply_on_the_edges() {
        let mut rng = Xorshift(0x0bad_cafe_f00d_0002);
        for len in [1, 2, 3, 7, 8, 9, 15, 16, 17, 24, 32, 48, 64] {
            for n in moduli(&mut rng, len) {
                let m = Modulus::new(&n).unwrap_or_else(|err| panic!("{err}"));
                let bases = [
                    m.minus_one(),
                    m.to_residue(&Uint::from_limbs(&alloc::vec![u64::MAX; len])),
                    m.to_residue(&rng.uint(len)),
                    m.zero(),
                ];
                let exps = [
                    Uint::from_limbs(&[rng.word(), rng.word()]),
                    Uint::from_limbs(&[u64::MAX, u64::MAX]),
                    Uint::from_u64(65537, 1),
                    Uint::from_u64(3, 1),
                    Uint::from_u64(2, 1),
                    Uint::one(1),
                    Uint::zero(1),
                ];
                for base in &bases {
                    for exp in &exps {
                        check_powers(&m, base, exp);
                    }
                }
            }
        }
    }

    /// An exponent below `2^bits` gives the power of its value at every
    /// bound to two limbs, whether or not `bits` fills the top window, and
    /// bits set above the bound are not read.
    #[test]
    fn pow_bounded_reads_the_bits_below_its_bound_only() {
        let mut rng = Xorshift(0x0bad_cafe_f00d_0006);
        for len in [1, 4, 16, 32] {
            let n = moduli(&mut rng, len).swap_remove(0);
            let m = Modulus::new(&n).unwrap_or_else(|err| panic!("{err}"));
            let base = m.to_residue(&rng.uint(len));
            for bits in 0..=128usize {
                let mut below = rng.uint(2);
                let mut above = below.clone();
                for (index, (low, high)) in below
                    .as_limbs_mut()
                    .iter_mut()
                    .zip(above.as_limbs_mut())
                    .enumerate()
                {
                    let keep = match bits.saturating_sub(64 * index) {
                        0 => 0,
                        kept @ 1..64 => (1 << kept) - 1,
                        _ => u64::MAX,
                    };
                    *low &= keep;
                    *high |= !keep;
                }
                let expected = reference_pow(&m, &base, &below);
                assert_eq!(
                    m.pow_bounded(&base, &below, bits).value,
                    expected.value,
                    "{len} limbs, {bits} bits"
                );
                assert_eq!(
                    m.pow_bounded(&base, &above, bits).value,
                    expected.value,
                    "{len} limbs, {bits} bits, ones above"
                );
            }
        }
    }

    #[test]
    fn pow_uint_vartime_reduces_a_wider_base() {
        let m = modulus(1_000_003);
        let wide = Uint::from_limbs(&[5, 7, 11]);
        let expected = m.to_uint(&m.pow_vartime(&m.to_residue(&wide), &Uint::from_u64(65537, 1)));
        assert_eq!(
            m.pow_uint_vartime(&wide, &Uint::from_u64(65537, 1)),
            expected
        );
    }

    /// The widths of RSA's CRT exponents at 2048 and 3072 bits, 16 and 24
    /// limbs, are on either side of the switch, and so are 19 and 20 limbs.
    #[test]
    fn the_window_is_four_bits_to_19_limbs_and_five_from_20() {
        assert_eq!(window_for(64 * 16, 16), 4);
        assert_eq!(window_for(64 * 19, 19), 4);
        assert_eq!(window_for(64 * 20, 20), 5);
        assert_eq!(window_for(64 * 24, 24), 5);
        assert_eq!(window_for(64 * 64, 64), 5);
    }

    /// The kernel calls of the `2^k`-ary method (Handbook of Applied
    /// Cryptography, Algorithm 14.82) over `bits` exponent bits: the table's
    /// entries 2 to `2^k - 1`, half of them squares and half products, then
    /// `k` squares and a product for every window but the top one.
    fn fixed_window_calls(bits: usize, k: usize) -> (usize, usize) {
        let table = (1 << (k - 1)) - 1;
        let windows = bits.div_ceil(k);
        (table + k * (windows - 1), table + windows - 1)
    }

    #[test]
    fn pow_takes_the_calls_of_its_window() {
        let m = modulus(0xffff_ffff_ffff_ffc5);
        let base = m.to_residue(&Uint::from_u64(7, 1));
        let mut rng = Xorshift(0x0bad_cafe_f00d_0003);
        for (limbs, k) in [(16, 4), (24, 5)] {
            let exp = rng.uint(limbs);
            let calls = tally::of(|| {
                m.pow(&base, &exp);
            });
            let (squares, products) = fixed_window_calls(64 * limbs, k);
            assert_eq!(
                (calls.squares, calls.products),
                (squares, products),
                "{limbs} limbs"
            );
        }
        // 1027 squares and 262 products at 16 limbs; 1550 and 322 at 24.
        assert_eq!(fixed_window_calls(1024, 4), (1027, 262));
        assert_eq!(fixed_window_calls(1536, 5), (1550, 322));
        // A bound takes the windows of its bits, not of the exponent's
        // limbs: ffdhe2048's 225-bit private values in four limbs.
        let exp = rng.uint(4);
        let calls = tally::of(|| {
            m.pow_bounded(&base, &exp, 225);
        });
        assert_eq!((calls.squares, calls.products), (231, 63));
        assert_eq!(fixed_window_calls(225, 4), (231, 63));
    }

    /// `e = 65537 = 2^16 + 1` is 16 squarings and one product as an
    /// addition chain. Verification takes one product more, which brings
    /// `x` into Montgomery form; the chain's product, by `x` itself, also
    /// takes the result out of it, so no third product is needed.
    #[test]
    fn verifying_with_e_65537_takes_16_squares_and_2_products() {
        let mut rng = Xorshift(0x0bad_cafe_f00d_0004);
        let n = moduli(&mut rng, 32).swap_remove(0);
        let m = Modulus::new(&n).unwrap_or_else(|err| panic!("{err}"));
        let x = m.reduce(&rng.uint(32));
        let e = Uint::from_u64(65537, 1);
        let mut power = Uint::zero(32);
        let calls = tally::of(|| power = m.pow_uint_vartime(&x, &e));
        let expected = Tally {
            products: 2,
            squares: 16,
            kernel: Kernel::Digits(34),
        };
        assert_eq!(calls, expected);
        assert_eq!(power, m.to_uint(&m.pow_vartime(&m.to_residue(&x), &e)));
        // The blinding value's r^e starts from a residue: one product, and
        // three more that move the residue into digits (finding the factor
        // that does, then applying it) and back out.
        let r = m.to_residue(&x);
        let calls = tally::of(|| {
            m.pow_vartime(&r, &e);
        });
        assert_eq!((calls.squares, calls.products), (16, 4));
    }

    /// The widths of RSA's primes reach their own copies of the table
    /// read, in their digits, at the windows their exponents take, and
    /// other widths and windows the copy for any size.
    #[test]
    fn each_prime_width_and_window_reaches_its_own_table_read() {
        let mut rng = Xorshift(0x0bad_cafe_f00d_0005);
        for (limbs, window, copy) in [
            (16, 4, Some((17, 16))),
            (24, 4, Some((26, 16))),
            (24, 5, Some((26, 32))),
            (32, 4, Some((34, 16))),
            (32, 5, Some((34, 32))),
            (16, 5, None),
            (18, 4, None),
        ] {
            let n = moduli(&mut rng, limbs).swap_remove(0);
            let m = Modulus::new(&n).unwrap_or_else(|err| panic!("{err}"));
            let base = m.to_residue(&rng.uint(limbs));
            let exp = rng.uint(2);
            let reached = tables::of(|| {
                m.pow_window(&base, exp.as_limbs(), 128, window);
            });
            assert_eq!(reached, copy, "{limbs} limbs, window {window}");
        }
    }

    #[test]
    fn digit_reads_a_window_across_two_limbs() {
        let exp = [0xa000_0000_0000_0000u64, 0x0000_0000_0000_0003];
        // Bits 61..=65 are 1, 0, 1, 1, 1 from the bottom.
        assert_eq!(digit(&exp, 61, 5), 0b11101);
        assert_eq!(digit(&exp, 126, 5), 0);
    }
}
