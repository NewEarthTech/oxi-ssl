//! Montgomery products and squares in digits below 2^64, the form the
//! exponentiations modulo RSA's primes and 2048- and 3072-bit moduli run
//! in.
//!
//! A value of `W` 64-bit words is held in `D` digits of `B` bits, `B` below
//! 64, least significant first; [`SHAPES`] gives `B` and `D` for each width
//! that has one. Each product and square follows the finely integrated
//! product scanning method of Koç, Acar, and Kaliski ("Analyzing and
//! Comparing Montgomery Multiplication Algorithms", IEEE Micro, 1996), with
//! `R = 2^(B D)`. A column of a product of `D` digits sums at most `2 D`
//! products below `2^(2 B)` and a carry, which a shape keeps below `2^128`
//! ([`Shape::fits`]): the sum is one `u128`, or two when the shape is
//! split, one for the products of the operands and one for those of the
//! modulus, and each product costs a multiplication and a two-word
//! addition, where the 64-bit kernels of [`crate::kernel`] carry into a
//! third word. On the x86-64 machine of docs/PERFORMANCE.md a 64-bit
//! multiplication with a 128-bit result issues about once every two
//! cycles, and these kernels run near that, so the shape that wins is the
//! one with the fewest digits.
//!
//! `R` exceeds `4 n`, so a product of two values below `2 n` is below `2
//! n` again (Montgomery, "Modular Multiplication Without Trial Division",
//! 1985): values stay below `2 n` through an exponentiation, and are
//! reduced below `n` once, as they leave it.
//!
//! The kernels are written out product by product by
//! `scripts/bignum-kernels.py` into `digits/kernels.rs`. Each column's sum
//! is pinned every four products ([`pin`]): without the pins, the
//! optimizer reassociates a column's additions, computes all its products
//! first, and spills them to the stack.

use crate::limb;

/// The digits of a width: `words` 64-bit words in `digits` digits of `bits`
/// bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Shape {
    /// The width in 64-bit words.
    pub(crate) words: usize,
    /// Bits per digit.
    pub(crate) bits: u32,
    /// Digits per value.
    pub(crate) digits: usize,
    /// Whether a column sums the products of the operands and those of the
    /// modulus apart, each in a `u128`, which lets the digits be wider.
    pub(crate) split: bool,
}

/// The widths with kernels in digits: the primes of RSA-2048, 3072, and
/// 4096, and the moduli of RSA and DH at 2048 and 3072 bits. Each has the
/// fewest digits [`Shape::fits`] allows, unsplit where splitting saves
/// none.
pub(crate) const SHAPES: [Shape; 4] = [
    Shape {
        words: 16,
        bits: 61,
        digits: 17,
        split: false,
    },
    Shape {
        words: 24,
        bits: 61,
        digits: 26,
        split: false,
    },
    Shape {
        words: 32,
        bits: 61,
        digits: 34,
        split: true,
    },
    Shape {
        words: 48,
        bits: 61,
        digits: 51,
        split: true,
    },
];

/// The plain products and squares written out, for the halves of the
/// Montgomery products that take Karatsuba's step in [`crate::kernel`]:
/// 6144-bit moduli, whose 48-word halves take 51 digits. A column sums at
/// most `D` products and a carry in one `u128`, as each sum of a split
/// Montgomery shape does, so its digits are checked as a split shape's.
pub(crate) const PLAIN_SHAPES: [Shape; 1] = [Shape {
    words: 48,
    bits: 61,
    digits: 51,
    split: true,
}];

const _: () = {
    let mut index = 0;
    while index < PLAIN_SHAPES.len() {
        assert!(PLAIN_SHAPES[index].fits());
        index += 1;
    }
    let mut index = 0;
    while index < SHAPES.len() {
        assert!(SHAPES[index].fits());
        // `R = 2^d R_w` with `2^d` one word, for monty.rs's conversions.
        assert!(SHAPES[index].excess() < 64);
        index += 1;
    }
};

impl Shape {
    /// The shape for a modulus of `words` words, if it has one.
    pub(crate) fn of(words: usize) -> Option<Self> {
        SHAPES.into_iter().find(|shape| shape.words == words)
    }

    /// `d` in `R = 2^(B D) = 2^d 2^(64 W)`.
    pub(crate) const fn excess(self) -> usize {
        self.bits as usize * self.digits - 64 * self.words
    }

    /// The digit mask, `2^B - 1`.
    pub(crate) const fn mask(self) -> u64 {
        (1 << self.bits) - 1
    }

    /// Whether the shape holds: `R >= 4 n` for every `n` of `W` words, and
    /// a column's sums fit in 128 bits. Unsplit, a column sums `2 D`
    /// products of digits and a carry below `2^(128 - B)`; split, each sum
    /// takes `D` products, and the one for the modulus's products also the
    /// carry, which is below `2^(129 - B)` since it comes from both.
    pub(crate) const fn fits(self) -> bool {
        if self.bits >= 64 || self.bits as usize * self.digits < 64 * self.words + 2 {
            return false;
        }
        let largest = (1u128 << self.bits) - 1;
        let (products, carry) = if self.split {
            (self.digits as u128, 1u128 << (129 - self.bits))
        } else {
            (2 * self.digits as u128, 1u128 << (128 - self.bits))
        };
        match products.checked_mul(largest) {
            Some(sum) => match sum.checked_mul(largest) {
                Some(sum) => sum <= u128::MAX - carry,
                None => false,
            },
            None => false,
        }
    }
}

/// Adds `x[i] y[j]` to `$acc` for each `x i y j` term, and pins the sum
/// between the groups the terms come in (`$pin`, given when there is more
/// than one group).
macro_rules! products {
    ($acc:ident; $($x:ident $i:literal $y:ident $j:literal),+) => {
        $($acc += u128::from($x[$i]) * u128::from($y[$j]);)+
    };
    ($acc:ident, $pin:ident;
     $($x0:ident $i0:literal $y0:ident $j0:literal),+
     $(; $($x:ident $i:literal $y:ident $j:literal),+)+) => {
        $($acc += u128::from($x0[$i0]) * u128::from($y0[$j0]);)+
        $(
            $acc |= $pin;
            $($acc += u128::from($x[$i]) * u128::from($y[$j]);)+
        )+
    };
}

/// The end of column `k` below `D`: finds the multiplier `m_k` that clears
/// the sum's low digit, adds `m_k n_0`, and drops that digit.
macro_rules! multiplier {
    ($acc:ident, $m:ident, $n:ident, $n0inv:ident, $bits:literal, $k:literal) => {
        $m[$k] = ($acc as u64).wrapping_mul($n0inv) & ((1 << $bits) - 1);
        $acc += u128::from($m[$k]) * u128::from($n[0]);
        $acc >>= $bits;
    };
}

/// The end of column `D + d`: digit `d` of the result.
macro_rules! digit {
    ($acc:ident, $out:ident, $bits:literal, $d:literal) => {
        $out[$d] = $acc as u64 & ((1 << $bits) - 1);
        $acc >>= $bits;
    };
}

/// [`multiplier!`] for a split column: the sums `$ab` of the operands'
/// products and `$mn` of the modulus's. Their low digits together give
/// `m_k`; the carry out of the column goes into `$mn`.
macro_rules! split_multiplier {
    ($ab:ident, $mn:ident, $m:ident, $n:ident, $n0inv:ident, $bits:literal, $k:literal) => {
        $m[$k] = ($ab as u64).wrapping_add($mn as u64).wrapping_mul($n0inv) & ((1 << $bits) - 1);
        $mn += u128::from($m[$k]) * u128::from($n[0]);
        let low = ($ab as u64 & ((1 << $bits) - 1)) + ($mn as u64 & ((1 << $bits) - 1));
        $mn = ($ab >> $bits) + ($mn >> $bits) + u128::from(low >> $bits);
        $ab = 0;
    };
}

/// [`digit!`] for a split column.
macro_rules! split_digit {
    ($ab:ident, $mn:ident, $out:ident, $bits:literal, $d:literal) => {
        let low = ($ab as u64 & ((1 << $bits) - 1)) + ($mn as u64 & ((1 << $bits) - 1));
        $out[$d] = low & ((1 << $bits) - 1);
        $mn = ($ab >> $bits) + ($mn >> $bits) + u128::from(low >> $bits);
        $ab = 0;
    };
}

/// [`split_digit!`] for the last column, which also gives the top digit.
macro_rules! split_last {
    ($ab:ident, $mn:ident, $out:ident, $bits:literal, $d:literal) => {
        let low = ($ab as u64 & ((1 << $bits) - 1)) + ($mn as u64 & ((1 << $bits) - 1));
        $out[$d] = low & ((1 << $bits) - 1);
        $out[$d + 1] = (($ab >> $bits) + ($mn >> $bits) + u128::from(low >> $bits)) as u64;
    };
}

mod kernels;

/// The operands of a kernel of `D` digits: the modulus, the factors (the
/// same twice for a square), and the [`pin`]. Pointers and the public pin
/// only: `scripts/ct-taint.py` counts a stack slot that holds a secret
/// value as secret throughout, so a pointer kept beside one there would
/// read as secret, and every access through it as at a secret address.
#[derive(Clone, Copy)]
struct Operands<'a, const D: usize> {
    n: &'a [u64; D],
    a: &'a [u64; D],
    b: &'a [u64; D],
    pin: u128,
}

/// What a kernel keeps from one column to the next: the column's sum
/// (`acc`, which a split column keeps the modulus's products in, with the
/// operands' in `ab`), the multipliers `m_k` found so far, and `-n^-1 mod
/// 2^B`. Secret values only; the result goes to each column that gives a
/// digit of it as a parameter of its own.
struct Scan<const D: usize> {
    acc: u128,
    ab: u128,
    m: [u64; D],
    n0inv: u64,
}

/// The factors of a plain product of `D` digits (the same twice for a
/// square) and the [`pin`].
#[derive(Clone, Copy)]
struct Factors<'a, const D: usize> {
    a: &'a [u64; D],
    b: &'a [u64; D],
    pin: u128,
}

/// Zero, which the optimizer cannot see is zero. A kernel ORs it into a
/// column's sum between groups of products, so the additions keep their
/// order: ORing a value is not an addition, so the optimizer cannot move
/// additions across it.
#[inline(always)]
fn pin() -> u128 {
    u128::from(core::hint::black_box(0u64))
}

/// `out = a b / R mod n`, below `2 n`, for `a < R` and `b < 2 n`, in the
/// shape of `n`'s length in digits, with `n0inv = -n^-1 mod 2^B`. Operands
/// of a length without a shape leave `out` unchanged.
pub(crate) fn mont_mul(n: &[u64], n0inv: u64, out: &mut [u64], a: &[u64], b: &[u64]) {
    macro_rules! shapes {
        ($($digits:literal $kernel:ident)*) => {
            $(if let (Ok(n), Ok(out), Ok(a), Ok(b)) = (
                <&[u64; $digits]>::try_from(n),
                <&mut [u64; $digits]>::try_from(&mut *out),
                <&[u64; $digits]>::try_from(a),
                <&[u64; $digits]>::try_from(b),
            ) {
                #[cfg(test)]
                crate::kernel::tally::record(false, crate::kernel::tally::Kernel::Digits($digits));
                kernels::$kernel(n, n0inv, out, a, b);
                return;
            })*
        };
    }
    shapes!(17 mul17 26 mul26 34 mul34 51 mul51);
}

/// `out = a^2 / R mod n`, below `2 n`, for `a < 2 n`; otherwise as
/// [`mont_mul`].
pub(crate) fn mont_sqr(n: &[u64], n0inv: u64, out: &mut [u64], a: &[u64]) {
    macro_rules! shapes {
        ($($digits:literal $kernel:ident)*) => {
            $(if let (Ok(n), Ok(out), Ok(a)) = (
                <&[u64; $digits]>::try_from(n),
                <&mut [u64; $digits]>::try_from(&mut *out),
                <&[u64; $digits]>::try_from(a),
            ) {
                #[cfg(test)]
                crate::kernel::tally::record(true, crate::kernel::tally::Kernel::Digits($digits));
                kernels::$kernel(n, n0inv, out, a);
                return;
            })*
        };
    }
    shapes!(17 sqr17 26 sqr26 34 sqr34 51 sqr51);
}

/// `out = a b` in `2 D` digits for factors of `D` digits in a plain
/// shape. Factors of another length leave `out` unchanged.
pub(crate) fn plain_mul(out: &mut [u64], a: &[u64], b: &[u64]) {
    if let (Ok(out), Ok(a), Ok(b)) = (
        <&mut [u64; 102]>::try_from(out),
        <&[u64; 51]>::try_from(a),
        <&[u64; 51]>::try_from(b),
    ) {
        kernels::plain_mul51(out, a, b);
    }
}

/// `out = a^2`, each cross product once; otherwise as [`plain_mul`].
pub(crate) fn plain_sqr(out: &mut [u64], a: &[u64]) {
    if let (Ok(out), Ok(a)) = (<&mut [u64; 102]>::try_from(out), <&[u64; 51]>::try_from(a)) {
        kernels::plain_sqr51(out, a);
    }
}

/// `words` in digits of `bits` bits, as many as `out` holds; bits past the
/// end of `words` read as zero. The positions are public; the values are
/// read with shifts only.
pub(crate) fn from_words(out: &mut [u64], words: &[u64], bits: u32) {
    let mask = (1u64 << bits) - 1;
    let word = |index: usize| words.get(index).copied().unwrap_or(0);
    for (index, digit) in out.iter_mut().enumerate() {
        let bit = index * bits as usize;
        let (at, shift) = (bit / 64, bit % 64);
        let low = word(at) >> shift;
        let high = if shift + bits as usize > 64 {
            word(at + 1) << (64 - shift)
        } else {
            0
        };
        *digit = (low | high) & mask;
    }
}

/// The digits of `bits` bits in 64-bit words, as many as `out` holds;
/// digit bits past the end of `out` are dropped.
pub(crate) fn to_words(out: &mut [u64], digits: &[u64], bits: u32) {
    out.fill(0);
    for (index, &digit) in digits.iter().enumerate() {
        let bit = index * bits as usize;
        let (at, shift) = (bit / 64, bit % 64);
        if let Some(word) = out.get_mut(at) {
            *word |= digit << shift;
        }
        if shift + bits as usize > 64
            && let Some(word) = out.get_mut(at + 1)
        {
            *word |= digit >> (64 - shift);
        }
    }
}

/// `x = x mod n` for `x < 2 n`, in digits of `bits` bits, with `spare`
/// scratch of the same length: `n` is subtracted unless that borrows.
pub(crate) fn reduce_once(x: &mut [u64], n: &[u64], bits: u32, spare: &mut [u64]) {
    let mask = (1u64 << bits) - 1;
    let mut borrow = 0;
    for ((s, &a), &b) in spare.iter_mut().zip(x.iter()).zip(n) {
        let difference;
        (difference, borrow) = limb::sbb(a, b, borrow);
        *s = difference & mask;
    }
    limb::cond_assign(x, spare, !limb::choice(borrow));
}

/// Whether `x`, below `2 n`, is `value` or `value + n` (`value_plus_n`):
/// whether it is congruent to `value` modulo `n`.
pub(crate) fn congruent(x: &[u64], value: &[u64], value_plus_n: &[u64]) -> subtle::Choice {
    limb::eq(x, value) | limb::eq(x, value_plus_n)
}

/// `out = a - b` in digits of `bits` bits, for `a >= b`.
pub(crate) fn sub(out: &mut [u64], a: &[u64], b: &[u64], bits: u32) {
    let mask = (1u64 << bits) - 1;
    let mut borrow = 0;
    for ((o, &x), &y) in out.iter_mut().zip(a).zip(b) {
        let difference;
        (difference, borrow) = limb::sbb(x, y, borrow);
        *o = difference & mask;
    }
}

/// `out = a + b` in digits of `bits` bits, for a sum that fits.
pub(crate) fn add(out: &mut [u64], a: &[u64], b: &[u64], bits: u32) {
    let mask = (1u64 << bits) - 1;
    let mut carry = 0;
    for ((o, &x), &y) in out.iter_mut().zip(a).zip(b) {
        let sum = x + y + carry;
        *o = sum & mask;
        carry = sum >> bits;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::{mont_mul as words_mul, mont_sqr as words_sqr};
    use alloc::vec;
    use alloc::vec::Vec;

    struct Xorshift(u64);

    impl Xorshift {
        fn word(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// An odd modulus of `words` words with its top bit set, or of every
    /// word all ones.
    fn modulus(rng: &mut Xorshift, words: usize, all_ones: bool) -> Vec<u64> {
        let mut n: Vec<u64> = (0..words).map(|_| rng.word()).collect();
        if all_ones {
            n.fill(u64::MAX);
        }
        n[0] |= 1;
        n[words - 1] |= 1 << 63;
        n
    }

    /// `x mod n` for `x < 2^(64 W)` and `n` of `W` words with its top bit
    /// set: at most one subtraction.
    fn reduced(x: &[u64], n: &[u64]) -> Vec<u64> {
        let mut y = x.to_vec();
        let borrow = limb::sub_assign(&mut y, n);
        if borrow == 1 { x.to_vec() } else { y }
    }

    /// `x 2^k mod n` by `k` doublings.
    fn shifted(x: &[u64], n: &[u64], k: usize) -> Vec<u64> {
        let mut y = x.to_vec();
        for _ in 0..k {
            let carry = limb::shl1(&mut y);
            let borrow = limb::borrow(&y, n);
            if carry == 1 || borrow == 0 {
                limb::sub_assign(&mut y, n);
            }
        }
        y
    }

    #[test]
    fn every_shape_fits_and_a_wider_digit_would_not_or_would_take_as_many() {
        for shape in SHAPES {
            assert!(shape.fits(), "{shape:?}");
            for split in [false, true] {
                let wider = Shape {
                    bits: shape.bits + 1,
                    digits: (64 * shape.words + 2).div_ceil(shape.bits as usize + 1),
                    split,
                    ..shape
                };
                assert!(
                    !wider.fits() || wider.digits == shape.digits,
                    "{shape:?} could take {wider:?}"
                );
            }
            let unsplit = Shape {
                split: false,
                ..shape
            };
            assert!(!shape.split || !unsplit.fits(), "{shape:?} needs no split");
        }
    }

    #[test]
    fn words_go_to_digits_and_back() {
        let mut rng = Xorshift(0x5eed_0001);
        for shape in SHAPES {
            let words: Vec<u64> = (0..shape.words).map(|_| rng.word()).collect();
            let mut digits = vec![0u64; shape.digits];
            from_words(&mut digits, &words, shape.bits);
            assert!(digits.iter().all(|&d| d <= shape.mask()));
            let mut back = vec![0u64; shape.words];
            to_words(&mut back, &digits, shape.bits);
            assert_eq!(back, words, "{shape:?}");
        }
    }

    /// The kernels in digits agree with the 64-bit kernels: with `R_w =
    /// 2^(64 W)` and `R = 2^d R_w`, a product in digits is the 64-bit
    /// product times `2^-d`, so `2^d` times it, reduced, is the 64-bit one.
    #[test]
    fn products_and_squares_match_the_64_bit_kernels() {
        let mut rng = Xorshift(0x0123_4567_89ab_cdef);
        for shape in SHAPES {
            let w = shape.words;
            for trial in 0..40 {
                let n = modulus(&mut rng, w, trial % 10 == 9);
                let n0inv = limb::neg_inv64(n[0]);
                let below = |rng: &mut Xorshift| {
                    let mut x: Vec<u64> = (0..w).map(|_| rng.word()).collect();
                    x[w - 1] = n[w - 1] >> 1;
                    x
                };
                let (a, b) = (below(&mut rng), below(&mut rng));
                let mut t = vec![0u64; 2 * w];
                let mut expected = vec![0u64; w];
                words_mul(&n, n0inv, &mut expected, &a, &b, &mut t);
                let mut square = vec![0u64; w];
                words_sqr(&n, n0inv, &mut square, &a, &mut t);

                let mut nd = vec![0u64; shape.digits];
                from_words(&mut nd, &n, shape.bits);
                let (mut ad, mut bd) = (vec![0u64; shape.digits], vec![0u64; shape.digits]);
                from_words(&mut ad, &a, shape.bits);
                from_words(&mut bd, &b, shape.bits);
                let mut out = vec![0u64; shape.digits];
                let mut spare = vec![0u64; shape.digits];
                for (squared, want) in [(false, &expected), (true, &square)] {
                    if squared {
                        mont_sqr(&nd, n0inv & shape.mask(), &mut out, &ad);
                    } else {
                        mont_mul(&nd, n0inv & shape.mask(), &mut out, &ad, &bd);
                    }
                    assert!(out.iter().all(|&d| d <= shape.mask()));
                    reduce_once(&mut out, &nd, shape.bits, &mut spare);
                    let mut words = vec![0u64; w];
                    to_words(&mut words, &out, shape.bits);
                    let got = reduced(&shifted(&words, &n, shape.excess()), &n);
                    assert_eq!(&got, want, "{shape:?}, trial {trial}, square {squared}");
                }
            }
        }
    }

    /// Chained products of values below `2 n` stay below `2 n`, as the
    /// exponentiations need, for the largest moduli and operands.
    #[test]
    fn products_of_values_below_2n_stay_below_2n() {
        for shape in SHAPES {
            let n = vec![u64::MAX; shape.words];
            let mut nd = vec![0u64; shape.digits];
            from_words(&mut nd, &n, shape.bits);
            let n0inv = limb::neg_inv64(n[0]) & shape.mask();
            let mut twice = vec![0u64; shape.digits];
            add(&mut twice, &nd, &nd, shape.bits);
            // 2 n - 1, the largest operand.
            let mut top = twice.clone();
            top[0] -= 1;
            let mut x = top.clone();
            let mut out = vec![0u64; shape.digits];
            for round in 0..200 {
                if round % 3 == 0 {
                    mont_mul(&nd, n0inv, &mut out, &x, &top);
                } else {
                    mont_sqr(&nd, n0inv, &mut out, &x);
                }
                let below_twice = out
                    .iter()
                    .zip(&twice)
                    .fold(0, |borrow, (&a, &b)| limb::sbb(a, b, borrow).1);
                assert_eq!(below_twice, 1, "{shape:?} round {round}");
                x.copy_from_slice(&out);
            }
        }
    }

    #[test]
    fn reduce_once_subtracts_n_from_n_to_2n_minus_1_only() {
        let shape = SHAPES[0];
        let mut nd = vec![0u64; shape.digits];
        let n: Vec<u64> = (1..=shape.words as u64).map(|i| i * 0x0123_4567).collect();
        from_words(&mut nd, &n, shape.bits);
        let mut spare = vec![0u64; shape.digits];
        let mut x = nd.clone();
        reduce_once(&mut x, &nd, shape.bits, &mut spare);
        assert!(x.iter().all(|&d| d == 0));
        let mut below = nd.clone();
        below[0] -= 1;
        let mut x = below.clone();
        reduce_once(&mut x, &nd, shape.bits, &mut spare);
        assert_eq!(x, below);
        let mut twice = vec![0u64; shape.digits];
        add(&mut twice, &nd, &below, shape.bits);
        reduce_once(&mut twice, &nd, shape.bits, &mut spare);
        assert_eq!(twice, below);
    }
}
