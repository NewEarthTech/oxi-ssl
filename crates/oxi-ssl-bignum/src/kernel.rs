//! Montgomery products and squares, the inner loops of every modular
//! exponentiation.
//!
//! At 16, 24, and 32 words, the widths of the primes of RSA-2048, 3072, and
//! 4096 and of a 2048-bit modulus, both follow the finely integrated
//! product scanning (FIPS) method of Koç, Acar, and Kaliski, "Analyzing and
//! Comparing Montgomery Multiplication Algorithms" (IEEE Micro, 1996): the
//! result is built a column at a time, low first, and each column sums its
//! products `a_i b_j` and `m_i n_j` in three words, where the Montgomery
//! multiplier `m_k` is found as column `k` comes (Montgomery, "Modular
//! Multiplication Without Trial Division", Mathematics of Computation,
//! 1985). A square sums each column's cross products `a_i a_j` with `i <
//! j` once and doubles them (Menezes, van Oorschot, and Vanstone, Handbook
//! of Applied Cryptography, Algorithm 14.16). Every column is a function of
//! a constant width and index, so its loops have fixed trip counts and no
//! bounds checks, and the words it sums stay in registers.
//!
//! Other widths follow the separated operand scanning (SOS) method of the
//! same paper: the double-width product first, then a word-by-word
//! Montgomery reduction, with the same dedicated square. Each row is a run
//! of multiply-accumulates in fixed blocks of [`BLOCK`] words, which the
//! compiler unrolls without bounds checks, and the widths of 3072- and
//! 4096-bit moduli (48 and 64 words) get their own copies of the loops, in
//! which every length is a constant. Product scanning took 4 to 8% fewer
//! instructions there too, for twice the code of the three widths above.
//!
//! Every loop runs a number of times set by the width alone.

use crate::limb;

/// Words per unrolled block of a multiply-accumulate row.
const BLOCK: usize = 8;

/// `out = a b / R mod n` for `a < R` and `b < n`, all `L` words, with
/// `n0inv = -n^-1 mod 2^64` and `t` scratch of at least `2 L` words.
/// Operands of another width leave `out` unchanged.
pub(crate) fn mont_mul(
    n: &[u64],
    n0inv: u64,
    out: &mut [u64],
    a: &[u64],
    b: &[u64],
    t: &mut [u64],
) {
    let len = n.len();
    let (Some(out), Some(a), Some(b), Some(t)) = (
        out.get_mut(..len),
        a.get(..len),
        b.get(..len),
        t.get_mut(..2 * len),
    ) else {
        return;
    };
    let fixed = scanned::<16, false, Words16>(n, n0inv, out, a, b, t)
        || scanned::<24, false, Words24>(n, n0inv, out, a, b, t)
        || scanned::<32, false, Words32>(n, n0inv, out, a, b, t)
        || mul_fixed::<48>(n, n0inv, out, a, b, t)
        || mul_fixed::<64>(n, n0inv, out, a, b, t);
    if !fixed {
        mul_any(n, n0inv, out, a, b, t);
    }
}

/// `out = a^2 / R mod n` for `a < n`; otherwise as [`mont_mul`].
pub(crate) fn mont_sqr(n: &[u64], n0inv: u64, out: &mut [u64], a: &[u64], t: &mut [u64]) {
    let len = n.len();
    let (Some(out), Some(a), Some(t)) = (out.get_mut(..len), a.get(..len), t.get_mut(..2 * len))
    else {
        return;
    };
    let fixed = scanned::<16, true, Words16>(n, n0inv, out, a, a, t)
        || scanned::<24, true, Words24>(n, n0inv, out, a, a, t)
        || scanned::<32, true, Words32>(n, n0inv, out, a, a, t)
        || sqr_fixed::<48>(n, n0inv, out, a, t)
        || sqr_fixed::<64>(n, n0inv, out, a, t);
    if !fixed {
        sqr_any(n, n0inv, out, a, t);
    }
}

/// [`mont_mul`], or [`mont_sqr`] when `SQUARE` (with `b` = `a`), at the
/// width `N` of `W` by product scanning; false when the width is another.
/// `t` holds the multipliers `m_k` and the result less `n`.
fn scanned<const N: usize, const SQUARE: bool, W: Columns<N>>(
    n: &[u64],
    n0inv: u64,
    out: &mut [u64],
    a: &[u64],
    b: &[u64],
    t: &mut [u64],
) -> bool {
    let (Ok(n), Ok(out), Ok(a), Ok(b), ([m, spare, ..], _)) = (
        <&[u64; N]>::try_from(n),
        <&mut [u64; N]>::try_from(out),
        <&[u64; N]>::try_from(a),
        <&[u64; N]>::try_from(b),
        t.as_chunks_mut::<N>(),
    ) else {
        return false;
    };
    #[cfg(test)]
    tally::record(SQUARE, Some(N));
    let mut scan = Scan {
        sum: Column::ZERO,
        m,
        out,
    };
    W::columns::<SQUARE>(&mut scan, &Operands { n, n0inv, a, b });
    let Scan { mut sum, out, .. } = scan;
    // Column 2 N - 1 is the top word of the result, and what is left above
    // it the carry: the result is below 2 n.
    if let Some(word) = out.last_mut() {
        *word = sum.shift();
    }
    let top = sum.shift();
    spare.copy_from_slice(out);
    let borrow = limb::sub_assign(spare, n);
    // Subtract n unless that borrowed past the carry.
    limb::cond_assign(out, spare, !limb::choice((1 ^ top) & borrow));
    true
}

/// The inputs of a product scanning product or square of `N` words: `a b /
/// R mod n` with `n0inv = -n^-1 mod 2^64`.
struct Operands<'a, const N: usize> {
    n: &'a [u64; N],
    n0inv: u64,
    a: &'a [u64; N],
    b: &'a [u64; N],
}

/// What a product scanning product or square of `N` words keeps as it
/// goes: the sum of the current column, the multipliers `m_k` found so far,
/// and the result's words.
struct Scan<'a, const N: usize> {
    sum: Column,
    m: &'a mut [u64; N],
    out: &'a mut [u64; N],
}

/// A column sum of products: three words, low first. A column of a product
/// of `L` words sums at most `2 L` products below `2^128` and a carry, so
/// for every width here the top word stays far below `2^64`.
#[derive(Clone, Copy)]
struct Column {
    w0: u64,
    w1: u64,
    w2: u64,
}

impl Column {
    const ZERO: Self = Self {
        w0: 0,
        w1: 0,
        w2: 0,
    };

    /// Adds `x y`.
    #[inline(always)]
    fn mac(&mut self, x: u64, y: u64) {
        let product = u128::from(x) * u128::from(y);
        let low = u128::from(self.w0) + u128::from(product as u64);
        self.w0 = low as u64;
        let high = u128::from(self.w1) + (product >> 64) + (low >> 64);
        self.w1 = high as u64;
        self.w2 = self.w2.wrapping_add((high >> 64) as u64);
    }

    /// Adds twice `other`.
    #[inline(always)]
    fn add_twice(&mut self, other: Self) {
        let low = u128::from(self.w0) + u128::from(other.w0 << 1);
        self.w0 = low as u64;
        let high = u128::from(self.w1) + u128::from(other.w1 << 1 | other.w0 >> 63) + (low >> 64);
        self.w1 = high as u64;
        self.w2 = self
            .w2
            .wrapping_add(other.w2 << 1 | other.w1 >> 63)
            .wrapping_add((high >> 64) as u64);
    }

    /// Takes the low word out and moves the rest down a word.
    #[inline(always)]
    fn shift(&mut self) -> u64 {
        let word = self.w0;
        self.w0 = self.w1;
        self.w1 = self.w2;
        self.w2 = 0;
        word
    }
}

/// Column `K` of a product scanning Montgomery product of `N` words, or
/// square when `square`: adds the column's products `a_i b_(K-i)` and
/// `m_j n_(K-j)` to the sum; below column `N`, finds `m_K`, the multiplier
/// that clears the column's low word, and adds `m_K n_0`; then takes the
/// low word out, into word `K - N` of the result from column `N` on. `K`,
/// `N`, and `square` are constants after inlining, so every loop has a
/// fixed trip count, unrolls, and needs no bounds check.
///
/// Builds with debug assertions leave each column a call of its own.
/// Unoptimized, the inlined columns gave every temporary its own stack
/// slot: 77 KiB below an RSA key generation and 64 KiB below a DH
/// agreement, past the stack wipes that follow them.
#[cfg_attr(not(debug_assertions), inline(always))]
fn column<const N: usize, const K: usize>(
    square: bool,
    scan: &mut Scan<'_, N>,
    x: &Operands<'_, N>,
) {
    let Scan { sum, m, out } = scan;
    let first = (K + 1).saturating_sub(N);
    if square {
        let mut cross = Column::ZERO;
        let mut i = first;
        while 2 * i < K {
            cross.mac(x.a[i], x.a[K - i]);
            i += 1;
        }
        sum.add_twice(cross);
        if K.is_multiple_of(2) {
            sum.mac(x.a[K / 2], x.a[K / 2]);
        }
    } else {
        let mut i = first;
        while i <= K && i < N {
            sum.mac(x.a[i], x.b[K - i]);
            i += 1;
        }
    }
    let mut j = first;
    while j < K && j < N {
        sum.mac(m[j], x.n[K - j]);
        j += 1;
    }
    if K < N {
        m[K] = sum.w0.wrapping_mul(x.n0inv);
        sum.mac(m[K], x.n[0]);
    }
    let word = sum.shift();
    if K >= N {
        out[K - N] = word;
    }
}

/// A width with a product scanning kernel: the work of every column of a
/// product of `N` words, or a square when `SQUARE`, in order.
trait Columns<const N: usize> {
    fn columns<const SQUARE: bool>(scan: &mut Scan<'_, N>, x: &Operands<'_, N>);
}

/// 16 words: columns 0 to 30.
struct Words16;

impl Columns<16> for Words16 {
    #[inline(always)]
    fn columns<const SQUARE: bool>(scan: &mut Scan<'_, 16>, x: &Operands<'_, 16>) {
        macro_rules! each {
            ($($k:literal)*) => {
                $(column::<16, $k>(SQUARE, scan, x);)*
            };
        }
        each!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30);
    }
}

/// 24 words: columns 0 to 46.
struct Words24;

impl Columns<24> for Words24 {
    #[inline(always)]
    fn columns<const SQUARE: bool>(scan: &mut Scan<'_, 24>, x: &Operands<'_, 24>) {
        macro_rules! each {
            ($($k:literal)*) => {
                $(column::<24, $k>(SQUARE, scan, x);)*
            };
        }
        each!(
            0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30
            31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46
        );
    }
}

/// 32 words: columns 0 to 62.
struct Words32;

impl Columns<32> for Words32 {
    #[inline(always)]
    fn columns<const SQUARE: bool>(scan: &mut Scan<'_, 32>, x: &Operands<'_, 32>) {
        macro_rules! each {
            ($($k:literal)*) => {
                $(column::<32, $k>(SQUARE, scan, x);)*
            };
        }
        each!(
            0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30
            31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58
            59 60 61 62
        );
    }
}

/// [`mont_mul`] at a width of `N` words; false when the width is another.
fn mul_fixed<const N: usize>(
    n: &[u64],
    n0inv: u64,
    out: &mut [u64],
    a: &[u64],
    b: &[u64],
    t: &mut [u64],
) -> bool {
    match (
        <&[u64; N]>::try_from(n),
        <&mut [u64; N]>::try_from(out),
        <&[u64; N]>::try_from(a),
        <&[u64; N]>::try_from(b),
    ) {
        (Ok(n), Ok(out), Ok(a), Ok(b)) => {
            #[cfg(test)]
            tally::record(false, Some(N));
            mul_words(n, n0inv, out, a, b, t);
            true
        }
        _ => false,
    }
}

/// [`mont_sqr`] at a width of `N` words; false when the width is another.
fn sqr_fixed<const N: usize>(
    n: &[u64],
    n0inv: u64,
    out: &mut [u64],
    a: &[u64],
    t: &mut [u64],
) -> bool {
    match (
        <&[u64; N]>::try_from(n),
        <&mut [u64; N]>::try_from(out),
        <&[u64; N]>::try_from(a),
    ) {
        (Ok(n), Ok(out), Ok(a)) => {
            #[cfg(test)]
            tally::record(true, Some(N));
            sqr_words(n, n0inv, out, a, t);
            true
        }
        _ => false,
    }
}

/// [`mont_mul`] at any other width.
fn mul_any(n: &[u64], n0inv: u64, out: &mut [u64], a: &[u64], b: &[u64], t: &mut [u64]) {
    #[cfg(test)]
    tally::record(false, None);
    mul_words(n, n0inv, out, a, b, t);
}

/// [`mont_sqr`] at any other width.
fn sqr_any(n: &[u64], n0inv: u64, out: &mut [u64], a: &[u64], t: &mut [u64]) {
    #[cfg(test)]
    tally::record(true, None);
    sqr_words(n, n0inv, out, a, t);
}

/// The body of [`mont_mul`], inlined into each width's copy.
#[inline(always)]
fn mul_words(n: &[u64], n0inv: u64, out: &mut [u64], a: &[u64], b: &[u64], t: &mut [u64]) {
    let len = n.len();
    let Some(t) = t.get_mut(..2 * len) else {
        return;
    };
    t.fill(0);
    // Row i adds a b_i at word i; its carry starts word i + len, which no
    // earlier row reached.
    for (i, &bi) in b.iter().enumerate() {
        if let Some((body, top)) = t
            .get_mut(i..=i + len)
            .and_then(|row| row.split_at_mut_checked(len))
            && let Some(word) = top.first_mut()
        {
            *word = mac_row(body, a, bi);
        }
    }
    reduce(n, n0inv, out, t);
}

/// The body of [`mont_sqr`], inlined into each width's copy.
#[inline(always)]
fn sqr_words(n: &[u64], n0inv: u64, out: &mut [u64], a: &[u64], t: &mut [u64]) {
    let len = n.len();
    let Some(t) = t.get_mut(..2 * len) else {
        return;
    };
    t.fill(0);
    // Row i adds a_i a_j for j > i at word i + j; its carry is word i + len,
    // which no earlier row reached.
    for (i, &ai) in a.iter().enumerate() {
        if let (Some((body, top)), Some(tail)) = (
            t.get_mut(2 * i + 1..=i + len)
                .and_then(|row| row.split_at_mut_checked(len - i - 1)),
            a.get(i + 1..),
        ) && let Some(word) = top.first_mut()
        {
            *word = mac_row(body, tail, ai);
        }
    }
    // The cross products sum to less than a^2 / 2 < R^2 / 2, so doubling
    // them shifts no bit out.
    limb::shl1(t);
    let mut carry = 0;
    for (pair, &x) in t.as_chunks_mut::<2>().0.iter_mut().zip(a) {
        let square = u128::from(x) * u128::from(x);
        (pair[0], carry) = limb::adc(pair[0], square as u64, carry);
        (pair[1], carry) = limb::adc(pair[1], (square >> 64) as u64, carry);
    }
    reduce(n, n0inv, out, t);
}

/// `out = t / R mod n` for `t < n R` in `2 L` words, which it overwrites:
/// for each low word in turn, add the multiple of `n` that clears it
/// (Montgomery 1985), then subtract `n` once more if what is left reaches
/// it. The result is below `2 n` before that subtraction.
#[inline(always)]
fn reduce(n: &[u64], n0inv: u64, out: &mut [u64], t: &mut [u64]) {
    let len = n.len();
    // The carry out of word i + len goes into word i + len + 1, which the
    // next row adds its own carry to; `top` is word 2 len.
    let mut top = 0;
    for i in 0..len {
        if let Some((body, rest)) = t
            .get_mut(i..=i + len)
            .and_then(|row| row.split_at_mut_checked(len))
        {
            let m = body.first().copied().unwrap_or(0).wrapping_mul(n0inv);
            let carry = mac_row(body, n, m);
            if let Some(word) = rest.first_mut() {
                (*word, top) = limb::adc(*word, carry, top);
            }
        }
    }
    let high = t.get(len..2 * len).unwrap_or_default();
    for (o, &h) in out.iter_mut().zip(high) {
        *o = h;
    }
    let borrow = limb::sub_assign(out, n);
    // Keep the unreduced value when the subtraction borrowed past `top`.
    limb::cond_assign(out, high, limb::choice((1 ^ top) & borrow));
}

/// `acc += a b` over equal lengths; returns the carry word. The words go in
/// blocks of [`BLOCK`], each a fixed-size array, so the compiler unrolls
/// them and drops the bounds checks.
#[inline(always)]
fn mac_row(acc: &mut [u64], a: &[u64], b: u64) -> u64 {
    let mut carry = 0;
    let (acc_blocks, acc_rest) = acc.as_chunks_mut::<BLOCK>();
    let (a_blocks, a_rest) = a.as_chunks::<BLOCK>();
    for (x8, y8) in acc_blocks.iter_mut().zip(a_blocks) {
        for (x, &y) in x8.iter_mut().zip(y8) {
            (*x, carry) = limb::mac(*x, y, b, carry);
        }
    }
    for (x, &y) in acc_rest.iter_mut().zip(a_rest) {
        (*x, carry) = limb::mac(*x, y, b, carry);
    }
    carry
}

/// The kernel calls each thread makes, counted in this crate's unit tests
/// only, so that they hold the speed choices no output shows: which copy of
/// the loops a width reaches, and how many products and squares an
/// exponentiation takes.
#[cfg(test)]
pub(crate) mod tally {
    use core::cell::Cell;

    /// The calls one piece of work made.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) struct Tally {
        /// Montgomery products.
        pub(crate) products: usize,
        /// Montgomery squares.
        pub(crate) squares: usize,
        /// The width of the unrolled copy the last call ran in; `None` for
        /// the loops that take any width.
        pub(crate) copy: Option<usize>,
    }

    std::thread_local! {
        static CALLS: Cell<Tally> = const {
            Cell::new(Tally { products: 0, squares: 0, copy: None })
        };
    }

    pub(super) fn record(square: bool, copy: Option<usize>) {
        CALLS.with(|calls| {
            let mut tally = calls.get();
            if square {
                tally.squares += 1;
            } else {
                tally.products += 1;
            }
            tally.copy = copy;
            calls.set(tally);
        });
    }

    /// The kernel calls `work` makes on this thread.
    pub(crate) fn of(work: impl FnOnce()) -> Tally {
        CALLS.with(|calls| calls.set(Tally::default()));
        work();
        CALLS.with(Cell::get)
    }
}

#[cfg(test)]
mod tests {
    use super::tally::{Tally, of};
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    /// The coarsely integrated operand scanning loop these kernels replace
    /// (14fe3e8), kept as the reference they must match.
    fn reference(n: &[u64], a: &[u64], b: &[u64]) -> Vec<u64> {
        let len = n.len();
        let n0inv = limb::neg_inv64(n[0]);
        let mut t = vec![0u64; len + 1];
        let (n0, b0) = (n[0], b[0]);
        for &ai in a {
            let (low, mut c1) = limb::mac(t[0], ai, b0, 0);
            let m = low.wrapping_mul(n0inv);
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
        let mut out = t[..len].to_vec();
        let borrow = limb::sub_assign(&mut out, n);
        if (1 ^ t[len]) & borrow == 1 {
            out.copy_from_slice(&t[..len]);
        }
        out
    }

    struct Xorshift(u64);

    impl Xorshift {
        fn word(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// An odd modulus of `len` words with its top bit set, or of every
    /// word all ones.
    fn modulus(rng: &mut Xorshift, len: usize, all_ones: bool) -> Vec<u64> {
        let mut n: Vec<u64> = (0..len).map(|_| rng.word()).collect();
        if all_ones {
            n.fill(u64::MAX);
        }
        n[0] |= 1;
        n[len - 1] |= 1 << 63;
        n
    }

    /// A value below `n`: random, all ones below the top word, or `n - 1`.
    fn below(rng: &mut Xorshift, n: &[u64], kind: usize) -> Vec<u64> {
        let len = n.len();
        let mut x: Vec<u64> = match kind % 3 {
            0 => (0..len).map(|_| rng.word()).collect(),
            1 => vec![u64::MAX; len],
            _ => n.to_vec(),
        };
        if kind % 3 == 2 {
            x[0] -= 1;
        } else {
            x[len - 1] = n[len - 1] >> 1;
        }
        x
    }

    fn n0inv(n: &[u64]) -> u64 {
        limb::neg_inv64(n[0])
    }

    #[test]
    fn products_and_squares_match_the_reference_at_every_width_to_64() {
        let mut rng = Xorshift(0x0123_4567_89ab_cdef);
        for len in 1..=64 {
            for trial in 0..60 {
                let n = modulus(&mut rng, len, trial % 10 == 9);
                let (a, b) = (below(&mut rng, &n, trial), below(&mut rng, &n, trial + 1));
                let mut t = vec![0u64; 2 * len];
                let mut out = vec![0u64; len];
                mont_mul(&n, n0inv(&n), &mut out, &a, &b, &mut t);
                assert_eq!(
                    out,
                    reference(&n, &a, &b),
                    "mul, {len} words, trial {trial}"
                );
                mont_sqr(&n, n0inv(&n), &mut out, &a, &mut t);
                assert_eq!(
                    out,
                    reference(&n, &a, &a),
                    "sqr, {len} words, trial {trial}"
                );
            }
        }
    }

    #[test]
    fn a_product_takes_any_first_operand_below_r() {
        let mut rng = Xorshift(0x5eed);
        for len in [1, 7, 16, 17, 32, 64] {
            let n = modulus(&mut rng, len, false);
            let a = vec![u64::MAX; len];
            let b = below(&mut rng, &n, 2);
            let mut t = vec![0u64; 2 * len];
            let mut out = vec![0u64; len];
            mont_mul(&n, n0inv(&n), &mut out, &a, &b, &mut t);
            assert_eq!(out, reference(&n, &a, &b), "{len} words");
        }
    }

    /// Each width with its own copy of the loops reaches it, for products
    /// and squares alike, and other widths take the loops for any width.
    #[test]
    fn each_rsa_width_reaches_its_own_copy_of_the_loops() {
        let mut rng = Xorshift(0x0d15_ba7c);
        for (len, copy) in [
            (16, Some(16)),
            (24, Some(24)),
            (32, Some(32)),
            (48, Some(48)),
            (64, Some(64)),
            (1, None),
            (17, None),
            (65, None),
        ] {
            let n = modulus(&mut rng, len, false);
            let (a, b) = (below(&mut rng, &n, 0), below(&mut rng, &n, 0));
            let mut t = vec![0u64; 2 * len];
            let mut out = vec![0u64; len];
            let product = of(|| mont_mul(&n, n0inv(&n), &mut out, &a, &b, &mut t));
            let product_tally = Tally {
                products: 1,
                squares: 0,
                copy,
            };
            assert_eq!(product, product_tally, "product, {len} words");
            let square = of(|| mont_sqr(&n, n0inv(&n), &mut out, &a, &mut t));
            let square_tally = Tally {
                products: 0,
                squares: 1,
                copy,
            };
            assert_eq!(square, square_tally, "square, {len} words");
        }
    }

    #[test]
    fn operands_of_another_width_leave_the_output_alone() {
        let n = [0xffff_ffff_ffff_ffc5u64, 1];
        let mut out = [7u64; 2];
        let mut t = [0u64; 4];
        mont_mul(&n, n0inv(&n), &mut out, &[1], &[1, 0], &mut t);
        mont_sqr(&n, n0inv(&n), &mut out, &[1], &mut t);
        assert_eq!(out, [7, 7]);
    }
}
