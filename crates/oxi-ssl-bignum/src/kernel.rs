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
//! Every other width from 16 words up, those of 3072-bit and larger moduli
//! among them, follows the same method with each column's bounds found at
//! run time: a column sums its products `a_i b_j`, or its cross products,
//! and then its products `m_i n_j`, each run in blocks of [`BLOCK`] that
//! the compiler unrolls into straight code, while the column's three
//! words stay in registers from one product to the next. From 20 words
//! up it took 1.05 to 1.5 times less time than the operand scanning loops
//! below, more the wider the operands, though it runs more instructions;
//! at 16 to 32 words the unrolled columns take 1.1 to 1.6 times less time
//! than it. The widths of 3072-, 4096-, and 8192-bit moduli (48, 64, and
//! 128 words) get their own copies of the loops, in which every length is
//! a constant: 2 to 4% fewer instructions, for 31 KiB of code.
//!
//! At 96 words, the width of a 6144-bit modulus, a product or square takes
//! one step of Karatsuba's method over its halves, whose products are
//! written out in digits below 2^64 (`crate::digits`), then the reduction
//! alone in the column loops.
//!
//! Below 16 words, products follow the separated operand scanning (SOS)
//! method of the same paper, which is faster there: the double-width
//! product first, then a word-by-word Montgomery reduction, with the same
//! dedicated square. Each row is a run of multiply-accumulates in fixed
//! blocks of [`BLOCK`] words, which the compiler unrolls without bounds
//! checks.
//!
//! Every loop runs a number of times set by the width alone.

use crate::{digits, limb};

/// Words per unrolled block of a multiply-accumulate row, and products per
/// unrolled block of a column.
const BLOCK: usize = 8;

/// The narrowest width that takes the column loops rather than the rows.
const COLUMNS_FROM: usize = 16;

/// The width whose products and squares take one step of Karatsuba's
/// method over plain products of their halves in digits
/// ([`digits::PLAIN_SHAPES`]): that of a 6144-bit modulus.
const KARATSUBA: usize = 96;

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
        || scanned::<32, false, Words32>(n, n0inv, out, a, b, t);
    if fixed {
    } else if len >= COLUMNS_FROM {
        columns_at::<false>(n, n0inv, out, a, b, t);
    } else {
        mul_rows(n, n0inv, out, a, b, t);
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
        || scanned::<32, true, Words32>(n, n0inv, out, a, a, t);
    if fixed {
    } else if len >= COLUMNS_FROM {
        columns_at::<true>(n, n0inv, out, a, a, t);
    } else {
        sqr_rows(n, n0inv, out, a, t);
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
    tally::record(SQUARE, tally::Kernel::Unrolled(N));
    let mut scan = Scan {
        sum: Column::ZERO,
        m,
        out,
    };
    W::columns::<SQUARE>(&mut scan, &Operands { n, n0inv, a, b });
    let Scan { sum, out, .. } = scan;
    finish(sum, n, out, spare);
    true
}

/// [`columns`], with a copy of its loops for each width of a 3072- to
/// 8192-bit modulus, in which every length is a constant.
fn columns_at<const SQUARE: bool>(
    n: &[u64],
    n0inv: u64,
    out: &mut [u64],
    a: &[u64],
    b: &[u64],
    t: &mut [u64],
) {
    macro_rules! widths {
        ($($width:literal)*) => {
            match n.len() {
                KARATSUBA => karatsuba::<SQUARE>(n, n0inv, out, a, b, t),
                $($width => columns_fixed::<$width, SQUARE>(n, n0inv, out, a, b, t),)*
                _ => columns::<SQUARE>(n, n0inv, out, a, b, t),
            }
        };
    }
    widths!(48 64 128);
}

/// [`mont_mul`], or [`mont_sqr`] when `SQUARE` (with `b` = `a`), at
/// [`KARATSUBA`] words: the product first, by one step of Karatsuba's
/// method (Knuth, The Art of Computer Programming, vol. 2, section 4.3.3),
/// then its Montgomery reduction by product scanning ([`reduce_scanned`]).
/// With `a = a1 B + a0` and `b = b1 B + b0` for `B` the halves' radix, `a b
/// = a1 b1 B^2 + (a0 b0 + a1 b1 - (a0 - a1)(b0 - b1)) B + a0 b0`: three
/// products of halves where the schoolbook takes four, each in 61-bit
/// digits written out ([`digits::plain_mul`]), which took 1.1 times less
/// time than these loops at 48 words, and for a square three squares. The differences are taken as magnitudes and signs, in constant
/// time. `t` holds the product. Never inlined, so its frame is not added
/// to the other widths' kernels'.
#[inline(never)]
fn karatsuba<const SQUARE: bool>(
    n: &[u64],
    n0inv: u64,
    out: &mut [u64],
    a: &[u64],
    b: &[u64],
    t: &mut [u64],
) {
    const HALF: usize = KARATSUBA / 2;
    let Some(product) = t.get_mut(..2 * KARATSUBA) else {
        return;
    };
    #[cfg(test)]
    tally::record(SQUARE, tally::Kernel::Karatsuba(KARATSUBA));
    // The halves' differences, then the reduction's spare result.
    let mut differences = [0u64; KARATSUBA];
    // The middle product, then the sum it becomes, a word wider, then the
    // reduction's multipliers.
    let mut middle = [0u64; KARATSUBA + 1];
    let (da, db) = differences.split_at_mut(HALF);
    let (a0, a1) = a.split_at(HALF);
    let (b0, b1) = b.split_at(HALF);
    let mut add_middle = limb::choice(difference(da, a0, a1));
    let (low, high) = product.split_at_mut(KARATSUBA);
    if SQUARE {
        half_product::<true>(low, a0, a0);
        half_product::<true>(high, a1, a1);
        half_product::<true>(&mut middle[..KARATSUBA], da, da);
        add_middle = subtle::Choice::from(0);
    } else {
        add_middle ^= limb::choice(difference(db, b0, b1));
        half_product::<false>(low, a0, b0);
        half_product::<false>(high, a1, b1);
        half_product::<false>(&mut middle[..KARATSUBA], da, db);
    }
    // middle = z0 + z2 - (a0 - a1)(b0 - b1), below 2^(64 L + 1): the
    // product of the differences' magnitudes is negated unless their signs
    // differ, and the sum taken modulo 2^(64 (L + 1)).
    limb::cond_negate(&mut middle, !add_middle);
    let carry = limb::add_assign(&mut middle[..KARATSUBA], low)
        + limb::add_assign(&mut middle[..KARATSUBA], high);
    middle[KARATSUBA] = middle[KARATSUBA].wrapping_add(carry);
    let mut carry = 0;
    for (word, &add) in product[HALF..].iter_mut().zip(&middle) {
        (*word, carry) = limb::adc(*word, add, carry);
    }
    for word in &mut product[HALF + KARATSUBA + 1..] {
        (*word, carry) = limb::adc(*word, 0, carry);
    }
    reduce_scanned(
        n,
        n0inv,
        out,
        product,
        &mut middle[..KARATSUBA],
        &mut differences,
    );
}

/// `out = x y` for `x` and `y` of half a [`KARATSUBA`] width, `out` of the
/// width, in 61-bit digits ([`digits::plain_mul`], or
/// [`digits::plain_sqr`] when `SQUARE`, with `y` = `x`). Never inlined,
/// so the three calls of a product share one frame on the stack.
#[inline(never)]
fn half_product<const SQUARE: bool>(out: &mut [u64], x: &[u64], y: &[u64]) {
    const SHAPE: digits::Shape = digits::PLAIN_SHAPES[0];
    let mut xd = [0u64; SHAPE.digits];
    let mut yd = [0u64; SHAPE.digits];
    let mut wide = [0u64; 2 * SHAPE.digits];
    digits::from_words(&mut xd, x, SHAPE.bits);
    if SQUARE {
        digits::plain_sqr(&mut wide, &xd);
    } else {
        digits::from_words(&mut yd, y, SHAPE.bits);
        digits::plain_mul(&mut wide, &xd, &yd);
    }
    digits::to_words(out, &wide, SHAPE.bits);
}

/// `out = |x - y|` over equal lengths; returns 1 when `x < y`.
fn difference(out: &mut [u64], x: &[u64], y: &[u64]) -> u64 {
    let mut borrow = 0;
    for ((o, &a), &b) in out.iter_mut().zip(x).zip(y) {
        (*o, borrow) = limb::sbb(a, b, borrow);
    }
    limb::cond_negate(out, limb::choice(borrow));
    borrow
}

/// `out = t / R mod n` for `t < n R` of twice `n`'s width, by product
/// scanning: column `k` adds word `k` of `t` and the products `m_j
/// n_(k-j)`, below `n`'s width finds `m_k`, and from it gives the result's
/// words. `m` and `spare` are scratch of `n`'s width, whatever they hold.
fn reduce_scanned(
    n: &[u64],
    n0inv: u64,
    out: &mut [u64],
    t: &[u64],
    m: &mut [u64],
    spare: &mut [u64],
) {
    let len = n.len();
    let mut sum = Column::ZERO;
    for k in 0..len {
        sum.add(t[k]);
        sum.dot(&m[..k], &n[1..=k]);
        let multiplier = sum.w0.wrapping_mul(n0inv);
        m[k] = multiplier;
        sum.mac(multiplier, n[0]);
        sum.shift();
    }
    for k in len..2 * len - 1 {
        let low = k + 1 - len;
        sum.add(t[k]);
        sum.dot(&m[low..], &n[low..]);
        out[k - len] = sum.shift();
    }
    sum.add(t[2 * len - 1]);
    finish(sum, n, out, spare);
}

/// [`columns`] at `N` words, a constant.
fn columns_fixed<const N: usize, const SQUARE: bool>(
    n: &[u64],
    n0inv: u64,
    out: &mut [u64],
    a: &[u64],
    b: &[u64],
    t: &mut [u64],
) {
    let (Ok(n), Ok(out), Ok(a), Ok(b), Some(t)) = (
        <&[u64; N]>::try_from(n),
        <&mut [u64; N]>::try_from(out),
        <&[u64; N]>::try_from(a),
        <&[u64; N]>::try_from(b),
        t.get_mut(..2 * N),
    ) else {
        return;
    };
    #[cfg(test)]
    tally::record(SQUARE, tally::Kernel::ColumnsAt(N));
    columns_body::<SQUARE>(n, n0inv, out, a, b, t);
}

/// [`mont_mul`], or [`mont_sqr`] when `SQUARE` (with `b` = `a`), by product
/// scanning at any width, with each column's bounds found at run time; all
/// operands of `n`'s width and `t` of twice it, which holds the multipliers
/// `m_k` and the result less `n`.
///
/// Columns 0 to `L - 1` each find their multiplier `m_k`; columns `L` to
/// `2 L - 2` each give word `k - L` of the result. A column's products pair
/// a run of one operand read up with a run of the other read down, over
/// indexes set by `k` and `L` alone.
fn columns<const SQUARE: bool>(
    n: &[u64],
    n0inv: u64,
    out: &mut [u64],
    a: &[u64],
    b: &[u64],
    t: &mut [u64],
) {
    #[cfg(test)]
    tally::record(SQUARE, tally::Kernel::Columns);
    columns_body::<SQUARE>(n, n0inv, out, a, b, t);
}

/// The body of [`columns`], inlined into each copy.
#[inline(always)]
fn columns_body<const SQUARE: bool>(
    n: &[u64],
    n0inv: u64,
    out: &mut [u64],
    a: &[u64],
    b: &[u64],
    t: &mut [u64],
) {
    let len = n.len();
    let (m, spare) = t.split_at_mut(len);
    let mut sum = Column::ZERO;
    for k in 0..len {
        if SQUARE {
            sum.square_terms(a, 0, k);
        } else {
            sum.dot(&a[..=k], &b[..=k]);
        }
        sum.dot(&m[..k], &n[1..=k]);
        let multiplier = sum.w0.wrapping_mul(n0inv);
        m[k] = multiplier;
        sum.mac(multiplier, n[0]);
        sum.shift();
    }
    for k in len..2 * len - 1 {
        let low = k + 1 - len;
        if SQUARE {
            sum.square_terms(a, low, k);
        } else {
            sum.dot(&a[low..], &b[low..]);
        }
        sum.dot(&m[low..], &n[low..]);
        out[k - len] = sum.shift();
    }
    finish(sum, n, out, spare);
}

/// The end of a product scanning product: the last column's word into the
/// top word of `out`, and `n` subtracted unless that borrows past the carry
/// left above it. The result is below `2 n` before the subtraction.
#[inline(always)]
fn finish(mut sum: Column, n: &[u64], out: &mut [u64], spare: &mut [u64]) {
    if let Some(word) = out.last_mut() {
        *word = sum.shift();
    }
    let top = sum.shift();
    spare.copy_from_slice(out);
    let borrow = limb::sub_assign(spare, n);
    limb::cond_assign(out, spare, !limb::choice((1 ^ top) & borrow));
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

    /// Adds `x_t y_(l - 1 - t)` for each `t`, over `x` and `y` of one length
    /// `l`: a run of a column's products, `x` read up and `y` down, in
    /// unrolled blocks of [`BLOCK`] products.
    #[inline(always)]
    fn dot(&mut self, x: &[u64], y: &[u64]) {
        let (x_blocks, x_rest) = x.as_chunks::<BLOCK>();
        let (y_rest, y_blocks) = y.as_rchunks::<BLOCK>();
        for (xs, ys) in x_blocks.iter().zip(y_blocks.iter().rev()) {
            for (&xv, &yv) in xs.iter().zip(ys.iter().rev()) {
                self.mac(xv, yv);
            }
        }
        for (&xv, &yv) in x_rest.iter().zip(y_rest.iter().rev()) {
            self.mac(xv, yv);
        }
    }

    /// Adds the square's terms of column `k`, whose first index is `low`:
    /// twice each cross product `a_i a_(k-i)` with `i < k - i`, and
    /// `a_(k/2)^2` when `k` is even.
    #[inline(always)]
    fn square_terms(&mut self, a: &[u64], low: usize, k: usize) {
        let middle = k.div_ceil(2);
        let mut cross = Self::ZERO;
        if low < middle {
            cross.dot(&a[low..middle], &a[k + 1 - middle..=k - low]);
        }
        self.add_twice(cross);
        if k.is_multiple_of(2) {
            self.mac(a[k / 2], a[k / 2]);
        }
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

    /// Adds `x`.
    #[inline(always)]
    fn add(&mut self, x: u64) {
        let low = u128::from(self.w0) + u128::from(x);
        self.w0 = low as u64;
        let high = u128::from(self.w1) + (low >> 64);
        self.w1 = high as u64;
        self.w2 = self.w2.wrapping_add((high >> 64) as u64);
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

/// [`mont_mul`] below [`COLUMNS_FROM`] words, by operand scanning.
fn mul_rows(n: &[u64], n0inv: u64, out: &mut [u64], a: &[u64], b: &[u64], t: &mut [u64]) {
    #[cfg(test)]
    tally::record(false, tally::Kernel::Rows);
    mul_words(n, n0inv, out, a, b, t);
}

/// [`mont_sqr`] below [`COLUMNS_FROM`] words, by operand scanning.
fn sqr_rows(n: &[u64], n0inv: u64, out: &mut [u64], a: &[u64], t: &mut [u64]) {
    #[cfg(test)]
    tally::record(true, tally::Kernel::Rows);
    sqr_words(n, n0inv, out, a, t);
}

/// The body of [`mul_rows`].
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

/// The body of [`sqr_rows`].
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
/// only, so that they hold the speed choices no output shows: which kernel
/// a width reaches, and how many products and squares an exponentiation
/// takes.
#[cfg(test)]
pub(crate) mod tally {
    use core::cell::Cell;

    /// A kernel of products and squares.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) enum Kernel {
        /// No call yet.
        #[default]
        None,
        /// The unrolled columns of one width.
        Unrolled(usize),
        /// The column loops of any width.
        Columns,
        /// The column loops' copy for one width.
        ColumnsAt(usize),
        /// The operand scanning rows below [`super::COLUMNS_FROM`] words.
        Rows,
        /// The kernels in digits of one shape, by its digit count
        /// ([`crate::digits`]).
        Digits(usize),
        /// Karatsuba's step over plain products in digits, by width.
        Karatsuba(usize),
    }

    /// The calls one piece of work made.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) struct Tally {
        /// Montgomery products.
        pub(crate) products: usize,
        /// Montgomery squares.
        pub(crate) squares: usize,
        /// The kernel the last call ran in.
        pub(crate) kernel: Kernel,
    }

    std::thread_local! {
        static CALLS: Cell<Tally> = const {
            Cell::new(Tally { products: 0, squares: 0, kernel: Kernel::None })
        };
    }

    pub(crate) fn record(square: bool, kernel: Kernel) {
        CALLS.with(|calls| {
            let mut tally = calls.get();
            if square {
                tally.squares += 1;
            } else {
                tally.products += 1;
            }
            tally.kernel = kernel;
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
    use super::tally::{Kernel, Tally, of};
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
    fn products_and_squares_match_the_reference_at_every_width_to_64_and_past() {
        let mut rng = Xorshift(0x0123_4567_89ab_cdef);
        for len in (1..=64).chain([65, 80, 96, 127, 128]) {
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
        for len in [1, 7, 16, 17, 32, 64, KARATSUBA] {
            let n = modulus(&mut rng, len, false);
            let a = vec![u64::MAX; len];
            let b = below(&mut rng, &n, 2);
            let mut t = vec![0u64; 2 * len];
            let mut out = vec![0u64; len];
            mont_mul(&n, n0inv(&n), &mut out, &a, &b, &mut t);
            assert_eq!(out, reference(&n, &a, &b), "{len} words");
        }
    }

    /// Karatsuba's step takes the halves' differences as magnitudes and
    /// signs: equal halves, and each half above the other, in either factor.
    #[test]
    fn the_karatsuba_step_takes_each_sign_of_the_halves_differences() {
        let mut rng = Xorshift(0x6b61_7261);
        let half = KARATSUBA / 2;
        let n = modulus(&mut rng, KARATSUBA, false);
        // Below `n` whatever the low half holds, the top word being below
        // `n`'s: halves equal, the low one below the high, then above it.
        let shaped = |rng: &mut Xorshift, order: usize| {
            let mut x = below(rng, &n, 0);
            let (low, high) = x.split_at_mut(half);
            match order {
                0 => low.copy_from_slice(high),
                1 => low.fill(0),
                _ => low.fill(u64::MAX),
            }
            x
        };
        let mut t = vec![0u64; 2 * KARATSUBA];
        let mut out = vec![0u64; KARATSUBA];
        for i in 0..3 {
            for j in 0..3 {
                let (a, b) = (shaped(&mut rng, i), shaped(&mut rng, j));
                mont_mul(&n, n0inv(&n), &mut out, &a, &b, &mut t);
                assert_eq!(out, reference(&n, &a, &b), "mul, halves {i} and {j}");
            }
            let a = shaped(&mut rng, i);
            mont_sqr(&n, n0inv(&n), &mut out, &a, &mut t);
            assert_eq!(out, reference(&n, &a, &a), "sqr, halves {i}");
        }
    }

    /// Each width with unrolled columns reaches them, for products and
    /// squares alike; every other width from 16 words takes the column
    /// loops, and narrower ones the rows.
    #[test]
    fn each_width_reaches_its_kernel() {
        let mut rng = Xorshift(0x0d15_ba7c);
        for (len, kernel) in [
            (16, Kernel::Unrolled(16)),
            (24, Kernel::Unrolled(24)),
            (32, Kernel::Unrolled(32)),
            (17, Kernel::Columns),
            (40, Kernel::Columns),
            (48, Kernel::ColumnsAt(48)),
            (64, Kernel::ColumnsAt(64)),
            (96, Kernel::Karatsuba(96)),
            (128, Kernel::ColumnsAt(128)),
            (1, Kernel::Rows),
            (15, Kernel::Rows),
        ] {
            let n = modulus(&mut rng, len, false);
            let (a, b) = (below(&mut rng, &n, 0), below(&mut rng, &n, 0));
            let mut t = vec![0u64; 2 * len];
            let mut out = vec![0u64; len];
            let product = of(|| mont_mul(&n, n0inv(&n), &mut out, &a, &b, &mut t));
            let product_tally = Tally {
                products: 1,
                squares: 0,
                kernel,
            };
            assert_eq!(product, product_tally, "product, {len} words");
            let square = of(|| mont_sqr(&n, n0inv(&n), &mut out, &a, &mut t));
            let square_tally = Tally {
                products: 0,
                squares: 1,
                kernel,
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
