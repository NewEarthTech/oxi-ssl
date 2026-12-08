//! Points in projective coordinates with the complete addition of Renes,
//! Costello, and Batina, "Complete addition formulas for prime order elliptic
//! curves" (EUROCRYPT 2016), Algorithm 4 for `a = -3`, which has no
//! exceptional cases: the identity, doubling, and `P + (-P)` all take the
//! same steps, so no branch depends on the points. Runs of doublings and
//! most additions go in Jacobian coordinates, whose formulas are cheaper
//! and not complete; each use says why its exceptions cannot come up.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

use super::curves::{Fe, Params, Scalar, field_constant};
use super::residue::{Modulus, sqrt_exponent};
use super::secret::SecretScalar;
use crate::reveal::reveal;

/// A point `(X : Y : Z)` standing for the affine point `(X/Z, Y/Z)`, or the
/// identity when `Z = 0`.
#[derive(Clone, Copy)]
pub(crate) struct Projective<C: Params<N>, const N: usize> {
    x: Fe<C, N>,
    y: Fe<C, N>,
    z: Fe<C, N>,
}

/// A point other than the identity, in affine coordinates.
#[derive(Clone, Copy)]
pub(crate) struct Affine<C: Params<N>, const N: usize> {
    x: Fe<C, N>,
    y: Fe<C, N>,
}

impl<C: Params<N>, const N: usize> Projective<C, N> {
    const B: Fe<C, N> = field_constant::<C, N>(C::B);

    #[cfg(test)]
    pub(crate) const IDENTITY: Self = Self {
        x: Fe::<C, N>::ZERO,
        y: Fe::<C, N>::ONE,
        z: Fe::<C, N>::ZERO,
    };

    #[cfg(test)]
    pub(crate) const GENERATOR: Self = Self {
        x: field_constant::<C, N>(C::GX),
        y: field_constant::<C, N>(C::GY),
        z: Fe::<C, N>::ONE,
    };

    pub(crate) fn is_identity(&self) -> Choice {
        self.z.is_zero()
    }

    /// Algorithm 4: complete addition. Wipes its temporaries, which hold
    /// secrets when a point does.
    pub(crate) fn add(&self, rhs: &Self) -> Self {
        let b = Self::B;
        let (x1, y1, z1) = (&self.x, &self.y, &self.z);
        let (x2, y2, z2) = (&rhs.x, &rhs.y, &rhs.z);
        let mut t0 = x1.mul(x2);
        let mut t1 = y1.mul(y2);
        let mut t2 = z1.mul(z2);
        let mut t3 = x1.add(y1);
        let mut t4 = x2.add(y2);
        t3 = t3.mul(&t4);
        t4 = t0.add(&t1);
        t3 = t3.sub(&t4);
        t4 = y1.add(z1);
        let mut x3 = y2.add(z2);
        t4 = t4.mul(&x3);
        x3 = t1.add(&t2);
        t4 = t4.sub(&x3);
        x3 = x1.add(z1);
        let mut y3 = x2.add(z2);
        x3 = x3.mul(&y3);
        y3 = t0.add(&t2);
        y3 = x3.sub(&y3);
        let mut z3 = b.mul(&t2);
        x3 = y3.sub(&z3);
        z3 = x3.double();
        x3 = x3.add(&z3);
        z3 = t1.sub(&x3);
        x3 = t1.add(&x3);
        y3 = b.mul(&y3);
        t1 = t2.double();
        t2 = t1.add(&t2);
        y3 = y3.sub(&t2);
        y3 = y3.sub(&t0);
        t1 = y3.double();
        y3 = t1.add(&y3);
        t1 = t0.double();
        t0 = t1.add(&t0);
        t0 = t0.sub(&t2);
        t1 = t4.mul(&y3);
        t2 = t0.mul(&y3);
        y3 = x3.mul(&z3);
        y3 = y3.add(&t2);
        x3 = t3.mul(&x3);
        x3 = x3.sub(&t1);
        z3 = t4.mul(&z3);
        t1 = t3.mul(&t0);
        z3 = z3.add(&t1);
        let sum = Self {
            x: x3,
            y: y3,
            z: z3,
        };
        for t in [
            &mut t0, &mut t1, &mut t2, &mut t3, &mut t4, &mut x3, &mut y3, &mut z3,
        ] {
            t.zeroize();
        }
        sum
    }

    /// `k * self` with signed 5-bit windows: five doublings and one addition
    /// per digit, whatever its value, over a table of `1..=16` times `self`,
    /// in Jacobian coordinates. Each lookup reads all 16 entries, and a
    /// negative digit negates the entry by a select. The Jacobian addition
    /// is not complete, and each case it gets wrong is kept out:
    /// - a zero digit adds the identity, and a select keeps the accumulator;
    /// - while every digit read is zero, the accumulator is the identity,
    ///   and a select takes the entry;
    /// - the accumulator is plus or minus the entry: before the last digit,
    ///   the accumulator is `32 a self` for the value `a` of the digits read
    ///   so far, with `0 < 32 a < n - 16`, and the entry is `d self` with
    ///   `0 < |d| <= 16`, so `32 a = ±d mod n` cannot hold. The last digit
    ///   is added by the complete projective formulas, which take that case
    ///   (it comes up for `k` below 33 and above `n - 33`).
    ///
    /// The digits, the accumulator, and the selected entry are wiped before
    /// it returns; the caller wipes the product. The table holds multiples
    /// of `self`, which is public wherever this is used and not the identity.
    pub(crate) fn mul(&self, k: &SecretScalar<C, N>) -> Self {
        let table = Jacobian::window_table(self);
        let mut digits = [0i8; MAX_DIGITS];
        let digits = &mut digits[..digit_count::<C, N>()];
        signed_digits(k, digits);
        let top = digits.len() - 1;
        let mut acc = Jacobian::IDENTITY;
        let mut entry = Jacobian::IDENTITY;
        Jacobian::select(&table, digits[top], &mut acc);
        let mut at_identity = digits[top].ct_eq(&0);
        for &digit in digits[1..top].iter().rev() {
            for _ in 0..WINDOW {
                acc.double();
            }
            Jacobian::select(&table, digit, &mut entry);
            let zero = digit.ct_eq(&0);
            let mut sum = acc.add(&entry);
            sum.conditional_assign(&entry, at_identity);
            acc.conditional_assign(&sum, !zero);
            at_identity &= zero;
            sum.zeroize();
        }
        for _ in 0..WINDOW {
            acc.double();
        }
        Jacobian::select(&table, digits[0], &mut entry);
        let mut last = [acc.to_projective(), entry.to_projective()];
        let product = last[0].add(&last[1]);
        digits.zeroize();
        acc.zeroize();
        entry.zeroize();
        last.zeroize();
        product
    }

    /// `k G` with the fixed-base comb of Lim and Lee ("More flexible
    /// exponentiation with precomputation", CRYPTO 1994) over signed 5-bit
    /// digits: digit `4 r + t` of `k` has weight `2^(20 r) 2^(5 t)`, so for
    /// each tooth `t` from the top, five doublings and then one mixed
    /// addition per row `r` of the table [`Params::BASE`], whose row `r`
    /// holds `1..=16` times `2^(20 r) G`. Every step runs whatever the digit:
    /// a lookup that reads all 16 entries, a negation by select, and an
    /// addition whose sum a zero digit discards by select.
    ///
    /// The comb runs on `k' = min(k, n - k)`, negating the product when it
    /// took `n - k`, and adds in Jacobian coordinates, whose mixed addition
    /// is not complete; the cases it gets wrong cannot come up. Before an
    /// entry `d 2^(20 r) G` of tooth `t`, the accumulator is `T G`, where
    /// `2^(5 t) T` is the sum of `d_i 2^(5 i)` over the digits `i` added so
    /// far, which never include digit `4 r + t`. With `k' <= (n - 1) / 2`
    /// and the digits' bounds, `|T|` stays below `n / 2 + 2^(20 r + 5)`, so
    /// `T = ±d 2^(20 r) mod n` would make them equal as integers, which a
    /// signed radix-32 sum of digits of size at most 16 that leaves out
    /// position `4 r` cannot be, unless `d` is zero. `T` is zero only while
    /// every digit added was zero, and then a select takes the entry.
    ///
    /// Wipes `k'`, the digits, the accumulator, and the entries; the caller
    /// wipes the product.
    pub(crate) fn mul_base(k: &SecretScalar<C, N>) -> Self {
        let rows = C::BASE;
        let (folded, negated) = k.fold_half();
        let mut digits = [0i8; MAX_DIGITS];
        let digits = &mut digits[..TEETH * rows.len()];
        signed_digits(&folded, digits);
        drop(folded);
        let mut entry = Affine::ZERO;
        let mut acc = Jacobian::IDENTITY;
        let mut at_identity = Choice::from(1);
        for tooth in (0..TEETH).rev() {
            if tooth + 1 < TEETH {
                for _ in 0..WINDOW {
                    acc.double();
                }
            }
            for (row, entries) in rows.iter().enumerate() {
                let zero = Affine::select(entries, digits[TEETH * row + tooth], &mut entry);
                let mut sum = acc.add_affine(&entry);
                sum.conditional_assign(&Jacobian::from_affine(&entry), at_identity);
                acc.conditional_assign(&sum, !zero);
                at_identity &= zero;
                sum.zeroize();
            }
        }
        let mut product = acc.to_projective();
        let flipped = product.y.neg();
        product.y.conditional_assign(&flipped, negated);
        digits.zeroize();
        acc.zeroize();
        entry.zeroize();
        product
    }

    /// `a G + b q` for public `a`, `b`, and `q`, in variable time: one chain
    /// of doublings with an addition at each nonzero digit of the width-5
    /// NAFs of `a` and `b`, which are odd and below 16 in size (the
    /// interleaved method of Hankerson, Menezes, and Vanstone, "Guide to
    /// Elliptic Curve Cryptography", 2004, section 3.3), in Jacobian
    /// coordinates. The odd multiples of `G` come from the first row of
    /// [`Params::BASE`], affine. Only ECDSA verification calls this; nothing
    /// it sees is secret, so the cases the Jacobian formulas get wrong are
    /// branched around.
    pub(crate) fn mul_base_add_public(a: &Scalar<C, N>, q: &Self, b: &Scalar<C, N>) -> Self {
        let mut naf_a = [0i8; MAX_NAF];
        let mut naf_b = [0i8; MAX_NAF];
        let len = width5_naf(a.canonical(), &mut naf_a).max(width5_naf(b.canonical(), &mut naf_b));
        let first = Jacobian::from_projective(q);
        let mut twice = first.clone();
        twice.double();
        let mut odd = [Jacobian::IDENTITY; 8];
        odd[0] = first;
        for i in 1..odd.len() {
            odd[i] = odd[i - 1].add_public(&twice);
        }
        let base = &C::BASE[0];
        let mut acc = Jacobian::IDENTITY;
        let mut started = false;
        for (&digit_a, &digit_b) in naf_a[..len].iter().zip(&naf_b[..len]).rev() {
            if started {
                acc.double();
            }
            if digit_a != 0 {
                let [x, y] = base[usize::from(digit_a.unsigned_abs()) - 1];
                let mut entry = Affine {
                    x: Fe::<C, N>::from_montgomery(x),
                    y: Fe::<C, N>::from_montgomery(y),
                };
                if digit_a < 0 {
                    entry.y = entry.y.neg();
                }
                acc = acc.add_affine_public(&entry);
                started = true;
            }
            if digit_b != 0 {
                let mut entry = odd[usize::from(digit_b.unsigned_abs()) / 2].clone();
                if digit_b < 0 {
                    entry.y = entry.y.neg();
                }
                acc = acc.add_public(&entry);
                started = true;
            }
        }
        acc.to_projective()
    }

    /// Whether the affine x-coordinate is `x`: `X = x Z` with `Z` nonzero.
    /// No inversion; for public points.
    pub(crate) fn has_affine_x(&self, x: &Fe<C, N>) -> bool {
        bool::from(!self.is_identity() & self.x.ct_eq(&x.mul(&self.z)))
    }

    /// Writes the affine form into `out` and says whether there is one: the
    /// identity has none, and `out` is then zero. Wipes `1 / Z`. Whether the
    /// point is the identity is the one outcome that shows
    /// ([`reveal`]): no valid key or nonce makes it, and every
    /// caller reports it as an error. It comes back apart from the
    /// coordinates, so that a caller branches on it alone.
    pub(crate) fn affine_into(&self, out: &mut Affine<C, N>) -> bool {
        let mut z_inverse = self.z.invert();
        out.x = self.x.mul(&z_inverse);
        out.y = self.y.mul(&z_inverse);
        z_inverse.zeroize();
        !reveal(self.is_identity())
    }

    /// The affine form, or None for the point at infinity.
    #[cfg(test)]
    pub(crate) fn affine(&self) -> Option<Affine<C, N>> {
        let mut affine = Affine::ZERO;
        self.affine_into(&mut affine).then_some(affine)
    }
}

impl<C: Params<N>, const N: usize> Zeroize for Projective<C, N> {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

impl<C: Params<N>, const N: usize> ConditionallySelectable for Projective<C, N> {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self {
            x: Fe::<C, N>::conditional_select(&a.x, &b.x, choice),
            y: Fe::<C, N>::conditional_select(&a.y, &b.y, choice),
            z: Fe::<C, N>::conditional_select(&a.z, &b.z, choice),
        }
    }
}

/// A point `(X : Y : Z)` in Jacobian coordinates, standing for the affine
/// point `(X/Z^2, Y/Z^3)`, or the identity when `Z = 0` (Hankerson, Menezes,
/// and Vanstone, "Guide to Elliptic Curve Cryptography", 2004, section
/// 3.2.2). Runs of doublings, the windowed multiplication, and verification
/// use it. Its addition is not complete: each caller shows why the cases it
/// gets wrong cannot reach it, or branches around them on public data.
#[derive(Clone)]
struct Jacobian<C: Params<N>, const N: usize> {
    x: Fe<C, N>,
    y: Fe<C, N>,
    z: Fe<C, N>,
}

impl<C: Params<N>, const N: usize> Jacobian<C, N> {
    /// `(1 : 1 : 0)`, the identity as [`Jacobian::from_projective`] makes
    /// it, which doubling keeps.
    const IDENTITY: Self = Self {
        x: Fe::<C, N>::ONE,
        y: Fe::<C, N>::ONE,
        z: Fe::<C, N>::ZERO,
    };

    /// `[1, 2, ..., 16] * p`, each even multiple by a doubling and each odd
    /// one by adding `p` to `i p` with `2 <= i <= 15`, which for `p` other
    /// than the identity is neither `p`, `-p`, nor the identity. `p` is
    /// public wherever this is used.
    fn window_table(p: &Projective<C, N>) -> [Self; 16] {
        let first = Self::from_projective(p);
        let mut table = [Self::IDENTITY; 16];
        table[0] = first.clone();
        for i in 1..table.len() {
            table[i] = if i % 2 == 1 {
                let mut doubled = table[i / 2].clone();
                doubled.double();
                doubled
            } else {
                table[i - 1].add(&first)
            };
        }
        table
    }

    /// Sets `out` to `digit` times the point of `table`, reading every
    /// entry: the identity for a zero digit, and the entry negated for a
    /// negative one.
    fn select(table: &[Self; 16], digit: i8, out: &mut Self) {
        let (negative, magnitude) = sign_and_magnitude(digit);
        let mut masks = entry_masks(magnitude);
        out.x = Fe::<C, N>::ZERO;
        out.y = Fe::<C, N>::ZERO;
        out.z = Fe::<C, N>::ZERO;
        for (entry, &mask) in table.iter().zip(&masks) {
            out.x.or_masked(&entry.x, mask);
            out.y.or_masked(&entry.y, mask);
            out.z.or_masked(&entry.z, mask);
        }
        masks.zeroize();
        out.conditional_assign(&Self::IDENTITY, magnitude.ct_eq(&0));
        let negated = out.y.neg();
        out.y.conditional_assign(&negated, negative);
    }

    /// The point `(x : y : 1)`.
    fn from_affine(p: &Affine<C, N>) -> Self {
        Self {
            x: p.x,
            y: p.y,
            z: Fe::<C, N>::ONE,
        }
    }

    /// `self + rhs` for an affine `rhs`, eight multiplications and three
    /// squarings: [`Jacobian::combine`] with `U1 = X1`, `S1 = Y1`, and
    /// `Z2 = 1`. Wrong when `self` is the identity or the two are equal or
    /// opposite. Wipes its temporaries.
    fn add_affine(&self, rhs: &Affine<C, N>) -> Self {
        let mut z1z1 = self.z.square();
        let mut u2 = rhs.x.mul(&z1z1);
        let mut s2 = rhs.y.mul(&self.z).mul(&z1z1);
        let sum = Self::combine(&self.x, &u2, &self.y, &s2, &self.z);
        for t in [&mut z1z1, &mut u2, &mut s2] {
            t.zeroize();
        }
        sum
    }

    fn conditional_assign(&mut self, other: &Self, choice: Choice) {
        self.x.conditional_assign(&other.x, choice);
        self.y.conditional_assign(&other.y, choice);
        self.z.conditional_assign(&other.z, choice);
    }

    /// `self + rhs` by the addition of Cohen, Miyaji, and Ono ("Efficient
    /// elliptic curve exponentiation using mixed coordinates", ASIACRYPT
    /// 1998), twelve multiplications and four squarings. Wrong when either
    /// point is the identity or the two are equal or opposite. Wipes its
    /// temporaries.
    fn add(&self, rhs: &Self) -> Self {
        let mut z1z1 = self.z.square();
        let mut z2z2 = rhs.z.square();
        let mut u1 = self.x.mul(&z2z2);
        let mut u2 = rhs.x.mul(&z1z1);
        let mut s1 = self.y.mul(&rhs.z).mul(&z2z2);
        let mut s2 = rhs.y.mul(&self.z).mul(&z1z1);
        let mut z = self.z.mul(&rhs.z);
        let sum = Self::combine(&u1, &u2, &s1, &s2, &z);
        for t in [
            &mut z1z1, &mut z2z2, &mut u1, &mut u2, &mut s1, &mut s2, &mut z,
        ] {
            t.zeroize();
        }
        sum
    }

    /// The sum of the two points that `U1 = X1 Z2^2`, `U2 = X2 Z1^2`,
    /// `S1 = Y1 Z2^3`, `S2 = Y2 Z1^3`, and `Z1 Z2` come from: with
    /// `H = U2 - U1` and `r = S2 - S1`, `X3 = r^2 - H^3 - 2 U1 H^2`,
    /// `Y3 = r (U1 H^2 - X3) - S1 H^3`, and `Z3 = Z1 Z2 H`. Wipes its
    /// temporaries.
    fn combine(u1: &Fe<C, N>, u2: &Fe<C, N>, s1: &Fe<C, N>, s2: &Fe<C, N>, z: &Fe<C, N>) -> Self {
        let mut h = u2.sub(u1);
        let mut r = s2.sub(s1);
        let mut hh = h.square();
        let mut hhh = hh.mul(&h);
        let mut v = u1.mul(&hh);
        let x = r.square().sub(&hhh).sub(&v.double());
        let y = r.mul(&v.sub(&x)).sub(&s1.mul(&hhh));
        let sum = Self { x, y, z: z.mul(&h) };
        for t in [&mut h, &mut r, &mut hh, &mut hhh, &mut v] {
            t.zeroize();
        }
        sum
    }

    /// `self + rhs` for public points, in variable time: the identity on
    /// either side returns the other, and equal or opposite points, which
    /// make `H` zero, double or give the identity.
    fn add_public(&self, rhs: &Self) -> Self {
        if self.z.is_zero_vartime() {
            return rhs.clone();
        }
        if rhs.z.is_zero_vartime() {
            return self.clone();
        }
        let z1z1 = self.z.square();
        let z2z2 = rhs.z.square();
        let u1 = self.x.mul(&z2z2);
        let u2 = rhs.x.mul(&z1z1);
        let s1 = self.y.mul(&rhs.z).mul(&z2z2);
        let s2 = rhs.y.mul(&self.z).mul(&z1z1);
        self.sum_public(&u1, &u2, &s1, &s2, &self.z.mul(&rhs.z))
    }

    /// `self + rhs` for public points, `rhs` affine, in variable time, as
    /// [`Jacobian::add_public`]: with `Z2 = 1`, `U1 = X1` and `S1 = Y1`,
    /// eight multiplications and three squarings.
    fn add_affine_public(&self, rhs: &Affine<C, N>) -> Self {
        if self.z.is_zero_vartime() {
            return Self {
                x: rhs.x,
                y: rhs.y,
                z: Fe::<C, N>::ONE,
            };
        }
        let z1z1 = self.z.square();
        let u2 = rhs.x.mul(&z1z1);
        let s2 = rhs.y.mul(&self.z).mul(&z1z1);
        self.sum_public(&self.x, &u2, &self.y, &s2, &self.z)
    }

    /// [`Jacobian::combine`] for public points, with the case `H = 0`
    /// branched out: `self` doubled when `r` is zero too, the identity
    /// otherwise.
    fn sum_public(
        &self,
        u1: &Fe<C, N>,
        u2: &Fe<C, N>,
        s1: &Fe<C, N>,
        s2: &Fe<C, N>,
        z: &Fe<C, N>,
    ) -> Self {
        if u2.sub(u1).is_zero_vartime() {
            if s2.sub(s1).is_zero_vartime() {
                let mut doubled = self.clone();
                doubled.double();
                return doubled;
            }
            return Self::IDENTITY;
        }
        Self::combine(u1, u2, s1, s2, z)
    }

    /// `(X Z : Y Z^2 : Z)`, which stands for the same point. The identity,
    /// `(0 : Y : 0)` in projective coordinates, would map to `(0 : 0 : 0)`,
    /// which is no point; it becomes `(1 : 1 : 0)` by select instead, a
    /// point of the curve at `Z = 0` (`Y^2 = X^3`) that doubling keeps.
    fn from_projective(p: &Projective<C, N>) -> Self {
        let mut zz = p.z.square();
        let mut point = Self {
            x: p.x.mul(&p.z),
            y: p.y.mul(&zz),
            z: p.z,
        };
        let identity = p.z.is_zero();
        point.x.conditional_assign(&Fe::<C, N>::ONE, identity);
        point.y.conditional_assign(&Fe::<C, N>::ONE, identity);
        zz.zeroize();
        point
    }

    /// `(X Z : Y : Z^3)` in projective coordinates; `(1 : 1 : 0)` maps to
    /// the projective identity `(0 : 1 : 0)`.
    fn to_projective(&self) -> Projective<C, N> {
        let mut zz = self.z.square();
        let point = Projective {
            x: self.x.mul(&self.z),
            y: self.y,
            z: zz.mul(&self.z),
        };
        zz.zeroize();
        point
    }

    /// Doubles in place, for `a = -3`: with `M = 3 (X - Z^2)(X + Z^2)` and
    /// `S = 4 X Y^2`, `X3 = M^2 - 2 S`, `Y3 = M (S - X3) - 8 Y^4`, and
    /// `Z3 = 2 Y Z`, four multiplications and four squarings. A curve of
    /// prime order has no point with `Y = 0` but the identity, so `Z3` is
    /// zero only when `Z` is, and `(1 : 1 : 0)` doubles to itself: no input
    /// is exceptional. Wipes its temporaries.
    fn double(&mut self) {
        let mut zz = self.z.square();
        let mut t0 = self.x.sub(&zz);
        let mut t1 = self.x.add(&zz);
        let mut m = t0.mul(&t1);
        m = m.double().add(&m);
        let mut yy = self.y.square();
        let mut s = self.x.mul(&yy).mul_pow2(2);
        t0 = s.double();
        let mut x3 = m.square().sub(&t0);
        let mut eight_y4 = yy.square().mul_pow2(3);
        self.z = self.y.mul(&self.z).double();
        t1 = s.sub(&x3);
        self.y = m.mul(&t1).sub(&eight_y4);
        self.x = x3;
        for t in [
            &mut zz,
            &mut t0,
            &mut t1,
            &mut m,
            &mut yy,
            &mut s,
            &mut x3,
            &mut eight_y4,
        ] {
            t.zeroize();
        }
    }
}

impl<C: Params<N>, const N: usize> Zeroize for Jacobian<C, N> {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

/// The window width of the signed digits, and the comb's number of teeth.
const WINDOW: usize = 5;
const TEETH: usize = 4;

/// Room for the most signed digits any curve needs: P-521's comb reads 108.
const MAX_DIGITS: usize = 108;

/// Room for the longest width-5 NAF of a scalar: one digit per bit of
/// P-521's order, and one more.
const MAX_NAF: usize = 522;

/// The number of signed 5-bit digits of an order-length scalar, with room
/// for the last digit's carry.
const fn digit_count<C: Params<N>, const N: usize>() -> usize {
    (<C::Order as Modulus<N>>::BITS + 1).div_ceil(WINDOW)
}

/// Writes the signed radix-32 digits of `k`, least significant first: each
/// `d_i` is in `[-16, 16]` and `k = sum d_i 32^i`. A window value above 16
/// becomes `value - 32` and carries one into the next window. The value of
/// `k` decides no branch or index; the carry is exact arithmetic. `digits`
/// must cover the order's bits and one more.
fn signed_digits<C: Params<N>, const N: usize>(k: &SecretScalar<C, N>, digits: &mut [i8]) {
    let len = C::CURVE.order_len();
    let mut bytes = [0u8; 72];
    k.write_be_bytes(&mut bytes[..len]);
    let mut carry = 0u8;
    for (i, digit) in digits.iter_mut().enumerate() {
        let bit = WINDOW * i;
        let byte = |j: usize| if j < len { bytes[len - 1 - j] } else { 0 };
        let pair = u16::from(byte(bit / 8)) | (u16::from(byte(bit / 8 + 1)) << 8);
        let value = ((pair >> (bit % 8)) & 0x1f) as u8 + carry;
        carry = (value + 15) >> 5;
        *digit = value as i8 - (carry << 5) as i8;
    }
    bytes.zeroize();
}

/// The mask of each of the 16 entries of a table row, all ones for the
/// entry at position `magnitude` (from 1 to 16) and zero for the others,
/// none for 0. `subtle` makes one mask from each of the five bits of
/// `magnitude`, and an entry's mask is the AND, over the bits of its
/// position, of that bit's mask where the position's bit is 1 and its
/// complement where it is 0. The positions are public, so their bits may
/// make masks by arithmetic.
fn entry_masks(magnitude: u8) -> [u64; 16] {
    let ones: [u64; 5] = core::array::from_fn(|bit| {
        u64::conditional_select(&0, &u64::MAX, Choice::from((magnitude >> bit) & 1))
    });
    core::array::from_fn(|entry| {
        let position = entry as u64 + 1;
        (0..).zip(ones).fold(u64::MAX, |mask, (bit, one)| {
            mask & (one ^ ((position >> bit) & 1).wrapping_sub(1))
        })
    })
}

/// Whether a signed digit is negative, as a `subtle` choice, and its
/// magnitude, by select.
fn sign_and_magnitude(digit: i8) -> (Choice, u8) {
    let bits = digit as u8;
    let negative = Choice::from(bits >> 7);
    (
        negative,
        u8::conditional_select(&bits, &bits.wrapping_neg(), negative),
    )
}

/// Writes the width-5 NAF of the public `k` (Guide to Elliptic Curve
/// Cryptography, section 3.3): every nonzero digit is odd, below 16 in size,
/// and followed by at least four zeros. Returns the number of digits.
fn width5_naf<const N: usize>(mut k: [u64; N], digits: &mut [i8; MAX_NAF]) -> usize {
    let mut len = 0;
    while k.iter().any(|&limb| limb != 0) {
        let mut digit = 0i8;
        if k[0] & 1 == 1 {
            digit = (k[0] & 0x1f) as i8;
            if digit > 16 {
                digit -= 32;
            }
            let add = digit < 0;
            let mut carry = u64::from(digit.unsigned_abs());
            for limb in &mut k {
                let (value, over) = if add {
                    limb.overflowing_add(carry)
                } else {
                    limb.overflowing_sub(carry)
                };
                *limb = value;
                carry = u64::from(over);
            }
        }
        digits[len] = digit;
        len += 1;
        let mut above = 0;
        for limb in k.iter_mut().rev() {
            let low = *limb & 1;
            *limb = (*limb >> 1) | (above << 63);
            above = low;
        }
    }
    len
}

impl<C: Params<N>, const N: usize> Affine<C, N> {
    /// Zero coordinates, which no point on the curve has, for
    /// [`Projective::affine_into`] to write into.
    pub(crate) const ZERO: Self = Self {
        x: Fe::<C, N>::ZERO,
        y: Fe::<C, N>::ZERO,
    };

    const SQRT_EXPONENT: [u64; N] = sqrt_exponent(&<C::Field as Modulus<N>>::M);

    /// Sets `out` to `|digit|` times a row's point, reading all 16 entries,
    /// negated for a negative digit; returns whether the digit is zero, for
    /// which `out` is left zero.
    fn select(row: &[[[u64; N]; 2]; 16], digit: i8, out: &mut Self) -> Choice {
        let (negative, magnitude) = sign_and_magnitude(digit);
        let mut masks = entry_masks(magnitude);
        *out = Self::ZERO;
        for ([x, y], &mask) in row.iter().zip(&masks) {
            out.x.or_masked(&Fe::<C, N>::from_montgomery(*x), mask);
            out.y.or_masked(&Fe::<C, N>::from_montgomery(*y), mask);
        }
        masks.zeroize();
        let negated = out.y.neg();
        out.y.conditional_assign(&negated, negative);
        magnitude.ct_eq(&0)
    }

    pub(crate) fn to_projective(self) -> Projective<C, N> {
        Projective {
            x: self.x,
            y: self.y,
            z: Fe::<C, N>::ONE,
        }
    }

    pub(crate) fn x(&self) -> &Fe<C, N> {
        &self.x
    }

    /// `x^3 - 3x + b`, which equals `y^2` for a point on the curve.
    fn curve_rhs(x: &Fe<C, N>) -> Fe<C, N> {
        let three_x = x.double().add(x);
        x.square().mul(x).sub(&three_x).add(&Projective::<C, N>::B)
    }

    /// Decodes an uncompressed (`04 || X || Y`) or compressed (`02 || X` or
    /// `03 || X`) SEC 1 point (SEC 1 v2, section 2.3.4). Rejects the
    /// identity's encoding, coordinates at or above `p`, and points off the
    /// curve. The curve has prime order, so a point on it is in the group.
    pub(crate) fn from_sec1(bytes: &[u8]) -> Option<Self> {
        let len = C::CURVE.field_len();
        let (&tag, rest) = bytes.split_first()?;
        if tag == 0x04 && rest.len() == 2 * len {
            let (x, y) = rest.split_at(len);
            let x = Option::<Fe<C, N>>::from(Fe::<C, N>::from_be_bytes(x))?;
            let y = Option::<Fe<C, N>>::from(Fe::<C, N>::from_be_bytes(y))?;
            let on_curve = y.square().ct_eq(&Self::curve_rhs(&x));
            return bool::from(on_curve).then_some(Self { x, y });
        }
        if (tag == 0x02 || tag == 0x03) && rest.len() == len {
            let x = Option::<Fe<C, N>>::from(Fe::<C, N>::from_be_bytes(rest))?;
            let rhs = Self::curve_rhs(&x);
            let root = rhs.pow_public(&Self::SQRT_EXPONENT);
            if !bool::from(root.square().ct_eq(&rhs)) {
                return None;
            }
            let want_odd = Choice::from(tag & 1);
            let flip = root.is_odd() ^ want_odd;
            let y = Fe::<C, N>::conditional_select(&root, &root.neg(), flip);
            return Some(Self { x, y });
        }
        None
    }

    /// The SEC 1 encoding, compressed or uncompressed.
    pub(crate) fn write_sec1(&self, compressed: bool, out: &mut alloc::vec::Vec<u8>) {
        let len = C::CURVE.field_len();
        let mut coordinate = [0u8; 72];
        if compressed {
            out.push(0x02 | self.y.is_odd().unwrap_u8());
        } else {
            out.push(0x04);
        }
        self.x.write_be_bytes(&mut coordinate[..len]);
        out.extend_from_slice(&coordinate[..len]);
        if !compressed {
            self.y.write_be_bytes(&mut coordinate[..len]);
            out.extend_from_slice(&coordinate[..len]);
        }
    }

    pub(crate) fn ct_eq(&self, other: &Self) -> Choice {
        self.x.ct_eq(&other.x) & self.y.ct_eq(&other.y)
    }
}

impl<C: Params<N>, const N: usize> Zeroize for Affine<C, N> {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec::Vec;

    use subtle::ConstantTimeEq;

    use super::super::curves::{Fe, P256, P384, P521, Params, Scalar};
    use super::super::residue::Modulus;
    use super::super::secret::SecretScalar;
    use super::{
        Affine, Jacobian, MAX_DIGITS, MAX_NAF, Projective, TEETH, WINDOW, digit_count,
        signed_digits, width5_naf,
    };

    fn negate<C: Params<N>, const N: usize>(p: &Projective<C, N>) -> Projective<C, N> {
        Projective {
            x: p.x,
            y: p.y.neg(),
            z: p.z,
        }
    }

    fn same_point<C: Params<N>, const N: usize>(
        a: &Projective<C, N>,
        b: &Projective<C, N>,
    ) -> bool {
        match (a.affine(), b.affine()) {
            (Some(a), Some(b)) => bool::from(a.ct_eq(&b)),
            (None, None) => true,
            _ => false,
        }
    }

    fn scalar<C: Params<N>, const N: usize>(small: u64) -> Scalar<C, N> {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&small.to_be_bytes());
        Scalar::<C, N>::from_be_bytes(&bytes).unwrap()
    }

    fn order_minus<C: Params<N>, const N: usize>(small: u64) -> Scalar<C, N> {
        scalar::<C, N>(small).neg()
    }

    fn secret<C: Params<N>, const N: usize>(value: &Scalar<C, N>) -> SecretScalar<C, N> {
        let mut bytes = [0u8; 66];
        let len = C::CURVE.order_len();
        value.write_be_bytes(&mut bytes[..len]);
        SecretScalar::from_be_bytes(&bytes[..len]).unwrap()
    }

    fn generator_is_on_curve<C: Params<N>, const N: usize>() -> bool {
        let mut encoded = alloc::vec::Vec::new();
        let g = Projective::<C, N>::GENERATOR.affine().unwrap();
        g.write_sec1(false, &mut encoded);
        Affine::<C, N>::from_sec1(&encoded).is_some()
    }

    #[test]
    fn generators_are_on_their_curves() {
        assert!(generator_is_on_curve::<P256, 4>());
        assert!(generator_is_on_curve::<P384, 6>());
        assert!(generator_is_on_curve::<P521, 9>());
    }

    fn order_times_generator_is_identity<C: Params<N>, const N: usize>() -> bool {
        let g = Projective::<C, N>::GENERATOR;
        let almost = g.mul(&secret(&order_minus::<C, N>(1)));
        bool::from(almost.add(&g).is_identity())
    }

    #[test]
    fn group_order_annihilates_the_generator() {
        assert!(order_times_generator_is_identity::<P256, 4>());
        assert!(order_times_generator_is_identity::<P384, 6>());
        assert!(order_times_generator_is_identity::<P521, 9>());
    }

    #[test]
    fn order_minus_one_times_generator_is_its_negation() {
        let g = Projective::<P256, 4>::GENERATOR;
        assert!(same_point(
            &g.mul(&secret(&order_minus::<P256, 4>(1))),
            &negate(&g)
        ));
    }

    #[test]
    fn adding_identity_returns_the_point() {
        let g = Projective::<P256, 4>::GENERATOR;
        assert!(same_point(&g.add(&Projective::IDENTITY), &g));
    }

    #[test]
    fn identity_plus_identity_is_identity() {
        let id = Projective::<P521, 9>::IDENTITY;
        assert!(bool::from(id.add(&id).is_identity()));
    }

    #[test]
    fn point_plus_its_negation_is_identity() {
        let p = Projective::<P256, 4>::GENERATOR.mul(&secret(&scalar::<P256, 4>(7)));
        assert!(bool::from(p.add(&negate(&p)).is_identity()));
    }

    #[test]
    fn zero_times_point_is_identity() {
        let zero = secret(&Scalar::<P256, 4>::ONE).mul(&Scalar::<P256, 4>::ZERO);
        assert!(bool::from(
            Projective::<P256, 4>::GENERATOR.mul(&zero).is_identity()
        ));
    }

    #[test]
    fn scalar_multiplication_matches_repeated_addition() {
        let g = Projective::<P256, 4>::GENERATOR;
        let mut sum = Projective::IDENTITY;
        for _ in 0..37 {
            sum = sum.add(&g);
        }
        assert!(same_point(&g.mul(&secret(&scalar::<P256, 4>(37))), &sum));
    }

    #[test]
    fn mul_base_add_public_matches_two_multiplications() {
        let g = Projective::<P521, 9>::GENERATOR;
        let q = g.mul(&secret(&scalar::<P521, 9>(0xdead_beef)));
        let (a, b) = (
            order_minus::<P521, 9>(3),
            scalar::<P521, 9>(0x0102_0304_0506),
        );
        let expected = g.mul(&secret(&a)).add(&q.mul(&secret(&b)));
        assert!(same_point(
            &Projective::mul_base_add_public(&a, &q, &b),
            &expected
        ));
    }

    #[test]
    fn identity_has_no_affine_form() {
        assert!(Projective::<P384, 6>::IDENTITY.affine().is_none());
    }

    #[test]
    fn compressed_encoding_round_trips() {
        let p = Projective::<P521, 9>::GENERATOR
            .mul(&secret(&scalar::<P521, 9>(5)))
            .affine()
            .unwrap();
        let mut encoded = alloc::vec::Vec::new();
        p.write_sec1(true, &mut encoded);
        let decoded = Affine::<P521, 9>::from_sec1(&encoded).unwrap();
        assert!(bool::from(decoded.ct_eq(&p)));
    }

    #[test]
    fn off_curve_point_is_rejected() {
        let g = Projective::<P256, 4>::GENERATOR.affine().unwrap();
        let mut encoded = alloc::vec::Vec::new();
        g.write_sec1(false, &mut encoded);
        if let Some(last) = encoded.last_mut() {
            *last ^= 1;
        }
        assert!(Affine::<P256, 4>::from_sec1(&encoded).is_none());
    }

    #[test]
    fn identity_encoding_is_rejected() {
        assert!(Affine::<P256, 4>::from_sec1(&[0x00]).is_none());
    }

    /// The fixed 4-bit window multiplication these paths replaced: four
    /// doublings and one addition per nibble, from the top, over a table of
    /// `0..=15` times the point. The reference for every new path.
    fn reference_mul<C: Params<N>, const N: usize>(
        p: &Projective<C, N>,
        k: &Scalar<C, N>,
    ) -> Projective<C, N> {
        let mut table = [Projective::IDENTITY; 16];
        for i in 1..16 {
            table[i] = table[i - 1].add(p);
        }
        let len = C::CURVE.order_len();
        let mut bytes = [0u8; 66];
        k.write_be_bytes(&mut bytes[..len]);
        let mut acc = Projective::IDENTITY;
        for byte in &bytes[..len] {
            for shift in [4, 0] {
                for _ in 0..4 {
                    acc = acc.add(&acc);
                }
                acc = acc.add(&table[usize::from((byte >> shift) & 0x0f)]);
            }
        }
        acc
    }

    fn from_hex<C: Params<N>, const N: usize>(hex: &str) -> Scalar<C, N> {
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        Scalar::<C, N>::from_be_bytes(&bytes).unwrap()
    }

    fn power_of_two<C: Params<N>, const N: usize>(exponent: usize) -> Scalar<C, N> {
        let mut bytes = [0u8; 66];
        let len = C::CURVE.order_len();
        bytes[len - 1 - exponent / 8] = 1 << (exponent % 8);
        Scalar::<C, N>::from_be_bytes(&bytes[..len]).unwrap()
    }

    /// Scalars at the edges: 0, 1, 2, the window boundaries, `n - 1` down
    /// to `n - 33`, powers of two at window and row boundaries, long runs of
    /// ones and zeros, alternating patterns, and pseudo-random values.
    fn edge_scalars<C: Params<N>, const N: usize>() -> Vec<Scalar<C, N>> {
        let bits = <C::Order as Modulus<N>>::BITS;
        let mut out = Vec::new();
        for small in [0, 1, 2, 3, 15, 16, 17, 31, 32, 33, 0x1_0000, 0xffff_ffff] {
            out.push(scalar::<C, N>(small));
        }
        for small in [1, 2, 3, 15, 16, 17, 18, 31, 32, 33] {
            out.push(order_minus::<C, N>(small));
        }
        let half = scalar::<C, N>(2).invert().neg();
        out.push(half);
        out.push(half.add(&Scalar::<C, N>::ONE));
        out.push(half.sub(&Scalar::<C, N>::ONE));
        // n - c 2^240: on P-256 a comb run on these, rather than on
        // n - k, adds an entry equal to its accumulator in the last tooth.
        for c in [11, 15] {
            out.push(power_of_two::<C, N>(240).mul(&scalar::<C, N>(c)).neg());
        }
        for exponent in [4, 5, 19, 20, 21, 64, 100, 128, bits - 6, bits - 2, bits - 1] {
            out.push(power_of_two::<C, N>(exponent));
        }
        let ones = power_of_two::<C, N>(bits - 1).sub(&Scalar::<C, N>::ONE);
        out.push(ones);
        out.push(ones.add(&ones));
        out.push(power_of_two::<C, N>(bits - 1).add(&Scalar::<C, N>::ONE));
        for pattern in ["0f", "f0", "55", "aa", "f8", "07"] {
            let mut hex = String::from("00");
            hex.push_str(&pattern.repeat(C::CURVE.order_len() - 1));
            out.push(from_hex::<C, N>(&hex));
        }
        let mut state = 0x0123_4567_89ab_cdefu64;
        for _ in 0..24 {
            let mut bytes = [0u8; 66];
            for byte in bytes.iter_mut() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            out.push(Scalar::<C, N>::from_be_bytes_reduced(
                &bytes[66 - C::CURVE.order_len()..],
            ));
        }
        out
    }

    fn secret_or_zero<C: Params<N>, const N: usize>(value: &Scalar<C, N>) -> SecretScalar<C, N> {
        if bool::from(value.is_zero()) {
            secret(&Scalar::<C, N>::ONE).mul(value)
        } else {
            secret(value)
        }
    }

    fn base_tables_match<C: Params<N>, const N: usize>() {
        let mut base = Projective::<C, N>::GENERATOR;
        for row in C::BASE {
            let mut multiple = Projective::IDENTITY;
            for [x, y] in row {
                multiple = multiple.add(&base);
                let expected = multiple.affine().unwrap();
                let entry = Affine::<C, N> {
                    x: Fe::<C, N>::from_montgomery(*x),
                    y: Fe::<C, N>::from_montgomery(*y),
                };
                assert!(bool::from(entry.ct_eq(&expected)));
            }
            for _ in 0..WINDOW * TEETH {
                base = base.add(&base);
            }
        }
        let rows = (<C::Order as Modulus<N>>::BITS + 1).div_ceil(WINDOW * TEETH);
        assert_eq!(C::BASE.len(), rows);
    }

    #[test]
    fn base_tables_match_the_generator_multiples() {
        base_tables_match::<P256, 4>();
        base_tables_match::<P384, 6>();
        base_tables_match::<P521, 9>();
    }

    fn comb_matches<C: Params<N>, const N: usize>() {
        let g = Projective::<C, N>::GENERATOR;
        for k in edge_scalars::<C, N>() {
            let product = Projective::<C, N>::mul_base(&secret_or_zero(&k));
            assert!(same_point(&product, &reference_mul(&g, &k)));
        }
    }

    #[test]
    fn comb_matches_the_reference_multiplication() {
        comb_matches::<P256, 4>();
        comb_matches::<P384, 6>();
        comb_matches::<P521, 9>();
    }

    fn signed_window_matches<C: Params<N>, const N: usize>() {
        let p = reference_mul(&Projective::<C, N>::GENERATOR, &scalar::<C, N>(0xc0ffee));
        for k in edge_scalars::<C, N>() {
            assert!(same_point(
                &p.mul(&secret_or_zero(&k)),
                &reference_mul(&p, &k)
            ));
        }
    }

    #[test]
    fn signed_window_matches_the_reference_multiplication() {
        signed_window_matches::<P256, 4>();
        signed_window_matches::<P384, 6>();
        signed_window_matches::<P521, 9>();
    }

    fn interleaved_naf_matches<C: Params<N>, const N: usize>() {
        let g = Projective::<C, N>::GENERATOR;
        let q = reference_mul(&g, &scalar::<C, N>(0xbad_cafe));
        let scalars = edge_scalars::<C, N>();
        for (a, b) in scalars.iter().zip(scalars.iter().rev()) {
            let expected = reference_mul(&g, a).add(&reference_mul(&q, b));
            assert!(same_point(
                &Projective::mul_base_add_public(a, &q, b),
                &expected
            ));
        }
    }

    #[test]
    fn interleaved_naf_matches_the_reference_multiplications() {
        interleaved_naf_matches::<P256, 4>();
        interleaved_naf_matches::<P384, 6>();
        interleaved_naf_matches::<P521, 9>();
    }

    /// `sum d_i base^i` modulo the order.
    fn recompose<C: Params<N>, const N: usize>(digits: &[i8], base: u64) -> Scalar<C, N> {
        digits
            .iter()
            .rev()
            .fold(Scalar::<C, N>::ZERO, |acc, &digit| {
                let magnitude = scalar::<C, N>(u64::from(digit.unsigned_abs()));
                let digit = if digit < 0 {
                    magnitude.neg()
                } else {
                    magnitude
                };
                acc.mul(&scalar::<C, N>(base)).add(&digit)
            })
    }

    fn signed_digits_recompose<C: Params<N>, const N: usize>() {
        for k in edge_scalars::<C, N>() {
            let mut digits = [0i8; MAX_DIGITS];
            let digits = &mut digits[..digit_count::<C, N>()];
            signed_digits(&secret_or_zero::<C, N>(&k), digits);
            assert!(digits.iter().all(|d| (-16..=16).contains(d)));
            assert!(bool::from(recompose::<C, N>(digits, 32).ct_eq(&k)));
        }
    }

    #[test]
    fn signed_digits_recompose_the_scalar() {
        signed_digits_recompose::<P256, 4>();
        signed_digits_recompose::<P384, 6>();
        signed_digits_recompose::<P521, 9>();
    }

    #[test]
    fn signed_digits_carry_past_sixteen() {
        let mut digits = [0i8; 4];
        signed_digits(&secret::<P256, 4>(&scalar::<P256, 4>(0x3f1)), &mut digits);
        assert_eq!(digits, [-15, 0, 1, 0]);
        signed_digits(&secret::<P256, 4>(&scalar::<P256, 4>(0x210)), &mut digits);
        assert_eq!(digits, [16, 16, 0, 0]);
        signed_digits(&secret::<P256, 4>(&scalar::<P256, 4>(0x211)), &mut digits);
        assert_eq!(digits, [-15, -15, 1, 0]);
    }

    fn naf_recomposes<C: Params<N>, const N: usize>() {
        for k in edge_scalars::<C, N>() {
            let mut digits = [0i8; MAX_NAF];
            let len = width5_naf(k.canonical(), &mut digits);
            assert!(len <= <C::Order as Modulus<N>>::BITS + 1);
            for (i, &digit) in digits[..len].iter().enumerate() {
                if digit != 0 {
                    assert!(digit % 2 != 0 && digit.unsigned_abs() < 16);
                    let next = &digits[i + 1..len.min(i + 5)];
                    assert!(next.iter().all(|&d| d == 0));
                }
            }
            assert!(bool::from(recompose::<C, N>(&digits[..len], 2).ct_eq(&k)));
        }
    }

    #[test]
    fn width5_naf_recomposes_with_sparse_odd_digits() {
        naf_recomposes::<P256, 4>();
        naf_recomposes::<P384, 6>();
        naf_recomposes::<P521, 9>();
    }

    /// On P-521, `n = 9 mod 32`, so the last digit of `n - 18` is `-9` and
    /// the digits above it come to `n - 9`: the last addition of the signed
    /// window adds `-9 P` to `-9 P`, the doubling case of the formulas.
    /// (P-256 and P-384 have `n mod 32` above 16, so no scalar of theirs
    /// reaches it.)
    #[test]
    fn signed_window_reaches_the_doubling_case_on_p521() {
        let k = order_minus::<P521, 9>(18);
        let mut digits = [0i8; MAX_DIGITS];
        let digits = &mut digits[..digit_count::<P521, 9>()];
        signed_digits(&secret::<P521, 9>(&k), digits);
        assert_eq!(digits[0], -9);
        let above = recompose::<P521, 9>(&digits[1..], 32).mul(&scalar::<P521, 9>(32));
        assert!(bool::from(above.ct_eq(&order_minus::<P521, 9>(9))));
        let p = Projective::<P521, 9>::GENERATOR.add(&Projective::GENERATOR);
        assert!(same_point(&p.mul(&secret(&k)), &reference_mul(&p, &k)));
    }

    /// Whether `(X : Y : Z)` satisfies the curve's equation in Jacobian
    /// coordinates, `Y^2 = X^3 - 3 X Z^4 + b Z^6`, other than as
    /// `(0 : 0 : 0)`. At `Z = 0` the equation is `Y^2 = X^3`: the identity.
    fn on_jacobian_curve<C: Params<N>, const N: usize>(p: &Jacobian<C, N>) -> bool {
        let zz = p.z.square();
        let z4 = zz.square();
        let x_z4 = p.x.mul(&z4);
        let rhs =
            p.x.square()
                .mul(&p.x)
                .sub(&x_z4.double().add(&x_z4))
                .add(&Projective::<C, N>::B.mul(&z4.mul(&zz)));
        let zero = p.x.is_zero() & p.y.is_zero() & p.z.is_zero();
        bool::from(p.y.square().ct_eq(&rhs) & !zero)
    }

    fn jacobian_doublings_stay_on_the_curve<C: Params<N>, const N: usize>() {
        let g = Projective::<C, N>::GENERATOR;
        for p in [
            Projective::IDENTITY,
            g.add(&negate(&g)),
            g,
            g.add(&g).add(&g),
        ] {
            let mut point = Jacobian::from_projective(&p);
            for _ in 0..8 {
                assert!(on_jacobian_curve(&point));
                point.double();
            }
        }
    }

    /// A run of doublings starts from a point of the curve, the identity
    /// included, and stays on it.
    #[test]
    fn jacobian_points_stay_on_the_curve() {
        jacobian_doublings_stay_on_the_curve::<P256, 4>();
        jacobian_doublings_stay_on_the_curve::<P384, 6>();
        jacobian_doublings_stay_on_the_curve::<P521, 9>();
    }

    /// `(0 : 0 : 0)` passes for the identity in `affine`, but adding it to
    /// a point gives `(0 : 0 : 0)` again; the identity must come back from a
    /// run of Jacobian doublings as a point that adds like one.
    #[test]
    fn the_identity_survives_jacobian_doubling() {
        let p = Projective::<P384, 6>::GENERATOR;
        let mut point = Jacobian::from_projective(&Projective::<P384, 6>::IDENTITY);
        for _ in 0..5 {
            point.double();
        }
        assert!(same_point(&point.to_projective().add(&p), &p));
    }

    fn jacobian_formulas_match<C: Params<N>, const N: usize>() {
        let g = Projective::<C, N>::GENERATOR;
        let points: Vec<Projective<C, N>> = [1, 2, 3, 0x1234_5678, 0xdead_beef]
            .iter()
            .map(|&k| reference_mul(&g, &scalar::<C, N>(k)))
            .collect();
        for p in &points {
            let mut doubled = Jacobian::from_projective(p);
            doubled.double();
            assert!(same_point(&doubled.to_projective(), &p.add(p)));
            for q in &points {
                let expected = p.add(q);
                let (jp, jq) = (Jacobian::from_projective(p), Jacobian::from_projective(q));
                assert!(same_point(&jp.add_public(&jq).to_projective(), &expected));
                let affine = q.affine().unwrap();
                let mixed = jp.add_affine_public(&affine).to_projective();
                assert!(same_point(&mixed, &expected));
                if !same_point(p, q) && !same_point(p, &negate(q)) {
                    assert!(same_point(&jp.add(&jq).to_projective(), &expected));
                    assert!(same_point(
                        &jp.add_affine(&affine).to_projective(),
                        &expected
                    ));
                }
                let opposite = Jacobian::from_projective(&negate(q));
                let cancelled = Jacobian::from_projective(q).add_public(&opposite);
                assert!(bool::from(cancelled.to_projective().is_identity()));
            }
            let identity = Jacobian::from_projective(&Projective::IDENTITY);
            let jp = Jacobian::from_projective(p);
            assert!(same_point(&identity.add_public(&jp).to_projective(), p));
            assert!(same_point(&jp.add_public(&identity).to_projective(), p));
        }
    }

    /// The Jacobian additions match the complete projective addition
    /// wherever they apply, and the public ones take the identity, equal
    /// points, and opposite points too.
    #[test]
    fn jacobian_additions_match_the_complete_addition() {
        jacobian_formulas_match::<P256, 4>();
        jacobian_formulas_match::<P384, 6>();
        jacobian_formulas_match::<P521, 9>();
    }
}
