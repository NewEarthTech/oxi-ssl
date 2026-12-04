//! Points in projective coordinates with the complete formulas of Renes,
//! Costello, and Batina, "Complete addition formulas for prime order elliptic
//! curves" (EUROCRYPT 2016), Algorithms 4 and 6 for `a = -3`. The formulas
//! have no exceptional cases: the identity, doubling, and `P + (-P)` all take
//! the same steps, so no branch depends on the points.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

use super::curves::{Fe, Params, Scalar, field_constant};
use super::residue::{Modulus, sqrt_exponent};
use super::secret::SecretScalar;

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

    pub(crate) const IDENTITY: Self = Self {
        x: Fe::<C, N>::ZERO,
        y: Fe::<C, N>::ONE,
        z: Fe::<C, N>::ZERO,
    };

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

    /// Algorithm 6: doubling, valid for every point including the identity.
    /// Wipes its temporaries like [`Self::add`].
    pub(crate) fn double(&self) -> Self {
        let b = Self::B;
        let (x, y, z) = (&self.x, &self.y, &self.z);
        let mut t0 = x.square();
        let mut t1 = y.square();
        let mut t2 = z.square();
        let mut t3 = x.mul(y);
        t3 = t3.double();
        let mut z3 = x.mul(z);
        z3 = z3.double();
        let mut y3 = b.mul(&t2);
        y3 = y3.sub(&z3);
        let mut x3 = y3.double();
        y3 = x3.add(&y3);
        x3 = t1.sub(&y3);
        y3 = t1.add(&y3);
        y3 = x3.mul(&y3);
        x3 = x3.mul(&t3);
        t3 = t2.double();
        t2 = t2.add(&t3);
        z3 = b.mul(&z3);
        z3 = z3.sub(&t2);
        z3 = z3.sub(&t0);
        t3 = z3.double();
        z3 = z3.add(&t3);
        t3 = t0.double();
        t0 = t3.add(&t0);
        t0 = t0.sub(&t2);
        t0 = t0.mul(&z3);
        y3 = y3.add(&t0);
        t0 = y.mul(z);
        t0 = t0.double();
        z3 = t0.mul(&z3);
        x3 = x3.sub(&z3);
        z3 = t0.mul(&t1);
        z3 = z3.double();
        z3 = z3.double();
        let doubled = Self {
            x: x3,
            y: y3,
            z: z3,
        };
        for t in [
            &mut t0, &mut t1, &mut t2, &mut t3, &mut x3, &mut y3, &mut z3,
        ] {
            t.zeroize();
        }
        doubled
    }

    /// `k * self` with a fixed 4-bit window: four doublings and one addition
    /// per nibble, from the most significant end, whatever the nibble's
    /// value. Each table lookup reads all 16 entries. The digits, the
    /// accumulator, and the selected entries are wiped before it returns;
    /// the caller wipes the product.
    pub(crate) fn mul(&self, k: &SecretScalar<C, N>) -> Self {
        let table = self.window_table();
        let len = C::CURVE.order_len();
        let mut digits = [0u8; 72];
        k.write_be_bytes(&mut digits[..len]);
        let mut acc = Self::IDENTITY;
        let mut entry = Self::IDENTITY;
        for byte in &digits[..len] {
            for shift in [4, 0] {
                for _ in 0..4 {
                    acc = acc.double();
                }
                Self::select(&table, (byte >> shift) & 0x0f, &mut entry);
                acc = acc.add(&entry);
            }
        }
        let product = acc;
        digits.zeroize();
        acc.zeroize();
        entry.zeroize();
        product
    }

    /// `a * self + b * other`, sharing one chain of doublings between the two
    /// fixed-window multiplications (Straus). Same constant-time steps as
    /// [`Self::mul`].
    pub(crate) fn mul_add(&self, a: &Scalar<C, N>, other: &Self, b: &Scalar<C, N>) -> Self {
        let (table_a, table_b) = (self.window_table(), other.window_table());
        let len = C::CURVE.order_len();
        let (mut bytes_a, mut bytes_b) = ([0u8; 72], [0u8; 72]);
        a.write_be_bytes(&mut bytes_a[..len]);
        b.write_be_bytes(&mut bytes_b[..len]);
        let mut acc = Self::IDENTITY;
        let (mut entry_a, mut entry_b) = (Self::IDENTITY, Self::IDENTITY);
        for (byte_a, byte_b) in bytes_a[..len].iter().zip(&bytes_b[..len]) {
            for shift in [4, 0] {
                for _ in 0..4 {
                    acc = acc.double();
                }
                Self::select(&table_a, (byte_a >> shift) & 0x0f, &mut entry_a);
                Self::select(&table_b, (byte_b >> shift) & 0x0f, &mut entry_b);
                acc = acc.add(&entry_a).add(&entry_b);
            }
        }
        acc
    }

    /// `[0, 1, ..., 15] * self`.
    fn window_table(&self) -> [Self; 16] {
        let mut table = [Self::IDENTITY; 16];
        let mut multiple = Self::IDENTITY;
        for entry in table.iter_mut().skip(1) {
            multiple = multiple.add(self);
            *entry = multiple;
        }
        table
    }

    /// Sets `out` to `table[index]`, reading every entry.
    fn select(table: &[Self; 16], index: u8, out: &mut Self) {
        *out = Self::IDENTITY;
        for (entry, position) in table.iter().zip(0u8..) {
            out.conditional_assign(entry, position.ct_eq(&index));
        }
    }

    /// The affine form, or None for the identity. Wipes `1 / Z`.
    pub(crate) fn affine(&self) -> Option<Affine<C, N>> {
        let mut z_inverse = self.z.invert();
        let affine = Affine {
            x: self.x.mul(&z_inverse),
            y: self.y.mul(&z_inverse),
        };
        z_inverse.zeroize();
        (!bool::from(self.is_identity())).then_some(affine)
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

impl<C: Params<N>, const N: usize> Affine<C, N> {
    const SQRT_EXPONENT: [u64; N] = sqrt_exponent(&<C::Field as Modulus<N>>::M);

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
    use super::super::curves::{P256, P384, P521, Params, Scalar};
    use super::super::secret::SecretScalar;
    use super::{Affine, Projective};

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
    fn doubling_through_addition_matches_doubling() {
        let p = Projective::<P384, 6>::GENERATOR.mul(&secret(&scalar::<P384, 6>(0x1234_5678)));
        assert!(same_point(&p.add(&p), &p.double()));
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
    fn doubling_identity_is_identity() {
        assert!(bool::from(
            Projective::<P256, 4>::IDENTITY.double().is_identity()
        ));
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
    fn mul_add_matches_two_multiplications() {
        let g = Projective::<P521, 9>::GENERATOR;
        let q = g.mul(&secret(&scalar::<P521, 9>(0xdead_beef)));
        let (a, b) = (
            order_minus::<P521, 9>(3),
            scalar::<P521, 9>(0x0102_0304_0506),
        );
        let expected = g.mul(&secret(&a)).add(&q.mul(&secret(&b)));
        assert!(same_point(&g.mul_add(&a, &q, &b), &expected));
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
}
