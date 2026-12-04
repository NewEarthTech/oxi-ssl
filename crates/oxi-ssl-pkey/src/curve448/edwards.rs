//! The Edwards curve edwards448, x^2 + y^2 = 1 + d x^2 y^2 with d = -39081
//! (RFC 8032, section 5.2).
//!
//! Points are in projective coordinates (X : Y : Z) with x = X/Z and y = Y/Z.
//! The addition and doubling formulas are those of RFC 8032, section 5.2.4.
//! d is not a square, so the addition formula is complete: it needs no
//! special case for the identity or for doubling.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use super::field::Fe;
use super::scalar::Scalar;

/// -d.
const MINUS_D: u32 = 39_081;

/// The base point B of RFC 8032, section 5.2.
pub(crate) const BASE: Point = Point {
    x: Fe::from_bytes(&[
        0x5e, 0xc0, 0x0c, 0xc7, 0x2b, 0xa8, 0x26, 0x26, 0x8e, 0x93, 0x00, 0x8b, 0xe1, 0x80, 0x3b,
        0x43, 0x11, 0x65, 0xb6, 0x2a, 0xf7, 0x1a, 0xae, 0x12, 0x64, 0xa4, 0xd3, 0xa3, 0x24, 0xe3,
        0x6d, 0xea, 0x67, 0x17, 0x0f, 0x47, 0x70, 0x65, 0x14, 0x9e, 0xda, 0x36, 0xbf, 0x22, 0xa6,
        0x15, 0x1d, 0x22, 0xed, 0x0d, 0xed, 0x6b, 0xc6, 0x70, 0x19, 0x4f,
    ]),
    y: Fe::from_bytes(&[
        0x14, 0xfa, 0x30, 0xf2, 0x5b, 0x79, 0x08, 0x98, 0xad, 0xc8, 0xd7, 0x4e, 0x2c, 0x13, 0xbd,
        0xfd, 0xc4, 0x39, 0x7c, 0xe6, 0x1c, 0xff, 0xd3, 0x3a, 0xd7, 0xc2, 0xa0, 0x05, 0x1e, 0x9c,
        0x78, 0x87, 0x40, 0x98, 0xa3, 0x6c, 0x73, 0x73, 0xea, 0x4b, 0x62, 0xc7, 0xc9, 0x56, 0x37,
        0x20, 0x76, 0x88, 0x24, 0xbc, 0xb6, 0x6e, 0x71, 0x46, 0x3f, 0x69,
    ]),
    z: Fe::ONE,
};

/// A point in projective coordinates. It is not `Copy`: the points of a
/// secret scalar multiplication live in [`Windows`], which zeroizes on drop.
#[derive(Clone)]
pub(crate) struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
}

/// The affine coordinates of a point, the values its encoding holds.
pub(crate) struct Affine {
    x: Fe,
    y: Fe,
}

impl Point {
    pub(crate) const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
    };

    pub(crate) fn add(&self, q: &Self) -> Self {
        let a = self.z.mul(&q.z);
        let b = a.square();
        let c = self.x.mul(&q.x);
        let d = self.y.mul(&q.y);
        // e = d c d with d = -39081, so b - e = b + 39081 c d.
        let minus_e = c.mul(&d).mul_small(MINUS_D);
        let f = b.add(&minus_e);
        let g = b.sub(&minus_e);
        let h = self.x.add(&self.y).mul(&q.x.add(&q.y));
        Self {
            x: a.mul(&f).mul(&h.sub(&c).sub(&d)),
            y: a.mul(&g).mul(&d.sub(&c)),
            z: f.mul(&g),
        }
    }

    pub(crate) fn double(&self) -> Self {
        let b = self.x.add(&self.y).square();
        let c = self.x.square();
        let d = self.y.square();
        let e = c.add(&d);
        let h = self.z.square();
        let j = e.sub(&h.add(&h));
        Self {
            x: b.sub(&e).mul(&j),
            y: e.mul(&c.sub(&d)),
            z: e.mul(&j),
        }
    }

    pub(crate) fn neg(&self) -> Self {
        Self {
            x: self.x.neg(),
            y: self.y.clone(),
            z: self.z.clone(),
        }
    }

    /// Sets self to `other` when `choice` is set, in constant time.
    fn conditional_assign(&mut self, other: &Self, choice: Choice) {
        self.x.conditional_assign(&other.x, choice);
        self.y.conditional_assign(&other.y, choice);
        self.z.conditional_assign(&other.z, choice);
    }

    /// [4] self.
    pub(crate) fn mul_by_cofactor(&self) -> Self {
        self.double().double()
    }

    /// x = X/Z and y = Y/Z. The inverse of Z is zeroized on drop.
    fn to_affine(&self) -> Affine {
        let z_inv = Zeroizing::new(self.z.invert());
        Affine {
            x: self.x.mul(&z_inv),
            y: self.y.mul(&z_inv),
        }
    }

    /// Decodes a point the way OpenSSL decodes an Ed448 public key or R: as
    /// RFC 8032, section 5.2.3, which fails when the y-coordinate is at or
    /// above p or when no x satisfies the curve equation, and also failing
    /// for x = 0, the identity and the point of order 2. Runs in variable
    /// time, for public input only.
    pub(crate) fn decode(bytes: &[u8; 57]) -> Option<Self> {
        let sign = Choice::from(bytes[56] >> 7);
        let (y_bytes, top) = bytes.split_at(56);
        let y_bytes: &[u8; 56] = y_bytes.try_into().ok()?;
        let y = Fe::from_bytes(y_bytes);
        if top[0] & 0x7f != 0 || y.to_bytes() != *y_bytes {
            return None;
        }
        let yy = y.square();
        let u = yy.sub(&Fe::ONE);
        let v = yy.mul_small(MINUS_D).neg().sub(&Fe::ONE);
        // x = u^3 v (u^5 v^3)^((p - 3) / 4).
        let u2 = u.square();
        let u3v = u2.mul(&u).mul(&v);
        let u5v3 = u3v.mul(&u2).mul(&v.square());
        let mut x = u3v.mul(&u5v3.pow_p34());
        if !bool::from(v.mul(&x.square()).ct_eq(&u)) {
            return None;
        }
        if bool::from(x.is_zero()) {
            return None;
        }
        let minus_x = x.neg();
        x.conditional_assign(&minus_x, x.is_negative() ^ sign);
        Some(Self { x, y, z: Fe::ONE })
    }

    /// Writes [1]self to [8]self to `table`.
    fn write_multiples(&self, table: &mut [Self; 8]) {
        table[0] = self.clone();
        for i in 1..8 {
            table[i] = table[i - 1].add(self);
        }
    }

    /// [s] self in constant time: fixed 4-bit signed windows, each looked up
    /// by reading every table entry. Every working value lives in a
    /// [`Windows`], zeroized when this returns; only the affine result
    /// leaves.
    pub(crate) fn mul(&self, s: &Scalar) -> Affine {
        let mut w = Windows {
            digits: [0; 112],
            table: core::array::from_fn(|_| Self::IDENTITY),
            entry: Self::IDENTITY,
            acc: Self::IDENTITY,
        };
        s.write_radix16(&mut w.digits);
        self.write_multiples(&mut w.table);
        for &digit in w.digits.iter().rev() {
            w.acc = w.acc.double().double().double().double();
            select(&mut w.entry, &w.table, digit);
            w.acc = w.acc.add(&w.entry);
        }
        w.acc.to_affine()
    }

    /// [k] a + [s] B in variable time, for verification, where every input
    /// is public.
    pub(crate) fn vartime_double_mul_base(k: &Scalar, a: &Self, s: &Scalar) -> Self {
        let mut a_table = core::array::from_fn(|_| Self::IDENTITY);
        a.write_multiples(&mut a_table);
        let mut b_table = core::array::from_fn(|_| Self::IDENTITY);
        BASE.write_multiples(&mut b_table);
        let mut k_digits = [0i8; 112];
        k.write_radix16(&mut k_digits);
        let mut s_digits = [0i8; 112];
        s.write_radix16(&mut s_digits);
        let mut acc = Self::IDENTITY;
        for (&kd, &sd) in k_digits.iter().zip(&s_digits).rev() {
            acc = acc.double().double().double().double();
            for (table, digit) in [(&a_table, kd), (&b_table, sd)] {
                if digit != 0 {
                    let addend = &table[usize::from(digit.unsigned_abs()) - 1];
                    acc = if digit < 0 {
                        acc.add(&addend.neg())
                    } else {
                        acc.add(addend)
                    };
                }
            }
        }
        acc
    }
}

impl Zeroize for Point {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

impl ConstantTimeEq for Point {
    fn ct_eq(&self, other: &Self) -> Choice {
        // x1/z1 = x2/z2 and y1/z1 = y2/z2, without inverting.
        self.x.mul(&other.z).ct_eq(&other.x.mul(&self.z))
            & self.y.mul(&other.z).ct_eq(&other.y.mul(&self.z))
    }
}

impl Affine {
    /// The 57-byte encoding of RFC 8032, section 5.2.2: y, then the sign of
    /// x in the top bit of the last byte.
    pub(crate) fn encode(&self) -> [u8; 57] {
        let mut out = [0u8; 57];
        out[..56].copy_from_slice(&self.y.to_bytes());
        out[56] = self.x.is_negative().unwrap_u8() << 7;
        out
    }

    /// The point in projective coordinates, with Z = 1.
    pub(crate) fn to_point(&self) -> Point {
        Point {
            x: self.x.clone(),
            y: self.y.clone(),
            z: Fe::ONE,
        }
    }
}

/// The secret working values of [`Point::mul`]: the signed digits of the
/// scalar, the multiples of the point, the entry selected for the current
/// window, and the accumulator. Zeroized on drop.
struct Windows {
    digits: [i8; 112],
    table: [Point; 8],
    entry: Point,
    acc: Point,
}

impl Drop for Windows {
    fn drop(&mut self) {
        self.digits.zeroize();
        for entry in &mut self.table {
            entry.zeroize();
        }
        self.entry.zeroize();
        self.acc.zeroize();
    }
}

/// Sets `out` to [digit] P from the table of [1]P to [8]P, reading every
/// entry. The sign and magnitude of the digit are taken with `subtle`.
fn select(out: &mut Point, table: &[Point; 8], digit: i8) {
    let bits = digit.cast_unsigned();
    let negative = Choice::from(bits >> 7);
    let magnitude = u8::conditional_select(&bits, &bits.wrapping_neg(), negative);
    *out = Point::IDENTITY;
    for (entry, index) in table.iter().zip(1u8..) {
        out.conditional_assign(entry, magnitude.ct_eq(&index));
    }
    let minus_x = out.x.neg();
    out.x.conditional_assign(&minus_x, negative);
}

#[cfg(test)]
mod tests {
    use subtle::ConstantTimeEq;

    use super::{BASE, Fe, Point, Scalar};

    fn reduced(bytes: &[u8; 56]) -> Scalar {
        let mut s = Scalar::ZERO;
        s.assign_bytes_mod_order(bytes);
        s
    }

    fn scalar(value: u64) -> Scalar {
        let mut bytes = [0u8; 56];
        bytes[..8].copy_from_slice(&value.to_le_bytes());
        reduced(&bytes)
    }

    /// L - value: L = 2^446 - c, so L - v has the same top bytes as L.
    fn l_minus(value: u8) -> Scalar {
        let mut bytes = [0u8; 56];
        let low: [u8; 28] = [
            0xf3, 0x44, 0x58, 0xab, 0x92, 0xc2, 0x78, 0x23, 0x55, 0x8f, 0xc5, 0x8d, 0x72, 0xc2,
            0x6c, 0x21, 0x90, 0x36, 0xd6, 0xae, 0x49, 0xdb, 0x4e, 0xc4, 0xe9, 0x23, 0xca, 0x7c,
        ];
        bytes[..28].copy_from_slice(&low);
        bytes[28..55].fill(0xff);
        bytes[55] = 0x3f;
        bytes[0] -= value;
        reduced(&bytes)
    }

    #[test]
    fn base_point_is_on_the_curve() {
        let xx = BASE.x.square();
        let yy = BASE.y.square();
        let lhs = xx.add(&yy);
        let rhs = Fe::ONE.sub(&xx.mul(&yy).mul_small(39_081));
        assert!(bool::from(lhs.ct_eq(&rhs)));
    }

    #[test]
    fn base_point_decodes_to_itself() {
        let decoded = Point::decode(&BASE.to_affine().encode()).map(|p| p.ct_eq(&BASE).unwrap_u8());
        assert_eq!(decoded, Some(1));
    }

    #[test]
    fn order_times_base_is_identity() {
        let p = BASE.mul(&l_minus(1)).to_point().add(&BASE);
        assert!(bool::from(p.ct_eq(&Point::IDENTITY)));
    }

    #[test]
    fn l_minus_one_times_base_is_minus_base() {
        assert!(bool::from(
            BASE.mul(&l_minus(1)).to_point().ct_eq(&BASE.neg())
        ));
    }

    #[test]
    fn mul_matches_repeated_addition() {
        let mut sum = Point::IDENTITY;
        for _ in 0..37 {
            sum = sum.add(&BASE);
        }
        assert!(bool::from(BASE.mul(&scalar(37)).to_point().ct_eq(&sum)));
    }

    #[test]
    fn double_matches_add() {
        let p = BASE.mul(&scalar(1234)).to_point();
        assert!(bool::from(p.double().ct_eq(&p.add(&p))));
    }

    #[test]
    fn vartime_double_mul_matches_constant_time_mul() {
        let a = BASE.mul(&scalar(0x1234_5678_9abc_def0)).to_point();
        let k = l_minus(77);
        let s = scalar(0xfedc_ba98_7654_3210);
        let expected = a.mul(&k).to_point().add(&BASE.mul(&s).to_point());
        let got = Point::vartime_double_mul_base(&k, &a, &s);
        assert!(bool::from(got.ct_eq(&expected)));
    }

    #[test]
    fn decode_rejects_y_equal_to_p() {
        let mut bytes = [0xff; 57];
        bytes[28] = 0xfe;
        bytes[56] = 0;
        assert!(Point::decode(&bytes).is_none());
    }

    #[test]
    fn decode_rejects_bits_above_y() {
        let mut bytes = BASE.to_affine().encode();
        bytes[56] |= 1;
        assert!(Point::decode(&bytes).is_none());
    }

    #[test]
    fn decode_rejects_identity() {
        assert!(Point::decode(&Point::IDENTITY.to_affine().encode()).is_none());
    }

    #[test]
    fn decode_rejects_point_of_order_two() {
        let order_two = Point {
            x: Fe::ZERO,
            y: Fe::ONE.neg(),
            z: Fe::ONE,
        };
        assert!(Point::decode(&order_two.to_affine().encode()).is_none());
    }

    #[test]
    fn decode_accepts_point_of_order_four() {
        let order_four = Point {
            x: Fe::ONE,
            y: Fe::ZERO,
            z: Fe::ONE,
        };
        let decoded = Point::decode(&order_four.to_affine().encode())
            .map(|p| p.ct_eq(&order_four).unwrap_u8());
        assert_eq!(decoded, Some(1));
    }

    #[test]
    fn identity_encodes_as_y_one() {
        let mut expected = [0u8; 57];
        expected[0] = 1;
        assert_eq!(Point::IDENTITY.to_affine().encode(), expected);
    }

    /// The 4-isogeny u = y^2 / x^2 of RFC 7748, section 4.2, takes B to the
    /// curve448 point with u = 5, so it takes [k]B to [k] times that point,
    /// which the ladder computes.
    #[test]
    fn edwards_mul_matches_montgomery_ladder() {
        let mut k = [0u8; 56];
        for (i, byte) in k.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(29).wrapping_add(7);
        }
        k[0] &= 252;
        k[55] |= 128;
        let p = BASE.mul(&reduced(&k));
        let u = p.y.square().mul(&p.x.square().invert());
        let mut five = [0u8; 56];
        five[0] = 5;
        let mut ladder = [0u8; 56];
        crate::curve448::montgomery::x448(&k, &five, &mut ladder);
        assert_eq!(u.to_bytes(), ladder);
    }
}
