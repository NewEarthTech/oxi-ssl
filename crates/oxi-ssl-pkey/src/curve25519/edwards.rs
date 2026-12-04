//! The twisted Edwards curve edwards25519, -x^2 + y^2 = 1 + d x^2 y^2 with
//! d = -121665/121666 (RFC 8032, section 5.1).
//!
//! Points are in extended coordinates (X : Y : Z : T) with x = X/Z, y = Y/Z,
//! and x y = T/Z. The addition and doubling formulas are those of RFC 8032,
//! section 5.1.4, from Hisil, Wong, Carter, and Dawson, "Twisted Edwards
//! Curves Revisited" (2008). They are complete on this curve, so they need no
//! special case for the identity or for doubling.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use super::field::Fe;
use super::scalar::Scalar;

const D: Fe = Fe::from_bytes(&[
    0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70, 0x00,
    0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52,
]);

const D2: Fe = Fe::from_bytes(&[
    0x59, 0xf1, 0xb2, 0x26, 0x94, 0x9b, 0xd6, 0xeb, 0x56, 0xb1, 0x83, 0x82, 0x9a, 0x14, 0xe0, 0x00,
    0x30, 0xd1, 0xf3, 0xee, 0xf2, 0x80, 0x8e, 0x19, 0xe7, 0xfc, 0xdf, 0x56, 0xdc, 0xd9, 0x06, 0x24,
]);

/// 2^((p - 1) / 4), a square root of -1.
const SQRT_M1: Fe = Fe::from_bytes(&[
    0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43, 0x2f,
    0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b,
]);

/// The base point B of RFC 8032: y = 4/5 and x even.
pub(crate) const BASE: Point = Point {
    x: Fe::from_bytes(&[
        0x1a, 0xd5, 0x25, 0x8f, 0x60, 0x2d, 0x56, 0xc9, 0xb2, 0xa7, 0x25, 0x95, 0x60, 0xc7, 0x2c,
        0x69, 0x5c, 0xdc, 0xd6, 0xfd, 0x31, 0xe2, 0xa4, 0xc0, 0xfe, 0x53, 0x6e, 0xcd, 0xd3, 0x36,
        0x69, 0x21,
    ]),
    y: Fe::from_bytes(&[
        0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66,
    ]),
    z: Fe::ONE,
    t: Fe::from_bytes(&[
        0xa3, 0xdd, 0xb7, 0xa5, 0xb3, 0x8a, 0xde, 0x6d, 0xf5, 0x52, 0x51, 0x77, 0x80, 0x9f, 0xf0,
        0x20, 0x7d, 0xe3, 0xab, 0x64, 0x8e, 0x4e, 0xea, 0x66, 0x65, 0x76, 0x8b, 0xd7, 0x0f, 0x5f,
        0x87, 0x67,
    ]),
};

/// A point in extended coordinates. It is not `Copy`: the points of a secret
/// scalar multiplication live in [`Windows`], which zeroizes on drop.
#[derive(Clone)]
pub(crate) struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

/// The affine coordinates of a point, the values its encoding holds.
pub(crate) struct Affine {
    x: Fe,
    y: Fe,
}

/// A point prepared as an addend: (Y + X, Y - X, Z, 2 d T).
#[derive(Clone)]
struct Cached {
    y_plus_x: Fe,
    y_minus_x: Fe,
    z: Fe,
    t2d: Fe,
}

impl Cached {
    const IDENTITY: Self = Self {
        y_plus_x: Fe::ONE,
        y_minus_x: Fe::ONE,
        z: Fe::ONE,
        t2d: Fe::ZERO,
    };

    /// Sets self to `other` when `choice` is set, in constant time.
    fn conditional_assign(&mut self, other: &Self, choice: Choice) {
        self.y_plus_x.conditional_assign(&other.y_plus_x, choice);
        self.y_minus_x.conditional_assign(&other.y_minus_x, choice);
        self.z.conditional_assign(&other.z, choice);
        self.t2d.conditional_assign(&other.t2d, choice);
    }

    /// Negates self when `choice` is set, in constant time.
    fn conditional_negate(&mut self, choice: Choice) {
        // -(x, y) = (-x, y): swaps Y + X with Y - X and negates T.
        Fe::conditional_swap(&mut self.y_plus_x, &mut self.y_minus_x, choice);
        let minus_t2d = self.t2d.neg();
        self.t2d.conditional_assign(&minus_t2d, choice);
    }
}

impl Zeroize for Cached {
    fn zeroize(&mut self) {
        self.y_plus_x.zeroize();
        self.y_minus_x.zeroize();
        self.z.zeroize();
        self.t2d.zeroize();
    }
}

impl Point {
    pub(crate) const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    fn to_cached(&self) -> Cached {
        Cached {
            y_plus_x: self.y.add(&self.x),
            y_minus_x: self.y.sub(&self.x),
            z: self.z.clone(),
            t2d: self.t.mul(&D2),
        }
    }

    fn add_cached(&self, q: &Cached) -> Self {
        let a = self.y.sub(&self.x).mul(&q.y_minus_x);
        let b = self.y.add(&self.x).mul(&q.y_plus_x);
        let c = self.t.mul(&q.t2d);
        let zz = self.z.mul(&q.z);
        let d = zz.add(&zz);
        let e = b.sub(&a);
        let f = d.sub(&c);
        let g = d.add(&c);
        let h = b.add(&a);
        Self {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }

    pub(crate) fn double(&self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let zz = self.z.square();
        let c = zz.add(&zz);
        let h = a.add(&b);
        let e = h.sub(&self.x.add(&self.y).square());
        let g = a.sub(&b);
        let f = c.add(&g);
        Self {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }

    pub(crate) fn neg(&self) -> Self {
        Self {
            x: self.x.neg(),
            y: self.y.clone(),
            z: self.z.clone(),
            t: self.t.neg(),
        }
    }

    /// x = X/Z and y = Y/Z. The inverse of Z is zeroized on drop.
    fn to_affine(&self) -> Affine {
        let z_inv = Zeroizing::new(self.z.invert());
        Affine {
            x: self.x.mul(&z_inv),
            y: self.y.mul(&z_inv),
        }
    }

    /// The 32-byte encoding of RFC 8032, section 5.1.2.
    pub(crate) fn encode(&self) -> [u8; 32] {
        self.to_affine().encode()
    }

    /// Decodes a point the way OpenSSL decodes an Ed25519 public key: as
    /// RFC 8032, section 5.1.3, except that a y-coordinate from p to
    /// 2^255 - 1 is taken modulo p and the sign bit of x = 0 is ignored.
    /// Fails only when no x satisfies the curve equation. Runs in variable
    /// time, for public input only.
    pub(crate) fn decode(bytes: &[u8; 32]) -> Option<Self> {
        let sign = Choice::from(bytes[31] >> 7);
        let y = Fe::from_bytes(bytes);
        let yy = y.square();
        let u = yy.sub(&Fe::ONE);
        let v = yy.mul(&D).add(&Fe::ONE);
        let v3 = v.square().mul(&v);
        let v7 = v3.square().mul(&v);
        let mut x = u.mul(&v3).mul(&u.mul(&v7).pow_p58());
        let vxx = v.mul(&x.square());
        if bool::from(vxx.ct_eq(&u.neg())) {
            x = x.mul(&SQRT_M1);
        } else if !bool::from(vxx.ct_eq(&u)) {
            return None;
        }
        let minus_x = x.neg();
        x.conditional_assign(&minus_x, x.is_negative() ^ sign);
        Some(Affine { x, y }.to_point())
    }

    /// Writes [1]self to [8]self, as addends, to `table`.
    fn write_multiples(&self, table: &mut [Cached; 8]) {
        let (first, rest) = table.split_at_mut(1);
        first[0] = self.to_cached();
        let mut acc = self.clone();
        for entry in rest {
            acc = acc.add_cached(&first[0]);
            *entry = acc.to_cached();
        }
    }

    /// [s] self in constant time: fixed 4-bit signed windows, each looked up
    /// by reading every table entry. Every working value lives in a
    /// [`Windows`], zeroized when this returns; only the affine result
    /// leaves.
    pub(crate) fn mul(&self, s: &Scalar) -> Affine {
        let mut w = Windows {
            digits: [0; 64],
            table: core::array::from_fn(|_| Cached::IDENTITY),
            entry: Cached::IDENTITY,
            acc: Self::IDENTITY,
        };
        s.write_radix16(&mut w.digits);
        self.write_multiples(&mut w.table);
        for &digit in w.digits.iter().rev() {
            w.acc = w.acc.double().double().double().double();
            select(&mut w.entry, &w.table, digit);
            w.acc = w.acc.add_cached(&w.entry);
        }
        w.acc.to_affine()
    }

    /// [k] a + [s] B in variable time, for verification, where every input
    /// is public.
    pub(crate) fn vartime_double_mul_base(k: &Scalar, a: &Self, s: &Scalar) -> Self {
        let mut a_table = core::array::from_fn(|_| Cached::IDENTITY);
        a.write_multiples(&mut a_table);
        let mut b_table = core::array::from_fn(|_| Cached::IDENTITY);
        BASE.write_multiples(&mut b_table);
        let mut k_digits = [0i8; 64];
        k.write_radix16(&mut k_digits);
        let mut s_digits = [0i8; 64];
        s.write_radix16(&mut s_digits);
        let mut acc = Self::IDENTITY;
        for (&kd, &sd) in k_digits.iter().zip(&s_digits).rev() {
            acc = acc.double().double().double().double();
            for (table, digit) in [(&a_table, kd), (&b_table, sd)] {
                if digit != 0 {
                    let mut addend = table[usize::from(digit.unsigned_abs()) - 1].clone();
                    addend.conditional_negate(Choice::from(u8::from(digit < 0)));
                    acc = acc.add_cached(&addend);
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
        self.t.zeroize();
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
    /// The 32-byte encoding of RFC 8032, section 5.1.2: y with the sign of
    /// x in the top bit.
    pub(crate) fn encode(&self) -> [u8; 32] {
        let mut out = self.y.to_bytes();
        out[31] |= self.x.is_negative().unwrap_u8() << 7;
        out
    }

    /// The point in extended coordinates, with Z = 1.
    pub(crate) fn to_point(&self) -> Point {
        Point {
            x: self.x.clone(),
            y: self.y.clone(),
            z: Fe::ONE,
            t: self.x.mul(&self.y),
        }
    }
}

/// The secret working values of [`Point::mul`]: the signed digits of the
/// scalar, the multiples of the point, the entry selected for the current
/// window, and the accumulator. Zeroized on drop.
struct Windows {
    digits: [i8; 64],
    table: [Cached; 8],
    entry: Cached,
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
fn select(out: &mut Cached, table: &[Cached; 8], digit: i8) {
    let bits = digit.cast_unsigned();
    let negative = Choice::from(bits >> 7);
    let magnitude = u8::conditional_select(&bits, &bits.wrapping_neg(), negative);
    *out = Cached::IDENTITY;
    for (entry, index) in table.iter().zip(1u8..) {
        out.conditional_assign(entry, magnitude.ct_eq(&index));
    }
    out.conditional_negate(negative);
}

#[cfg(test)]
mod tests {
    use subtle::ConstantTimeEq;

    use super::{BASE, D, D2, Fe, Point, SQRT_M1, Scalar};

    fn add(p: &Point, q: &Point) -> Point {
        p.add_cached(&q.to_cached())
    }

    fn reduced(bytes: &[u8; 32]) -> Scalar {
        let mut s = Scalar::ZERO;
        s.assign_bytes_mod_order(bytes);
        s
    }

    fn scalar(value: u64) -> Scalar {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&value.to_le_bytes());
        reduced(&bytes)
    }

    fn l_minus(value: u8) -> Scalar {
        let mut bytes = [0u8; 32];
        bytes[..16].copy_from_slice(&0x14de_f9de_a2f7_9cd6_5812_631a_5cf5_d3edu128.to_le_bytes());
        bytes[31] = 0x10;
        bytes[0] -= value;
        reduced(&bytes)
    }

    #[test]
    fn d_is_minus_121665_over_121666() {
        let lhs = D.mul_small(121_666).add(&Fe::ONE.mul_small(121_665));
        assert!(bool::from(lhs.ct_eq(&Fe::ZERO)));
    }

    #[test]
    fn d2_is_twice_d() {
        assert!(bool::from(D.add(&D).ct_eq(&D2)));
    }

    #[test]
    fn sqrt_m1_squares_to_minus_one() {
        assert!(bool::from(SQRT_M1.square().ct_eq(&Fe::ONE.neg())));
    }

    #[test]
    fn base_point_encodes_as_rfc_8032_states() {
        let mut expected = [0x66; 32];
        expected[0] = 0x58;
        assert_eq!(BASE.encode(), expected);
    }

    #[test]
    fn base_point_decodes_to_itself() {
        let decoded = Point::decode(&BASE.encode()).map(|p| p.ct_eq(&BASE).unwrap_u8());
        assert_eq!(decoded, Some(1));
    }

    #[test]
    fn base_point_t_is_x_times_y() {
        assert!(bool::from(BASE.x.mul(&BASE.y).ct_eq(&BASE.t)));
    }

    #[test]
    fn order_times_base_is_identity() {
        // [L - 1] B + B = [L] B.
        let p = add(&BASE.mul(&l_minus(1)).to_point(), &BASE);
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
            sum = add(&sum, &BASE);
        }
        assert!(bool::from(BASE.mul(&scalar(37)).to_point().ct_eq(&sum)));
    }

    #[test]
    fn vartime_double_mul_matches_constant_time_mul() {
        let a = BASE.mul(&scalar(0x1234_5678_9abc_def0)).to_point();
        let k = l_minus(77);
        let s = scalar(0xfedc_ba98_7654_3210);
        let expected = add(&a.mul(&k).to_point(), &BASE.mul(&s).to_point());
        let got = Point::vartime_double_mul_base(&k, &a, &s);
        assert!(bool::from(got.ct_eq(&expected)));
    }

    #[test]
    fn decode_takes_y_modulo_p() {
        // y = p + 1 is the identity's y with p added.
        let mut bytes = [0xff; 32];
        bytes[0] = 0xee;
        bytes[31] = 0x7f;
        let decoded = Point::decode(&bytes).map(|p| p.ct_eq(&Point::IDENTITY).unwrap_u8());
        assert_eq!(decoded, Some(1));
    }

    #[test]
    fn decode_ignores_sign_bit_of_x_zero() {
        let mut bytes = [0u8; 32];
        bytes[0] = 1;
        bytes[31] = 0x80;
        let decoded = Point::decode(&bytes).map(|p| p.ct_eq(&Point::IDENTITY).unwrap_u8());
        assert_eq!(decoded, Some(1));
    }

    #[test]
    fn decode_rejects_y_with_no_point() {
        // y = 2 gives x^2 = 3 / (4 d + 1), which is not a square.
        let mut bytes = [0u8; 32];
        bytes[0] = 2;
        assert!(Point::decode(&bytes).is_none());
    }

    #[test]
    fn identity_encodes_as_y_one() {
        let mut expected = [0u8; 32];
        expected[0] = 1;
        assert_eq!(Point::IDENTITY.encode(), expected);
    }

    /// The birational map u = (1 + y) / (1 - y) takes [k]B on edwards25519 to
    /// [k] times the curve25519 base point, which the ladder computes.
    #[test]
    fn edwards_mul_matches_montgomery_ladder() {
        let mut k = [0u8; 32];
        for (i, byte) in k.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(29).wrapping_add(7);
        }
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;
        let p = BASE.mul(&reduced(&k));
        let u = Fe::ONE.add(&p.y).mul(&Fe::ONE.sub(&p.y).invert());
        let mut nine = [0u8; 32];
        nine[0] = 9;
        let mut ladder = [0u8; 32];
        crate::curve25519::montgomery::x25519(&k, &nine, &mut ladder);
        assert_eq!(u.to_bytes(), ladder);
    }
}
