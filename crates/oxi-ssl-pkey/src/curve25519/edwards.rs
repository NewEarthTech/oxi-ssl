//! The twisted Edwards curve edwards25519, -x^2 + y^2 = 1 + d x^2 y^2 with
//! d = -121665/121666 (RFC 8032, section 5.1).
//!
//! Points are in extended coordinates (X : Y : Z : T) with x = X/Z, y = Y/Z,
//! and x y = T/Z. The addition and doubling formulas are those of RFC 8032,
//! section 5.1.4, from Hisil, Wong, Carter, and Dawson, "Twisted Edwards
//! Curves Revisited" (2008). They are complete on this curve, so they need no
//! special case for the identity or for doubling. Each formula stops before
//! its last multiplications, in a [`Completed`] point, and the caller picks
//! the coordinates it needs next: a doubling reads only (X : Y : Z), so a
//! doubling that another doubling follows skips T (the completed and
//! projective forms of Bernstein, Duif, Lange, Schwabe, and Yang,
//! "High-speed high-security signatures", 2012, section 4).
//!
//! [`mul_base`] multiplies the base point B by a secret scalar in constant
//! time with that paper's fixed-base method and the precomputed multiples
//! of B in [`base_table`](super::base_table). Verification multiplies only
//! public values, in variable time.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use super::base_table::{COMB, ODD};
use super::field::{Fe, Loose};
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

/// A point in extended coordinates. It is not `Copy`: the points of a secret
/// scalar multiplication live in [`Comb`], which zeroizes on drop.
#[derive(Clone)]
pub(crate) struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

/// A point in projective coordinates (X : Y : Z), all a doubling reads.
struct Projective {
    x: Fe,
    y: Fe,
    z: Fe,
}

/// The four values an addition or a doubling ends with, (E, F, G, H) in the
/// names of RFC 8032, section 5.1.4: the point is (E F : G H : F G : E H).
/// Each is only ever a factor, so each is [`Loose`].
struct Completed {
    e: Loose,
    f: Loose,
    g: Loose,
    h: Loose,
}

/// The affine coordinates of a point, the values its encoding holds.
pub(crate) struct Affine {
    x: Fe,
    y: Fe,
}

/// A point prepared as an addend: (Y + X, Y - X, Z, 2 d T).
struct Cached {
    y_plus_x: Fe,
    y_minus_x: Fe,
    z: Fe,
    t2d: Fe,
}

/// A point with Z = 1 prepared as an addend: (y + x, y - x, 2 d x y), the
/// form the base point tables hold. Adding it saves the multiplication by Z.
struct Niels {
    y_plus_x: Fe,
    y_minus_x: Fe,
    xy2d: Fe,
}

impl Niels {
    const IDENTITY: Self = Self {
        y_plus_x: Fe::ONE,
        y_minus_x: Fe::ONE,
        xy2d: Fe::ZERO,
    };

    /// A table entry: its three coordinates as limbs.
    const fn from_limbs(entry: &[[u64; 5]; 3]) -> Self {
        Self {
            y_plus_x: Fe::from_limbs(&entry[0]),
            y_minus_x: Fe::from_limbs(&entry[1]),
            xy2d: Fe::from_limbs(&entry[2]),
        }
    }

    /// Sets self to `other` when `choice` is set, in constant time.
    fn conditional_assign(&mut self, other: &Self, choice: Choice) {
        self.y_plus_x.conditional_assign(&other.y_plus_x, choice);
        self.y_minus_x.conditional_assign(&other.y_minus_x, choice);
        self.xy2d.conditional_assign(&other.xy2d, choice);
    }

    /// Negates self when `choice` is set, in constant time.
    fn conditional_negate(&mut self, choice: Choice) {
        // -(x, y) = (-x, y): swaps y + x with y - x and negates x y.
        Fe::conditional_swap(&mut self.y_plus_x, &mut self.y_minus_x, choice);
        let minus_xy2d = self.xy2d.neg();
        self.xy2d.conditional_assign(&minus_xy2d, choice);
    }
}

impl Zeroize for Niels {
    fn zeroize(&mut self) {
        self.y_plus_x.zeroize();
        self.y_minus_x.zeroize();
        self.xy2d.zeroize();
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

    fn to_projective(&self) -> Projective {
        Projective {
            x: self.x.clone(),
            y: self.y.clone(),
            z: self.z.clone(),
        }
    }

    /// self + q, or self - q when `subtract` is set. Runs in variable time
    /// on `subtract` only.
    fn add_cached(&self, q: &Cached, subtract: bool) -> Completed {
        let (q_plus, q_minus) = if subtract {
            (&q.y_minus_x, &q.y_plus_x)
        } else {
            (&q.y_plus_x, &q.y_minus_x)
        };
        let a = self.y.sub_loose(&self.x).mul(q_minus);
        let b = self.y.add_loose(&self.x).mul(q_plus);
        let c = self.t.mul(&q.t2d);
        let zz = self.z.mul(&q.z);
        let d = zz.add(&zz);
        Completed::new(&a, &b, &c, &d, subtract)
    }

    /// self + q, or self - q when `subtract` is set; the mixed addition,
    /// with Z = 1 in q. Runs in variable time on `subtract` only.
    fn add_niels(&self, q: &Niels, subtract: bool) -> Completed {
        let (q_plus, q_minus) = if subtract {
            (&q.y_minus_x, &q.y_plus_x)
        } else {
            (&q.y_plus_x, &q.y_minus_x)
        };
        let a = self.y.sub_loose(&self.x).mul(q_minus);
        let b = self.y.add_loose(&self.x).mul(q_plus);
        let c = self.t.mul(&q.xy2d);
        let d = self.z.add(&self.z);
        Completed::new(&a, &b, &c, &d, subtract)
    }

    pub(crate) fn double(&self) -> Self {
        self.to_projective().double().to_point()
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

    /// [k] a + [s] B in variable time, for verification, where every input
    /// is public: one chain of doublings, with an addition at each nonzero
    /// signed digit of k (width 5, odd multiples of `a` up to 15 a built
    /// here) and of s (width 8, odd multiples of B up to 127 B from
    /// [`ODD`]), the sliding windows of Bernstein, Duif, Lange, Schwabe, and
    /// Yang (2012, section 5). Every branch and index depends on k and s.
    pub(crate) fn vartime_double_mul_base(k: &Scalar, a: &Self, s: &Scalar) -> Self {
        let k_digits = k.vartime_signed_digits(5);
        let s_digits = s.vartime_signed_digits(8);
        let a2 = a.double().to_cached();
        let mut odd = a.clone();
        let a_odd: [Cached; 8] = core::array::from_fn(|i| {
            if i > 0 {
                odd = odd.add_cached(&a2, false).to_point();
            }
            odd.to_cached()
        });
        let top = k_digits
            .iter()
            .zip(&s_digits)
            .rposition(|(&kd, &sd)| kd != 0 || sd != 0)
            .map_or(0, |i| i + 1);
        let mut acc = Projective::IDENTITY;
        for (&kd, &sd) in k_digits[..top].iter().zip(&s_digits[..top]).rev() {
            let mut sum = acc.double();
            if kd != 0 {
                let entry = &a_odd[usize::from(kd.unsigned_abs() / 2)];
                sum = sum.to_point().add_cached(entry, kd < 0);
            }
            if sd != 0 {
                let entry = Niels::from_limbs(&ODD[usize::from(sd.unsigned_abs() / 2)]);
                sum = sum.to_point().add_niels(&entry, sd < 0);
            }
            acc = sum.to_projective();
        }
        acc.to_point()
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

impl Projective {
    const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
    };

    fn double(&self) -> Completed {
        let a = self.x.square();
        let b = self.y.square();
        let zz = self.z.square();
        let c = zz.add(&zz);
        let h = a.add(&b);
        let e = h.sub_loose(&self.x.add_loose(&self.y).square());
        let g = a.sub(&b);
        let f = c.add_loose(&g);
        Completed {
            e,
            f,
            g: g.into_loose(),
            h: h.into_loose(),
        }
    }

    /// (X Z : Y Z : Z^2 : X Y), the same point with T.
    fn to_point(&self) -> Point {
        Point {
            x: self.x.mul(&self.z),
            y: self.y.mul(&self.z),
            z: self.z.square(),
            t: self.x.mul(&self.y),
        }
    }
}

impl Completed {
    /// E = B - A, F = D - C, G = D + C, and H = B + A, the end of an
    /// addition; a subtraction negates C, which swaps F and G.
    fn new(a: &Fe, b: &Fe, c: &Fe, d: &Fe, subtract: bool) -> Self {
        let (f, g) = if subtract {
            (d.add_loose(c), d.sub_loose(c))
        } else {
            (d.sub_loose(c), d.add_loose(c))
        };
        Self {
            e: b.sub_loose(a),
            f,
            g,
            h: b.add_loose(a),
        }
    }

    fn to_point(&self) -> Point {
        Point {
            x: self.e.mul(&self.f),
            y: self.g.mul(&self.h),
            z: self.f.mul(&self.g),
            t: self.e.mul(&self.h),
        }
    }

    fn to_projective(&self) -> Projective {
        Projective {
            x: self.e.mul(&self.f),
            y: self.g.mul(&self.h),
            z: self.f.mul(&self.g),
        }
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

/// [s] B in constant time. Every working value lives in a [`Comb`],
/// zeroized when this returns; only the affine result leaves.
pub(crate) fn mul_base(s: &Scalar) -> Affine {
    let comb = Comb::run(s);
    comb.acc.to_affine()
}

/// Writes to `out` the curve25519 u-coordinate of [s] B, u = (1 + y) /
/// (1 - y) = (Z + Y) / (Z - Y) by the birational map of RFC 7748, section
/// 4.1, which takes B to the curve25519 base point u = 9. The numerator and
/// the inverse of the denominator are zeroized on drop; only the encoding
/// leaves.
pub(crate) fn write_base_montgomery_u(s: &Scalar, out: &mut [u8; 32]) {
    let comb = Comb::run(s);
    let numerator = Zeroizing::new(comb.acc.z.add(&comb.acc.y));
    let denominator = Zeroizing::new(comb.acc.z.sub(&comb.acc.y).invert());
    let u = Zeroizing::new(numerator.mul(&denominator));
    u.write_bytes(out);
}

/// The secret working values of a fixed-base multiplication: the signed
/// radix-16 digits of the scalar, the table entry selected for the current
/// digit, and the accumulator. Zeroized on drop.
struct Comb {
    digits: [i8; 64],
    entry: Niels,
    acc: Point,
}

impl Comb {
    /// [s] B by the fixed-base method of Bernstein, Duif, Lange, Schwabe,
    /// and Yang (2012, section 4). With s = sum e_i 16^i, row r of [`COMB`]
    /// serves digits 2r and 2r + 1: the sum of the odd-indexed digits'
    /// multiples comes first, four doublings multiply it by 16, and the
    /// even-indexed digits' multiples follow. That is 64 additions and 4
    /// doublings, whatever the digits: each addend is looked up by reading
    /// all eight entries of its row, and a zero digit adds the identity.
    fn run(s: &Scalar) -> Self {
        let mut comb = Self {
            digits: [0; 64],
            entry: Niels::IDENTITY,
            acc: Point::IDENTITY,
        };
        s.write_radix16(&mut comb.digits);
        for half in [1, 0] {
            if half == 0 {
                comb.acc = comb.acc.double().double().double().double();
            }
            for (row, pair) in COMB.iter().zip(comb.digits.as_chunks::<2>().0) {
                select(&mut comb.entry, row, pair[half]);
                comb.acc = comb.acc.add_niels(&comb.entry, false).to_point();
            }
        }
        comb
    }
}

impl Drop for Comb {
    fn drop(&mut self) {
        self.digits.zeroize();
        self.entry.zeroize();
        self.acc.zeroize();
    }
}

/// Sets `out` to [digit] P from a row of [1]P to [8]P, reading every
/// entry. The sign and magnitude of the digit are taken with `subtle`.
fn select(out: &mut Niels, row: &[[[u64; 5]; 3]; 8], digit: i8) {
    let bits = digit.cast_unsigned();
    let negative = Choice::from(bits >> 7);
    let magnitude = u8::conditional_select(&bits, &bits.wrapping_neg(), negative);
    *out = Niels::IDENTITY;
    for (entry, index) in row.iter().zip(1u8..) {
        out.conditional_assign(&Niels::from_limbs(entry), magnitude.ct_eq(&index));
    }
    out.conditional_negate(negative);
}

#[cfg(test)]
mod tests {
    use subtle::ConstantTimeEq;

    use super::{
        Affine, COMB, D, D2, Fe, Niels, ODD, Point, SQRT_M1, Scalar, mul_base,
        write_base_montgomery_u,
    };

    /// The base point B of RFC 8032: y = 4/5 and x even.
    const BASE: Point = Point {
        x: Fe::from_bytes(&[
            0x1a, 0xd5, 0x25, 0x8f, 0x60, 0x2d, 0x56, 0xc9, 0xb2, 0xa7, 0x25, 0x95, 0x60, 0xc7,
            0x2c, 0x69, 0x5c, 0xdc, 0xd6, 0xfd, 0x31, 0xe2, 0xa4, 0xc0, 0xfe, 0x53, 0x6e, 0xcd,
            0xd3, 0x36, 0x69, 0x21,
        ]),
        y: Fe::from_bytes(&[
            0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66,
        ]),
        z: Fe::ONE,
        t: Fe::from_bytes(&[
            0xa3, 0xdd, 0xb7, 0xa5, 0xb3, 0x8a, 0xde, 0x6d, 0xf5, 0x52, 0x51, 0x77, 0x80, 0x9f,
            0xf0, 0x20, 0x7d, 0xe3, 0xab, 0x64, 0x8e, 0x4e, 0xea, 0x66, 0x65, 0x76, 0x8b, 0xd7,
            0x0f, 0x5f, 0x87, 0x67,
        ]),
    };

    fn add(p: &Point, q: &Point) -> Point {
        p.add_cached(&q.to_cached(), false).to_point()
    }

    fn same(p: &Point, q: &Point) -> bool {
        bool::from(p.ct_eq(q))
    }

    /// [s] p by double-and-add over the bits of s, the definition.
    fn reference_mul(p: &Point, s: &Scalar) -> Point {
        let bytes = s.to_bytes();
        let mut acc = Point::IDENTITY;
        for i in (0..256).rev() {
            acc = acc.double();
            if (bytes[i / 8] >> (i % 8)) & 1 == 1 {
                acc = add(&acc, p);
            }
        }
        acc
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

    /// 32 pseudorandom bytes per call (xorshift64), the same on every run.
    fn random_bytes(state: &mut u64) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.as_chunks_mut::<8>().0 {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            *chunk = state.to_le_bytes();
        }
        out
    }

    /// The clamped scalars RFC 7748 can produce at its extremes: 2^254 and
    /// 2^255 - 8.
    fn clamped_extremes() -> [[u8; 32]; 2] {
        let mut low = [0u8; 32];
        low[31] = 0x40;
        let mut high = [0xff; 32];
        high[0] = 0xf8;
        high[31] = 0x7f;
        [low, high]
    }

    /// Edge scalars and pseudorandom ones, reduced modulo L.
    fn test_scalars() -> alloc::vec::Vec<Scalar> {
        let mut out = alloc::vec![
            scalar(0),
            scalar(1),
            scalar(2),
            scalar(7),
            scalar(8),
            scalar(9),
            scalar(15),
            scalar(16),
            scalar(17),
            scalar(0x8888_8888_8888_8888),
            l_minus(1),
            l_minus(2),
            l_minus(8),
            l_minus(9),
        ];
        let mut two_252 = [0u8; 32];
        two_252[31] = 0x10;
        out.push(reduced(&two_252));
        out.extend(clamped_extremes().iter().map(reduced));
        out.push(reduced(&[0xff; 32]));
        let mut state = 0x0123_4567_89ab_cdef;
        for _ in 0..24 {
            out.push(reduced(&random_bytes(&mut state)));
        }
        out
    }

    #[test]
    fn d_is_minus_121665_over_121666() {
        let small = |k: u32| {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&k.to_le_bytes());
            Fe::from_bytes(&bytes)
        };
        let lhs = D.mul(&small(121_666)).add(&small(121_665));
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

    /// Every entry of both tables, recomputed with this module's arithmetic
    /// from B and compared in canonical form.
    #[test]
    fn base_tables_match_the_base_point_multiples() {
        let niels_bytes = |p: &Point| {
            let a = p.to_affine();
            [
                a.y.add(&a.x).to_bytes(),
                a.y.sub(&a.x).to_bytes(),
                a.x.mul(&a.y).mul(&D2).to_bytes(),
            ]
        };
        let entry_bytes = |entry: &[[u64; 5]; 3]| {
            let n = Niels::from_limbs(entry);
            [
                n.y_plus_x.to_bytes(),
                n.y_minus_x.to_bytes(),
                n.xy2d.to_bytes(),
            ]
        };
        let mut row_base = BASE.clone();
        for (i, row) in COMB.iter().enumerate() {
            let mut multiple = Point::IDENTITY;
            for (j, entry) in row.iter().enumerate() {
                multiple = add(&multiple, &row_base);
                assert_eq!(
                    entry_bytes(entry),
                    niels_bytes(&multiple),
                    "row {i}, {}",
                    j + 1
                );
            }
            for _ in 0..8 {
                row_base = row_base.double();
            }
        }
        let twice = BASE.double();
        let mut odd = BASE.clone();
        for (j, entry) in ODD.iter().enumerate() {
            assert_eq!(entry_bytes(entry), niels_bytes(&odd), "odd {j}");
            odd = add(&odd, &twice);
        }
    }

    /// Every table limb is below 2^51, as the field code requires of a
    /// canonical value.
    #[test]
    fn base_table_limbs_are_canonical() {
        let limbs = COMB.iter().flatten().chain(&ODD).flatten().flatten();
        assert!(limbs.into_iter().all(|&limb| limb < 1 << 51));
    }

    #[test]
    fn mixed_addition_matches_cached_addition_in_every_case() {
        let p = reference_mul(&BASE, &scalar(0x5eed));
        let q = reference_mul(&BASE, &scalar(0xfeed)).to_affine();
        let q_point = q.to_point();
        let niels = |a: &Affine| Niels {
            y_plus_x: a.y.add(&a.x),
            y_minus_x: a.y.sub(&a.x),
            xy2d: a.x.mul(&a.y).mul(&D2),
        };
        let q_niels = niels(&q);
        for acc in [
            Point::IDENTITY,
            p.clone(),
            p.neg(),
            q_point.clone(),
            q_point.neg(),
        ] {
            for subtract in [false, true] {
                let mixed = acc.add_niels(&q_niels, subtract).to_point();
                let cached = acc.add_cached(&q_point.to_cached(), subtract).to_point();
                assert!(same(&mixed, &cached));
                let expected = if subtract {
                    add(&acc, &q_point.neg())
                } else {
                    add(&acc, &q_point)
                };
                assert!(same(&mixed, &expected));
            }
        }
        let identity = niels(&Point::IDENTITY.to_affine());
        assert!(same(
            &p.add_niels(&identity, false).to_point(),
            &p.add_niels(&Niels::IDENTITY, false).to_point()
        ));
    }

    #[test]
    fn doubling_matches_addition_to_itself() {
        for s in test_scalars() {
            let p = reference_mul(&BASE, &s);
            assert!(same(&p.double(), &add(&p, &p)));
        }
    }

    /// `same` compares x and y only; an addition reads T too, so adding the
    /// converted point checks the T that `Projective::to_point` computes.
    #[test]
    fn projective_to_point_restores_t() {
        let q = reference_mul(&BASE, &scalar(0xabcd));
        for s in test_scalars() {
            let p = reference_mul(&BASE, &s);
            let converted = p.to_projective().to_point();
            assert!(same(&converted, &p));
            assert!(same(&add(&q, &converted), &add(&q, &p)));
        }
    }

    #[test]
    fn mul_base_matches_the_reference_multiplication() {
        for s in test_scalars() {
            let got = mul_base(&s).to_point();
            assert!(
                same(&got, &reference_mul(&BASE, &s)),
                "{:02x?}",
                s.to_bytes()
            );
        }
    }

    #[test]
    fn order_times_base_is_identity() {
        // [L - 1] B + B = [L] B.
        let p = add(&mul_base(&l_minus(1)).to_point(), &BASE);
        assert!(same(&p, &Point::IDENTITY));
    }

    #[test]
    fn l_minus_one_times_base_is_minus_base() {
        assert!(same(&mul_base(&l_minus(1)).to_point(), &BASE.neg()));
    }

    #[test]
    fn mul_base_matches_repeated_addition() {
        let mut sum = Point::IDENTITY;
        for _ in 0..37 {
            sum = add(&sum, &BASE);
        }
        assert!(same(&mul_base(&scalar(37)).to_point(), &sum));
    }

    #[test]
    fn vartime_double_mul_matches_the_reference_multiplication() {
        let a = reference_mul(&BASE, &scalar(0x1234_5678_9abc_def0));
        let scalars = test_scalars();
        for (i, k) in scalars.iter().enumerate() {
            let s = &scalars[(i * 7 + 3) % scalars.len()];
            let expected = add(&reference_mul(&a, k), &reference_mul(&BASE, s));
            let got = Point::vartime_double_mul_base(k, &a, s);
            assert!(same(&got, &expected), "k {:02x?}", k.to_bytes());
        }
        for k in [scalar(0), l_minus(1)] {
            for s in [scalar(0), l_minus(1)] {
                let expected = add(&reference_mul(&a, &k), &reference_mul(&BASE, &s));
                assert!(same(&Point::vartime_double_mul_base(&k, &a, &s), &expected));
            }
        }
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
    fn base_montgomery_u_matches_the_ladder() {
        let mut nine = [0u8; 32];
        nine[0] = 9;
        let mut state = 0xfeed_face_cafe_beef;
        let mut keys = alloc::vec::Vec::from(clamped_extremes());
        keys.extend((0..16).map(|_| random_bytes(&mut state)));
        for mut k in keys {
            k[0] &= 248;
            k[31] &= 127;
            k[31] |= 64;
            let mut comb = [0u8; 32];
            write_base_montgomery_u(&reduced(&k), &mut comb);
            let mut ladder = [0u8; 32];
            crate::curve25519::montgomery::x25519(&k, &nine, &mut ladder);
            assert_eq!(comb, ladder, "{k:02x?}");
        }
    }
}
