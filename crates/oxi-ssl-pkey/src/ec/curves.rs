//! Domain parameters of P-256, P-384, and P-521 (NIST SP 800-186, section
//! 3.2.1). Each curve is `y^2 = x^3 - 3x + b` over the prime field `p`, with
//! a generator `G` of prime order `n` and cofactor 1.

use super::residue::{Modulus, Residue, adc, limbs_from_hex, shl_mod};
use super::{Curve, base_table, p256};

/// A curve's parameters, with `N` limbs per field element and per scalar.
pub(crate) trait Params<const N: usize>: Copy + 'static {
    /// The prime field, modulo `p`.
    type Field: Modulus<N>;
    /// The scalars, modulo the group order `n`.
    type Order: Modulus<N>;
    const CURVE: Curve;
    /// `b`, the curve's constant term, in canonical form.
    const B: [u64; N];
    /// The generator's coordinates, which [`Params::BASE`] holds in
    /// Montgomery form; the tests rebuild the table from them.
    #[cfg(test)]
    const GX: [u64; N];
    #[cfg(test)]
    const GY: [u64; N];
    /// The fixed-base comb table: row `r` holds `j 2^(20 r) G` for
    /// `j = 1..=16`, affine, in Montgomery form (`base_table`).
    const BASE: &'static [[[[u64; N]; 2]; 16]];
}

pub(crate) type Fe<C, const N: usize> = Residue<<C as Params<N>>::Field, N>;
pub(crate) type Scalar<C, const N: usize> = Residue<<C as Params<N>>::Order, N>;

/// `x` in Montgomery form modulo `p`, computed at compile time.
pub(crate) const fn field_constant<C: Params<N>, const N: usize>(x: [u64; N]) -> Fe<C, N> {
    Residue::from_montgomery(shl_mod(x, &<C::Field as Modulus<N>>::M, 64 * N))
}

macro_rules! modulus {
    ($name:ident, $limbs:literal, $hex:literal $(, $reduce:ident)?) => {
        #[derive(Clone, Copy)]
        pub(crate) struct $name;
        impl Modulus<$limbs> for $name {
            const M: [u64; $limbs] = limbs_from_hex($hex);
            $(
                #[inline(always)]
                fn reduce_low(t: [u64; $limbs]) -> [u64; $limbs] {
                    $reduce(t)
                }
            )?
        }
    };
}

/// P-256's field, whose residues stay below 2^256 rather than below p
/// (`p256`).
#[derive(Clone, Copy)]
pub(crate) struct P256Field;

impl Modulus<4> for P256Field {
    const M: [u64; 4] =
        limbs_from_hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");

    #[inline(always)]
    fn reduce_low(t: [u64; 4]) -> [u64; 4] {
        p256::reduce_low(t)
    }

    #[inline(always)]
    fn add(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        p256::add(a, b)
    }

    #[inline(always)]
    fn sub(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        p256::sub(a, b)
    }

    #[inline(always)]
    fn shl(a: &[u64; 4], bits: u32) -> [u64; 4] {
        p256::shl(a, bits)
    }

    #[inline(always)]
    fn mul(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        p256::mul(a, b)
    }

    #[inline(always)]
    fn square(a: &[u64; 4]) -> [u64; 4] {
        p256::square(a)
    }

    fn invert(a: &[u64; 4]) -> [u64; 4] {
        p256::invert(a)
    }

    #[inline(always)]
    fn canonicalize(x: &[u64; 4]) -> [u64; 4] {
        p256::canonicalize(x)
    }
}
/// P-256's group order, with an addition chain for its inverse (`p256`).
#[derive(Clone, Copy)]
pub(crate) struct P256Order;

impl Modulus<4> for P256Order {
    const M: [u64; 4] =
        limbs_from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");

    fn invert(a: &[u64; 4]) -> [u64; 4] {
        p256::invert_order(a)
    }
}
modulus!(
    P384Field,
    6,
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"
);
modulus!(
    P384Order,
    6,
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"
);
modulus!(
    P521Field,
    9,
    "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    reduce_low_p521
);
modulus!(
    P521Order,
    9,
    "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"
);

/// Montgomery reduction modulo the Mersenne prime `p = 2^521 - 1`. Its
/// lowest limb is `2^64 - 1`, so `-p^-1 mod 2^64` is 1 and each round's
/// multiplier `q` is the lowest limb itself; and
/// `t + q p = t - q + q 2^521`: subtracting `q` clears the lowest limb and
/// adding `q 2^521` is `q` shifted into the top two limbs. No round
/// multiplies.
#[inline(always)]
fn reduce_low_p521(mut t: [u64; 9]) -> [u64; 9] {
    for _ in 0..9 {
        let q = t[0];
        let (top, carry) = adc(t[8], q << 9, false);
        let (spill, _) = adc(q >> 55, 0, carry);
        t = [t[1], t[2], t[3], t[4], t[5], t[6], t[7], top, spill];
    }
    t
}

#[derive(Clone, Copy)]
pub(crate) struct P256;

impl Params<4> for P256 {
    type Field = P256Field;
    const BASE: &'static [[[[u64; 4]; 2]; 16]] = &base_table::P256;
    type Order = P256Order;
    const CURVE: Curve = Curve::P256;
    const B: [u64; 4] =
        limbs_from_hex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b");
    #[cfg(test)]
    const GX: [u64; 4] =
        limbs_from_hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
    #[cfg(test)]
    const GY: [u64; 4] =
        limbs_from_hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");
}

#[derive(Clone, Copy)]
pub(crate) struct P384;

impl Params<6> for P384 {
    type Field = P384Field;
    const BASE: &'static [[[[u64; 6]; 2]; 16]] = &base_table::P384;
    type Order = P384Order;
    const CURVE: Curve = Curve::P384;
    const B: [u64; 6] = limbs_from_hex(
        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
    );
    #[cfg(test)]
    const GX: [u64; 6] = limbs_from_hex(
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
    );
    #[cfg(test)]
    const GY: [u64; 6] = limbs_from_hex(
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
    );
}

#[derive(Clone, Copy)]
pub(crate) struct P521;

impl Params<9> for P521 {
    type Field = P521Field;
    const BASE: &'static [[[[u64; 9]; 2]; 16]] = &base_table::P521;
    type Order = P521Order;
    const CURVE: Curve = Curve::P521;
    const B: [u64; 9] = limbs_from_hex(
        "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
    );
    #[cfg(test)]
    const GX: [u64; 9] = limbs_from_hex(
        "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
    );
    #[cfg(test)]
    const GY: [u64; 9] = limbs_from_hex(
        "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
    );
}

#[cfg(test)]
mod tests {
    use super::super::residue::{Modulus, Residue, reduce_low};
    use super::{P521Field, reduce_low_p521};

    /// Low halves at the edges of what the reduction sees: zero, all ones,
    /// the prime itself, one limb or bit set at a time, and the lowest limb
    /// at each extreme with the rest full.
    fn edge_inputs() -> impl Iterator<Item = [u64; 9]> {
        let p = <P521Field as Modulus<9>>::M;
        let mut inputs = alloc::vec![[0; 9], [u64::MAX; 9], p];
        for i in 0..9 {
            let mut single = [0; 9];
            single[i] = u64::MAX;
            inputs.push(single);
            single[i] = 1 << (i * 7 % 64);
            inputs.push(single);
        }
        let mut low_max = [0; 9];
        low_max[0] = u64::MAX;
        inputs.push(low_max);
        let mut high_full = [u64::MAX; 9];
        high_full[0] = 1;
        inputs.push(high_full);
        inputs.into_iter()
    }

    #[test]
    fn p521_reduction_matches_the_generic_rounds() {
        for t in edge_inputs() {
            assert_eq!(reduce_low_p521(t), reduce_low::<P521Field, 9>(t), "{t:x?}");
        }
    }

    #[test]
    fn p521_products_at_the_edge_of_the_field_are_exact() {
        type Fe = Residue<P521Field, 9>;
        let minus_one = Fe::ZERO.sub(&Fe::ONE);
        let minus_two = minus_one.sub(&Fe::ONE);
        let mut one = [0u64; 9];
        one[0] = 1;
        let mut two = one;
        two[0] = 2;
        assert_eq!(minus_one.square().canonical(), one);
        assert_eq!(minus_one.mul(&minus_two).canonical(), two);
        assert_eq!(minus_two.mul(&minus_two.invert()).canonical(), one);
    }
}
