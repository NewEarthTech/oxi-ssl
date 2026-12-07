//! Doubling in GF(2^128), the step CMAC, SIV, OCB, and XTS take between
//! subkeys and offsets, and in GF(2^64), CMAC's step for 64-bit blocks, in
//! constant time.
//!
//! Doubling multiplies a block by x modulo x^128 + x^7 + x^2 + x + 1: shift
//! it left by one bit, and if the bit shifted out was set, XOR 0x87 into the
//! low byte. The bit shifted out is secret, so the XOR is selected through
//! `subtle` rather than branched on.

use subtle::{Choice, ConditionallySelectable};

use crate::BLOCK_SIZE;

/// The low byte of x^128 mod (x^128 + x^7 + x^2 + x + 1).
const REDUCTION: u8 = 0x87;

/// The low byte of x^64 mod (x^64 + x^4 + x^3 + x + 1), the constant R64 of
/// NIST SP 800-38B §5.3 for 64-bit blocks.
const REDUCTION_64: u8 = 0x1b;

/// Double `block` read as a big-endian 128-bit integer: the first byte holds
/// the highest bits. This is `dbl` of NIST SP 800-38B (CMAC's subkeys),
/// RFC 5297 (S2V), and RFC 7253 (OCB's L table).
pub(crate) fn double_be(block: &mut [u8; BLOCK_SIZE]) {
    double_big_endian(block, REDUCTION);
}

/// Double `block` read as a big-endian 64-bit integer, in GF(2^64): CMAC's
/// subkey step for 64-bit block ciphers (NIST SP 800-38B §6.1).
pub(crate) fn double_be_64(block: &mut [u8; 8]) {
    double_big_endian(block, REDUCTION_64);
}

#[inline(always)]
fn double_big_endian<const N: usize>(block: &mut [u8; N], reduction: u8) {
    let carry = Choice::from(block[0] >> 7);
    for i in 0..N - 1 {
        block[i] = (block[i] << 1) | (block[i + 1] >> 7);
    }
    block[N - 1] = (block[N - 1] << 1) ^ u8::conditional_select(&0, &reduction, carry);
}

/// Multiply `block` by α, reading it as a little-endian 128-bit integer: the
/// first byte holds the lowest bits. This is the tweak step of XTS (IEEE
/// 1619, NIST SP 800-38E).
pub(crate) fn double_le(block: &mut [u8; BLOCK_SIZE]) {
    let carry = Choice::from(block[BLOCK_SIZE - 1] >> 7);
    for i in (1..BLOCK_SIZE).rev() {
        block[i] = (block[i] << 1) | (block[i - 1] >> 7);
    }
    block[0] = (block[0] << 1) ^ u8::conditional_select(&0, &REDUCTION, carry);
}

#[cfg(test)]
mod tests {
    use super::{double_be, double_be_64, double_le};
    use crate::testing::TestRng;

    /// x·a mod (x^128 + x^7 + x^2 + x + 1) on integers.
    fn reference(a: u128) -> u128 {
        let reduce = if a >> 127 == 1 { 0x87 } else { 0 };
        (a << 1) ^ reduce
    }

    #[test]
    fn doubling_matches_integer_arithmetic_in_both_byte_orders() {
        let mut rng = TestRng(21);
        let mut cases = alloc::vec![0, 1, 1 << 127, u128::MAX, (1 << 127) | 1];
        cases.extend(
            (0..1000).map(|_| u128::from(rng.next_u64()) << 64 | u128::from(rng.next_u64())),
        );
        for a in cases {
            let mut be = a.to_be_bytes();
            double_be(&mut be);
            assert_eq!(u128::from_be_bytes(be), reference(a), "{a:#x}");
            let mut le = a.to_le_bytes();
            double_le(&mut le);
            assert_eq!(u128::from_le_bytes(le), reference(a), "{a:#x}");
        }
    }

    /// RFC 4493 §4: K1 = dbl(L) and K2 = dbl(K1) for L = AES-128(K, 0).
    #[test]
    fn cmac_subkeys_of_rfc_4493() {
        let mut block = 0x7df7_6b0c_1ab8_99b3_3e42_f047_b91b_546f_u128.to_be_bytes();
        double_be(&mut block);
        assert_eq!(
            block,
            0xfbee_d618_3571_3366_7c85_e08f_7236_a8de_u128.to_be_bytes()
        );
        double_be(&mut block);
        assert_eq!(
            block,
            0xf7dd_ac30_6ae2_66cc_f90b_c11e_e46d_513b_u128.to_be_bytes()
        );
    }

    /// x·a mod (x^64 + x^4 + x^3 + x + 1), against integer arithmetic.
    #[test]
    fn doubling_64_matches_integer_arithmetic() {
        let mut rng = TestRng(22);
        let mut cases = alloc::vec![0, 1, 1 << 63, u64::MAX, (1 << 63) | 1];
        cases.extend((0..1000).map(|_| rng.next_u64()));
        for a in cases {
            let mut block = a.to_be_bytes();
            double_be_64(&mut block);
            let expected = (a << 1) ^ if a >> 63 == 1 { 0x1b } else { 0 };
            assert_eq!(u64::from_be_bytes(block), expected, "{a:#x}");
        }
    }
}
