//! GHASH (NIST SP 800-38D §6.4) in constant time, without tables.
//!
//! The hash key H is secret, so GHASH may not index a table by it, which
//! rules out the usual 4-bit and 8-bit table methods. Instead each
//! multiplication in GF(2^128) is built from integer multiplications.
//!
//! # Carry-less multiplication from integer multiplication
//!
//! An integer product of two 64-bit values is the carry-less product plus
//! the carries. Split each operand into five values that keep only the bits
//! at positions congruent to 0, 1, 2, 3, or 4 mod 5, leaving four empty bits
//! between any two set bits. The integer product of a part of class `i` and
//! a part of class `j` has nonzero column sums only at positions congruent to
//! `i + j` mod 5, and each column sums at most 13 one-bits (a part holds at
//! most 13 of the 64 bits), which is less than 2^5. So each column sum fits in
//! the five bits from its position up, the sums never overlap, and bit `p` of
//! the product is the parity of column `p`: the carry-less product, at those
//! positions. XOR the five products of each class and mask the class's
//! positions to assemble the 128-bit carry-less product of the two operands
//! from 25 integer multiplications. Three such products make a 128-bit
//! product (Karatsuba), and the reduction uses shifts by constants.
//!
//! Computing carry-less products with integer multiplications on operands
//! whose bits are spaced apart is a published technique for constant-time
//! GHASH without carry-less multiply instructions (Thomas Pornin's notes on
//! constant-time code for BearSSL describe it). The five-bit spacing and the
//! bound above are worked out here for 64-bit operands. The method assumes
//! the CPU multiplies in time independent of the operands, as 64-bit x86 and
//! ARMv8 CPUs do.
//!
//! # Bit order
//!
//! GCM reads the first bit of a block as the coefficient of x^0. Reading a
//! block big-endian and reversing the bits of the integer puts the
//! coefficient of x^i at bit i, so carry-less multiplication and reduction
//! modulo x^128 + x^7 + x^2 + x + 1 work on ordinary integers.

use zeroize::Zeroize;

const BLOCK_LEN: usize = 16;

/// The bits of a `u64` at positions congruent to `class` mod 5.
const fn spaced_u64(class: u32) -> u64 {
    let mut mask = 0;
    let mut bit = class;
    while bit < 64 {
        mask |= 1 << bit;
        bit += 5;
    }
    mask
}

/// The bits of a `u128` at positions congruent to `class` mod 5.
const fn spaced_u128(class: u32) -> u128 {
    let mut mask = 0;
    let mut bit = class;
    while bit < 128 {
        mask |= 1 << bit;
        bit += 5;
    }
    mask
}

const PARTS: [u64; 5] = [
    spaced_u64(0),
    spaced_u64(1),
    spaced_u64(2),
    spaced_u64(3),
    spaced_u64(4),
];

const CLASSES: [u128; 5] = [
    spaced_u128(0),
    spaced_u128(1),
    spaced_u128(2),
    spaced_u128(3),
    spaced_u128(4),
];

/// `x` split into its five classes of bits.
fn split(x: u64) -> [u64; 5] {
    PARTS.map(|part| x & part)
}

/// The carry-less product of two 64-bit polynomials, from their splits.
fn clmul(a: &[u64; 5], b: &[u64; 5]) -> u128 {
    let mut product = 0;
    for (class, mask) in CLASSES.iter().enumerate() {
        let mut sum = 0u128;
        for (i, part) in a.iter().enumerate() {
            sum ^= u128::from(*part) * u128::from(b[(class + 5 - i) % 5]);
        }
        product |= sum & mask;
    }
    product
}

/// Reduce `high`·x^128 + `low` modulo x^128 + x^7 + x^2 + x + 1.
fn reduce(high: u128, low: u128) -> u128 {
    // x^128 = x^7 + x^2 + x + 1. The bits that the shifts push past x^127
    // fold back once more; they have degree below 7, so that is the end.
    let over = (high >> 127) ^ (high >> 126) ^ (high >> 121);
    low ^ high
        ^ (high << 1)
        ^ (high << 2)
        ^ (high << 7)
        ^ over
        ^ (over << 1)
        ^ (over << 2)
        ^ (over << 7)
}

fn to_poly(block: &[u8; BLOCK_LEN]) -> u128 {
    u128::from_be_bytes(*block).reverse_bits()
}

/// The GHASH function of SP 800-38D §6.4 under a hash key H.
///
/// [`Ghash::update_padded`] absorbs data padded with zeros to a whole number
/// of blocks, as GCM pads the IV, the associated data, and the ciphertext.
/// H and the running value are zeroized on drop.
///
/// ```
/// use oxi_ssl_symm::Ghash;
///
/// // GHASH of one block X under H is X·H; with H = 1 (the block 80 00 ...),
/// // it is X itself.
/// let mut one = [0u8; 16];
/// one[0] = 0x80;
/// let mut ghash = Ghash::new(&one);
/// ghash.update_padded(&[0x42; 16]);
/// assert_eq!(ghash.finalize(), [0x42; 16]);
/// ```
#[derive(Clone)]
pub struct Ghash {
    /// The splits of the low half of H, the high half, and their XOR.
    key: [[u64; 5]; 3],
    /// The running value Y, as a polynomial.
    y: u128,
}

impl Ghash {
    /// Start GHASH under the hash key `h`.
    pub fn new(h: &[u8; BLOCK_LEN]) -> Self {
        let mut poly = to_poly(h);
        let (low, high) = (poly as u64, (poly >> 64) as u64);
        let key = [split(low), split(high), split(low ^ high)];
        poly.zeroize();
        Self { key, y: 0 }
    }

    /// Y = (Y ⊕ X)·H for each block X of `data`; a final partial block is
    /// padded with zeros.
    pub fn update_padded(&mut self, data: &[u8]) {
        let (blocks, rest) = data.as_chunks::<BLOCK_LEN>();
        for block in blocks {
            self.update_block(block);
        }
        if !rest.is_empty() {
            let mut block = [0u8; BLOCK_LEN];
            block[..rest.len()].copy_from_slice(rest);
            self.update_block(&block);
            block.zeroize();
        }
    }

    /// Y = (Y ⊕ X)·H for one block X.
    pub(crate) fn update_block(&mut self, block: &[u8; BLOCK_LEN]) {
        self.y = self.mul_h(self.y ^ to_poly(block));
    }

    /// The final value Y as a block.
    pub fn finalize(self) -> [u8; BLOCK_LEN] {
        self.y.reverse_bits().to_be_bytes()
    }

    /// x·H in GF(2^128), by Karatsuba over three 64-bit products.
    fn mul_h(&self, x: u128) -> u128 {
        let (low, high) = (x as u64, (x >> 64) as u64);
        let z0 = clmul(&split(low), &self.key[0]);
        let z2 = clmul(&split(high), &self.key[1]);
        let z1 = clmul(&split(low ^ high), &self.key[2]) ^ z0 ^ z2;
        reduce(z2 ^ (z1 >> 64), z0 ^ (z1 << 64))
    }
}

impl Drop for Ghash {
    fn drop(&mut self) {
        self.key.zeroize();
        self.y.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::{BLOCK_LEN, Ghash, clmul, split};
    use crate::testing::TestRng;

    /// Multiplication in GF(2^128) as SP 800-38D §6.3 Algorithm 1 defines it,
    /// on blocks read big-endian: bit 127 of the integer is the block's first
    /// bit, x_0, and R is 11100001 || 0^120.
    fn spec_mul(x: [u8; BLOCK_LEN], y: [u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        let x = u128::from_be_bytes(x);
        let r = 0xe1u128 << 120;
        let mut z = 0u128;
        let mut v = u128::from_be_bytes(y);
        for i in 0..128 {
            if (x >> (127 - i)) & 1 == 1 {
                z ^= v;
            }
            v = if v & 1 == 0 { v >> 1 } else { (v >> 1) ^ r };
        }
        z.to_be_bytes()
    }

    fn bit_by_bit_clmul(a: u64, b: u64) -> u128 {
        (0..64)
            .filter(|i| (b >> i) & 1 == 1)
            .fold(0, |acc, i| acc ^ (u128::from(a) << i))
    }

    #[test]
    fn clmul_equals_bit_by_bit_carryless_multiplication() {
        let mut rng = TestRng(6);
        let mut cases = alloc::vec![(u64::MAX, u64::MAX), (u64::MAX, 1), (0, u64::MAX)];
        cases.extend((0..1000).map(|_| (rng.next_u64(), rng.next_u64())));
        for (a, b) in cases {
            assert_eq!(
                clmul(&split(a), &split(b)),
                bit_by_bit_clmul(a, b),
                "{a:#x} * {b:#x}"
            );
        }
    }

    #[test]
    fn one_block_hashes_to_its_product_with_h_per_algorithm_1() {
        let mut rng = TestRng(7);
        let mut cases = alloc::vec![([0xff; 16], [0xff; 16]), ([0x80; 16], [0x01; 16])];
        for _ in 0..1000 {
            let x: [u8; 16] = rng.bytes(16).try_into().unwrap();
            let h: [u8; 16] = rng.bytes(16).try_into().unwrap();
            cases.push((x, h));
        }
        for (x, h) in cases {
            let mut ghash = Ghash::new(&h);
            ghash.update_padded(&x);
            assert_eq!(ghash.finalize(), spec_mul(x, h), "x {x:02x?}, h {h:02x?}");
        }
    }

    /// GHASH_H(X1 || X2) = (X1·H ⊕ X2)·H, by SP 800-38D Algorithm 2.
    #[test]
    fn two_blocks_chain_per_algorithm_2() {
        let mut rng = TestRng(8);
        let x = rng.bytes(32);
        let h: [u8; 16] = rng.bytes(16).try_into().unwrap();
        let mut y = spec_mul(x[..16].try_into().unwrap(), h);
        for (byte, x2) in y.iter_mut().zip(&x[16..]) {
            *byte ^= x2;
        }
        let mut ghash = Ghash::new(&h);
        ghash.update_padded(&x);
        assert_eq!(ghash.finalize(), spec_mul(y, h));
    }

    #[test]
    fn a_partial_block_is_padded_with_zeros() {
        let h = [0x5a; 16];
        let mut padded = [0u8; 32];
        padded[..21].fill(0x33);
        let mut short = Ghash::new(&h);
        short.update_padded(&padded[..21]);
        let mut whole = Ghash::new(&h);
        whole.update_padded(&padded);
        assert_eq!(short.finalize(), whole.finalize());
    }
}
