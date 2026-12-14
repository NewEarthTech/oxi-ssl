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

use alloc::boxed::Box;

use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroize;

use crate::stack::wiping_stack;

const BLOCK_LEN: usize = 16;

/// The stack a GHASH operation may use, in 64-bit words: at least one and a
/// half times the 360 bytes an operation writes below its wipe in the deepest
/// of the three x86-64 builds the depth test measures
/// (`docs/research/residue.md`, "Stack depth").
const STACK_WORDS: usize = 80;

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

/// H in the form [`mul_h`] multiplies by: the splits of its low half, its
/// high half, and their XOR.
type HashKey = [[u64; 5]; 3];

/// x·H in GF(2^128), by Karatsuba over three 64-bit products.
fn mul_h(key: &HashKey, x: u128) -> u128 {
    let (low, high) = (x as u64, (x >> 64) as u64);
    let z0 = clmul(&split(low), &key[0]);
    let z2 = clmul(&split(high), &key[1]);
    let z1 = clmul(&split(low ^ high), &key[2]) ^ z0 ^ z2;
    reduce(z2 ^ (z1 >> 64), z0 ^ (z1 << 64))
}

/// Y = (Y ⊕ X)·H for each block X of `data`; a final partial block is
/// padded with zeros.
fn update_padded(key: &HashKey, y: &mut u128, data: &[u8]) {
    let (blocks, rest) = data.as_chunks::<BLOCK_LEN>();
    for block in blocks {
        *y = mul_h(key, *y ^ to_poly(block));
    }
    if !rest.is_empty() {
        let mut block = [0u8; BLOCK_LEN];
        block[..rest.len()].copy_from_slice(rest);
        *y = mul_h(key, *y ^ to_poly(&block));
        block.zeroize();
    }
}

/// H and the running value Y, in the one heap allocation a [`Ghash`] owns.
/// Zeroized on drop.
struct Secrets {
    key: HashKey,
    /// The running value Y, as a polynomial.
    y: u128,
}

impl Drop for Secrets {
    fn drop(&mut self) {
        self.key.zeroize();
        self.y.zeroize();
    }
}

/// The GHASH function of SP 800-38D §6.4 under a hash key H.
///
/// [`Ghash::update_padded`] absorbs data padded with zeros to a whole number
/// of blocks, as GCM pads the IV, the associated data, and the ciphertext.
/// H and the running value live in one heap allocation, so moving the value
/// copies a pointer, and they are zeroized on drop.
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
/// let mut y = [0u8; 16];
/// ghash.finalize_into(&mut y);
/// assert_eq!(y, [0x42; 16]);
/// ```
pub struct Ghash {
    secrets: Box<Secrets>,
}

impl Ghash {
    /// Start GHASH under the hash key `h`.
    pub fn new(h: &[u8; BLOCK_LEN]) -> Self {
        wiping_stack::<STACK_WORDS, _>(|| Self::with_key(h))
    }

    /// [`Ghash::new`] without the stack wipe, for callers that run under
    /// their own. Builds the split H in place in the allocation.
    pub(crate) fn with_key(h: &[u8; BLOCK_LEN]) -> Self {
        let mut secrets = Box::new(Secrets {
            key: [[0; 5]; 3],
            y: 0,
        });
        let mut poly = to_poly(h);
        let (low, high) = (poly as u64, (poly >> 64) as u64);
        secrets.key = [split(low), split(high), split(low ^ high)];
        poly.zeroize();
        Self { secrets }
    }

    /// Y = (Y ⊕ X)·H for each block X of `data`; a final partial block is
    /// padded with zeros.
    pub fn update_padded(&mut self, data: &[u8]) {
        wiping_stack::<STACK_WORDS, _>(|| self.absorb_padded(data));
    }

    /// [`Ghash::update_padded`] without the stack wipe, for GCM's sealer,
    /// which runs under its own.
    pub(crate) fn absorb_padded(&mut self, data: &[u8]) {
        let Secrets { key, y } = &mut *self.secrets;
        update_padded(key, y, data);
    }

    /// Write the final value Y to `out`, and start again from Y = 0 under
    /// the same H.
    pub fn finalize_into(&mut self, out: &mut [u8; BLOCK_LEN]) {
        wiping_stack::<STACK_WORDS, _>(|| self.finish_into(out));
    }

    /// [`Ghash::finalize_into`] without the stack wipe.
    pub(crate) fn finish_into(&mut self, out: &mut [u8; BLOCK_LEN]) {
        let y = &mut self.secrets.y;
        *out = y.reverse_bits().to_be_bytes();
        y.zeroize();
    }

    /// GHASH under the key that makes it compute POLYVAL(H, ·) of RFC 8452
    /// on byte-reversed blocks: mulX_GHASH(ByteReverse(H)) (RFC 8452
    /// appendix A), built in place, for AES-GCM-SIV, which runs under its
    /// own stack wipe. Feed it with [`Accumulator::update_polyval`].
    pub(crate) fn polyval(h: &[u8; BLOCK_LEN]) -> Self {
        let mut secrets = Box::new(Secrets {
            key: [[0; 5]; 3],
            y: 0,
        });
        // ByteReverse(H) as a GHASH polynomial, then multiplied by x: the
        // bit shifted past x^127 folds back as x^7 + x^2 + x + 1.
        let mut poly = u128::from_le_bytes(*h).reverse_bits();
        let carry = Choice::from((poly >> 127) as u8);
        poly = (poly << 1) ^ u128::from(u64::conditional_select(&0, &0x87, carry));
        let (low, high) = (poly as u64, (poly >> 64) as u64);
        secrets.key = [split(low), split(high), split(low ^ high)];
        poly.zeroize();
        Self { secrets }
    }

    /// A running value for one message under this H, for GCM, which keeps
    /// one H for every message and runs under its own stack wipe.
    pub(crate) fn start(&self) -> Accumulator<'_> {
        Accumulator {
            key: &self.secrets.key,
            y: 0,
        }
    }
}

impl Clone for Ghash {
    /// Copies H and Y into a new allocation, with no temporary.
    fn clone(&self) -> Self {
        let mut secrets = Box::new(Secrets {
            key: [[0; 5]; 3],
            y: 0,
        });
        secrets.key = self.secrets.key;
        secrets.y = self.secrets.y;
        Self { secrets }
    }
}

/// The running value Y of one message under a [`Ghash`]'s H. It lives on
/// the stack of the GCM operation that uses it, which wipes its stack, and
/// is zeroized on drop.
pub(crate) struct Accumulator<'a> {
    key: &'a HashKey,
    y: u128,
}

impl Accumulator<'_> {
    /// Y = (Y ⊕ X)·H for each block X of `data`; a final partial block is
    /// padded with zeros.
    pub(crate) fn update_padded(&mut self, data: &[u8]) {
        update_padded(self.key, &mut self.y, data);
    }

    /// `out` ⊕= Y.
    pub(crate) fn xor_into(&self, out: &mut [u8; BLOCK_LEN]) {
        for (byte, y) in out.iter_mut().zip(self.y.reverse_bits().to_be_bytes()) {
            *byte ^= y;
        }
    }

    /// POLYVAL's step for each block X of `data`, under a key from
    /// [`Ghash::polyval`]: GHASH of ByteReverse(X). A final partial block is
    /// padded with zeros after its bytes.
    pub(crate) fn update_polyval(&mut self, data: &[u8]) {
        let (blocks, rest) = data.as_chunks::<BLOCK_LEN>();
        for block in blocks {
            self.y = mul_h(
                self.key,
                self.y ^ u128::from_le_bytes(*block).reverse_bits(),
            );
        }
        if !rest.is_empty() {
            let mut block = [0u8; BLOCK_LEN];
            block[..rest.len()].copy_from_slice(rest);
            self.y = mul_h(self.key, self.y ^ u128::from_le_bytes(block).reverse_bits());
            block.zeroize();
        }
    }

    /// `out` = the POLYVAL value, ByteReverse(Y).
    pub(crate) fn polyval_into(&self, out: &mut [u8; BLOCK_LEN]) {
        *out = self.y.reverse_bits().to_le_bytes();
    }
}

impl Drop for Accumulator<'_> {
    fn drop(&mut self) {
        self.y.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::{BLOCK_LEN, Ghash, clmul, split};

    fn hex(text: &str) -> [u8; BLOCK_LEN] {
        u128::from_str_radix(text, 16).unwrap().to_be_bytes()
    }

    /// RFC 8452 appendix A's worked example: POLYVAL(H, X_1, X_2) through
    /// GHASH under mulX_GHASH(ByteReverse(H)).
    #[test]
    fn polyval_matches_rfc_8452_appendix_a() {
        let h = hex("25629347589242761d31f826ba4b757b");
        let mut x = hex("4f4f95668c83dfb6401762bb2d01a262").to_vec();
        x.extend_from_slice(&hex("d1a24ddd2721d006bbe45f20d3c9f362"));
        let ghash = Ghash::polyval(&h);
        let mut accumulator = ghash.start();
        accumulator.update_polyval(&x);
        let mut out = [0; BLOCK_LEN];
        accumulator.polyval_into(&mut out);
        assert_eq!(out, hex("f7a3b47b846119fae5b7866cf5e5b77e"));
    }
    use crate::testing::TestRng;

    fn finalize(mut ghash: Ghash) -> [u8; BLOCK_LEN] {
        let mut y = [0; BLOCK_LEN];
        ghash.finalize_into(&mut y);
        y
    }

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
            assert_eq!(finalize(ghash), spec_mul(x, h), "x {x:02x?}, h {h:02x?}");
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
        assert_eq!(finalize(ghash), spec_mul(y, h));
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
        assert_eq!(finalize(short), finalize(whole));
    }

    /// After `finalize_into`, the same value hashes the next message under
    /// the same H from Y = 0, and GCM's accumulator agrees with it.
    #[test]
    fn finalize_starts_the_next_message_under_the_same_h() {
        let mut rng = TestRng(9);
        let h: [u8; 16] = rng.bytes(16).try_into().unwrap();
        let (first, second) = (rng.bytes(40), rng.bytes(23));
        let mut ghash = Ghash::new(&h);
        ghash.update_padded(&first);
        let mut y = [0; BLOCK_LEN];
        ghash.finalize_into(&mut y);
        ghash.update_padded(&second);
        ghash.finalize_into(&mut y);
        let mut fresh = Ghash::new(&h);
        fresh.update_padded(&second);
        assert_eq!(y, finalize(fresh));
        let mut accumulator = ghash.start();
        accumulator.update_padded(&second);
        let mut from_accumulator = [0; BLOCK_LEN];
        accumulator.xor_into(&mut from_accumulator);
        assert_eq!(from_accumulator, y);
    }
}
