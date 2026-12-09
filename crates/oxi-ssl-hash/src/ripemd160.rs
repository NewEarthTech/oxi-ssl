//! RIPEMD-160 (ISO/IEC 10118-3; Dobbertin, Bosselaers, and Preneel,
//! "RIPEMD-160, a strengthened version of RIPEMD", 1996).
//!
//! The tables are those of the designers' pseudo-code: two lines of 80
//! steps each run side by side on the same block, with their own word
//! order, rotations, and constants, and meet again in the chaining value.
//! Padding is MD4's, which is MD5's: the length ends the last block
//! little-endian.

use zeroize::Zeroizing;

use crate::Digest;
use crate::block::{BlockBuffer, write_words};
use crate::stack::wiping_stack;

/// The stack [`compress`] uses below it, in 64-bit words: one and a half
/// times the 248 bytes an x86-64-v3 release build reaches (224 in the
/// default build): return addresses, saved registers, frames, and the red
/// zone below them.
const STACK_WORDS: usize = 47;

/// h0 to h4 before the first block.
const IV: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];

/// K(j) of the left line for each round of 16 steps: 0 and the integer
/// parts of 2^30 times the square roots of 2, 3, 5, and 7.
const K_LEFT: [u32; 5] = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];

/// K'(j) of the right line: the integer parts of 2^30 times the cube roots
/// of 2, 3, 5, and 7, and 0.
const K_RIGHT: [u32; 5] = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];

/// r(j): the message word step j of the left line reads.
const R_LEFT: [usize; 80] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, //
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8, //
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, //
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2, //
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];

/// r'(j): the message word step j of the right line reads.
const R_RIGHT: [usize; 80] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, //
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2, //
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, //
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14, //
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];

/// s(j): the left rotation of step j of the left line.
const S_LEFT: [u32; 80] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, //
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12, //
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, //
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, //
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];

/// s'(j): the left rotation of step j of the right line.
const S_RIGHT: [u32; 80] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, //
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11, //
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, //
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8, //
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];

/// RIPEMD-160. Use it only where a protocol or a key format requires it.
pub struct Ripemd160 {
    h: Zeroizing<[u32; 5]>,
    buffer: BlockBuffer<64>,
    bits: u64,
}

impl Clone for Ripemd160 {
    fn clone(&self) -> Self {
        Self {
            h: self.h.clone(),
            buffer: self.buffer.clone(),
            bits: self.bits,
        }
    }

    /// Copies `source` into this state's own storage, with no temporary.
    fn clone_from(&mut self, source: &Self) {
        *self.h = *source.h;
        self.buffer.clone_from(&source.buffer);
        self.bits = source.bits;
    }
}

impl Default for Ripemd160 {
    fn default() -> Self {
        Self {
            h: Zeroizing::new(IV),
            buffer: BlockBuffer::new(),
            bits: 0,
        }
    }
}

impl Digest for Ripemd160 {
    const OUTPUT_LEN: usize = 20;
    const BLOCK_LEN: usize = 64;
    type Output = [u8; 20];
    const ZEROED_OUTPUT: [u8; 20] = [0; 20];

    fn update(&mut self, data: &[u8]) {
        self.bits = self.bits.wrapping_add((data.len() as u64).wrapping_mul(8));
        let h = &mut self.h;
        self.buffer.update(data, |blocks| compress(h, blocks));
    }

    fn finalize_into(&mut self, out: &mut [u8; 20]) {
        let h = &mut self.h;
        self.buffer
            .finish(&self.bits.to_le_bytes(), |blocks| compress(h, blocks));
        write_words(&self.h[..], out, u32::to_le_bytes);
        *self.h = IV;
        self.bits = 0;
    }
}

/// f(j, x, y, z) for the steps of round `round`, 16 steps each.
#[inline(always)]
fn f(round: usize, x: u32, y: u32, z: u32) -> u32 {
    match round {
        0 => x ^ y ^ z,
        1 => (x & y) | (!x & z),
        2 => (x | !y) ^ z,
        3 => (x & z) | (y & !z),
        _ => x ^ (y | !z),
    }
}

/// One step of a line: `T = rol_s(A + f + X[r] + K) + E`, then A, B, C,
/// D, E become E, T, B, rol_10(C), D.
#[inline(always)]
fn step(v: &mut [u32; 5], f: u32, word: u32, k: u32, shift: u32) {
    let [a, b, c, d, e] = *v;
    let t = a
        .wrapping_add(f)
        .wrapping_add(word)
        .wrapping_add(k)
        .rotate_left(shift)
        .wrapping_add(e);
    *v = [e, t, b, c.rotate_left(10), d];
}

/// The blocks of one message, in order, under a stack wipe: the compression
/// keeps message words and working variables in its frame, and the wipe
/// clears them, so no word of a block stays behind on the stack. Out of
/// line, so the constant-time scan (scripts/ct-scans/ripemd160.scan) roots
/// it.
#[inline(never)]
fn compress(h: &mut [u32; 5], blocks: &[[u8; 64]]) {
    wiping_stack::<STACK_WORDS, _>(|| blocks.iter().for_each(|block| compress_block(h, block)));
}

/// One block. The 80 steps of each line are written out, the two lines'
/// steps in turn, so every word index, rotation, constant, and round
/// function is a constant the compiler folds into the step, and the two
/// independent lines fill each other's latency. As a loop over the step
/// number, the rotations took a register count and the round function a
/// branch, at 2.8 times the instructions.
fn compress_block(h: &mut [u32; 5], block: &[u8; 64]) {
    let mut x = [0u32; 16];
    for (word, bytes) in x.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    let mut left = *h;
    let mut right = *h;
    macro_rules! round {
        ($round:literal: $($j:literal)*) => {$(
            let [_, b, c, d, _] = left;
            step(
                &mut left,
                f($round, b, c, d),
                x[R_LEFT[$j]],
                K_LEFT[$round],
                S_LEFT[$j],
            );
            let [_, b, c, d, _] = right;
            step(
                &mut right,
                f(4 - $round, b, c, d),
                x[R_RIGHT[$j]],
                K_RIGHT[$round],
                S_RIGHT[$j],
            );
        )*};
    }
    round!(0: 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);
    round!(1: 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
    round!(2: 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47);
    round!(3: 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63);
    round!(4: 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79);
    let [a, b, c, d, e] = left;
    let [a2, b2, c2, d2, e2] = right;
    *h = [
        h[1].wrapping_add(c).wrapping_add(d2),
        h[2].wrapping_add(d).wrapping_add(e2),
        h[3].wrapping_add(e).wrapping_add(a2),
        h[4].wrapping_add(a).wrapping_add(b2),
        h[0].wrapping_add(b).wrapping_add(c2),
    ];
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{
        IV, K_LEFT, K_RIGHT, R_LEFT, R_RIGHT, Ripemd160, S_LEFT, S_RIGHT, compress, compress_block,
    };
    use crate::Digest;
    use crate::block::write_words;

    /// The word orders follow from the permutation rho and pi(i) = 9i + 5
    /// mod 16 of the designers' paper: round k of the left line reads
    /// rho^k(i), and of the right line rho^k(pi(i)).
    #[test]
    fn the_word_orders_are_powers_of_rho() {
        let rho = [7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8];
        let mut left: Vec<usize> = (0..16).collect();
        let mut right: Vec<usize> = (0..16).map(|i| (9 * i + 5) % 16).collect();
        for round in 0..5 {
            assert_eq!(R_LEFT[16 * round..16 * round + 16], left[..], "{round}");
            assert_eq!(R_RIGHT[16 * round..16 * round + 16], right[..], "{round}");
            left = left.iter().map(|&i| rho[i]).collect();
            right = right.iter().map(|&i| rho[i]).collect();
        }
    }

    #[test]
    fn the_constants_are_roots_of_small_primes() {
        let scaled = |root: f64| (root * f64::from(1u32 << 30)) as u32;
        for (round, prime) in [2.0f64, 3.0, 5.0, 7.0].into_iter().enumerate() {
            assert_eq!(K_LEFT[round + 1], scaled(prime.sqrt()), "K({round})");
            assert_eq!(K_RIGHT[round], scaled(prime.cbrt()), "K'({round})");
        }
        assert_eq!((K_LEFT[0], K_RIGHT[4]), (0, 0));
    }

    #[test]
    fn every_rotation_is_between_5_and_15() {
        assert!(S_LEFT.iter().chain(&S_RIGHT).all(|s| (5..=15).contains(s)));
    }

    /// RIPEMD-160 with MD4's padding written out.
    fn reference(message: &[u8]) -> [u8; 20] {
        let mut padded = message.to_vec();
        padded.push(0x80);
        while padded.len() % 64 != 56 {
            padded.push(0);
        }
        padded.extend_from_slice(&(message.len() as u64 * 8).to_le_bytes());
        let mut h = IV;
        for block in padded.as_chunks::<64>().0 {
            compress_block(&mut h, block);
        }
        let mut out = [0u8; 20];
        write_words(&h, &mut out, u32::to_le_bytes);
        out
    }

    #[test]
    fn every_length_up_to_three_blocks_is_padded_as_md4_pads() {
        let message: Vec<u8> = (0..3 * 64 + 1).map(|i| (i * 89 + 7) as u8).collect();
        let mut ripemd = Ripemd160::default();
        let mut out = [0u8; 20];
        for len in 0..=message.len() {
            ripemd.update(&message[..len]);
            ripemd.finalize_into(&mut out);
            assert_eq!(out, reference(&message[..len]), "{len} bytes");
        }
    }

    /// The designers' test vectors, from their RIPEMD-160 page.
    #[test]
    fn the_designers_test_vectors() {
        let million_a = alloc::vec![b'a'; 1_000_000];
        let eight_times = b"1234567890".repeat(8);
        let cases: [(&[u8], &str); 9] = [
            (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
            (b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
            (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
            (
                b"message digest",
                "5d0689ef49d2fae572b881b123a85ffa21595f36",
            ),
            (
                b"abcdefghijklmnopqrstuvwxyz",
                "f71c27109c692c1b56bbdceb5b9d2865b3708dbc",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "12a053384a9c0c88e405a06c27dcf49ada62eb2b",
            ),
            (
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "b0e20b6e3116640286ed3a87a5713079b21f5189",
            ),
            (&eight_times, "9b752e45573d4b39f4dbd3323cab82bf63326bfb"),
            (&million_a, "52783243c1697bdbe16d37f97f68f08325dc1528"),
        ];
        for (message, expected) in cases {
            let digest: alloc::string::String = Ripemd160::digest(message)
                .iter()
                .map(|byte| alloc::format!("{byte:02x}"))
                .collect();
            assert_eq!(digest, expected, "{} bytes", message.len());
        }
    }

    #[test]
    fn the_length_is_encoded_little_endian_in_all_64_bits() {
        for bits in [1 << 32, u64::MAX - 7] {
            let mut ripemd = Ripemd160 {
                bits,
                ..Ripemd160::default()
            };
            let mut out = [0u8; 20];
            ripemd.finalize_into(&mut out);
            let mut block = [0u8; 64];
            block[0] = 0x80;
            block[56..].copy_from_slice(&bits.to_le_bytes());
            let mut h = IV;
            compress(&mut h, &[block]);
            let mut expected = [0u8; 20];
            write_words(&h, &mut expected, u32::to_le_bytes);
            assert_eq!(out, expected, "{bits} bits");
        }
    }
}
