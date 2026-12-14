//! Triple DES (TDEA: FIPS 46-3, NIST SP 800-67 Rev. 2) in constant time.
//!
//! # Layout
//!
//! The cipher is bitsliced in the way Eli Biham introduced for DES ("A Fast
//! New DES Implementation in Software", FSE 1997): 64 blocks at a time, one
//! `u64` word per bit position, bit `b` of each word belonging to block `b`.
//! The initial and final permutations, the expansion E, the permutation P,
//! and the key schedule's choices all become fixed word indices, so they
//! cost nothing; each S-box is a Boolean circuit on six words (see the
//! [`sbox`] module). A 64 x 64 bit-matrix transpose moves blocks in and out.
//!
//! Between the three DES operations of TDEA, the final permutation of one
//! and the initial permutation of the next cancel, so the 48 rounds run
//! back to back on the two halves.
//!
//! A pass costs the same however few of its lanes hold blocks, and the
//! chained modes (CBC encryption, CFB, OFB, CMAC) give the cipher one block
//! at a time. Fewer than [`LANES_FROM`] blocks therefore run one at a time
//! through the [`single`] module, which takes each output bit of each S-box
//! by rotating a 64-bit table of it by the S-box's input.
//!
//! # Keys
//!
//! As OpenSSL's `DES-EDE3` and `DES-EDE` do, the constructors ignore the
//! parity bits (the last bit of each key byte), which permuted choice 1 drops,
//! and accept the weak and semi-weak keys of SP 800-67 §3.3.2 and keys whose
//! parts repeat; see `docs/research/symm-ciphers.md`.
//!
//! # Constant time
//!
//! Every function here is a fixed sequence of AND, OR, XOR, NOT, shifts by
//! constant amounts, and loads and stores at indices that depend only on loop
//! counters; the [`single`] module adds rotations by secret amounts, which
//! its docs cover. The key schedule takes each bit of the key by a constant
//! shift, and turns each bit of each round key into a whole-word mask
//! through `subtle`'s select (CONTRIBUTING.md, rule 1).

mod sbox;
mod single;

use alloc::boxed::Box;
use core::fmt;

use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroize;

use crate::BlockCipher;
use crate::block_cipher::sealed;
use crate::stack::wiping_stack;
use single::RoundTables;

/// The size of a DES block in bytes.
const BLOCK: usize = 8;

/// Blocks per pass of the cipher: one per bit of a word.
const LANES: usize = 64;

/// The fewest blocks the 64-lane pass takes. Fewer run one at a time
/// ([`single`]), which is faster below this many: a pass takes about as long
/// as six blocks one at a time.
const LANES_FROM: usize = 6;

/// The stack a call into Triple DES may use, in 64-bit words: at least one and
/// a half times the 1,472 bytes a call writes below its wipe in the deepest of
/// the three x86-64 builds the depth test measures (`docs/research/residue.md`,
/// "Stack depth"). Building the key schedule and a batch of blocks are measured
/// together.
const STACK_WORDS: usize = 339;

/// The same for fewer than [`LANES_FROM`] blocks, which run one at a time: at
/// least one and a half times the 192 bytes a call writes below its wipe in the
/// deepest of the three x86-64 builds the depth test measures
/// (`docs/research/residue.md`, "Stack depth").
const ONE_BLOCK_STACK_WORDS: usize = 38;

/// Rounds of one DES operation, and of the three of TDEA.
const ROUNDS: usize = 16;
const TDEA_ROUNDS: usize = 3 * ROUNDS;

/// The bits of each of 64 blocks, one word per bit position: word `i` holds
/// bit `64 - i` of each block in FIPS 46-3's numbering, which counts from 1
/// at the most significant bit.
type Slice = [u64; 64];

/// One 32-bit half of 64 blocks: word `j` holds bit `j + 1` of the half.
type Half = [u64; 32];

/// A round key as 48 masks, all ones or all zeros: word `j` is bit `j + 1`.
type RoundKey = [u64; 48];

/// The initial permutation IP (FIPS 46-3): output bit `i + 1` is input bit
/// `IP[i]`.
const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

/// The final permutation IP^-1: output bit `i + 1` is preoutput bit `FP[i]`.
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

/// The expansion E: S-box input bit `i + 1` is bit `E[i]` of R.
const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

/// The permutation P: output bit `i + 1` of f is S-box output bit `P[i]`.
const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];

/// Where P sends each S-box output bit: S-box output bit `m + 1` becomes bit
/// `P_INVERSE[m] + 1` of f.
const P_INVERSE: [usize; 32] = {
    let mut inverse = [0; 32];
    let mut i = 0;
    while i < 32 {
        inverse[P[i] as usize - 1] = i;
        i += 1;
    }
    inverse
};

/// Permuted choice 1: bit `i + 1` of C (the first 28) and D (the next 28) is
/// key bit `PC1[i]`.
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];

/// Permuted choice 2: round key bit `i + 1` is bit `PC2[i]` of CD.
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

/// S1 to S8 of FIPS 46-3, Appendix 1: row, then column. The unit tests
/// check the circuits of [`sbox`], which both paths run, against it.
#[cfg(test)]
const S: [[[u8; 16]; 4]; 8] = [
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
];

/// The left rotations of C and D before each round.
const SHIFTS: [u32; ROUNDS] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

/// The word of a [`Slice`] that holds FIPS bit `n`.
const fn word(n: u8) -> usize {
    64 - n as usize
}

/// Transpose a 64 x 64 bit matrix in place: bit `c` of row `r` trades
/// places with bit `r` of row `c`. Each step swaps the off-diagonal blocks
/// of every 2j x 2j block with a constant mask.
fn transpose(rows: &mut Slice) {
    let mut width = 32;
    let mut mask: u64 = 0x0000_0000_ffff_ffff;
    while width != 0 {
        let mut k = 0;
        while k < 64 {
            for row in k..k + width {
                let t = ((rows[row] >> width) ^ rows[row + width]) & mask;
                rows[row + width] ^= t;
                rows[row] ^= t << width;
            }
            k += 2 * width;
        }
        width /= 2;
        mask ^= mask << width;
    }
}

/// f(R, K) of FIPS 46-3 XORed into `into`: each S-box takes its six bits of
/// E(R) ^ K, and P spreads its four output bits.
fn feistel(into: &mut Half, from: &Half, key: &RoundKey) {
    macro_rules! sbox {
        ($s:literal, $f:path) => {{
            let input: [u64; 6] =
                core::array::from_fn(|j| from[E[6 * $s + j] as usize - 1] ^ key[6 * $s + j]);
            let output = $f(input);
            for (j, bit) in output.into_iter().enumerate() {
                into[P_INVERSE[4 * $s + j]] ^= bit;
            }
        }};
    }
    sbox!(0, sbox::s1);
    sbox!(1, sbox::s2);
    sbox!(2, sbox::s3);
    sbox!(3, sbox::s4);
    sbox!(4, sbox::s5);
    sbox!(5, sbox::s6);
    sbox!(6, sbox::s7);
    sbox!(7, sbox::s8);
}

/// The 16 rounds of one DES operation on (L, R) = (`left`, `right`), which
/// are left holding (L16, R16): the preoutput is R16 L16.
fn des_rounds(left: &mut Half, right: &mut Half, keys: &[RoundKey], reverse: bool) {
    for pair in 0..ROUNDS / 2 {
        let at = |i: usize| {
            if reverse {
                &keys[ROUNDS - 1 - i]
            } else {
                &keys[i]
            }
        };
        feistel(left, right, at(2 * pair));
        feistel(right, left, at(2 * pair + 1));
    }
}

/// TDEA encryption, E_K3(D_K2(E_K1(x))), or decryption,
/// D_K1(E_K2(D_K3(x))), of the 64 blocks in `state`. `keys` holds the 48
/// round keys in the order encryption uses them: K1's 1 to 16, K2's 16 to 1,
/// K3's 1 to 16; decryption runs them backwards. The final permutation of
/// one DES operation and the initial permutation of the next cancel, so the
/// next one starts from R16 L16.
fn crypt(keys: &[RoundKey; TDEA_ROUNDS], state: &mut Slice, decrypt: bool) {
    let mut a: Half = core::array::from_fn(|j| state[word(IP[j])]);
    let mut b: Half = core::array::from_fn(|j| state[word(IP[32 + j])]);
    let stage = |i: usize| {
        let i = if decrypt { 2 - i } else { i };
        &keys[ROUNDS * i..ROUNDS * (i + 1)]
    };
    des_rounds(&mut a, &mut b, stage(0), decrypt);
    des_rounds(&mut b, &mut a, stage(1), decrypt);
    des_rounds(&mut a, &mut b, stage(2), decrypt);
    // The preoutput is R16 L16 = b a.
    for (n, &from) in (1..=64).zip(&FP) {
        let bit = from as usize - 1;
        state[word(n)] = if bit < 32 { b[bit] } else { a[bit - 32] };
    }
    a.zeroize();
    b.zeroize();
}

/// Bit `n` of a key, in FIPS 46-3's numbering.
const fn key_bit(key: u64, n: u8) -> u64 {
    (key >> (64 - n as u32)) & 1
}

/// The 16 round keys of one DES key (FIPS 46-3, Appendix 1), each 48 bits
/// with bit 1 at bit 47, written to `out`.
fn round_keys(key: u64, out: &mut [u64; ROUNDS]) {
    let mut c = 0u32;
    let mut d = 0u32;
    for i in 0..28 {
        c |= (key_bit(key, PC1[i]) as u32) << (27 - i);
        d |= (key_bit(key, PC1[28 + i]) as u32) << (27 - i);
    }
    for (round, slot) in out.iter_mut().enumerate() {
        let shift = SHIFTS[round];
        c = ((c << shift) | (c >> (28 - shift))) & 0x0fff_ffff;
        d = ((d << shift) | (d >> (28 - shift))) & 0x0fff_ffff;
        let cd = (u64::from(c) << 28) | u64::from(d);
        let mut k = 0;
        for (j, &n) in PC2.iter().enumerate() {
            k |= ((cd >> (56 - n as u32)) & 1) << (47 - j);
        }
        *slot = k;
    }
    c.zeroize();
    d.zeroize();
}

/// The round key `bits` (bit 1 at bit 47) as 48 masks, each a word of all
/// ones or all zeros, made through `subtle`'s select.
fn masks(bits: u64, out: &mut RoundKey) {
    for (j, mask) in out.iter_mut().enumerate() {
        let bit = Choice::from(((bits >> (47 - j)) & 1) as u8);
        *mask = u64::conditional_select(&0, &u64::MAX, bit);
    }
}

/// The 48 round keys of a TDEA key bundle, in the order encryption uses
/// them, for both paths.
struct Keys {
    /// As masks, for the 64-lane path.
    masks: [RoundKey; TDEA_ROUNDS],
    /// As the one-block path's tables.
    tables: [RoundTables; TDEA_ROUNDS],
}

/// The round keys in one heap allocation that is zeroized on drop; moving a
/// cipher copies a pointer.
struct KeySchedule {
    keys: Box<Keys>,
}

impl KeySchedule {
    /// Expand the bundle (K1, K2, K3) = (`parts[order[0]]`,
    /// `parts[order[1]]`, `parts[order[2]]`) straight into a zeroed
    /// allocation. Every temporary that holds key material is zeroized
    /// before this returns.
    fn new(parts: &[[u8; BLOCK]], order: [usize; 3]) -> Self {
        let mut schedule = Self {
            keys: Box::new(Keys {
                masks: [[0; 48]; TDEA_ROUNDS],
                tables: [[0; 32]; TDEA_ROUNDS],
            }),
        };
        let keys = &mut *schedule.keys;
        let mut bits = [0u64; ROUNDS];
        for (stage, part) in order.into_iter().enumerate() {
            round_keys(u64::from_be_bytes(parts[part]), &mut bits);
            // K2 decrypts, so its round keys go in backwards.
            if stage == 1 {
                bits.reverse();
            }
            let at = ROUNDS * stage..ROUNDS * (stage + 1);
            for ((mask, tables), &k) in keys.masks[at.clone()]
                .iter_mut()
                .zip(&mut keys.tables[at])
                .zip(&bits)
            {
                masks(k, mask);
                single::round_tables(mask, tables);
            }
        }
        bits.zeroize();
        schedule
    }

    /// Encrypt, or with `DECRYPT` decrypt, `blocks` under the stack wipe
    /// their path needs. The direction is a constant, so no closure reads it
    /// from memory.
    fn crypt<const DECRYPT: bool>(&self, blocks: &mut [[u8; BLOCK]]) {
        if blocks.len() < LANES_FROM {
            wiping_stack::<ONE_BLOCK_STACK_WORDS, _>(|| self.crypt_each::<DECRYPT>(blocks));
        } else {
            wiping_stack::<STACK_WORDS, _>(|| self.crypt_blocks::<DECRYPT>(blocks));
        }
    }

    fn crypt_each<const DECRYPT: bool>(&self, blocks: &mut [[u8; BLOCK]]) {
        for block in blocks {
            single::crypt_block::<DECRYPT>(&self.keys.tables, block);
        }
    }

    fn crypt_blocks<const DECRYPT: bool>(&self, blocks: &mut [[u8; BLOCK]]) {
        let mut rows = [0u64; LANES];
        for chunk in blocks.chunks_mut(LANES) {
            if chunk.len() < LANES_FROM {
                self.crypt_each::<DECRYPT>(chunk);
                continue;
            }
            for (row, block) in rows.iter_mut().zip(chunk.iter()) {
                *row = u64::from_be_bytes(*block);
            }
            transpose(&mut rows);
            crypt(&self.keys.masks, &mut rows, DECRYPT);
            transpose(&mut rows);
            for (row, block) in rows.iter().zip(chunk.iter_mut()) {
                *block = row.to_be_bytes();
            }
        }
        rows.zeroize();
    }
}

impl Drop for KeySchedule {
    fn drop(&mut self) {
        self.keys.masks.zeroize();
        self.keys.tables.zeroize();
    }
}

macro_rules! tdea_cipher {
    ($name:ident, $key_len:literal, $order:expr, $doc:literal) => {
        #[doc = $doc]
        ///
        /// The 48 round keys live in one heap allocation, which is zeroized
        /// when the value drops; moving the value copies a pointer, not the
        /// key. Every method runs in constant time under a stack wipe; see
        /// the crate docs. The parity bits of the key are ignored, and weak
        /// keys are accepted, as OpenSSL does.
        pub struct $name {
            schedule: KeySchedule,
        }

        impl $name {
            #[doc = concat!("Expand a ", $key_len, "-byte key.")]
            pub fn new(key: &[u8; $key_len]) -> Self {
                wiping_stack::<STACK_WORDS, _>(|| Self {
                    schedule: KeySchedule::new(key.as_chunks().0, $order),
                })
            }

            /// Encrypt one 8-byte block in place.
            pub fn encrypt_block(&self, block: &mut [u8; BLOCK]) {
                self.encrypt_blocks(core::slice::from_mut(block));
            }

            /// Decrypt one 8-byte block in place.
            pub fn decrypt_block(&self, block: &mut [u8; BLOCK]) {
                self.decrypt_blocks(core::slice::from_mut(block));
            }

            /// Encrypt each 8-byte block in place: 64 blocks per pass of the
            /// cipher, or one at a time when too few would fill a pass.
            pub fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK]]) {
                self.schedule.crypt::<false>(blocks);
            }

            /// Decrypt each 8-byte block in place: 64 blocks per pass of the
            /// cipher, or one at a time when too few would fill a pass.
            pub fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK]]) {
                self.schedule.crypt::<true>(blocks);
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        impl sealed::Sealed for $name {}

        impl BlockCipher<BLOCK> for $name {
            fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK]]) {
                <$name>::encrypt_blocks(self, blocks);
            }

            fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK]]) {
                <$name>::decrypt_blocks(self, blocks);
            }
        }
    };
}

tdea_cipher!(
    DesEde3,
    24,
    [0, 1, 2],
    "Triple DES with three keys (TDEA keying option 1; OpenSSL's `DES-EDE3`): a 24-byte key K1 K2 K3, encrypting E_K3(D_K2(E_K1(x)))."
);

tdea_cipher!(
    DesEde,
    16,
    [0, 1, 0],
    "Triple DES with two keys (TDEA keying option 2; OpenSSL's `DES-EDE`): a 16-byte key K1 K2, encrypting E_K1(D_K2(E_K1(x)))."
);

#[cfg(test)]
mod tests;
