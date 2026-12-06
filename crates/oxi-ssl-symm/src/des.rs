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
//! counters. The key schedule takes each bit of the key by a constant shift,
//! and turns each round key into whole-word masks by the same transpose that
//! moves blocks, so no mask is computed from a secret bit.

mod sbox;

use alloc::boxed::Box;
use core::fmt;

use zeroize::Zeroize;

use crate::BlockCipher;
use crate::block_cipher::sealed;
use crate::stack::wiping_stack;

/// The size of a DES block in bytes.
const BLOCK: usize = 8;

/// Blocks per pass of the cipher: one per bit of a word.
const LANES: usize = 64;

/// The stack a call into Triple DES may use, in 64-bit words: one and a half
/// times the deepest a release build on x86-64 reaches (1808 bytes, to
/// encrypt a batch, measured with the wipe off).
const STACK_WORDS: usize = 339;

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

/// The round key `bits` (bit 1 at bit 47) as 48 masks: copied into every
/// row and transposed, so each column becomes a word of all ones or all
/// zeros.
fn masks(bits: u64, out: &mut RoundKey) {
    let mut rows = [bits << 16; LANES];
    transpose(&mut rows);
    for (j, mask) in out.iter_mut().enumerate() {
        *mask = rows[63 - j];
    }
    rows.zeroize();
}

/// The 48 round keys of a TDEA key bundle, as masks, in one heap allocation
/// that is zeroized on drop; moving a cipher copies a pointer.
struct KeySchedule {
    keys: Box<[RoundKey; TDEA_ROUNDS]>,
}

impl KeySchedule {
    /// Expand the bundle (K1, K2, K3) = (`parts[order[0]]`,
    /// `parts[order[1]]`, `parts[order[2]]`) straight into a zeroed
    /// allocation. Every temporary that holds key material is zeroized
    /// before this returns.
    fn new(parts: &[[u8; BLOCK]], order: [usize; 3]) -> Self {
        let mut schedule = Self {
            keys: Box::new([[0; 48]; TDEA_ROUNDS]),
        };
        let mut bits = [0u64; ROUNDS];
        for (stage, part) in order.into_iter().enumerate() {
            round_keys(u64::from_be_bytes(parts[part]), &mut bits);
            // K2 decrypts, so its round keys go in backwards.
            if stage == 1 {
                bits.reverse();
            }
            for (slot, &k) in schedule.keys[ROUNDS * stage..ROUNDS * (stage + 1)]
                .iter_mut()
                .zip(&bits)
            {
                masks(k, slot);
            }
        }
        bits.zeroize();
        schedule
    }

    fn crypt_blocks(&self, blocks: &mut [[u8; BLOCK]], decrypt: bool) {
        let mut rows = [0u64; LANES];
        for chunk in blocks.chunks_mut(LANES) {
            for (row, block) in rows.iter_mut().zip(chunk.iter()) {
                *row = u64::from_be_bytes(*block);
            }
            transpose(&mut rows);
            crypt(&self.keys, &mut rows, decrypt);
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
        self.keys.zeroize();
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

            /// Encrypt each 8-byte block in place, 64 blocks per pass of the
            /// cipher.
            pub fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK]]) {
                wiping_stack::<STACK_WORDS, _>(|| self.schedule.crypt_blocks(blocks, false));
            }

            /// Decrypt each 8-byte block in place, 64 blocks per pass of the
            /// cipher.
            pub fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK]]) {
                wiping_stack::<STACK_WORDS, _>(|| self.schedule.crypt_blocks(blocks, true));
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
