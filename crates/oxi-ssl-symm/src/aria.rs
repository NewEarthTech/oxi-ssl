//! ARIA (RFC 5794) in constant time.
//!
//! # Layout
//!
//! The cipher is bitsliced four blocks at a time in eight `u64` planes, as
//! AES is, but with the bytes in their own order: plane `p` holds bit `p` of
//! every byte, and byte `i` of block `b` sits at bit `4i + b`. The
//! substitution layers' four S-box kinds then sit at fixed nibble positions,
//! and the diffusion layer's byte moves are rotations of a plane by
//! multiples of 4 bits.
//!
//! # S-boxes
//!
//! SB1 is the AES S-box `S` and SB3 its inverse (RFC 5794 §2.4.2). SB2 is
//! `B x^247 ^ 0xe2`, and `x^247` is inversion followed by the Frobenius map
//! `x -> x^8`, so `SB2(x) = L(S(x)) ^ c` for a linear map `L`; SB4, its
//! inverse, is `S^-1(L^-1(x ^ c))`. `scripts/symm-sbox-circuits.py` derives
//! `L` and `c` from RFC 5794's tables. A substitution layer runs the
//! Boyar–Peralta circuits for `S` and `S^-1` of the AES module once each on
//! all 64 bytes and keeps, by a constant mask per byte position, the output
//! each position's S-box needs. A unit test checks both layers against RFC
//! 5794's tables for all 256 bytes.
//!
//! # Constant time
//!
//! Every function here is a fixed sequence of XOR, AND, OR, NOT, shifts and
//! rotations by constant amounts, and loads and stores at indices that depend
//! only on loop counters and the key length. The key schedule runs the same
//! bitsliced round functions, then takes round keys by rotating 128-bit
//! integers by constant amounts.

use alloc::boxed::Box;
use core::fmt;

use zeroize::Zeroize;

use crate::aes::bitslice::{State, affine, affine_byte, inv_sub_bytes, sub_bytes, transpose};
use crate::block_cipher::sealed;
use crate::stack::wiping_stack;
use crate::{BLOCK_SIZE, BlockCipher, Error};

/// Blocks per pass of the cipher.
const LANES: usize = 4;

/// The stack a call into ARIA may use, in 64-bit words: one and a half times
/// the 968 bytes a call writes below its wipe in the deepest of the three
/// x86-64 builds the depth test measures (`docs/research/residue.md`, "Stack
/// depth").
const STACK_WORDS: usize = 182;

/// The key schedule constants C1, C2, C3 (RFC 5794 §2.2).
const C: [u128; 3] = [
    0x517c_c1b7_2722_0a94_fe13_abe8_fa9a_6ee0,
    0x6db1_4acc_9e21_c820_ff28_b1d5_ef5d_e2b0,
    0xdb92_371d_2126_e970_0324_9775_04e8_c90e,
];

/// SB2(x) = SB2_OUT(S(x)) ^ SB2_CONST and SB4(x) = S^-1(SB4_IN(x ^ SB2_CONST)),
/// with `S` the AES S-box; from `scripts/symm-sbox-circuits.py`.
const SB2_OUT: [u8; 8] = [
    0b1000_0011,
    0b0001_0010,
    0b1111_0011,
    0b1001_0110,
    0b0011_0010,
    0b0001_1010,
    0b1010_0000,
    0b1110_0111,
];
const SB2_CONST: u8 = 0x88;
const SB4_IN: [u8; 8] = [
    0b1000_1101,
    0b1101_1110,
    0b0101_1000,
    0b0010_0010,
    0b1101_1100,
    0b0001_0010,
    0b1100_1011,
    0b0101_0010,
];
const SB4_IN_CONST: u8 = affine_byte(&SB4_IN, 0, SB2_CONST);

/// The bits of the byte positions `i` with `i % 4 == class` in a plane.
const fn class(class: usize) -> u64 {
    let mut mask = 0;
    let mut i = class;
    while i < 16 {
        mask |= 0xf << (4 * i);
        i += 4;
    }
    mask
}

/// The byte positions each S-box takes in SL1 and SL2 (RFC 5794 §2.4.2):
/// SL1 runs SB1, SB2, SB3, SB4 over positions 0, 1, 2, 3 mod 4, SL2 runs
/// SB3, SB4, SB1, SB2.
const SL1: Layer = Layer {
    sb1: class(0),
    sb2: class(1),
    sb3: class(2),
    sb4: class(3),
};
const SL2: Layer = Layer {
    sb1: class(2),
    sb2: class(3),
    sb3: class(0),
    sb4: class(1),
};

struct Layer {
    sb1: u64,
    sb2: u64,
    sb3: u64,
    sb4: u64,
}

/// The diffusion layer A (RFC 5794 §2.4.3): bit `j` of row `i` is set when
/// `x_j` is a term of `y_i`.
const A_ROWS: [u16; 16] = {
    const TERMS: [[usize; 7]; 16] = [
        [3, 4, 6, 8, 9, 13, 14],
        [2, 5, 7, 8, 9, 12, 15],
        [1, 4, 6, 10, 11, 12, 15],
        [0, 5, 7, 10, 11, 13, 14],
        [0, 2, 5, 8, 11, 14, 15],
        [1, 3, 4, 9, 10, 14, 15],
        [0, 2, 7, 9, 10, 12, 13],
        [1, 3, 6, 8, 11, 12, 13],
        [0, 1, 4, 7, 10, 13, 15],
        [0, 1, 5, 6, 11, 12, 14],
        [2, 3, 5, 6, 8, 13, 15],
        [2, 3, 4, 7, 9, 12, 14],
        [1, 2, 6, 7, 9, 11, 12],
        [0, 3, 6, 7, 8, 10, 13],
        [0, 3, 4, 5, 9, 11, 14],
        [1, 2, 4, 5, 8, 10, 15],
    ];
    let mut rows = [0; 16];
    let mut i = 0;
    while i < 16 {
        let mut t = 0;
        while t < 7 {
            rows[i] |= 1 << TERMS[i][t];
            t += 1;
        }
        i += 1;
    }
    rows
};

/// For each offset `d`, the byte positions `i` whose output takes the input
/// at position `i + d` (mod 16).
const A_MASKS: [u64; 16] = {
    let mut masks = [0; 16];
    let mut d = 0;
    while d < 16 {
        let mut i = 0;
        while i < 16 {
            if (A_ROWS[i] >> ((i + d) % 16)) & 1 == 1 {
                masks[d] |= 0xf << (4 * i);
            }
            i += 1;
        }
        d += 1;
    }
    masks
};

/// A substitution layer: `S` and `S^-1` on every byte, SB4's positions
/// first taking `SB4_IN`, then each position keeping its S-box's output.
fn substitute(q: &mut State, layer: &Layer) {
    let mut forward = *q;
    sub_bytes(&mut forward);
    let into_sb4 = affine(q, &SB4_IN, SB4_IN_CONST);
    let mut backward: State =
        core::array::from_fn(|p| (q[p] & !layer.sb4) | (into_sb4[p] & layer.sb4));
    inv_sub_bytes(&mut backward);
    let sb2 = affine(&forward, &SB2_OUT, SB2_CONST);
    for (p, word) in q.iter_mut().enumerate() {
        *word = (forward[p] & layer.sb1)
            | (sb2[p] & layer.sb2)
            | (backward[p] & (layer.sb3 | layer.sb4));
    }
    forward.zeroize();
    backward.zeroize();
}

/// The diffusion layer A: each output byte position XORs the input
/// positions its row names, one rotation of the plane per offset.
fn diffuse(q: &mut State) {
    for word in q.iter_mut() {
        let x = *word;
        let mut y = 0;
        for (d, mask) in (0u32..).zip(A_MASKS) {
            y ^= x.rotate_right(4 * d) & mask;
        }
        *word = y;
    }
}

fn xor_into(q: &mut State, key: &State) {
    for (word, k) in q.iter_mut().zip(key) {
        *word ^= k;
    }
}

/// The odd round function FO(D, RK) = A(SL1(D ^ RK)) or the even round
/// function FE(D, RK) = A(SL2(D ^ RK)), in place.
fn round(q: &mut State, key: &State, odd: bool) {
    xor_into(q, key);
    substitute(q, if odd { &SL1 } else { &SL2 });
    diffuse(q);
}

/// The ARIA rounds over `keys`, n + 1 round keys for n rounds (RFC 5794
/// §2.3): encryption with the encryption round keys and decryption with the
/// decryption round keys alike.
fn crypt(keys: &[State], q: &mut State) {
    let rounds = keys.len() - 1;
    for (i, key) in keys[..rounds - 1].iter().enumerate() {
        round(q, key, i % 2 == 0);
    }
    xor_into(q, &keys[rounds - 1]);
    substitute(q, &SL2);
    xor_into(q, &keys[rounds]);
}

/// The byte of a block that [`pack`] puts at byte `m` of word `j` before
/// the transpose, so that the transpose moves its bit `p` to bit
/// `8m + j = 4i + b` of plane `p`.
const fn byte_index(j: usize, m: usize) -> usize {
    2 * m + j / 4
}

/// Pack four blocks into a [`State`].
fn pack(blocks: &[[u8; BLOCK_SIZE]; LANES]) -> State {
    let mut q: State = core::array::from_fn(|j| {
        u64::from_le_bytes(core::array::from_fn(|m| {
            blocks[j % LANES][byte_index(j, m)]
        }))
    });
    transpose(&mut q);
    q
}

/// Unpack a [`State`] into four blocks; leaves `q` transposed back.
fn unpack(q: &mut State, blocks: &mut [[u8; BLOCK_SIZE]; LANES]) {
    transpose(q);
    for (j, word) in q.iter().enumerate() {
        for (m, byte) in word.to_le_bytes().into_iter().enumerate() {
            blocks[j % LANES][byte_index(j, m)] = byte;
        }
    }
}

/// A 128-bit value in every lane.
fn broadcast(value: u128) -> State {
    let mut blocks = [value.to_be_bytes(); LANES];
    let q = pack(&blocks);
    blocks.zeroize();
    q
}

/// The value of lane 0.
fn lane_zero(q: &State) -> u128 {
    let mut q = *q;
    let mut blocks = [[0u8; BLOCK_SIZE]; LANES];
    unpack(&mut q, &mut blocks);
    let value = u128::from_be_bytes(blocks[0]);
    blocks.zeroize();
    q.zeroize();
    value
}

/// The left rotations of the round key groups (RFC 5794 §2.2): ek1 to ek4
/// rotate right by 19, ek5 to ek8 right by 31, ek9 to ek12 left by 61, ek13
/// to ek16 left by 31, ek17 left by 19.
const ROTATIONS: [u32; 5] = [128 - 19, 128 - 31, 61, 31, 19];

/// The round keys of one ARIA key, bitsliced and replicated into every
/// lane: the encryption round keys, then the decryption round keys. `N` is
/// the number of rounds plus one: 13, 15, or 17. They live in one heap
/// allocation, so moving a cipher copies a pointer, and they are zeroized on
/// drop.
struct KeySchedule<const N: usize> {
    keys: Box<[[State; N]; 2]>,
}

impl<const N: usize> KeySchedule<N> {
    /// Expand `key` (16, 24, or 32 bytes, which the public constructors
    /// ensure) straight into a zeroed allocation (RFC 5794 §2.2). Every
    /// temporary that holds key material is zeroized before this returns.
    fn new(key: &[u8]) -> Self {
        let mut schedule = Self {
            keys: Box::new([[[0; 8]; N]; 2]),
        };
        let mut k = [[0u8; 16]; 2];
        k.as_flattened_mut()[..key.len()].copy_from_slice(key);
        let constants = match key.len() {
            16 => [C[0], C[1], C[2]],
            24 => [C[1], C[2], C[0]],
            _ => [C[2], C[0], C[1]],
        };
        let mut w = [0u128; 4];
        w[0] = u128::from_be_bytes(k[0]);
        let mut q = broadcast(w[0]);
        round(&mut q, &broadcast(constants[0]), true);
        w[1] = lane_zero(&q) ^ u128::from_be_bytes(k[1]);
        k.zeroize();
        q = broadcast(w[1]);
        round(&mut q, &broadcast(constants[1]), false);
        w[2] = lane_zero(&q) ^ w[0];
        q = broadcast(w[2]);
        round(&mut q, &broadcast(constants[2]), true);
        w[3] = lane_zero(&q) ^ w[1];
        q.zeroize();
        let [encrypt, decrypt] = &mut *schedule.keys;
        for (i, slot) in encrypt.iter_mut().enumerate() {
            let rotation = ROTATIONS[i / 4];
            let j = i % 4;
            let mut value = if j < 3 {
                w[j] ^ w[j + 1].rotate_left(rotation)
            } else {
                w[0].rotate_left(rotation) ^ w[3]
            };
            *slot = broadcast(value);
            value.zeroize();
        }
        w.zeroize();
        // dk1 = ek(n+1), dk(i) = A(ek(n+2-i)), dk(n+1) = ek1.
        for (i, slot) in decrypt.iter_mut().enumerate() {
            *slot = encrypt[N - 1 - i];
            if i != 0 && i != N - 1 {
                diffuse(slot);
            }
        }
        schedule
    }

    fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        for_each_batch(blocks, |q| crypt(&self.keys[0], q));
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        for_each_batch(blocks, |q| crypt(&self.keys[1], q));
    }
}

impl<const N: usize> Drop for KeySchedule<N> {
    fn drop(&mut self) {
        self.keys.zeroize();
    }
}

/// Run `cipher` over `blocks`, four at a time; a short last batch only
/// changes how many lanes are copied back.
fn for_each_batch(blocks: &mut [[u8; BLOCK_SIZE]], cipher: impl Fn(&mut State)) {
    let mut batch = [[0u8; BLOCK_SIZE]; LANES];
    for chunk in blocks.chunks_mut(LANES) {
        batch[..chunk.len()].copy_from_slice(chunk);
        let mut q = pack(&batch);
        cipher(&mut q);
        unpack(&mut q, &mut batch);
        chunk.copy_from_slice(&batch[..chunk.len()]);
        q.zeroize();
    }
    batch.zeroize();
}

macro_rules! aria_cipher {
    ($name:ident, $bits:literal, $key_len:literal, $round_keys:literal) => {
        #[doc = concat!("ARIA-", $bits, ": a ", $key_len, "-byte key, expanded once into its round keys.")]
        ///
        /// The round keys live in one heap allocation, which is zeroized when
        /// the value drops; moving the value copies a pointer, not the key.
        /// Every method runs in constant time under a stack wipe; see the
        /// crate docs.
        pub struct $name {
            schedule: KeySchedule<$round_keys>,
        }

        impl $name {
            #[doc = concat!("Expand a ", $key_len, "-byte key.")]
            pub fn new(key: &[u8; $key_len]) -> Self {
                wiping_stack::<STACK_WORDS, _>(|| Self {
                    schedule: KeySchedule::new(key),
                })
            }

            /// Encrypt one block in place.
            pub fn encrypt_block(&self, block: &mut [u8; BLOCK_SIZE]) {
                self.encrypt_blocks(core::slice::from_mut(block));
            }

            /// Decrypt one block in place.
            pub fn decrypt_block(&self, block: &mut [u8; BLOCK_SIZE]) {
                self.decrypt_blocks(core::slice::from_mut(block));
            }

            /// Encrypt each block in place, four blocks per pass of the cipher.
            pub fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
                wiping_stack::<STACK_WORDS, _>(|| self.schedule.encrypt_blocks(blocks));
            }

            /// Decrypt each block in place, four blocks per pass of the cipher.
            pub fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
                wiping_stack::<STACK_WORDS, _>(|| self.schedule.decrypt_blocks(blocks));
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        impl sealed::Sealed for $name {}

        impl BlockCipher for $name {
            fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
                <$name>::encrypt_blocks(self, blocks);
            }

            fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
                <$name>::decrypt_blocks(self, blocks);
            }
        }
    };
}

aria_cipher!(Aria128, "128", 16, 13);
aria_cipher!(Aria192, "192", 24, 15);
aria_cipher!(Aria256, "256", 32, 17);

/// ARIA with the key size chosen at run time from the key's length.
#[derive(Debug)]
pub enum Aria {
    /// A 16-byte key.
    Aria128(Aria128),
    /// A 24-byte key.
    Aria192(Aria192),
    /// A 32-byte key.
    Aria256(Aria256),
}

impl Aria {
    /// Expand `key`, choosing ARIA-128, -192, or -256 by its length.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidKeyLength`] unless `key` is 16, 24, or 32 bytes.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        if let Ok(key) = key.try_into() {
            return Ok(Self::Aria128(Aria128::new(key)));
        }
        if let Ok(key) = key.try_into() {
            return Ok(Self::Aria192(Aria192::new(key)));
        }
        if let Ok(key) = key.try_into() {
            return Ok(Self::Aria256(Aria256::new(key)));
        }
        Err(Error::InvalidKeyLength { len: key.len() })
    }

    /// Encrypt one block in place.
    pub fn encrypt_block(&self, block: &mut [u8; BLOCK_SIZE]) {
        self.encrypt_blocks(core::slice::from_mut(block));
    }

    /// Decrypt one block in place.
    pub fn decrypt_block(&self, block: &mut [u8; BLOCK_SIZE]) {
        self.decrypt_blocks(core::slice::from_mut(block));
    }

    /// Encrypt each block in place, four blocks per pass of the cipher.
    pub fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        match self {
            Self::Aria128(cipher) => cipher.encrypt_blocks(blocks),
            Self::Aria192(cipher) => cipher.encrypt_blocks(blocks),
            Self::Aria256(cipher) => cipher.encrypt_blocks(blocks),
        }
    }

    /// Decrypt each block in place, four blocks per pass of the cipher.
    pub fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        match self {
            Self::Aria128(cipher) => cipher.decrypt_blocks(blocks),
            Self::Aria192(cipher) => cipher.decrypt_blocks(blocks),
            Self::Aria256(cipher) => cipher.decrypt_blocks(blocks),
        }
    }
}

impl sealed::Sealed for Aria {}

impl BlockCipher for Aria {
    fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        Aria::encrypt_blocks(self, blocks);
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        Aria::decrypt_blocks(self, blocks);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{A_ROWS, Aria, LANES, SL1, SL2, State, diffuse, pack, substitute, unpack};
    use crate::testing::TestRng;
    use crate::{Aria128, Aria192, Aria256, BLOCK_SIZE, Error};

    /// SB2 of RFC 5794 §2.4.2.
    const SB2: [u8; 256] = [
        0xe2, 0x4e, 0x54, 0xfc, 0x94, 0xc2, 0x4a, 0xcc, 0x62, 0x0d, 0x6a, 0x46, 0x3c, 0x4d, 0x8b,
        0xd1, 0x5e, 0xfa, 0x64, 0xcb, 0xb4, 0x97, 0xbe, 0x2b, 0xbc, 0x77, 0x2e, 0x03, 0xd3, 0x19,
        0x59, 0xc1, 0x1d, 0x06, 0x41, 0x6b, 0x55, 0xf0, 0x99, 0x69, 0xea, 0x9c, 0x18, 0xae, 0x63,
        0xdf, 0xe7, 0xbb, 0x00, 0x73, 0x66, 0xfb, 0x96, 0x4c, 0x85, 0xe4, 0x3a, 0x09, 0x45, 0xaa,
        0x0f, 0xee, 0x10, 0xeb, 0x2d, 0x7f, 0xf4, 0x29, 0xac, 0xcf, 0xad, 0x91, 0x8d, 0x78, 0xc8,
        0x95, 0xf9, 0x2f, 0xce, 0xcd, 0x08, 0x7a, 0x88, 0x38, 0x5c, 0x83, 0x2a, 0x28, 0x47, 0xdb,
        0xb8, 0xc7, 0x93, 0xa4, 0x12, 0x53, 0xff, 0x87, 0x0e, 0x31, 0x36, 0x21, 0x58, 0x48, 0x01,
        0x8e, 0x37, 0x74, 0x32, 0xca, 0xe9, 0xb1, 0xb7, 0xab, 0x0c, 0xd7, 0xc4, 0x56, 0x42, 0x26,
        0x07, 0x98, 0x60, 0xd9, 0xb6, 0xb9, 0x11, 0x40, 0xec, 0x20, 0x8c, 0xbd, 0xa0, 0xc9, 0x84,
        0x04, 0x49, 0x23, 0xf1, 0x4f, 0x50, 0x1f, 0x13, 0xdc, 0xd8, 0xc0, 0x9e, 0x57, 0xe3, 0xc3,
        0x7b, 0x65, 0x3b, 0x02, 0x8f, 0x3e, 0xe8, 0x25, 0x92, 0xe5, 0x15, 0xdd, 0xfd, 0x17, 0xa9,
        0xbf, 0xd4, 0x9a, 0x7e, 0xc5, 0x39, 0x67, 0xfe, 0x76, 0x9d, 0x43, 0xa7, 0xe1, 0xd0, 0xf5,
        0x68, 0xf2, 0x1b, 0x34, 0x70, 0x05, 0xa3, 0x8a, 0xd5, 0x79, 0x86, 0xa8, 0x30, 0xc6, 0x51,
        0x4b, 0x1e, 0xa6, 0x27, 0xf6, 0x35, 0xd2, 0x6e, 0x24, 0x16, 0x82, 0x5f, 0xda, 0xe6, 0x75,
        0xa2, 0xef, 0x2c, 0xb2, 0x1c, 0x9f, 0x5d, 0x6f, 0x80, 0x0a, 0x72, 0x44, 0x9b, 0x6c, 0x90,
        0x0b, 0x5b, 0x33, 0x7d, 0x5a, 0x52, 0xf3, 0x61, 0xa1, 0xf7, 0xb0, 0xd6, 0x3f, 0x7c, 0x6d,
        0xed, 0x14, 0xe0, 0xa5, 0x3d, 0x22, 0xb3, 0xf8, 0x89, 0xde, 0x71, 0x1a, 0xaf, 0xba, 0xb5,
        0x81,
    ];

    /// The AES S-box from its definition (FIPS 197 §5.1.1); SB1.
    fn aes_sbox(x: u8) -> u8 {
        let mut inverse = 1u8;
        for _ in 0..254 {
            inverse = gf_mul(inverse, x);
        }
        let b = if x == 0 { 0 } else { inverse };
        b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63
    }

    fn gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut product = 0;
        while b != 0 {
            if b & 1 == 1 {
                product ^= a;
            }
            let carry = a & 0x80 != 0;
            a <<= 1;
            if carry {
                a ^= 0x1b;
            }
            b >>= 1;
        }
        product
    }

    fn inverse_of(table: &[u8; 256]) -> [u8; 256] {
        let mut out = [0u8; 256];
        for (x, &y) in table.iter().enumerate() {
            out[usize::from(y)] = x as u8;
        }
        out
    }

    /// For every byte value, the sixteen output bytes of a bitsliced
    /// function given that value at every position.
    fn table(function: impl Fn(&mut State)) -> [[u8; 16]; 256] {
        core::array::from_fn(|x| {
            let mut q = pack(&[[x as u8; BLOCK_SIZE]; LANES]);
            function(&mut q);
            let mut blocks = [[0u8; BLOCK_SIZE]; LANES];
            unpack(&mut q, &mut blocks);
            blocks[0]
        })
    }

    #[test]
    fn substitution_layers_match_rfc_5794_for_every_byte() {
        let sb1: [u8; 256] = core::array::from_fn(|x| aes_sbox(x as u8));
        let sb3 = inverse_of(&sb1);
        let sb4 = inverse_of(&SB2);
        let sl1 = table(|q| substitute(q, &SL1));
        let sl2 = table(|q| substitute(q, &SL2));
        for x in 0..256 {
            let first = [sb1[x], SB2[x], sb3[x], sb4[x]];
            let second = [sb3[x], sb4[x], sb1[x], SB2[x]];
            for i in 0..16 {
                assert_eq!(sl1[x][i], first[i % 4], "SL1, x {x:#04x}, byte {i}");
                assert_eq!(sl2[x][i], second[i % 4], "SL2, x {x:#04x}, byte {i}");
            }
        }
    }

    #[test]
    fn diffusion_matches_rfc_5794_and_is_an_involution() {
        let mut rng = TestRng(5794);
        for _ in 0..64 {
            let mut blocks = [[0u8; BLOCK_SIZE]; LANES];
            rng.fill(blocks.as_flattened_mut());
            let mut q = pack(&blocks);
            diffuse(&mut q);
            let mut out = [[0u8; BLOCK_SIZE]; LANES];
            unpack(&mut q, &mut out);
            for (x, y) in blocks.iter().zip(&out) {
                let expected: [u8; 16] = core::array::from_fn(|i| {
                    (0..16)
                        .filter(|j| (A_ROWS[i] >> j) & 1 == 1)
                        .fold(0, |acc, j| acc ^ x[j])
                });
                assert_eq!(*y, expected);
            }
            let mut q = pack(&out);
            diffuse(&mut q);
            unpack(&mut q, &mut out);
            assert_eq!(out, blocks);
        }
    }

    fn hex<const N: usize>(text: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (byte, pair) in out.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
            let digits = core::str::from_utf8(pair).unwrap();
            *byte = u8::from_str_radix(digits, 16).unwrap();
        }
        out
    }

    const PLAINTEXT: &str = "00112233445566778899aabbccddeeff";

    /// RFC 5794 Appendix A.
    #[test]
    fn aria_matches_rfc_5794_appendix_a() {
        let cases: [(&[u8], &str); 3] = [
            (
                &hex::<16>("000102030405060708090a0b0c0d0e0f"),
                "d718fbd6ab644c739da95f3be6451778",
            ),
            (
                &hex::<24>("000102030405060708090a0b0c0d0e0f1011121314151617"),
                "26449c1805dbe7aa25a468ce263a9e79",
            ),
            (
                &hex::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
                "f92bd7c79fb72e2f2b8f80c1972d24fc",
            ),
        ];
        for (key, ciphertext) in cases {
            let cipher = Aria::new(key).unwrap();
            let mut block = hex::<16>(PLAINTEXT);
            cipher.encrypt_block(&mut block);
            assert_eq!(block, hex::<16>(ciphertext), "{}-byte key", key.len());
            cipher.decrypt_block(&mut block);
            assert_eq!(block, hex::<16>(PLAINTEXT));
        }
    }

    #[test]
    fn multi_block_path_equals_one_block_path_for_every_key_size() {
        let mut rng = TestRng(4);
        for key_len in [16, 24, 32] {
            let key = rng.bytes(key_len);
            let cipher = Aria::new(&key).unwrap();
            for count in 0..10 {
                let mut blocks = vec![[0u8; BLOCK_SIZE]; count];
                rng.fill(blocks.as_flattened_mut());
                let mut one_by_one = blocks.clone();
                for block in &mut one_by_one {
                    cipher.encrypt_block(block);
                }
                let mut together = blocks.clone();
                cipher.encrypt_blocks(&mut together);
                assert_eq!(together, one_by_one, "encrypt, {count} blocks");
                cipher.decrypt_blocks(&mut together);
                assert_eq!(together, blocks, "round trip, {count} blocks");
            }
        }
    }

    #[test]
    fn aria_new_rejects_other_key_lengths() {
        for len in [0, 1, 15, 17, 23, 25, 31, 33, 64] {
            assert_eq!(
                Aria::new(&vec![0; len]).err(),
                Some(Error::InvalidKeyLength { len })
            );
        }
    }

    #[test]
    fn fixed_size_types_agree_with_the_enum() {
        let mut block = [0x5a; BLOCK_SIZE];
        let mut expected = block;
        Aria128::new(&[1; 16]).encrypt_block(&mut block);
        Aria::new(&[1; 16]).unwrap().encrypt_block(&mut expected);
        assert_eq!(block, expected);
        Aria192::new(&[2; 24]).encrypt_block(&mut block);
        Aria::new(&[2; 24]).unwrap().encrypt_block(&mut expected);
        assert_eq!(block, expected);
        Aria256::new(&[3; 32]).encrypt_block(&mut block);
        Aria::new(&[3; 32]).unwrap().encrypt_block(&mut expected);
        assert_eq!(block, expected);
    }

    #[test]
    fn moving_a_cipher_copies_a_pointer_not_the_round_keys() {
        let pointer = size_of::<usize>();
        assert_eq!(size_of::<Aria128>(), pointer);
        assert_eq!(size_of::<Aria256>(), pointer);
        assert!(size_of::<Aria>() <= 2 * pointer);
    }
}
