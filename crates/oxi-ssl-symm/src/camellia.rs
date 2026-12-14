//! Camellia (RFC 3713) in constant time.
//!
//! # Layout
//!
//! The cipher is bitsliced eight blocks at a time. A [`Half`] holds one
//! 64-bit half (D1 or D2) of each of the eight blocks in eight `u64` planes:
//! plane `p` holds bit `p` of every byte, and byte `j` of the half of block
//! `b` (`t_{j+1}` in RFC 3713's F-function) sits at bit `8j + b`. So the
//! S-boxes run once on the eight planes for all 64 bytes, the byte moves of
//! the P-function are rotations of a plane by multiples of 8 bits, and
//! FL's 32-bit rotation moves bits between planes.
//!
//! # S-boxes
//!
//! SBOX1 is an inversion in GF(2^8) between affine maps, and so is the AES
//! S-box, over another representation of the field. So
//! `SBOX1(x) = OUT(S(IN(x ^ 0xc5))) ^ c` for the AES S-box `S` and linear
//! maps `IN` and `OUT`, which `scripts/symm-sbox-circuits.py` derives from
//! RFC 3713's table: it finds a linear equivalence by the algorithm of
//! Biryukov, De Cannière, Braeken, and Preneel ("A Toolbox for
//! Cryptanalysis: Linear and Affine Equivalence Algorithms", EUROCRYPT
//! 2003), then picks among the pairs the inversion's symmetries give the one
//! with the fewest XORs (14 and 17). `S` is the Boyar–Peralta circuit of the
//! AES module. SBOX2, SBOX3, and SBOX4 are SBOX1 with its output rotated
//! left one bit, right one bit, or its input rotated left one bit; in planes,
//! each rotation renames planes, and the byte positions that need it take
//! them through a constant mask. A unit test checks the composition against
//! RFC 3713's table for all 256 bytes.
//!
//! # Constant time
//!
//! Every function here is a fixed sequence of XOR, AND, OR, NOT, shifts and
//! rotations by constant amounts, and loads and stores at indices that depend
//! only on loop counters and the key length. The key schedule computes KA and
//! KB with the same bitsliced F-function, then takes subkeys by rotating
//! 128-bit integers by constant amounts.

use alloc::boxed::Box;
use core::fmt;

use zeroize::Zeroize;

use crate::aes::bitslice::{affine, affine_byte, sub_bytes, transpose};
use crate::block_cipher::sealed;
use crate::stack::wiping_stack;
use crate::{BLOCK_SIZE, BlockCipher, Error};

/// One 64-bit half of eight blocks, bitsliced (see the module docs).
type Half = [u64; 8];

/// Blocks per pass of the cipher.
const LANES: usize = 8;

/// The stack a call into Camellia may use, in 64-bit words: at least one and a
/// half times the 1,544 bytes a call writes below its wipe in the deepest of
/// the three x86-64 builds the depth test measures (`docs/research/residue.md`,
/// "Stack depth").
const STACK_WORDS: usize = 303;

/// The key schedule constants Sigma1 to Sigma6 (RFC 3713 §2.2).
const SIGMA: [u64; 6] = [
    0xa09e_667f_3bcc_908b,
    0xb67a_e858_4caa_73b2,
    0xc6ef_372f_e94f_82be,
    0x54ff_53a5_f1d3_6f1c,
    0x10e5_27fa_de68_2d1d,
    0xb056_88c2_b3e6_c1fd,
];

/// SBOX1(x) = OUT(S(IN(x ^ 0xc5))) ^ OUT_CONST, with `S` the AES S-box;
/// from `scripts/symm-sbox-circuits.py` (see the module docs).
const SBOX1_IN: [u8; 8] = [
    0b1000_0010,
    0b0001_0010,
    0b0000_1110,
    0b0101_0010,
    0b0010_0010,
    0b1010_1001,
    0b0000_1010,
    0b0010_1110,
];
const SBOX1_IN_CONST: u8 = affine_byte(&SBOX1_IN, 0, 0xc5);
const SBOX1_OUT: [u8; 8] = [
    0b0001_0011,
    0b0000_1001,
    0b0010_0001,
    0b1000_1111,
    0b0011_1001,
    0b1001_0100,
    0b0100_0000,
    0b1101_1001,
];
const SBOX1_OUT_CONST: u8 = 0x2c;

/// The bits of byte positions `j` (`t_{j+1}`) of a plane.
const fn positions(js: &[usize]) -> u64 {
    let mut mask = 0;
    let mut i = 0;
    while i < js.len() {
        mask |= 0xff << (8 * js[i]);
        i += 1;
    }
    mask
}

/// The byte positions of the F-function that take SBOX1, SBOX2, SBOX3, and
/// SBOX4 (RFC 3713 §2.4.1: t1 and t8, t2 and t5, t3 and t6, t4 and t7).
const SBOX1_AT: u64 = positions(&[0, 7]);
const SBOX2_AT: u64 = positions(&[1, 4]);
const SBOX3_AT: u64 = positions(&[2, 5]);
const SBOX4_AT: u64 = positions(&[3, 6]);

/// The P-function (RFC 3713 §2.4.1): bit `j` of row `i` is set when
/// `t_{j+1}` is a term of `y_{i+1}`.
const P_ROWS: [u8; 8] = [
    0b1110_1101,
    0b1101_1011,
    0b1011_0111,
    0b0111_1110,
    0b1110_0011,
    0b1101_0110,
    0b1011_1100,
    0b0111_1001,
];

/// For each offset `d`, the byte positions `i` whose output takes the input
/// at position `i + d` (mod 8).
const P_MASKS: [u64; 8] = {
    let mut masks = [0; 8];
    let mut d = 0;
    while d < 8 {
        let mut i = 0;
        while i < 8 {
            if (P_ROWS[i] >> ((i + d) % 8)) & 1 == 1 {
                masks[d] |= 0xff << (8 * i);
            }
            i += 1;
        }
        d += 1;
    }
    masks
};

/// The low 32 bits of a plane: byte positions 0 to 3, the left half of
/// the FL-function's input.
const LOW: u64 = 0xffff_ffff;

/// SBOX1 on every byte.
fn sbox1(x: &Half) -> Half {
    let mut q = affine(x, &SBOX1_IN, SBOX1_IN_CONST);
    sub_bytes(&mut q);
    let out = affine(&q, &SBOX1_OUT, SBOX1_OUT_CONST);
    q.zeroize();
    out
}

/// The S-function of F on every byte position: SBOX4's positions take
/// their input rotated left one bit, then SBOX2's and SBOX3's take the
/// output rotated left or right one bit.
fn s_function(x: &Half) -> Half {
    let input: Half = core::array::from_fn(|p| (x[p] & !SBOX4_AT) | (x[(p + 7) % 8] & SBOX4_AT));
    let y = sbox1(&input);
    core::array::from_fn(|p| {
        (y[p] & (SBOX1_AT | SBOX4_AT)) | (y[(p + 7) % 8] & SBOX2_AT) | (y[(p + 1) % 8] & SBOX3_AT)
    })
}

/// The P-function: each output byte position XORs the input positions its
/// row names, one rotation of the plane per offset.
fn p_function(t: &Half) -> Half {
    core::array::from_fn(|p| {
        let mut y = 0;
        for (d, mask) in (0u32..).zip(P_MASKS) {
            y ^= t[p].rotate_right(8 * d) & mask;
        }
        y
    })
}

/// `into` ^= F(input, key) (RFC 3713 §2.4.1).
fn feistel(into: &mut Half, input: &Half, key: &Half) {
    let x: Half = core::array::from_fn(|p| input[p] ^ key[p]);
    let s = s_function(&x);
    let f = p_function(&s);
    for (word, f) in into.iter_mut().zip(f) {
        *word ^= f;
    }
}

/// Rotate the 32-bit big-endian word in byte positions 0 to 3 left by one
/// bit: bit `p` of each byte takes bit `p - 1`, and bit 0 takes bit 7 of the
/// next byte, byte 3 taking byte 0's.
fn rotate_low_left(a: &Half) -> Half {
    let top = a[7] & LOW;
    core::array::from_fn(|p| {
        if p == 0 {
            (top >> 8) | ((top & 0xff) << 24)
        } else {
            a[p - 1] & LOW
        }
    })
}

/// FL (RFC 3713 §2.4.2): x2 ^= (x1 & k1) <<< 1, then x1 ^= x2 | k2. The
/// left halves are byte positions 0 to 3, the right halves 4 to 7.
fn fl(x: &mut Half, key: &Half) {
    let masked: Half = core::array::from_fn(|p| x[p] & key[p]);
    let rotated = rotate_low_left(&masked);
    for (word, r) in x.iter_mut().zip(rotated) {
        *word ^= r << 32;
    }
    for (word, k) in x.iter_mut().zip(key) {
        *word ^= (*word | k) >> 32;
    }
}

/// FLINV (RFC 3713 §2.4.2): y1 ^= y2 | k2, then y2 ^= (y1 & k1) <<< 1.
fn fl_inv(y: &mut Half, key: &Half) {
    for (word, k) in y.iter_mut().zip(key) {
        *word ^= (*word | k) >> 32;
    }
    let masked: Half = core::array::from_fn(|p| y[p] & key[p]);
    let rotated = rotate_low_left(&masked);
    for (word, r) in y.iter_mut().zip(rotated) {
        *word ^= r << 32;
    }
}

fn xor_into(into: &mut Half, key: &Half) {
    for (word, k) in into.iter_mut().zip(key) {
        *word ^= k;
    }
}

/// Encrypt, or decrypt, the eight blocks in (`d1`, `d2`) with the subkeys
/// in the order [`subkey_plan`] gives them. Decryption runs the same steps
/// with the subkeys swapped as RFC 3713 §2.3.3 lists: round and FL subkey
/// `i` becomes `n - 1 - i`, and the whitening pairs trade places.
fn crypt(keys: &[Half], d1: &mut Half, d2: &mut Half, decrypt: bool) {
    let n = keys.len();
    let groups = (n - 2) / 8;
    let at = |i: usize| if decrypt { &keys[n - 1 - i] } else { &keys[i] };
    let (pre, post) = if decrypt { (n - 2, 0) } else { (0, n - 2) };
    xor_into(d1, &keys[pre]);
    xor_into(d2, &keys[pre + 1]);
    for group in 0..groups {
        let base = 2 + 8 * group;
        for round in 0..6 {
            let key = at(base + round);
            if round % 2 == 0 {
                feistel(d2, d1, key);
            } else {
                feistel(d1, d2, key);
            }
        }
        if group + 1 < groups {
            fl(d1, at(base + 6));
            fl_inv(d2, at(base + 7));
        }
    }
    xor_into(d2, &keys[post]);
    xor_into(d1, &keys[post + 1]);
}

/// Pack the 8-byte halves `words[b]` (byte `j` at bits `8j`) of eight blocks.
fn pack(words: &[u64; LANES]) -> Half {
    let mut half = *words;
    transpose(&mut half);
    half
}

/// The halves [`pack`] took, one per block.
fn unpack(half: &Half) -> [u64; LANES] {
    let mut words = *half;
    transpose(&mut words);
    words
}

/// Where each subkey comes from: KL, KR, KA, or KB, rotated left by a
/// number of bits, its left (`true`) or right half. Listed in the order the
/// cipher uses them: kw1, kw2, then for each group of six rounds its six
/// subkeys and, between groups, the FL and FLINV subkeys, then kw3, kw4
/// (RFC 3713 §2.2).
#[derive(Clone, Copy)]
enum Source {
    Kl,
    Kr,
    Ka,
    Kb,
}

const PLAN_128: [(Source, u32, bool); 26] = {
    use Source::{Ka, Kl};
    [
        (Kl, 0, true),
        (Kl, 0, false),
        (Ka, 0, true),
        (Ka, 0, false),
        (Kl, 15, true),
        (Kl, 15, false),
        (Ka, 15, true),
        (Ka, 15, false),
        (Ka, 30, true),
        (Ka, 30, false),
        (Kl, 45, true),
        (Kl, 45, false),
        (Ka, 45, true),
        (Kl, 60, false),
        (Ka, 60, true),
        (Ka, 60, false),
        (Kl, 77, true),
        (Kl, 77, false),
        (Kl, 94, true),
        (Kl, 94, false),
        (Ka, 94, true),
        (Ka, 94, false),
        (Kl, 111, true),
        (Kl, 111, false),
        (Ka, 111, true),
        (Ka, 111, false),
    ]
};

const PLAN_256: [(Source, u32, bool); 34] = {
    use Source::{Ka, Kb, Kl, Kr};
    [
        (Kl, 0, true),
        (Kl, 0, false),
        (Kb, 0, true),
        (Kb, 0, false),
        (Kr, 15, true),
        (Kr, 15, false),
        (Ka, 15, true),
        (Ka, 15, false),
        (Kr, 30, true),
        (Kr, 30, false),
        (Kb, 30, true),
        (Kb, 30, false),
        (Kl, 45, true),
        (Kl, 45, false),
        (Ka, 45, true),
        (Ka, 45, false),
        (Kl, 60, true),
        (Kl, 60, false),
        (Kr, 60, true),
        (Kr, 60, false),
        (Kb, 60, true),
        (Kb, 60, false),
        (Kl, 77, true),
        (Kl, 77, false),
        (Ka, 77, true),
        (Ka, 77, false),
        (Kr, 94, true),
        (Kr, 94, false),
        (Ka, 94, true),
        (Ka, 94, false),
        (Kl, 111, true),
        (Kl, 111, false),
        (Kb, 111, true),
        (Kb, 111, false),
    ]
};

/// The subkey plan for `N` subkeys: 26 for 128-bit keys, 34 for longer.
fn subkey_plan(n: usize) -> &'static [(Source, u32, bool)] {
    if n == PLAN_128.len() {
        &PLAN_128
    } else {
        &PLAN_256
    }
}

/// D1 and D2 of eight blocks with `value` in block 0 and zeros elsewhere, for
/// the key schedule's F-functions.
fn lane_zero(value: u128) -> (Half, Half) {
    let mut words = [0u64; LANES];
    words[0] = ((value >> 64) as u64).swap_bytes();
    let d1 = pack(&words);
    words[0] = (value as u64).swap_bytes();
    let d2 = pack(&words);
    words.zeroize();
    (d1, d2)
}

/// The 128-bit value of block 0 of (`d1`, `d2`).
fn lane_zero_value(d1: &Half, d2: &Half) -> u128 {
    let mut words = unpack(d1);
    let mut value = u128::from(words[0].swap_bytes()) << 64;
    words = unpack(d2);
    value |= u128::from(words[0].swap_bytes());
    words.zeroize();
    value
}

/// A 64-bit value replicated into every lane.
fn broadcast(value: u64) -> Half {
    pack(&[value.swap_bytes(); LANES])
}

/// The subkeys of one Camellia key, bitsliced and replicated into every
/// lane, in the order [`crypt`] reads them. `N` is 26 for 128-bit keys and
/// 34 for longer ones. They live in one heap allocation, so moving a cipher
/// copies a pointer, and they are zeroized on drop.
struct KeySchedule<const N: usize> {
    subkeys: Box<[Half; N]>,
}

impl<const N: usize> KeySchedule<N> {
    /// Expand `key` (16, 24, or 32 bytes, which the public constructors
    /// ensure) straight into a zeroed allocation (RFC 3713 §2.2). Every
    /// temporary that holds key material is zeroized before this returns.
    fn new(key: &[u8]) -> Self {
        let mut schedule = Self {
            subkeys: Box::new([[0; 8]; N]),
        };
        // KL and KR (RFC 3713 §2.2): a 24-byte key's KR ends in the
        // complement of its last 8 bytes.
        let mut k = [[0u8; 16]; 2];
        k.as_flattened_mut()[..key.len()].copy_from_slice(key);
        if key.len() == 24 {
            for i in 8..16 {
                k[1][i] = !k[1][i - 8];
            }
        }
        let mut kl = u128::from_be_bytes(k[0]);
        let mut kr = u128::from_be_bytes(k[1]);
        k.zeroize();
        let sigma: [Half; 6] = SIGMA.map(broadcast);
        let (mut d1, mut d2) = lane_zero(kl ^ kr);
        feistel(&mut d2, &d1, &sigma[0]);
        feistel(&mut d1, &d2, &sigma[1]);
        let (mut l1, mut l2) = lane_zero(kl);
        xor_into(&mut d1, &l1);
        xor_into(&mut d2, &l2);
        feistel(&mut d2, &d1, &sigma[2]);
        feistel(&mut d1, &d2, &sigma[3]);
        let mut ka = lane_zero_value(&d1, &d2);
        let mut kb = 0;
        if N > PLAN_128.len() {
            (l1, l2) = lane_zero(ka ^ kr);
            feistel(&mut l2, &l1, &sigma[4]);
            feistel(&mut l1, &l2, &sigma[5]);
            kb = lane_zero_value(&l1, &l2);
        }
        for (subkey, &(source, rotation, left)) in schedule.subkeys.iter_mut().zip(subkey_plan(N)) {
            let value = match source {
                Source::Kl => kl,
                Source::Kr => kr,
                Source::Ka => ka,
                Source::Kb => kb,
            }
            .rotate_left(rotation);
            let mut half = if left {
                (value >> 64) as u64
            } else {
                value as u64
            };
            *subkey = broadcast(half);
            half.zeroize();
        }
        for half in [&mut d1, &mut d2, &mut l1, &mut l2] {
            half.zeroize();
        }
        kl.zeroize();
        kr.zeroize();
        ka.zeroize();
        kb.zeroize();
        schedule
    }

    fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        for_each_batch(blocks, |d1, d2| crypt(&*self.subkeys, d1, d2, false));
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        for_each_batch(blocks, |d1, d2| crypt(&*self.subkeys, d1, d2, true));
    }
}

impl<const N: usize> Drop for KeySchedule<N> {
    fn drop(&mut self) {
        self.subkeys.zeroize();
    }
}

/// Run `cipher` over `blocks`, eight at a time; a short last batch only
/// changes how many lanes are copied back. The cipher's output block is
/// (D2, D1), RFC 3713 §2.3.1.
fn for_each_batch(blocks: &mut [[u8; BLOCK_SIZE]], cipher: impl Fn(&mut Half, &mut Half)) {
    let mut left = [0u64; LANES];
    let mut right = [0u64; LANES];
    for chunk in blocks.chunks_mut(LANES) {
        for ((l, r), block) in left.iter_mut().zip(right.iter_mut()).zip(chunk.iter()) {
            let value = u128::from_be_bytes(*block);
            *l = ((value >> 64) as u64).swap_bytes();
            *r = (value as u64).swap_bytes();
        }
        let mut d1 = pack(&left);
        let mut d2 = pack(&right);
        cipher(&mut d1, &mut d2);
        left = unpack(&d2);
        right = unpack(&d1);
        for ((l, r), block) in left.iter().zip(&right).zip(chunk.iter_mut()) {
            *block =
                ((u128::from(l.swap_bytes()) << 64) | u128::from(r.swap_bytes())).to_be_bytes();
        }
        d1.zeroize();
        d2.zeroize();
    }
    left.zeroize();
    right.zeroize();
}

macro_rules! camellia_cipher {
    ($name:ident, $bits:literal, $key_len:literal, $subkeys:literal) => {
        #[doc = concat!("Camellia-", $bits, ": a ", $key_len, "-byte key, expanded once into its subkeys.")]
        ///
        /// The subkeys live in one heap allocation, which is zeroized when the
        /// value drops; moving the value copies a pointer, not the key. Every
        /// method runs in constant time under a stack wipe; see the crate
        /// docs.
        pub struct $name {
            schedule: KeySchedule<$subkeys>,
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

            /// Encrypt each block in place, eight blocks per pass of the cipher.
            pub fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
                wiping_stack::<STACK_WORDS, _>(|| self.schedule.encrypt_blocks(blocks));
            }

            /// Decrypt each block in place, eight blocks per pass of the cipher.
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

camellia_cipher!(Camellia128, "128", 16, 26);
camellia_cipher!(Camellia192, "192", 24, 34);
camellia_cipher!(Camellia256, "256", 32, 34);

/// Camellia with the key size chosen at run time from the key's length.
#[derive(Debug)]
pub enum Camellia {
    /// A 16-byte key.
    Camellia128(Camellia128),
    /// A 24-byte key.
    Camellia192(Camellia192),
    /// A 32-byte key.
    Camellia256(Camellia256),
}

impl Camellia {
    /// Expand `key`, choosing Camellia-128, -192, or -256 by its length.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidKeyLength`] unless `key` is 16, 24, or 32 bytes.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        if let Ok(key) = key.try_into() {
            return Ok(Self::Camellia128(Camellia128::new(key)));
        }
        if let Ok(key) = key.try_into() {
            return Ok(Self::Camellia192(Camellia192::new(key)));
        }
        if let Ok(key) = key.try_into() {
            return Ok(Self::Camellia256(Camellia256::new(key)));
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

    /// Encrypt each block in place, eight blocks per pass of the cipher.
    pub fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        match self {
            Self::Camellia128(cipher) => cipher.encrypt_blocks(blocks),
            Self::Camellia192(cipher) => cipher.encrypt_blocks(blocks),
            Self::Camellia256(cipher) => cipher.encrypt_blocks(blocks),
        }
    }

    /// Decrypt each block in place, eight blocks per pass of the cipher.
    pub fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        match self {
            Self::Camellia128(cipher) => cipher.decrypt_blocks(blocks),
            Self::Camellia192(cipher) => cipher.decrypt_blocks(blocks),
            Self::Camellia256(cipher) => cipher.decrypt_blocks(blocks),
        }
    }
}

impl sealed::Sealed for Camellia {}

impl BlockCipher for Camellia {
    fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        Camellia::encrypt_blocks(self, blocks);
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        Camellia::decrypt_blocks(self, blocks);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{Camellia, Half, LANES, P_ROWS, p_function, pack, s_function, sbox1, unpack};
    use crate::testing::TestRng;
    use crate::{BLOCK_SIZE, Camellia128, Camellia192, Camellia256, Error};

    /// SBOX1 of RFC 3713 §2.4.1.
    const SBOX1: [u8; 256] = [
        112, 130, 44, 236, 179, 39, 192, 229, 228, 133, 87, 53, 234, 12, 174, 65, 35, 239, 107,
        147, 69, 25, 165, 33, 237, 14, 79, 78, 29, 101, 146, 189, 134, 184, 175, 143, 124, 235, 31,
        206, 62, 48, 220, 95, 94, 197, 11, 26, 166, 225, 57, 202, 213, 71, 93, 61, 217, 1, 90, 214,
        81, 86, 108, 77, 139, 13, 154, 102, 251, 204, 176, 45, 116, 18, 43, 32, 240, 177, 132, 153,
        223, 76, 203, 194, 52, 126, 118, 5, 109, 183, 169, 49, 209, 23, 4, 215, 20, 88, 58, 97,
        222, 27, 17, 28, 50, 15, 156, 22, 83, 24, 242, 34, 254, 68, 207, 178, 195, 181, 122, 145,
        36, 8, 232, 168, 96, 252, 105, 80, 170, 208, 160, 125, 161, 137, 98, 151, 84, 91, 30, 149,
        224, 255, 100, 210, 16, 196, 0, 72, 163, 247, 117, 219, 138, 3, 230, 218, 9, 63, 221, 148,
        135, 92, 131, 2, 205, 74, 144, 51, 115, 103, 246, 243, 157, 127, 191, 226, 82, 155, 216,
        38, 200, 55, 198, 59, 129, 150, 111, 75, 19, 190, 99, 46, 233, 121, 167, 140, 159, 110,
        188, 142, 41, 245, 249, 182, 47, 253, 180, 89, 120, 152, 6, 106, 231, 70, 113, 186, 212,
        37, 171, 66, 136, 162, 141, 250, 114, 7, 185, 85, 248, 238, 172, 10, 54, 73, 42, 104, 60,
        56, 241, 164, 64, 40, 211, 123, 187, 201, 67, 193, 21, 227, 173, 244, 119, 199, 128, 158,
    ];

    /// For every byte value, the eight output bytes of a bitsliced function
    /// given that value at every position of every lane.
    fn table(function: fn(&Half) -> Half) -> [[u8; 8]; 256] {
        core::array::from_fn(|x| {
            let words = [u64::from_le_bytes([x as u8; 8]); LANES];
            unpack(&function(&pack(&words)))[0].to_le_bytes()
        })
    }

    #[test]
    fn sbox1_matches_rfc_3713_for_every_byte() {
        let outputs = table(sbox1);
        for (x, (output, expected)) in outputs.iter().zip(SBOX1).enumerate() {
            assert_eq!(*output, [expected; 8], "x {x:#04x}");
        }
    }

    #[test]
    fn s_function_applies_sbox1_to_sbox4_by_position() {
        let outputs = table(s_function);
        for x in 0..256usize {
            let s1 = SBOX1[x];
            let s2 = s1.rotate_left(1);
            let s3 = s1.rotate_left(7);
            let s4 = SBOX1[usize::from((x as u8).rotate_left(1))];
            assert_eq!(outputs[x], [s1, s2, s3, s4, s2, s3, s4, s1], "x {x:#04x}");
        }
    }

    #[test]
    fn p_function_matches_rfc_3713() {
        let mut rng = TestRng(3713);
        for _ in 0..64 {
            let mut lanes = [[0u8; 8]; LANES];
            for lane in &mut lanes {
                rng.fill(lane);
            }
            let words = lanes.map(u64::from_le_bytes);
            let output = unpack(&p_function(&pack(&words)));
            for (lane, word) in lanes.iter().zip(output) {
                let expected: [u8; 8] = core::array::from_fn(|i| {
                    (0..8)
                        .filter(|j| (P_ROWS[i] >> j) & 1 == 1)
                        .fold(0, |y, j| y ^ lane[j])
                });
                assert_eq!(word.to_le_bytes(), expected);
            }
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

    const PLAINTEXT: &str = "0123456789abcdeffedcba9876543210";

    /// RFC 3713 Appendix A.
    #[test]
    fn camellia_matches_rfc_3713_appendix_a() {
        let cases: [(&[u8], &str); 3] = [
            (
                &hex::<16>("0123456789abcdeffedcba9876543210"),
                "67673138549669730857065648eabe43",
            ),
            (
                &hex::<24>("0123456789abcdeffedcba98765432100011223344556677"),
                "b4993401b3e996f84ee5cee7d79b09b9",
            ),
            (
                &hex::<32>("0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff"),
                "9acc237dff16d76c20ef7c919e3a7509",
            ),
        ];
        for (key, ciphertext) in cases {
            let cipher = Camellia::new(key).unwrap();
            let mut block = hex::<16>(PLAINTEXT);
            cipher.encrypt_block(&mut block);
            assert_eq!(block, hex::<16>(ciphertext), "{}-byte key", key.len());
            cipher.decrypt_block(&mut block);
            assert_eq!(block, hex::<16>(PLAINTEXT));
        }
    }

    #[test]
    fn multi_block_path_equals_one_block_path_for_every_key_size() {
        let mut rng = TestRng(8);
        for key_len in [16, 24, 32] {
            let key = rng.bytes(key_len);
            let cipher = Camellia::new(&key).unwrap();
            for count in 0..20 {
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
    fn camellia_new_rejects_other_key_lengths() {
        for len in [0, 1, 15, 17, 23, 25, 31, 33, 64] {
            assert_eq!(
                Camellia::new(&vec![0; len]).err(),
                Some(Error::InvalidKeyLength { len })
            );
        }
    }

    #[test]
    fn fixed_size_types_agree_with_the_enum() {
        let mut block = [0x5a; BLOCK_SIZE];
        let mut expected = block;
        Camellia128::new(&[1; 16]).encrypt_block(&mut block);
        Camellia::new(&[1; 16])
            .unwrap()
            .encrypt_block(&mut expected);
        assert_eq!(block, expected);
        Camellia192::new(&[2; 24]).encrypt_block(&mut block);
        Camellia::new(&[2; 24])
            .unwrap()
            .encrypt_block(&mut expected);
        assert_eq!(block, expected);
        Camellia256::new(&[3; 32]).encrypt_block(&mut block);
        Camellia::new(&[3; 32])
            .unwrap()
            .encrypt_block(&mut expected);
        assert_eq!(block, expected);
    }

    #[test]
    fn moving_a_cipher_copies_a_pointer_not_the_subkeys() {
        let pointer = size_of::<usize>();
        assert_eq!(size_of::<Camellia128>(), pointer);
        assert_eq!(size_of::<Camellia256>(), pointer);
        assert!(size_of::<Camellia>() <= 2 * pointer);
    }
}
