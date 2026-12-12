//! Triple DES one block at a time, for the chained modes: CBC encryption,
//! CFB, OFB, and CMAC need each block's output before the next block's
//! input, so a 64-lane pass would carry a single block.
//!
//! # Halves
//!
//! A half of the block is four words, [`Copies`]: word `k` holds bit `k` of
//! each of the half's eight nibbles, nibble `t` at bit `LANE[t]`, in every
//! byte. E gives S-box `s` nibble `s` of R as its inputs 2 to 5, and the last
//! bit of nibble `s - 1` and the first of nibble `s + 1` as inputs 1 and 6.
//! So input 2 of all eight S-boxes is word 0 of R, input 5 is word 3, and
//! inputs 1 and 6 are words 3 and 0 rotated by one bit; XORed with the round
//! key, held the same way ([`SelectKey`]), they are the S-boxes' inputs.
//!
//! # S-boxes
//!
//! The eight S-boxes run together as one multiplexer tree over their tables,
//! 64 lanes to a word: bit `LANE[s]` of each byte is a lane of S-box `s`, so
//! an input word gives each lane its own S-box's input. Output bit `o` of
//! S-box `s` has two lanes, in byte `OUT_BYTE[4s + o]` and the byte `DELTA`
//! above it, which hold that output for input 1 clear and set. The tree's 32
//! words are the tables: word `e`, lane by lane, is the output for inputs 2
//! to 6 spelling `e`. Five levels of `a ^ (x & (a ^ b))` pick a word by
//! inputs 2 to 6, and a rotation by `DELTA` bytes and one more such step pick
//! by input 1, leaving each output in its first lane.
//!
//! # P
//!
//! P sends each output to a bit of f. `GATHER[k]` collects bit `k` of each
//! of f's nibbles into the lowest byte, with one rotation and one mask for
//! the outputs that move the same distance, and multiplying by `REPEAT`
//! copies that byte into every byte, ready to XOR into word `k` of the other
//! half. `LANE` and `OUT_BYTE` were picked by a search over the lane orders
//! that keep inputs 1 and 6 one rotation away (`LANE[t]` is `r + t` or
//! `r - t`, modulo 8) and over the bytes each output can take, for the fewest
//! rotations: 15 for the four bytes. Any choice computes the same cipher.
//!
//! IP and the final permutation move a block's bits the same way, through
//! the half packed into one word, byte `k` holding the byte of word `k`.
//!
//! # Constant time
//!
//! Every function here is a fixed sequence of AND, OR, XOR, rotations and
//! shifts by constant amounts, and multiplications by `REPEAT`, on words
//! that hold the block. No mask comes from a single secret bit: a
//! multiplication copies a whole byte of eight secret bits, and the round
//! keys come from the 64-lane schedule's masks by AND and OR. The tables and
//! masks are constants built at compile time from FIPS 46-3's, and no index
//! depends on the block or the key.

use super::{FP, IP, P, ROUNDS, RoundKey, S, TDEA_ROUNDS};

/// A round key as the six input words of the S-box tree: word `j` holds, at
/// bit `LANE[s]` of every byte, the key bit S-box `s` takes as input `j + 1`.
pub(super) type SelectKey = [u64; 6];

/// A half of the block: word `k` holds bit `k` of each nibble, nibble `t` at
/// bit `LANE[t]`, in every byte.
type Copies = [u64; 4];

/// One in the lowest bit of each byte: multiplying a byte by it copies the
/// byte into every byte of a word.
const REPEAT: u64 = 0x0101_0101_0101_0101;

/// The bit of each byte that holds nibble `t` of a half, and the lane of
/// S-box `t`.
const LANE: [u32; 8] = [2, 1, 0, 7, 6, 5, 4, 3];

/// How far up, within a byte, the lane of S-box `s` is from that of S-box
/// `s + 1`.
const UP: u32 = (LANE[0] + 8 - LANE[1]) % 8;

/// The byte of output bit `m` of the S-boxes (bit `o` of S-box `s` at
/// `m = 4s + o`) for input 1 clear; the byte `DELTA` above it, wrapping,
/// holds it for input 1 set.
const OUT_BYTE: [u32; 32] = [
    0, 1, 2, 7, 1, 0, 6, 3, 7, 0, 1, 6, 2, 7, 5, 0, 7, 6, 0, 5, 6, 0, 1, 7, 7, 0, 6, 1, 0, 7, 6, 5,
];

/// How many bytes apart the two lanes of an output are.
const DELTA: u32 = 4;

/// Output bits 1 to 4 of S-box `s` for the six-bit input `x` (input 1 the
/// most significant): row from inputs 1 and 6, column from inputs 2 to 5.
const fn sbox(s: usize, x: usize) -> u8 {
    S[s][((x >> 4) & 2) | (x & 1)][(x >> 1) & 15]
}

/// The tree's tables: word `e` holds each output for inputs 2 to 6 spelling
/// `e` (input 2 the most significant), in its first lane with input 1 clear
/// and its second with input 1 set.
const TABLE: [u64; 32] = {
    let mut table = [0u64; 32];
    let mut e = 0;
    while e < 32 {
        let mut m = 0;
        while m < 32 {
            let (s, o) = (m / 4, m % 4);
            let first = 8 * OUT_BYTE[m] + LANE[s];
            let second = 8 * ((OUT_BYTE[m] + DELTA) % 8) + LANE[s];
            table[e] |= (((sbox(s, e) >> (3 - o)) & 1) as u64) << first;
            table[e] |= (((sbox(s, 32 | e) >> (3 - o)) & 1) as u64) << second;
            m += 1;
        }
        e += 1;
    }
    table
};

/// The tree's first level picks `TABLE[i]` or `TABLE[i + 16]` by input 2, as
/// `LOW[i] ^ (input & FLIP[i])`.
const LOW: [u64; 16] = {
    let mut low = [0u64; 16];
    let mut i = 0;
    while i < 16 {
        low[i] = TABLE[i];
        i += 1;
    }
    low
};

const FLIP: [u64; 16] = {
    let mut flip = [0u64; 16];
    let mut i = 0;
    while i < 16 {
        flip[i] = TABLE[i] ^ TABLE[i + 16];
        i += 1;
    }
    flip
};

/// A fixed move of bits from one word to another, as a mask for each
/// rotation: bit `b` of `masks[r]` set means bit `b` of the result is bit
/// `b - r` (wrapping) of the input.
struct Moves {
    masks: [u64; 64],
}

impl Moves {
    const fn new() -> Self {
        Self { masks: [0; 64] }
    }

    /// Bit `from` of the input goes to bit `to` of the result.
    const fn add(mut self, from: u32, to: u32) -> Self {
        self.masks[((to + 64 - from) % 64) as usize] |= 1 << to;
        self
    }

    /// How many rotations the move takes.
    const fn count(&self) -> usize {
        let mut count = 0;
        let mut r = 0;
        while r < 64 {
            if self.masks[r] != 0 {
                count += 1;
            }
            r += 1;
        }
        count
    }

    /// Each rotation the move takes, with its mask; `N` is [`Moves::count`].
    const fn compact<const N: usize>(&self) -> [(u32, u64); N] {
        let mut out = [(0, 0); N];
        let mut n = 0;
        let mut r = 0;
        while r < 64 {
            if self.masks[r] != 0 {
                out[n] = (r as u32, self.masks[r]);
                n += 1;
            }
            r += 1;
        }
        out
    }
}

/// Apply a move given as its rotations and masks, joining the parts in
/// pairs.
#[inline(always)]
fn apply<const N: usize>(moves: &[(u32, u64); N], x: u64) -> u64 {
    let mut parts: [u64; N] = core::array::from_fn(|i| x.rotate_left(moves[i].0) & moves[i].1);
    let mut len = N;
    while len > 1 {
        let half = len / 2;
        for i in 0..half {
            parts[i] ^= parts[len - 1 - i];
        }
        len -= half;
    }
    parts[0]
}

/// P for one byte of f: from the S-boxes' outputs, each in its first lane,
/// to bit `k` of each of f's nibbles, nibble `t` at bit `LANE[t]` of the
/// lowest byte.
const fn gather(k: usize) -> Moves {
    let mut moves = Moves::new();
    let mut t = 0;
    while t < 8 {
        let m = P[4 * t + k] as usize - 1;
        moves = moves.add(8 * OUT_BYTE[m] + LANE[m / 4], LANE[t]);
        t += 1;
    }
    moves
}
const GATHER: [Moves; 4] = [gather(0), gather(1), gather(2), gather(3)];
const F0: [(u32, u64); GATHER[0].count()] = GATHER[0].compact();
const F1: [(u32, u64); GATHER[1].count()] = GATHER[1].compact();
const F2: [(u32, u64); GATHER[2].count()] = GATHER[2].compact();
const F3: [(u32, u64); GATHER[3].count()] = GATHER[3].compact();

/// Where bit `i` of a half (counted from 0 at FIPS bit 1) sits in the half
/// packed into one word: byte `i % 4`, bit `LANE[i / 4]`.
const fn packed_bit(i: usize) -> u32 {
    8 * (i % 4) as u32 + LANE[i / 4]
}

/// The bit of a block's `u64` (FIPS bit 1 the most significant) that holds
/// FIPS bit `n`.
const fn block_bit(n: u8) -> u32 {
    64 - n as u32
}

/// IP, from a block to L0 (or R0), packed.
const fn initial(right: bool) -> Moves {
    let offset = if right { 32 } else { 0 };
    let mut moves = Moves::new();
    let mut i = 0;
    while i < 32 {
        moves = moves.add(block_bit(IP[offset + i]), packed_bit(i));
        i += 1;
    }
    moves
}
const IP_LEFT_MOVES: Moves = initial(false);
const IP_LEFT: [(u32, u64); IP_LEFT_MOVES.count()] = IP_LEFT_MOVES.compact();
const IP_RIGHT_MOVES: Moves = initial(true);
const IP_RIGHT: [(u32, u64); IP_RIGHT_MOVES.count()] = IP_RIGHT_MOVES.compact();

/// The final permutation, from L16 (or R16), packed, to the bits of the
/// block it fills: the preoutput is R16 L16.
const fn last(left: bool) -> Moves {
    let mut moves = Moves::new();
    let mut n = 0;
    while n < 64 {
        let bit = FP[n] as usize - 1;
        if (bit >= 32) == left {
            moves = moves.add(packed_bit(bit % 32), block_bit(n as u8 + 1));
        }
        n += 1;
    }
    moves
}
const FP_LEFT_MOVES: Moves = last(true);
const FP_LEFT: [(u32, u64); FP_LEFT_MOVES.count()] = FP_LEFT_MOVES.compact();
const FP_RIGHT_MOVES: Moves = last(false);
const FP_RIGHT: [(u32, u64); FP_RIGHT_MOVES.count()] = FP_RIGHT_MOVES.compact();

/// A packed half as [`Copies`].
#[inline(always)]
fn copies(packed: u64) -> Copies {
    core::array::from_fn(|k| ((packed >> (8 * k)) & 0xff).wrapping_mul(REPEAT))
}

/// [`Copies`] packed into one word.
#[inline(always)]
fn packed(copies: &Copies) -> u64 {
    (0..4).fold(0, |packed, k| packed | (copies[k] & (0xff << (8 * k))))
}

/// The tree's input words for a round key given as the 64-lane path's masks.
pub(super) fn select_key(masks: &RoundKey, out: &mut SelectKey) {
    for (j, word) in out.iter_mut().enumerate() {
        *word = (0..8).fold(0, |word, s| word | (masks[6 * s + j] & (REPEAT << LANE[s])));
    }
}

/// f(R, K) of FIPS 46-3 XORed into `into`, with R in `from`.
#[inline(always)]
fn feistel(into: &mut Copies, from: &Copies, key: &SelectKey) {
    let a1 = from[3].rotate_right(UP) ^ key[0];
    let a2 = from[0] ^ key[1];
    let a3 = from[1] ^ key[2];
    let a4 = from[2] ^ key[3];
    let a5 = from[3] ^ key[4];
    let a6 = from[0].rotate_left(UP) ^ key[5];
    let mut v: [u64; 16] = core::array::from_fn(|i| LOW[i] ^ (a2 & FLIP[i]));
    for i in 0..8 {
        v[i] ^= a3 & (v[i] ^ v[i + 8]);
    }
    for i in 0..4 {
        v[i] ^= a4 & (v[i] ^ v[i + 4]);
    }
    for i in 0..2 {
        v[i] ^= a5 & (v[i] ^ v[i + 2]);
    }
    let w = v[0] ^ (a6 & (v[0] ^ v[1]));
    let out = w ^ (a1 & (w ^ w.rotate_right(8 * DELTA)));
    into[0] ^= apply(&F0, out).wrapping_mul(REPEAT);
    into[1] ^= apply(&F1, out).wrapping_mul(REPEAT);
    into[2] ^= apply(&F2, out).wrapping_mul(REPEAT);
    into[3] ^= apply(&F3, out).wrapping_mul(REPEAT);
}

/// The 16 rounds of one DES operation on (`left`, `right`), as the 64-lane
/// path's `des_rounds` runs them; `REVERSE` takes the keys last to first.
#[inline(always)]
fn des_rounds<const REVERSE: bool>(left: &mut Copies, right: &mut Copies, keys: &[SelectKey]) {
    for pair in 0..ROUNDS / 2 {
        let at = |i: usize| {
            if REVERSE {
                &keys[ROUNDS - 1 - i]
            } else {
                &keys[i]
            }
        };
        feistel(left, right, at(2 * pair));
        feistel(right, left, at(2 * pair + 1));
    }
}

/// TDEA encryption, or with `DECRYPT` decryption, of one block. `keys` holds
/// the 48 round keys in the order encryption uses them, as the 64-lane
/// path's `crypt` takes its masks.
pub(super) fn crypt_block<const DECRYPT: bool>(
    keys: &[SelectKey; TDEA_ROUNDS],
    block: &mut [u8; 8],
) {
    let x = u64::from_be_bytes(*block);
    let mut a = copies(apply(&IP_LEFT, x));
    let mut b = copies(apply(&IP_RIGHT, x));
    let stage = |i: usize| {
        let i = if DECRYPT { 2 - i } else { i };
        &keys[ROUNDS * i..ROUNDS * (i + 1)]
    };
    des_rounds::<DECRYPT>(&mut a, &mut b, stage(0));
    des_rounds::<DECRYPT>(&mut b, &mut a, stage(1));
    des_rounds::<DECRYPT>(&mut a, &mut b, stage(2));
    *block = (apply(&FP_RIGHT, packed(&b)) | apply(&FP_LEFT, packed(&a))).to_be_bytes();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// f, run on all eight S-boxes at once with input `x` in each, matches
    /// P(S1(x) ... S8(x)) from FIPS 46-3's tables, for every input; so each
    /// table bit and each of P's moves is checked.
    #[test]
    fn round_function_matches_fips_46_3_for_every_s_box_input() {
        for x in 0..64 {
            let key: SelectKey = core::array::from_fn(|j| 0u64.wrapping_sub((x >> (5 - j)) & 1));
            let mut f = [0u64; 4];
            feistel(&mut f, &[0; 4], &key);
            for n in 0..32 {
                let m = P[n] as usize - 1;
                let expected = (sbox(m / 4, x as usize) >> (3 - m % 4)) & 1;
                let word = f[n % 4];
                assert_eq!(word, (word & 0xff).wrapping_mul(REPEAT), "copies, x {x}");
                let got = (word >> LANE[n / 4]) & 1;
                assert_eq!(got, u64::from(expected), "x {x}, f bit {}", n + 1);
            }
        }
    }
}
