//! Triple DES one block at a time, for the chained modes: CBC encryption,
//! CFB, OFB, and CMAC need each block's output before the next block's
//! input, so a 64-lane pass would carry a single block.
//!
//! # S-boxes
//!
//! Each output bit of each S-box is a table of one `u64`, bit `x` its value
//! for input `x`. Rotated right by the S-box's six input bits, the table
//! brings that value to a fixed bit, and a constant mask keeps that bit
//! alone: a round is 32 rotations, 32 ANDs, and the ORs and XORs that join
//! them. Each round's tables have its round key folded in, so the inputs
//! come straight from the other half, and each table is turned in advance
//! so its bit lands where P sends it in f.
//!
//! # Halves
//!
//! A half is a `u32` with FIPS bit `n` at bit `(37 - n) % 32`. Rotated left
//! by `4s`, it holds the six inputs of S-box `s` in its low six bits, the
//! first input at bit 5; a 64-bit rotation reads only those six bits of its
//! amount.
//!
//! # Overlap
//!
//! S-box `s` of a round takes no input from S-box `s` or S-box `X[s]` of the
//! round before. So a round whose last two S-boxes are 0 and 2 leaves the
//! inputs of the next round's S-box 0 complete before either runs, and those
//! of its S-box 2 complete before S-box 2 runs. A half is kept as three
//! values: before the round's last two S-boxes, before its last, and whole,
//! and the next round takes its first two S-boxes' inputs from the first
//! two. Rounds of order A run S-boxes 1 and 3 first and 0 and 2 last, rounds
//! of order B the other way round, and each round takes the order the round
//! that made its other half did not.
//!
//! # Constant time
//!
//! Every function here is a fixed sequence of AND, OR, XOR, byte swaps,
//! shifts and rotations by constant amounts, and rotations by S-box inputs.
//! A rotation by a secret amount is no branch, memory index, or division
//! (CONTRIBUTING.md, rule 1), and takes the same time whatever the amount on
//! x86-64, aarch64, and riscv64; on i686 a 64-bit rotation is two double
//! shifts and a conditional move on bit 5 of the amount. The round keys
//! reach the tables as the key schedule's masks, made through `subtle`,
//! XORed into the circuits' inputs. The tables are read at offsets fixed by
//! the round counter.

use super::{E, P_INVERSE, ROUNDS, RoundKey, TDEA_ROUNDS, sbox};

/// A round's tables: table `4s + o` is output bit `o + 1` of S-box `s`, with
/// the round key folded in, turned for f's bit.
pub(super) type RoundTables = [u64; 32];

/// A half as three values: before the round's last two S-boxes, before its
/// last, and whole.
type Half = [u32; 3];

/// The bit of a half that holds FIPS bit `n` (1 to 32).
const fn bit_of(n: usize) -> u32 {
    (37 - n as u32) % 32
}

/// The bit of f that output `i % 4 + 1` of S-box `i / 4` becomes.
const fn place(i: usize) -> u32 {
    bit_of(P_INVERSE[i] + 1)
}

/// The bit each table's output lands on.
const MASKS: RoundTables = {
    let mut masks = [0u64; 32];
    let mut i = 0;
    while i < 32 {
        masks[i] = 1 << place(i);
        i += 1;
    }
    masks
};

/// Lane `x` of word `j` holds input `j + 1` of S-box input `x`, the first
/// input the most significant.
const INPUTS: [u64; 6] = [
    0xffff_ffff_0000_0000,
    0xffff_0000_ffff_0000,
    0xff00_ff00_ff00_ff00,
    0xf0f0_f0f0_f0f0_f0f0,
    0xcccc_cccc_cccc_cccc,
    0xaaaa_aaaa_aaaa_aaaa,
];

/// Whether an output of S-box `s` is an input of S-box `c` in the next round.
const fn feeds(s: usize, c: usize) -> bool {
    let mut j = 6 * c;
    while j < 6 * c + 6 {
        let mut m = 4 * s;
        while m < 4 * s + 4 {
            if P_INVERSE[m] + 1 == E[j] as usize {
                return true;
            }
            m += 1;
        }
        j += 1;
    }
    false
}

/// The S-box besides `s` itself that gives S-box `s` no input.
const X: [usize; 8] = [2, 3, 7, 5, 6, 1, 0, 4];

const _: () = {
    let mut c = 0;
    while c < 8 {
        let mut s = 0;
        while s < 8 {
            assert!(feeds(s, c) == (s != c && s != X[c]));
            s += 1;
        }
        c += 1;
    }
};

/// A round's tables for a round key given as the 64-lane path's masks: the
/// 64-lane path's S-box circuits ([`sbox`]) run on the 64 inputs at once,
/// lane `x` holding input `x` XOR the key's six bits, and each output word,
/// a table, is turned for f's bit.
pub(super) fn round_tables(key: &RoundKey, out: &mut RoundTables) {
    macro_rules! tables {
        ($s:literal, $f:path) => {{
            let input: [u64; 6] = core::array::from_fn(|j| INPUTS[j] ^ key[6 * $s + j]);
            for (o, word) in $f(input).into_iter().enumerate() {
                out[4 * $s + o] = word.rotate_left(place(4 * $s + o));
            }
        }};
    }
    tables!(0, sbox::s1);
    tables!(1, sbox::s2);
    tables!(2, sbox::s3);
    tables!(3, sbox::s4);
    tables!(4, sbox::s5);
    tables!(5, sbox::s6);
    tables!(6, sbox::s7);
    tables!(7, sbox::s8);
}

/// One round of order A (`A`) or B: `into` becomes `into ^ f(from)`.
#[inline(always)]
fn round<const A: bool>(into: &mut Half, from: &Half, tables: &RoundTables) {
    let term = |i: usize, x: u32| tables[i].rotate_right(x) & MASKS[i];
    let sbox = |s: usize, half: u32| {
        let x = half.rotate_left(4 * s as u32);
        (term(4 * s, x) | term(4 * s + 1, x)) | (term(4 * s + 2, x) | term(4 * s + 3, x))
    };
    let (first, last) = if A {
        ([1, 3], [0, 2])
    } else {
        ([0, 2], [1, 3])
    };
    let early = sbox(first[0], from[0]) | sbox(first[1], from[1]);
    let middle = (sbox(4, from[2]) | sbox(5, from[2])) | (sbox(6, from[2]) | sbox(7, from[2]));
    let before_last_two = into[2] ^ (early | middle) as u32;
    let before_last = before_last_two ^ sbox(last[0], from[2]) as u32;
    *into = [
        before_last_two,
        before_last,
        before_last ^ sbox(last[1], from[2]) as u32,
    ];
}

/// Two rounds, the first of order A when `FIRST_A`.
#[inline(always)]
fn pair<const FIRST_A: bool>(
    left: &mut Half,
    right: &mut Half,
    first: &RoundTables,
    second: &RoundTables,
) {
    if FIRST_A {
        round::<true>(left, right, first);
        round::<false>(right, left, second);
    } else {
        round::<false>(left, right, first);
        round::<true>(right, left, second);
    }
}

/// The 16 rounds of one DES operation on (`left`, `right`), as the 64-lane
/// path's `des_rounds` runs them, the first of order A when `FIRST_A`;
/// `REVERSE` takes the keys last to first. Four rounds to a pass of the
/// loop: with both orders' copies of this function in use, more code ran
/// slower, by 1.3 times for eight rounds a pass in both.
#[inline(never)]
fn des_rounds<const FIRST_A: bool, const REVERSE: bool>(
    left: &mut Half,
    right: &mut Half,
    keys: &[RoundTables; ROUNDS],
) {
    let at = |i: usize| {
        if REVERSE {
            &keys[ROUNDS - 1 - i]
        } else {
            &keys[i]
        }
    };
    for quarter in 0..ROUNDS / 4 {
        let i = 4 * quarter;
        pair::<FIRST_A>(left, right, at(i), at(i + 1));
        pair::<FIRST_A>(left, right, at(i + 2), at(i + 3));
    }
}

/// Bits at `mask` trade places with the bits `shift` above them.
#[derive(Clone, Copy)]
struct Swap {
    shift: u32,
    mask: u64,
}

impl Swap {
    #[inline(always)]
    fn apply(self, x: u64) -> u64 {
        let t = ((x >> self.shift) ^ x) & self.mask;
        x ^ t ^ (t << self.shift)
    }
}

/// IP after the block's bytes are reversed: the first three transpose the
/// block as an 8 x 8 bit matrix, a byte to a row, and the last two gather
/// its even bytes into the high half (R0) and its odd ones into the low
/// half (L0).
const IP_SWAPS: [Swap; 5] = [
    Swap {
        shift: 7,
        mask: 0x00aa_00aa_00aa_00aa,
    },
    Swap {
        shift: 14,
        mask: 0x0000_cccc_0000_cccc,
    },
    Swap {
        shift: 28,
        mask: 0x0000_0000_f0f0_f0f0,
    },
    Swap {
        shift: 8,
        mask: 0x0000_ff00_0000_ff00,
    },
    Swap {
        shift: 16,
        mask: 0x0000_0000_ffff_0000,
    },
];

/// How far a half is rotated left from FIPS order.
const TURN: u32 = bit_of(32);

/// IP, from a block to (L0, R0).
#[inline(always)]
fn initial(block: u64) -> (u32, u32) {
    let y = IP_SWAPS
        .iter()
        .fold(block.swap_bytes(), |y, swap| swap.apply(y));
    (
        (y as u32).rotate_left(TURN),
        ((y >> 32) as u32).rotate_left(TURN),
    )
}

/// The final permutation of the preoutput R16 L16, given (L16, R16): IP's
/// steps undone in reverse.
#[inline(always)]
fn last(left: u32, right: u32) -> u64 {
    let y = (u64::from(left.rotate_right(TURN)) << 32) | u64::from(right.rotate_right(TURN));
    IP_SWAPS
        .iter()
        .rev()
        .fold(y, |y, swap| swap.apply(y))
        .swap_bytes()
}

/// TDEA encryption, or with `DECRYPT` decryption, of one block. `keys` holds
/// the 48 rounds' tables in the order encryption uses them, as the 64-lane
/// path's `crypt` takes its masks.
pub(super) fn crypt_block<const DECRYPT: bool>(
    keys: &[RoundTables; TDEA_ROUNDS],
    block: &mut [u8; 8],
) {
    let (l0, r0) = initial(u64::from_be_bytes(*block));
    let mut a = [l0; 3];
    let mut b = [r0; 3];
    let stages = keys.as_chunks::<ROUNDS>().0;
    let stage = |i: usize| &stages[if DECRYPT { 2 - i } else { i }];
    // The second operation's first round, like the first operation's last,
    // takes the half the first operation's second-to-last round (order A)
    // made, so it is of order B; the third operation's first round takes
    // the half the second's second-to-last round (order B) made.
    des_rounds::<true, DECRYPT>(&mut a, &mut b, stage(0));
    des_rounds::<false, DECRYPT>(&mut b, &mut a, stage(1));
    des_rounds::<true, DECRYPT>(&mut a, &mut b, stage(2));
    // The preoutput is R16 L16 = b a.
    *block = last(a[2], b[2]).to_be_bytes();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::des::{FP, IP, P, S};
    use crate::testing::TestRng;

    /// A round key whose six bits are `x` for every S-box, as masks.
    fn key_of(x: u64) -> RoundKey {
        core::array::from_fn(|j| 0u64.wrapping_sub((x >> (5 - j % 6)) & 1))
    }

    /// f, with input `x` at all eight S-boxes (R zero, every S-box's key
    /// bits `x`), matches P(S1(x) ... S8(x)) from FIPS 46-3's tables, for
    /// every input and both orders; so each table bit, each key bit, and
    /// each of P's moves is checked.
    #[test]
    fn round_function_matches_fips_46_3_for_every_s_box_input() {
        for x in 0..64 {
            let mut tables = [0u64; 32];
            round_tables(&key_of(x), &mut tables);
            let column = (x as usize >> 1) & 15;
            let row = ((x as usize >> 4) & 2) | (x as usize & 1);
            let mut expected = 0u32;
            for (n, &output) in P.iter().enumerate() {
                let m = output as usize - 1;
                let entry = S[m / 4][row][column];
                expected |= u32::from((entry >> (3 - m % 4)) & 1) << bit_of(n + 1);
            }
            let mut a = [0u32; 3];
            round::<true>(&mut a, &[0; 3], &tables);
            let mut b = [0u32; 3];
            round::<false>(&mut b, &[0; 3], &tables);
            assert_eq!(a[2], expected, "order A, x {x}");
            assert_eq!(b[2], expected, "order B, x {x}");
        }
    }

    /// After a round of one order, the values before its last two S-boxes
    /// and before its last hold the whole inputs of the S-boxes the other
    /// order runs first, for random keys and halves.
    #[test]
    fn early_values_hold_the_next_rounds_first_inputs() {
        let mut rng = TestRng(14);
        for _ in 0..1000 {
            let key: RoundKey = core::array::from_fn(|_| 0u64.wrapping_sub(rng.next_u64() & 1));
            let mut tables = [0u64; 32];
            round_tables(&key, &mut tables);
            let from = [rng.next_u64() as u32; 3];
            let start = rng.next_u64() as u32;
            for (order_a, first) in [(true, [0u32, 2]), (false, [1, 3])] {
                let mut into = [start; 3];
                if order_a {
                    round::<true>(&mut into, &from, &tables);
                } else {
                    round::<false>(&mut into, &from, &tables);
                }
                for (k, s) in first.into_iter().enumerate() {
                    let differ = (into[k] ^ into[2]).rotate_left(4 * s);
                    assert_eq!(differ & 63, 0, "order A {order_a}, S-box {s}");
                }
            }
        }
    }

    /// IP and the final permutation, as swaps, match FIPS 46-3's tables.
    #[test]
    fn permutations_match_fips_46_3() {
        let fips = |table: &[u8; 64], x: u64| {
            (0..64).fold(0u64, |out, i| {
                out | (((x >> (64 - u32::from(table[i]))) & 1) << (63 - i))
            })
        };
        let fips_order = |h: u32| {
            (0..32).fold(0u32, |out, n| {
                out | (((h >> bit_of(n + 1)) & 1) << (31 - n))
            })
        };
        let mut rng = TestRng(46);
        for _ in 0..1000 {
            let block = rng.next_u64();
            let (l, r) = initial(block);
            let ip = fips(&IP, block);
            assert_eq!(fips_order(l), (ip >> 32) as u32, "L0");
            assert_eq!(fips_order(r), ip as u32, "R0");
            assert_eq!(last(l, r), fips(&FP, ip.rotate_left(32)), "FP");
        }
    }
}
