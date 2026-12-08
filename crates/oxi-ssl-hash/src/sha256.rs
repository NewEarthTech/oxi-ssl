//! The SHA-256 compression function on 32-bit words, for callers that lay
//! out and pad their own blocks (FIPS 180-4 sections 5.3.3 and 6.2.2).
//!
//! [`compress`] runs `L` independent compressions at once, one per lane,
//! the multi-buffer technique of Gueron and Krasnov ("Simultaneous Hashing
//! of Multiple Messages", Journal of Information Security 3, 2012): each
//! working variable and schedule word holds the same word of `L` messages
//! side by side, so every step of the round function is one operation on
//! `L` lanes. The round body is written for one lane inside a loop over the
//! lanes, which the compiler vectorizes with the target's baseline SIMD
//! (SSE2 on x86-64, NEON on AArch64) into one vector operation per step;
//! with `L` = 1 it is a plain scalar compression. Hash-based signatures
//! (FIPS 205) make many independent one-block hashes, which the wider lane
//! counts serve.
//!
//! The [`Sha256`](crate::Sha256) and [`Sha224`](crate::Sha224) digests hash
//! one message's blocks in order instead, through [`compress_block`] and
//! [`compress_blocks`]. Those take the lanes the other way: the rounds of
//! one message cannot run side by side, but the message schedules of its
//! next [`LANES`] blocks can, since a schedule reads only its own block.
//!
//! The message schedule runs in place in the 16 words of the block, as the
//! alternate method of FIPS 180-4 section 6.1.3 does for SHA-1: word W_t
//! replaces W_{t-16}. The function's own frame still holds what the
//! compiler spills there: working variables and schedule words, in a
//! release build within a few hundred bytes below the caller's stack
//! pointer, the red zone included, and in a debug build, which gives each
//! unrolled schedule step its own slot, tens of kilobytes. A caller whose
//! input is secret wipes the `state` and `block` it owns and runs the
//! compression under a stack wipe that clears those frames, as the
//! [`Sha256`](crate::Sha256) digest does for each block.

/// H(0), the initial hash value of SHA-256 (FIPS 180-4 section 5.3.3).
pub const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// K, the 64 round constants (FIPS 180-4 section 4.2.2).
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// One SHA-256 compression in each of `L` lanes: lane `i` of `state`
/// absorbs the 512-bit block in lane `i` of `block`.
///
/// `state[j][i]` is H_j of lane `i` and `block[t][i]` is word M_t of its
/// block, the big-endian reading of bytes 4t to 4t + 3. The schedule is
/// computed in place, so `block` is overwritten: a caller with another
/// block to hash writes all 16 words anew.
pub fn compress<const L: usize>(state: &mut [[u32; L]; 8], block: &mut [[u32; L]; 16]) {
    for lane in 0..L {
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = [
            state[0][lane],
            state[1][lane],
            state[2][lane],
            state[3][lane],
            state[4][lane],
            state[5][lane],
            state[6][lane],
            state[7][lane],
        ];
        // Round t of section 6.2.2 step 3, with the variables named in
        // their roles for that round: the eight rotate through the roles
        // instead of moving, so sixteen rounds bring them back.
        macro_rules! round {
            ($t:expr, $w:expr, $a:ident $b:ident $c:ident $d:ident $e:ident $f:ident $g:ident $h:ident) => {{
                let big_s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
                let ch = $g ^ ($e & ($f ^ $g));
                let t1 = $h
                    .wrapping_add(big_s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[$t])
                    .wrapping_add($w);
                let big_s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
                let maj = ($a & $b) | ($c & ($a | $b));
                $d = $d.wrapping_add(t1);
                $h = t1.wrapping_add(big_s0).wrapping_add(maj);
            }};
        }
        // W_t for t < 16: the block word itself.
        macro_rules! word {
            ($j:literal) => {
                block[$j][lane]
            };
        }
        // W_t for t >= 16 (step 1), written over W_{t-16} at index t mod 16.
        macro_rules! schedule {
            ($j:literal) => {{
                let w15 = block[($j + 1) % 16][lane];
                let w2 = block[($j + 14) % 16][lane];
                let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
                let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
                let w = block[$j][lane]
                    .wrapping_add(s0)
                    .wrapping_add(block[($j + 9) % 16][lane])
                    .wrapping_add(s1);
                block[$j][lane] = w;
                w
            }};
        }
        macro_rules! sixteen_rounds {
            ($first:expr, $w:ident) => {
                round!($first, $w!(0), a b c d e f g h);
                round!($first + 1, $w!(1), h a b c d e f g);
                round!($first + 2, $w!(2), g h a b c d e f);
                round!($first + 3, $w!(3), f g h a b c d e);
                round!($first + 4, $w!(4), e f g h a b c d);
                round!($first + 5, $w!(5), d e f g h a b c);
                round!($first + 6, $w!(6), c d e f g h a b);
                round!($first + 7, $w!(7), b c d e f g h a);
                round!($first + 8, $w!(8), a b c d e f g h);
                round!($first + 9, $w!(9), h a b c d e f g);
                round!($first + 10, $w!(10), g h a b c d e f);
                round!($first + 11, $w!(11), f g h a b c d e);
                round!($first + 12, $w!(12), e f g h a b c d);
                round!($first + 13, $w!(13), d e f g h a b c);
                round!($first + 14, $w!(14), c d e f g h a b);
                round!($first + 15, $w!(15), b c d e f g h a);
            };
        }
        sixteen_rounds!(0, word);
        sixteen_rounds!(16, schedule);
        sixteen_rounds!(32, schedule);
        sixteen_rounds!(48, schedule);
        for (word, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            word[lane] = word[lane].wrapping_add(value);
        }
    }
}

/// How many blocks of one message [`compress_blocks`] schedules at once on
/// x86-64: one per 32-bit lane of the build's vector registers, eight with
/// AVX2 and four with SSE2, x86-64's baseline. Elsewhere one: every block
/// goes through [`compress_block`], where the lanes are unmeasured, and
/// small targets keep the stack the schedules would take (thumbv7em's
/// static bounds in oxi-ssl-pkey count every path).
pub(crate) const LANES: usize = if !cfg!(target_arch = "x86_64") {
    1
} else if cfg!(target_feature = "avx2") {
    8
} else {
    4
};

/// Whether the rounds that read schedules computed ahead rotate Sigma's
/// three ways side by side: where the build has BMI2 (see [`big_sigma1`]).
const SIDE_BY_SIDE: bool = cfg!(target_feature = "bmi2");

/// One block of one message: the chaining value `state` absorbs `block`
/// (FIPS 180-4 section 6.2.2), with the message schedule run in place in the
/// block's 16 words, in the round that reads it. A caller whose input is
/// secret runs it under a stack wipe, which clears the words it spills, as
/// the [`Sha256`](crate::Sha256) digest does.
pub(crate) fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 16];
    for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    rounds::<false>(state, |t| {
        let j = t % 16;
        if t >= 16 {
            w[j] = w[j]
                .wrapping_add(small_sigma0(w[(j + 1) % 16]))
                .wrapping_add(w[(j + 9) % 16])
                .wrapping_add(small_sigma1(w[(j + 14) % 16]));
        }
        w[j].wrapping_add(K[t])
    });
}

/// The blocks of one message, in order: the schedules of each `L` blocks
/// first, lane `i` holding block `i`, so that each step is one operation on
/// all the lanes, which the compiler vectorizes; then each block's rounds.
/// The blocks that do not fill a group go through [`compress_block`]. The
/// schedules stay in this function's frame, so a caller whose input is
/// secret runs it under a stack wipe that covers them. The digests take `L`
/// = [`LANES`].
pub(crate) fn compress_blocks<const L: usize>(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    let (groups, rest) = blocks.as_chunks::<L>();
    let mut wk = [[0u32; L]; 64];
    for group in groups {
        schedule(group, &mut wk);
        // Block `lane`'s rounds read its column of the schedules.
        (0..L).for_each(|lane| rounds::<SIDE_BY_SIDE>(state, |t| wk[t][lane]));
    }
    for block in rest {
        compress_block(state, block);
    }
}

/// W_t + K_t for `L` blocks at once, lane `i` holding block `i` (FIPS 180-4
/// section 6.2.2 step 1).
fn schedule<const L: usize>(blocks: &[[u8; 64]; L], wk: &mut [[u32; L]; 64]) {
    let mut w = [[0u32; L]; 16];
    for (lane, block) in blocks.iter().enumerate() {
        for (row, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            row[lane] = u32::from_be_bytes(*bytes);
        }
    }
    // The loop over the lanes holds every step written out, so it is the
    // innermost loop, the one the compiler vectorizes.
    for lane in 0..L {
        macro_rules! step {
            ($t:expr) => {{
                let j = $t % 16;
                if $t >= 16 {
                    w[j][lane] = w[j][lane]
                        .wrapping_add(small_sigma0(w[(j + 1) % 16][lane]))
                        .wrapping_add(w[(j + 9) % 16][lane])
                        .wrapping_add(small_sigma1(w[(j + 14) % 16][lane]));
                }
                wk[$t][lane] = w[j][lane].wrapping_add(K[$t]);
            }};
        }
        macro_rules! sixteen_steps {
            ($($t:expr),*) => {$(
                step!($t); step!($t + 1); step!($t + 2); step!($t + 3);
                step!($t + 4); step!($t + 5); step!($t + 6); step!($t + 7);
                step!($t + 8); step!($t + 9); step!($t + 10); step!($t + 11);
                step!($t + 12); step!($t + 13); step!($t + 14); step!($t + 15);
            )*};
        }
        sixteen_steps!(0, 16, 32, 48);
    }
}

/// Sigma_0 of SHA-256 (FIPS 180-4 section 4.1.2), ROTR^2 ^ ROTR^13 ^
/// ROTR^22. See [`big_sigma1`] for the two forms.
#[inline(always)]
fn big_sigma0<const SIDE_BY_SIDE: bool>(a: u32) -> u32 {
    if SIDE_BY_SIDE {
        a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)
    } else {
        ((a.rotate_right(9) ^ a).rotate_right(11) ^ a).rotate_right(2)
    }
}

/// Sigma_1 of SHA-256 (FIPS 180-4 section 4.1.2), ROTR^6 ^ ROTR^11 ^
/// ROTR^25. The rotations side by side when `SIDE_BY_SIDE`, else
/// nested. Without BMI2, x86-64 rotates a register in place, so each
/// rotation of the same word costs a copy, and nesting them as
/// ROTR^6(ROTR^5(ROTR^14(e) ^ e) ^ e) takes two copies fewer. With BMI2's
/// `rorx` the side-by-side form costs no copy either and is two steps
/// shorter on the round's critical path. That paid where the rounds read
/// schedules computed ahead (1.15 to 1.17 times faster at 16 KiB in an
/// x86-64-v3 build); where they compute the schedule themselves, one block
/// at a time, the nested form still took 6% fewer instructions there.
#[inline(always)]
fn big_sigma1<const SIDE_BY_SIDE: bool>(e: u32) -> u32 {
    if SIDE_BY_SIDE {
        e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25)
    } else {
        ((e.rotate_right(14) ^ e).rotate_right(5) ^ e).rotate_right(6)
    }
}

/// sigma_0 of SHA-256's message schedule (FIPS 180-4 section 4.1.2).
fn small_sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

/// sigma_1 of SHA-256's message schedule (FIPS 180-4 section 4.1.2).
fn small_sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

/// The 64 rounds of FIPS 180-4 section 6.2.2 step 3 on `state`, and the
/// chaining value's update of step 4, where `kw(t)` is W_t + K_t and is
/// called once per round, in order.
///
/// Sigma is [`big_sigma0`] and [`big_sigma1`], in the form `SIDE_BY_SIDE` names. Maj is ((a ^ b) &
/// (b ^ c)) ^ b, the same value on every input as section 4.1.2's form, and
/// the next round's b ^ c is this round's a ^ b.
#[inline(always)]
fn rounds<const SIDE_BY_SIDE: bool>(state: &mut [u32; 8], mut kw: impl FnMut(usize) -> u32) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    // Round t, with the variables named in their roles for that round: the
    // eight rotate through the roles instead of moving, so eight rounds
    // bring them back.
    macro_rules! round {
        ($t:expr, $a:ident $b:ident $c:ident $d:ident $e:ident $f:ident $g:ident $h:ident) => {{
            let big_s1 = big_sigma1::<SIDE_BY_SIDE>($e);
            let ch = (($f ^ $g) & $e) ^ $g;
            let t1 = $h
                .wrapping_add(kw($t))
                .wrapping_add(ch)
                .wrapping_add(big_s1);
            let big_s0 = big_sigma0::<SIDE_BY_SIDE>($a);
            let maj = (($a ^ $b) & ($b ^ $c)) ^ $b;
            $d = $d.wrapping_add(t1);
            $h = t1.wrapping_add(big_s0).wrapping_add(maj);
        }};
    }
    macro_rules! eight_rounds {
        ($($t:expr),*) => {$(
            round!($t, a b c d e f g h);
            round!($t + 1, h a b c d e f g);
            round!($t + 2, g h a b c d e f);
            round!($t + 3, f g h a b c d e);
            round!($t + 4, e f g h a b c d);
            round!($t + 5, d e f g h a b c);
            round!($t + 6, c d e f g h a b);
            round!($t + 7, b c d e f g h a);
        )*};
    }
    eight_rounds!(0, 8, 16, 24, 32, 40, 48, 56);
    for (word, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *word = word.wrapping_add(value);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{IV, big_sigma0, big_sigma1, compress, compress_block, compress_blocks};
    use crate::{Digest, Sha256};

    /// `message` padded as FIPS 180-4 section 5.1.1 writes it, as words.
    fn padded_words(message: &[u8]) -> Vec<[u32; 16]> {
        let mut padded = message.to_vec();
        padded.push(0x80);
        while padded.len() % 64 != 56 {
            padded.push(0);
        }
        padded.extend_from_slice(&(message.len() as u64 * 8).to_be_bytes());
        padded
            .as_chunks::<64>()
            .0
            .iter()
            .map(|block| {
                let mut words = [0u32; 16];
                for (word, bytes) in words.iter_mut().zip(block.as_chunks::<4>().0) {
                    *word = u32::from_be_bytes(*bytes);
                }
                words
            })
            .collect()
    }

    /// The digests of `messages`, which have the same number of blocks once
    /// padded, hashed side by side with message `i` in lane `i`.
    fn digests<const L: usize>(messages: &[&[u8]; L]) -> [[u8; 32]; L] {
        let blocks = messages.map(padded_words);
        let mut state = IV.map(|word| [word; L]);
        for index in 0..blocks[0].len() {
            let mut block = [[0u32; L]; 16];
            for (lane, words) in blocks.iter().enumerate() {
                for (row, word) in block.iter_mut().zip(words[index]) {
                    row[lane] = word;
                }
            }
            compress(&mut state, &mut block);
        }
        core::array::from_fn(|lane| {
            let mut digest = [0u8; 32];
            for (bytes, row) in digest.as_chunks_mut::<4>().0.iter_mut().zip(&state) {
                *bytes = row[lane].to_be_bytes();
            }
            digest
        })
    }

    fn hex(digest: &[u8]) -> alloc::string::String {
        digest
            .iter()
            .map(|byte| alloc::format!("{byte:02x}"))
            .collect()
    }

    /// The one-block and two-block examples of FIPS 180-4 (NIST's SHA-256
    /// example values), in every lane of every lane count, with the other
    /// lanes hashing a different message of the same block count.
    fn fips_examples_in_every_lane<const L: usize>() {
        let examples: [(&[u8], &[u8], &str); 2] = [
            (
                b"abc",
                b"abd",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                b"bbcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ];
        for (message, other, expected) in examples {
            let other_digest = Sha256::digest(other);
            for target in 0..L {
                let messages: [&[u8]; L] =
                    core::array::from_fn(|lane| if lane == target { message } else { other });
                let out = digests(&messages);
                for (lane, digest) in out.iter().enumerate() {
                    if lane == target {
                        assert_eq!(hex(digest), expected, "{L} lanes, lane {lane}");
                    } else {
                        assert_eq!(*digest, other_digest, "{L} lanes, lane {lane}");
                    }
                }
            }
        }
    }

    #[test]
    fn the_fips_180_4_examples_hash_right_in_every_lane() {
        fips_examples_in_every_lane::<1>();
        fips_examples_in_every_lane::<2>();
        fips_examples_in_every_lane::<3>();
        fips_examples_in_every_lane::<4>();
        fips_examples_in_every_lane::<8>();
    }

    /// Batches of pseudorandom messages of one to three blocks where all
    /// lanes hash the same message but one, whose message differs in one
    /// byte; every lane must match [`Sha256`].
    fn one_lane_differs<const L: usize>() {
        let mut seed = 0x9e37_79b9_u32;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for len in [1, 55, 56, 63, 64, 100, 119, 120, 150] {
            let base: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            for odd in 0..L {
                let mut changed = base.clone();
                if let Some(byte) = changed.get_mut(next() as usize % len) {
                    *byte ^= 1 << (next() % 8);
                }
                let messages: [&[u8]; L] =
                    core::array::from_fn(|lane| if lane == odd { &changed[..] } else { &base[..] });
                let out = digests(&messages);
                for (lane, digest) in out.iter().enumerate() {
                    assert_eq!(
                        *digest,
                        Sha256::digest(messages[lane]),
                        "{L} lanes, {len} bytes, lane {lane} (odd lane {odd})"
                    );
                }
                assert_ne!(out[odd], Sha256::digest(&base), "{L} lanes, {len} bytes");
            }
        }
    }

    /// Sigma's side-by-side and nested forms agree, so the build that takes
    /// one and the build that takes the other hash alike.
    #[test]
    fn both_forms_of_sigma_agree() {
        let mut x = 0x0123_4567_u32;
        for _ in 0..1000 {
            x = x.wrapping_mul(0x9e37_79b9).rotate_left(7) ^ 0x5bd1_e995;
            assert_eq!(big_sigma0::<true>(x), big_sigma0::<false>(x), "{x:#x}");
            assert_eq!(big_sigma1::<true>(x), big_sigma1::<false>(x), "{x:#x}");
        }
    }

    /// One message's blocks through the schedules of four and of eight
    /// blocks at once, with a group's worth and a few blocks more, against
    /// one block at a time, from a state that is not the initial value.
    #[test]
    fn blocks_scheduled_four_or_eight_at_once_compress_as_one_at_a_time() {
        let message: Vec<u8> = (0..19 * 64).map(|i| (i * 151 + 3) as u8).collect();
        let blocks = message.as_chunks::<64>().0;
        let start = IV.map(|word| word.rotate_left(9) ^ 0x89ab_cdef);
        for count in [0, 1, 3, 4, 5, 8, 9, 12, 16, 19] {
            let mut expected = start;
            blocks[..count]
                .iter()
                .for_each(|block| compress_block(&mut expected, block));
            let mut four = start;
            compress_blocks::<4>(&mut four, &blocks[..count]);
            let mut eight = start;
            compress_blocks::<8>(&mut eight, &blocks[..count]);
            assert_eq!((four, eight), (expected, expected), "{count} blocks");
        }
    }

    #[test]
    fn a_lane_whose_message_differs_gets_its_own_digest() {
        one_lane_differs::<1>();
        one_lane_differs::<2>();
        one_lane_differs::<4>();
        one_lane_differs::<8>();
    }
}
