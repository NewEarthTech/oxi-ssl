//! SHA-2 (FIPS 180-4 sections 4.1.2, 4.1.3, 4.2.2, 4.2.3, 5.3, and 6.2 to
//! 6.7).
//!
//! SHA-224, SHA-256, and SHA-256/192 share the 32-bit compression function
//! and differ in initial value and output length: SHA-256/192 is SHA-256
//! cut to its first 192 bits (NIST SP 800-208 section 5.1). SHA-384, SHA-512, SHA-512/224, and
//! SHA-512/256 share the 64-bit one the same way.

use zeroize::Zeroizing;

use crate::block::{BlockBuffer, write_words};
use crate::stack::wiping_stack;
use crate::{Digest, sha256};

const K512: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

const SHA224_IV: [u32; 8] = [
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
];

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA384_IV: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];

const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SHA512_224_IV: [u64; 8] = [
    0x8c3d37c819544da2,
    0x73e1996689dcd4d6,
    0x1dfab7ae32ff9c82,
    0x679dd514582f9fcf,
    0x0f6d2b697bd44da8,
    0x77e36f7304c48942,
    0x3f9d85a86a1d36c8,
    0x1112e6ad91d692a1,
];

const SHA512_256_IV: [u64; 8] = [
    0x22312194fc2bf72c,
    0x9f555fa3c84c64c2,
    0x2393b86b6f53b151,
    0x963877195940eabd,
    0x96283ee2a88effe3,
    0xbe5e1e2553863992,
    0x2b0199fc2c85b8aa,
    0x0eb72ddc81c52ca2,
];

/// The state SHA-224 and SHA-256 share: eight 32-bit words, 64-byte blocks,
/// and a 64-bit message length in bits.
struct State256 {
    h: Zeroizing<[u32; 8]>,
    buffer: BlockBuffer<64>,
    bits: u64,
}

impl Clone for State256 {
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

impl State256 {
    fn new(iv: [u32; 8]) -> Self {
        Self {
            h: Zeroizing::new(iv),
            buffer: BlockBuffer::new(),
            bits: 0,
        }
    }

    #[inline]
    fn update(&mut self, data: &[u8]) {
        self.bits = self.bits.wrapping_add((data.len() as u64).wrapping_mul(8));
        let h = &mut self.h;
        self.buffer.update(data, |blocks| compress256(h, blocks));
    }

    /// Pads the message, writes the first `out.len()` bytes of the chaining
    /// value (at most 32), and starts over from `iv`. Inlined into each
    /// digest's `finalize_into`, where the output length is a constant, so
    /// the words are written without a call to copy each one.
    #[inline(always)]
    fn finish(&mut self, out: &mut [u8], iv: [u32; 8]) {
        let h = &mut self.h;
        self.buffer
            .finish(&self.bits.to_be_bytes(), |blocks| compress256(h, blocks));
        write_words(&self.h[..], out, u32::to_be_bytes);
        *self.h = iv;
        self.bits = 0;
    }
}

/// The state the SHA-512 family shares: eight 64-bit words, 128-byte blocks,
/// and a 128-bit message length in bits.
struct State512 {
    h: Zeroizing<[u64; 8]>,
    buffer: BlockBuffer<128>,
    bits: u128,
}

impl Clone for State512 {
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

impl State512 {
    fn new(iv: [u64; 8]) -> Self {
        Self {
            h: Zeroizing::new(iv),
            buffer: BlockBuffer::new(),
            bits: 0,
        }
    }

    #[inline]
    fn update(&mut self, data: &[u8]) {
        self.bits = self.bits.wrapping_add((data.len() as u128) * 8);
        let h = &mut self.h;
        self.buffer.update(data, |blocks| compress512(h, blocks));
    }

    /// Pads the message, writes the first `out.len()` bytes of the chaining
    /// value (at most 64), and starts over from `iv`. Inlined into each
    /// digest's `finalize_into`, where the output length is a constant, so
    /// the words are written without a call to copy each one.
    #[inline(always)]
    fn finish(&mut self, out: &mut [u8], iv: [u64; 8]) {
        let h = &mut self.h;
        self.buffer
            .finish(&self.bits.to_be_bytes(), |blocks| compress512(h, blocks));
        write_words(&self.h[..], out, u64::to_be_bytes);
        *self.h = iv;
        self.bits = 0;
    }
}

/// The stack [`compress256`] uses below it for blocks it compresses one at a
/// time, in 64-bit words: at least one and a half times the 368 bytes it writes
/// below its wipe in the deepest of the three x86-64 builds the depth test
/// measures (`docs/research/residue.md`, "Stack depth").
const COMPRESS256_STACK_WORDS: usize = 71;

/// The stack [`compress256`] uses below it when it schedules [`sha256::LANES`]
/// blocks at once, in 64-bit words: one and a half times the 4,640 bytes it
/// writes below its wipe with eight lanes in the x86-64-v3 build, and at least
/// one and a half times the 1,584 it writes with four in the other two builds
/// the depth test measures (`docs/research/residue.md`, "Stack depth").
const LANES256_STACK_WORDS: usize = if cfg!(target_feature = "avx2") {
    870
} else {
    362
};

/// The stack [`compress512`] uses below it for a block it compresses alone, in
/// 64-bit words: at least one and a half times the 352 bytes it writes through
/// [`compress_block512`] below its wipe in the deepest of the three x86-64
/// builds the depth test measures (`docs/research/residue.md`, "Stack depth").
/// At 84 words the wipe compiles to single stores, 87 instructions; at 90 it
/// was a loop of 183, which HMAC of a short message runs twice.
const COMPRESS512_STACK_WORDS: usize = 84;

/// The stack [`compress512`] uses below it for the blocks of a longer run, in
/// 64-bit words: one and a half times the 856 bytes it writes through
/// [`compress_block512_paired`], whose frame is realigned to 64 bytes for
/// [`ScheduleLine`], below its wipe in the deepest of the three x86-64 builds
/// the depth test measures (`docs/research/residue.md`, "Stack depth").
const PAIRED512_STACK_WORDS: usize = 161;

/// The stack [`compress512`] uses below it when it schedules [`LANES512`]
/// blocks at once, in 64-bit words: one and a half times the 5,600 bytes it
/// writes below its wipe with four lanes in the x86-64-v3 build, as the depth
/// test measures it (`docs/research/residue.md`, "Stack depth"). Builds without
/// AVX2 never take that path.
const LANES512_STACK_WORDS: usize = 1050;

/// The SHA-256 blocks of one message, in order, through [`sha256`]: under a
/// stack wipe, which clears the working variables and schedule words the
/// compression spills, so no word of a block stays behind on the stack.
/// With [`sha256::LANES`] blocks or more and more than one lane, the
/// schedules of that many blocks are computed at once, and the wipe covers
/// them. Out of line, so the constant-time scan
/// (scripts/ct-scans/hash-cores.scan) roots it.
#[inline(never)]
fn compress256(h: &mut [u32; 8], blocks: &[[u8; 64]]) {
    if sha256::LANES == 1 || blocks.len() < sha256::LANES {
        wiping_stack::<COMPRESS256_STACK_WORDS, _>(|| {
            blocks
                .iter()
                .for_each(|block| sha256::compress_block(h, block));
        });
    } else {
        wiping_stack::<LANES256_STACK_WORDS, _>(|| {
            sha256::compress_blocks::<{ sha256::LANES }>(h, blocks);
        });
    }
}

/// How many blocks of one message SHA-512 schedules at once: four, one per
/// 64-bit lane of an AVX2 register, where the build has AVX2, and one
/// otherwise. Without AVX2 the vectors are SSE2's, two lanes wide with no
/// rotate, and computing the schedule in the rounds that read it, one block
/// at a time, ran 1.07 to 1.12 times as fast as scheduling four or eight
/// blocks at once.
const LANES512: usize = if cfg!(target_feature = "avx2") { 4 } else { 1 };

/// Whether the SHA-512 rounds that read schedules computed ahead rotate
/// Sigma's three ways side by side: where the build has BMI2 (see
/// [`big_sigma1`]).
const SIDE_BY_SIDE: bool = cfg!(target_feature = "bmi2");

/// The SHA-512 blocks of one message, in order, under a stack wipe: the
/// compression spills its working variables, among them the chaining value
/// it starts from, which in HMAC and HKDF is a keyed state, and keeps the
/// block's words in its frame; the wipe clears both, so no word of a block
/// or the state stays behind on the stack. With [`LANES512`] blocks or more
/// and more than one lane, the schedules of that many blocks are computed
/// at once, and the wipe covers them. Otherwise a block alone goes through
/// [`compress_block512`], under the smaller wipe, and the blocks of a
/// longer run through [`compress_block512_paired`]: on a block alone, as in
/// HMAC of a short message, the first ran 1.05 to 1.10 times as fast as the
/// second under the same wipe, and on a run of blocks the second 1.11 times
/// as fast as the first. Out of line, so the constant-time scan
/// (scripts/ct-scans/hash-cores.scan) roots it.
#[inline(never)]
fn compress512(h: &mut [u64; 8], blocks: &[[u8; 128]]) {
    if let [block] = blocks {
        wiping_stack::<COMPRESS512_STACK_WORDS, _>(|| compress_block512(h, block));
    } else if LANES512 == 1 || blocks.len() < LANES512 {
        wiping_stack::<PAIRED512_STACK_WORDS, _>(|| {
            blocks
                .iter()
                .for_each(|block| compress_block512_paired(h, block));
        });
    } else {
        wiping_stack::<LANES512_STACK_WORDS, _>(|| compress_blocks512::<LANES512>(h, blocks));
    }
}

/// The SHA-512 blocks of one message, in order: the schedules of each `L`
/// blocks first ([`schedule512`]), then each block's rounds, and the blocks
/// that do not fill a group through [`compress_block512`]. The schedules
/// stay in this function's frame, under [`compress512`]'s stack wipe. The
/// digests take `L` = [`LANES512`].
fn compress_blocks512<const L: usize>(h: &mut [u64; 8], blocks: &[[u8; 128]]) {
    let (groups, rest) = blocks.as_chunks::<L>();
    let mut wk = [[0u64; L]; 80];
    for group in groups {
        schedule512(group, &mut wk);
        // Block `lane`'s rounds read its column of the schedules.
        (0..L).for_each(|lane| rounds512::<SIDE_BY_SIDE>(h, |t| wk[t][lane]));
    }
    rest.iter().for_each(|block| compress_block512(h, block));
}

/// One SHA-512 block (FIPS 180-4 section 6.4.2), with the message schedule
/// run in place in the block's 16 words, as [`sha256::compress`] runs
/// SHA-256's: W_t replaces W_{t-16}, which no later round reads, in the
/// round that reads it.
///
/// The first sixteen rounds read the block's words, and the other 64 run
/// one body of sixteen rounds that compute their schedule words, in a loop
/// of four. Written out as 80 rounds, the block was 13.6 KB of code and a
/// Zen 3 core ran it at 4.1 instructions a cycle; the loop, 5.1 KB, ran
/// about as many at 4.8, which points at the core's cache of decoded
/// instructions.
fn compress_block512(h: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 16];
    for (word, bytes) in w.iter_mut().zip(block.as_chunks::<8>().0) {
        *word = u64::from_be_bytes(*bytes);
    }
    let mut v = *h;
    sixteen_rounds512::<false>(&mut v, |j| w[j].wrapping_add(K512[j]));
    for k in &K512.as_chunks::<16>().0[1..] {
        sixteen_rounds512::<false>(&mut v, |j| {
            w[j] = w[j]
                .wrapping_add(small_sigma0(w[(j + 1) % 16]))
                .wrapping_add(w[(j + 9) % 16])
                .wrapping_add(small_sigma1(w[(j + 14) % 16]));
            w[j].wrapping_add(k[j])
        });
    }
    for (word, value) in h.iter_mut().zip(v) {
        *word = word.wrapping_add(value);
    }
}

/// The words [`compress_block512_paired`] schedules, from the start of a
/// 64-byte line. A step loads two words from an odd position, and how many
/// of those loads straddle two lines depends on where the buffer starts:
/// one, two, three, five, or seven words past a line, the block took 1.01
/// to 1.12 times as long as from the line's start.
#[repr(align(64))]
struct ScheduleLine([u64; 26]);

/// One SHA-512 block as [`compress_block512`] computes it, with the
/// schedule two words at a time. Before each even round of the body the
/// schedule computes W_t and W_{t+1} together, since neither reads the
/// other, so each step is one operation on two lanes, which LLVM's SLP
/// vectorizer puts in SSE2 registers, and the integer units are left to
/// the rounds, which take Sigma side by side. `w` holds W_t at t mod 16 and,
/// for t mod 16 up to 9, again at t mod 16 + 16, since a step reads words up
/// to 10 places on, so the two words it reads lie side by side; it passes
/// through `black_box` before each body, so they are loads the vectorizer
/// pairs, and the previous step's two words, which sigma_1 reads, stay in
/// registers. The first sixteen rounds, which compute no schedule, take
/// Sigma nested: side by side, the loop's first instruction fell 32 bytes
/// into a 64-byte line instead of at its start, and a 16 KiB digest took
/// 1.09 times as long.
fn compress_block512_paired(h: &mut [u64; 8], block: &[u8; 128]) {
    let mut line = ScheduleLine([0u64; 26]);
    let w = &mut line.0;
    for (j, bytes) in block.as_chunks::<8>().0.iter().enumerate() {
        w[j] = u64::from_be_bytes(*bytes);
    }
    w.copy_within(..10, 16);
    let mut v = *h;
    sixteen_rounds512::<false>(&mut v, |j| w[j].wrapping_add(K512[j]));
    let mut last = [w[14], w[15]];
    for k in &K512.as_chunks::<16>().0[1..] {
        let w = core::hint::black_box(&mut *w);
        let mut kw = [0u64; 2];
        sixteen_rounds512::<true>(&mut v, |j| {
            if j % 2 == 0 {
                let lane = |l: usize| {
                    w[j + l]
                        .wrapping_add(small_sigma0_shifts(w[j + 1 + l]))
                        .wrapping_add(w[j + 9 + l])
                        .wrapping_add(small_sigma1_shifts(last[l]))
                };
                let new = [lane(0), lane(1)];
                w[j..j + 2].copy_from_slice(&new);
                if j <= 8 {
                    w[j + 16..j + 18].copy_from_slice(&new);
                }
                last = new;
                kw = [new[0].wrapping_add(k[j]), new[1].wrapping_add(k[j + 1])];
            }
            kw[j % 2]
        });
    }
    for (word, value) in h.iter_mut().zip(v) {
        *word = word.wrapping_add(value);
    }
}

/// W_t + K_t for `L` blocks at once, lane `i` holding block `i` (FIPS 180-4
/// section 6.4.2 step 1), so that each step is one operation on `L` lanes,
/// which the compiler vectorizes. The schedules do not depend on the
/// chaining value, so they can run ahead of it.
fn schedule512<const L: usize>(blocks: &[[u8; 128]; L], wk: &mut [[u64; L]; 80]) {
    // Built word by word, so no zeroed copy comes first.
    let mut w: [[u64; L]; 16] = core::array::from_fn(|t| {
        core::array::from_fn(|lane| u64::from_be_bytes(blocks[lane].as_chunks::<8>().0[t]))
    });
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
                wk[$t][lane] = w[j][lane].wrapping_add(K512[$t]);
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
        sixteen_steps!(0, 16, 32, 48, 64);
    }
}

/// Sigma_0 of SHA-512 (FIPS 180-4 section 4.1.3), ROTR^28 ^ ROTR^34 ^
/// ROTR^39. See [`big_sigma1`] for the two forms.
#[inline(always)]
fn big_sigma0<const SIDE_BY_SIDE: bool>(a: u64) -> u64 {
    if SIDE_BY_SIDE {
        a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39)
    } else {
        ((a.rotate_right(5) ^ a).rotate_right(6) ^ a).rotate_right(28)
    }
}

/// Sigma_1 of SHA-512 (FIPS 180-4 section 4.1.3), ROTR^14 ^ ROTR^18 ^
/// ROTR^41. The rotations side by side when `SIDE_BY_SIDE`, else nested.
/// Without BMI2, x86-64 rotates a register in place, so each rotation of
/// the same word costs a copy, and nesting them as ROTR^14(ROTR^4(ROTR^23(e)
/// ^ e) ^ e) takes two copies fewer. With BMI2's `rorx` the side-by-side
/// form costs no copy either and is two steps shorter on the round's
/// critical path. That paid where the rounds read schedules computed ahead
/// (1.15 to 1.17 times faster at 16 KiB in an x86-64-v3 build), and in
/// [`compress_block512_paired`], whose schedule runs in vector registers
/// (1.05 times faster without BMI2, 1.07 with it); where the rounds compute
/// the schedule themselves, one block at a time, the nested form took 6%
/// fewer instructions without BMI2.
#[inline(always)]
fn big_sigma1<const SIDE_BY_SIDE: bool>(e: u64) -> u64 {
    if SIDE_BY_SIDE {
        e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41)
    } else {
        ((e.rotate_right(23) ^ e).rotate_right(4) ^ e).rotate_right(14)
    }
}

/// sigma_0 of SHA-512's message schedule (FIPS 180-4 section 4.1.3),
/// ROTR^1 ^ ROTR^8 ^ SHR^7, with the rotations nested as
/// ROTR^1(ROTR^7(x) ^ x): each rotation of the same word costs a copy, as
/// in [`big_sigma1`].
fn small_sigma0(x: u64) -> u64 {
    (x.rotate_right(7) ^ x).rotate_right(1) ^ (x >> 7)
}

/// sigma_1 of SHA-512's message schedule (FIPS 180-4 section 4.1.3),
/// ROTR^19 ^ ROTR^61 ^ SHR^6, nested as ROTR^19(ROTR^42(x) ^ x).
fn small_sigma1(x: u64) -> u64 {
    (x.rotate_right(42) ^ x).rotate_right(19) ^ (x >> 6)
}

/// [`small_sigma0`] in shifts alone, ((x ^ x >> 6 ^ x >> 7) >> 1) ^ ((x ^
/// x << 7) << 56), grouped so that no two shifts of `x` make a rotation
/// for LLVM to rebuild: SSE2 has no 64-bit rotate, and the SLP vectorizer
/// takes [`compress_block512_paired`]'s schedule only without one.
#[inline(always)]
fn small_sigma0_shifts(x: u64) -> u64 {
    ((x ^ (x >> 6) ^ (x >> 7)) >> 1) ^ ((x ^ (x << 7)) << 56)
}

/// [`small_sigma1`] in shifts alone, as [`small_sigma0_shifts`]: ((x ^ x >>
/// 13 ^ x >> 55) >> 6) ^ ((x ^ x << 42) << 3).
#[inline(always)]
fn small_sigma1_shifts(x: u64) -> u64 {
    ((x ^ (x >> 13) ^ (x >> 55)) >> 6) ^ ((x ^ (x << 42)) << 3)
}

/// The 80 rounds of FIPS 180-4 section 6.4.2 step 3 on `h`, and the
/// chaining value's update of step 4, where `kw(t)` is W_t + K_t and is
/// called once per round, in order. Written out: as a loop over the five
/// sixteen-round groups, an x86-64-v3 build took 24% more instructions and
/// 1.10 times as long on these rounds.
#[inline(always)]
fn rounds512<const SIDE_BY_SIDE: bool>(h: &mut [u64; 8], mut kw: impl FnMut(usize) -> u64) {
    let mut v = *h;
    sixteen_rounds512::<SIDE_BY_SIDE>(&mut v, &mut kw);
    sixteen_rounds512::<SIDE_BY_SIDE>(&mut v, |j| kw(16 + j));
    sixteen_rounds512::<SIDE_BY_SIDE>(&mut v, |j| kw(32 + j));
    sixteen_rounds512::<SIDE_BY_SIDE>(&mut v, |j| kw(48 + j));
    sixteen_rounds512::<SIDE_BY_SIDE>(&mut v, |j| kw(64 + j));
    for (word, value) in h.iter_mut().zip(v) {
        *word = word.wrapping_add(value);
    }
}

/// Sixteen rounds of FIPS 180-4 section 6.4.2 step 3 on the working
/// variables `v`, where `kw(j)` is W_t + K_t of the `j`-th of them and is
/// called once per round, in order.
///
/// Sigma is [`big_sigma0`] and [`big_sigma1`], in the form `SIDE_BY_SIDE` names. Maj is
/// ((a ^ b) & (b ^ c)) ^ b, the same value on every input as section 4.1.3's
/// form, and the next round's b ^ c is this round's a ^ b.
#[inline(always)]
fn sixteen_rounds512<const SIDE_BY_SIDE: bool>(v: &mut [u64; 8], mut kw: impl FnMut(usize) -> u64) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *v;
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
            round!($t, a b c d e f g hh);
            round!($t + 1, hh a b c d e f g);
            round!($t + 2, g hh a b c d e f);
            round!($t + 3, f g hh a b c d e);
            round!($t + 4, e f g hh a b c d);
            round!($t + 5, d e f g hh a b c);
            round!($t + 6, c d e f g hh a b);
            round!($t + 7, b c d e f g hh a);
        )*};
    }
    eight_rounds!(0, 8);
    *v = [a, b, c, d, e, f, g, hh];
}

/// Defines a public SHA-2 hash over a shared state, with its initial value,
/// output length, and block length, and any attribute its `Default` takes.
macro_rules! sha2 {
    ($(#[$doc:meta])* $name:ident, $state:ident, $iv:expr, $out:literal, $block:literal
        $(, #[$default:meta])?) => {
        $(#[$doc])*
        pub struct $name($state);

        impl Clone for $name {
            fn clone(&self) -> Self {
                Self(self.0.clone())
            }

            fn clone_from(&mut self, source: &Self) {
                self.0.clone_from(&source.0);
            }
        }

        impl Default for $name {
            $(#[$default])?
            fn default() -> Self {
                Self($state::new($iv))
            }
        }

        impl Digest for $name {
            const OUTPUT_LEN: usize = $out;
            const BLOCK_LEN: usize = $block;
            type Output = [u8; $out];
            const ZEROED_OUTPUT: [u8; $out] = [0; $out];

            fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }

            fn finalize_into(&mut self, out: &mut [u8; $out]) {
                self.0.finish(out, $iv);
            }
        }
    };
}

sha2!(
    /// SHA-224.
    Sha224,
    State256,
    SHA224_IV,
    28,
    64
);
// SHA-256's Default stays out of line, so the constant-time scan
// (scripts/ct-scans/hash.scan) roots it: SLH-DSA writes a fresh state into
// secret memory with it. The others inline into their callers.
sha2!(
    /// SHA-256.
    Sha256,
    State256,
    SHA256_IV,
    32,
    64,
    #[inline(never)]
);
sha2!(
    /// SHA-256/192, SHA-256 cut to 24 bytes, which OpenSSL names
    /// SHA2-256/192.
    Sha256_192,
    State256,
    SHA256_IV,
    24,
    64
);
sha2!(
    /// SHA-384.
    Sha384,
    State512,
    SHA384_IV,
    48,
    128
);
sha2!(
    /// SHA-512.
    Sha512,
    State512,
    SHA512_IV,
    64,
    128
);
sha2!(
    /// SHA-512/224, which OpenSSL names SHA2-512/224.
    Sha512_224,
    State512,
    SHA512_224_IV,
    28,
    128
);
sha2!(
    /// SHA-512/256, which OpenSSL names SHA2-512/256.
    Sha512_256,
    State512,
    SHA512_256_IV,
    32,
    128
);

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{
        SHA224_IV, SHA256_IV, SHA384_IV, SHA512_224_IV, SHA512_256_IV, SHA512_IV, Sha224, Sha256,
        Sha256_192, Sha384, Sha512, Sha512_224, Sha512_256, State256, State512, big_sigma0,
        big_sigma1, compress_block512, compress_block512_paired, compress_blocks512, compress256,
        compress512, small_sigma0, small_sigma0_shifts, small_sigma1, small_sigma1_shifts,
    };
    use crate::Digest;
    use crate::block::write_words;
    use crate::sha256;

    /// The SHA-512/t initial value per FIPS 180-4 section 5.3.6: SHA-512 of
    /// the name "SHA-512/t", computed from SHA-512's initial value with each
    /// word XORed with 0xa5a5a5a5a5a5a5a5.
    fn sha512_t_iv(name: &str) -> [u64; 8] {
        let mut state = State512::new(SHA512_IV.map(|word| word ^ 0xa5a5_a5a5_a5a5_a5a5));
        state.update(name.as_bytes());
        let mut digest = [0u8; 64];
        state.finish(&mut digest, SHA512_IV);
        let mut iv = [0u64; 8];
        for (word, bytes) in iv.iter_mut().zip(digest.as_chunks::<8>().0) {
            *word = u64::from_be_bytes(*bytes);
        }
        iv
    }

    #[test]
    fn sha512_224_iv_is_the_fips_180_4_generated_value() {
        assert_eq!(sha512_t_iv("SHA-512/224"), SHA512_224_IV);
    }

    #[test]
    fn sha512_256_iv_is_the_fips_180_4_generated_value() {
        assert_eq!(sha512_t_iv("SHA-512/256"), SHA512_256_IV);
    }

    /// `message` padded as FIPS 180-4 section 5.1 writes it out: a one bit,
    /// zeros, and the `length_len`-byte big-endian bit length, to a whole
    /// number of `block`-byte blocks.
    fn padded(message: &[u8], block: usize, length_len: usize) -> Vec<u8> {
        let mut padded = message.to_vec();
        padded.push(0x80);
        while !(padded.len() + length_len).is_multiple_of(block) {
            padded.push(0);
        }
        let bits = (message.len() as u128 * 8).to_be_bytes();
        padded.extend_from_slice(&bits[16 - length_len..]);
        padded
    }

    /// The digest of `message` from its padded blocks, compressed one at a
    /// time by the one-block compression, [`sha256::compress_block`].
    fn reference_256(iv: [u32; 8], message: &[u8], out_len: usize) -> Vec<u8> {
        let mut h = iv;
        for block in padded(message, 64, 8).as_chunks::<64>().0 {
            sha256::compress_block(&mut h, block);
        }
        let mut out = alloc::vec![0u8; out_len];
        write_words(&h, &mut out, u32::to_be_bytes);
        out
    }

    /// The digest of `message` from its padded blocks, compressed one at a
    /// time by [`compress_block512`].
    fn reference_512(iv: [u64; 8], message: &[u8], out_len: usize) -> Vec<u8> {
        let mut h = iv;
        for block in padded(message, 128, 16).as_chunks::<128>().0 {
            compress_block512(&mut h, block);
        }
        let mut out = alloc::vec![0u8; out_len];
        write_words(&h, &mut out, u64::to_be_bytes);
        out
    }

    /// Hashes every message length up to three blocks, in one update and in
    /// two split at every third byte, and compares each with `reference`.
    fn check_padding<D: Digest>(reference: impl Fn(&[u8]) -> Vec<u8>) {
        let message: Vec<u8> = (0..3 * D::BLOCK_LEN + 1)
            .map(|i| (i * 89 + 7) as u8)
            .collect();
        let mut state = D::default();
        let mut out = D::ZEROED_OUTPUT;
        for len in 0..=message.len() {
            let expected = reference(&message[..len]);
            state.update(&message[..len]);
            state.finalize_into(&mut out);
            assert_eq!(out.as_ref(), expected, "{len} bytes");
            for split in (0..=len).step_by(3) {
                state.update(&message[..split]);
                state.update(&message[split..len]);
                state.finalize_into(&mut out);
                assert_eq!(out.as_ref(), expected, "{len} bytes split at {split}");
            }
        }
    }

    #[test]
    fn every_length_up_to_three_blocks_is_padded_as_fips_180_4_writes_it() {
        check_padding::<Sha224>(|m| reference_256(SHA224_IV, m, 28));
        check_padding::<Sha256>(|m| reference_256(SHA256_IV, m, 32));
        check_padding::<Sha256_192>(|m| reference_256(SHA256_IV, m, 24));
        check_padding::<Sha384>(|m| reference_512(SHA384_IV, m, 48));
        check_padding::<Sha512>(|m| reference_512(SHA512_IV, m, 64));
        check_padding::<Sha512_224>(|m| reference_512(SHA512_224_IV, m, 28));
        check_padding::<Sha512_256>(|m| reference_512(SHA512_256_IV, m, 32));
    }

    /// Hashes messages of every whole number of blocks up to three groups of
    /// lanes, with a few bytes more, in one update, so that the blocks reach
    /// the compression together, and compares each with `reference`, which
    /// compresses one block at a time.
    fn check_many_blocks<D: Digest>(lanes: usize, reference: impl Fn(&[u8]) -> Vec<u8>) {
        let message: Vec<u8> = (0..(3 * lanes + 1) * D::BLOCK_LEN + 7)
            .map(|i| (i * 131 + 11) as u8)
            .collect();
        let mut out = D::ZEROED_OUTPUT;
        for blocks in 0..=3 * lanes + 1 {
            for extra in [0, 7] {
                let len = blocks * D::BLOCK_LEN + extra;
                let mut state = D::default();
                state.update(&message[..len]);
                state.finalize_into(&mut out);
                assert_eq!(out.as_ref(), reference(&message[..len]), "{len} bytes");
            }
        }
    }

    #[test]
    fn many_blocks_in_one_update_hash_as_one_block_at_a_time() {
        check_many_blocks::<Sha224>(sha256::LANES, |m| reference_256(SHA224_IV, m, 28));
        check_many_blocks::<Sha256>(sha256::LANES, |m| reference_256(SHA256_IV, m, 32));
        check_many_blocks::<Sha384>(4, |m| reference_512(SHA384_IV, m, 48));
        check_many_blocks::<Sha512>(4, |m| reference_512(SHA512_IV, m, 64));
    }

    /// SHA-512's Sigma in its side-by-side and nested forms agree, so the
    /// build that takes one and the build that takes the other hash alike.
    #[test]
    fn both_forms_of_sha512_sigma_agree() {
        let mut x = 0x0123_4567_89ab_cdef_u64;
        for _ in 0..1000 {
            x = x.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(11) ^ 0x5bd1_e995;
            assert_eq!(big_sigma0::<true>(x), big_sigma0::<false>(x), "{x:#x}");
            assert_eq!(big_sigma1::<true>(x), big_sigma1::<false>(x), "{x:#x}");
        }
    }

    /// One block through the two-lane schedule, from a state that is not the
    /// initial value, against one block through the scalar one.
    #[test]
    fn sha512_paired_schedule_compresses_as_the_scalar_one() {
        let message: Vec<u8> = (0..5 * 128).map(|i| (i * 167 + 5) as u8).collect();
        let mut scalar = SHA512_IV.map(|word| word.rotate_left(17) ^ 0x0123_4567_89ab_cdef);
        let mut paired = scalar;
        for block in message.as_chunks::<128>().0 {
            compress_block512(&mut scalar, block);
            compress_block512_paired(&mut paired, block);
            assert_eq!(paired, scalar);
        }
    }

    /// SHA-512's schedule sigmas in shifts alone agree with FIPS 180-4's
    /// rotations on every input: both forms XOR shifts and rotations of
    /// `x`, so each is linear over GF(2), and agreeing on the 64 one-bit
    /// words they agree on every word.
    #[test]
    fn sha512_small_sigmas_in_shifts_agree_with_their_rotations() {
        for bit in 0..64 {
            let x = 1u64 << bit;
            assert_eq!(small_sigma0_shifts(x), small_sigma0(x), "bit {bit}");
            assert_eq!(small_sigma1_shifts(x), small_sigma1(x), "bit {bit}");
        }
    }

    /// One message's blocks through the four-lane SHA-512 schedule, which
    /// only an AVX2 build takes for the digests, with a group's worth and a
    /// few blocks more, against one block at a time, from a state that is
    /// not the initial value.
    #[test]
    fn sha512_blocks_scheduled_four_at_once_compress_as_one_at_a_time() {
        let message: Vec<u8> = (0..11 * 128).map(|i| (i * 167 + 5) as u8).collect();
        let blocks = message.as_chunks::<128>().0;
        let start = SHA512_IV.map(|word| word.rotate_left(17) ^ 0x0123_4567_89ab_cdef);
        for count in [0, 1, 3, 4, 5, 7, 8, 11] {
            let mut expected = start;
            blocks[..count]
                .iter()
                .for_each(|block| compress_block512(&mut expected, block));
            let mut four = start;
            compress_blocks512::<4>(&mut four, &blocks[..count]);
            let mut through_entry = start;
            compress512(&mut through_entry, &blocks[..count]);
            assert_eq!(
                (four, through_entry),
                (expected, expected),
                "{count} blocks"
            );
        }
    }

    #[test]
    fn sha256_length_counter_wraps_past_two_to_the_sixty_four_bits() {
        let mut state = State256::new(SHA256_IV);
        state.bits = u64::MAX - 7;
        state.update(&[0u8; 64]);
        assert_eq!(state.bits, 504);
    }

    #[test]
    fn sha256_encodes_the_largest_byte_aligned_length_the_standard_allows() {
        let largest = u64::MAX - 7;
        let mut sha = Sha256::default();
        sha.0.bits = largest;
        let mut block = [0u8; 64];
        block[0] = 0x80;
        block[56..].copy_from_slice(&largest.to_be_bytes());
        let mut h = SHA256_IV;
        compress256(&mut h, &[block]);
        let mut expected = [0u8; 32];
        write_words(&h, &mut expected, u32::to_be_bytes);
        let mut out = [0u8; 32];
        sha.finalize_into(&mut out);
        assert_eq!(out, expected);
    }

    #[test]
    fn sha512_length_counter_carries_past_two_to_the_sixty_four_bits() {
        let mut state = State512::new(SHA512_IV);
        state.bits = u128::from(u64::MAX) - 7;
        state.update(&[0u8; 128]);
        assert_eq!(state.bits, (1 << 64) + 1016);
    }

    #[test]
    fn sha512_length_counter_wraps_past_two_to_the_one_twenty_eight_bits() {
        let mut state = State512::new(SHA512_IV);
        state.bits = u128::MAX - 7;
        state.update(&[0u8; 128]);
        assert_eq!(state.bits, 1016);
    }

    #[test]
    fn sha512_encodes_the_largest_byte_aligned_length_the_standard_allows() {
        let largest = u128::MAX - 7;
        let mut sha = Sha512::default();
        sha.0.bits = largest;
        let mut block = [0u8; 128];
        block[0] = 0x80;
        block[112..].copy_from_slice(&largest.to_be_bytes());
        let mut h = SHA512_IV;
        compress512(&mut h, &[block]);
        let mut expected = [0u8; 64];
        write_words(&h, &mut expected, u64::to_be_bytes);
        let mut out = [0u8; 64];
        sha.finalize_into(&mut out);
        assert_eq!(out, expected);
    }
}
