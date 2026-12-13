//! Argon2 (RFC 9106): Argon2d, Argon2i, and Argon2id, versions 0x10 and
//! 0x13, as OpenSSL's ARGON2D, ARGON2I, and ARGON2ID compute them.
//!
//! The password, salt, secret, and associated data hash into H_0 with
//! BLAKE2b; H_0 seeds the first two blocks of each lane of a matrix of
//! 1 KiB blocks, and every other block is the compression G of the block
//! before it and a reference block chosen by the indexing of RFC 9106
//! section 3.4. After the last pass, the XOR of the last column hashes into
//! the tag with the variable-length hash H'. Lanes are computed one after
//! another: the result does not depend on how many threads compute them, so
//! OpenSSL's `threads` has no counterpart here.
//!
//! # Constant time
//!
//! Argon2d, and Argon2id after the first half of its first pass, choose the
//! reference block from the contents of the block before it, so the address
//! of each read depends on the password: Argon2d is defined to index by its
//! data. That is the one exception: `reference_block` computes the index
//! and `xor_with_reference` reads the block. Argon2i, and Argon2id's first half
//! pass, take their indices from a counter-driven generator that sees no
//! secret, and nothing else branches or indexes on secret data.
//!
//! # Limits
//!
//! [`Params`] takes OpenSSL's checks: at least one pass, 1 to 2^24 − 1
//! lanes, at least 8 KiB per lane, a salt of at least 8 bytes, and a tag of
//! at least 4. [`Limits`] holds the caller's bounds on memory and on work
//! (passes times blocks), checked before anything is allocated.
//!
//! The memory blocks, H_0, and the working blocks of G live in zeroizing
//! storage, and the derivation runs under a stack wipe.

use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::stack::wiping_stack;
use crate::{Blake2b, Error};

/// A memory block of Argon2: 1 KiB as 128 little-endian 64-bit words.
type Block = [u64; 128];

/// The stack an Argon2 derivation may use below its caller, in 64-bit words:
/// one and a half times the 7,696 bytes a derivation writes below its wipe in
/// the deepest of the three x86-64 builds the depth test measures
/// (`docs/research/residue.md`, "Stack depth"). The residue test
/// (`docs/research/residue.md`) finds no copy of the password, K, H_0, a lane's
/// first blocks, or the tag after Argon2d, Argon2i, and Argon2id; with this
/// wipe emptied it finds the tag on the dead stack.
const STACK_WORDS: usize = 1443;

/// The number of slices each lane is cut into (SL of RFC 9106).
const SLICES: u32 = 4;

/// Which Argon2 (the type y of RFC 9106).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    /// Argon2d: data-dependent indexing (OpenSSL's ARGON2D).
    Argon2d,
    /// Argon2i: data-independent indexing (OpenSSL's ARGON2I).
    Argon2i,
    /// Argon2id: Argon2i for the first half of the first pass, then Argon2d
    /// (OpenSSL's ARGON2ID).
    Argon2id,
}

impl Variant {
    fn y(self) -> u32 {
        match self {
            Self::Argon2d => 0,
            Self::Argon2i => 1,
            Self::Argon2id => 2,
        }
    }
}

/// The version of Argon2: 0x10, whose later passes overwrite blocks, or
/// 0x13, whose later passes XOR into them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// Version 0x10 (OpenSSL's `version` 16).
    V0x10,
    /// Version 0x13, the RFC's and OpenSSL's default (`version` 19).
    V0x13,
}

impl Version {
    /// The version OpenSSL's `version` parameter names: 16 or 19.
    pub fn from_number(number: u32) -> Option<Self> {
        match number {
            0x10 => Some(Self::V0x10),
            0x13 => Some(Self::V0x13),
            _ => None,
        }
    }

    fn number(self) -> u32 {
        match self {
            Self::V0x10 => 0x10,
            Self::V0x13 => 0x13,
        }
    }
}

/// The parameters of Argon2. [`Params::new`] gives OpenSSL's defaults for a
/// variant: three passes, 8 KiB, one lane, version 0x13.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Argon2d, Argon2i, or Argon2id.
    pub variant: Variant,
    /// t, the number of passes (OpenSSL's `iter`).
    pub passes: u32,
    /// m, the memory in KiB (OpenSSL's `memcost`): at least 8 per lane.
    pub memory_kib: u32,
    /// p, the number of lanes (OpenSSL's `lanes`).
    pub lanes: u32,
    /// The version (OpenSSL's `version`).
    pub version: Version,
}

impl Params {
    /// OpenSSL's defaults for `variant`: 3 passes over 8 KiB in one lane,
    /// version 0x13.
    pub fn new(variant: Variant) -> Self {
        Self {
            variant,
            passes: 3,
            memory_kib: 8,
            lanes: 1,
            version: Version::V0x13,
        }
    }

    /// The blocks the derivation allocates and fills: m rounded down to a
    /// multiple of 4p, `m' = 4 p floor(m / 4p)` (RFC 9106 section 3.2).
    pub fn blocks(&self) -> u64 {
        let quarter = 4 * u64::from(self.lanes);
        u64::from(self.memory_kib) / quarter * quarter
    }

    /// The work: passes times blocks, the number of times G fills a block.
    pub fn work(&self) -> u64 {
        u64::from(self.passes) * self.blocks()
    }

    fn check(&self) -> Result<(), Error> {
        if self.passes == 0 || self.lanes == 0 || self.lanes >= 1 << 24 {
            return Err(Error::InvalidParameter);
        }
        if u64::from(self.memory_kib) < 8 * u64::from(self.lanes) {
            return Err(Error::InvalidParameter);
        }
        Ok(())
    }
}

/// The memory and work a caller lets Argon2 use, checked before it starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most memory, in KiB. Defaults to 2 GiB, the first of the
    /// parameter sets RFC 9106 section 4 recommends.
    pub max_memory_kib: u64,
    /// The most work, passes times blocks. Defaults to 2^22, which covers
    /// both of RFC 9106's recommended sets (2 GiB once, or 64 MiB three
    /// times).
    pub max_work: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_memory_kib: 1 << 21,
            max_work: 1 << 22,
        }
    }
}

/// Fills `out` with Argon2 of `password`, `salt`, the optional `secret`
/// (OpenSSL's `secret`), and the associated data `ad`, under `params`.
///
/// # Errors
///
/// [`Error::InvalidParameter`] if `params` breaks an OpenSSL check, `salt`
/// is shorter than 8 bytes, or an input is 2^32 bytes or longer;
/// [`Error::InvalidOutputLength`] if `out` is shorter than 4 bytes or
/// 2^32 or longer; [`Error::MemoryLimit`] if the memory is over
/// `limits.max_memory_kib` or cannot be allocated; and [`Error::WorkLimit`]
/// if the work is over `limits.max_work`. `out` is then unchanged.
pub fn derive(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    params: &Params,
    limits: &Limits,
    out: &mut [u8],
) -> Result<(), Error> {
    params.check()?;
    if salt.len() < 8 {
        return Err(Error::InvalidParameter);
    }
    let fits = |len: usize| u32::try_from(len).is_ok();
    if !(fits(password.len()) && fits(salt.len()) && fits(secret.len()) && fits(ad.len())) {
        return Err(Error::InvalidParameter);
    }
    if out.len() < 4 || !fits(out.len()) {
        return Err(Error::InvalidOutputLength);
    }
    if params.blocks() > limits.max_memory_kib {
        return Err(Error::MemoryLimit);
    }
    if params.work() > limits.max_work {
        return Err(Error::WorkLimit);
    }
    let blocks = usize::try_from(params.blocks()).map_err(|_| Error::MemoryLimit)?;
    let mut memory: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    memory
        .try_reserve_exact(blocks)
        .map_err(|_| Error::MemoryLimit)?;
    memory.resize(blocks, [0; 128]);
    let params = *params;
    let inputs = [password, salt, secret, ad];
    wiping_stack::<STACK_WORDS, _>(|| hash_memory(&mut memory, &inputs, params, out));
    Ok(())
}

/// The body of [`derive()`] on memory allocated and checked: H_0, the
/// memory, and the tag from its last column. Out of line, with the
/// parameters by value, so the constant-time scan
/// (scripts/ct-scans/argon2.scan) sees them as public.
#[inline(never)]
fn hash_memory(memory: &mut [Block], inputs: &[&[u8]; 4], params: Params, out: &mut [u8]) {
    let [password, salt, secret, ad] = *inputs;
    let mut h0 = Zeroizing::new([0u8; 72]);
    initial_hash(
        password,
        salt,
        secret,
        ad,
        &params,
        out.len() as u32,
        &mut h0,
    );
    fill(memory, &mut h0, &params);
    let lane_len = memory.len() / params.lanes as usize;
    let mut last = Zeroizing::new([0u64; 128]);
    for lane in memory.chunks_exact(lane_len) {
        for (word, value) in last.iter_mut().zip(&lane[lane_len - 1]) {
            *word ^= value;
        }
    }
    let mut bytes = Zeroizing::new([0u8; 1024]);
    for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(last.iter()) {
        *chunk = word.to_le_bytes();
    }
    variable_hash(&[&bytes[..]], out);
}

/// H_0 (RFC 9106 section 3.2, step 1) into the first 64 bytes of `h0`.
fn initial_hash(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    params: &Params,
    tag_len: u32,
    h0: &mut [u8; 72],
) {
    let mut hash = Blake2b::of_len(64);
    for value in [
        params.lanes,
        tag_len,
        params.memory_kib,
        params.passes,
        params.version.number(),
        params.variant.y(),
    ] {
        hash.update(&value.to_le_bytes());
    }
    for input in [password, salt, secret, ad] {
        hash.update(&(input.len() as u32).to_le_bytes());
        hash.update(input);
    }
    hash.finish_into(&mut h0[..64]);
}

/// H'^T (RFC 9106 section 3.3) of the concatenation of `parts`, into `out`.
fn variable_hash(parts: &[&[u8]], out: &mut [u8]) {
    let len = out.len();
    let mut v = Zeroizing::new([0u8; 64]);
    let first_len = len.min(64);
    let mut hash = Blake2b::of_len(first_len);
    hash.update(&(len as u32).to_le_bytes());
    for part in parts {
        hash.update(part);
    }
    if len <= 64 {
        hash.finish_into(out);
        return;
    }
    hash.finish_into(&mut v[..]);
    // W_1 to W_r are the first halves of V_1 to V_r, r = ceil(T / 32) - 2;
    // V_(r+1) fills the rest.
    let r = len.div_ceil(32) - 2;
    let (halves, tail) = out.split_at_mut(32 * r);
    for (i, half) in halves.as_chunks_mut::<32>().0.iter_mut().enumerate() {
        half.copy_from_slice(&v[..32]);
        if i + 1 < r {
            let mut next = Blake2b::of_len(64);
            next.update(&v[..]);
            next.finish_into(&mut v[..]);
        }
    }
    let mut last = Blake2b::of_len(tail.len());
    last.update(&v[..]);
    last.finish_into(tail);
}

/// Fills the memory: the first two blocks of each lane from H_0, then every
/// pass, slice by slice.
fn fill(memory: &mut [Block], h0: &mut [u8; 72], params: &Params) {
    let lanes = params.lanes as usize;
    let lane_len = memory.len() / lanes;
    let segment_len = lane_len / SLICES as usize;
    let mut bytes = Zeroizing::new([0u8; 1024]);
    for (lane, blocks) in memory.chunks_exact_mut(lane_len).enumerate() {
        for (column, block) in blocks[..2].iter_mut().enumerate() {
            h0[64..68].copy_from_slice(&(column as u32).to_le_bytes());
            h0[68..72].copy_from_slice(&(lane as u32).to_le_bytes());
            variable_hash(&[&h0[..]], &mut bytes[..]);
            for (word, chunk) in block.iter_mut().zip(bytes.as_chunks::<8>().0) {
                *word = u64::from_le_bytes(*chunk);
            }
        }
    }
    let mut addresses = Zeroizing::new([0u64; 128]);
    let mut input = Zeroizing::new([0u64; 128]);
    let mut r = Zeroizing::new([0u64; 128]);
    let mut q = Zeroizing::new([0u64; 128]);
    for pass in 0..params.passes {
        for slice in 0..SLICES {
            for lane in 0..lanes {
                let independent = match params.variant {
                    Variant::Argon2i => true,
                    Variant::Argon2d => false,
                    Variant::Argon2id => pass == 0 && slice < 2,
                };
                if independent {
                    *input = [0; 128];
                    let position = [
                        u64::from(pass),
                        lane as u64,
                        u64::from(slice),
                        memory.len() as u64,
                        u64::from(params.passes),
                        u64::from(params.variant.y()),
                    ];
                    input[..6].copy_from_slice(&position);
                }
                let first = if pass == 0 && slice == 0 { 2 } else { 0 };
                for index in first..segment_len {
                    if independent && (index == first || index % 128 == 0) {
                        next_addresses(&mut input, &mut addresses, &mut r, &mut q);
                    }
                    let column = slice as usize * segment_len + index;
                    let previous = if column == 0 {
                        lane_len - 1
                    } else {
                        column - 1
                    };
                    let pseudo_random = if independent {
                        addresses[index % 128]
                    } else {
                        memory[lane * lane_len + previous][0]
                    };
                    let reference = reference_block(
                        pseudo_random,
                        pass,
                        slice,
                        lane,
                        index,
                        lanes,
                        segment_len,
                    );
                    let overwrite = pass == 0 || params.version == Version::V0x10;
                    xor_with_reference(
                        &mut r,
                        &memory[lane * lane_len + previous],
                        memory,
                        reference,
                    );
                    compress(
                        &mut memory[lane * lane_len + column],
                        &r,
                        &mut q,
                        !overwrite,
                    );
                }
            }
        }
    }
}

/// The index in the memory of the reference block for the block at `index`
/// of the segment (`pass`, `slice`, `lane`), from its 64 pseudo-random bits
/// (RFC 9106 section 3.4.2).
fn reference_block(
    pseudo_random: u64,
    pass: u32,
    slice: u32,
    lane: usize,
    index: usize,
    lanes: usize,
    segment_len: usize,
) -> usize {
    let lane_len = segment_len * SLICES as usize;
    let j1 = pseudo_random & 0xffff_ffff;
    let j2 = pseudo_random >> 32;
    let ref_lane = if pass == 0 && slice == 0 {
        lane
    } else {
        (j2 % lanes as u64) as usize
    };
    let same_lane = ref_lane == lane;
    // |W|: the finished segments of the reference lane, and in the same
    // lane the blocks of this segment before the previous one; the last
    // block of a finished segment is left out when this is the first block
    // of the segment.
    let finished = if pass == 0 {
        slice as usize * segment_len
    } else {
        lane_len - segment_len
    };
    let area = if same_lane {
        finished + index - 1
    } else if index == 0 {
        finished - 1
    } else {
        finished
    };
    let x = (j1 * j1) >> 32;
    let y = (area as u64 * x) >> 32;
    let relative = area - 1 - y as usize;
    let start = if pass == 0 {
        0
    } else {
        (slice as usize + 1) % SLICES as usize * segment_len
    };
    ref_lane * lane_len + (start + relative) % lane_len
}

/// `r = previous ^ memory[reference]`. In Argon2d, and Argon2id after the
/// first half of its first pass, the index comes from the block before, so
/// the address of the read depends on the password: the one
/// secret-dependent access Argon2 is defined to make (module docs). The
/// constant-time scan names this function and [`reference_block`] public.
fn xor_with_reference(r: &mut Block, previous: &Block, memory: &[Block], reference: usize) {
    for ((r, x), y) in r.iter_mut().zip(previous).zip(&memory[reference]) {
        *r = x ^ y;
    }
}

/// The next block of data-independent addresses: the counter in word 6 of
/// `input` goes up by one, and `addresses` is G(0, G(0, input)). `r` and
/// `q` are working blocks.
fn next_addresses(input: &mut Block, addresses: &mut Block, r: &mut Block, q: &mut Block) {
    input[6] += 1;
    *r = *input;
    compress(addresses, r, q, false);
    *r = *addresses;
    compress(addresses, r, q, false);
}

/// G (RFC 9106 section 3.5), given `r = X ^ Y`: `out = P(R) ^ R`, the
/// permutation P over the rows and then the columns of R, XORed into `out`
/// when `xor` is set (later passes of version 0x13) and written over it
/// otherwise. `q` is a working block.
fn compress(out: &mut Block, r: &Block, q: &mut Block, xor: bool) {
    *q = *r;
    for row in 0..8 {
        permute(q, core::array::from_fn(|i| 16 * row + i));
    }
    for column in 0..8 {
        permute(
            q,
            core::array::from_fn(|i| 16 * (i / 2) + 2 * column + i % 2),
        );
    }
    for ((out, q), r) in out.iter_mut().zip(q.iter()).zip(r) {
        let value = q ^ r;
        *out = if xor { *out ^ value } else { value };
    }
}

/// P (RFC 9106 section 3.6) on the 16 words of `block` at `at`, the eight
/// 16-byte registers in order.
fn permute(block: &mut Block, at: [usize; 16]) {
    let mut v: [u64; 16] = core::array::from_fn(|i| block[at[i]]);
    gb(&mut v, 0, 4, 8, 12);
    gb(&mut v, 1, 5, 9, 13);
    gb(&mut v, 2, 6, 10, 14);
    gb(&mut v, 3, 7, 11, 15);
    gb(&mut v, 0, 5, 10, 15);
    gb(&mut v, 1, 6, 11, 12);
    gb(&mut v, 2, 7, 8, 13);
    gb(&mut v, 3, 4, 9, 14);
    for (i, &index) in at.iter().enumerate() {
        block[index] = v[i];
    }
}

/// GB (RFC 9106 section 3.6): BLAKE2b's G with each addition `a + b`
/// replaced by `a + b + 2 trunc(a) trunc(b)`.
#[inline(always)]
fn gb(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize) {
    let mix = |x: u64, y: u64| {
        x.wrapping_add(y).wrapping_add(
            2u64.wrapping_mul(u64::from(x as u32))
                .wrapping_mul(u64::from(y as u32)),
        )
    };
    v[a] = mix(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = mix(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = mix(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = mix(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{Limits, Params, Variant, Version, derive, reference_block};
    use crate::Error;

    fn hex(text: &str) -> Vec<u8> {
        let text: alloc::string::String = text.split_whitespace().collect();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// RFC 9106 section 5: 32 KiB, 3 passes, 4 lanes, a 32-byte tag.
    #[test]
    fn rfc_9106_test_vectors() {
        let cases = [
            (
                Variant::Argon2d,
                "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb",
            ),
            (
                Variant::Argon2i,
                "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8",
            ),
            (
                Variant::Argon2id,
                "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
            ),
        ];
        for (variant, expected) in cases {
            let params = Params {
                variant,
                passes: 3,
                memory_kib: 32,
                lanes: 4,
                version: Version::V0x13,
            };
            let mut tag = [0u8; 32];
            derive(
                &[1; 32],
                &[2; 16],
                &[3; 8],
                &[4; 12],
                &params,
                &Limits::default(),
                &mut tag,
            )
            .expect("valid");
            assert_eq!(tag[..], hex(expected), "{variant:?}");
        }
    }

    #[test]
    fn the_reference_area_follows_rfc_9106() {
        // First pass, first slice, block 2 of the lane: only block 0 is
        // in W, so every pseudo-random value picks it.
        for pseudo_random in [0, 1, u64::MAX] {
            assert_eq!(reference_block(pseudo_random, 0, 0, 1, 2, 4, 2), 8);
        }
        // A later pass starts W at the slice after the current one: J1 = 0
        // picks its last block, |W| - 1 past the start.
        let lane_len = 4 * 8;
        let at = reference_block(0, 1, 1, 0, 3, 1, 8);
        assert_eq!(at, (2 * 8 + (lane_len - 8 + 3 - 1) - 1) % lane_len);
    }

    #[test]
    fn parameters_openssl_refuses_are_refused() {
        let mut out = [5u8; 16];
        let limits = Limits::default();
        let base = Params::new(Variant::Argon2id);
        for params in [
            Params { passes: 0, ..base },
            Params { lanes: 0, ..base },
            Params {
                lanes: 1 << 24,
                memory_kib: u32::MAX,
                ..base
            },
            Params {
                memory_kib: 7,
                ..base
            },
            Params {
                lanes: 2,
                memory_kib: 15,
                ..base
            },
        ] {
            assert_eq!(
                derive(b"p", b"somesalt", b"", b"", &params, &limits, &mut out),
                Err(Error::InvalidParameter),
                "{params:?}"
            );
        }
        assert_eq!(
            derive(b"p", b"somesal", b"", b"", &base, &limits, &mut out),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            derive(b"p", b"somesalt", b"", b"", &base, &limits, &mut out[..3]),
            Err(Error::InvalidOutputLength)
        );
        assert_eq!(out, [5; 16]);
        let ok = Params {
            lanes: 2,
            memory_kib: 16,
            ..base
        };
        assert_eq!(
            derive(b"p", b"somesalt", b"", b"", &ok, &limits, &mut out),
            Ok(())
        );
    }

    #[test]
    fn the_limits_are_checked_before_anything_is_allocated() {
        let params = Params {
            memory_kib: 64,
            passes: 2,
            ..Params::new(Variant::Argon2i)
        };
        let mut out = [5u8; 16];
        let at = Limits {
            max_memory_kib: 64,
            max_work: 128,
        };
        assert_eq!(
            derive(b"p", b"somesalt", b"", b"", &params, &at, &mut out),
            Ok(())
        );
        let mut refused = [5u8; 16];
        let memory = Limits {
            max_memory_kib: 63,
            ..at
        };
        assert_eq!(
            derive(b"p", b"somesalt", b"", b"", &params, &memory, &mut refused),
            Err(Error::MemoryLimit)
        );
        let work = Limits {
            max_work: 127,
            ..at
        };
        assert_eq!(
            derive(b"p", b"somesalt", b"", b"", &params, &work, &mut refused),
            Err(Error::WorkLimit)
        );
        assert_eq!(refused, [5; 16]);
    }

    #[test]
    fn version_0x10_overwrites_later_passes() {
        let v13 = Params::new(Variant::Argon2d);
        let v10 = Params {
            version: Version::V0x10,
            ..v13
        };
        let one_pass = Params { passes: 1, ..v13 };
        let one_pass_v10 = Params {
            version: Version::V0x10,
            ..one_pass
        };
        let tag = |params: &Params| {
            let mut out = [0u8; 16];
            derive(
                b"p",
                b"somesalt",
                b"",
                b"",
                params,
                &Limits::default(),
                &mut out,
            )
            .expect("valid");
            out
        };
        assert_ne!(tag(&v13), tag(&v10));
        let (a, b) = (tag(&one_pass), tag(&one_pass_v10));
        assert_ne!(a, b, "the version is hashed into H_0");
        assert_eq!(Version::from_number(16), Some(Version::V0x10));
        assert_eq!(Version::from_number(17), None);
    }
}
