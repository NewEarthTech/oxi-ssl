//! BLAKE2b and BLAKE2s (RFC 7693), unkeyed as digests and keyed as MACs.
//!
//! The parameter block holds the digest length, the key length, a fanout
//! and depth of 1, and the salt and personalization that OpenSSL's BLAKE2
//! MACs take (the BLAKE2 paper, section 2.8: salt at bytes 32 to 47 of
//! BLAKE2b's block and 16 to 23 of BLAKE2s's, personalization after it).
//! A key, zero-padded to a block, is the first block. The last block is
//! compressed with the final-block flag set, so a full block waits in the
//! buffer until more input follows it.
//!
//! [`Blake2b`] and [`Blake2s`] take an output length of 1 to 64 or 1 to 32
//! bytes, as OpenSSL's `size` parameter does; [`Blake2b512`] and
//! [`Blake2s256`] are the full-length digests OpenSSL names BLAKE2B-512
//! and BLAKE2S-256. [`Blake2bMac`] and [`Blake2sMac`] are BLAKE2BMAC and
//! BLAKE2SMAC.
//!
//! The working vector is spilled to the stack while it is mixed, so every
//! operation runs under a stack wipe, and the message words and the keyed
//! states live in zeroizing storage.

use alloc::boxed::Box;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::stack::wiping_stack;
use crate::{Digest, Error};

/// SIGMA of RFC 7693 section 2.7: the message word order of each round.
/// BLAKE2b's rounds 10 and 11 reuse rows 0 and 1.
const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// The stack a BLAKE2 operation may use below its caller, in 64-bit words: at
/// least one and a half times the 320 bytes an operation writes below its wipe
/// in the deepest of the three x86-64 builds the depth test measures
/// (`docs/research/residue.md`, "Stack depth"). After keyed and unkeyed BLAKE2b
/// and BLAKE2s, the residue test (`docs/research/residue.md`) finds no copy of
/// the input, the key, or a chaining value; with this wipe emptied it finds
/// chaining values on the dead stack.
const STACK_WORDS: usize = 96;

/// Defines the state of one BLAKE2 variant: `$word`-bit words, `$block`-byte
/// blocks, `$rounds` rounds, the initial value `$iv`, and the rotations of
/// G.
macro_rules! blake2_core {
    (
        $(#[$doc:meta])*
        $core:ident, $word:ty, $word_bytes:literal, $counter:ty, $block:literal,
        $rounds:literal, $iv:expr, [$r1:literal, $r2:literal, $r3:literal, $r4:literal]
    ) => {
        $(#[$doc])*
        pub(crate) struct $core {
            pub(super) h: Zeroizing<[$word; 8]>,
            /// The pending block: `filled` bytes of input, then zeros.
            block: Zeroizing<[u8; $block]>,
            filled: usize,
            /// The bytes compressed so far, t of RFC 7693.
            pub(super) count: $counter,
        }

        impl Clone for $core {
            fn clone(&self) -> Self {
                Self {
                    h: self.h.clone(),
                    block: self.block.clone(),
                    filled: self.filled,
                    count: self.count,
                }
            }

            /// Copies `source` into this state's own storage, with no
            /// temporary.
            fn clone_from(&mut self, source: &Self) {
                *self.h = *source.h;
                *self.block = *source.block;
                self.filled = source.filled;
                self.count = source.count;
            }
        }

        impl $core {
            /// Block length in bytes.
            pub(crate) const BLOCK: usize = $block;
            /// The longest digest and key, in bytes.
            pub(crate) const MAX_OUT: usize = 8 * $word_bytes;
            /// The longest salt and personalization, in bytes.
            pub(crate) const PARAM_LEN: usize = 2 * $word_bytes;

            /// A state that [`init`](Self::init) must start before use.
            pub(crate) fn zeroed() -> Self {
                Self {
                    h: Zeroizing::new([0; 8]),
                    block: Zeroizing::new([0; $block]),
                    filled: 0,
                    count: 0,
                }
            }

            /// Starts a new message: the parameter block for an
            /// `out_len`-byte digest under `key`, `salt`, and `personal`,
            /// and the key, padded, as the pending first block. The caller
            /// checks the lengths: `1 <= out_len <= MAX_OUT`, `key` at most
            /// `MAX_OUT` bytes, and `salt` and `personal` at most
            /// `PARAM_LEN` each.
            pub(crate) fn init(&mut self, out_len: usize, key: &[u8], salt: &[u8], personal: &[u8]) {
                *self.h = $iv;
                self.h[0] ^= 0x0101_0000 ^ ((key.len() as $word) << 8) ^ (out_len as $word);
                for (i, &byte) in salt.iter().enumerate() {
                    self.h[4 + i / $word_bytes] ^= <$word>::from(byte) << (8 * (i % $word_bytes));
                }
                for (i, &byte) in personal.iter().enumerate() {
                    self.h[6 + i / $word_bytes] ^= <$word>::from(byte) << (8 * (i % $word_bytes));
                }
                self.block.zeroize();
                self.count = 0;
                self.filled = 0;
                if !key.is_empty() {
                    self.block[..key.len()].copy_from_slice(key);
                    self.filled = $block;
                }
            }

            /// Absorbs `data`. A full block is compressed only once more
            /// input follows it, since the last block takes the final
            /// flag.
            pub(crate) fn update(&mut self, mut data: &[u8]) {
                let filled = crate::counter::public_counter(&self.filled);
                let take = ($block - filled).min(data.len());
                self.block[filled..filled + take].copy_from_slice(&data[..take]);
                data = &data[take..];
                if data.is_empty() {
                    self.filled = filled + take;
                    return;
                }
                self.count = self.count.wrapping_add($block);
                compress(&mut self.h, &self.block, self.count, false);
                self.block.zeroize();
                self.filled = 0;
                while let Some((block, rest)) = data.split_first_chunk::<$block>()
                    && !rest.is_empty()
                {
                    self.count = self.count.wrapping_add($block);
                    compress(&mut self.h, block, self.count, false);
                    data = rest;
                }
                self.block[..data.len()].copy_from_slice(data);
                self.filled = data.len();
            }

            /// Compresses the last block with the final flag and writes the
            /// first `out.len()` bytes of the chaining value, at most
            /// `MAX_OUT`. The state must then be started again.
            pub(crate) fn finish(&mut self, out: &mut [u8]) {
                self.count = self.count.wrapping_add(self.filled as $counter);
                compress(&mut self.h, &self.block, self.count, true);
                self.block.zeroize();
                self.filled = 0;
                for (chunk, word) in out.chunks_mut($word_bytes).zip(self.h.iter()) {
                    chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]);
                }
            }
        }

        /// G of RFC 7693 section 3.1.
        #[inline(always)]
        fn g(v: &mut [$word; 16], [a, b, c, d]: [usize; 4], x: $word, y: $word) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right($r1);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right($r2);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right($r3);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right($r4);
        }

        /// F of RFC 7693 section 3.2, on the block that ends at byte `t`
        /// of the input. The message words are wiped when they go out of
        /// scope.
        pub(super) fn compress(h: &mut [$word; 8], block: &[u8; $block], t: $counter, last: bool) {
            let mut m = Zeroizing::new([0 as $word; 16]);
            for (word, bytes) in m.iter_mut().zip(block.as_chunks::<$word_bytes>().0) {
                *word = <$word>::from_le_bytes(*bytes);
            }
            let iv: [$word; 8] = $iv;
            let mut v = [0 as $word; 16];
            v[..8].copy_from_slice(&h[..]);
            v[8..].copy_from_slice(&iv);
            v[12] ^= t as $word;
            v[13] ^= (t >> (8 * $word_bytes)) as $word;
            if last {
                v[14] = !v[14];
            }
            for round in 0..$rounds {
                let s = &SIGMA[round % 10];
                g(&mut v, [0, 4, 8, 12], m[s[0]], m[s[1]]);
                g(&mut v, [1, 5, 9, 13], m[s[2]], m[s[3]]);
                g(&mut v, [2, 6, 10, 14], m[s[4]], m[s[5]]);
                g(&mut v, [3, 7, 11, 15], m[s[6]], m[s[7]]);
                g(&mut v, [0, 5, 10, 15], m[s[8]], m[s[9]]);
                g(&mut v, [1, 6, 11, 12], m[s[10]], m[s[11]]);
                g(&mut v, [2, 7, 8, 13], m[s[12]], m[s[13]]);
                g(&mut v, [3, 4, 9, 14], m[s[14]], m[s[15]]);
            }
            for (i, word) in h.iter_mut().enumerate() {
                *word ^= v[i] ^ v[i + 8];
            }
        }
    };
}

mod b {
    use zeroize::{Zeroize, Zeroizing};

    use super::SIGMA;

    blake2_core!(
        /// The BLAKE2b state: 64-bit words, 128-byte blocks, 12 rounds.
        Core,
        u64,
        8,
        u128,
        128,
        12,
        [
            0x6a09e667f3bcc908,
            0xbb67ae8584caa73b,
            0x3c6ef372fe94f82b,
            0xa54ff53a5f1d36f1,
            0x510e527fade682d1,
            0x9b05688c2b3e6c1f,
            0x1f83d9abfb41bd6b,
            0x5be0cd19137e2179,
        ],
        [32, 24, 16, 63]
    );
}

mod s {
    use zeroize::{Zeroize, Zeroizing};

    use super::SIGMA;

    blake2_core!(
        /// The BLAKE2s state: 32-bit words, 64-byte blocks, 10 rounds.
        Core,
        u32,
        4,
        u64,
        64,
        10,
        [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ],
        [16, 12, 8, 7]
    );
}

/// Defines the public types of one BLAKE2 variant over its core.
macro_rules! blake2_types {
    (
        $core:path, $name:literal,
        $(#[$var_doc:meta])* $var:ident,
        $(#[$fixed_doc:meta])* $fixed:ident,
        $(#[$mac_doc:meta])* $mac:ident
    ) => {
        $(#[$var_doc])*
        pub struct $var {
            core: $core,
            out_len: usize,
        }

        impl Clone for $var {
            fn clone(&self) -> Self {
                Self {
                    core: self.core.clone(),
                    out_len: self.out_len,
                }
            }

            /// Copies `source` into this state's own storage, with no
            /// temporary.
            fn clone_from(&mut self, source: &Self) {
                self.core.clone_from(&source.core);
                self.out_len = source.out_len;
            }
        }

        impl $var {
            /// The longest output, in bytes.
            pub const MAX_OUTPUT_LEN: usize = <$core>::MAX_OUT;

            #[doc = concat!("An unkeyed ", $name, " state that gives `output_len` bytes.")]
            ///
            /// # Errors
            ///
            /// [`Error::InvalidOutputLength`] unless `output_len` is from 1
            /// to [`MAX_OUTPUT_LEN`](Self::MAX_OUTPUT_LEN).
            pub fn new(output_len: usize) -> Result<Self, Error> {
                if !(1..=Self::MAX_OUTPUT_LEN).contains(&output_len) {
                    return Err(Error::InvalidOutputLength);
                }
                Ok(Self::of_len(output_len))
            }

            /// A state of `output_len` bytes, which the caller in this crate
            /// keeps from 1 to [`MAX_OUTPUT_LEN`](Self::MAX_OUTPUT_LEN).
            pub(crate) fn of_len(output_len: usize) -> Self {
                let mut state = Self {
                    core: <$core>::zeroed(),
                    out_len: output_len,
                };
                state.core.init(output_len, &[], &[], &[]);
                state
            }

            /// [`finalize_into`](Self::finalize_into) for a caller in this
            /// crate that passes an `out` of the output length.
            pub(crate) fn finish_into(&mut self, out: &mut [u8]) {
                wiping_stack::<STACK_WORDS, _>(|| {
                    self.core.finish(out);
                    self.core.init(self.out_len, &[], &[], &[]);
                });
            }

            /// The output length in bytes.
            pub fn output_len(&self) -> usize {
                self.out_len
            }

            /// Feeds message bytes.
            pub fn update(&mut self, data: &[u8]) {
                wiping_stack::<STACK_WORDS, _>(|| self.core.update(data));
            }

            /// Writes the digest into `out`, which must be
            /// [`output_len`](Self::output_len) bytes long, and starts a new
            /// message.
            ///
            /// # Errors
            ///
            /// [`Error::WrongOutputLength`] if `out` is not the output
            /// length; the state and `out` are then unchanged.
            pub fn finalize_into(&mut self, out: &mut [u8]) -> Result<(), Error> {
                if out.len() != self.out_len {
                    return Err(Error::WrongOutputLength);
                }
                self.finish_into(out);
                Ok(())
            }
        }

        $(#[$fixed_doc])*
        pub struct $fixed($core);

        impl Clone for $fixed {
            fn clone(&self) -> Self {
                Self(self.0.clone())
            }

            fn clone_from(&mut self, source: &Self) {
                self.0.clone_from(&source.0);
            }
        }

        impl Default for $fixed {
            fn default() -> Self {
                let mut core = <$core>::zeroed();
                core.init(<$core>::MAX_OUT, &[], &[], &[]);
                Self(core)
            }
        }

        impl Digest for $fixed {
            const OUTPUT_LEN: usize = <$core>::MAX_OUT;
            const BLOCK_LEN: usize = <$core>::BLOCK;
            type Output = [u8; <$core>::MAX_OUT];
            const ZEROED_OUTPUT: Self::Output = [0; <$core>::MAX_OUT];

            fn update(&mut self, data: &[u8]) {
                wiping_stack::<STACK_WORDS, _>(|| self.0.update(data));
            }

            fn finalize_into(&mut self, out: &mut Self::Output) {
                wiping_stack::<STACK_WORDS, _>(|| {
                    self.0.finish(out);
                    self.0.init(<$core>::MAX_OUT, &[], &[], &[]);
                });
            }
        }

        $(#[$mac_doc])*
        pub struct $mac {
            states: Box<MacStates<$core>>,
            out_len: usize,
        }

        impl Clone for $mac {
            /// Copies the states into a new allocation, with no temporary.
            fn clone(&self) -> Self {
                let mut copy = Self {
                    states: Box::new(MacStates {
                        start: <$core>::zeroed(),
                        running: <$core>::zeroed(),
                    }),
                    out_len: self.out_len,
                };
                copy.clone_from(self);
                copy
            }

            /// Copies `source` into this MAC's own storage, with no
            /// temporary.
            fn clone_from(&mut self, source: &Self) {
                self.states.start.clone_from(&source.states.start);
                self.states.running.clone_from(&source.states.running);
                self.out_len = source.out_len;
            }
        }

        impl $mac {
            /// The longest key and tag, in bytes.
            pub const MAX_KEY_LEN: usize = <$core>::MAX_OUT;
            /// The longest tag, in bytes.
            pub const MAX_OUTPUT_LEN: usize = <$core>::MAX_OUT;
            /// The longest salt and customization string, in bytes.
            pub const MAX_SALT_LEN: usize = <$core>::PARAM_LEN;

            #[doc = concat!("Keyed ", $name, " giving `output_len`-byte tags, with the salt `salt` and the")]
            /// personalization `custom` (OpenSSL's `custom` parameter), both
            /// empty by default. The key and the parameters are absorbed
            /// where the MAC keeps them, on the heap.
            ///
            /// # Errors
            ///
            /// [`Error::InvalidKeyLength`] unless `key` is 1 to
            /// [`MAX_KEY_LEN`](Self::MAX_KEY_LEN) bytes,
            /// [`Error::InvalidOutputLength`] unless `output_len` is 1 to
            /// [`MAX_OUTPUT_LEN`](Self::MAX_OUTPUT_LEN), and
            /// [`Error::InvalidParameter`] if `salt` or `custom` is longer
            /// than [`MAX_SALT_LEN`](Self::MAX_SALT_LEN).
            pub fn new(key: &[u8], output_len: usize, salt: &[u8], custom: &[u8]) -> Result<Self, Error> {
                if !(1..=Self::MAX_KEY_LEN).contains(&key.len()) {
                    return Err(Error::InvalidKeyLength);
                }
                if !(1..=Self::MAX_OUTPUT_LEN).contains(&output_len) {
                    return Err(Error::InvalidOutputLength);
                }
                if salt.len() > Self::MAX_SALT_LEN || custom.len() > Self::MAX_SALT_LEN {
                    return Err(Error::InvalidParameter);
                }
                let mut mac = Self {
                    states: Box::new(MacStates {
                        start: <$core>::zeroed(),
                        running: <$core>::zeroed(),
                    }),
                    out_len: output_len,
                };
                wiping_stack::<STACK_WORDS, _>(|| {
                    let states = &mut *mac.states;
                    states.start.init(output_len, key, salt, custom);
                    states.running.clone_from(&states.start);
                });
                Ok(mac)
            }

            /// The tag length in bytes.
            pub fn output_len(&self) -> usize {
                self.out_len
            }

            /// Feeds message bytes.
            pub fn update(&mut self, data: &[u8]) {
                wiping_stack::<STACK_WORDS, _>(|| self.states.running.update(data));
            }

            /// Writes the tag into `out`, which must be
            /// [`output_len`](Self::output_len) bytes long, and starts a new
            /// message under the same key.
            ///
            /// # Errors
            ///
            /// [`Error::WrongOutputLength`] if `out` is not the tag length;
            /// the MAC and `out` are then unchanged.
            pub fn finalize_into(&mut self, out: &mut [u8]) -> Result<(), Error> {
                if out.len() != self.out_len {
                    return Err(Error::WrongOutputLength);
                }
                wiping_stack::<STACK_WORDS, _>(|| self.finish(out));
                Ok(())
            }

            /// Whether `tag` equals the tag, compared in constant time, and
            /// starts a new message under the same key. A tag of another
            /// length never verifies.
            pub fn verify(&mut self, tag: &[u8]) -> bool {
                wiping_stack::<STACK_WORDS, _>(|| {
                    let mut computed = Zeroizing::new([0u8; <$core>::MAX_OUT]);
                    let computed = &mut computed[..self.out_len];
                    self.finish(computed);
                    computed.ct_eq(tag).into()
                })
            }

            fn finish(&mut self, out: &mut [u8]) {
                let states = &mut *self.states;
                states.running.finish(out);
                states.running.clone_from(&states.start);
            }
        }
    };
}

/// The keyed states of a BLAKE2 MAC: `start` holds the parameter block and
/// the padded key, and every message runs in `running` from a copy of it.
struct MacStates<C> {
    start: C,
    running: C,
}

blake2_types!(
    b::Core,
    "BLAKE2b",
    /// BLAKE2b with an output length of 1 to 64 bytes: OpenSSL's BLAKE2B-512
    /// with its `size` parameter.
    Blake2b,
    /// BLAKE2b-512, which OpenSSL names BLAKE2B-512 and BLAKE2b512.
    Blake2b512,
    /// BLAKE2b keyed as a MAC: OpenSSL's BLAKE2BMAC.
    Blake2bMac
);

blake2_types!(
    s::Core,
    "BLAKE2s",
    /// BLAKE2s with an output length of 1 to 32 bytes: OpenSSL's BLAKE2S-256
    /// with its `size` parameter.
    Blake2s,
    /// BLAKE2s-256, which OpenSSL names BLAKE2S-256 and BLAKE2s256.
    Blake2s256,
    /// BLAKE2s keyed as a MAC: OpenSSL's BLAKE2SMAC.
    Blake2sMac
);

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{Blake2b, Blake2b512, Blake2bMac, Blake2s, Blake2s256, Blake2sMac, b, s};
    use crate::{Digest, Error};

    fn hex(bytes: &[u8]) -> alloc::string::String {
        bytes.iter().map(|b| alloc::format!("{b:02x}")).collect()
    }

    #[test]
    fn rfc_7693_appendices_a_and_b() {
        assert_eq!(
            hex(&Blake2b512::digest(b"abc")),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        assert_eq!(
            hex(&Blake2s256::digest(b"abc")),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
    }

    /// The deterministic sequence of the RFC 7693 appendix E self-test, a
    /// Fibonacci generator seeded with `seed`.
    fn selftest_seq(len: usize, seed: u32) -> Vec<u8> {
        let mut a = 0xdead_4bad_u32.wrapping_mul(seed);
        let mut b = 1u32;
        (0..len)
            .map(|_| {
                let t = a.wrapping_add(b);
                a = b;
                b = t;
                (t >> 24) as u8
            })
            .collect()
    }

    /// RFC 7693 appendix E: unkeyed and keyed hashes of every output length
    /// and input length in its table, hashed together into a 32-byte grand
    /// hash. Keyed hashes use a key as long as the output.
    #[test]
    fn rfc_7693_appendix_e_self_test() {
        let mut grand = Blake2b::new(32).expect("32 bytes");
        for out_len in [20, 32, 48, 64] {
            for in_len in [0, 3, 128, 129, 255, 1024] {
                let input = selftest_seq(in_len, in_len as u32);
                let mut md = alloc::vec![0u8; out_len];
                let mut unkeyed = Blake2b::new(out_len).expect("valid length");
                unkeyed.update(&input);
                unkeyed.finalize_into(&mut md).expect("right length");
                grand.update(&md);
                let key = selftest_seq(out_len, out_len as u32);
                let mut keyed = Blake2bMac::new(&key, out_len, &[], &[]).expect("valid");
                keyed.update(&input);
                keyed.finalize_into(&mut md).expect("right length");
                grand.update(&md);
            }
        }
        let mut result = [0u8; 32];
        grand.finalize_into(&mut result).expect("32 bytes");
        assert_eq!(
            hex(&result),
            "c23a7800d98123bd10f506c61e29da5603d763b8bbad2e737f5e765a7bccd475"
        );

        let mut grand = Blake2s::new(32).expect("32 bytes");
        for out_len in [16, 20, 28, 32] {
            for in_len in [0, 3, 64, 65, 255, 1024] {
                let input = selftest_seq(in_len, in_len as u32);
                let mut md = alloc::vec![0u8; out_len];
                let mut unkeyed = Blake2s::new(out_len).expect("valid length");
                unkeyed.update(&input);
                unkeyed.finalize_into(&mut md).expect("right length");
                grand.update(&md);
                let key = selftest_seq(out_len, out_len as u32);
                let mut keyed = Blake2sMac::new(&key, out_len, &[], &[]).expect("valid");
                keyed.update(&input);
                keyed.finalize_into(&mut md).expect("right length");
                grand.update(&md);
            }
        }
        let mut result = [0u8; 32];
        grand.finalize_into(&mut result).expect("32 bytes");
        assert_eq!(
            hex(&result),
            "6a411f08ce25adcdfb02aba641451cec53c598b24f4fc787fbdc88797f4c1dfe"
        );
    }

    /// RFC 7693 section 3.3 written out: the key padded to a block as the
    /// first block, the message padded with zeros to whole blocks, one
    /// all-zero block for an unkeyed empty message, and the final flag on
    /// the last block only.
    fn reference_b(out_len: usize, key: &[u8], message: &[u8]) -> Vec<u8> {
        let mut blocks: Vec<[u8; 128]> = Vec::new();
        if !key.is_empty() {
            let mut block = [0u8; 128];
            block[..key.len()].copy_from_slice(key);
            blocks.push(block);
        }
        for chunk in message.chunks(128) {
            let mut block = [0u8; 128];
            block[..chunk.len()].copy_from_slice(chunk);
            blocks.push(block);
        }
        if blocks.is_empty() {
            blocks.push([0; 128]);
        }
        let mut core = b::Core::zeroed();
        core.init(out_len, &[], &[], &[]);
        let mut h = *core.h;
        h[0] ^= (key.len() as u64) << 8;
        let last = blocks.len() - 1;
        for (i, block) in blocks.iter().enumerate() {
            let t = if i < last {
                (i as u128 + 1) * 128
            } else {
                message.len() as u128 + if key.is_empty() { 0 } else { 128 }
            };
            b::compress(&mut h, block, t, i == last);
        }
        let mut out = alloc::vec![0u8; out_len];
        for (chunk, word) in out.chunks_mut(8).zip(h) {
            chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]);
        }
        out
    }

    #[test]
    fn every_length_up_to_three_blocks_is_blocked_as_rfc_7693_writes_it() {
        let message: Vec<u8> = (0..3 * 128 + 1).map(|i| (i * 89 + 7) as u8).collect();
        for key in [&[][..], b"k", &[0x5a; 64]] {
            for len in 0..=message.len() {
                let expected = reference_b(64, key, &message[..len]);
                let mut tag = [0u8; 64];
                if key.is_empty() {
                    let mut digest = Blake2b512::default();
                    digest.update(&message[..len / 2]);
                    digest.update(&message[len / 2..len]);
                    digest.finalize_into(&mut tag);
                } else {
                    let mut mac = Blake2bMac::new(key, 64, &[], &[]).expect("valid");
                    mac.update(&message[..len / 2]);
                    mac.update(&message[len / 2..len]);
                    mac.finalize_into(&mut tag).expect("64 bytes");
                }
                assert_eq!(tag[..], expected, "{} key bytes, {len} bytes", key.len());
            }
        }
    }

    #[test]
    fn updates_split_at_every_offset_match_one_update() {
        let message: Vec<u8> = (0..2 * 64 + 3).map(|i| (i * 13 + 1) as u8).collect();
        let whole = Blake2s256::digest(&message);
        for split in 0..=message.len() {
            let mut state = Blake2s256::default();
            state.update(&message[..split]);
            state.update(&message[split..]);
            let mut out = [0u8; 32];
            state.finalize_into(&mut out);
            assert_eq!(out, whole, "split at {split}");
        }
    }

    /// The high word of t is XORed into v[13], so a counter past 2^64 (or
    /// 2^32 for BLAKE2s) compresses differently from its low word alone.
    #[test]
    fn the_high_word_of_the_counter_reaches_the_compression() {
        let (mut high, mut low) = ([1u64; 8], [1u64; 8]);
        b::compress(&mut high, &[0; 128], 1 << 64, false);
        b::compress(&mut low, &[0; 128], 0, false);
        assert_ne!(high, low);
        let (mut high, mut low) = ([1u32; 8], [1u32; 8]);
        s::compress(&mut high, &[0; 64], 1 << 32, false);
        s::compress(&mut low, &[0; 64], 0, false);
        assert_ne!(high, low);
    }

    #[test]
    fn the_counter_counts_every_compressed_byte_past_two_to_the_64() {
        let mut core = b::Core::zeroed();
        core.init(64, &[], &[], &[]);
        core.count = u128::from(u64::MAX) - 127;
        core.update(&[7u8; 129]);
        assert_eq!(core.count, 1 << 64);
    }

    #[test]
    fn a_shorter_output_is_not_a_prefix_of_a_longer_one() {
        let mut short = [0u8; 32];
        let mut state = Blake2b::new(32).expect("32 bytes");
        state.update(b"abc");
        state.finalize_into(&mut short).expect("32 bytes");
        assert_ne!(short[..], Blake2b512::digest(b"abc")[..32]);
    }

    #[test]
    fn lengths_outside_the_ranges_are_refused() {
        assert!(matches!(Blake2b::new(0), Err(Error::InvalidOutputLength)));
        assert!(matches!(Blake2b::new(65), Err(Error::InvalidOutputLength)));
        assert!(matches!(Blake2s::new(33), Err(Error::InvalidOutputLength)));
        assert!(Blake2b::new(64).is_ok() && Blake2s::new(1).is_ok());
        let refusals = [
            Blake2bMac::new(&[], 64, &[], &[]).err(),
            Blake2bMac::new(&[1; 65], 64, &[], &[]).err(),
            Blake2bMac::new(&[1], 0, &[], &[]).err(),
            Blake2bMac::new(&[1], 65, &[], &[]).err(),
            Blake2bMac::new(&[1], 64, &[1; 17], &[]).err(),
            Blake2bMac::new(&[1], 64, &[], &[1; 17]).err(),
            Blake2sMac::new(&[1; 33], 32, &[], &[]).err(),
            Blake2sMac::new(&[1], 33, &[], &[]).err(),
            Blake2sMac::new(&[1], 32, &[1; 9], &[]).err(),
            Blake2sMac::new(&[1], 32, &[], &[1; 9]).err(),
        ];
        assert_eq!(
            refusals,
            [
                Some(Error::InvalidKeyLength),
                Some(Error::InvalidKeyLength),
                Some(Error::InvalidOutputLength),
                Some(Error::InvalidOutputLength),
                Some(Error::InvalidParameter),
                Some(Error::InvalidParameter),
                Some(Error::InvalidKeyLength),
                Some(Error::InvalidOutputLength),
                Some(Error::InvalidParameter),
                Some(Error::InvalidParameter),
            ]
        );
        assert!(Blake2bMac::new(&[1; 64], 64, &[1; 16], &[1; 16]).is_ok());
        assert!(Blake2sMac::new(&[1; 32], 32, &[1; 8], &[1; 8]).is_ok());
    }

    #[test]
    fn the_mac_restarts_under_its_key_and_verifies() {
        let mut mac = Blake2sMac::new(b"key", 16, b"salt", b"me").expect("valid");
        mac.update(b"first");
        let mut first = [0u8; 16];
        mac.finalize_into(&mut first).expect("16 bytes");
        mac.update(b"first");
        assert!(mac.verify(&first));
        mac.update(b"first");
        let mut wrong = first;
        wrong[0] ^= 1;
        assert!(!mac.verify(&wrong));
        assert!(!mac.verify(&first[..15]));
        let mut copy = mac.clone();
        copy.update(b"first");
        assert!(copy.verify(&first));
        assert_eq!(
            mac.finalize_into(&mut [0u8; 15]),
            Err(Error::WrongOutputLength)
        );
    }
}
