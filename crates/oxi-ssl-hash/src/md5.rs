//! MD5 (RFC 1321), and MD5-SHA1, the concatenation of MD5 and SHA-1 that
//! TLS 1.0 and 1.1 sign with and that OpenSSL names MD5-SHA1.

use zeroize::Zeroizing;

use crate::block::{BlockBuffer, write_words};
use crate::stack::wiping_stack;
use crate::{Digest, Sha1};

/// The stack an MD5 update or finish may use below its caller, in 64-bit words:
/// at least one and a half times the 288 bytes a call writes below its wipe in
/// the deepest of the three x86-64 builds the depth test measures
/// (`docs/research/residue.md`, "Stack depth"). The compression leaves message
/// words in its frame, so each call runs under a stack wipe.
const STACK_WORDS: usize = 75;

/// A, B, C, and D before the first block (RFC 1321 section 3.3).
const IV: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];

/// T[1] to T[64] of RFC 1321 section 3.4: the integer part of 2^32 times
/// |sin(i)|, i in radians.
const T: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

/// The rotations of each round's four operations, which repeat four times
/// (RFC 1321 section 3.4).
const SHIFTS: [[u32; 4]; 4] = [
    [7, 12, 17, 22],
    [5, 9, 14, 20],
    [4, 11, 16, 23],
    [6, 10, 15, 21],
];

/// MD5. Use it only where a protocol requires it: it is not collision
/// resistant.
pub struct Md5 {
    h: Zeroizing<[u32; 4]>,
    buffer: BlockBuffer<64>,
    bits: u64,
}

impl Clone for Md5 {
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

impl Default for Md5 {
    fn default() -> Self {
        Self {
            h: Zeroizing::new(IV),
            buffer: BlockBuffer::new(),
            bits: 0,
        }
    }
}

impl Digest for Md5 {
    const OUTPUT_LEN: usize = 16;
    const BLOCK_LEN: usize = 64;
    type Output = [u8; 16];
    const ZEROED_OUTPUT: [u8; 16] = [0; 16];

    fn update(&mut self, data: &[u8]) {
        self.bits = self.bits.wrapping_add((data.len() as u64).wrapping_mul(8));
        let h = &mut self.h;
        let buffer = &mut self.buffer;
        wiping_stack::<STACK_WORDS, _>(|| {
            buffer.update(data, |blocks| {
                blocks.iter().for_each(|block| compress(h, block))
            });
        });
    }

    /// RFC 1321 sections 3.1, 3.2, and 3.5: the padding of SHA-1 with the
    /// 64-bit length little-endian, and the digest A, B, C, D little-endian.
    fn finalize_into(&mut self, out: &mut [u8; 16]) {
        let h = &mut self.h;
        let (buffer, bits) = (&mut self.buffer, self.bits);
        wiping_stack::<STACK_WORDS, _>(|| {
            buffer.finish(&bits.to_le_bytes(), |blocks| {
                blocks.iter().for_each(|block| compress(h, block));
            });
        });
        write_words(&self.h[..], out, u32::to_le_bytes);
        *self.h = IV;
        self.bits = 0;
    }
}

/// One operation `[abcd k s i]` of RFC 1321 section 3.4: `a = b + ((a + f +
/// X[k] + T[i]) <<< s)`, where `f` is the round's function of b, c, and d.
/// The caller splits the sum in two: `early`, the terms that do not read b,
/// and `late`, the rest of `f`. The four words then rotate, so `v` holds
/// the next operation's a, b, c, and d in that order.
#[inline(always)]
fn step(v: &mut [u32; 4], early: u32, late: u32, shift: u32) {
    let [_, b, c, d] = *v;
    let sum = early.wrapping_add(late);
    *v = [d, b.wrapping_add(sum.rotate_left(shift)), b, c];
}

/// One block (RFC 1321 section 3.4). The message words `x` are wiped when
/// they go out of scope, so no word of the block stays behind on the stack.
///
/// Each operation waits on the one before it through b, so a block takes
/// as long as that chain. The round functions are written for the shortest
/// path from b: F as ((c ^ d) & b) ^ d; G as (c & !d) + (b & d), two terms
/// with no bit in common, the first of them early; H as (c ^ d) ^ b; and I
/// as c ^ (b | !d). T is read through `black_box`: as constants, LLVM adds
/// them last, after the round function, one more step on the path in each
/// of the 64 operations. With T as constants and the round functions as
/// section 3.4 writes them, a 16 KiB digest took 1.21 times as long.
fn compress(h: &mut [u32; 4], block: &[u8; 64]) {
    let mut x = Zeroizing::new([0u32; 16]);
    for (word, bytes) in x.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    let t = core::hint::black_box(&T);
    let mut v = *h;
    // Round 1, F(X,Y,Z) = XY v not(X) Z, on words 0, 1, ..., 15.
    for i in 0..16 {
        let [a, b, c, d] = v;
        let early = a.wrapping_add(x[i]).wrapping_add(t[i]);
        step(&mut v, early, ((c ^ d) & b) ^ d, SHIFTS[0][i % 4]);
    }
    // Round 2, G(X,Y,Z) = XZ v Y not(Z), on words 1, 6, 11, 0, ...
    for i in 16..32 {
        let [a, b, c, d] = v;
        let early = a
            .wrapping_add(x[(5 * i + 1) % 16])
            .wrapping_add(t[i])
            .wrapping_add(c & !d);
        step(&mut v, early, b & d, SHIFTS[1][i % 4]);
    }
    // Round 3, H(X,Y,Z) = X xor Y xor Z, on words 5, 8, 11, 14, ...
    for i in 32..48 {
        let [a, b, c, d] = v;
        let early = a.wrapping_add(x[(3 * i + 5) % 16]).wrapping_add(t[i]);
        step(&mut v, early, (c ^ d) ^ b, SHIFTS[2][i % 4]);
    }
    // Round 4, I(X,Y,Z) = Y xor (X v not(Z)), on words 0, 7, 14, 5, ...
    for i in 48..64 {
        let [a, b, c, d] = v;
        let early = a.wrapping_add(x[(7 * i) % 16]).wrapping_add(t[i]);
        step(&mut v, early, c ^ (b | !d), SHIFTS[3][i % 4]);
    }
    for (word, value) in h.iter_mut().zip(v) {
        *word = word.wrapping_add(value);
    }
}

/// MD5-SHA1: the MD5 digest followed by the SHA-1 digest of the same
/// message, 36 bytes, over 64-byte blocks. OpenSSL uses it for the TLS 1.0
/// and 1.1 PRF and handshake signatures. It is no stronger than SHA-1.
#[derive(Default)]
pub struct Md5Sha1 {
    md5: Md5,
    sha1: Sha1,
}

impl Clone for Md5Sha1 {
    fn clone(&self) -> Self {
        Self {
            md5: self.md5.clone(),
            sha1: self.sha1.clone(),
        }
    }

    /// Copies `source` into this state's own storage, with no temporary.
    fn clone_from(&mut self, source: &Self) {
        self.md5.clone_from(&source.md5);
        self.sha1.clone_from(&source.sha1);
    }
}

impl Digest for Md5Sha1 {
    const OUTPUT_LEN: usize = 36;
    const BLOCK_LEN: usize = 64;
    type Output = [u8; 36];
    const ZEROED_OUTPUT: [u8; 36] = [0; 36];

    fn update(&mut self, data: &[u8]) {
        self.md5.update(data);
        self.sha1.update(data);
    }

    fn finalize_into(&mut self, out: &mut [u8; 36]) {
        let (md5, sha1) = out.split_at_mut(Md5::OUTPUT_LEN);
        if let (Ok(md5), Ok(sha1)) = (md5.try_into(), sha1.try_into()) {
            self.md5.finalize_into(md5);
            self.sha1.finalize_into(sha1);
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{IV, Md5, Md5Sha1, T, compress};
    use crate::block::write_words;
    use crate::{Digest, Sha1};

    #[test]
    fn t_is_the_integer_part_of_two_to_the_32_times_sin() {
        for (i, &t) in T.iter().enumerate() {
            let expected = ((i as f64 + 1.0).sin().abs() * 4_294_967_296.0) as u32;
            assert_eq!(t, expected, "T[{}]", i + 1);
        }
    }

    /// MD5 with the padding of RFC 1321 sections 3.1 and 3.2 written out.
    fn reference(message: &[u8]) -> [u8; 16] {
        let mut padded = message.to_vec();
        padded.push(0x80);
        while padded.len() % 64 != 56 {
            padded.push(0);
        }
        padded.extend_from_slice(&(message.len() as u64 * 8).to_le_bytes());
        let mut h = IV;
        for block in padded.as_chunks::<64>().0 {
            compress(&mut h, block);
        }
        let mut out = [0u8; 16];
        write_words(&h, &mut out, u32::to_le_bytes);
        out
    }

    #[test]
    fn every_length_up_to_three_blocks_is_padded_as_rfc_1321_writes_it() {
        let message: Vec<u8> = (0..3 * 64 + 1).map(|i| (i * 89 + 7) as u8).collect();
        let mut md5 = Md5::default();
        let mut out = [0u8; 16];
        for len in 0..=message.len() {
            md5.update(&message[..len]);
            md5.finalize_into(&mut out);
            assert_eq!(out, reference(&message[..len]), "{len} bytes");
        }
    }

    #[test]
    fn the_rfc_1321_test_suite() {
        let cases: [(&[u8], &str); 7] = [
            (b"", "d41d8cd98f00b204e9800998ecf8427e"),
            (b"a", "0cc175b9c0f1b6a831c399e269772661"),
            (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
            (b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                b"abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for (message, expected) in cases {
            let digest: alloc::string::String = Md5::digest(message)
                .iter()
                .map(|byte| alloc::format!("{byte:02x}"))
                .collect();
            assert_eq!(digest, expected);
        }
    }

    #[test]
    fn length_counter_carries_past_two_to_the_thirty_two_bits() {
        let mut md5 = Md5 {
            bits: u64::from(u32::MAX) - 7,
            ..Md5::default()
        };
        md5.update(&[0u8; 64]);
        assert_eq!(md5.bits, (1 << 32) + 504);
    }

    #[test]
    fn the_length_is_encoded_little_endian_in_all_64_bits() {
        for bits in [1 << 32, u64::MAX - 7] {
            let mut md5 = Md5 {
                bits,
                ..Md5::default()
            };
            let mut out = [0u8; 16];
            md5.finalize_into(&mut out);
            let mut block = [0u8; 64];
            block[0] = 0x80;
            block[56..].copy_from_slice(&bits.to_le_bytes());
            let mut h = IV;
            compress(&mut h, &block);
            let mut expected = [0u8; 16];
            write_words(&h, &mut expected, u32::to_le_bytes);
            assert_eq!(out, expected, "{bits} bits");
        }
    }

    #[test]
    fn md5_sha1_is_md5_then_sha1() {
        for len in [0, 1, 55, 56, 64, 65, 200] {
            let message: Vec<u8> = (0..len).map(|i| (i * 31 + 1) as u8).collect();
            let digest = Md5Sha1::digest(&message);
            assert_eq!(digest[..16], Md5::digest(&message), "{len} bytes");
            assert_eq!(digest[16..], Sha1::digest(&message), "{len} bytes");
        }
    }
}
