//! SHA-2 (FIPS 180-4 sections 4.1.2, 4.1.3, 4.2.2, 4.2.3, 5.3, and 6.2 to
//! 6.7).
//!
//! SHA-224 and SHA-256 share the 32-bit compression function and differ in
//! initial value and output length. SHA-384, SHA-512, SHA-512/224, and
//! SHA-512/256 share the 64-bit one the same way.

use zeroize::Zeroizing;

use crate::Digest;
use crate::block::{BlockBuffer, write_big_endian};

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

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

    fn update(&mut self, data: &[u8]) {
        self.bits = self.bits.wrapping_add((data.len() as u64).wrapping_mul(8));
        let h = &mut self.h;
        self.buffer.update(data, |block| compress256(h, block));
    }

    /// Pads the message, writes the first `out.len()` bytes of the chaining
    /// value (at most 32), and starts over from `iv`.
    fn finish(&mut self, out: &mut [u8], iv: [u32; 8]) {
        let h = &mut self.h;
        self.buffer
            .finish(&self.bits.to_be_bytes(), |block| compress256(h, block));
        write_big_endian(&self.h[..], out, u32::to_be_bytes);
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

    fn update(&mut self, data: &[u8]) {
        self.bits = self.bits.wrapping_add((data.len() as u128) * 8);
        let h = &mut self.h;
        self.buffer.update(data, |block| compress512(h, block));
    }

    /// Pads the message, writes the first `out.len()` bytes of the chaining
    /// value (at most 64), and starts over from `iv`.
    fn finish(&mut self, out: &mut [u8], iv: [u64; 8]) {
        let h = &mut self.h;
        self.buffer
            .finish(&self.bits.to_be_bytes(), |block| compress512(h, block));
        write_big_endian(&self.h[..], out, u64::to_be_bytes);
        *self.h = iv;
        self.bits = 0;
    }
}

/// One SHA-256 block. The message schedule `w` is wiped when it goes out of
/// scope, so no word of the block stays behind on the stack.
fn compress256(h: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = Zeroizing::new([0u32; 64]);
    for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
        w[t] = s1
            .wrapping_add(w[t - 7])
            .wrapping_add(s0)
            .wrapping_add(w[t - 16]);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for (&k, &word) in K256.iter().zip(w.iter()) {
        let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = hh
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(k)
            .wrapping_add(word);
        let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = big_s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (word, value) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
        *word = word.wrapping_add(value);
    }
}

/// One SHA-512 block, with the message schedule wiped as in [`compress256`].
fn compress512(h: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = Zeroizing::new([0u64; 80]);
    for (word, bytes) in w.iter_mut().zip(block.as_chunks::<8>().0) {
        *word = u64::from_be_bytes(*bytes);
    }
    for t in 16..80 {
        let s0 = w[t - 15].rotate_right(1) ^ w[t - 15].rotate_right(8) ^ (w[t - 15] >> 7);
        let s1 = w[t - 2].rotate_right(19) ^ w[t - 2].rotate_right(61) ^ (w[t - 2] >> 6);
        w[t] = s1
            .wrapping_add(w[t - 7])
            .wrapping_add(s0)
            .wrapping_add(w[t - 16]);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for (&k, &word) in K512.iter().zip(w.iter()) {
        let big_s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ (!e & g);
        let t1 = hh
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(k)
            .wrapping_add(word);
        let big_s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = big_s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (word, value) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
        *word = word.wrapping_add(value);
    }
}

/// Defines a public SHA-2 hash over a shared state, with its initial value,
/// output length, and block length.
macro_rules! sha2 {
    ($(#[$doc:meta])* $name:ident, $state:ident, $iv:expr, $out:literal, $block:literal) => {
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
sha2!(
    /// SHA-256.
    Sha256,
    State256,
    SHA256_IV,
    32,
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
        Sha384, Sha512, Sha512_224, Sha512_256, State256, State512, compress256, compress512,
    };
    use crate::Digest;
    use crate::block::write_big_endian;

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

    fn reference_256(iv: [u32; 8], message: &[u8], out_len: usize) -> Vec<u8> {
        let mut h = iv;
        for block in padded(message, 64, 8).as_chunks::<64>().0 {
            compress256(&mut h, block);
        }
        let mut out = alloc::vec![0u8; out_len];
        write_big_endian(&h, &mut out, u32::to_be_bytes);
        out
    }

    fn reference_512(iv: [u64; 8], message: &[u8], out_len: usize) -> Vec<u8> {
        let mut h = iv;
        for block in padded(message, 128, 16).as_chunks::<128>().0 {
            compress512(&mut h, block);
        }
        let mut out = alloc::vec![0u8; out_len];
        write_big_endian(&h, &mut out, u64::to_be_bytes);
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
        check_padding::<Sha384>(|m| reference_512(SHA384_IV, m, 48));
        check_padding::<Sha512>(|m| reference_512(SHA512_IV, m, 64));
        check_padding::<Sha512_224>(|m| reference_512(SHA512_224_IV, m, 28));
        check_padding::<Sha512_256>(|m| reference_512(SHA512_256_IV, m, 32));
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
        compress256(&mut h, &block);
        let mut expected = [0u8; 32];
        write_big_endian(&h, &mut expected, u32::to_be_bytes);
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
        compress512(&mut h, &block);
        let mut expected = [0u8; 64];
        write_big_endian(&h, &mut expected, u64::to_be_bytes);
        let mut out = [0u8; 64];
        sha.finalize_into(&mut out);
        assert_eq!(out, expected);
    }
}
