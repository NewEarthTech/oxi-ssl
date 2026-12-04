//! SHA-1 (FIPS 180-4 sections 4.1.1, 5.3.1, and 6.1).

use zeroize::Zeroize;

use crate::Digest;
use crate::block::{BlockBuffer, big_endian_prefix};

const IV: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];

/// SHA-1. Use it only where a protocol requires it: it is not collision
/// resistant.
#[derive(Clone)]
pub struct Sha1 {
    h: [u32; 5],
    buffer: BlockBuffer<64>,
    bits: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self {
            h: IV,
            buffer: BlockBuffer::new(),
            bits: 0,
        }
    }
}

impl Digest for Sha1 {
    const OUTPUT_LEN: usize = 20;
    const BLOCK_LEN: usize = 64;
    type Output = [u8; 20];

    fn update(&mut self, data: &[u8]) {
        // The standard caps messages below 2^64 bits; longer input wraps.
        self.bits = self.bits.wrapping_add((data.len() as u64).wrapping_mul(8));
        let h = &mut self.h;
        self.buffer.update(data, |block| compress(h, block));
    }

    fn finalize(mut self) -> [u8; 20] {
        let h = &mut self.h;
        self.buffer
            .finish(&self.bits.to_be_bytes(), |block| compress(h, block));
        big_endian_prefix(&self.h, u32::to_be_bytes)
    }
}

impl Drop for Sha1 {
    fn drop(&mut self) {
        self.h.zeroize();
        self.bits.zeroize();
    }
}

fn compress(h: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    for t in 16..80 {
        w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *h;
    for (t, &word) in w.iter().enumerate() {
        let (f, k) = match t {
            0..=19 => ((b & c) ^ (!b & d), 0x5a827999),
            20..=39 => (b ^ c ^ d, 0x6ed9eba1),
            40..=59 => ((b & c) ^ (b & d) ^ (c & d), 0x8f1bbcdc),
            _ => (b ^ c ^ d, 0xca62c1d6),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(word);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }
    for (word, value) in h.iter_mut().zip([a, b, c, d, e]) {
        *word = word.wrapping_add(value);
    }
}
