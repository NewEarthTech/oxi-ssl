//! SHA-1 (FIPS 180-4 sections 4.1.1, 5.3.1, and 6.1).

use zeroize::Zeroizing;

use crate::Digest;
use crate::block::{BlockBuffer, write_words};

const IV: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];

/// SHA-1. Use it only where a protocol requires it: it is not collision
/// resistant.
pub struct Sha1 {
    h: Zeroizing<[u32; 5]>,
    buffer: BlockBuffer<64>,
    bits: u64,
}

impl Clone for Sha1 {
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

impl Default for Sha1 {
    fn default() -> Self {
        Self {
            h: Zeroizing::new(IV),
            buffer: BlockBuffer::new(),
            bits: 0,
        }
    }
}

impl Digest for Sha1 {
    const OUTPUT_LEN: usize = 20;
    const BLOCK_LEN: usize = 64;
    type Output = [u8; 20];
    const ZEROED_OUTPUT: [u8; 20] = [0; 20];

    fn update(&mut self, data: &[u8]) {
        self.bits = self.bits.wrapping_add((data.len() as u64).wrapping_mul(8));
        let h = &mut self.h;
        self.buffer.update(data, |block| compress(h, block));
    }

    fn finalize_into(&mut self, out: &mut [u8; 20]) {
        let h = &mut self.h;
        self.buffer
            .finish(&self.bits.to_be_bytes(), |block| compress(h, block));
        write_words(&self.h[..], out, u32::to_be_bytes);
        *self.h = IV;
        self.bits = 0;
    }
}

/// The message schedule `w` is wiped when it goes out of scope, so no word
/// of the block stays behind on the stack. Out of line, so the constant-time
/// scan (scripts/ct-scans/hash-cores.scan) roots it.
#[inline(never)]
fn compress(h: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = Zeroizing::new([0u32; 80]);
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

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{IV, Sha1, compress};
    use crate::Digest;
    use crate::block::write_words;

    /// SHA-1 of `message` with the padding of FIPS 180-4 section 5.1.1
    /// written out whole.
    fn reference(message: &[u8]) -> [u8; 20] {
        let bits = message.len() as u64 * 8;
        let mut padded = message.to_vec();
        padded.push(0x80);
        while !(padded.len() + 8).is_multiple_of(64) {
            padded.push(0);
        }
        padded.extend_from_slice(&bits.to_be_bytes());
        let mut h = IV;
        for block in padded.as_chunks::<64>().0 {
            compress(&mut h, block);
        }
        let mut out = [0u8; 20];
        write_words(&h, &mut out, u32::to_be_bytes);
        out
    }

    #[test]
    fn every_length_up_to_three_blocks_is_padded_as_fips_180_4_writes_it() {
        let message: Vec<u8> = (0..3 * 64 + 1).map(|i| (i * 89 + 7) as u8).collect();
        let mut sha = Sha1::default();
        let mut out = [0u8; 20];
        for len in 0..=message.len() {
            sha.update(&message[..len]);
            sha.finalize_into(&mut out);
            assert_eq!(out, reference(&message[..len]), "{len} bytes");
        }
    }

    #[test]
    fn length_counter_carries_past_two_to_the_thirty_two_bits() {
        let mut sha = Sha1 {
            bits: u64::from(u32::MAX) - 7,
            ..Sha1::default()
        };
        sha.update(&[0u8; 64]);
        assert_eq!(sha.bits, (1 << 32) + 504);
    }

    #[test]
    fn encodes_a_length_of_two_to_the_thirty_two_bits_and_more() {
        for bits in [1 << 32, u64::MAX - 7] {
            let mut sha = Sha1 {
                bits,
                ..Sha1::default()
            };
            let mut out = [0u8; 20];
            sha.finalize_into(&mut out);
            // An empty block carries only the padding and the length.
            let mut block = [0u8; 64];
            block[0] = 0x80;
            block[56..].copy_from_slice(&bits.to_be_bytes());
            let mut h = IV;
            compress(&mut h, &block);
            let mut expected = [0u8; 20];
            write_words(&h, &mut expected, u32::to_be_bytes);
            assert_eq!(out, expected, "{bits} bits");
        }
    }
}
