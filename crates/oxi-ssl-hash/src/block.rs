//! Message blocking and padding shared by SHA-1 and SHA-2 (FIPS 180-4
//! sections 5.1 and 5.2), and by MD5 and RIPEMD-160, which pad the same way
//! but end with the length little-endian (RFC 1321 section 3.2).

use zeroize::{Zeroize, Zeroizing};

use crate::counter::public_counter;

/// Collects input into `B`-byte blocks for a compression function.
///
/// `filled` bytes of `block` hold input that has not been compressed yet, and
/// `filled < B` holds between calls. Every byte from `filled` on is zero: a
/// block is wiped as soon as it is compressed, so the buffer never keeps
/// input it no longer needs, and the padding relies on those zeros.
pub(crate) struct BlockBuffer<const B: usize> {
    block: Zeroizing<[u8; B]>,
    filled: usize,
}

impl<const B: usize> Clone for BlockBuffer<B> {
    fn clone(&self) -> Self {
        Self {
            block: self.block.clone(),
            filled: self.filled,
        }
    }

    /// Copies `source` into this buffer's own storage, with no temporary.
    fn clone_from(&mut self, source: &Self) {
        *self.block = *source.block;
        self.filled = source.filled;
    }
}

impl<const B: usize> BlockBuffer<B> {
    pub(crate) fn new() -> Self {
        Self {
            block: Zeroizing::new([0; B]),
            filled: 0,
        }
    }

    /// Feeds `data`, calling `compress` on the blocks as they complete: the
    /// block this buffer completes on its own, then every whole block of
    /// `data` in one call.
    pub(crate) fn update(&mut self, mut data: &[u8], mut compress: impl FnMut(&[[u8; B]])) {
        let filled = public_counter(&self.filled);
        if filled > 0 {
            let take = data.len().min(B - filled);
            self.block[filled..filled + take].copy_from_slice(&data[..take]);
            data = &data[take..];
            if filled + take < B {
                self.filled = filled + take;
                return;
            }
            self.compress_and_wipe(&mut compress);
        }
        let (blocks, rest) = data.as_chunks::<B>();
        if !blocks.is_empty() {
            compress(blocks);
        }
        self.block[..rest.len()].copy_from_slice(rest);
        self.filled = rest.len();
    }

    /// Appends the padding: a one bit, zero bits, then `length`, the
    /// message length in bits that ends the last block, big-endian for SHA-1
    /// and SHA-2 and little-endian for MD5 and RIPEMD-160. The buffer is
    /// empty afterwards.
    pub(crate) fn finish(&mut self, length: &[u8], mut compress: impl FnMut(&[[u8; B]])) {
        let filled = public_counter(&self.filled);
        self.block[filled] = 0x80;
        let length_at = B - length.len();
        if filled >= length_at {
            self.compress_and_wipe(&mut compress);
        }
        self.block[length_at..].copy_from_slice(length);
        self.compress_and_wipe(&mut compress);
    }

    fn compress_and_wipe(&mut self, compress: &mut impl FnMut(&[[u8; B]])) {
        compress(core::slice::from_ref(&*self.block));
        self.block.as_mut_slice().zeroize();
        self.filled = 0;
    }
}

/// Writes `words` into `out`, each as `to_bytes` orders its bytes, and stops
/// where `out` ends: the digest of SHA-1, SHA-2, MD5, and RIPEMD-160, and the
/// truncation SHA-224, SHA-384, and the SHA-512/t and SHA-256/192 variants
/// take of it.
pub(crate) fn write_words<W: Copy, const S: usize>(
    words: &[W],
    out: &mut [u8],
    to_bytes: impl Fn(W) -> [u8; S],
) {
    for (chunk, &word) in out.chunks_mut(S).zip(words) {
        chunk.copy_from_slice(&to_bytes(word)[..chunk.len()]);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::BlockBuffer;

    /// Feeds `parts` and returns the blocks compressed and the buffer left.
    fn feed(buffer: &mut BlockBuffer<8>, parts: &[&[u8]]) -> Vec<[u8; 8]> {
        let mut compressed = Vec::new();
        for part in parts {
            buffer.update(part, |blocks| compressed.extend_from_slice(blocks));
        }
        compressed
    }

    #[test]
    fn the_buffer_keeps_only_input_not_yet_compressed() {
        let mut buffer = BlockBuffer::<8>::new();
        let compressed = feed(&mut buffer, &[&[1, 2, 3], &[4, 5, 6, 7, 8, 9, 10]]);
        assert_eq!(compressed, [[1, 2, 3, 4, 5, 6, 7, 8]]);
        assert_eq!(
            (*buffer.block, buffer.filled),
            ([9, 10, 0, 0, 0, 0, 0, 0], 2)
        );
        let compressed = feed(&mut buffer, &[&[11, 12, 13, 14, 15, 16]]);
        assert_eq!(compressed, [[9, 10, 11, 12, 13, 14, 15, 16]]);
        assert_eq!((*buffer.block, buffer.filled), ([0; 8], 0));
        let compressed = feed(&mut buffer, &[&[1; 16]]);
        assert_eq!(compressed, [[1; 8], [1; 8]]);
        assert_eq!((*buffer.block, buffer.filled), ([0; 8], 0));
    }

    #[test]
    fn the_whole_blocks_of_an_update_arrive_in_one_call() {
        let mut buffer = BlockBuffer::<8>::new();
        let mut calls = Vec::new();
        buffer.update(&[1, 2, 3], |blocks| calls.push(blocks.len()));
        buffer.update(&[4; 5 + 3 * 8 + 2], |blocks| calls.push(blocks.len()));
        buffer.update(&[5; 6], |blocks| calls.push(blocks.len()));
        assert_eq!(calls, [1, 3, 1]);
    }

    #[test]
    fn finishing_leaves_the_buffer_empty() {
        for filled in 0..8 {
            let mut buffer = BlockBuffer::<8>::new();
            feed(&mut buffer, &[&[0xaa; 8][..filled]]);
            let mut compressed = Vec::new();
            buffer.finish(&[0xee, 0xff], |blocks| compressed.extend_from_slice(blocks));
            let mut last = [0u8; 8];
            last[6..].copy_from_slice(&[0xee, 0xff]);
            if filled < 6 {
                last[..filled].fill(0xaa);
                last[filled] = 0x80;
                assert_eq!(compressed, [last], "{filled} bytes");
            } else {
                let mut first = [0u8; 8];
                first[..filled].fill(0xaa);
                first[filled] = 0x80;
                assert_eq!(compressed, [first, last], "{filled} bytes");
            }
            assert_eq!((*buffer.block, buffer.filled), ([0; 8], 0));
        }
    }
}
