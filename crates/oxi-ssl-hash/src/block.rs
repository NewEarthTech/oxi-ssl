//! Message blocking and padding shared by SHA-1 and SHA-2 (FIPS 180-4
//! sections 5.1 and 5.2).

use zeroize::Zeroize;

/// Collects input into `B`-byte blocks for a compression function.
///
/// `filled` bytes of `block` hold input that has not been compressed yet, and
/// `filled < B` holds between calls.
#[derive(Clone)]
pub(crate) struct BlockBuffer<const B: usize> {
    block: [u8; B],
    filled: usize,
}

impl<const B: usize> BlockBuffer<B> {
    pub(crate) const fn new() -> Self {
        Self {
            block: [0; B],
            filled: 0,
        }
    }

    /// Feeds `data`, calling `compress` on each block as it completes.
    pub(crate) fn update(&mut self, mut data: &[u8], mut compress: impl FnMut(&[u8; B])) {
        if self.filled > 0 {
            let take = data.len().min(B - self.filled);
            self.block[self.filled..self.filled + take].copy_from_slice(&data[..take]);
            self.filled += take;
            data = &data[take..];
            if self.filled < B {
                return;
            }
            compress(&self.block);
            self.filled = 0;
        }
        let (blocks, rest) = data.as_chunks::<B>();
        for block in blocks {
            compress(block);
        }
        self.block[..rest.len()].copy_from_slice(rest);
        self.filled = rest.len();
    }

    /// Appends the padding: a one bit, zero bits, then `length`, the
    /// big-endian message length in bits that ends the last block.
    pub(crate) fn finish(&mut self, length: &[u8], mut compress: impl FnMut(&[u8; B])) {
        self.block[self.filled] = 0x80;
        self.block[self.filled + 1..].fill(0);
        let length_at = B - length.len();
        if self.filled >= length_at {
            compress(&self.block);
            self.block.fill(0);
        }
        self.block[length_at..].copy_from_slice(length);
        compress(&self.block);
        self.filled = 0;
    }
}

impl<const B: usize> Drop for BlockBuffer<B> {
    fn drop(&mut self) {
        self.block.zeroize();
        self.filled.zeroize();
    }
}

/// The first `N` bytes of `words` written big-endian, the digest of SHA-1 and
/// SHA-2 and the truncation SHA-224, SHA-384, SHA-512/224, and SHA-512/256
/// take of it.
pub(crate) fn big_endian_prefix<const N: usize, W: Copy, const S: usize>(
    words: &[W],
    to_bytes: impl Fn(W) -> [u8; S],
) -> [u8; N] {
    let mut out = [0u8; N];
    for (chunk, &word) in out.chunks_mut(S).zip(words) {
        chunk.copy_from_slice(&to_bytes(word)[..chunk.len()]);
    }
    out
}
