//! ChaCha20 (RFC 8439 §2.3 and §2.4).
//!
//! The block function runs on several blocks at once, one block per lane of
//! `[u32; L]` rows, so the compiler can map the lanes onto vector registers.
//! Every operation is an addition, XOR, or rotation by a constant: nothing
//! branches on or indexes by the key or the data.

use zeroize::Zeroize;

use crate::Error;

/// The size of a ChaCha20 block in bytes.
const BLOCK_LEN: usize = 64;

/// Blocks per pass of the bulk path.
const LANES: usize = 4;

/// "expand 32-byte k", RFC 8439 §2.3.
const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// The key and nonce as little-endian words. Zeroized on drop.
#[derive(Clone)]
struct KeyNonce {
    key: [u32; 8],
    nonce: [u32; 3],
}

impl KeyNonce {
    fn new(key: &[u8; 32], nonce: &[u8; 12]) -> Self {
        Self {
            key: core::array::from_fn(|i| le_word(key, i)),
            nonce: core::array::from_fn(|i| le_word(nonce, i)),
        }
    }
}

impl Drop for KeyNonce {
    fn drop(&mut self) {
        self.key.zeroize();
        self.nonce.zeroize();
    }
}

fn le_word(bytes: &[u8], i: usize) -> u32 {
    let mut word = [0u8; 4];
    word.copy_from_slice(&bytes[4 * i..4 * i + 4]);
    u32::from_le_bytes(word)
}

/// One row of the state for `L` blocks: word `i` of each block.
type Row<const L: usize> = [u32; L];

fn add<const L: usize>(a: Row<L>, b: Row<L>) -> Row<L> {
    core::array::from_fn(|l| a[l].wrapping_add(b[l]))
}

fn xor_rotate<const L: usize>(a: Row<L>, b: Row<L>, bits: u32) -> Row<L> {
    core::array::from_fn(|l| (a[l] ^ b[l]).rotate_left(bits))
}

/// The quarter round of RFC 8439 §2.1 on rows `a`, `b`, `c`, and `d`.
#[inline(always)]
fn quarter_round<const L: usize>(x: &mut [Row<L>; 16], [a, b, c, d]: [usize; 4]) {
    x[a] = add(x[a], x[b]);
    x[d] = xor_rotate(x[d], x[a], 16);
    x[c] = add(x[c], x[d]);
    x[b] = xor_rotate(x[b], x[c], 12);
    x[a] = add(x[a], x[b]);
    x[d] = xor_rotate(x[d], x[a], 8);
    x[c] = add(x[c], x[d]);
    x[b] = xor_rotate(x[b], x[c], 7);
}

/// One double round (RFC 8439 §2.3): four quarter rounds on the columns,
/// then four on the diagonals. Written out rather than looped over a table,
/// so every row index is a constant and the state can stay in registers.
#[inline(always)]
fn double_round<const L: usize>(x: &mut [Row<L>; 16]) {
    quarter_round(x, [0, 4, 8, 12]);
    quarter_round(x, [1, 5, 9, 13]);
    quarter_round(x, [2, 6, 10, 14]);
    quarter_round(x, [3, 7, 11, 15]);
    quarter_round(x, [0, 5, 10, 15]);
    quarter_round(x, [1, 6, 11, 12]);
    quarter_round(x, [2, 7, 8, 13]);
    quarter_round(x, [3, 4, 9, 14]);
}

/// The ChaCha20 block function for blocks `counter`, `counter + 1`, ...,
/// `counter + L - 1` (each counter mod 2^32), written to `out`.
fn blocks<const L: usize>(input: &KeyNonce, counter: u32, out: &mut [[u8; BLOCK_LEN]; L]) {
    let mut initial = [[0u32; L]; 16];
    for (row, &word) in initial.iter_mut().zip(&CONSTANTS) {
        *row = [word; L];
    }
    for (row, &word) in initial[4..12].iter_mut().zip(&input.key) {
        *row = [word; L];
    }
    initial[12] = core::array::from_fn(|l| counter.wrapping_add(l as u32));
    for (row, &word) in initial[13..].iter_mut().zip(&input.nonce) {
        *row = [word; L];
    }

    let mut x = initial;
    for _ in 0..10 {
        double_round(&mut x);
    }

    for (i, (row, start)) in x.iter().zip(&initial).enumerate() {
        let sum = add(*row, *start);
        for (block, word) in out.iter_mut().zip(sum) {
            block[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
        }
    }
    x.zeroize();
    initial.zeroize();
}

/// The ChaCha20 block function of RFC 8439 §2.3: the 64-byte keystream block
/// for `key`, `counter`, and `nonce`.
///
/// ```
/// use oxi_ssl_symm::chacha20_block;
///
/// // RFC 8439 §2.3.2.
/// let key: [u8; 32] = core::array::from_fn(|i| i as u8);
/// let nonce = [0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0];
/// let block = chacha20_block(&key, 1, &nonce);
/// assert_eq!(block[..4], [0x10, 0xf1, 0xe7, 0xe4]);
/// ```
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; BLOCK_LEN] {
    let mut out = [[0u8; BLOCK_LEN]; 1];
    blocks(&KeyNonce::new(key, nonce), counter, &mut out);
    out[0]
}

fn xor_into(data: &mut [u8], keystream: &[u8]) {
    for (byte, key) in data.iter_mut().zip(keystream) {
        *byte ^= key;
    }
}

/// The ChaCha20 stream cipher of RFC 8439 §2.4, as a keystream that
/// encryption and decryption both XOR into the data.
///
/// The keystream starts at block `counter` of RFC 8439 and runs to block
/// 2^32 − 1; asking for more fails with [`Error::MessageTooLong`] instead of
/// wrapping the counter. Calls may split the data anywhere. The key and any
/// unused keystream are zeroized on drop.
///
/// ```
/// use oxi_ssl_symm::ChaCha20;
///
/// let mut data = *b"attack at dawn";
/// ChaCha20::new(&[1; 32], &[2; 12], 1).apply_keystream(&mut data)?;
/// ChaCha20::new(&[1; 32], &[2; 12], 1).apply_keystream(&mut data)?;
/// assert_eq!(&data, b"attack at dawn");
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
pub struct ChaCha20 {
    input: KeyNonce,
    /// The counter of the next block to generate; 2^32 when none is left.
    next_block: u64,
    /// Keystream already generated; its last `available` bytes are unused.
    buffer: [[u8; BLOCK_LEN]; LANES],
    available: usize,
}

impl ChaCha20 {
    /// A keystream for `key` and `nonce` that starts at block `counter`.
    pub fn new(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> Self {
        Self {
            input: KeyNonce::new(key, nonce),
            next_block: u64::from(counter),
            buffer: [[0; BLOCK_LEN]; LANES],
            available: 0,
        }
    }

    /// The number of keystream bytes left before the counter would wrap.
    pub fn remaining(&self) -> u64 {
        ((1 << 32) - self.next_block) * BLOCK_LEN as u64 + self.available as u64
    }

    /// XOR the next `data.len()` bytes of keystream into `data`.
    ///
    /// # Errors
    ///
    /// [`Error::MessageTooLong`] when fewer than `data.len()` bytes of
    /// keystream remain before block 2^32; then `data` and the position in
    /// the keystream are unchanged.
    pub fn apply_keystream(&mut self, mut data: &mut [u8]) -> Result<(), Error> {
        if data.len() as u64 > self.remaining() {
            return Err(Error::MessageTooLong);
        }
        loop {
            let used = self.available.min(data.len());
            let start = LANES * BLOCK_LEN - self.available;
            xor_into(&mut data[..used], &self.buffer.as_flattened()[start..]);
            self.available -= used;
            data = &mut data[used..];
            if data.is_empty() {
                return Ok(());
            }
            // `remaining` allowed `data`, and no generated keystream is left,
            // so a whole batch of data has a whole batch of blocks left.
            if data.len() >= LANES * BLOCK_LEN {
                let (batch, rest) = data.split_at_mut(LANES * BLOCK_LEN);
                let mut keystream = [[0u8; BLOCK_LEN]; LANES];
                blocks(&self.input, self.next_block as u32, &mut keystream);
                xor_into(batch, keystream.as_flattened());
                keystream.zeroize();
                self.next_block += LANES as u64;
                data = rest;
            } else {
                // `remaining` showed that at least one block is left.
                blocks(&self.input, self.next_block as u32, &mut self.buffer);
                let valid = ((1 << 32) - self.next_block).min(LANES as u64);
                self.next_block += valid;
                self.available = valid as usize * BLOCK_LEN;
                // Blocks past 2^32 − 1 hold a wrapped counter; move the valid
                // ones to the end so the buffer never serves the others.
                self.buffer.rotate_right(LANES - valid as usize);
            }
        }
    }
}

impl Drop for ChaCha20 {
    fn drop(&mut self) {
        self.buffer.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{BLOCK_LEN, ChaCha20, KeyNonce, blocks, chacha20_block};
    use crate::Error;
    use crate::testing::TestRng;

    #[test]
    fn multi_block_function_equals_the_one_block_function() {
        let mut rng = TestRng(3);
        let key: [u8; 32] = rng.bytes(32).try_into().unwrap();
        let nonce: [u8; 12] = rng.bytes(12).try_into().unwrap();
        let counter = u32::MAX - 1;
        let mut four = [[0u8; BLOCK_LEN]; 4];
        blocks(&KeyNonce::new(&key, &nonce), counter, &mut four);
        for (lane, block) in four.iter().enumerate() {
            let one = chacha20_block(&key, counter.wrapping_add(lane as u32), &nonce);
            assert_eq!(block, &one, "lane {lane}");
        }
    }

    /// Splitting the data at any point, in up to three calls, gives the same
    /// output as one call.
    #[test]
    fn keystream_does_not_depend_on_how_calls_split_the_data() {
        let mut rng = TestRng(4);
        let data = rng.bytes(700);
        let mut whole = data.clone();
        ChaCha20::new(&[9; 32], &[8; 12], 5)
            .apply_keystream(&mut whole)
            .unwrap();
        for first in [0, 1, 63, 64, 65, 255, 256, 257, 300] {
            for second in [0, 1, 64, 191, 256, 399] {
                let mut split = data.clone();
                let mut cipher = ChaCha20::new(&[9; 32], &[8; 12], 5);
                let (a, rest) = split.split_at_mut(first);
                let (b, c) = rest.split_at_mut(second);
                cipher.apply_keystream(a).unwrap();
                cipher.apply_keystream(b).unwrap();
                cipher.apply_keystream(c).unwrap();
                assert_eq!(split, whole, "split at {first} and {}", first + second);
            }
        }
    }

    #[test]
    fn keystream_ends_at_block_two_to_the_32_minus_one() {
        let mut cipher = ChaCha20::new(&[1; 32], &[2; 12], u32::MAX - 2);
        assert_eq!(cipher.remaining(), 3 * 64);
        let mut data = vec![0u8; 3 * 64 + 1];
        assert_eq!(
            cipher.apply_keystream(&mut data),
            Err(Error::MessageTooLong)
        );
        assert!(data.iter().all(|&b| b == 0), "data unchanged on error");
        cipher.apply_keystream(&mut data[..100]).unwrap();
        cipher.apply_keystream(&mut data[100..192]).unwrap();
        assert_eq!(cipher.remaining(), 0);
        assert_eq!(
            cipher.apply_keystream(&mut [0u8; 1]),
            Err(Error::MessageTooLong)
        );
        let last = chacha20_block(&[1; 32], u32::MAX, &[2; 12]);
        assert_eq!(data[128..192], last);
    }

    /// Four blocks left and 256 bytes asked for at once: the bulk path's
    /// whole batch, and the last keystream there is.
    #[test]
    fn the_last_four_blocks_come_in_one_batch() {
        let start = u32::MAX - 3;
        let mut cipher = ChaCha20::new(&[1; 32], &[2; 12], start);
        let mut too_long = vec![0u8; 4 * BLOCK_LEN + 1];
        assert_eq!(
            cipher.apply_keystream(&mut too_long),
            Err(Error::MessageTooLong)
        );
        assert!(too_long.iter().all(|&b| b == 0), "data unchanged on error");
        let mut data = vec![0u8; 4 * BLOCK_LEN];
        cipher.apply_keystream(&mut data).unwrap();
        for (i, block) in data.chunks(BLOCK_LEN).enumerate() {
            let expected = chacha20_block(&[1; 32], start + i as u32, &[2; 12]);
            assert_eq!(block, expected, "block {i}");
        }
        assert_eq!(cipher.remaining(), 0);
        assert_eq!(
            cipher.apply_keystream(&mut [0u8; 1]),
            Err(Error::MessageTooLong)
        );
    }

    #[test]
    fn a_counter_at_two_to_the_32_minus_one_allows_one_block() {
        let mut cipher = ChaCha20::new(&[1; 32], &[2; 12], u32::MAX);
        let mut data = [0u8; 64];
        cipher.apply_keystream(&mut data).unwrap();
        assert_eq!(data, chacha20_block(&[1; 32], u32::MAX, &[2; 12]));
        assert_eq!(
            cipher.apply_keystream(&mut [0u8; 1]),
            Err(Error::MessageTooLong)
        );
    }
}
