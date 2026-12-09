//! CTR mode (NIST SP 800-38A §6.5) with the full 128-bit counter.

use alloc::boxed::Box;

use zeroize::Zeroize;

use crate::{BLOCK_SIZE, BlockCipher};

/// Counter blocks encrypted per call to the block cipher.
const BATCH: usize = 16;

/// CTR mode as `openssl enc -aes-128-ctr` runs it: the IV is the first
/// counter block, and each next block adds one to it as a 128-bit big-endian
/// integer, wrapping from 2^128 − 1 to 0.
///
/// Encryption and decryption both XOR the keystream into the data. Calls may
/// split the data anywhere. The keystream generated ahead lives in one heap
/// allocation, so moving the value leaves none of it behind, and it is
/// zeroized on drop.
///
/// ```
/// use oxi_ssl_symm::{Aes, Ctr};
///
/// let mut data = *b"attack at dawn";
/// Ctr::new(Aes::new(&[1; 24])?, &[0; 16]).apply_keystream(&mut data);
/// Ctr::new(Aes::new(&[1; 24])?, &[0; 16]).apply_keystream(&mut data);
/// assert_eq!(&data, b"attack at dawn");
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
pub struct Ctr<C> {
    cipher: C,
    /// The next counter block, as an integer.
    counter: u128,
    /// Keystream already generated; its last `available` bytes are unused.
    keystream: Box<[[u8; BLOCK_SIZE]; BATCH]>,
    available: usize,
}

impl<C: BlockCipher> Ctr<C> {
    /// Start the keystream at the counter block `iv`.
    pub fn new(cipher: C, iv: &[u8; BLOCK_SIZE]) -> Self {
        Self {
            cipher,
            counter: u128::from_be_bytes(*iv),
            keystream: Box::new([[0; BLOCK_SIZE]; BATCH]),
            available: 0,
        }
    }

    /// XOR the next `data.len()` bytes of keystream into `data`.
    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        let Self {
            cipher,
            counter,
            keystream,
            available,
        } = self;
        (*counter, *available) = ctr_apply(cipher, *counter, keystream, *available, data);
    }
}

/// XOR the keystream into `data` from the state of a [`Ctr`]: the next
/// `counter`, and the last `available` bytes of `keystream` not used yet.
/// Returns the new counter and count. Out of line and non-generic, so it is
/// in the library's code whatever cipher a caller picks; the counter and
/// the count go by value, so the constant-time scan of a caller holds them
/// public apart from the cipher beside them.
#[inline(never)]
fn ctr_apply(
    cipher: &dyn BlockCipher,
    mut counter: u128,
    keystream: &mut [[u8; BLOCK_SIZE]; BATCH],
    mut available: usize,
    data: &mut [u8],
) -> (u128, usize) {
    let mut done = 0;
    loop {
        let used = available.min(data.len() - done);
        let start = BATCH * BLOCK_SIZE - available;
        let stream = &keystream.as_flattened()[start..start + used];
        for (byte, key) in data[done..done + used].iter_mut().zip(stream) {
            *byte ^= key;
        }
        available -= used;
        done += used;
        if done == data.len() {
            return (counter, available);
        }
        // Generate only the blocks this call needs, at the end of the
        // buffer, so `available` counts back from the end.
        let count = (data.len() - done).div_ceil(BLOCK_SIZE).min(BATCH);
        let blocks = &mut keystream[BATCH - count..];
        for block in blocks.iter_mut() {
            *block = counter.to_be_bytes();
            counter = counter.wrapping_add(1);
        }
        cipher.encrypt_blocks(blocks);
        available = count * BLOCK_SIZE;
    }
}

impl<C> Drop for Ctr<C> {
    fn drop(&mut self) {
        self.keystream.zeroize();
    }
}

/// XOR into `data` the keystream of the counter blocks `counter`,
/// `next(counter)`, `next(next(counter))`, and so on, for the modes that run
/// CTR inside one call: CCM, SIV, and GCM-SIV. The counter blocks and the
/// keystream stay on the stack of the caller's stack wipe and are zeroized.
pub(crate) fn xor_counter_keystream(
    cipher: &dyn BlockCipher,
    counter: &[u8; BLOCK_SIZE],
    data: &mut [u8],
    next: impl Fn(&mut [u8; BLOCK_SIZE]),
) {
    let mut blocks = [[0u8; BLOCK_SIZE]; BATCH];
    let mut block = *counter;
    for chunk in data.chunks_mut(BATCH * BLOCK_SIZE) {
        let count = chunk.len().div_ceil(BLOCK_SIZE);
        for slot in &mut blocks[..count] {
            *slot = block;
            next(&mut block);
        }
        cipher.encrypt_blocks(&mut blocks[..count]);
        for (byte, key) in chunk.iter_mut().zip(blocks.as_flattened()) {
            *byte ^= key;
        }
    }
    blocks.zeroize();
    block.zeroize();
}

/// The next counter block of CTR mode: add one to the whole block as a
/// big-endian integer, as SIV (RFC 5297) and CCM (SP 800-38C) count.
pub(crate) fn increment_be(block: &mut [u8; BLOCK_SIZE]) {
    *block = u128::from_be_bytes(*block).wrapping_add(1).to_be_bytes();
}

#[cfg(test)]
mod tests {
    use super::Ctr;
    use crate::testing::TestRng;
    use crate::{Aes128, BLOCK_SIZE};

    #[test]
    fn keystream_is_the_encrypted_counter_sequence() {
        let cipher = Aes128::new(&[3; 16]);
        let iv = [0x77; 16];
        let mut data = [0u8; 5 * BLOCK_SIZE];
        Ctr::new(&cipher, &iv).apply_keystream(&mut data);
        let start = u128::from_be_bytes(iv);
        for (i, chunk) in data.chunks(BLOCK_SIZE).enumerate() {
            let mut block = (start + i as u128).to_be_bytes();
            cipher.encrypt_block(&mut block);
            assert_eq!(chunk, block, "block {i}");
        }
    }

    #[test]
    fn counter_wraps_from_all_ones_to_zero() {
        let cipher = Aes128::new(&[3; 16]);
        let mut data = [0u8; 2 * BLOCK_SIZE];
        Ctr::new(&cipher, &[0xff; 16]).apply_keystream(&mut data);
        let mut zero = [0u8; 16];
        cipher.encrypt_block(&mut zero);
        assert_eq!(data[BLOCK_SIZE..], zero);
    }

    #[test]
    fn keystream_does_not_depend_on_how_calls_split_the_data() {
        let mut rng = TestRng(12);
        let cipher = Aes128::new(&[8; 16]);
        let data = rng.bytes(600);
        let mut whole = data.clone();
        Ctr::new(&cipher, &[1; 16]).apply_keystream(&mut whole);
        for first in [0, 1, 15, 16, 17, 255, 256, 257] {
            for second in [0, 1, 16, 100, 256, 300] {
                let mut split = data.clone();
                let mut ctr = Ctr::new(&cipher, &[1; 16]);
                let (a, rest) = split.split_at_mut(first);
                let (b, c) = rest.split_at_mut(second);
                ctr.apply_keystream(a);
                ctr.apply_keystream(b);
                ctr.apply_keystream(c);
                assert_eq!(split, whole, "split at {first} and {}", first + second);
            }
        }
    }

    /// The keystream generated ahead stays behind a pointer, so moving a
    /// `Ctr` copies the counter and no keystream.
    #[test]
    fn moving_a_ctr_copies_no_keystream() {
        assert!(size_of::<Ctr<Aes128>>() < 3 * BLOCK_SIZE + 2 * size_of::<usize>());
    }
}
