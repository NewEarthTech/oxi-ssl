//! ChaCha20 (RFC 8439 §2.3 and §2.4).
//!
//! The block function runs on several blocks at once: a loop over the
//! blocks whose body computes one block in scalar code, with all twenty
//! rounds written out, which LLVM's loop vectorizer turns into vector code
//! that holds one word of every block in a register. Every operation is an
//! addition, XOR, or rotation by a constant: nothing branches on or indexes
//! by the key or the data.

use alloc::boxed::Box;

use zeroize::Zeroize;

use crate::Error;
use crate::stack::wiping_stack;

/// The size of a ChaCha20 block in bytes.
const BLOCK_LEN: usize = 64;

/// Blocks per pass of the bulk path: one per 32-bit lane of the widest
/// vector registers the build targets, eight with AVX2 and four otherwise
/// (SSE2 and NEON).
const LANES: usize = if cfg!(target_feature = "avx2") { 8 } else { 4 };

/// The counter of the first block past the end of the keystream.
const END: u64 = 1 << 32;

/// "expand 32-byte k", RFC 8439 §2.3.
const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// The stack a ChaCha20 operation may use, in 64-bit words: at least one and a
/// half times the 976 bytes an operation writes below its wipe in the deepest
/// of the three x86-64 builds the depth test measures
/// (`docs/research/residue.md`, "Stack depth"). The x86-64-v3 build is the
/// deepest.
const STACK_WORDS: usize = 200;

/// The key and nonce as little-endian words. Zeroized on drop.
pub(crate) struct KeyNonce {
    key: [u32; 8],
    nonce: [u32; 3],
}

impl KeyNonce {
    fn new(key: &[u8; 32], nonce: &[u8; 12]) -> Self {
        let mut input = Self::zeroed();
        input.set(key, nonce);
        input
    }

    /// All zeros, to [`set`](Self::set) in place.
    pub(crate) fn zeroed() -> Self {
        Self {
            key: [0; 8],
            nonce: [0; 3],
        }
    }

    /// Load `key` and `nonce` in place.
    pub(crate) fn set(&mut self, key: &[u8; 32], nonce: &[u8; 12]) {
        for (word, bytes) in self.key.iter_mut().zip(key.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        for (word, bytes) in self.nonce.iter_mut().zip(nonce.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
    }
}

impl Drop for KeyNonce {
    fn drop(&mut self) {
        self.key.zeroize();
        self.nonce.zeroize();
    }
}

/// The quarter round of RFC 8439 §2.1 on words `a`, `b`, `c`, and `d`.
#[inline(always)]
fn quarter_round(x: &mut [u32; 16], [a, b, c, d]: [usize; 4]) {
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(7);
}

/// One double round (RFC 8439 §2.3): four quarter rounds on the columns,
/// then four on the diagonals. Every word index is a constant, so the state
/// stays in registers.
#[inline(always)]
fn double_round(x: &mut [u32; 16]) {
    quarter_round(x, [0, 4, 8, 12]);
    quarter_round(x, [1, 5, 9, 13]);
    quarter_round(x, [2, 6, 10, 14]);
    quarter_round(x, [3, 7, 11, 15]);
    quarter_round(x, [0, 5, 10, 15]);
    quarter_round(x, [1, 6, 11, 12]);
    quarter_round(x, [2, 7, 8, 13]);
    quarter_round(x, [3, 4, 9, 14]);
}

/// The twenty rounds, as ten double rounds written out. A loop here would be
/// the innermost loop of [`blocks`], and the vectorizer widens only
/// innermost loops.
#[inline(always)]
fn rounds(x: &mut [u32; 16]) {
    double_round(x);
    double_round(x);
    double_round(x);
    double_round(x);
    double_round(x);
    double_round(x);
    double_round(x);
    double_round(x);
    double_round(x);
    double_round(x);
}

/// The ChaCha20 block function for blocks `counter`, `counter + 1`, ...,
/// `counter + L - 1` (each counter mod 2^32), written to `out`.
///
/// Each turn of the loop computes one block. The blocks are independent, so
/// LLVM vectorizes the loop across them: one vector register holds the same
/// word of four or eight blocks, and the key and nonce words, the same in
/// every block, are broadcast. The SLP vectorizer, which would have to find
/// vectors in straight-line code, gives up on the twenty rounds' long chain
/// of dependent operations, so the code is shaped for the loop vectorizer.
///
/// The state lives in registers and in the spills the compiler makes, which
/// the stack wipe around every caller clears.
fn blocks<const L: usize>(input: &KeyNonce, counter: u32, out: &mut [[u8; BLOCK_LEN]; L]) {
    for (lane, block) in out.iter_mut().enumerate() {
        let mut initial = [0u32; 16];
        initial[..4].copy_from_slice(&CONSTANTS);
        initial[4..12].copy_from_slice(&input.key);
        initial[12] = counter.wrapping_add(lane as u32);
        initial[13..].copy_from_slice(&input.nonce);
        let mut x = initial;
        rounds(&mut x);
        for ((bytes, word), start) in block
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(&x)
            .zip(&initial)
        {
            *bytes = word.wrapping_add(*start).to_le_bytes();
        }
        // An unoptimized build keeps both arrays in stack slots deeper than
        // the stack wipe reaches, so it clears them here. An optimized build
        // keeps them in registers and the wipe's region, and must not take
        // their address, which would stop the vectorizer.
        if cfg!(debug_assertions) {
            x.zeroize();
            initial.zeroize();
        }
    }
}

/// The ChaCha20 block function of RFC 8439 §2.3: the 64-byte keystream block
/// for `key`, `counter`, and `nonce`, written to `out`.
///
/// ```
/// use oxi_ssl_symm::chacha20_block;
///
/// // RFC 8439 §2.3.2.
/// let key: [u8; 32] = core::array::from_fn(|i| i as u8);
/// let nonce = [0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0];
/// let mut block = [0u8; 64];
/// chacha20_block(&key, 1, &nonce, &mut block);
/// assert_eq!(block[..4], [0x10, 0xf1, 0xe7, 0xe4]);
/// ```
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12], out: &mut [u8; BLOCK_LEN]) {
    wiping_stack::<STACK_WORDS, _>(|| {
        blocks(
            &KeyNonce::new(key, nonce),
            counter,
            core::array::from_mut(out),
        );
    });
}

/// XOR the ChaCha20 keystream of RFC 8439 §2.4 for `key` and `nonce`, from
/// block `counter` on, into `data`, in one call: what
/// [`ChaCha20::new`] and [`ChaCha20::apply_keystream`] do for data that is
/// not split, with no state kept. The key, the nonce, the counter and the
/// data go to a body that runs under the stack wipe by value, so the
/// constant-time scan of a caller holds the counter and the data's length
/// public beside the key.
///
/// ```
/// use oxi_ssl_symm::{ChaCha20, chacha20_xor};
///
/// let mut data = *b"attack at dawn";
/// chacha20_xor(&[1; 32], &[2; 12], 1, &mut data)?;
/// ChaCha20::new(&[1; 32], &[2; 12], 1).apply_keystream(&mut data)?;
/// assert_eq!(&data, b"attack at dawn");
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::MessageTooLong`] when `data` runs past block 2^32 − 1; then
/// `data` is unchanged.
pub fn chacha20_xor(
    key: &[u8; 32],
    nonce: &[u8; 12],
    counter: u32,
    data: &mut [u8],
) -> Result<(), Error> {
    if data.len() as u64 > (END - u64::from(counter)) * BLOCK_LEN as u64 {
        return Err(Error::MessageTooLong);
    }
    wiping_stack::<STACK_WORDS, _>(move || xor_keystream_once(key, nonce, counter, data));
    Ok(())
}

/// The body of [`chacha20_xor`], once the length is checked. Out of line, so
/// the constant-time scan (symm-cores.scan) roots it.
#[inline(never)]
fn xor_keystream_once(key: &[u8; 32], nonce: &[u8; 12], counter: u32, data: &mut [u8]) {
    xor_keystream_at(&KeyNonce::new(key, nonce), counter, data);
}

fn xor_into(data: &mut [u8], keystream: &[u8]) {
    for (byte, key) in data.iter_mut().zip(keystream) {
        *byte ^= key;
    }
}

/// The bytes of keystream one pass of the bulk path makes.
const BATCH_LEN: usize = LANES * BLOCK_LEN;

/// XOR the keystream from block `counter` on into `batches`, a whole number
/// of batches, with `keystream` as the space for each batch's keystream.
/// Returns the counter of the block after the last one used.
fn xor_batches(
    input: &KeyNonce,
    mut counter: u32,
    batches: &mut [[u8; BATCH_LEN]],
    keystream: &mut [[u8; BLOCK_LEN]; LANES],
) -> u32 {
    for batch in batches {
        blocks(input, counter, keystream);
        xor_into(batch, keystream.as_flattened());
        counter = counter.wrapping_add(LANES as u32);
    }
    counter
}

/// XOR the keystream from block `counter` on into `data`, for a caller that
/// asks for the keystream once, such as an AEAD, and runs under its own
/// stack wipe. The caller keeps `data` within the blocks left before block
/// 2^32. A last block alone is computed by itself; a longer remainder takes
/// one more batch, whose blocks past the end of `data` are never used.
pub(crate) fn xor_keystream_at(input: &KeyNonce, counter: u32, data: &mut [u8]) {
    let mut keystream = [[0u8; BLOCK_LEN]; LANES];
    let (batches, tail) = data.as_chunks_mut::<BATCH_LEN>();
    let counter = xor_batches(input, counter, batches, &mut keystream);
    let used = if batches.is_empty() && tail.len() <= BLOCK_LEN {
        1
    } else {
        LANES
    };
    if tail.len() > BLOCK_LEN {
        blocks(input, counter, &mut keystream);
    } else if !tail.is_empty() {
        blocks(input, counter, core::array::from_mut(&mut keystream[0]));
    }
    xor_into(tail, keystream.as_flattened());
    keystream[..used].as_flattened_mut().zeroize();
}

/// The key, the nonce, and the keystream generated ahead, in the one heap
/// allocation a [`ChaCha20`] owns. Zeroized on drop.
struct Secrets {
    input: KeyNonce,
    /// Keystream already generated; its last `available` bytes are unused.
    buffer: [[u8; BLOCK_LEN]; LANES],
}

impl Drop for Secrets {
    fn drop(&mut self) {
        self.buffer.zeroize();
    }
}

/// The ChaCha20 stream cipher of RFC 8439 §2.4, as a keystream that
/// encryption and decryption both XOR into the data.
///
/// The keystream starts at block `counter` of RFC 8439 and runs to block
/// 2^32 − 1; asking for more fails with [`Error::MessageTooLong`] instead of
/// wrapping the counter. Calls may split the data anywhere. The key and the
/// keystream generated ahead live in one heap allocation, so moving the
/// value copies a pointer, and they are zeroized on drop.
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
    secrets: Box<Secrets>,
    /// The counter of the next block to generate; 2^32 when none is left.
    next_block: u64,
    /// How many bytes at the end of the buffer are unused keystream.
    available: usize,
}

impl ChaCha20 {
    /// A keystream for `key` and `nonce` that starts at block `counter`.
    pub fn new(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> Self {
        let mut secrets = Box::new(Secrets {
            input: KeyNonce::zeroed(),
            buffer: [[0; BLOCK_LEN]; LANES],
        });
        secrets.input.set(key, nonce);
        Self {
            secrets,
            next_block: u64::from(counter),
            available: 0,
        }
    }

    /// The number of keystream bytes left before the counter would wrap.
    pub fn remaining(&self) -> u64 {
        (END - self.next_block) * BLOCK_LEN as u64 + self.available as u64
    }

    /// XOR the next `data.len()` bytes of keystream into `data`.
    ///
    /// # Errors
    ///
    /// [`Error::MessageTooLong`] when fewer than `data.len()` bytes of
    /// keystream remain before block 2^32; then `data` and the position in
    /// the keystream are unchanged.
    pub fn apply_keystream(&mut self, data: &mut [u8]) -> Result<(), Error> {
        wiping_stack::<STACK_WORDS, _>(|| self.xor_keystream(data))
    }

    /// [`ChaCha20::apply_keystream`] without the stack wipe, for
    /// ChaCha20-Poly1305's sealer too. Kept out of line: it is a root of the
    /// constant-time scan (symm-cores.scan).
    #[inline(never)]
    pub(crate) fn xor_keystream(&mut self, mut data: &mut [u8]) -> Result<(), Error> {
        if data.len() as u64 > self.remaining() {
            return Err(Error::MessageTooLong);
        }
        let Secrets { input, buffer } = &mut *self.secrets;
        loop {
            let used = self.available.min(data.len());
            let start = BATCH_LEN - self.available;
            xor_into(&mut data[..used], &buffer.as_flattened()[start..]);
            self.available -= used;
            data = &mut data[used..];
            if data.is_empty() {
                return Ok(());
            }
            // `remaining` allowed `data`, and no generated keystream is left,
            // so whole batches of data have whole batches of blocks left.
            let (batches, rest) = core::mem::take(&mut data).as_chunks_mut::<BATCH_LEN>();
            data = rest;
            if !batches.is_empty() {
                xor_batches(input, self.next_block as u32, batches, buffer);
                self.next_block += (batches.len() * LANES) as u64;
            } else {
                // Fewer than LANES blocks may be left. The batch then ends at
                // block 2^32 − 1, so no counter wraps; the blocks before
                // `next_block` in it are never served.
                let first = self.next_block.min(END - LANES as u64);
                blocks(input, first as u32, buffer);
                let fresh = first + LANES as u64 - self.next_block;
                self.next_block = first + LANES as u64;
                self.available = fresh as usize * BLOCK_LEN;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{
        BATCH_LEN, BLOCK_LEN, ChaCha20, KeyNonce, LANES, blocks, chacha20_block, chacha20_xor,
        xor_keystream_at,
    };
    use crate::Error;
    use crate::testing::TestRng;

    fn one_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; BLOCK_LEN] {
        let mut out = [0; BLOCK_LEN];
        chacha20_block(key, counter, nonce, &mut out);
        out
    }

    /// Four and eight blocks at once, as the bulk path computes them in the
    /// default and AVX2 builds, with the counter wrapping inside the batch.
    fn check_multi_block<const L: usize>() {
        let mut rng = TestRng(3);
        let key: [u8; 32] = rng.bytes(32).try_into().unwrap();
        let nonce: [u8; 12] = rng.bytes(12).try_into().unwrap();
        let counter = u32::MAX - 1;
        let mut batch = [[0u8; BLOCK_LEN]; L];
        blocks(&KeyNonce::new(&key, &nonce), counter, &mut batch);
        for (lane, block) in batch.iter().enumerate() {
            let one = one_block(&key, counter.wrapping_add(lane as u32), &nonce);
            assert_eq!(block, &one, "{L} blocks, lane {lane}");
        }
    }

    #[test]
    fn multi_block_function_equals_the_one_block_function() {
        check_multi_block::<4>();
        check_multi_block::<8>();
    }

    /// The keystream an AEAD asks for once, at any length around the bulk
    /// path's batches and the single last block, equals the stream's.
    #[test]
    fn one_shot_keystream_equals_the_stream() {
        let mut rng = TestRng(6);
        let key: [u8; 32] = rng.bytes(32).try_into().unwrap();
        let nonce: [u8; 12] = rng.bytes(12).try_into().unwrap();
        let data = rng.bytes(3 * BATCH_LEN + 2 * BLOCK_LEN);
        let mut lengths: alloc::vec::Vec<usize> = (0..=2 * BLOCK_LEN + 1).collect();
        for batches in 1..=3 {
            let base = batches * BATCH_LEN;
            lengths.extend([
                base - 1,
                base,
                base + 1,
                base + BLOCK_LEN,
                base + BLOCK_LEN + 1,
            ]);
        }
        let input = KeyNonce::new(&key, &nonce);
        for counter in [0, 1, u32::MAX - 3 * BATCH_LEN as u32 / 64 - 2] {
            for &len in &lengths {
                let mut expected = data[..len].to_vec();
                ChaCha20::new(&key, &nonce, counter)
                    .apply_keystream(&mut expected)
                    .unwrap();
                let mut got = data[..len].to_vec();
                xor_keystream_at(&input, counter, &mut got);
                assert_eq!(got, expected, "counter {counter}, {len} bytes");
            }
        }
    }

    /// The one-call keystream equals the stream's, and both stop at block
    /// 2^32 − 1 the same way, leaving the data as it was.
    #[test]
    fn one_call_equals_the_stream_to_the_last_block() {
        let mut rng = TestRng(7);
        let key: [u8; 32] = rng.bytes(32).try_into().unwrap();
        let nonce: [u8; 12] = rng.bytes(12).try_into().unwrap();
        let data = rng.bytes(2 * BATCH_LEN + 3 * BLOCK_LEN);
        for counter in [0, 1, 7, u32::MAX - 9, u32::MAX - 1, u32::MAX] {
            for len in [0, 1, BLOCK_LEN, BLOCK_LEN + 1, BATCH_LEN + 5, data.len()] {
                let mut expected = data[..len].to_vec();
                let stream = ChaCha20::new(&key, &nonce, counter).apply_keystream(&mut expected);
                let mut got = data[..len].to_vec();
                let once = chacha20_xor(&key, &nonce, counter, &mut got);
                assert_eq!(
                    (once, &got),
                    (stream, &expected),
                    "counter {counter}, {len} bytes"
                );
                if once.is_err() {
                    assert_eq!(got, data[..len], "counter {counter}, {len} bytes");
                }
            }
        }
    }

    /// Splitting the data at any point, in up to three calls, gives the same
    /// output as one call.
    #[test]
    fn keystream_does_not_depend_on_how_calls_split_the_data() {
        let mut rng = TestRng(4);
        let data = rng.bytes(2 * BATCH_LEN + 200);
        let mut whole = data.clone();
        ChaCha20::new(&[9; 32], &[8; 12], 5)
            .apply_keystream(&mut whole)
            .unwrap();
        for first in [0, 1, 63, 64, 65, 255, 256, 257, 300, BATCH_LEN + 1] {
            for second in [0, 1, 64, 191, 256, 399, BATCH_LEN - 1, BATCH_LEN] {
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
        let last = one_block(&[1; 32], u32::MAX, &[2; 12]);
        assert_eq!(data[128..192], last);
    }

    /// One batch of blocks left, all asked for at once: the bulk path's
    /// whole batch, and the last keystream there is.
    #[test]
    fn the_last_batch_comes_in_one_pass() {
        let start = u32::MAX - (LANES as u32 - 1);
        let mut cipher = ChaCha20::new(&[1; 32], &[2; 12], start);
        let mut too_long = vec![0u8; BATCH_LEN + 1];
        assert_eq!(
            cipher.apply_keystream(&mut too_long),
            Err(Error::MessageTooLong)
        );
        assert!(too_long.iter().all(|&b| b == 0), "data unchanged on error");
        let mut data = vec![0u8; BATCH_LEN];
        cipher.apply_keystream(&mut data).unwrap();
        for (i, block) in data.chunks(BLOCK_LEN).enumerate() {
            let expected = one_block(&[1; 32], start + i as u32, &[2; 12]);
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
        assert_eq!(data, one_block(&[1; 32], u32::MAX, &[2; 12]));
        assert_eq!(
            cipher.apply_keystream(&mut [0u8; 1]),
            Err(Error::MessageTooLong)
        );
    }
}
