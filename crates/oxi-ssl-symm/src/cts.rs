//! CBC with ciphertext stealing: CBC-CS1, CBC-CS2, and CBC-CS3 of the
//! addendum to NIST SP 800-38A, which OpenSSL runs as `AES-128-CBC-CTS` with
//! the `cts_mode` parameter.
//!
//! The ciphertext is as long as the plaintext, and the plaintext may be any
//! length from one block. The last two blocks depend on the length, so
//! ciphertext stealing does not stream: each call encrypts or decrypts one
//! whole message in place.

use zeroize::Zeroize;

use crate::stack::wiping_stack;
use crate::{BLOCK_SIZE, BlockCipher, Error};

/// Whole blocks decrypted per call to the block cipher.
const BATCH: usize = 16;

/// The stack a CTS call may use, in 64-bit words: one and a half times the
/// deepest a release build on x86-64 reaches (960 bytes, to decrypt,
/// measured with the wipe off).
const STACK_WORDS: usize = 180;

/// How CBC with ciphertext stealing orders the last two ciphertext blocks,
/// the `cts_mode` values of EVP_CIPHER-AES(7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtsMode {
    /// The penultimate block, cut to the length of the last plaintext block,
    /// then the last: CBC itself for whole blocks. OpenSSL's default.
    Cs1,
    /// CS1 for whole blocks, CS3 otherwise.
    Cs2,
    /// The last block, then the cut penultimate block, always (Kerberos 5,
    /// RFC 3962); CBC itself for a single block.
    Cs3,
}

impl CtsMode {
    /// Whether the last two pieces swap places relative to CS1, when the
    /// last plaintext block holds `last_len` bytes.
    const fn swaps(self, last_len: usize) -> bool {
        match self {
            Self::Cs1 => false,
            Self::Cs2 => last_len < BLOCK_SIZE,
            Self::Cs3 => true,
        }
    }
}

/// Encrypt `buffer` in place in CBC with ciphertext stealing under `cipher`
/// and `iv`.
///
/// ```
/// use oxi_ssl_symm::{Aes128, CtsMode, cbc_cts_decrypt, cbc_cts_encrypt};
///
/// let aes = Aes128::new(&[7; 16]);
/// let mut buffer = *b"seventeen bytes!!";
/// cbc_cts_encrypt(&aes, &[0; 16], &mut buffer, CtsMode::Cs3)?;
/// cbc_cts_decrypt(&aes, &[0; 16], &mut buffer, CtsMode::Cs3)?;
/// assert_eq!(&buffer, b"seventeen bytes!!");
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::InvalidInputLength`] when `buffer` is shorter than one block;
/// then it is unchanged.
pub fn cbc_cts_encrypt<C: BlockCipher>(
    cipher: C,
    iv: &[u8; BLOCK_SIZE],
    buffer: &mut [u8],
    mode: CtsMode,
) -> Result<(), Error> {
    check_length(buffer)?;
    wiping_stack::<STACK_WORDS, _>(|| cts_encrypt(&cipher, iv, buffer, mode));
    Ok(())
}

/// Decrypt `buffer` in place in CBC with ciphertext stealing under `cipher`
/// and `iv`.
///
/// # Errors
///
/// [`Error::InvalidInputLength`] when `buffer` is shorter than one block;
/// then it is unchanged.
pub fn cbc_cts_decrypt<C: BlockCipher>(
    cipher: C,
    iv: &[u8; BLOCK_SIZE],
    buffer: &mut [u8],
    mode: CtsMode,
) -> Result<(), Error> {
    check_length(buffer)?;
    wiping_stack::<STACK_WORDS, _>(|| cts_decrypt(&cipher, iv, buffer, mode));
    Ok(())
}

fn check_length(buffer: &[u8]) -> Result<(), Error> {
    if buffer.len() < BLOCK_SIZE {
        return Err(Error::InvalidInputLength { len: buffer.len() });
    }
    Ok(())
}

/// The number of blocks n and the length d of the last one, 1 to 16, of a
/// message of `len` bytes, at least one block.
const fn shape(len: usize) -> (usize, usize) {
    let blocks = len.div_ceil(BLOCK_SIZE);
    (blocks, len - BLOCK_SIZE * (blocks - 1))
}

fn xor(block: &mut [u8], with: &[u8]) {
    for (byte, other) in block.iter_mut().zip(with) {
        *byte ^= other;
    }
}

/// CBC-CS*-Encrypt in place; `buffer` holds at least one block.
#[inline(never)]
fn cts_encrypt(cipher: &dyn BlockCipher, iv: &[u8; BLOCK_SIZE], buffer: &mut [u8], mode: CtsMode) {
    let (blocks, last_len) = shape(buffer.len());
    let (whole, last) = buffer.split_at_mut(BLOCK_SIZE * (blocks - 1));
    // CBC over P1 .. Pn-1; `chain` ends as Cn-1, or the IV when n = 1.
    let mut chain = *iv;
    for block in whole.as_chunks_mut::<BLOCK_SIZE>().0 {
        xor(block, &chain);
        cipher.encrypt_blocks(core::slice::from_mut(block));
        chain = *block;
    }
    // Cn = CIPH(Pn* || 0 ⊕ Cn-1): the padding takes Cn-1's last bytes.
    let mut final_block = chain;
    xor(&mut final_block, last);
    cipher.encrypt_blocks(core::slice::from_mut(&mut final_block));
    if blocks == 1 {
        last.copy_from_slice(&final_block);
    } else if mode.swaps(last_len) {
        // ... || Cn || Cn-1*, over the places of Cn-1 and Pn*.
        let tail = &mut buffer[BLOCK_SIZE * (blocks - 2)..];
        tail[..BLOCK_SIZE].copy_from_slice(&final_block);
        tail[BLOCK_SIZE..].copy_from_slice(&chain[..last_len]);
    } else {
        // ... || Cn-1* || Cn: Cn-1* is already in place.
        let at = BLOCK_SIZE * (blocks - 2) + last_len;
        buffer[at..].copy_from_slice(&final_block);
    }
    final_block.zeroize();
}

/// CBC-CS*-Decrypt in place; `buffer` holds at least one block.
#[inline(never)]
fn cts_decrypt(cipher: &dyn BlockCipher, iv: &[u8; BLOCK_SIZE], buffer: &mut [u8], mode: CtsMode) {
    let (blocks, last_len) = shape(buffer.len());
    if blocks > 1 {
        let tail = &mut buffer[BLOCK_SIZE * (blocks - 2)..];
        // Put the last two pieces in CS1's order: Cn-1* || Cn.
        if mode.swaps(last_len) {
            tail.rotate_left(BLOCK_SIZE);
        }
        // Z = CIPH⁻¹(Cn) = (Pn* || 0) ⊕ Cn-1, so its first d bytes XOR Cn-1*
        // give Pn*, and its last bytes are the stolen end of Cn-1.
        let mut z = [0u8; BLOCK_SIZE];
        z.copy_from_slice(&tail[last_len..]);
        cipher.decrypt_blocks(core::slice::from_mut(&mut z));
        let mut last_plain = [0u8; BLOCK_SIZE];
        last_plain[..last_len].copy_from_slice(&tail[..last_len]);
        xor(&mut last_plain[..last_len], &z);
        tail[last_len..BLOCK_SIZE].copy_from_slice(&z[last_len..]);
        tail[BLOCK_SIZE..].copy_from_slice(&last_plain[..last_len]);
        z.zeroize();
        last_plain.zeroize();
    }
    // CBC decryption of C1 .. Cn-1, or of the single block.
    let whole = BLOCK_SIZE * blocks.saturating_sub(1).max(1);
    cbc_decrypt_in_place(cipher, iv, buffer[..whole].as_chunks_mut::<BLOCK_SIZE>().0);
}

/// CBC decryption of whole blocks in place, [`BATCH`] at a time.
fn cbc_decrypt_in_place(
    cipher: &dyn BlockCipher,
    iv: &[u8; BLOCK_SIZE],
    blocks: &mut [[u8; BLOCK_SIZE]],
) {
    let mut chain = *iv;
    let mut plain = [[0u8; BLOCK_SIZE]; BATCH];
    for batch in blocks.chunks_mut(BATCH) {
        let count = batch.len();
        plain[..count].copy_from_slice(batch);
        cipher.decrypt_blocks(&mut plain[..count]);
        let next = batch[count - 1];
        // Backwards, so each block's predecessor is still ciphertext.
        for i in (0..count).rev() {
            let previous = if i == 0 { chain } else { batch[i - 1] };
            batch[i] = plain[i];
            xor(&mut batch[i], &previous);
        }
        chain = next;
    }
    plain.zeroize();
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{BATCH, CtsMode, cbc_cts_decrypt, cbc_cts_encrypt};
    use crate::testing::TestRng;
    use crate::{Aes128, BLOCK_SIZE, Error, Padding, cbc_encrypt};

    const MODES: [CtsMode; 3] = [CtsMode::Cs1, CtsMode::Cs2, CtsMode::Cs3];

    /// CBC-CS1 as the addendum defines it: CBC over the zero-padded
    /// plaintext, then Cn-1 cut to d bytes; CS2 and CS3 reorder that.
    fn reference(cipher: &Aes128, iv: &[u8; 16], plaintext: &[u8], mode: CtsMode) -> Vec<u8> {
        let blocks = plaintext.len().div_ceil(16);
        let last_len = plaintext.len() - 16 * (blocks - 1);
        let mut padded = plaintext.to_vec();
        padded.resize(16 * blocks, 0);
        let cbc = cbc_encrypt(cipher, iv, &padded, Padding::None).unwrap();
        if blocks == 1 {
            return cbc;
        }
        let head = &cbc[..16 * (blocks - 2)];
        let penultimate = &cbc[16 * (blocks - 2)..16 * (blocks - 2) + last_len];
        let last = &cbc[16 * (blocks - 1)..];
        let swap = match mode {
            CtsMode::Cs1 => false,
            CtsMode::Cs2 => last_len < 16,
            CtsMode::Cs3 => true,
        };
        let mut out = head.to_vec();
        if swap {
            out.extend_from_slice(last);
            out.extend_from_slice(penultimate);
        } else {
            out.extend_from_slice(penultimate);
            out.extend_from_slice(last);
        }
        out
    }

    #[test]
    fn every_mode_matches_the_definition_and_inverts_for_every_length() {
        let mut rng = TestRng(40);
        let cipher = Aes128::new(&[2; 16]);
        let iv = [9; 16];
        for len in (16..=80).chain([BATCH * BLOCK_SIZE + 17, 3 * BATCH * BLOCK_SIZE]) {
            let plaintext = rng.bytes(len);
            for mode in MODES {
                let mut buffer = plaintext.clone();
                cbc_cts_encrypt(&cipher, &iv, &mut buffer, mode).unwrap();
                assert_eq!(
                    buffer,
                    reference(&cipher, &iv, &plaintext, mode),
                    "{mode:?}, {len} bytes"
                );
                cbc_cts_decrypt(&cipher, &iv, &mut buffer, mode).unwrap();
                assert_eq!(buffer, plaintext, "{mode:?}, {len} bytes");
            }
        }
    }

    /// CS1 and CS2 are CBC for whole blocks; CS3 swaps the last two blocks,
    /// except for a single block.
    #[test]
    fn whole_blocks_are_cbc_or_cbc_with_the_last_two_swapped() {
        let cipher = Aes128::new(&[2; 16]);
        for blocks in 1..5 {
            let plaintext = alloc::vec![0x42; 16 * blocks];
            let cbc = cbc_encrypt(&cipher, &[0; 16], &plaintext, Padding::None).unwrap();
            for mode in MODES {
                let mut buffer = plaintext.clone();
                cbc_cts_encrypt(&cipher, &[0; 16], &mut buffer, mode).unwrap();
                let mut expected = cbc.clone();
                if mode == CtsMode::Cs3 && blocks > 1 {
                    let len = expected.len();
                    expected[len - 32..].rotate_left(16);
                }
                assert_eq!(buffer, expected, "{mode:?}, {blocks} blocks");
            }
        }
    }

    #[test]
    fn less_than_a_block_is_refused_and_left_unchanged() {
        let cipher = Aes128::new(&[2; 16]);
        for len in 0..16 {
            let mut buffer = alloc::vec![5; len];
            for mode in MODES {
                assert_eq!(
                    cbc_cts_encrypt(&cipher, &[0; 16], &mut buffer, mode),
                    Err(Error::InvalidInputLength { len })
                );
                assert_eq!(
                    cbc_cts_decrypt(&cipher, &[0; 16], &mut buffer, mode),
                    Err(Error::InvalidInputLength { len })
                );
                assert_eq!(buffer, alloc::vec![5; len]);
            }
        }
    }
}
