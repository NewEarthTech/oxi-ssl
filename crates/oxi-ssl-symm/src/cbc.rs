//! CBC mode (NIST SP 800-38A §6.2) with PKCS#7 padding or none, over 16-byte
//! and 8-byte block ciphers.
//!
//! One core runs CBC for every caller: [`cbc_decrypt_in_place`] and
//! [`cbc_encrypt_in_place`] over whole blocks, each one non-generic function
//! per block size, kept out of line in this crate's code whatever cipher a
//! caller picks, so the constant-time scans root it once. The streaming
//! types, the one-shot functions, CBC with ciphertext stealing, and the
//! containers that decrypt with CBC (CMS, PKCS #8, PKCS #12) all run over
//! it, and [`pkcs7_unpadded_len`] checks the padding for all of them.
//!
//! The streaming types emit output the way `openssl enc` does: every whole
//! block as soon as it is known, except that a padded decryption holds back
//! the last whole block while it might be the final one. So on an error the
//! output so far matches what `openssl enc` writes before it fails.

use alloc::boxed::Box;
use alloc::vec::Vec;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};
use zeroize::Zeroize;

use crate::{BLOCK_SIZE, BlockCipher, Error};

/// Whole blocks decrypted per call to the block cipher: 64, the blocks
/// Triple DES's bitsliced code decrypts in one pass, and 16 passes of
/// AES's four lanes. The ciphertext kept aside per batch is 1 KiB at most.
pub(crate) const BATCH: usize = 64;

/// How CBC pads the last block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Padding {
    /// PKCS#7 (RFC 5652 §6.3): 1 to N bytes for an N-byte block, each
    /// holding the count. The default of `openssl enc`.
    Pkcs7,
    /// No padding: the data must be a whole number of blocks, as with
    /// `openssl enc -nopad`.
    None,
}

/// Bytes waiting for a whole block, in a heap allocation that is zeroized
/// on drop, and the count of all bytes seen. When encrypting they are
/// plaintext.
struct Pending<const N: usize> {
    bytes: Box<[u8; N]>,
    len: usize,
    total: u64,
}

impl<const N: usize> Pending<N> {
    fn new() -> Self {
        Self {
            bytes: Box::new([0; N]),
            len: 0,
            total: 0,
        }
    }

    /// Complete the pending block from the front of `input`. Returns whether
    /// it is now whole, in which case its bytes are the block and `len` is
    /// 0, and the rest of `input`, which is empty while the pending block is
    /// still partial.
    fn fill<'a>(&mut self, input: &'a [u8]) -> (bool, &'a [u8]) {
        self.total += input.len() as u64;
        if self.len == 0 {
            return (false, input);
        }
        let take = (N - self.len).min(input.len());
        self.bytes[self.len..self.len + take].copy_from_slice(&input[..take]);
        self.len += take;
        if self.len < N {
            return (false, &input[take..]);
        }
        self.len = 0;
        (true, &input[take..])
    }

    fn keep(&mut self, rest: &[u8]) {
        self.bytes[..rest.len()].copy_from_slice(rest);
        self.len = rest.len();
    }

    fn partial_block_error(&self) -> Error {
        Error::PartialBlock {
            len: usize::try_from(self.total).unwrap_or(usize::MAX),
        }
    }
}

impl<const N: usize> Drop for Pending<N> {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// CBC encryption, fed in pieces of any length.
///
/// Plaintext waiting for a whole block lives in a heap allocation, so moving
/// the encryptor leaves none of it behind, and it is zeroized on drop.
///
/// ```
/// use oxi_ssl_symm::{Aes128, CbcEncryptor, Padding};
///
/// let mut encryptor = CbcEncryptor::new(Aes128::new(&[0; 16]), &[0; 16], Padding::Pkcs7);
/// let mut ciphertext = Vec::new();
/// encryptor.update(b"attack at ", &mut ciphertext);
/// encryptor.update(b"dawn", &mut ciphertext);
/// encryptor.finish(&mut ciphertext)?;
/// assert_eq!(ciphertext.len(), 16);
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
pub struct CbcEncryptor<C, const N: usize = BLOCK_SIZE> {
    cipher: C,
    /// The previous ciphertext block, or the IV.
    chain: [u8; N],
    pending: Pending<N>,
    padding: Padding,
}

impl<const N: usize, C: BlockCipher<N>> CbcEncryptor<C, N> {
    /// Start encrypting under `cipher` with `iv`.
    pub fn new(cipher: C, iv: &[u8; N], padding: Padding) -> Self {
        Self {
            cipher,
            chain: *iv,
            pending: Pending::new(),
            padding,
        }
    }

    /// Encrypt `input`, appending each block of ciphertext as it completes.
    pub fn update(&mut self, input: &[u8], output: &mut Vec<u8>) {
        let (whole, input) = self.pending.fill(input);
        if whole {
            let block = core::slice::from_ref(&*self.pending.bytes);
            C::cbc_encrypt(&self.cipher, &mut self.chain, block, output);
        }
        if self.pending.len > 0 {
            return;
        }
        let (blocks, rest) = input.as_chunks::<N>();
        C::cbc_encrypt(&self.cipher, &mut self.chain, blocks, output);
        self.pending.keep(rest);
    }

    /// Pad and encrypt the last block.
    ///
    /// # Errors
    ///
    /// With [`Padding::None`], [`Error::PartialBlock`] when the input was not
    /// a whole number of blocks.
    pub fn finish(mut self, output: &mut Vec<u8>) -> Result<(), Error> {
        match self.padding {
            Padding::Pkcs7 => {
                let len = self.pending.len;
                self.pending.bytes[len..].fill((N - len) as u8);
                let block = core::slice::from_ref(&*self.pending.bytes);
                C::cbc_encrypt(&self.cipher, &mut self.chain, block, output);
                Ok(())
            }
            Padding::None if self.pending.len == 0 => Ok(()),
            Padding::None => Err(self.pending.partial_block_error()),
        }
    }
}

/// CBC decryption, fed in pieces of any length.
///
/// With [`Padding::Pkcs7`] the last whole block stays held back until
/// [`CbcDecryptor::finish`] checks its padding, as `openssl enc -d` does.
/// The padding check runs in constant time; only its result and the length
/// of the output depend on the padding. The held plaintext block lives in a
/// heap allocation, so moving the decryptor leaves none of it behind, and it
/// is zeroized on drop.
pub struct CbcDecryptor<C, const N: usize = BLOCK_SIZE> {
    cipher: C,
    chain: [u8; N],
    pending: Pending<N>,
    padding: Padding,
    /// The last whole plaintext block, held back for the padding check
    /// while `holding`.
    held: Box<[u8; N]>,
    holding: bool,
}

impl<const N: usize, C: BlockCipher<N>> CbcDecryptor<C, N> {
    /// Start decrypting under `cipher` with `iv`.
    pub fn new(cipher: C, iv: &[u8; N], padding: Padding) -> Self {
        Self {
            cipher,
            chain: *iv,
            pending: Pending::new(),
            padding,
            held: Box::new([0; N]),
            holding: false,
        }
    }

    /// Decrypt `input`, appending each block of plaintext that can no longer
    /// be the padded final block.
    pub fn update(&mut self, input: &[u8], output: &mut Vec<u8>) {
        let (whole, input) = self.pending.fill(input);
        if whole {
            // Pending bytes are ciphertext here, so this copy is public.
            let block = *self.pending.bytes;
            self.decrypt(&[block], output);
        }
        if self.pending.len == 0 {
            let (blocks, rest) = input.as_chunks::<N>();
            self.decrypt(blocks, output);
            self.pending.keep(rest);
        }
        // Bytes after the held block mean it is not the final block.
        if self.pending.len > 0 {
            self.release_held(output);
        }
    }

    /// Check and strip the padding.
    ///
    /// # Errors
    ///
    /// [`Error::PartialBlock`] when the input was not a whole number of
    /// blocks, and with [`Padding::Pkcs7`], [`Error::InvalidPadding`] when the
    /// input was empty or the last block does not end in valid padding.
    pub fn finish(self, output: &mut Vec<u8>) -> Result<(), Error> {
        if self.pending.len != 0 {
            return Err(self.pending.partial_block_error());
        }
        if self.padding == Padding::None {
            return Ok(());
        }
        if !self.holding {
            return Err(Error::InvalidPadding);
        }
        let (len, valid) = pkcs7_unpadded_len(&*self.held, N);
        release_unpadded(valid, &*self.held, len, output)
    }

    fn release_held(&mut self, output: &mut Vec<u8>) {
        if self.holding {
            output.extend_from_slice(&*self.held);
            self.holding = false;
        }
    }

    /// Decrypt whole ciphertext blocks, appending the plaintext.
    fn decrypt(&mut self, ciphertext: &[[u8; N]], output: &mut Vec<u8>) {
        let Self {
            cipher,
            chain,
            padding,
            held,
            holding,
            ..
        } = self;
        let pkcs7 = *padding == Padding::Pkcs7;
        C::cbc_decrypt(cipher, chain, held, holding, pkcs7, ciphertext, output);
    }
}

/// CBC decryption of whole blocks in place: P_i = CIPH⁻¹(C_i) ⊕ C_{i−1},
/// with `chain` holding the C_{i−1} of the first block and left holding
/// the last C_i, so a later call continues the chain. The cipher decrypts
/// [`BATCH`] blocks per call; the ciphertext of each batch is copied aside
/// first, so each block's predecessor is still at hand once the batch is
/// decrypted, and what is copied aside is ciphertext, public.
#[inline(always)]
fn decrypt_body<const N: usize>(
    cipher: &dyn BlockCipher<N>,
    chain: &mut [u8; N],
    blocks: &mut [[u8; N]],
) {
    let mut kept = [[0u8; N]; BATCH];
    for batch in blocks.chunks_mut(BATCH) {
        let count = batch.len();
        kept[..count].copy_from_slice(batch);
        cipher.decrypt_blocks(batch);
        if let Some((first, rest)) = batch.split_first_mut() {
            xor_block(first, chain);
            for (block, previous) in rest.iter_mut().zip(&kept) {
                xor_block(block, previous);
            }
        }
        *chain = kept[count - 1];
    }
}

/// CBC encryption of whole blocks in place: C_i = CIPH(P_i ⊕ C_{i−1}),
/// with `chain` holding the C_{i−1} of the first block and left holding
/// the last C_i. Each block depends on the one before, so the cipher runs
/// on one block at a time.
#[inline(always)]
fn encrypt_body<const N: usize>(
    cipher: &dyn BlockCipher<N>,
    chain: &mut [u8; N],
    blocks: &mut [[u8; N]],
) {
    for block in blocks {
        xor_block(chain, block);
        cipher.encrypt_blocks(core::slice::from_mut(chain));
        *block = *chain;
    }
}

/// `block` ⊕= `with`, 64 bits at a time: both block sizes are whole
/// words.
#[inline(always)]
fn xor_block<const N: usize>(block: &mut [u8; N], with: &[u8; N]) {
    let (words, _) = block.as_chunks_mut::<8>();
    for (word, other) in words.iter_mut().zip(with.as_chunks::<8>().0) {
        *word = (u64::from_ne_bytes(*word) ^ u64::from_ne_bytes(*other)).to_ne_bytes();
    }
}

/// The CBC core for one block size, and the streaming steps that run over
/// it: `$decrypt` and `$encrypt` run CBC over whole blocks in place
/// ([`decrypt_body`], [`encrypt_body`]); `$decrypt_update` and
/// `$encrypt_update` append to a stream's output. Each is not generic and
/// is kept out of line, so it is in the library's code whatever cipher a
/// caller picks.
macro_rules! cores {
    ($n:expr; $encrypt:ident, $decrypt:ident, $encrypt_update:ident, $decrypt_update:ident) => {
        #[inline(never)]
        pub(crate) fn $decrypt(
            cipher: &dyn BlockCipher<{ $n }>,
            chain: &mut [u8; $n],
            blocks: &mut [[u8; $n]],
        ) {
            decrypt_body(cipher, chain, blocks);
        }

        #[inline(never)]
        pub(crate) fn $encrypt(
            cipher: &dyn BlockCipher<{ $n }>,
            chain: &mut [u8; $n],
            blocks: &mut [[u8; $n]],
        ) {
            encrypt_body(cipher, chain, blocks);
        }

        /// Encrypt `blocks` of plaintext and append the ciphertext: each
        /// [`BATCH`] of plaintext is copied onto the end of `output` and
        /// encrypted there, so the copy is a short one and the batch is
        /// still in cache when the cipher runs over it.
        #[inline(never)]
        pub(crate) fn $encrypt_update(
            cipher: &dyn BlockCipher<{ $n }>,
            chain: &mut [u8; $n],
            blocks: &[[u8; $n]],
            output: &mut Vec<u8>,
        ) {
            for batch in blocks.chunks(BATCH) {
                let start = output.len();
                output.extend_from_slice(batch.as_flattened());
                let (appended, _) = output[start..].as_chunks_mut::<{ $n }>();
                $encrypt(cipher, chain, appended);
            }
        }

        /// Decrypt whole `ciphertext` blocks and append the plaintext: a
        /// block held back before is no longer the last, so it goes to
        /// `output` first; then each [`BATCH`] of ciphertext is copied onto
        /// the end of `output` and decrypted there, and with `pkcs7` the
        /// last block moves into `held` for the padding check, its place in
        /// `output` wiped.
        #[inline(never)]
        pub(crate) fn $decrypt_update(
            cipher: &dyn BlockCipher<{ $n }>,
            chain: &mut [u8; $n],
            held: &mut [u8; $n],
            holding: &mut bool,
            pkcs7: bool,
            ciphertext: &[[u8; $n]],
            output: &mut Vec<u8>,
        ) {
            if ciphertext.is_empty() {
                return;
            }
            if *holding {
                output.extend_from_slice(held);
            }
            for batch in ciphertext.chunks(BATCH) {
                let start = output.len();
                output.extend_from_slice(batch.as_flattened());
                let (appended, _) = output[start..].as_chunks_mut::<{ $n }>();
                $decrypt(cipher, chain, appended);
            }
            if let (true, Some(last)) = (pkcs7, output.last_chunk_mut::<{ $n }>()) {
                held.copy_from_slice(last);
                last.zeroize();
                output.truncate(output.len() - $n);
            }
            *holding = pkcs7;
        }
    };
}

cores!(BLOCK_SIZE; cbc_encrypt_blocks, cbc_decrypt_blocks, cbc_encrypt_update, cbc_decrypt_update);
cores!(8; cbc_encrypt_blocks_64, cbc_decrypt_blocks_64, cbc_encrypt_update_64, cbc_decrypt_update_64);

impl<C, const N: usize> Drop for CbcDecryptor<C, N> {
    fn drop(&mut self) {
        self.held.zeroize();
    }
}

/// Decrypt whole `blocks` in place in CBC mode under `cipher` (NIST SP
/// 800-38A §6.2), with `chain` the IV on entry and the last ciphertext block
/// on return, so a later call continues where this one stopped. This is the
/// core every CBC decryption in oxi-ssl runs over; it reads no plaintext,
/// and no branch, index, or loop bound depends on the key or the data.
///
/// ```
/// use oxi_ssl_symm::{Aes128, Padding, cbc_decrypt_in_place, cbc_encrypt};
///
/// let aes = Aes128::new(&[7; 16]);
/// let ciphertext = cbc_encrypt(&aes, &[1; 16], &[0x5a; 32], Padding::None)?;
/// let mut blocks = ciphertext.as_chunks::<16>().0.to_vec();
/// let mut chain = [1; 16];
/// cbc_decrypt_in_place(&aes, &mut chain, &mut blocks);
/// assert_eq!(blocks.as_flattened(), [0x5a; 32]);
/// assert_eq!(chain, ciphertext[16..]);
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
pub fn cbc_decrypt_in_place<const N: usize, C: BlockCipher<N>>(
    cipher: &C,
    chain: &mut [u8; N],
    blocks: &mut [[u8; N]],
) {
    C::cbc_decrypt_in_place(cipher, chain, blocks);
}

/// Encrypt whole `blocks` in place in CBC mode under `cipher` (NIST SP
/// 800-38A §6.2), with `chain` the IV on entry and the last ciphertext block
/// on return, the core every CBC encryption in oxi-ssl runs over.
pub fn cbc_encrypt_in_place<const N: usize, C: BlockCipher<N>>(
    cipher: &C,
    chain: &mut [u8; N],
    blocks: &mut [[u8; N]],
) {
    C::cbc_encrypt_in_place(cipher, chain, blocks);
}

/// The length of `plaintext` without its PKCS#7 padding for `block`-byte
/// blocks (RFC 5652 §6.3, RFC 8018 appendix B.2.5: 1 to `block` bytes, each
/// holding the count), and whether its last block ends in valid padding.
/// When it does not, the length is the whole plaintext's, so whatever reads
/// the plaintext next can run either way. Every byte of the last block is
/// examined whatever the padding holds, and no branch, index, or division
/// depends on its bytes; only the lengths, which are public, decide the
/// work. A plaintext shorter than a block, and a block size of 0 or past
/// 255, never check.
///
/// ```
/// use oxi_ssl_symm::pkcs7_unpadded_len;
///
/// let (len, valid) = pkcs7_unpadded_len(b"twelve bytes\x04\x04\x04\x04", 16);
/// assert!(bool::from(valid));
/// assert_eq!(len, 12);
/// let (len, valid) = pkcs7_unpadded_len(b"twelve bytes\x04\x04\x03\x04", 16);
/// assert!(!bool::from(valid));
/// assert_eq!(len, 16);
/// ```
#[inline(never)]
pub fn pkcs7_unpadded_len(plaintext: &[u8], block: usize) -> (usize, Choice) {
    let invalid = (plaintext.len(), Choice::from(0));
    let (Some(start), Ok(size)) = (plaintext.len().checked_sub(block), u8::try_from(block)) else {
        return invalid;
    };
    let Some(&pad) = plaintext.last() else {
        return invalid;
    };
    let mut valid = !pad.ct_eq(&0) & !pad.ct_gt(&size);
    for (from_end, byte) in (1..=size).rev().zip(&plaintext[start..]) {
        let in_padding = !from_end.ct_gt(&pad);
        valid &= !in_padding | byte.ct_eq(&pad);
    }
    let removed = u8::conditional_select(&0, &pad, valid);
    (plaintext.len() - usize::from(removed), valid)
}

/// Append `block` cut to `len`, its length without the padding, when the
/// padding is `valid`. Decryption reveals whether the padding is valid by
/// failing, and the padding's length by the plaintext's, so this branch is
/// the one place CBC decryption declassifies.
#[inline(never)]
fn release_unpadded(
    valid: Choice,
    block: &[u8],
    len: usize,
    output: &mut Vec<u8>,
) -> Result<(), Error> {
    match block.get(..len) {
        Some(content) if bool::from(valid) => {
            output.extend_from_slice(content);
            Ok(())
        }
        _ => Err(Error::InvalidPadding),
    }
}

/// Encrypt `plaintext` in CBC mode under `cipher` and `iv`.
///
/// # Errors
///
/// With [`Padding::None`], [`Error::PartialBlock`] unless `plaintext` is a
/// whole number of blocks.
pub fn cbc_encrypt<const N: usize, C: BlockCipher<N>>(
    cipher: C,
    iv: &[u8; N],
    plaintext: &[u8],
    padding: Padding,
) -> Result<Vec<u8>, Error> {
    let mut output = Vec::with_capacity(plaintext.len() + N);
    let mut encryptor = CbcEncryptor::new(cipher, iv, padding);
    encryptor.update(plaintext, &mut output);
    encryptor.finish(&mut output)?;
    Ok(output)
}

/// Decrypt `ciphertext` in CBC mode under `cipher` and `iv`.
///
/// # Errors
///
/// [`Error::PartialBlock`] unless `ciphertext` is a whole number of blocks,
/// and with [`Padding::Pkcs7`], [`Error::InvalidPadding`] when it is empty or
/// does not decrypt to valid padding. On error no plaintext is returned.
pub fn cbc_decrypt<const N: usize, C: BlockCipher<N>>(
    cipher: C,
    iv: &[u8; N],
    ciphertext: &[u8],
    padding: Padding,
) -> Result<Vec<u8>, Error> {
    let mut output = Vec::with_capacity(ciphertext.len());
    let mut decryptor = CbcDecryptor::new(cipher, iv, padding);
    decryptor.update(ciphertext, &mut output);
    match decryptor.finish(&mut output) {
        Ok(()) => Ok(output),
        Err(err) => {
            output.as_mut_slice().zeroize();
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{
        BATCH, CbcDecryptor, CbcEncryptor, Padding, cbc_decrypt, cbc_decrypt_in_place, cbc_encrypt,
        cbc_encrypt_in_place, pkcs7_unpadded_len,
    };
    use crate::testing::TestRng;
    use crate::{Aes128, BLOCK_SIZE, DesEde3, Error};

    /// The length `pkcs7_unpadded_len` gives, or `None` when it finds the
    /// padding invalid, in which case the length must be the whole input's.
    fn unpadded(plaintext: &[u8], block: usize) -> Option<usize> {
        let (len, valid) = pkcs7_unpadded_len(plaintext, block);
        if bool::from(valid) {
            Some(len)
        } else {
            assert_eq!(len, plaintext.len(), "invalid padding keeps the length");
            None
        }
    }

    /// Every ending of every last-byte value, after 4 bytes and after more
    /// than a block, for both block sizes: valid exactly when the last
    /// byte is 1 to the block size and that many bytes hold it, and then
    /// the length drops by that many; each padding byte but the last
    /// changed in turn makes it invalid.
    #[test]
    fn padding_is_valid_for_exactly_the_pkcs7_endings() {
        for block in [8, 16] {
            for before in [4, block + 5] {
                for prefix in [0u8, 0x10, 0xff] {
                    for pad in 0..=255u8 {
                        let count = usize::from(pad).clamp(1, block);
                        let len = before + block;
                        let mut plaintext = alloc::vec![prefix; len];
                        plaintext[len - count..].fill(pad);
                        let expected = (1..=block)
                            .contains(&usize::from(pad))
                            .then(|| len - usize::from(pad));
                        assert_eq!(unpadded(&plaintext, block), expected, "{block}, pad {pad}");
                        for at in len - count..len - 1 {
                            let mut changed = plaintext.clone();
                            changed[at] ^= 1;
                            assert_eq!(unpadded(&changed, block), None, "{block}, pad {pad}, {at}");
                        }
                    }
                }
            }
        }
    }

    /// Less than a block never checks, nor does a block size of 0 or one
    /// past what a byte can count.
    #[test]
    fn padding_needs_a_whole_block_of_a_size_a_byte_counts() {
        assert_eq!(unpadded(&[1; 15], 16), None);
        assert_eq!(unpadded(&[1; 7], 8), None);
        assert_eq!(unpadded(&[], 16), None);
        assert_eq!(unpadded(&[1; 4], 0), None);
        assert_eq!(unpadded(&[1; 300], 256), None);
        assert_eq!(unpadded(&[1; 255], 255), Some(254));
        assert_eq!(unpadded(&[1; 16], 16), Some(15));
    }

    /// CBC decryption as SP 800-38A §6.2 defines it, one block at a time:
    /// P_i = CIPH⁻¹(C_i) ⊕ C_{i−1}, with C_0 the IV.
    fn reference_decrypt(cipher: &Aes128, iv: &[u8; 16], ciphertext: &[u8]) -> Vec<u8> {
        let mut previous = *iv;
        let mut plaintext = Vec::new();
        for block in ciphertext.as_chunks::<BLOCK_SIZE>().0 {
            let mut plain = *block;
            cipher.decrypt_block(&mut plain);
            plaintext.extend(plain.iter().zip(previous).map(|(p, c)| p ^ c));
            previous = *block;
        }
        plaintext
    }

    /// The core decrypts in place as the definition does, for every count of
    /// blocks up to three batches, and leaves the chain at the last
    /// ciphertext block; a message split anywhere decrypts the same in two
    /// calls, the second continuing the chain.
    #[test]
    fn the_core_decrypts_in_place_by_the_definition() {
        let mut rng = TestRng(17);
        let cipher = Aes128::new(&[8; 16]);
        let iv = [9u8; 16];
        for blocks in 0..=3 * BATCH + 1 {
            let ciphertext = rng.bytes(16 * blocks);
            let reference = reference_decrypt(&cipher, &iv, &ciphertext);
            for split in [0, 1, BATCH, blocks / 2, blocks] {
                let split = split.min(blocks);
                let mut buffer = ciphertext.as_chunks::<16>().0.to_vec();
                let mut chain = iv;
                let (first, second) = buffer.split_at_mut(split);
                cbc_decrypt_in_place(&cipher, &mut chain, first);
                cbc_decrypt_in_place(&cipher, &mut chain, second);
                assert_eq!(
                    buffer.as_flattened(),
                    reference,
                    "{blocks} blocks, split {split}"
                );
                let last = ciphertext
                    .len()
                    .checked_sub(16)
                    .map_or(&iv[..], |at| &ciphertext[at..]);
                assert_eq!(chain, last, "{blocks} blocks, split {split}");
            }
        }
    }

    /// Encryption in place is what `cbc_encrypt` writes, and decryption in
    /// place undoes it, over 16-byte and 8-byte blocks.
    #[test]
    fn the_core_encrypts_in_place_and_inverts() {
        let mut rng = TestRng(18);
        let aes = Aes128::new(&[3; 16]);
        let des = DesEde3::new(&[0x35; 24]);
        for blocks in [0, 1, 2, BATCH, BATCH + 3] {
            let plaintext = rng.bytes(16 * blocks);
            let expected = cbc_encrypt(&aes, &[4; 16], &plaintext, Padding::None).unwrap();
            let mut buffer = plaintext.as_chunks::<16>().0.to_vec();
            let mut chain = [4; 16];
            cbc_encrypt_in_place(&aes, &mut chain, &mut buffer);
            assert_eq!(buffer.as_flattened(), expected, "AES, {blocks} blocks");
            let mut chain = [4; 16];
            cbc_decrypt_in_place(&aes, &mut chain, &mut buffer);
            assert_eq!(buffer.as_flattened(), plaintext, "AES, {blocks} blocks");

            let expected = cbc_encrypt(&des, &[5; 8], &plaintext, Padding::None).unwrap();
            let mut buffer = plaintext.as_chunks::<8>().0.to_vec();
            let mut chain = [5; 8];
            cbc_encrypt_in_place(&des, &mut chain, &mut buffer);
            assert_eq!(buffer.as_flattened(), expected, "DES-EDE3, {blocks} blocks");
            let mut chain = [5; 8];
            cbc_decrypt_in_place(&des, &mut chain, &mut buffer);
            assert_eq!(
                buffer.as_flattened(),
                plaintext,
                "DES-EDE3, {blocks} blocks"
            );
        }
    }

    #[test]
    fn decrypt_inverts_encrypt_for_every_length_and_split() {
        let mut rng = TestRng(9);
        let cipher = Aes128::new(&[4; 16]);
        for len in 0..80 {
            let plaintext = rng.bytes(len);
            let ciphertext = cbc_encrypt(&cipher, &[7; 16], &plaintext, Padding::Pkcs7).unwrap();
            assert_eq!(ciphertext.len(), (len / 16 + 1) * 16);
            for split in [0, 1, 15, 16, 17, len] {
                let split = split.min(ciphertext.len());
                let mut decryptor = CbcDecryptor::new(&cipher, &[7; 16], Padding::Pkcs7);
                let mut output = Vec::new();
                decryptor.update(&ciphertext[..split], &mut output);
                decryptor.update(&ciphertext[split..], &mut output);
                decryptor.finish(&mut output).unwrap();
                assert_eq!(output, plaintext, "{len} bytes, split at {split}");
            }
        }
    }

    /// Ciphertexts of one batch and a block to two batches and three
    /// blocks decrypt in more than one batch of
    /// [`BATCH`] blocks; the chain must carry from each batch to the next.
    #[test]
    fn decryption_chains_across_batches() {
        let mut rng = TestRng(13);
        let cipher = Aes128::new(&[7; 16]);
        let iv = [3; 16];
        for padding in [Padding::Pkcs7, Padding::None] {
            for blocks in BATCH + 1..=2 * BATCH + 3 {
                let len = match padding {
                    Padding::Pkcs7 => 16 * blocks - 5,
                    Padding::None => 16 * blocks,
                };
                let plaintext = rng.bytes(len);
                let ciphertext = cbc_encrypt(&cipher, &iv, &plaintext, padding).unwrap();
                assert_eq!(ciphertext.len(), 16 * blocks);
                let reference = reference_decrypt(&cipher, &iv, &ciphertext);
                assert_eq!(reference[..len], plaintext, "{padding:?}, {blocks} blocks");
                assert_eq!(
                    cbc_decrypt(&cipher, &iv, &ciphertext, padding).unwrap(),
                    plaintext,
                    "{padding:?}, {blocks} blocks"
                );
            }
        }
    }

    #[test]
    fn encryption_does_not_depend_on_how_updates_split_the_input() {
        let mut rng = TestRng(10);
        let cipher = Aes128::new(&[5; 16]);
        let plaintext = rng.bytes(100);
        let whole = cbc_encrypt(&cipher, &[1; 16], &plaintext, Padding::Pkcs7).unwrap();
        for split in 0..=plaintext.len() {
            let mut encryptor = CbcEncryptor::new(&cipher, &[1; 16], Padding::Pkcs7);
            let mut output = Vec::new();
            encryptor.update(&plaintext[..split], &mut output);
            encryptor.update(&plaintext[split..], &mut output);
            encryptor.finish(&mut output).unwrap();
            assert_eq!(output, whole, "split at {split}");
        }
    }

    /// Feeding one byte per update gives the same output as one update, in
    /// both directions and with both paddings.
    #[test]
    fn byte_at_a_time_matches_one_update() {
        let mut rng = TestRng(11);
        let cipher = Aes128::new(&[6; 16]);
        for padding in [Padding::Pkcs7, Padding::None] {
            for len in [0, 1, 15, 16, 17, 33, 48, 64, 100] {
                if padding == Padding::None && len % 16 != 0 {
                    continue;
                }
                let plaintext = rng.bytes(len);
                let ciphertext = cbc_encrypt(&cipher, &[2; 16], &plaintext, padding).unwrap();

                let mut encryptor = CbcEncryptor::new(&cipher, &[2; 16], padding);
                let mut encrypted = Vec::new();
                for byte in &plaintext {
                    encryptor.update(core::slice::from_ref(byte), &mut encrypted);
                }
                encryptor.finish(&mut encrypted).unwrap();
                assert_eq!(encrypted, ciphertext, "{padding:?}, {len} bytes");

                let mut decryptor = CbcDecryptor::new(&cipher, &[2; 16], padding);
                let mut decrypted = Vec::new();
                for byte in &ciphertext {
                    decryptor.update(core::slice::from_ref(byte), &mut decrypted);
                }
                decryptor.finish(&mut decrypted).unwrap();
                assert_eq!(decrypted, plaintext, "{padding:?}, {len} bytes");
            }
        }
    }

    /// A padded decryption holds back the last whole block only while no
    /// bytes follow it, as `openssl enc -d` does.
    #[test]
    fn padded_decryption_holds_back_only_a_possible_final_block() {
        let cipher = Aes128::new(&[6; 16]);
        for (len, emitted) in [(15, 0), (16, 0), (17, 16), (32, 16), (33, 32)] {
            let mut decryptor = CbcDecryptor::new(&cipher, &[0; 16], Padding::Pkcs7);
            let mut output = Vec::new();
            decryptor.update(&alloc::vec![0x5c; len], &mut output);
            assert_eq!(output.len(), emitted, "{len} bytes in");
        }
    }

    #[test]
    fn without_padding_a_partial_block_is_an_error() {
        let cipher = Aes128::new(&[5; 16]);
        assert_eq!(
            cbc_encrypt(&cipher, &[0; 16], &[0; 17], Padding::None),
            Err(Error::PartialBlock { len: 17 })
        );
        assert_eq!(
            cbc_decrypt(&cipher, &[0; 16], &[0; 31], Padding::None),
            Err(Error::PartialBlock { len: 31 })
        );
    }

    #[test]
    fn padded_decryption_of_nothing_is_an_error() {
        let cipher = Aes128::new(&[5; 16]);
        assert_eq!(
            cbc_decrypt(&cipher, &[0; 16], &[], Padding::Pkcs7),
            Err(Error::InvalidPadding)
        );
    }
}
