//! CBC mode (NIST SP 800-38A §6.2) with PKCS#7 padding or none, over 16-byte
//! and 8-byte block ciphers.
//!
//! The streaming types emit output the way `openssl enc` does: every whole
//! block as soon as it is known, except that a padded decryption holds back
//! the last whole block while it might be the final one. So on an error the
//! output so far matches what `openssl enc` writes before it fails.

use alloc::boxed::Box;
use alloc::vec::Vec;

use subtle::{Choice, ConstantTimeEq, ConstantTimeGreater};
use zeroize::Zeroize;

use crate::{BLOCK_SIZE, BlockCipher, Error};

/// Whole blocks decrypted per call to the block cipher.
const BATCH: usize = 16;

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

/// For each plaintext block P_i, C_i = CIPH(P_i ⊕ C_{i−1}), computed in
/// `chain`, which holds C_{i−1} and is left holding the last C_i, and
/// appended to `output`.
#[inline(always)]
fn encrypt_body<const N: usize>(
    cipher: &dyn BlockCipher<N>,
    chain: &mut [u8; N],
    blocks: &[[u8; N]],
    output: &mut Vec<u8>,
) {
    for block in blocks {
        for (byte, plain) in chain.iter_mut().zip(block) {
            *byte ^= plain;
        }
        cipher.encrypt_blocks(core::slice::from_mut(chain));
        output.extend_from_slice(chain);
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
            for batch in blocks.chunks(BATCH) {
                self.decrypt(batch, output);
            }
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
        let (valid, pad) = padding_length(&*self.held);
        release_unpadded(valid, &*self.held, pad, output)
    }

    fn release_held(&mut self, output: &mut Vec<u8>) {
        if self.holding {
            output.extend_from_slice(&*self.held);
            self.holding = false;
        }
    }

    /// Decrypt up to [`BATCH`] whole ciphertext blocks at once.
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

/// Decrypt up to [`BATCH`] whole ciphertext blocks: P_i = DECIPH(C_i) ⊕
/// C_{i−1}, with `chain` holding the C_{i−1} of the first and left holding
/// the last C_i. A block held back before is no longer the last, so it goes
/// to `output` first; then the plaintext goes to `output`, except that with
/// `pkcs7` the last block is held back in `held` for the padding check.
#[inline(always)]
fn decrypt_body<const N: usize>(
    cipher: &dyn BlockCipher<N>,
    chain: &mut [u8; N],
    held: &mut [u8; N],
    holding: &mut bool,
    pkcs7: bool,
    ciphertext: &[[u8; N]],
    output: &mut Vec<u8>,
) {
    let count = ciphertext.len();
    let mut plain = [[0u8; N]; BATCH];
    plain[..count].copy_from_slice(ciphertext);
    cipher.decrypt_blocks(&mut plain[..count]);
    for (i, block) in plain[..count].iter_mut().enumerate() {
        let previous = if i == 0 { &*chain } else { &ciphertext[i - 1] };
        for (byte, chain) in block.iter_mut().zip(previous) {
            *byte ^= chain;
        }
    }
    *chain = ciphertext[count - 1];
    if *holding {
        output.extend_from_slice(held);
    }
    if pkcs7 {
        output.extend_from_slice(plain[..count - 1].as_flattened());
        held.copy_from_slice(&plain[count - 1]);
    } else {
        output.extend_from_slice(plain[..count].as_flattened());
    }
    *holding = pkcs7;
    plain.zeroize();
}

/// The CBC cores for one block size: [`encrypt_body`] and [`decrypt_body`]
/// out of line, so each is in the library's code whatever cipher a caller
/// picks.
macro_rules! cores {
    ($n:expr; $encrypt:ident, $decrypt:ident) => {
        #[inline(never)]
        pub(crate) fn $encrypt(
            cipher: &dyn BlockCipher<{ $n }>,
            chain: &mut [u8; $n],
            blocks: &[[u8; $n]],
            output: &mut Vec<u8>,
        ) {
            encrypt_body(cipher, chain, blocks, output);
        }

        #[inline(never)]
        pub(crate) fn $decrypt(
            cipher: &dyn BlockCipher<{ $n }>,
            chain: &mut [u8; $n],
            held: &mut [u8; $n],
            holding: &mut bool,
            pkcs7: bool,
            ciphertext: &[[u8; $n]],
            output: &mut Vec<u8>,
        ) {
            decrypt_body(cipher, chain, held, holding, pkcs7, ciphertext, output);
        }
    };
}

cores!(BLOCK_SIZE; cbc_encrypt_blocks, cbc_decrypt_blocks);
cores!(8; cbc_encrypt_blocks_64, cbc_decrypt_blocks_64);

impl<C, const N: usize> Drop for CbcDecryptor<C, N> {
    fn drop(&mut self) {
        self.held.zeroize();
    }
}

/// Whether `block`, the last block of a decryption, ends in valid PKCS#7
/// padding, and the padding's length, in constant time: every byte is
/// examined whatever the padding value. The block's length is public.
#[inline(never)]
fn padding_length(block: &[u8]) -> (Choice, usize) {
    let Some(&pad) = block.last() else {
        return (Choice::from(0), 0);
    };
    let len = block.len() as u8;
    let mut valid = !pad.ct_eq(&0) & !pad.ct_gt(&len);
    for (i, byte) in block.iter().enumerate() {
        let from_end = len - i as u8;
        let in_padding = !from_end.ct_gt(&pad);
        valid &= !in_padding | byte.ct_eq(&pad);
    }
    (valid, usize::from(pad))
}

/// Append `block` without its `pad` bytes of padding when the padding is
/// `valid`. Decryption reveals whether the padding is valid by failing, and
/// the padding's length by the plaintext's, so this branch is the one
/// place CBC decryption declassifies.
#[inline(never)]
fn release_unpadded(
    valid: Choice,
    block: &[u8],
    pad: usize,
    output: &mut Vec<u8>,
) -> Result<(), Error> {
    if bool::from(valid) {
        output.extend_from_slice(&block[..block.len() - pad]);
        Ok(())
    } else {
        Err(Error::InvalidPadding)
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
        BATCH, CbcDecryptor, CbcEncryptor, Padding, cbc_decrypt, cbc_encrypt, padding_length,
    };
    use crate::testing::TestRng;
    use crate::{Aes128, BLOCK_SIZE, Error};

    #[test]
    fn padding_length_accepts_exactly_the_valid_pkcs7_endings() {
        for pad in 0..=255u8 {
            for prefix in [0u8, 0x10, 0xff] {
                let mut block = [prefix; 16];
                let count = usize::from(pad).clamp(1, 16);
                block[16 - count..].fill(pad);
                let (valid, len) = padding_length(&block);
                let expected = (1..=16).contains(&pad);
                assert_eq!(bool::from(valid), expected, "pad {pad}, prefix {prefix}");
                if expected {
                    assert_eq!(len, usize::from(pad));
                }
            }
        }
    }

    #[test]
    fn padding_with_one_wrong_byte_is_invalid() {
        for pad in 2..=16u8 {
            for wrong in 16 - usize::from(pad)..15 {
                let mut block = [pad; 16];
                block[wrong] ^= 1;
                assert!(
                    !bool::from(padding_length(&block).0),
                    "pad {pad}, byte {wrong}"
                );
            }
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

    /// Ciphertexts of 17 to 40 blocks decrypt in more than one batch of
    /// [`BATCH`] blocks; the chain must carry from each batch to the next.
    #[test]
    fn decryption_chains_across_batches() {
        let mut rng = TestRng(13);
        let cipher = Aes128::new(&[7; 16]);
        let iv = [3; 16];
        for padding in [Padding::Pkcs7, Padding::None] {
            for blocks in BATCH + 1..=40 {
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
