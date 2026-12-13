//! AES-GCM (NIST SP 800-38D).

use alloc::boxed::Box;
use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::aead::{Aead, TAG_SIZE, Tag, release_if};
use crate::stack::wiping_stack;
use crate::{
    Aes128, Aes192, Aes256, Aria128, Aria192, Aria256, BLOCK_SIZE, BlockCipher, Error, Ghash,
};

/// The longest plaintext for one IV: 2^39 − 256 bits (SP 800-38D §5.2.1.1),
/// which keeps the 32-bit block counter from wrapping.
const MAX_PLAINTEXT_LEN: u64 = (1 << 36) - 32;

/// The longest associated data and IV: 2^64 − 1 bits, in whole bytes.
const MAX_AAD_LEN: u64 = (1 << 61) - 1;
const MAX_IV_LEN: u64 = (1 << 61) - 1;

/// The IV length that GCM uses directly as the start of J0, and that TLS and
/// RFC 5116 use.
const DIRECT_IV_LEN: usize = 12;

/// Counter blocks encrypted per call to the block cipher.
const BATCH: usize = 16;

/// The stack a GCM operation may use, in 64-bit words: at least one and a half
/// times the 872 bytes an operation writes below its wipe in the deepest of the
/// three x86-64 builds the depth test measures (`docs/research/residue.md`,
/// "Stack depth").
const STACK_WORDS: usize = 200;

/// GCM over a 128-bit block cipher `C` (NIST SP 800-38D): AES, or ARIA as
/// OpenSSL's `ARIA-128-GCM` and its kin and the TLS 1.2 suites of RFC 6209
/// run it.
///
/// [`Aes128Gcm`] and [`Aes256Gcm`] are the record ciphers of the TLS 1.3
/// suites `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384`. Through the
/// [`Aead`] trait the nonce is 12 bytes and the tag 16, as RFC 5116 and TLS
/// use them. [`AesGcm::encrypt_in_place_detached`] and
/// [`AesGcm::decrypt_in_place_detached`] are the general GCM-AE and GCM-AD of
/// SP 800-38D: an IV of any length from 1 byte, and on decryption a tag of 1
/// to 16 bytes, as `EVP_CTRL_AEAD_SET_TAG` accepts them.
///
/// [`AesGcm::sealer`] encrypts a plaintext that comes in pieces, to the
/// ciphertext and tag the whole would give. Decryption has no such form: it
/// checks the tag before it releases any plaintext, so it takes the whole
/// ciphertext.
///
/// The hash key H and the expanded AES key each live in one heap
/// allocation, so moving the value copies pointers, and they are zeroized on
/// drop. Building the value and every operation run under a stack wipe.
///
/// ```
/// use oxi_ssl_symm::{Aead, Aes128Gcm};
///
/// let gcm = Aes128Gcm::new(&[0; 16]);
/// // The GCM specification's test case 2: one zero block, zero IV.
/// let sealed = gcm.seal(&[0; 12], b"", &[0; 16])?;
/// assert_eq!(sealed[..4], [0x03, 0x88, 0xda, 0xce]);
/// assert_eq!(sealed[16..20], [0xab, 0x6e, 0x47, 0xd4]);
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
pub struct AesGcm<C> {
    cipher: C,
    /// GHASH under H = E_K(0^128), with nothing absorbed.
    ghash: Ghash,
}

/// AES-GCM with a 16-byte key.
pub type Aes128Gcm = AesGcm<Aes128>;
/// AES-GCM with a 24-byte key.
pub type Aes192Gcm = AesGcm<Aes192>;
/// AES-GCM with a 32-byte key.
pub type Aes256Gcm = AesGcm<Aes256>;
/// ARIA-GCM with a 16-byte key.
pub type Aria128Gcm = AesGcm<Aria128>;
/// ARIA-GCM with a 24-byte key.
pub type Aria192Gcm = AesGcm<Aria192>;
/// ARIA-GCM with a 32-byte key.
pub type Aria256Gcm = AesGcm<Aria256>;

impl<C: BlockCipher> AesGcm<C> {
    /// GCM over an expanded key, such as an [`crate::Aes`] chosen at run time.
    pub fn with_cipher(cipher: C) -> Self {
        wiping_stack::<STACK_WORDS, _>(|| Self::build(cipher))
    }

    /// GCM over `cipher` with H = E_K(0^128), built in place, without the
    /// stack wipe.
    fn build(cipher: C) -> Self {
        let mut h = [[0u8; BLOCK_SIZE]];
        cipher.encrypt_blocks(&mut h);
        let ghash = Ghash::with_key(&h[0]);
        h.zeroize();
        Self { cipher, ghash }
    }

    /// GCM-AE (SP 800-38D §7.1): encrypt `buffer` in place and return the
    /// 16-byte tag over `aad` and the ciphertext. A shorter tag is its first
    /// bytes.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidNonceLength`] for an empty IV, and
    /// [`Error::MessageTooLong`] for a plaintext over 2^36 − 32 bytes. On
    /// error `buffer` is unchanged.
    pub fn encrypt_in_place_detached(
        &self,
        iv: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<Tag, Error> {
        check_lengths(iv.len(), aad.len(), buffer.len())?;
        Ok(wiping_stack::<STACK_WORDS, _>(|| {
            let mut j0 = [0u8; BLOCK_SIZE];
            pre_counter_block(&self.ghash, iv, &mut j0);
            let mut tag = [0u8; BLOCK_SIZE];
            self.gctr(&j0, buffer, &mut tag);
            j0.zeroize();
            self.hash(aad, buffer, &mut tag);
            Tag::from(tag)
        }))
    }

    /// GCM-AE (SP 800-38D §7.1) of a plaintext that comes in pieces: a
    /// [`GcmSealer`] under this key, `iv` and `aad`, which encrypts each
    /// piece in place as it comes ([`GcmSealer::update`]) and gives the tag
    /// at the end ([`GcmSealer::finish`]). However the plaintext is split,
    /// the ciphertext and tag are those [`AesGcm::encrypt_in_place_detached`]
    /// gives for the whole.
    ///
    /// There is no decryption in pieces: [`AesGcm::decrypt_in_place_detached`]
    /// checks the tag before it releases any plaintext, which a decryption
    /// that hands back each piece as it comes could not do.
    ///
    /// ```
    /// use oxi_ssl_symm::Aes128Gcm;
    ///
    /// let mut whole = *b"attack at dawn, then retreat";
    /// let tag = Aes128Gcm::new(&[7; 16]).encrypt_in_place_detached(&[1; 12], b"hdr", &mut whole)?;
    ///
    /// let mut pieces = *b"attack at dawn, then retreat";
    /// let mut sealer = Aes128Gcm::new(&[7; 16]).sealer(&[1; 12], b"hdr")?;
    /// let (first, rest) = pieces.split_at_mut(5);
    /// sealer.update(first)?;
    /// sealer.update(rest)?;
    /// assert_eq!(sealer.finish(), tag);
    /// assert_eq!(pieces, whole);
    /// # Ok::<(), oxi_ssl_symm::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::InvalidNonceLength`] for an empty IV, and
    /// [`Error::MessageTooLong`] for associated data over 2^61 − 1 bytes.
    pub fn sealer(mut self, iv: &[u8], aad: &[u8]) -> Result<GcmSealer<C>, Error> {
        check_lengths(iv.len(), aad.len(), 0)?;
        let mut secrets = Box::new(SealerSecrets {
            j0: [0; BLOCK_SIZE],
            mask: [0; BLOCK_SIZE],
            block: [0; BLOCK_SIZE],
        });
        wiping_stack::<STACK_WORDS, _>(|| {
            seal_start(&self.cipher, &mut self.ghash, &mut secrets, iv, aad);
        });
        Ok(GcmSealer {
            gcm: self,
            secrets,
            aad_len: aad.len() as u64,
            text_len: 0,
        })
    }

    /// GCM-AD (SP 800-38D §7.2): check `tag`, which may be 1 to 16 bytes,
    /// against `aad` and the ciphertext in `buffer`, and decrypt `buffer` in
    /// place.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidNonceLength`] for an empty IV,
    /// [`Error::InvalidTagLength`] for a tag outside 1 to 16 bytes,
    /// [`Error::MessageTooLong`] for a ciphertext over 2^36 − 32 bytes, and
    /// [`Error::AuthenticationFailed`] when the tag does not match; then
    /// `buffer` is all zeros.
    pub fn decrypt_in_place_detached(
        &self,
        iv: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag_bytes: &[u8],
    ) -> Result<(), Error> {
        check_lengths(iv.len(), aad.len(), buffer.len())?;
        if !(1..=TAG_SIZE).contains(&tag_bytes.len()) {
            return Err(Error::InvalidTagLength {
                len: tag_bytes.len(),
            });
        }
        wiping_stack::<STACK_WORDS, _>(|| {
            let mut j0 = [0u8; BLOCK_SIZE];
            pre_counter_block(&self.ghash, iv, &mut j0);
            // The tag of a forged ciphertext is a forgery, so it is wiped
            // after the comparison.
            let mut expected = [0u8; BLOCK_SIZE];
            self.hash(aad, buffer, &mut expected);
            self.gctr(&j0, buffer, &mut expected);
            j0.zeroize();
            let valid = expected[..tag_bytes.len()].ct_eq(tag_bytes);
            expected.zeroize();
            release_if(valid, buffer)
        })
    }

    /// `tag` ⊕= S, where
    /// S = GHASH_H(A || 0^v || C || 0^u || [len(A)]_64 || [len(C)]_64).
    fn hash(&self, aad: &[u8], ciphertext: &[u8], tag: &mut [u8; BLOCK_SIZE]) {
        let mut y = self.ghash.start();
        y.update_padded(aad);
        y.update_padded(ciphertext);
        y.update_padded(&lengths_block(aad.len() as u64, ciphertext.len() as u64));
        y.xor_into(tag);
    }

    /// GCTR_K(inc32(J0), data) in place (SP 800-38D §6.5), and `tag` ⊕=
    /// E_K(J0), which rides in the first batch of counter blocks.
    fn gctr(&self, j0: &[u8; BLOCK_SIZE], mut data: &mut [u8], tag: &mut [u8; BLOCK_SIZE]) {
        let mut counter = u32::from_be_bytes([j0[12], j0[13], j0[14], j0[15]]);
        let mut blocks = [[0u8; BLOCK_SIZE]; BATCH];
        let mut skip = 1;
        loop {
            let count = (skip + data.len().div_ceil(BLOCK_SIZE)).min(BATCH);
            for block in &mut blocks[..count] {
                block[..12].copy_from_slice(&j0[..12]);
                block[12..].copy_from_slice(&counter.to_be_bytes());
                counter = counter.wrapping_add(1);
            }
            self.cipher.encrypt_blocks(&mut blocks[..count]);
            if skip == 1 {
                for (byte, mask) in tag.iter_mut().zip(&blocks[0]) {
                    *byte ^= mask;
                }
            }
            let keystream = blocks[skip..count].as_flattened();
            let used = keystream.len().min(data.len());
            for (byte, key) in data[..used].iter_mut().zip(keystream) {
                *byte ^= key;
            }
            data = &mut data[used..];
            skip = 0;
            if data.is_empty() {
                break;
            }
        }
        blocks.zeroize();
        counter.zeroize();
    }
}

fn check_lengths(iv_len: usize, aad_len: usize, text_len: usize) -> Result<(), Error> {
    if iv_len == 0 || iv_len as u64 > MAX_IV_LEN {
        return Err(Error::InvalidNonceLength { len: iv_len });
    }
    if text_len as u64 > MAX_PLAINTEXT_LEN || aad_len as u64 > MAX_AAD_LEN {
        return Err(Error::MessageTooLong);
    }
    Ok(())
}

/// [len(A)]_64 || [len(C)]_64, lengths in bits.
fn lengths_block(aad_len: u64, text_len: u64) -> [u8; BLOCK_SIZE] {
    let mut block = [0u8; BLOCK_SIZE];
    block[..8].copy_from_slice(&(aad_len * 8).to_be_bytes());
    block[8..].copy_from_slice(&(text_len * 8).to_be_bytes());
    block
}

/// The pre-counter block J0 (SP 800-38D §7.1 step 2) for `iv` under
/// `ghash`'s H, written to `j0`, which holds zeros.
fn pre_counter_block(ghash: &Ghash, iv: &[u8], j0: &mut [u8; BLOCK_SIZE]) {
    if iv.len() == DIRECT_IV_LEN {
        j0[..DIRECT_IV_LEN].copy_from_slice(iv);
        j0[BLOCK_SIZE - 1] = 1;
    } else {
        let mut y = ghash.start();
        y.update_padded(iv);
        y.update_padded(&lengths_block(0, iv.len() as u64));
        y.xor_into(j0);
    }
}

macro_rules! gcm_over {
    ($cipher:ty, $key_len:literal) => {
        impl AesGcm<$cipher> {
            #[doc = concat!("Expand a ", $key_len, "-byte key.")]
            pub fn new(key: &[u8; $key_len]) -> Self {
                wiping_stack::<STACK_WORDS, _>(|| Self::build(<$cipher>::new(key)))
            }
        }

        impl Aead for AesGcm<$cipher> {
            const KEY_LEN: usize = $key_len;
            const NONCE_LEN: usize = DIRECT_IV_LEN;
            const TAG_LEN: usize = TAG_SIZE;

            fn seal_in_place_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                buffer: &mut [u8],
            ) -> Result<Tag, Error> {
                check_nonce(nonce)?;
                self.encrypt_in_place_detached(nonce, aad, buffer)
            }

            fn open_in_place_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                buffer: &mut [u8],
                tag: &Tag,
            ) -> Result<(), Error> {
                check_nonce(nonce)?;
                self.decrypt_in_place_detached(nonce, aad, buffer, tag.as_bytes())
            }
        }
    };
}

gcm_over!(Aes128, 16);
gcm_over!(Aes192, 24);
gcm_over!(Aes256, 32);
gcm_over!(Aria128, 16);
gcm_over!(Aria192, 24);
gcm_over!(Aria256, 32);

fn check_nonce(nonce: &[u8]) -> Result<(), Error> {
    if nonce.len() != DIRECT_IV_LEN {
        return Err(Error::InvalidNonceLength { len: nonce.len() });
    }
    Ok(())
}

impl<C> fmt::Debug for AesGcm<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesGcm").finish_non_exhaustive()
    }
}

/// What a [`GcmSealer`] keeps between pieces, in one heap allocation,
/// zeroized on drop.
struct SealerSecrets {
    /// The pre-counter block J0, whose last word the counter blocks count
    /// up from.
    j0: [u8; BLOCK_SIZE],
    /// E_K(J0), which masks the tag.
    mask: [u8; BLOCK_SIZE],
    /// The block the pieces so far end in: its ciphertext, then the
    /// keystream for the rest of it.
    block: [u8; BLOCK_SIZE],
}

impl Drop for SealerSecrets {
    fn drop(&mut self) {
        self.j0.zeroize();
        self.mask.zeroize();
        self.block.zeroize();
    }
}

/// GCM-AE (SP 800-38D §7.1) of a plaintext that comes in pieces, from
/// [`AesGcm::sealer`].
///
/// Each [`GcmSealer::update`] encrypts its piece in place, every byte of it,
/// and [`GcmSealer::finish`] gives the tag. The key, H, the running GHASH
/// value, J0, E_K(J0) and the keystream of a block a piece ended inside live
/// in heap allocations that are zeroized on drop, and every step runs under
/// a stack wipe. The lengths so far are public.
pub struct GcmSealer<C> {
    /// The key and H; the GHASH value of the associated data and the
    /// ciphertext so far runs in `gcm.ghash`.
    gcm: AesGcm<C>,
    secrets: Box<SealerSecrets>,
    aad_len: u64,
    /// The bytes encrypted so far.
    text_len: u64,
}

impl<C: BlockCipher> GcmSealer<C> {
    /// Encrypt the next piece of the plaintext in place.
    ///
    /// # Errors
    ///
    /// [`Error::MessageTooLong`] when the pieces would come to more than
    /// 2^36 − 32 bytes; then `buffer` is unchanged.
    pub fn update(&mut self, buffer: &mut [u8]) -> Result<(), Error> {
        let text_len = self.text_len.saturating_add(buffer.len() as u64);
        if text_len > MAX_PLAINTEXT_LEN {
            return Err(Error::MessageTooLong);
        }
        let Self {
            gcm,
            secrets,
            text_len: done,
            ..
        } = self;
        wiping_stack::<STACK_WORDS, _>(|| {
            seal_update(&gcm.cipher, &mut gcm.ghash, secrets, *done, buffer);
        });
        self.text_len = text_len;
        Ok(())
    }

    /// The tag over the associated data and the ciphertext of every piece.
    /// A shorter tag is its first bytes.
    pub fn finish(mut self) -> Tag {
        let mut tag = [0u8; BLOCK_SIZE];
        let Self {
            gcm,
            secrets,
            aad_len,
            text_len,
        } = &mut self;
        wiping_stack::<STACK_WORDS, _>(|| {
            seal_finish(&mut gcm.ghash, secrets, *aad_len, *text_len, &mut tag);
        });
        Tag::from(tag)
    }
}

impl<C> fmt::Debug for GcmSealer<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcmSealer").finish_non_exhaustive()
    }
}

/// A sealer's start: J0 and E_K(J0) for `iv`, and the associated data into
/// `ghash`, which holds H and nothing absorbed. Not generic and kept out of
/// line: a root of the constant-time scan (symm-aes-gcm.scan).
#[inline(never)]
fn seal_start(
    cipher: &dyn BlockCipher,
    ghash: &mut Ghash,
    secrets: &mut SealerSecrets,
    iv: &[u8],
    aad: &[u8],
) {
    pre_counter_block(ghash, iv, &mut secrets.j0);
    secrets.mask = secrets.j0;
    cipher.encrypt_blocks(core::slice::from_mut(&mut secrets.mask));
    ghash.absorb_padded(aad);
}

/// GCTR (SP 800-38D §6.5) over `data`, the piece of the plaintext that
/// starts `done` bytes in, in place, and the ciphertext's whole blocks into
/// `ghash`. A block the pieces so far end inside is finished with the
/// keystream kept for it; a block this piece ends inside keeps its
/// ciphertext and the rest of its keystream in `secrets.block`. Not generic
/// and kept out of line: a root of the constant-time scan
/// (symm-aes-gcm.scan).
#[inline(never)]
fn seal_update(
    cipher: &dyn BlockCipher,
    ghash: &mut Ghash,
    secrets: &mut SealerSecrets,
    done: u64,
    data: &mut [u8],
) {
    let SealerSecrets { j0, block, .. } = secrets;
    let used = (done % BLOCK_SIZE as u64) as usize;
    let take = if used > 0 {
        data.len().min(BLOCK_SIZE - used)
    } else {
        0
    };
    let (head, rest) = data.split_at_mut(take);
    if used > 0 {
        for (byte, kept) in head.iter_mut().zip(&mut block[used..]) {
            *byte ^= *kept;
            *kept = *byte;
        }
        if used + take < BLOCK_SIZE {
            return;
        }
        ghash.absorb_padded(&block[..]);
    }
    // The next block of the message is the first that no piece has
    // reached; its counter block is inc32 of J0 that many times and once
    // more.
    let mut counter = u32::from_be_bytes([j0[12], j0[13], j0[14], j0[15]])
        .wrapping_add(1)
        .wrapping_add(done.div_ceil(BLOCK_SIZE as u64) as u32);
    let mut blocks = [[0u8; BLOCK_SIZE]; BATCH];
    for chunk in rest.chunks_mut(BATCH * BLOCK_SIZE) {
        let count = chunk.len().div_ceil(BLOCK_SIZE);
        for counter_block in &mut blocks[..count] {
            counter_block[..12].copy_from_slice(&j0[..12]);
            counter_block[12..].copy_from_slice(&counter.to_be_bytes());
            counter = counter.wrapping_add(1);
        }
        cipher.encrypt_blocks(&mut blocks[..count]);
        for (byte, key) in chunk.iter_mut().zip(blocks.as_flattened()) {
            *byte ^= key;
        }
        let whole = chunk.len() - chunk.len() % BLOCK_SIZE;
        ghash.absorb_padded(&chunk[..whole]);
        let tail = chunk.len() - whole;
        if tail > 0 {
            block[..tail].copy_from_slice(&chunk[whole..]);
            block[tail..].copy_from_slice(&blocks[count - 1][tail..]);
        }
    }
    blocks.zeroize();
    counter.zeroize();
}

/// The tag: the last partial block of ciphertext, padded, and the lengths
/// into `ghash`, then its value ⊕ E_K(J0), written to `tag`. Not generic and
/// kept out of line: a root of the constant-time scan (symm-aes-gcm.scan).
#[inline(never)]
fn seal_finish(
    ghash: &mut Ghash,
    secrets: &mut SealerSecrets,
    aad_len: u64,
    text_len: u64,
    tag: &mut [u8; BLOCK_SIZE],
) {
    let used = (text_len % BLOCK_SIZE as u64) as usize;
    ghash.absorb_padded(&secrets.block[..used]);
    ghash.absorb_padded(&lengths_block(aad_len, text_len));
    ghash.finish_into(tag);
    for (byte, mask) in tag.iter_mut().zip(&secrets.mask) {
        *byte ^= mask;
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{MAX_AAD_LEN, MAX_PLAINTEXT_LEN, check_lengths};
    use crate::testing::TestRng;
    use crate::{Aes, Aes128Gcm, AesGcm, Aria192Gcm, Error};

    fn gcm(key: &[u8]) -> AesGcm<Aes> {
        AesGcm::with_cipher(Aes::new(key).unwrap())
    }

    /// Every key size and IV lengths that take J0 directly (12 bytes) and
    /// through GHASH (the others), messages around one block, the 16-block
    /// batch and many batches, each cut at random points three ways: the
    /// pieces encrypt to the whole message's ciphertext and the sealer gives
    /// its tag.
    #[test]
    fn every_split_seals_to_the_whole_message() {
        let mut rng = TestRng(21);
        let mut lengths: Vec<usize> = (0..=70).collect();
        lengths.extend([255, 256, 257, 511, 4095, 4096, 4097, 10_000]);
        for key_len in [16, 24, 32] {
            let key = rng.bytes(key_len);
            for iv_len in [1, 12, 13, 60] {
                let iv = rng.bytes(iv_len);
                for &len in &lengths {
                    let aad = rng.bytes(len % 23);
                    let plaintext = rng.bytes(len);
                    let mut whole = plaintext.clone();
                    let tag = gcm(&key)
                        .encrypt_in_place_detached(&iv, &aad, &mut whole)
                        .unwrap();
                    for _ in 0..3 {
                        let cuts = rng.pieces(len);
                        let mut pieces = plaintext.clone();
                        let mut sealer = gcm(&key).sealer(&iv, &aad).unwrap();
                        let mut rest = pieces.as_mut_slice();
                        for &cut in &cuts {
                            let (piece, after) = rest.split_at_mut(cut);
                            sealer.update(piece).unwrap();
                            rest = after;
                        }
                        let at = alloc::format!("{key_len}-byte key, {iv_len}-byte IV, {cuts:?}");
                        assert_eq!(pieces, whole, "{at}");
                        assert_eq!(sealer.finish(), tag, "{at}");
                    }
                }
            }
        }
    }

    /// The sealer runs over any 128-bit block cipher the one-shot GCM does.
    #[test]
    fn aria_gcm_seals_in_pieces_too() {
        let mut rng = TestRng(22);
        let key: [u8; 24] = rng.bytes(24).try_into().unwrap();
        let plaintext = rng.bytes(1000);
        let mut whole = plaintext.clone();
        let tag = Aria192Gcm::new(&key)
            .encrypt_in_place_detached(&[3; 12], b"aad", &mut whole)
            .unwrap();
        let mut pieces = plaintext;
        let mut sealer = Aria192Gcm::new(&key).sealer(&[3; 12], b"aad").unwrap();
        let (first, second) = pieces.split_at_mut(333);
        sealer.update(first).unwrap();
        sealer.update(second).unwrap();
        assert_eq!(pieces, whole);
        assert_eq!(sealer.finish(), tag);
    }

    #[test]
    fn a_sealer_refuses_an_empty_iv() {
        assert_eq!(
            Aes128Gcm::new(&[0; 16]).sealer(&[], b"").map(drop),
            Err(Error::InvalidNonceLength { len: 0 })
        );
    }

    /// 64 GB cannot be encrypted in a test, so the sealer is set two blocks
    /// short of the limit, at a block boundary: a piece that would pass it
    /// is refused and left as it was, and pieces up to it are encrypted.
    #[test]
    fn pieces_past_the_plaintext_limit_are_refused() {
        let mut sealer = Aes128Gcm::new(&[0; 16]).sealer(&[0; 12], b"").unwrap();
        sealer.text_len = MAX_PLAINTEXT_LEN - 32;
        let mut buffer = [7u8; 33];
        assert_eq!(sealer.update(&mut buffer), Err(Error::MessageTooLong));
        assert_eq!(buffer, [7; 33]);
        sealer.update(&mut buffer[..32]).unwrap();
        assert_ne!(buffer[..32], [7; 32]);
        assert_eq!(sealer.update(&mut []), Ok(()));
        assert_eq!(sealer.update(&mut buffer[32..]), Err(Error::MessageTooLong));
        assert_eq!(buffer[32], 7);
    }

    /// Buffers of 64 GB and more cannot be allocated in a test, so the limits
    /// are checked at their boundaries through the lengths alone.
    #[test]
    fn plaintext_limit_is_two_to_the_39_minus_256_bits() {
        assert_eq!(MAX_PLAINTEXT_LEN * 8, (1 << 39) - 256);
        let Ok(max) = usize::try_from(MAX_PLAINTEXT_LEN) else {
            // No length a 32-bit usize holds reaches the cap.
            assert_eq!(check_lengths(12, 0, usize::MAX), Ok(()));
            return;
        };
        assert_eq!(check_lengths(12, 0, max), Ok(()));
        assert_eq!(check_lengths(12, 0, max + 1), Err(Error::MessageTooLong));
    }

    #[test]
    fn aad_limit_is_two_to_the_64_minus_1_bits() {
        let Ok(max) = usize::try_from(MAX_AAD_LEN) else {
            assert_eq!(check_lengths(12, usize::MAX, 0), Ok(()));
            return;
        };
        assert_eq!(check_lengths(12, max, 0), Ok(()));
        assert_eq!(check_lengths(12, max + 1, 0), Err(Error::MessageTooLong));
    }

    #[test]
    fn an_empty_iv_is_refused() {
        let gcm = Aes128Gcm::new(&[0; 16]);
        let mut buffer = [7; 4];
        assert_eq!(
            gcm.encrypt_in_place_detached(&[], b"", &mut buffer),
            Err(Error::InvalidNonceLength { len: 0 })
        );
        assert_eq!(buffer, [7; 4]);
    }

    #[test]
    fn a_one_byte_iv_is_accepted() {
        let gcm = Aes128Gcm::new(&[0; 16]);
        let mut buffer = [7; 4];
        let tag = gcm
            .encrypt_in_place_detached(&[1], b"", &mut buffer)
            .unwrap();
        gcm.decrypt_in_place_detached(&[1], b"", &mut buffer, tag.as_bytes())
            .unwrap();
        assert_eq!(buffer, [7; 4]);
    }

    #[test]
    fn tags_outside_one_to_sixteen_bytes_are_refused() {
        let gcm = Aes128Gcm::new(&[0; 16]);
        for len in [0, 17] {
            assert_eq!(
                gcm.decrypt_in_place_detached(&[0; 12], b"", &mut [0; 4], &[0; 17][..len]),
                Err(Error::InvalidTagLength { len })
            );
        }
    }

    /// A truncated tag is the first bytes of the full tag; one wrong bit in
    /// it still fails.
    #[test]
    fn truncated_tags_check_the_leading_bytes() {
        let gcm = Aes128Gcm::new(&[3; 16]);
        let mut buffer = [5; 20];
        let tag = gcm
            .encrypt_in_place_detached(&[9; 12], b"a", &mut buffer)
            .unwrap();
        let ciphertext = buffer;
        for len in 1..=16 {
            let mut opened = ciphertext;
            gcm.decrypt_in_place_detached(&[9; 12], b"a", &mut opened, &tag.as_bytes()[..len])
                .unwrap();
            assert_eq!(opened, [5; 20], "{len}-byte tag");
            let mut wrong = tag.as_bytes()[..len].to_vec();
            wrong[len - 1] ^= 0x80;
            let mut opened = ciphertext;
            assert_eq!(
                gcm.decrypt_in_place_detached(&[9; 12], b"a", &mut opened, &wrong),
                Err(Error::AuthenticationFailed),
                "{len}-byte tag"
            );
            assert_eq!(opened, [0; 20], "{len}-byte tag");
        }
    }
}
