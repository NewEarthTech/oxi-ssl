//! AES-OCB (RFC 7253), OCB3.

use alloc::boxed::Box;
use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::aead::{Aead, TAG_SIZE, Tag, release_if};
use crate::cmac::xor;
use crate::doubling::double_be;
use crate::stack::wiping_stack;
use crate::{Aes128, Aes192, Aes256, BLOCK_SIZE, BlockCipher, Error};

/// The nonce lengths OpenSSL takes for OCB, 1 to 15 bytes
/// (EVP_EncryptInit(3)); RFC 7253 allows up to 120 bits.
const NONCE_LENS: core::ops::RangeInclusive<usize> = 1..=15;

/// The nonce length of the [`Aead`] impls, OpenSSL's default.
const AEAD_NONCE_LEN: usize = 12;

/// L_i for i = 0 .. 63: the block at index j uses L_ntz(j), and ntz of a
/// nonzero 64-bit index is below 64.
const L_COUNT: usize = 64;

/// Blocks per call to the block cipher.
const BATCH: usize = 16;

/// The stack an OCB call may use, in 64-bit words: at least one and a half
/// times the 1,656 bytes a call writes below its wipe in the deepest of the
/// three x86-64 builds the depth test measures (`docs/research/residue.md`,
/// "Stack depth").
const STACK_WORDS: usize = 362;

/// The key-dependent values of OCB (RFC 7253 §4.1): L_*, L_$, and the L_i.
/// Built in place in one zeroed heap allocation, zeroized on drop.
struct Table {
    l_star: [u8; BLOCK_SIZE],
    l_dollar: [u8; BLOCK_SIZE],
    l: [[u8; BLOCK_SIZE]; L_COUNT],
}

impl Drop for Table {
    fn drop(&mut self) {
        self.l_star.zeroize();
        self.l_dollar.zeroize();
        self.l.zeroize();
    }
}

/// L_* = ENCIPHER(K, zeros(128)), L_$ = double(L_*), L_0 = double(L_$),
/// L_i = double(L_{i−1}), each computed in place.
#[inline(never)]
fn fill_table(cipher: &dyn BlockCipher, table: &mut Table) {
    cipher.encrypt_blocks(core::slice::from_mut(&mut table.l_star));
    table.l_dollar = table.l_star;
    double_be(&mut table.l_dollar);
    let mut previous = table.l_dollar;
    for l in &mut table.l {
        double_be(&mut previous);
        *l = previous;
    }
    previous.zeroize();
}

/// OCB over a block cipher `C` (RFC 7253).
///
/// [`AesOcb::encrypt_in_place_detached`] and
/// [`AesOcb::decrypt_in_place_detached`] take the nonce lengths (1 to 15
/// bytes) and tag lengths (1 to 16 bytes) OpenSSL's `AES-128-OCB` does.
/// Through the [`Aead`] trait the nonce is 12 bytes and the tag 16,
/// OpenSSL's defaults.
///
/// The expanded key and the table of L values live in heap allocations,
/// zeroized on drop. Every operation runs under a stack wipe.
///
/// ```
/// use oxi_ssl_symm::{Aead, Aes128Ocb};
///
/// let ocb = Aes128Ocb::new(&[7; 16]);
/// let sealed = ocb.seal(&[1; 12], b"header", b"attack at dawn")?;
/// assert_eq!(ocb.open(&[1; 12], b"header", &sealed)?, b"attack at dawn");
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
pub struct AesOcb<C> {
    cipher: C,
    table: Box<Table>,
}

/// AES-OCB with a 16-byte key.
pub type Aes128Ocb = AesOcb<Aes128>;
/// AES-OCB with a 24-byte key.
pub type Aes192Ocb = AesOcb<Aes192>;
/// AES-OCB with a 32-byte key.
pub type Aes256Ocb = AesOcb<Aes256>;

impl<C: BlockCipher> AesOcb<C> {
    /// OCB over an expanded key, such as an [`crate::Aes`] chosen at run time.
    pub fn with_cipher(cipher: C) -> Self {
        wiping_stack::<STACK_WORDS, _>(|| Self::build(cipher))
    }

    /// OCB over `cipher` with its L table built in place, without the stack
    /// wipe.
    fn build(cipher: C) -> Self {
        let mut table = Box::new(Table {
            l_star: [0; BLOCK_SIZE],
            l_dollar: [0; BLOCK_SIZE],
            l: [[0; BLOCK_SIZE]; L_COUNT],
        });
        fill_table(&cipher, &mut table);
        Self { cipher, table }
    }

    /// OCB-ENCRYPT (RFC 7253 §4.2): encrypt `buffer` in place and write the
    /// tag over `aad` and the plaintext to `tag`, whose length is the tag
    /// length.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidNonceLength`] unless `nonce` is 1 to 15 bytes, and
    /// [`Error::InvalidTagLength`] unless `tag` is 1 to 16 bytes. On error
    /// `buffer` and `tag` are unchanged.
    pub fn encrypt_in_place_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        check_lengths(nonce.len(), tag.len())?;
        // The formatted nonce is public; the closure takes a copy, not a
        // pointer, so it stays public to the constant-time scan.
        let formatted = format_nonce(nonce, tag.len());
        wiping_stack::<STACK_WORDS, _>(move || {
            ocb_encrypt(&self.cipher, &self.table, &formatted, aad, buffer, tag);
        });
        Ok(())
    }

    /// OCB-DECRYPT (RFC 7253 §4.3): decrypt `buffer` in place and check `tag`
    /// against `aad` and the plaintext.
    ///
    /// # Errors
    ///
    /// As [`AesOcb::encrypt_in_place_detached`], and
    /// [`Error::AuthenticationFailed`] when the tag does not match; then
    /// `buffer` is all zeros.
    pub fn decrypt_in_place_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        check_lengths(nonce.len(), tag.len())?;
        let formatted = format_nonce(nonce, tag.len());
        wiping_stack::<STACK_WORDS, _>(move || {
            ocb_decrypt(&self.cipher, &self.table, &formatted, aad, buffer, tag)
        })
    }
}

fn check_lengths(nonce_len: usize, tag_len: usize) -> Result<(), Error> {
    if !NONCE_LENS.contains(&nonce_len) {
        return Err(Error::InvalidNonceLength { len: nonce_len });
    }
    if !(1..=TAG_SIZE).contains(&tag_len) {
        return Err(Error::InvalidTagLength { len: tag_len });
    }
    Ok(())
}

/// The formatted nonce of RFC 7253 §4.2: num2str(TAGLEN mod 128, 7) ||
/// zeros(120 − bitlen(N)) || 1 || N, for a nonce of 1 to 15 bytes.
fn format_nonce(nonce: &[u8], tag_len: usize) -> [u8; BLOCK_SIZE] {
    let mut formatted = [0u8; BLOCK_SIZE];
    formatted[BLOCK_SIZE - nonce.len()..].copy_from_slice(nonce);
    formatted[BLOCK_SIZE - 1 - nonce.len()] |= 1;
    formatted[0] |= (((8 * tag_len) % 128) as u8) << 1;
    formatted
}

/// Offset_0 from the formatted nonce (RFC 7253 §4.2): encipher it without
/// its last 6 bits as Ktop, stretch Ktop to 192 bits, and take the 128 bits
/// from bit `bottom`, those last 6 bits. The nonce is public, so the shift
/// by `bottom` is too.
fn initial_offset(
    cipher: &dyn BlockCipher,
    nonce: &[u8; BLOCK_SIZE],
    offset: &mut [u8; BLOCK_SIZE],
) {
    let bottom = usize::from(nonce[BLOCK_SIZE - 1] & 0x3f);
    let mut formatted = *nonce;
    formatted[BLOCK_SIZE - 1] &= 0xc0;
    cipher.encrypt_blocks(core::slice::from_mut(&mut formatted));
    let mut stretch = [0u8; BLOCK_SIZE + 8];
    stretch[..BLOCK_SIZE].copy_from_slice(&formatted);
    for i in 0..8 {
        stretch[BLOCK_SIZE + i] = formatted[i] ^ formatted[i + 1];
    }
    let (bytes, bits) = (bottom / 8, bottom % 8);
    for (i, out) in offset.iter_mut().enumerate() {
        let window = u16::from_be_bytes([stretch[i + bytes], stretch[i + bytes + 1]]);
        *out = ((window << bits) >> 8) as u8;
    }
    formatted.zeroize();
    stretch.zeroize();
}

/// The L value for the block at 1-based index `index`: L_ntz(index).
fn l_for(table: &Table, index: u64) -> &[u8; BLOCK_SIZE] {
    &table.l[index.trailing_zeros() as usize % L_COUNT]
}

/// A block padded as OCB pads a final partial block: the bytes, then a one
/// bit, then zeros.
fn padded(partial: &[u8]) -> [u8; BLOCK_SIZE] {
    let mut block = [0u8; BLOCK_SIZE];
    block[..partial.len()].copy_from_slice(partial);
    block[partial.len()] = 0x80;
    block
}

/// HASH(K, A) of RFC 7253 §4.1, written to `sum`.
fn hash(cipher: &dyn BlockCipher, table: &Table, aad: &[u8], sum: &mut [u8; BLOCK_SIZE]) {
    let mut offset = [0u8; BLOCK_SIZE];
    let mut inputs = [[0u8; BLOCK_SIZE]; BATCH];
    let (blocks, partial) = aad.as_chunks::<BLOCK_SIZE>();
    let mut index = 0u64;
    for batch in blocks.chunks(BATCH) {
        for (input, block) in inputs.iter_mut().zip(batch) {
            index += 1;
            xor(&mut offset, l_for(table, index));
            *input = *block;
            xor(input, &offset);
        }
        cipher.encrypt_blocks(&mut inputs[..batch.len()]);
        for input in &inputs[..batch.len()] {
            xor(sum, input);
        }
    }
    if !partial.is_empty() {
        xor(&mut offset, &table.l_star);
        inputs[0] = padded(partial);
        xor(&mut inputs[0], &offset);
        cipher.encrypt_blocks(&mut inputs[..1]);
        xor(sum, &inputs[0]);
    }
    offset.zeroize();
    inputs.zeroize();
}

/// The direction of the full blocks: OCB enciphers them to encrypt and
/// deciphers them to decrypt; the checksum is over the plaintext.
#[derive(Clone, Copy, PartialEq)]
enum Direction {
    Encrypt,
    Decrypt,
}

/// The body of OCB-ENCRYPT and OCB-DECRYPT: transform `data` in place and
/// write Tag before HASH(A) is XORed in, Full = ENCIPHER(K, Checksum ⊕
/// Offset ⊕ L_$), to `full_tag`.
fn crypt(
    cipher: &dyn BlockCipher,
    table: &Table,
    nonce: &[u8; BLOCK_SIZE],
    data: &mut [u8],
    direction: Direction,
    full_tag: &mut [u8; BLOCK_SIZE],
) {
    let mut offset = [0u8; BLOCK_SIZE];
    initial_offset(cipher, nonce, &mut offset);
    let checksum = full_tag;
    checksum.fill(0);
    let mut offsets = [[0u8; BLOCK_SIZE]; BATCH];
    let (blocks, partial) = data.as_chunks_mut::<BLOCK_SIZE>();
    let mut index = 0u64;
    for batch in blocks.chunks_mut(BATCH) {
        let count = batch.len();
        for (block, block_offset) in batch.iter_mut().zip(&mut offsets) {
            index += 1;
            xor(&mut offset, l_for(table, index));
            *block_offset = offset;
            if direction == Direction::Encrypt {
                xor(checksum, block);
            }
            xor(block, &offset);
        }
        match direction {
            Direction::Encrypt => cipher.encrypt_blocks(batch),
            Direction::Decrypt => cipher.decrypt_blocks(batch),
        }
        for (block, block_offset) in batch.iter_mut().zip(&offsets[..count]) {
            xor(block, block_offset);
            if direction == Direction::Decrypt {
                xor(checksum, block);
            }
        }
    }
    if !partial.is_empty() {
        xor(&mut offset, &table.l_star);
        let mut pad = offset;
        cipher.encrypt_blocks(core::slice::from_mut(&mut pad));
        if direction == Direction::Encrypt {
            xor(checksum, &padded(partial));
        }
        for (byte, key) in partial.iter_mut().zip(&pad) {
            *byte ^= key;
        }
        if direction == Direction::Decrypt {
            xor(checksum, &padded(partial));
        }
        pad.zeroize();
    }
    xor(checksum, &offset);
    xor(checksum, &table.l_dollar);
    cipher.encrypt_blocks(core::slice::from_mut(checksum));
    offset.zeroize();
    offsets.zeroize();
}

#[inline(never)]
fn ocb_encrypt(
    cipher: &dyn BlockCipher,
    table: &Table,
    nonce: &[u8; BLOCK_SIZE],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &mut [u8],
) {
    let mut full = [0u8; BLOCK_SIZE];
    crypt(cipher, table, nonce, buffer, Direction::Encrypt, &mut full);
    hash(cipher, table, aad, &mut full);
    tag.copy_from_slice(&full[..tag.len()]);
    full.zeroize();
}

#[inline(never)]
fn ocb_decrypt(
    cipher: &dyn BlockCipher,
    table: &Table,
    nonce: &[u8; BLOCK_SIZE],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8],
) -> Result<(), Error> {
    // The tag of a forged message is a forgery, so it is wiped after the
    // comparison.
    let mut expected = [0u8; BLOCK_SIZE];
    crypt(
        cipher,
        table,
        nonce,
        buffer,
        Direction::Decrypt,
        &mut expected,
    );
    hash(cipher, table, aad, &mut expected);
    let valid = expected[..tag.len()].ct_eq(tag);
    expected.zeroize();
    release_if(valid, buffer)
}

macro_rules! aes_ocb {
    ($cipher:ty, $key_len:literal) => {
        impl AesOcb<$cipher> {
            #[doc = concat!("Expand a ", $key_len, "-byte key and build its L table.")]
            pub fn new(key: &[u8; $key_len]) -> Self {
                wiping_stack::<STACK_WORDS, _>(|| Self::build(<$cipher>::new(key)))
            }
        }

        impl Aead for AesOcb<$cipher> {
            const KEY_LEN: usize = $key_len;
            const NONCE_LEN: usize = AEAD_NONCE_LEN;
            const TAG_LEN: usize = TAG_SIZE;

            fn seal_in_place_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                buffer: &mut [u8],
            ) -> Result<Tag, Error> {
                check_nonce(nonce)?;
                let mut tag = [0u8; TAG_SIZE];
                self.encrypt_in_place_detached(nonce, aad, buffer, &mut tag)?;
                Ok(Tag::from(tag))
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

aes_ocb!(Aes128, 16);
aes_ocb!(Aes192, 24);
aes_ocb!(Aes256, 32);

fn check_nonce(nonce: &[u8]) -> Result<(), Error> {
    if nonce.len() != AEAD_NONCE_LEN {
        return Err(Error::InvalidNonceLength { len: nonce.len() });
    }
    Ok(())
}

impl<C> fmt::Debug for AesOcb<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesOcb").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{Aes128Ocb, check_lengths, format_nonce, initial_offset};
    use crate::{Aes128, Error};

    fn hex<const N: usize>(text: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (byte, pair) in out.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
            *byte = u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap();
        }
        out
    }

    /// The internal values RFC 7253 appendix A lists for its last example:
    /// the L values and Offset_0 (bottom = 15).
    #[test]
    fn table_and_initial_offset_match_rfc_7253_appendix_a() {
        let key = hex::<16>("000102030405060708090A0B0C0D0E0F");
        let ocb = Aes128Ocb::new(&key);
        assert_eq!(ocb.table.l_star, hex("C6A13B37878F5B826F4F8162A1C8D879"));
        assert_eq!(ocb.table.l_dollar, hex("8D42766F0F1EB704DE9F02C54391B075"));
        assert_eq!(ocb.table.l[0], hex("1A84ECDE1E3D6E09BD3E058A8723606D"));
        assert_eq!(ocb.table.l[1], hex("3509D9BC3C7ADC137A7C0B150E46C0DA"));
        let mut offset = [0u8; 16];
        let nonce = format_nonce(&hex::<12>("BBAA9988776655443322110F"), 16);
        initial_offset(&Aes128::new(&key), &nonce, &mut offset);
        assert_eq!(offset, hex("587EF72716EAB6DD3219F8092D517D69"));
    }

    #[test]
    fn nonce_and_tag_lengths_are_those_openssl_takes() {
        assert_eq!(
            check_lengths(0, 16),
            Err(Error::InvalidNonceLength { len: 0 })
        );
        assert_eq!(
            check_lengths(16, 16),
            Err(Error::InvalidNonceLength { len: 16 })
        );
        assert_eq!(
            check_lengths(12, 0),
            Err(Error::InvalidTagLength { len: 0 })
        );
        assert_eq!(
            check_lengths(12, 17),
            Err(Error::InvalidTagLength { len: 17 })
        );
        for nonce_len in 1..=15 {
            for tag_len in 1..=16 {
                assert_eq!(check_lengths(nonce_len, tag_len), Ok(()));
            }
        }
    }

    /// Every nonce and tag length round-trips, across the batch boundary,
    /// and an empty message's tag is checked too (CVE-2026-75803 concerned
    /// OpenSSL's handling of it).
    #[test]
    fn every_nonce_and_tag_length_round_trips() {
        let ocb = Aes128Ocb::new(&[5; 16]);
        for nonce_len in 1..=15 {
            for tag_len in [1, 8, 12, 16] {
                for len in [0, 1, 15, 16, 17, 255, 256, 257, 300] {
                    let nonce = alloc::vec![nonce_len as u8; nonce_len];
                    let mut buffer = alloc::vec![0x3c; len];
                    let mut tag = alloc::vec![0; tag_len];
                    ocb.encrypt_in_place_detached(&nonce, b"ad", &mut buffer, &mut tag)
                        .unwrap();
                    let sealed = buffer.clone();
                    ocb.decrypt_in_place_detached(&nonce, b"ad", &mut buffer, &tag)
                        .unwrap();
                    assert_eq!(buffer, alloc::vec![0x3c; len]);
                    tag[0] ^= 1;
                    let mut buffer = sealed;
                    assert_eq!(
                        ocb.decrypt_in_place_detached(&nonce, b"ad", &mut buffer, &tag),
                        Err(Error::AuthenticationFailed)
                    );
                    assert!(buffer.iter().all(|&byte| byte == 0));
                }
            }
        }
    }
}
