//! Triple-DES key wrap (RFC 3217 §3), OpenSSL's `DES3-WRAP`
//! (`id-alg-CMS3DESwrap`, 1.2.840.113549.1.9.16.3.6).
//!
//! The key and its 8-byte checksum are encrypted in CBC under the
//! key-encryption key and a random IV, the IV is put in front, the whole is
//! reversed, and the result is encrypted again in CBC under a fixed IV.
//! RFC 3217 wraps a 24-byte Triple-DES key and sets its parity first;
//! OpenSSL's cipher, which `openssl enc -des3-wrap` runs, takes a key of any
//! whole number of 8-byte blocks and leaves its parity alone, and
//! [`DesEde3Wrap`] does what OpenSSL does. CMS sets the parity before it
//! wraps. The wrapping is 16 bytes longer than the key.
//!
//! The checksum is the first 8 bytes of the key's SHA-1 (RFC 3217 §2).
//! SHA-1 lives in oxi-ssl-hash, which builds on this crate, so the caller
//! hands it in as a [`KeyChecksum`]. Unwrapping compares the checksums in
//! constant time and on a mismatch zeroes what it decrypted and returns no
//! key.

use alloc::vec::Vec;

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::aead::release_if;
use crate::stack::wiping_stack;
use crate::{DesEde3, Error, cbc_decrypt_in_place, cbc_encrypt_in_place};

/// Triple DES's block, and the size of the IV and the checksum.
const BLOCK: usize = 8;

/// The IV of the outer CBC pass, RFC 3217 §3.1 step 8.
pub const DES3_WRAP_IV: [u8; BLOCK] = [0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05];

/// RFC 3217 §2's key checksum: writes the first 8 bytes of the SHA-1 of
/// `key` to `checksum`.
pub type KeyChecksum = fn(key: &[u8], checksum: &mut [u8; BLOCK]);

/// The stack a wrap or unwrap may use, in 64-bit words: at least one and a half
/// times the 864 bytes a wrap or unwrap writes with the checksum SHA-1
/// computes, which runs in the same frames, below its wipe in the deepest of
/// the three x86-64 builds the depth test measures (`docs/research/residue.md`,
/// "Stack depth").
const STACK_WORDS: usize = 240;

/// Triple-DES key wrap under a key-encryption key, as `openssl enc
/// -des3-wrap` runs it.
///
/// ```
/// use oxi_ssl_symm::DesEde3Wrap;
///
/// // A stand-in checksum for the example; RFC 3217 takes SHA-1's first 8 bytes.
/// fn checksum(key: &[u8], out: &mut [u8; 8]) {
///     *out = [0; 8];
///     for (i, byte) in key.iter().enumerate() {
///         out[i % 8] ^= byte;
///     }
/// }
/// let wrap = DesEde3Wrap::new(&[0x25; 24], checksum);
/// let wrapped = wrap.wrap(b"sixteen byte key", &[1; 8])?;
/// assert_eq!(wrapped.len(), 32);
/// assert_eq!(wrap.unwrap(&wrapped)?, b"sixteen byte key");
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
pub struct DesEde3Wrap {
    cipher: DesEde3,
    checksum: KeyChecksum,
}

impl DesEde3Wrap {
    /// The wrap under the 24-byte key-encryption key `kek`, with RFC 3217's
    /// checksum computed by `checksum`.
    pub fn new(kek: &[u8; 24], checksum: KeyChecksum) -> Self {
        Self {
            cipher: DesEde3::new(kek),
            checksum,
        }
    }

    /// Wraps `key` with `iv` as the random IV of RFC 3217 §3.1 step 4: the
    /// deterministic core of the wrap, which known answers drive. A caller
    /// draws a fresh IV for each key it wraps.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInputLength`] unless `key` is a whole number of
    /// 8-byte blocks, at least one.
    pub fn wrap(&self, key: &[u8], iv: &[u8; BLOCK]) -> Result<Vec<u8>, Error> {
        let len = key.len();
        if len == 0 || !len.is_multiple_of(BLOCK) {
            return Err(Error::InvalidInputLength { len });
        }
        let mut out = Vec::with_capacity(len + 2 * BLOCK);
        out.extend_from_slice(iv);
        out.extend_from_slice(key);
        out.extend_from_slice(&[0; BLOCK]);
        let (cipher, checksum) = (&self.cipher, self.checksum);
        wiping_stack::<STACK_WORDS, _>(|| des3_wrap(cipher, checksum, out.as_chunks_mut().0));
        Ok(out)
    }

    /// Unwraps `wrapped` and checks the key's checksum, returning the key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInputLength`] unless `wrapped` is a whole number of
    /// 8-byte blocks, at least three, and [`Error::AuthenticationFailed`]
    /// when the checksum does not match; then what was decrypted is zeroed
    /// and nothing is returned.
    pub fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, Error> {
        let len = wrapped.len();
        if len < 3 * BLOCK || !len.is_multiple_of(BLOCK) {
            return Err(Error::InvalidInputLength { len });
        }
        let mut work = wrapped.to_vec();
        let (cipher, checksum) = (&self.cipher, self.checksum);
        wiping_stack::<STACK_WORDS, _>(|| des3_unwrap(cipher, checksum, &mut work))?;
        // Keep the key: drop the IV in front and the checksum behind it.
        work.copy_within(BLOCK..len - BLOCK, 0);
        work[len - 2 * BLOCK..].zeroize();
        work.truncate(len - 2 * BLOCK);
        Ok(work)
    }
}

/// RFC 3217 §3.1 steps 2 to 8 in place on `s`: the IV, the key, and room
/// for the checksum on entry, the wrapping on return. Not generic and kept
/// out of line, so that `scripts/ct-scans/symm-ciphers.scan` roots it.
#[inline(never)]
fn des3_wrap(cipher: &DesEde3, checksum: KeyChecksum, s: &mut [[u8; BLOCK]]) {
    let Some((iv, cek_icv)) = s.split_first_mut() else {
        return;
    };
    if let Some((icv, cek)) = cek_icv.split_last_mut() {
        checksum(cek.as_flattened(), icv);
    }
    // TEMP1: the key and its checksum in CBC under the random IV.
    let mut chain = *iv;
    cbc_encrypt_in_place(cipher, &mut chain, cek_icv);
    // TEMP3: IV || TEMP1 reversed, then encrypted under the fixed IV.
    s.as_flattened_mut().reverse();
    let mut chain = DES3_WRAP_IV;
    cbc_encrypt_in_place(cipher, &mut chain, s);
}

/// RFC 3217 §3.2 steps 2 to 7 in place on `work`, at least three blocks:
/// on success it holds the IV, the key, and the checksum; on failure it is
/// zeroed. The checksums are compared in constant time. Not generic and
/// kept out of line, so that `scripts/ct-scans/symm-ciphers.scan` roots it.
#[inline(never)]
fn des3_unwrap(cipher: &DesEde3, checksum: KeyChecksum, work: &mut [u8]) -> Result<(), Error> {
    let blocks = work.as_chunks_mut::<BLOCK>().0;
    let mut chain = DES3_WRAP_IV;
    cbc_decrypt_in_place(cipher, &mut chain, blocks);
    // TEMP2 = IV || TEMP1.
    work.reverse();
    let (iv, temp1) = work.split_at_mut(BLOCK);
    let mut chain = [0u8; BLOCK];
    chain.copy_from_slice(iv);
    cbc_decrypt_in_place(cipher, &mut chain, temp1.as_chunks_mut::<BLOCK>().0);
    chain.zeroize();
    let (key, icv) = temp1.split_at(temp1.len() - BLOCK);
    let mut computed = [0u8; BLOCK];
    checksum(key, &mut computed);
    let valid = computed.ct_eq(icv);
    computed.zeroize();
    release_if(valid, work)
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{DES3_WRAP_IV, DesEde3Wrap};
    use crate::testing::TestRng;
    use crate::{DesEde3, Error, cbc_decrypt_in_place};

    /// A stand-in for SHA-1 that mixes every byte into every output byte,
    /// so a changed key changes the checksum.
    fn checksum(key: &[u8], out: &mut [u8; 8]) {
        let mut state = 0xcbf2_9ce4_8422_2325_u64;
        for &byte in key {
            state = (state ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        }
        *out = state.to_be_bytes();
    }

    fn rfc_icv(_: &[u8], out: &mut [u8; 8]) {
        *out = [0x18, 0x1b, 0x7e, 0x96, 0x86, 0xe0, 0x4a, 0x4e];
    }

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| {
                u8::from_str_radix(core::str::from_utf8(pair).unwrap_or("00"), 16).unwrap_or(0)
            })
            .collect()
    }

    /// RFC 3217 §3.4, with its ICV standing in for SHA-1, whose own known
    /// answer the conformance suite checks with the real checksum.
    #[test]
    fn rfc_3217_example() {
        let kek: [u8; 24] = hex("255e 0d1c 07b6 46df b313 4cc8 43ba 8aa7 1f02 5b7c 0838 251f")
            .try_into()
            .unwrap_or([0; 24]);
        let cek = hex("2923 bf85 e06d d6ae 5291 49f1 f1ba e9ea b3a7 da3d 860d 3e98");
        let iv: [u8; 8] = hex("5dd4 cbfc 96f5 453b").try_into().unwrap_or([0; 8]);
        let result = hex("6901 0761 8ef0 92b3 b48c a179 6b23 4ae9 fa33 ebb4 1596 0403
             7db5 d6a8 4eb3 aac2 768c 6327 75a4 67d4");
        let wrap = DesEde3Wrap::new(&kek, rfc_icv);
        assert_eq!(wrap.wrap(&cek, &iv).as_ref(), Ok(&result));
        assert_eq!(wrap.unwrap(&result).as_ref(), Ok(&cek));
        // TEMP3, the outer pass undone.
        let mut temp3 = result.clone();
        let mut chain = DES3_WRAP_IV;
        cbc_decrypt_in_place(&DesEde3::new(&kek), &mut chain, temp3.as_chunks_mut().0);
        assert_eq!(
            temp3,
            hex("4984 9d72 5fcc 4da4 f660 797a 3b97 1f5c 03cc 92ef 0432 9ab4
                 2add 75c6 89a7 c1cf 3b45 f596 fccb d45d")
        );
    }

    #[test]
    fn wrap_and_unwrap_invert_for_every_length() {
        let mut rng = TestRng(3217);
        let mut kek = [0u8; 24];
        rng.fill(&mut kek);
        let wrap = DesEde3Wrap::new(&kek, checksum);
        for blocks in 1..40 {
            let key = rng.bytes(8 * blocks);
            let mut iv = [0u8; 8];
            rng.fill(&mut iv);
            let wrapped = wrap.wrap(&key, &iv).unwrap_or_default();
            assert_eq!(wrapped.len(), key.len() + 16);
            assert_eq!(wrap.unwrap(&wrapped).as_ref(), Ok(&key), "{blocks}");
            for at in [0, wrapped.len() / 2, wrapped.len() - 1] {
                let mut bad = wrapped.clone();
                bad[at] ^= 0x10;
                assert_eq!(wrap.unwrap(&bad), Err(Error::AuthenticationFailed), "{at}");
            }
        }
    }

    #[test]
    fn lengths_outside_the_range_are_refused() {
        let wrap = DesEde3Wrap::new(&[1; 24], checksum);
        for len in [0, 1, 7, 9, 23] {
            assert_eq!(
                wrap.wrap(&vec![0; len], &[0; 8]),
                Err(Error::InvalidInputLength { len })
            );
        }
        for len in [0, 8, 16, 23, 25, 33] {
            assert_eq!(
                wrap.unwrap(&vec![0; len]),
                Err(Error::InvalidInputLength { len })
            );
        }
    }
}
