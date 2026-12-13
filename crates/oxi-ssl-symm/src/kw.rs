//! AES key wrap, KW (NIST SP 800-38F §6.2, RFC 3394), and key wrap with
//! padding, KWP (§6.3, RFC 5649).
//!
//! Both wrap a key into a ciphertext one semiblock (8 bytes) longer, whose
//! first semiblock carries an integrity check value. Unwrapping checks it in
//! constant time, and on failure zeroes what it decrypted and returns no
//! plaintext. Neither mode streams: the wrapping function makes six passes
//! over the whole input.
//!
//! OpenSSL's `-wrap-inv` ciphers use the inverse cipher as the forward
//! function, as SP 800-38F §5.1 allows; [`AesKw::new_inverse`] and
//! [`AesKwp::new_inverse`] do the same. OpenSSL's `-iv` sets an alternative
//! integrity check value (RFC 3394 §2.2.3.2); `with_iv` does the same.

use alloc::vec::Vec;

use subtle::{Choice, ConstantTimeEq, ConstantTimeGreater};
use zeroize::Zeroize;

use crate::aead::release_if;
use crate::stack::wiping_stack;
use crate::{BLOCK_SIZE, BlockCipher, Error};

/// The size of a semiblock in bytes.
const SEMIBLOCK: usize = 8;

/// The default integrity check value of KW, ICV1 (SP 800-38F §6.2).
pub const KW_DEFAULT_IV: [u8; 8] = [0xa6; 8];

/// The default integrity check value of KWP, ICV2 (SP 800-38F §6.3), the
/// first half of its alternative initial value.
pub const KWP_DEFAULT_IV: [u8; 4] = [0xa6, 0x59, 0x59, 0xa6];

/// The input lengths an operation takes, in bytes: a whole number of
/// `step`s from `min` to `max`.
struct Lengths {
    step: usize,
    min: u64,
    max: u64,
}

impl Lengths {
    fn check(&self, len: usize) -> Result<(), Error> {
        if !len.is_multiple_of(self.step) || !(self.min..=self.max).contains(&(len as u64)) {
            return Err(Error::InvalidInputLength { len });
        }
        Ok(())
    }
}

/// SP 800-38F Table 1: KW wraps 2 to 2^54 − 1 semiblocks, so it unwraps 3
/// to 2^54; KWP wraps 1 to 2^32 − 1 bytes, which pad to at most 2^29
/// semiblocks, so it unwraps 2 to 2^29 + 1.
const KW_WRAP: Lengths = Lengths {
    step: SEMIBLOCK,
    min: 2 * 8,
    max: 8 * ((1 << 54) - 1),
};
const KW_UNWRAP: Lengths = Lengths {
    step: SEMIBLOCK,
    min: 3 * 8,
    max: 8 * (1 << 54),
};
const KWP_WRAP: Lengths = Lengths {
    step: 1,
    min: 1,
    max: (1 << 32) - 1,
};
const KWP_UNWRAP: Lengths = Lengths {
    step: SEMIBLOCK,
    min: 2 * 8,
    max: 8 * ((1 << 29) + 1),
};

/// The stack a wrap or unwrap may use, in 64-bit words: at least one and a half
/// times the 776 bytes a wrap or unwrap writes below its wipe in the deepest of
/// the three x86-64 builds the depth test measures (`docs/research/residue.md`,
/// "Stack depth").
const STACK_WORDS: usize = 162;

/// The block cipher and the direction KW and KWP run it in.
struct Forward<C> {
    cipher: C,
    /// Whether the forward function is the inverse cipher.
    inverse: bool,
}

/// AES key wrap, KW, as `openssl enc -aes-128-wrap` runs it: the key data
/// is a whole number of semiblocks, at least two.
///
/// ```
/// use oxi_ssl_symm::{Aes128, AesKw};
///
/// // RFC 3394 §4.1.
/// let kw = AesKw::new(Aes128::new(&core::array::from_fn(|i| i as u8)));
/// let key_data = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
/// let wrapped = kw.wrap(&key_data)?;
/// assert_eq!(wrapped[..4], [0x1f, 0xa6, 0x8b, 0x0a]);
/// assert_eq!(kw.unwrap(&wrapped)?, key_data);
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
pub struct AesKw<C> {
    forward: Forward<C>,
    iv: [u8; SEMIBLOCK],
}

impl<C: BlockCipher> AesKw<C> {
    /// KW with the cipher as the forward function and the default integrity
    /// check value.
    pub fn new(cipher: C) -> Self {
        Self {
            forward: Forward {
                cipher,
                inverse: false,
            },
            iv: KW_DEFAULT_IV,
        }
    }

    /// KW with the inverse cipher as the forward function, as OpenSSL's
    /// `AES-128-WRAP-INV` runs it.
    pub fn new_inverse(cipher: C) -> Self {
        let mut kw = Self::new(cipher);
        kw.forward.inverse = true;
        kw
    }

    /// Use `iv` as the integrity check value in place of
    /// [`KW_DEFAULT_IV`].
    #[must_use]
    pub fn with_iv(mut self, iv: &[u8; 8]) -> Self {
        self.iv = *iv;
        self
    }

    /// KW-AE: wrap `key_data`, returning a ciphertext one semiblock longer.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInputLength`] unless `key_data` is a whole number of
    /// semiblocks, from 2 up to 2^54 − 1.
    pub fn wrap(&self, key_data: &[u8]) -> Result<Vec<u8>, Error> {
        let len = key_data.len();
        KW_WRAP.check(len)?;
        let mut out = Vec::with_capacity(len + SEMIBLOCK);
        out.extend_from_slice(&self.iv);
        out.extend_from_slice(key_data);
        let (cipher, inverse) = (&self.forward.cipher, self.forward.inverse);
        let s = out.as_chunks_mut().0;
        wiping_stack::<STACK_WORDS, _>(move || wrap_semiblocks(cipher, inverse, s));
        Ok(out)
    }

    /// KW-AD: unwrap `wrapped` and check its integrity, returning the key
    /// data.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInputLength`] unless `wrapped` is a whole number of
    /// semiblocks, from 3 up to 2^54, and [`Error::AuthenticationFailed`]
    /// when the integrity check fails; then what was decrypted is zeroed and
    /// nothing is returned.
    pub fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, Error> {
        let len = wrapped.len();
        KW_UNWRAP.check(len)?;
        let mut work = wrapped.to_vec();
        // The closure takes its captures by value, so the constant-time
        // scan of a caller sees the direction, the IV, and the length as
        // values, not behind pointers into the closure it lets escape.
        let (cipher, inverse, iv) = (&self.forward.cipher, self.forward.inverse, self.iv);
        let slice = work.as_mut_slice();
        wiping_stack::<STACK_WORDS, _>(move || kw_unwrap(cipher, inverse, &iv, slice))?;
        // Drop the integrity check value from the front.
        work.copy_within(SEMIBLOCK.., 0);
        work[len - SEMIBLOCK..].zeroize();
        work.truncate(len - SEMIBLOCK);
        Ok(work)
    }
}

/// AES key wrap with padding, KWP, as `openssl enc -aes-128-wrap-pad` runs
/// it: the key data may be any length from 1 byte.
///
/// ```
/// use oxi_ssl_symm::{Aes192, AesKwp};
///
/// // RFC 5649 §6, the second example.
/// let kek = [
///     0x58, 0x40, 0xdf, 0x6e, 0x29, 0xb0, 0x2a, 0xf1, 0xab, 0x49, 0x3b, 0x70,
///     0x5b, 0xf1, 0x6e, 0xa1, 0xae, 0x83, 0x38, 0xf4, 0xdc, 0xc1, 0x76, 0xa8,
/// ];
/// let kwp = AesKwp::new(Aes192::new(&kek));
/// let wrapped = kwp.wrap(b"ForPasi")?;
/// assert_eq!(wrapped[..4], [0xaf, 0xbe, 0xb0, 0xf0]);
/// assert_eq!(kwp.unwrap(&wrapped)?, b"ForPasi");
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
pub struct AesKwp<C> {
    forward: Forward<C>,
    iv: [u8; 4],
}

impl<C: BlockCipher> AesKwp<C> {
    /// KWP with the cipher as the forward function and the default integrity
    /// check value.
    pub fn new(cipher: C) -> Self {
        Self {
            forward: Forward {
                cipher,
                inverse: false,
            },
            iv: KWP_DEFAULT_IV,
        }
    }

    /// KWP with the inverse cipher as the forward function, as OpenSSL's
    /// `AES-128-WRAP-PAD-INV` runs it.
    pub fn new_inverse(cipher: C) -> Self {
        let mut kwp = Self::new(cipher);
        kwp.forward.inverse = true;
        kwp
    }

    /// Use `iv` as the integrity check value in place of
    /// [`KWP_DEFAULT_IV`].
    #[must_use]
    pub fn with_iv(mut self, iv: &[u8; 4]) -> Self {
        self.iv = *iv;
        self
    }

    /// KWP-AE: pad `key_data` with zeros to whole semiblocks and wrap it,
    /// with its length in the integrity check.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInputLength`] unless `key_data` is 1 to 2^32 − 1
    /// bytes.
    pub fn wrap(&self, key_data: &[u8]) -> Result<Vec<u8>, Error> {
        let len = key_data.len();
        KWP_WRAP.check(len)?;
        let padded = len.next_multiple_of(SEMIBLOCK);
        let mut out = Vec::with_capacity(padded + SEMIBLOCK);
        out.extend_from_slice(&self.iv);
        out.extend_from_slice(&(len as u32).to_be_bytes());
        out.extend_from_slice(key_data);
        out.resize(padded + SEMIBLOCK, 0);
        let (cipher, inverse) = (&self.forward.cipher, self.forward.inverse);
        let s = out.as_mut_slice();
        wiping_stack::<STACK_WORDS, _>(move || kwp_wrap(cipher, inverse, s));
        Ok(out)
    }

    /// KWP-AD: unwrap `wrapped`, check its integrity, length, and padding,
    /// and return the key data.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInputLength`] unless `wrapped` is a whole number of
    /// semiblocks, from 2 up to 2^29 + 1, and [`Error::AuthenticationFailed`]
    /// when the integrity check, the length, or the padding is wrong; then
    /// what was decrypted is zeroed and nothing is returned. Which check
    /// failed is not revealed.
    pub fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, Error> {
        KWP_UNWRAP.check(wrapped.len())?;
        let mut work = wrapped.to_vec();
        // By value, as KW's unwrap takes them.
        let (cipher, inverse, iv) = (&self.forward.cipher, self.forward.inverse, self.iv);
        let slice = work.as_mut_slice();
        let key_len =
            wiping_stack::<STACK_WORDS, _>(move || kwp_unwrap(cipher, inverse, &iv, slice))?;
        work.copy_within(SEMIBLOCK.., 0);
        work[key_len..].zeroize();
        work.truncate(key_len);
        Ok(work)
    }
}

/// Run the forward function on `block`: the cipher, or with `inverse` the
/// inverse cipher.
fn forward(cipher: &dyn BlockCipher, inverse: bool, block: &mut [u8; BLOCK_SIZE]) {
    if inverse {
        cipher.decrypt_blocks(core::slice::from_mut(block));
    } else {
        cipher.encrypt_blocks(core::slice::from_mut(block));
    }
}

/// Run the inverse of [`forward`] on `block`.
fn backward(cipher: &dyn BlockCipher, inverse: bool, block: &mut [u8; BLOCK_SIZE]) {
    forward(cipher, !inverse, block);
}

/// The wrapping function W (SP 800-38F Algorithm 1) in place on `s`, at
/// least three semiblocks: A, then R1 .. Rn.
#[inline(never)]
fn wrap_semiblocks(cipher: &dyn BlockCipher, inverse: bool, s: &mut [[u8; SEMIBLOCK]]) {
    let Some((a, r)) = s.split_first_mut() else {
        return;
    };
    let n = r.len() as u64;
    let mut block = [0u8; BLOCK_SIZE];
    for j in 0..6 {
        for (i, semiblock) in (1..).zip(r.iter_mut()) {
            block[..SEMIBLOCK].copy_from_slice(a);
            block[SEMIBLOCK..].copy_from_slice(semiblock);
            forward(cipher, inverse, &mut block);
            a.copy_from_slice(&block[..SEMIBLOCK]);
            xor_counter(a, n * j + i);
            semiblock.copy_from_slice(&block[SEMIBLOCK..]);
        }
    }
    block.zeroize();
}

/// The unwrapping function W⁻¹ (SP 800-38F Algorithm 2) in place on `c`,
/// at least three semiblocks.
fn unwrap_semiblocks(cipher: &dyn BlockCipher, inverse: bool, c: &mut [[u8; SEMIBLOCK]]) {
    let Some((a, r)) = c.split_first_mut() else {
        return;
    };
    let n = r.len() as u64;
    let mut block = [0u8; BLOCK_SIZE];
    for j in (0..6).rev() {
        for (i, semiblock) in (1..=n).rev().zip(r.iter_mut().rev()) {
            xor_counter(a, n * j + i);
            block[..SEMIBLOCK].copy_from_slice(a);
            block[SEMIBLOCK..].copy_from_slice(semiblock);
            backward(cipher, inverse, &mut block);
            a.copy_from_slice(&block[..SEMIBLOCK]);
            semiblock.copy_from_slice(&block[SEMIBLOCK..]);
        }
    }
    block.zeroize();
}

/// A ⊕= [t]_64.
fn xor_counter(a: &mut [u8; SEMIBLOCK], t: u64) {
    for (byte, count) in a.iter_mut().zip(t.to_be_bytes()) {
        *byte ^= count;
    }
}

/// KW-AD on `work`, the ciphertext: W⁻¹, then the integrity check against
/// `iv` in constant time. On failure `work` is zeroed.
#[inline(never)]
fn kw_unwrap(
    cipher: &dyn BlockCipher,
    inverse: bool,
    iv: &[u8; SEMIBLOCK],
    work: &mut [u8],
) -> Result<(), Error> {
    unwrap_semiblocks(cipher, inverse, work.as_chunks_mut().0);
    let valid = work[..SEMIBLOCK].ct_eq(iv);
    release_if(valid, work)
}

/// KWP-AE on `s`: ICV2 || [len]_32 || key data || padding. Two semiblocks
/// take one call of the forward function; more take W.
#[inline(never)]
fn kwp_wrap(cipher: &dyn BlockCipher, inverse: bool, s: &mut [u8]) {
    if let Ok(block) = <&mut [u8; BLOCK_SIZE]>::try_from(&mut *s) {
        forward(cipher, inverse, block);
    } else {
        wrap_semiblocks(cipher, inverse, s.as_chunks_mut().0);
    }
}

/// KWP-AD on `work`, the ciphertext, n + 1 semiblocks: decrypt it, then
/// check in constant time that it starts with `iv`, that the length it
/// carries is in 8(n − 1) + 1 ..= 8n, and that the padding after it is zero.
/// Returns the length; on failure `work` is zeroed.
#[inline(never)]
fn kwp_unwrap(
    cipher: &dyn BlockCipher,
    inverse: bool,
    iv: &[u8; 4],
    work: &mut [u8],
) -> Result<usize, Error> {
    if let Ok(block) = <&mut [u8; BLOCK_SIZE]>::try_from(&mut *work) {
        backward(cipher, inverse, block);
    } else {
        unwrap_semiblocks(cipher, inverse, work.as_chunks_mut().0);
    }
    let padded = (work.len() - SEMIBLOCK) as u64;
    let mut length = [0u8; 4];
    length.copy_from_slice(&work[4..SEMIBLOCK]);
    let key_len = u64::from(u32::from_be_bytes(length));
    let mut valid =
        work[..4].ct_eq(iv) & key_len.ct_gt(&(padded - SEMIBLOCK as u64)) & !key_len.ct_gt(&padded);
    // The last semiblock holds the end of the key data and the padding.
    let last = work.len() - SEMIBLOCK;
    for (offset, byte) in (padded - SEMIBLOCK as u64..).zip(&work[last..]) {
        let in_padding: Choice = !key_len.ct_gt(&offset);
        valid &= !in_padding | byte.ct_eq(&0);
    }
    length.zeroize();
    release_length(valid, key_len, work)
}

/// The key data's length once the checks pass; zeroes `work` and fails
/// otherwise. The checks ran in constant time; the branch here and the
/// length it returns only reveal their result, as the output's length
/// does.
fn release_length(valid: Choice, key_len: u64, work: &mut [u8]) -> Result<usize, Error> {
    release_if(valid, work)?;
    usize::try_from(key_len).map_err(|_| Error::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{AesKw, AesKwp, KW_DEFAULT_IV, KW_UNWRAP, KW_WRAP, KWP_UNWRAP, KWP_WRAP, Lengths};
    use crate::testing::TestRng;
    use crate::{Aes128, Aes256, Error};

    #[test]
    fn wrap_and_unwrap_invert_for_every_length() {
        let mut rng = TestRng(50);
        let cipher = Aes256::new(&[7; 32]);
        for inverse in [false, true] {
            let kw = if inverse {
                AesKw::new_inverse(&cipher)
            } else {
                AesKw::new(&cipher)
            };
            let kwp = if inverse {
                AesKwp::new_inverse(&cipher)
            } else {
                AesKwp::new(&cipher)
            };
            for len in 1..=80 {
                let key = rng.bytes(len);
                let wrapped = kwp.wrap(&key).unwrap();
                assert_eq!(wrapped.len(), len.next_multiple_of(8) + 8);
                assert_eq!(kwp.unwrap(&wrapped).unwrap(), key, "KWP, {len} bytes");
                if len % 8 == 0 && len >= 16 {
                    let wrapped = kw.wrap(&key).unwrap();
                    assert_eq!(wrapped.len(), len + 8);
                    assert_eq!(kw.unwrap(&wrapped).unwrap(), key, "KW, {len} bytes");
                }
            }
        }
    }

    /// The inverse-cipher variants differ from the forward ones, and each
    /// unwraps only its own output.
    #[test]
    fn the_inverse_variants_are_distinct() {
        let cipher = Aes128::new(&[1; 16]);
        let key = [9u8; 24];
        let forward = AesKw::new(&cipher).wrap(&key).unwrap();
        let inverse = AesKw::new_inverse(&cipher).wrap(&key).unwrap();
        assert_ne!(forward, inverse);
        assert_eq!(
            AesKw::new(&cipher).unwrap(&inverse),
            Err(Error::AuthenticationFailed)
        );
        let forward = AesKwp::new(&cipher).wrap(&key[..5]).unwrap();
        let inverse = AesKwp::new_inverse(&cipher).wrap(&key[..5]).unwrap();
        assert_ne!(forward, inverse);
        assert_eq!(
            AesKwp::new_inverse(&cipher).unwrap(&forward),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn a_changed_integrity_check_value_is_refused() {
        let cipher = Aes128::new(&[1; 16]);
        let key = [9u8; 16];
        let custom = AesKw::new(&cipher).with_iv(&[1; 8]).wrap(&key).unwrap();
        assert_ne!(custom, AesKw::new(&cipher).wrap(&key).unwrap());
        assert_eq!(
            AesKw::new(&cipher).unwrap(&custom),
            Err(Error::AuthenticationFailed)
        );
        assert_eq!(
            AesKw::new(&cipher)
                .with_iv(&[1; 8])
                .unwrap(&custom)
                .unwrap(),
            key
        );
        let custom = AesKwp::new(&cipher).with_iv(&[1; 4]).wrap(&key).unwrap();
        assert_eq!(
            AesKwp::new(&cipher).unwrap(&custom),
            Err(Error::AuthenticationFailed)
        );
        assert_eq!(
            AesKwp::new(&cipher)
                .with_iv(&[1; 4])
                .unwrap(&custom)
                .unwrap(),
            key
        );
        assert_eq!(KW_DEFAULT_IV, [0xa6; 8]);
    }

    /// Every one-bit change of a wrapped key fails the check.
    #[test]
    fn every_one_bit_change_fails() {
        let cipher = Aes128::new(&[4; 16]);
        for len in [5, 8, 9, 16, 24] {
            let key: Vec<u8> = (0..len as u8).collect();
            let kwp = AesKwp::new(&cipher);
            let mut wrapped = kwp.wrap(&key).unwrap();
            for bit in 0..8 * wrapped.len() {
                wrapped[bit / 8] ^= 1 << (bit % 8);
                assert_eq!(
                    kwp.unwrap(&wrapped),
                    Err(Error::AuthenticationFailed),
                    "KWP {len}, bit {bit}"
                );
                wrapped[bit / 8] ^= 1 << (bit % 8);
            }
            if len % 8 == 0 && len >= 16 {
                let kw = AesKw::new(&cipher);
                let mut wrapped = kw.wrap(&key).unwrap();
                for bit in 0..8 * wrapped.len() {
                    wrapped[bit / 8] ^= 1 << (bit % 8);
                    assert_eq!(
                        kw.unwrap(&wrapped),
                        Err(Error::AuthenticationFailed),
                        "KW {len}, bit {bit}"
                    );
                    wrapped[bit / 8] ^= 1 << (bit % 8);
                }
            }
        }
    }

    /// KWP's length must fall in the last semiblock and its padding must be
    /// zero: wrap forged plaintexts with W and see each refused.
    #[test]
    fn kwp_refuses_bad_lengths_and_nonzero_padding() {
        let cipher = Aes128::new(&[4; 16]);
        let kwp = AesKwp::new(&cipher);
        // Three semiblocks of key data: lengths 17 to 24 are valid.
        for (length, pad_byte) in [
            (16u32, 0u8),
            (25, 0),
            (0, 0),
            (u32::MAX, 0),
            (20, 1),
            (17, 0x80),
        ] {
            let mut s = alloc::vec![0xa6, 0x59, 0x59, 0xa6];
            s.extend_from_slice(&length.to_be_bytes());
            s.extend_from_slice(&[0x33; 24]);
            if length <= 24 {
                for byte in &mut s[8 + length as usize..] {
                    *byte = 0;
                }
            }
            s[31] |= pad_byte;
            let mut forged = s.clone();
            super::wrap_semiblocks(&cipher, false, forged.as_chunks_mut().0);
            assert_eq!(
                kwp.unwrap(&forged),
                Err(Error::AuthenticationFailed),
                "length {length}, pad {pad_byte}"
            );
        }
        // One semiblock: lengths 1 to 8, through the single block cipher call.
        for length in [0u32, 9] {
            let mut block = [0u8; 16];
            block[..4].copy_from_slice(&[0xa6, 0x59, 0x59, 0xa6]);
            block[4..8].copy_from_slice(&length.to_be_bytes());
            cipher.encrypt_block(&mut block);
            assert_eq!(
                kwp.unwrap(&block),
                Err(Error::AuthenticationFailed),
                "length {length}"
            );
        }
    }

    /// `lengths` takes `max` bytes and refuses a step more. Where a usize
    /// cannot hold a step more, as on a 32-bit target, it takes the longest
    /// whole number of steps a usize holds.
    fn check_cap(lengths: &Lengths, max: u64) {
        let step = lengths.step;
        let Ok(past) = usize::try_from(max + step as u64) else {
            assert_eq!(lengths.check(usize::MAX - usize::MAX % step), Ok(()));
            return;
        };
        assert_eq!(lengths.check(past - step), Ok(()));
        assert_eq!(
            lengths.check(past),
            Err(Error::InvalidInputLength { len: past })
        );
    }

    /// The caps of SP 800-38F Table 1 at their boundaries, through the length
    /// checks alone: buffers that long cannot be allocated in a test.
    #[test]
    fn length_caps_are_those_of_sp_800_38f() {
        check_cap(&KW_WRAP, 8 * ((1 << 54) - 1));
        check_cap(&KW_UNWRAP, 8 * (1 << 54));
        check_cap(&KWP_WRAP, (1 << 32) - 1);
        check_cap(&KWP_UNWRAP, 8 * ((1 << 29) + 1));
    }

    #[test]
    fn lengths_outside_each_mode_are_refused() {
        let cipher = Aes128::new(&[4; 16]);
        let kw = AesKw::new(&cipher);
        for len in [0, 1, 8, 15, 17, 23] {
            assert_eq!(
                kw.wrap(&alloc::vec![0; len]),
                Err(Error::InvalidInputLength { len })
            );
        }
        for len in [0, 8, 16, 23, 25] {
            assert_eq!(
                kw.unwrap(&alloc::vec![0; len]),
                Err(Error::InvalidInputLength { len })
            );
        }
        let kwp = AesKwp::new(&cipher);
        assert_eq!(kwp.wrap(&[]), Err(Error::InvalidInputLength { len: 0 }));
        for len in [0, 8, 15, 17, 23] {
            assert_eq!(
                kwp.unwrap(&alloc::vec![0; len]),
                Err(Error::InvalidInputLength { len })
            );
        }
    }
}
