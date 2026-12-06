//! RSASSA-PSS over a digest, with MGF1 (RFC 8017 §8.1, §9.1, and B.2.1).

use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_hash::{Algorithm, Hasher};
use oxi_ssl_rand::Rng;
use subtle::ConstantTimeEq;

use super::mgf1::mgf1_xor;
use super::pkcs1v15::digest_info_prefix;
use super::{Error, RsaPrivateKey, RsaPublicKey};

/// How long the PSS salt is, in OpenSSL's terms (its `rsa_pss_saltlen`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaltLength {
    /// Exactly this many bytes, signing and verifying.
    Exact(usize),
    /// The digest's length, signing and verifying.
    Digest,
    /// The most the key allows, `emLen - hLen - 2`, signing and verifying.
    Max,
    /// The most the key allows when signing; any length when verifying.
    Auto,
    /// The digest's length, or less when the key is too short for it, when
    /// signing; any length when verifying. OpenSSL's default.
    AutoDigestMax,
}

impl SaltLength {
    /// The setting OpenSSL's `rsa_pss_saltlen` option names: `digest`,
    /// `max`, `auto`, `auto-digestmax`, a byte count, or the codes -1, -3,
    /// -2, and -4 for the four named settings in that order.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "digest" | "-1" => Some(Self::Digest),
            "auto" | "-2" => Some(Self::Auto),
            "max" | "-3" => Some(Self::Max),
            "auto-digestmax" | "-4" => Some(Self::AutoDigestMax),
            _ => name.parse().ok().map(Self::Exact),
        }
    }
}

/// The parameters of a PSS signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PssParams {
    /// The hash that made the digest, which also hashes the salted message.
    pub digest: Algorithm,
    /// The hash inside MGF1.
    pub mgf1_digest: Algorithm,
    /// The salt length.
    pub salt_length: SaltLength,
}

impl PssParams {
    /// `digest` for the message and for MGF1, with
    /// [`SaltLength::AutoDigestMax`], OpenSSL's defaults.
    pub const fn new(digest: Algorithm) -> Self {
        Self {
            digest,
            mgf1_digest: digest,
            salt_length: SaltLength::AutoDigestMax,
        }
    }

    /// The same parameters with another MGF1 hash.
    #[must_use]
    pub const fn with_mgf1_digest(self, mgf1_digest: Algorithm) -> Self {
        Self {
            mgf1_digest,
            ..self
        }
    }

    /// The same parameters with another salt length.
    #[must_use]
    pub const fn with_salt_length(self, salt_length: SaltLength) -> Self {
        Self {
            salt_length,
            ..self
        }
    }

    /// Refuses a hash OpenSSL takes neither as PSS's hash nor in its MGF1,
    /// signing or verifying, which are those it does not sign with under
    /// PKCS#1 v1.5 either (SHAKE, SHA2-256/192, BLAKE2, and KECCAK; see
    /// [`digest_info_prefix`]), and a digest of the wrong length.
    fn check(&self, digest: &[u8]) -> Result<(), Error> {
        for algorithm in [self.digest, self.mgf1_digest] {
            if digest_info_prefix(algorithm).is_none() {
                return Err(Error::UnsupportedDigest(algorithm));
            }
        }
        if digest.len() != self.digest.output_len() {
            return Err(Error::InvalidDigestLength);
        }
        Ok(())
    }
}

impl RsaPrivateKey {
    /// RSASSA-PSS-SIGN over `digest` with a fresh random salt whose length
    /// `params` sets.
    ///
    /// # Errors
    ///
    /// The errors of [`RsaPrivateKey::sign_pss_with_salt`], and
    /// [`Error::DigestTooBigForKey`] when the salt length setting asks for
    /// more than the key holds.
    pub fn sign_pss(
        &self,
        params: &PssParams,
        digest: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Vec<u8>, Error> {
        params.check(digest)?;
        let em_len = (self.public_key().bits() - 1).div_ceil(8);
        let h_len = params.digest.output_len();
        let max = em_len
            .checked_sub(h_len + 2)
            .ok_or(Error::DigestTooBigForKey)?;
        let salt_len = match params.salt_length {
            SaltLength::Exact(len) => len,
            SaltLength::Digest => h_len,
            SaltLength::Max | SaltLength::Auto => max,
            SaltLength::AutoDigestMax => h_len.min(max),
        };
        if salt_len > max {
            return Err(Error::DigestTooBigForKey);
        }
        let mut salt = vec![0u8; salt_len];
        rng.fill_bytes(&mut salt)?;
        self.sign_pss_with_salt(params, digest, &salt, rng)
    }

    /// RSASSA-PSS-SIGN with a given salt, whatever `params.salt_length`
    /// says: the deterministic signature that known-answer tests check.
    /// `rng` supplies the blinding value only.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedDigest`] for a hash OpenSSL does not take for
    /// PSS or its MGF1 (SHAKE, SHA2-256/192, BLAKE2, and KECCAK),
    /// [`Error::InvalidDigestLength`] when `digest` is not the hash's length,
    /// [`Error::DigestTooBigForKey`] when the key is shorter than the hash
    /// plus the salt plus 2 bytes, and the errors of
    /// [`RsaPrivateKey::sign_raw`].
    pub fn sign_pss_with_salt(
        &self,
        params: &PssParams,
        digest: &[u8],
        salt: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Vec<u8>, Error> {
        params.check(digest)?;
        let em = encode(params, digest, salt, self.public_key().bits() - 1)?;
        self.sign_raw(&em, rng)
    }
}

impl RsaPublicKey {
    /// RSASSA-PSS-VERIFY over `digest`. [`SaltLength::Auto`] and
    /// [`SaltLength::AutoDigestMax`] accept any salt length; the others
    /// require theirs.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] when it does not verify,
    /// [`Error::UnsupportedDigest`] and [`Error::InvalidDigestLength`] as
    /// [`RsaPrivateKey::sign_pss_with_salt`] gives them, and the errors of
    /// [`RsaPublicKey::verify_raw`].
    pub fn verify_pss(
        &self,
        params: &PssParams,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        params.check(digest)?;
        let em_bits = self.bits() - 1;
        let em_len = em_bits.div_ceil(8);
        let em = self.verify_raw(signature)?;
        // The signature is one byte longer than EM when the modulus has
        // 8k + 1 bits; that byte must be zero.
        let (head, em) = em.split_at(em.len() - em_len);
        if head.iter().any(|&byte| byte != 0) {
            return Err(Error::InvalidSignature);
        }
        let salt_len =
            verify_encoding(params, digest, em, em_bits).ok_or(Error::InvalidSignature)?;
        let h_len = params.digest.output_len();
        let wanted = match params.salt_length {
            SaltLength::Exact(len) => Some(len),
            SaltLength::Digest => Some(h_len),
            SaltLength::Max => Some(em_len.saturating_sub(h_len + 2)),
            SaltLength::Auto | SaltLength::AutoDigestMax => None,
        };
        match wanted {
            Some(len) if len != salt_len => Err(Error::InvalidSignature),
            _ => Ok(()),
        }
    }
}

/// EMSA-PSS-ENCODE (RFC 8017 §9.1.1) into `ceil(em_bits / 8)` bytes.
fn encode(
    params: &PssParams,
    digest: &[u8],
    salt: &[u8],
    em_bits: usize,
) -> Result<Vec<u8>, Error> {
    let em_len = em_bits.div_ceil(8);
    let h_len = params.digest.output_len();
    let db_len = em_len
        .checked_sub(h_len + 1)
        .filter(|&db_len| db_len > salt.len())
        .ok_or(Error::DigestTooBigForKey)?;
    let h = salted_hash(params.digest, digest, salt)?;
    // DB = PS || 01 || salt, then maskedDB = DB xor MGF1(H).
    let mut em = vec![0u8; db_len];
    let one = db_len - salt.len() - 1;
    for (byte, value) in em
        .iter_mut()
        .skip(one)
        .zip(core::iter::once(&1).chain(salt))
    {
        *byte = *value;
    }
    mgf1_xor(params.mgf1_digest, &h, &mut em)?;
    if let Some(first) = em.first_mut() {
        *first &= top_mask(em_len, em_bits);
    }
    em.extend_from_slice(&h);
    em.push(0xbc);
    Ok(em)
}

/// EMSA-PSS-VERIFY (RFC 8017 §9.1.2) without the salt-length check: the
/// salt length when `em` is consistent, `None` when it is not.
fn verify_encoding(params: &PssParams, digest: &[u8], em: &[u8], em_bits: usize) -> Option<usize> {
    let h_len = params.digest.output_len();
    let db_len = em.len().checked_sub(h_len + 1)?;
    let (masked_db, rest) = em.split_at(db_len);
    let (h, trailer) = rest.split_at(h_len);
    let mask = top_mask(em.len(), em_bits);
    if trailer != [0xbc] || masked_db.first().is_some_and(|&byte| byte & !mask != 0) {
        return None;
    }
    let mut db = masked_db.to_vec();
    mgf1_xor(params.mgf1_digest, h, &mut db).ok()?;
    if let Some(first) = db.first_mut() {
        *first &= mask;
    }
    let one = db.iter().position(|&byte| byte != 0)?;
    if db.get(one) != Some(&1) {
        return None;
    }
    let salt = db.get(one + 1..)?;
    let expected = salted_hash(params.digest, digest, salt).ok()?;
    bool::from(expected.ct_eq(h)).then_some(salt.len())
}

/// `Hash(00 00 00 00 00 00 00 00 || mHash || salt)`.
///
/// # Errors
///
/// [`Error::UnsupportedDigest`] for SHAKE, which has no fixed length.
fn salted_hash(algorithm: Algorithm, digest: &[u8], salt: &[u8]) -> Result<Vec<u8>, Error> {
    let mut hasher = Hasher::new(algorithm);
    hasher.update(&[0u8; 8]);
    hasher.update(digest);
    hasher.update(salt);
    let mut h = vec![0u8; algorithm.output_len()];
    hasher
        .finalize_into(&mut h)
        .map_err(|_| Error::UnsupportedDigest(algorithm))?;
    Ok(h)
}

/// The mask that clears the `8 em_len - em_bits` top bits of EM's first
/// byte.
fn top_mask(em_len: usize, em_bits: usize) -> u8 {
    0xff >> (8 * em_len - em_bits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rsa::F4;

    /// A deterministic test generator (xorshift64), not for keys.
    struct TestRng(u64);

    impl Rng for TestRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
            for byte in dest {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                *byte = (self.0 >> 32) as u8;
            }
            Ok(())
        }
    }

    fn key(bits: usize) -> RsaPrivateKey {
        RsaPrivateKey::generate(bits, &F4, &mut TestRng(0x9055_0000 + bits as u64))
            .unwrap_or_else(|err| panic!("{err}"))
    }

    fn verifies(key: &RsaPrivateKey, signed: &PssParams, salt: SaltLength) -> bool {
        let digest = vec![0x5a; signed.digest.output_len()];
        let signature = key
            .sign_pss(signed, &digest, &mut TestRng(3))
            .unwrap_or_else(|err| panic!("{err}"));
        key.public_key()
            .verify_pss(&signed.with_salt_length(salt), &digest, &signature)
            .is_ok()
    }

    #[test]
    fn the_default_salt_is_the_digest_length_when_the_key_holds_it() {
        let key = key(1024);
        let params = PssParams::new(Algorithm::Sha256);
        assert!(verifies(&key, &params, SaltLength::Digest));
        assert!(!verifies(&key, &params, SaltLength::Max));
    }

    #[test]
    fn the_default_salt_is_the_maximum_when_the_digest_is_longer() {
        // A 1024-bit key holds at most 128 - 64 - 2 = 62 salt bytes with
        // SHA-512.
        let key = key(1024);
        let params = PssParams::new(Algorithm::Sha512);
        assert!(verifies(&key, &params, SaltLength::Max));
        assert!(!verifies(&key, &params, SaltLength::Digest));
    }

    #[test]
    fn a_salt_one_byte_over_the_maximum_is_refused() {
        let key = key(1024);
        let params = PssParams::new(Algorithm::Sha256);
        let digest = [0x5a; 32];
        let max = 128 - 32 - 2;
        let mut rng = TestRng(4);
        for (len, expected) in [(max, true), (max + 1, false)] {
            let salt = vec![0x33; len];
            let with_salt = key.sign_pss_with_salt(&params, &digest, &salt, &mut rng);
            let exact = params.with_salt_length(SaltLength::Exact(len));
            let drawn = key.sign_pss(&exact, &digest, &mut rng);
            for result in [with_salt, drawn] {
                match result {
                    Ok(_) => assert!(expected, "salt {len}"),
                    Err(err) => {
                        assert!(!expected, "salt {len}: {err}");
                        assert_eq!(err, Error::DigestTooBigForKey);
                    }
                }
            }
        }
    }

    #[test]
    fn the_hashes_openssl_refuses_are_refused_in_either_place() {
        // OpenSSL takes none of these for PSS or its MGF1, signing or
        // verifying; MD5, RIPEMD-160, and MD5-SHA1 it takes in both.
        let key = key(1024);
        let mut rng = TestRng(6);
        let refused = [
            Algorithm::Shake128,
            Algorithm::Shake256,
            Algorithm::Sha256_192,
            Algorithm::Blake2b512,
            Algorithm::Blake2s256,
            Algorithm::Keccak224,
            Algorithm::Keccak256,
            Algorithm::Keccak384,
            Algorithm::Keccak512,
        ];
        let signature = vec![0x01; key.public_key().size()];
        for algorithm in refused {
            let digest = vec![0x5a; algorithm.output_len()];
            let sha256 = [0x5a; 32];
            for (params, digest) in [
                (PssParams::new(algorithm), &digest[..]),
                (
                    PssParams::new(Algorithm::Sha256).with_mgf1_digest(algorithm),
                    &sha256[..],
                ),
            ] {
                let error = Error::UnsupportedDigest(algorithm);
                assert_eq!(key.sign_pss(&params, digest, &mut rng), Err(error));
                assert_eq!(
                    key.public_key().verify_pss(&params, digest, &signature),
                    Err(error)
                );
            }
        }
        for algorithm in [Algorithm::Md5, Algorithm::Ripemd160, Algorithm::Md5Sha1] {
            let params = PssParams::new(algorithm);
            assert!(verifies(&key, &params, SaltLength::Digest), "{algorithm:?}");
            let mixed = PssParams::new(Algorithm::Sha256).with_mgf1_digest(algorithm);
            assert!(verifies(&key, &mixed, SaltLength::Digest), "{algorithm:?}");
        }
    }

    #[test]
    fn a_nonzero_byte_above_the_encoded_message_is_refused() {
        // At 1025 bits the encoded message is 128 bytes and the signature
        // 129, so its first byte must be zero.
        let key = key(1025);
        let public = key.public_key();
        let params = PssParams::new(Algorithm::Sha256);
        let digest = [0x5a; 32];
        let mut rng = TestRng(5);
        let mut forged = None;
        for _ in 0..64 {
            let signature = key
                .sign_pss(&params, &digest, &mut rng)
                .unwrap_or_else(|err| panic!("{err}"));
            let mut em = public
                .verify_raw(&signature)
                .unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(em.first(), Some(&0));
            em[0] = 1;
            if let Ok(signature) = key.sign_raw(&em, &mut rng) {
                forged = Some(signature);
                break;
            }
        }
        let forged = forged.unwrap_or_else(|| panic!("no 01 || EM below n"));
        assert_eq!(
            public.verify_pss(&params, &digest, &forged),
            Err(Error::InvalidSignature)
        );
    }
}
