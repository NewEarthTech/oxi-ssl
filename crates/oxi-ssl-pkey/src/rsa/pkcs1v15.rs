//! RSASSA-PKCS1-v1_5 over a digest (RFC 8017 §8.2 and §9.2).

use alloc::vec::Vec;

use oxi_ssl_hash::Algorithm;
use oxi_ssl_rand::Rng;
use subtle::ConstantTimeEq;

use super::{Error, RsaPrivateKey, RsaPublicKey};

/// The bytes before the digest in a PKCS#1 v1.5 signature's `T`, for every
/// hash OpenSSL signs with RSA that oxi-ssl-hash has: the DER of
/// `DigestInfo` up to the digest, from RFC 8017 §9.2 note 1 for MD5, SHA-1,
/// and SHA-2, the NIST object identifiers for SHA-3, and RIPEMD-160's
/// (1.3.36.3.2.1), each with NULL parameters, as OpenSSL writes them; and
/// nothing for MD5-SHA1, whose 36 bytes OpenSSL signs bare, as TLS 1.0 and
/// 1.1 do. `None` for the hashes OpenSSL signs RSA with under no padding:
/// SHAKE128, SHAKE256, SHA2-256/192, BLAKE2, and KECCAK.
pub fn digest_info_prefix(algorithm: Algorithm) -> Option<&'static [u8]> {
    // SEQUENCE { SEQUENCE { OID, NULL }, OCTET STRING (length) }, with the
    // OID's last arc and the lengths filled in per hash.
    const fn nist(arc: u8, len: u8) -> [u8; 19] {
        [
            0x30,
            0x11 + len,
            0x30,
            0x0d,
            0x06,
            0x09,
            0x60,
            0x86,
            0x48,
            0x01,
            0x65,
            0x03,
            0x04,
            0x02,
            arc,
            0x05,
            0x00,
            0x04,
            len,
        ]
    }
    const MD5: [u8; 18] = [
        0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05, 0x05,
        0x00, 0x04, 0x10,
    ];
    const SHA1: [u8; 15] = [
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
    ];
    const RIPEMD160: [u8; 15] = [
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x24, 0x03, 0x02, 0x01, 0x05, 0x00, 0x04, 0x14,
    ];
    const SHA256: [u8; 19] = nist(0x01, 32);
    const SHA384: [u8; 19] = nist(0x02, 48);
    const SHA512: [u8; 19] = nist(0x03, 64);
    const SHA224: [u8; 19] = nist(0x04, 28);
    const SHA512_224: [u8; 19] = nist(0x05, 28);
    const SHA512_256: [u8; 19] = nist(0x06, 32);
    const SHA3_224: [u8; 19] = nist(0x07, 28);
    const SHA3_256: [u8; 19] = nist(0x08, 32);
    const SHA3_384: [u8; 19] = nist(0x09, 48);
    const SHA3_512: [u8; 19] = nist(0x0a, 64);
    match algorithm {
        Algorithm::Md5 => Some(&MD5),
        Algorithm::Md5Sha1 => Some(&[]),
        Algorithm::Ripemd160 => Some(&RIPEMD160),
        Algorithm::Sha1 => Some(&SHA1),
        Algorithm::Sha224 => Some(&SHA224),
        Algorithm::Sha256 => Some(&SHA256),
        Algorithm::Sha384 => Some(&SHA384),
        Algorithm::Sha512 => Some(&SHA512),
        Algorithm::Sha512_224 => Some(&SHA512_224),
        Algorithm::Sha512_256 => Some(&SHA512_256),
        Algorithm::Sha3_224 => Some(&SHA3_224),
        Algorithm::Sha3_256 => Some(&SHA3_256),
        Algorithm::Sha3_384 => Some(&SHA3_384),
        Algorithm::Sha3_512 => Some(&SHA3_512),
        _ => None,
    }
}

/// EMSA-PKCS1-v1_5 (RFC 8017 §9.2): `00 01 FF..FF 00 DigestInfo`, `len`
/// bytes long, with the bare digest in place of `DigestInfo` for MD5-SHA1.
fn encode(algorithm: Algorithm, digest: &[u8], len: usize) -> Result<Vec<u8>, Error> {
    let prefix = digest_info_prefix(algorithm).ok_or(Error::UnsupportedDigest(algorithm))?;
    if digest.len() != algorithm.output_len() {
        return Err(Error::InvalidDigestLength);
    }
    let t_len = prefix.len() + digest.len();
    let padding = len
        .checked_sub(t_len + 3)
        .filter(|&padding| padding >= 8)
        .ok_or(Error::DigestTooBigForKey)?;
    let mut em = Vec::with_capacity(len);
    em.extend_from_slice(&[0x00, 0x01]);
    em.resize(2 + padding, 0xff);
    em.push(0x00);
    em.extend_from_slice(prefix);
    em.extend_from_slice(digest);
    Ok(em)
}

impl RsaPrivateKey {
    /// RSASSA-PKCS1-V1_5-SIGN over `digest`, the output of `algorithm`.
    /// The signature is deterministic; `rng` supplies the blinding value
    /// only.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedDigest`] for a hash [`digest_info_prefix`] has no
    /// prefix for, [`Error::InvalidDigestLength`] when `digest` is not the
    /// hash's length, [`Error::DigestTooBigForKey`] when the key is shorter
    /// than the DigestInfo (or MD5-SHA1's bare digest) plus 11 bytes, and
    /// the errors of [`RsaPrivateKey::sign_raw`].
    pub fn sign_pkcs1v15(
        &self,
        algorithm: Algorithm,
        digest: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Vec<u8>, Error> {
        let em = encode(algorithm, digest, self.public_key().size())?;
        self.sign_raw(&em, rng)
    }
}

impl RsaPublicKey {
    /// RSASSA-PKCS1-V1_5-VERIFY over `digest`, the output of `algorithm`:
    /// the signature's encoding must equal the one this key would sign,
    /// byte for byte, as OpenSSL requires.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] when it does not verify; otherwise the
    /// errors of [`RsaPrivateKey::sign_pkcs1v15`]'s encoding and of
    /// [`RsaPublicKey::verify_raw`].
    pub fn verify_pkcs1v15(
        &self,
        algorithm: Algorithm,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let expected = encode(algorithm, digest, self.size())?;
        let em = self.verify_raw(signature)?;
        if bool::from(em.ct_eq(&expected)) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxi_ssl_bignum::{Uint, prime};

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

    /// A key of exactly `2 half` bits: two primes with their top two bits
    /// set.
    fn key(half: usize, rng: &mut TestRng) -> RsaPrivateKey {
        let e = Uint::from_be_bytes(&crate::rsa::F4);
        let bytes = half.div_ceil(8);
        let primes = prime::generate_rsa_prime(half, &e, None, rng).and_then(|p| {
            let q = prime::generate_rsa_prime(half, &e, Some(&p), rng)?;
            Ok((p.to_be_bytes(bytes)?, q.to_be_bytes(bytes)?))
        });
        let (p, q) = primes.unwrap_or_else(|err| panic!("{err}"));
        RsaPrivateKey::from_primes(&p, &q, &crate::rsa::F4).unwrap_or_else(|err| panic!("{err}"))
    }

    #[test]
    fn md5_sha1_is_signed_bare_and_md5_and_ripemd160_in_their_digest_info() {
        // T is the 36 bytes alone for MD5-SHA1, and DigestInfo for the
        // others; each needs T plus 11 bytes of key, so 47, 45, and 46.
        let mut rng = TestRng(0x0047_0045);
        let digest = [0xa5; 36];
        for (algorithm, prefix_len, shortest) in [
            (Algorithm::Md5Sha1, 0, 47),
            (Algorithm::Md5, 18, 45),
            (Algorithm::Ripemd160, 15, 46),
        ] {
            let digest = &digest[..algorithm.output_len()];
            let prefix = digest_info_prefix(algorithm).unwrap_or_else(|| panic!("{algorithm:?}"));
            assert_eq!(prefix.len(), prefix_len);
            let short = key(4 * (shortest - 1), &mut rng);
            assert_eq!(short.public_key().size(), shortest - 1);
            assert_eq!(
                short.sign_pkcs1v15(algorithm, digest, &mut rng),
                Err(Error::DigestTooBigForKey),
                "{algorithm:?}"
            );
            let key = key(4 * shortest, &mut rng);
            let signature = key.sign_pkcs1v15(algorithm, digest, &mut rng);
            let signature = signature.unwrap_or_else(|err| panic!("{algorithm:?}: {err}"));
            let em = key
                .public_key()
                .verify_raw(&signature)
                .unwrap_or_else(|err| panic!("{err}"));
            let mut expected = vec![0x00, 0x01];
            expected.resize(shortest - prefix_len - digest.len() - 1, 0xff);
            expected.push(0x00);
            expected.extend_from_slice(prefix);
            expected.extend_from_slice(digest);
            assert_eq!(em, expected, "{algorithm:?}");
            assert_eq!(
                key.public_key()
                    .verify_pkcs1v15(algorithm, digest, &signature),
                Ok(())
            );
        }
        assert_eq!(digest_info_prefix(Algorithm::Blake2b512), None);
        assert_eq!(digest_info_prefix(Algorithm::Sha256_192), None);
    }

    #[test]
    fn sha256_needs_a_62_byte_key_for_8_bytes_of_padding() {
        // The SHA-256 DigestInfo is 51 bytes; 3 more and 8 of padding make
        // 62.
        let mut rng = TestRng(0x0062_0061);
        let digest = [0x5a; 32];
        let k61 = key(244, &mut rng);
        let k62 = key(248, &mut rng);
        assert_eq!(k61.public_key().size(), 61);
        assert_eq!(k62.public_key().size(), 62);
        assert_eq!(
            k61.sign_pkcs1v15(Algorithm::Sha256, &digest, &mut rng),
            Err(Error::DigestTooBigForKey)
        );
        let signature = k62.sign_pkcs1v15(Algorithm::Sha256, &digest, &mut rng);
        let signature = signature.unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(
            k62.public_key()
                .verify_pkcs1v15(Algorithm::Sha256, &digest, &signature),
            Ok(())
        );
    }
}
