//! ANSI X9.31 signatures over a digest (ANSI X9.31-1998, the RSA scheme of
//! FIPS 186-2), as OpenSSL makes and checks them under its
//! `rsa_padding_mode:x931` (EVP_SIGNATURE-RSA(7)).
//!
//! The signed block is `6B BB .. BB BA`, the digest, and a trailer naming
//! the hash followed by `CC`, as long as the modulus. Its last four bits are
//! 12, so of `s` and `n - s`, whose public operations give the block and
//! `n` minus the block, the verifier can tell which it has; the signer
//! sends the smaller.

use alloc::vec::Vec;

use oxi_ssl_bignum::Uint;
use oxi_ssl_hash::Algorithm;
use oxi_ssl_rand::Rng;
use subtle::ConstantTimeEq;

use super::{Error, RsaPrivateKey, RsaPublicKey};

/// The byte before `CC` that names the hash of an X9.31 block, its
/// ISO/IEC 10118-3 identifier, for the hashes OpenSSL signs X9.31 with:
/// SHA-1, SHA-256, SHA-384, and SHA-512. `None` for every other hash,
/// which OpenSSL refuses for X9.31.
pub fn x931_hash_id(algorithm: Algorithm) -> Option<u8> {
    match algorithm {
        Algorithm::Sha1 => Some(0x33),
        Algorithm::Sha256 => Some(0x34),
        Algorithm::Sha384 => Some(0x36),
        Algorithm::Sha512 => Some(0x35),
        _ => None,
    }
}

/// The X9.31 block of `digest` at `len` bytes: `6B`, `BB`s, `BA`, the
/// digest, its hash's identifier, and `CC`; or `6A` alone in front when the
/// digest and trailer leave one byte.
fn encode(algorithm: Algorithm, digest: &[u8], len: usize) -> Result<Vec<u8>, Error> {
    let id = x931_hash_id(algorithm).ok_or(Error::UnsupportedDigest(algorithm))?;
    if digest.len() != algorithm.output_len() {
        return Err(Error::InvalidDigestLength);
    }
    let header = len
        .checked_sub(digest.len() + 2)
        .filter(|&header| header > 0)
        .ok_or(Error::DigestTooBigForKey)?;
    let mut block = Vec::with_capacity(len);
    if header == 1 {
        block.push(0x6a);
    } else {
        block.push(0x6b);
        block.resize(header - 1, 0xbb);
        block.push(0xba);
    }
    block.extend_from_slice(digest);
    block.extend_from_slice(&[id, 0xcc]);
    Ok(block)
}

impl RsaPrivateKey {
    /// The ANSI X9.31 signature over `digest`, the output of `algorithm`:
    /// the private operation on its block, sent as `s` or `n - s`,
    /// whichever is smaller. The signature is deterministic; `rng` supplies
    /// the blinding value only.
    ///
    /// A key with exactly two bytes for the header signs a block whose
    /// header is `6B BA`, as OpenSSL does, though neither this module nor
    /// OpenSSL verifies one.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedDigest`] for a hash [`x931_hash_id`] does not
    /// name, [`Error::InvalidDigestLength`] when `digest` is not the hash's
    /// length, [`Error::DigestTooBigForKey`] when the key is shorter than
    /// the digest plus 3 bytes, and the errors of
    /// [`RsaPrivateKey::sign_raw`].
    pub fn sign_x931(
        &self,
        algorithm: Algorithm,
        digest: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Vec<u8>, Error> {
        let public = self.public_key();
        let block = encode(algorithm, digest, public.size())?;
        let signature = self.sign_raw(&block, rng)?;
        let other = public.minus(&signature)?;
        Ok(if other < signature { other } else { signature })
    }
}

impl RsaPublicKey {
    /// Whether `signature` is an ANSI X9.31 signature over `digest`, the
    /// output of `algorithm`, as OpenSSL checks one: the signature is read
    /// as a number, so it may be shorter than the modulus; `s` and `n - s`
    /// are both accepted; and the block must equal the one this key would
    /// sign, byte for byte, except that a block whose header is `6B BA`
    /// is refused.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] when it does not verify;
    /// [`Error::SignatureLength`] for a signature longer than the modulus;
    /// otherwise the errors of [`RsaPrivateKey::sign_x931`]'s encoding and
    /// of [`RsaPublicKey::verify_raw`].
    pub fn verify_x931(
        &self,
        algorithm: Algorithm,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let expected = encode(algorithm, digest, self.size())?;
        let k = self.size();
        let start = k
            .checked_sub(signature.len())
            .ok_or(Error::SignatureLength)?;
        let mut padded = alloc::vec![0u8; k];
        if let Some(tail) = padded.get_mut(start..) {
            tail.copy_from_slice(signature);
        }
        let recovered = self.verify_raw(&padded)?;
        let block = if recovered.last().is_some_and(|last| last & 0x0f == 0x0c) {
            recovered
        } else {
            self.minus(&recovered)?
        };
        let short_header = expected.get(..2) == Some(&[0x6b, 0xba]);
        if !short_header && bool::from(block.ct_eq(&expected)) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }

    /// `n - x` for an `x` of [`size`](Self::size) bytes below `n`, at that
    /// length.
    fn minus(&self, x: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = self.modulus().modulus().clone();
        out.sub_assign(&Uint::from_be_bytes(x));
        out.to_be_bytes(self.size())
            .map_err(|_| Error::SignatureOutOfRange)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rsa::F4;
    use oxi_ssl_hash::Hasher;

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

    fn digest(algorithm: Algorithm, message: &[u8]) -> Vec<u8> {
        let mut hasher = Hasher::new(algorithm);
        hasher.update(message);
        let mut out = alloc::vec![0u8; algorithm.output_len()];
        hasher
            .finalize_into(&mut out)
            .unwrap_or_else(|err| panic!("{err}"));
        out
    }

    #[test]
    fn the_block_has_its_header_digest_and_trailer() {
        let hash = [0x11; 20];
        let block = |len| encode(Algorithm::Sha1, &hash, len);
        assert_eq!(block(22), Err(Error::DigestTooBigForKey));
        let mut six_a = alloc::vec![0x6a];
        six_a.extend_from_slice(&hash);
        six_a.extend_from_slice(&[0x33, 0xcc]);
        assert_eq!(block(23), Ok(six_a));
        let long = block(26).unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(&long[..4], &[0x6b, 0xbb, 0xbb, 0xba]);
        assert_eq!(&long[4..24], &hash);
        assert_eq!(&long[24..], &[0x33, 0xcc]);
        assert_eq!(
            block(24).map(|b| b[..2].to_vec()),
            Ok(alloc::vec![0x6b, 0xba])
        );
        for (algorithm, id) in [
            (Algorithm::Sha256, 0x34),
            (Algorithm::Sha384, 0x36),
            (Algorithm::Sha512, 0x35),
        ] {
            let digest = alloc::vec![0; algorithm.output_len()];
            let block = encode(algorithm, &digest, 256).unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(&block[254..], &[id, 0xcc]);
        }
        assert_eq!(
            encode(Algorithm::Sha1, &[0; 19], 64),
            Err(Error::InvalidDigestLength)
        );
        for refused in [
            Algorithm::Sha224,
            Algorithm::Sha512_256,
            Algorithm::Sha3_256,
            Algorithm::Md5,
            Algorithm::Ripemd160,
        ] {
            let digest = alloc::vec![0; refused.output_len()];
            assert_eq!(
                encode(refused, &digest, 256),
                Err(Error::UnsupportedDigest(refused))
            );
        }
    }

    #[test]
    fn the_smaller_of_s_and_n_minus_s_is_sent_and_both_verify() {
        let key = RsaPrivateKey::generate(1024, &F4, &mut TestRng(0x0931))
            .unwrap_or_else(|err| panic!("{err}"));
        let public = key.public_key();
        let n = public.n();
        let mut rng = TestRng(1);
        let mut sent_complement = [false; 2];
        for i in 0..16u8 {
            let digest = digest(Algorithm::Sha256, &[i]);
            let signature = key
                .sign_x931(Algorithm::Sha256, &digest, &mut rng)
                .unwrap_or_else(|err| panic!("{err}"));
            let other = public
                .minus(&signature)
                .unwrap_or_else(|err| panic!("{err}"));
            assert!(signature < other, "{i}");
            let raw = public
                .verify_raw(&signature)
                .unwrap_or_else(|err| panic!("{err}"));
            sent_complement[usize::from(raw.last().is_some_and(|b| b & 0x0f != 0x0c))] = true;
            for sent in [&signature, &other] {
                assert_eq!(public.verify_x931(Algorithm::Sha256, &digest, sent), Ok(()));
            }
            let mut wrong = digest.clone();
            wrong[0] ^= 1;
            assert_eq!(
                public.verify_x931(Algorithm::Sha256, &wrong, &signature),
                Err(Error::InvalidSignature)
            );
            assert_eq!(n.len(), signature.len());
        }
        assert_eq!(sent_complement, [true, true]);
    }

    #[test]
    fn a_signature_is_read_as_a_number_up_to_the_modulus_length() {
        let key = RsaPrivateKey::generate(1024, &F4, &mut TestRng(0x0932))
            .unwrap_or_else(|err| panic!("{err}"));
        let public = key.public_key();
        let mut rng = TestRng(2);
        let (digest, signature) = (0..4096u32)
            .find_map(|i| {
                let digest = digest(Algorithm::Sha1, &i.to_be_bytes());
                let signature = key.sign_x931(Algorithm::Sha1, &digest, &mut rng).ok()?;
                (signature.first() == Some(&0)).then_some((digest, signature))
            })
            .unwrap_or_else(|| panic!("no signature with a leading zero byte"));
        let verify = |signature: &[u8]| public.verify_x931(Algorithm::Sha1, &digest, signature);
        assert_eq!(verify(&signature), Ok(()));
        assert_eq!(verify(&signature[1..]), Ok(()));
        assert_eq!(
            verify(&[&[0][..], &signature].concat()),
            Err(Error::SignatureLength)
        );
        assert_eq!(verify(&public.n()), Err(Error::SignatureOutOfRange));
        assert_eq!(verify(&[]), Err(Error::InvalidSignature));
    }

    #[test]
    fn a_six_b_ba_header_is_signed_but_not_verified() {
        // 192 bits is 24 bytes: SHA-1's 20 and the trailer's 2 leave two
        // for the header, `6B BA`. At 184 bits one is left, `6A`, which
        // verifies. The primes are the 4.1.1 oracle's, from `openssl prime
        // -generate -bits 92` and `96`.
        let mut rng = TestRng(3);
        let keys: [(&[u8], &[u8], bool); 2] = [
            (
                &[
                    0x0c, 0xb7, 0xe2, 0xee, 0x12, 0x5f, 0xdf, 0xb0, 0xe1, 0x88, 0x11, 0xe5,
                ],
                &[
                    0x0c, 0x07, 0xf0, 0xf1, 0x3e, 0x1c, 0x51, 0x4e, 0x63, 0xcd, 0x9d, 0xb1,
                ],
                true,
            ),
            (
                &[
                    0xd5, 0xfc, 0xaa, 0xb4, 0x63, 0xb1, 0x5f, 0x7d, 0xc7, 0x2e, 0xa9, 0x79,
                ],
                &[
                    0xc2, 0x26, 0x22, 0x8f, 0x55, 0xc2, 0x84, 0x0d, 0xa7, 0x15, 0xa9, 0x8f,
                ],
                false,
            ),
        ];
        for (p, q, verifies) in keys {
            let key = RsaPrivateKey::from_primes(p, q, &F4).unwrap_or_else(|err| panic!("{err}"));
            let bits = key.public_key().bits();
            let digest = digest(Algorithm::Sha1, b"short header");
            let signature = key
                .sign_x931(Algorithm::Sha1, &digest, &mut rng)
                .unwrap_or_else(|err| panic!("{err}"));
            let block = key
                .public_key()
                .verify_raw(&signature)
                .unwrap_or_else(|err| panic!("{err}"));
            let header: &[u8] = if verifies { &[0x6a] } else { &[0x6b, 0xba] };
            let recovered = if block.last() == Some(&0xcc) {
                block
            } else {
                key.public_key()
                    .minus(&block)
                    .unwrap_or_else(|err| panic!("{err}"))
            };
            assert_eq!(&recovered[..header.len()], header, "{bits} bits");
            let result = key
                .public_key()
                .verify_x931(Algorithm::Sha1, &digest, &signature);
            assert_eq!(result.is_ok(), verifies, "{bits} bits");
        }
    }
}
