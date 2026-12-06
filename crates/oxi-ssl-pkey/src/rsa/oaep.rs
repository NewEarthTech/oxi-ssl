//! RSAES-OAEP (RFC 8017 §7.1) with MGF1.

use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_bignum::{Residue, Uint};
use oxi_ssl_hash::{Algorithm, Hasher};
use oxi_ssl_rand::Rng;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

use super::mgf1::mgf1_xor;
use super::primitive::blinding;
use super::{Error, RsaPrivateKey, RsaPublicKey, ct};

/// The parameters of RSAES-OAEP: the label's hash, MGF1's hash, and the
/// label.
///
/// [`Default`] is OpenSSL's: SHA-1 for both hashes and an empty label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OaepParams<'a> {
    /// The hash of the label (OpenSSL's `rsa_oaep_md`). Its length `hLen`
    /// sets the padding's: a `k`-byte key holds messages of up to
    /// `k - 2 hLen - 2` bytes.
    pub digest: Algorithm,
    /// The hash inside MGF1 (`rsa_mgf1_md`), which may differ from
    /// `digest`.
    pub mgf1_digest: Algorithm,
    /// The label (`rsa_oaep_label`), of any length.
    pub label: &'a [u8],
}

impl OaepParams<'static> {
    /// `digest` for the label and for MGF1, with an empty label: OpenSSL's
    /// settings when only `rsa_oaep_md` is given.
    pub const fn new(digest: Algorithm) -> Self {
        Self {
            digest,
            mgf1_digest: digest,
            label: &[],
        }
    }
}

impl<'a> OaepParams<'a> {
    /// The same parameters with another MGF1 hash.
    #[must_use]
    pub const fn with_mgf1_digest(self, mgf1_digest: Algorithm) -> Self {
        Self {
            mgf1_digest,
            ..self
        }
    }

    /// The same parameters with another label.
    #[must_use]
    pub const fn with_label<'b>(self, label: &'b [u8]) -> OaepParams<'b> {
        OaepParams {
            digest: self.digest,
            mgf1_digest: self.mgf1_digest,
            label,
        }
    }

    /// `lHash = Hash(L)`, after refusing SHAKE128 and SHAKE256, which
    /// OpenSSL allows for neither hash.
    fn label_hash(&self) -> Result<Vec<u8>, Error> {
        for algorithm in [self.digest, self.mgf1_digest] {
            if algorithm.is_xof() {
                return Err(Error::UnsupportedDigest(algorithm));
            }
        }
        let mut hasher = Hasher::new(self.digest);
        hasher.update(self.label);
        let mut lhash = vec![0u8; self.digest.output_len()];
        hasher
            .finalize_into(&mut lhash)
            .map_err(|_| Error::UnsupportedDigest(self.digest))?;
        Ok(lhash)
    }
}

impl Default for OaepParams<'_> {
    /// SHA-1 for both hashes and an empty label, OpenSSL's defaults.
    fn default() -> Self {
        OaepParams::new(Algorithm::Sha1)
    }
}

/// The length of OAEP's zero padding string PS for a `k`-byte key, a hash
/// of `h_len` bytes, and a message of `m_len` bytes (RFC 8017 §7.1.1, step
/// 1.b).
fn padding_len(k: usize, h_len: usize, m_len: usize) -> Result<usize, Error> {
    k.checked_sub(m_len + 2 * h_len + 2)
        .ok_or(Error::MessageTooLong)
}

impl RsaPublicKey {
    /// RSAES-OAEP-ENCRYPT of `message` under `params`, with a fresh random
    /// seed.
    ///
    /// # Errors
    ///
    /// The errors of [`RsaPublicKey::encrypt_oaep_with_seed`], checked
    /// before the seed is drawn, and [`Error::Rng`] when the generator
    /// fails.
    pub fn encrypt_oaep(
        &self,
        params: &OaepParams<'_>,
        message: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Vec<u8>, Error> {
        self.check_exponent()?;
        let lhash = params.label_hash()?;
        padding_len(self.size(), lhash.len(), message.len())?;
        let mut seed = Zeroizing::new(vec![0u8; lhash.len()]);
        rng.fill_bytes(&mut seed)?;
        self.encrypt_oaep_with_seed(params, message, &seed)
    }

    /// RSAES-OAEP-ENCRYPT with a given seed, which must be as long as the
    /// label hash: the deterministic encryption that known-answer tests
    /// check.
    ///
    /// The encoded message is built in one buffer that is wiped when the
    /// call returns, and the call runs under the stack wipe, so neither the
    /// message, the seed, nor the encoding outlives it.
    ///
    /// # Errors
    ///
    /// In this order, which is OpenSSL's: [`Error::BadExponent`] for an `e`
    /// its public operation refuses, as [`RsaPublicKey::verify_raw`] gives
    /// it; [`Error::UnsupportedDigest`] for SHAKE; [`Error::MessageTooLong`]
    /// for a message longer than `k - 2 hLen - 2` bytes; and
    /// [`Error::InvalidRandomInput`] for a seed of the wrong length.
    pub fn encrypt_oaep_with_seed(
        &self,
        params: &OaepParams<'_>,
        message: &[u8],
        seed: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.check_exponent()?;
        let lhash = params.label_hash()?;
        let ps_len = padding_len(self.size(), lhash.len(), message.len())?;
        if seed.len() != lhash.len() {
            return Err(Error::InvalidRandomInput);
        }
        super::wiping_stack(|| {
            self.encrypt_oaep_checked(params.mgf1_digest, &lhash, ps_len, message, seed)
        })
    }

    /// RSAES-OAEP-ENCRYPT of `message` with `seed` once both have checked,
    /// for the label hash `lhash` and `ps_len` bytes of PS. Not generic and
    /// kept out of line, so that the constant-time scan
    /// (`scripts/ct-scans/rsa.scan`) roots it with the message and the seed
    /// named secret.
    #[inline(never)]
    fn encrypt_oaep_checked(
        &self,
        mgf1: Algorithm,
        lhash: &[u8],
        ps_len: usize,
        message: &[u8],
        seed: &[u8],
    ) -> Result<Vec<u8>, Error> {
        // EM = 00 || maskedSeed || maskedDB, built in place in one buffer of
        // k bytes, at offsets that depend on the lengths only.
        let h_len = lhash.len();
        let mut em = Zeroizing::new(vec![0u8; self.size()]);
        let (head, db) = em
            .split_at_mut_checked(1 + h_len)
            .ok_or(Error::MessageTooLong)?;
        let masked_seed = head.get_mut(1..).ok_or(Error::MessageTooLong)?;
        // DB = lHash || PS || 01 || M; PS is already zeros.
        let (lhash_slot, rest) = db
            .split_at_mut_checked(h_len)
            .ok_or(Error::MessageTooLong)?;
        lhash_slot.copy_from_slice(lhash);
        let (one, m) = rest
            .get_mut(ps_len..)
            .and_then(<[u8]>::split_first_mut)
            .ok_or(Error::MessageTooLong)?;
        if m.len() != message.len() || masked_seed.len() != seed.len() {
            return Err(Error::MessageTooLong);
        }
        *one = 1;
        m.copy_from_slice(message);
        masked_seed.copy_from_slice(seed);
        // maskedDB = DB xor MGF(seed), then maskedSeed = seed xor
        // MGF(maskedDB).
        mgf1_xor(mgf1, masked_seed, db)?;
        mgf1_xor(mgf1, db, masked_seed)?;
        self.rsaep(&em)
    }
}

impl RsaPrivateKey {
    /// RSAES-OAEP-DECRYPT of `ciphertext` under `params`.
    ///
    /// Every way the encoded message can be wrong gives the one error
    /// [`Error::OaepDecoding`], and the decoding reads every byte of it in
    /// time that depends on the lengths only, so neither the error nor the
    /// timing tells the failures apart (Manger 2001). The private operation
    /// is [`RsaPrivateKey::sign_raw`]'s, blinded and checked, and the
    /// message comes back in a buffer that is wiped when it is dropped.
    /// `rng` supplies the blinding value only.
    ///
    /// # Errors
    ///
    /// In OpenSSL's order: [`Error::UnsupportedDigest`] for SHAKE;
    /// [`Error::CiphertextTooSmall`], [`Error::CiphertextTooLong`], and
    /// [`Error::CiphertextOutOfRange`] for a ciphertext that is empty,
    /// longer than the modulus, or not below it; [`Error::OaepDecoding`] for
    /// a key shorter than `2 hLen + 2` bytes and for a wrong encoding; and
    /// [`Error::FaultDetected`], [`Error::RandomnessRejected`], and
    /// [`Error::Rng`] from the private operation.
    pub fn decrypt_oaep(
        &self,
        params: &OaepParams<'_>,
        ciphertext: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let lhash = params.label_hash()?;
        let public = self.public_key();
        let c = public.ciphertext(ciphertext)?;
        if public.size() < 2 * lhash.len() + 2 {
            return Err(Error::OaepDecoding);
        }
        super::wiping_stack(|| {
            let (r, r_inv) = blinding(public.modulus(), rng)?;
            self.decrypt_oaep_blinded(&c, &r, &r_inv, &lhash, params.mgf1_digest)
        })
    }

    /// [`RsaPrivateKey::decrypt_oaep`] after the blinding draw: RSADP of
    /// `c` blinded by `r`, the decoding, and the answer. Not generic and
    /// kept out of line, so that the constant-time scan
    /// (`scripts/ct-scans/rsa.scan`) roots it and sees every step from the
    /// private operation to the one branch, in [`ct::release`], on whether
    /// the encoding checked.
    #[inline(never)]
    fn decrypt_oaep_blinded(
        &self,
        c: &Uint,
        r: &Residue,
        r_inv: &Residue,
        lhash: &[u8],
        mgf1: Algorithm,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut em = self.rsadp(c, r, r_inv)?;
        let (good, len) = decode(&mut em, lhash, mgf1);
        ct::release(em, good, len, Error::OaepDecoding)
    }
}

/// EME-OAEP decoding (RFC 8017 §7.1.2, step 3) of `em` in place, for an
/// `em` of at least `2 hLen + 2` bytes: whether it checks, and the length of
/// its message, which ends up at the front of `em` with zeros after it.
///
/// Every check is computed in full and folded into one [`Choice`]: `Y` is
/// zero, `lHash'` is `lHash`, and the first byte after `lHash'` that is not
/// zero is 01. The 01 is found by a scan over all of DB, and the message is
/// moved by [`ct::shift_left`], so nothing branches on, or reads at an
/// address chosen by, a byte of `em`. Kept out of line so that the
/// constant-time scan (`scripts/ct-scans/rsa.scan`) can root it.
#[inline(never)]
fn decode(em: &mut [u8], lhash: &[u8], mgf1: Algorithm) -> (Choice, u32) {
    let h_len = lhash.len();
    let total = em.len() as u32;
    let Some((y, rest)) = em.split_first_mut() else {
        return (Choice::from(0), 0);
    };
    let Some((seed, db)) = rest.split_at_mut_checked(h_len) else {
        return (Choice::from(0), 0);
    };
    // seed = maskedSeed xor MGF(maskedDB), then DB = maskedDB xor
    // MGF(seed). Only SHAKE fails, which the caller has refused.
    let unmasked = mgf1_xor(mgf1, db, seed).and_then(|()| mgf1_xor(mgf1, seed, db));
    let mut good = Choice::from(u8::from(unmasked.is_ok())) & y.ct_eq(&0);
    let Some((lhash_found, rest)) = db.split_at_checked(h_len) else {
        return (Choice::from(0), 0);
    };
    good &= lhash_found.ct_eq(lhash);
    let mut found = Choice::from(0);
    let mut stray = Choice::from(0);
    let mut one = 0u32;
    for (i, byte) in (0u32..).zip(rest.iter()) {
        let is_one = byte.ct_eq(&1);
        let is_zero = byte.ct_eq(&0);
        one.conditional_assign(&i, is_one & !found);
        stray |= !(found | is_zero | is_one);
        found |= is_one;
    }
    good &= found & !stray;
    // M starts after the 01: Y, the seed, lHash', PS, and the 01 itself.
    let start = 1 + 2 * h_len as u32 + one + 1;
    ct::shift_left(em, start);
    (good, total - start)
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
        RsaPrivateKey::generate(bits, &F4, &mut TestRng(0x0a3e_0000 + bits as u64))
            .unwrap_or_else(|err| panic!("{err}"))
    }

    const FIXED: [Algorithm; 11] = [
        Algorithm::Sha1,
        Algorithm::Sha224,
        Algorithm::Sha256,
        Algorithm::Sha384,
        Algorithm::Sha512,
        Algorithm::Sha512_224,
        Algorithm::Sha512_256,
        Algorithm::Sha3_224,
        Algorithm::Sha3_256,
        Algorithm::Sha3_384,
        Algorithm::Sha3_512,
    ];

    #[test]
    fn every_hash_pair_round_trips_with_and_without_a_label() {
        let key = key(1536);
        let mut rng = TestRng(1);
        let long_label = vec![0x4c; 300];
        for digest in FIXED {
            for mgf1 in FIXED {
                for label in [&b""[..], b"label", &long_label] {
                    let params = OaepParams::new(digest)
                        .with_mgf1_digest(mgf1)
                        .with_label(label);
                    let ciphertext = key
                        .public_key()
                        .encrypt_oaep(&params, b"attack at dawn", &mut rng)
                        .unwrap_or_else(|err| panic!("{err}"));
                    let message = key.decrypt_oaep(&params, &ciphertext, &mut rng);
                    assert_eq!(
                        message.as_deref().map(Vec::as_slice),
                        Ok(&b"attack at dawn"[..]),
                        "{} / {}",
                        digest.name(),
                        mgf1.name()
                    );
                }
            }
        }
    }

    #[test]
    fn the_message_may_fill_the_key_and_no_more() {
        // 1024 bits: k = 128, so SHA-256 leaves 128 - 66 = 62 bytes.
        let key = key(1024);
        let params = OaepParams::new(Algorithm::Sha256);
        let mut rng = TestRng(2);
        let longest = vec![0xee; 62];
        let ciphertext = key.public_key().encrypt_oaep(&params, &longest, &mut rng);
        let ciphertext = ciphertext.unwrap_or_else(|err| panic!("{err}"));
        let message = key.decrypt_oaep(&params, &ciphertext, &mut rng);
        assert_eq!(message.as_deref(), Ok(&longest));
        assert_eq!(
            key.public_key()
                .encrypt_oaep(&params, &[0xee; 63], &mut rng),
            Err(Error::MessageTooLong)
        );
        let empty = key.public_key().encrypt_oaep(&params, &[], &mut rng);
        let empty = empty.unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(
            key.decrypt_oaep(&params, &empty, &mut rng).as_deref(),
            Ok(&Vec::new())
        );
    }

    #[test]
    fn a_key_too_short_for_the_label_hash_refuses_before_the_private_operation() {
        /// Counts the bytes drawn from it.
        struct Counting(usize, TestRng);
        impl Rng for Counting {
            fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
                self.0 += dest.len();
                self.1.fill_bytes(dest)
            }
        }
        // A 1032-bit key has k = 129 bytes, one short of SHA-512's 130: the
        // size alone refuses it, so nothing is blinded or exponentiated and
        // no randomness is drawn. At 1040 bits (k = 130) it decrypts.
        let params = OaepParams::new(Algorithm::Sha512);
        let short = key(1032);
        assert_eq!(short.public_key().size(), 129);
        let mut rng = Counting(0, TestRng(8));
        assert_eq!(
            short.decrypt_oaep(&params, &[1; 129], &mut rng),
            Err(Error::OaepDecoding)
        );
        assert_eq!(rng.0, 0);
        let long_enough = key(1040);
        let ciphertext = long_enough
            .public_key()
            .encrypt_oaep(&params, &[], &mut rng.1)
            .unwrap_or_else(|err| panic!("{err}"));
        let decrypted = long_enough.decrypt_oaep(&params, &ciphertext, &mut rng);
        assert_eq!(decrypted.as_deref(), Ok(&Vec::new()));
        assert!(rng.0 > 0);
    }

    #[test]
    fn a_key_too_short_for_the_label_hash_refuses_both_ways() {
        // SHA-512 needs 2 * 64 + 2 = 130 bytes; a 1024-bit key has 128.
        let key = key(1024);
        let params = OaepParams::new(Algorithm::Sha512);
        let mut rng = TestRng(3);
        assert_eq!(
            key.public_key().encrypt_oaep(&params, &[], &mut rng),
            Err(Error::MessageTooLong)
        );
        let ciphertext = [0x01; 128];
        assert_eq!(
            key.decrypt_oaep(&params, &ciphertext, &mut rng),
            Err(Error::OaepDecoding)
        );
        // The MGF1 hash does not count: SHA-1 labels with SHA-512 masks fit.
        let mixed = OaepParams::new(Algorithm::Sha1).with_mgf1_digest(Algorithm::Sha512);
        assert!(key.public_key().encrypt_oaep(&mixed, &[], &mut rng).is_ok());
    }

    #[test]
    fn shake_is_refused_for_either_hash() {
        let key = key(1024);
        let mut rng = TestRng(4);
        for (params, refused) in [
            (OaepParams::new(Algorithm::Shake128), Algorithm::Shake128),
            (
                OaepParams::new(Algorithm::Sha256).with_mgf1_digest(Algorithm::Shake256),
                Algorithm::Shake256,
            ),
        ] {
            assert_eq!(
                key.public_key().encrypt_oaep(&params, b"m", &mut rng),
                Err(Error::UnsupportedDigest(refused))
            );
            assert_eq!(
                key.decrypt_oaep(&params, &[1; 128], &mut rng),
                Err(Error::UnsupportedDigest(refused))
            );
        }
    }

    /// A change to DB and Y before masking.
    type Edit = fn(&mut Vec<u8>, &mut u8);

    /// The encoded message RFC 8017 §7.1.1 builds, with `edit` applied to
    /// DB and EM before masking: `(DB, Y)`.
    fn encoded(
        k: usize,
        params: &OaepParams<'_>,
        message: &[u8],
        edit: impl Fn(&mut Vec<u8>, &mut u8),
    ) -> Vec<u8> {
        let lhash = params.label_hash().unwrap_or_else(|err| panic!("{err}"));
        let h_len = lhash.len();
        let mut db = lhash.clone();
        db.resize(k - message.len() - h_len - 2, 0);
        db.push(1);
        db.extend_from_slice(message);
        let mut y = 0u8;
        edit(&mut db, &mut y);
        let mut seed = vec![0x5e; h_len];
        mgf1_xor(params.mgf1_digest, &seed.clone(), &mut db).unwrap_or_else(|err| panic!("{err}"));
        mgf1_xor(params.mgf1_digest, &db, &mut seed).unwrap_or_else(|err| panic!("{err}"));
        let mut em = vec![y];
        em.extend_from_slice(&seed);
        em.extend_from_slice(&db);
        em
    }

    #[test]
    fn every_bad_encoding_gives_the_one_error() {
        let key = key(1024);
        let params = OaepParams::new(Algorithm::Sha256);
        let mut rng = TestRng(5);
        let k = key.public_key().size();
        let h_len = 32;
        let cases: [(&str, Edit); 6] = [
            ("Y is 1", |_, y| *y = 1),
            ("Y is 0x80", |_, y| *y = 0x80),
            ("lHash' differs in its last byte", |db, _| db[31] ^= 1),
            ("no 01 separator", |db, _| {
                for byte in db.iter_mut().skip(32) {
                    *byte = 0;
                }
            }),
            ("02 in place of the separator", |db, _| {
                let one = db.iter().skip(32).position(|&b| b == 1).unwrap_or(0) + 32;
                db[one] = 2;
            }),
            ("a nonzero byte in PS", |db, _| db[40] = 7),
        ];
        let good = encoded(k, &params, b"message", |_, _| {});
        let ciphertext = key
            .public_key()
            .rsaep(&good)
            .unwrap_or_else(|err| panic!("{err}"));
        let message = key.decrypt_oaep(&params, &ciphertext, &mut rng);
        assert_eq!(message.as_deref().map(Vec::as_slice), Ok(&b"message"[..]));
        for (name, edit) in cases {
            let em = encoded(k, &params, b"message", edit);
            assert_eq!(em.len(), k);
            let ciphertext = key.public_key().rsaep(&em);
            let ciphertext = ciphertext.unwrap_or_else(|err| panic!("{name}: {err}"));
            assert_eq!(
                key.decrypt_oaep(&params, &ciphertext, &mut rng),
                Err(Error::OaepDecoding),
                "{name}"
            );
        }
        // A wrong label is a wrong lHash'.
        let labelled = params.with_label(b"other");
        assert_eq!(
            key.decrypt_oaep(&labelled, &ciphertext, &mut rng),
            Err(Error::OaepDecoding)
        );
        assert_eq!(h_len, Algorithm::Sha256.output_len());
    }

    #[test]
    fn a_bad_exponent_is_named_before_a_long_message_or_a_bad_hash() {
        let key = key(512);
        let n = key.public_key().n();
        let public = RsaPublicKey::new(&n, &n).unwrap_or_else(|err| panic!("{err}"));
        let mut rng = TestRng(7);
        for params in [OaepParams::default(), OaepParams::new(Algorithm::Shake128)] {
            assert_eq!(
                public.encrypt_oaep(&params, &[0; 100], &mut rng),
                Err(Error::BadExponent)
            );
            assert_eq!(
                public.encrypt_oaep_with_seed(&params, &[0; 100], &[]),
                Err(Error::BadExponent)
            );
        }
    }

    #[test]
    fn the_seed_must_be_the_hash_length() {
        let key = key(1024);
        let params = OaepParams::new(Algorithm::Sha256);
        let public = key.public_key();
        for len in [0, 31, 33] {
            assert_eq!(
                public.encrypt_oaep_with_seed(&params, b"m", &vec![1; len]),
                Err(Error::InvalidRandomInput)
            );
        }
        let first = public.encrypt_oaep_with_seed(&params, b"m", &[1; 32]);
        let again = public.encrypt_oaep_with_seed(&params, b"m", &[1; 32]);
        assert!(first.is_ok());
        assert_eq!(first, again);
    }

    #[test]
    fn the_seed_is_the_generators_next_bytes() {
        // RSADP (RSASP1 computes the same) and the MGF1 unmask recover the
        // seed from each ciphertext: it must be the next bytes the generator
        // yields, so a seed that is not drawn, or drawn short, shows here,
        // and two encryptions of one message must differ.
        let key = key(1024);
        let params = OaepParams::new(Algorithm::Sha256);
        let h_len = 32;
        let mut rng = TestRng(0x5eed);
        let mut expected = TestRng(0x5eed);
        let mut blinding = TestRng(10);
        let mut seen = Vec::new();
        for _ in 0..2 {
            let ciphertext = key
                .public_key()
                .encrypt_oaep(&params, b"same message", &mut rng)
                .unwrap_or_else(|err| panic!("{err}"));
            let em = key
                .sign_raw(&ciphertext, &mut blinding)
                .unwrap_or_else(|err| panic!("{err}"));
            let (masked_seed, masked_db) = em[1..].split_at(h_len);
            let mut seed = masked_seed.to_vec();
            mgf1_xor(params.mgf1_digest, masked_db, &mut seed)
                .unwrap_or_else(|err| panic!("{err}"));
            let mut drawn = vec![0u8; h_len];
            expected
                .fill_bytes(&mut drawn)
                .unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(seed, drawn);
            seen.push((ciphertext, seed));
        }
        assert_ne!(seen[0].0, seen[1].0);
        assert_ne!(seen[0].1, seen[1].1);
    }

    #[test]
    fn decode_reports_the_message_length_at_every_position() {
        // A 512-bit key holds up to 64 - 42 = 22 bytes under SHA-1.
        let key = key(512);
        let params = OaepParams::default();
        let mut rng = TestRng(6);
        for len in 0..=22 {
            let message: Vec<u8> = (0..len).map(|i| i as u8 ^ 0x01).collect();
            let ciphertext = key.public_key().encrypt_oaep(&params, &message, &mut rng);
            let ciphertext = ciphertext.unwrap_or_else(|err| panic!("{err}"));
            let decrypted = key.decrypt_oaep(&params, &ciphertext, &mut rng);
            assert_eq!(decrypted.as_deref(), Ok(&message), "length {len}");
        }
    }

    /// The decoder alone, without the RSA operation, timed by padding class
    /// as `ct::timing` describes. Ignored in the normal run; run it with
    /// `taskset -c 3 cargo test --release -p oxi-ssl-pkey --lib
    /// oaep::tests::decoding -- --ignored --nocapture`.
    #[test]
    #[ignore = "timing measurement; run alone on a pinned core"]
    fn decoding_time_does_not_depend_on_the_padding() {
        let k = 256;
        let params = OaepParams::new(Algorithm::Sha256);
        let lhash = params.label_hash().unwrap_or_else(|err| panic!("{err}"));
        let mut rng = TestRng(11);
        let cases: [(&str, Edit); 8] = [
            ("valid, 32-byte message", |_, _| {}),
            ("valid, drawn again", |_, _| {}),
            ("Y is 1", |_, y| *y = 1),
            ("lHash' differs in its last byte", |db, _| db[31] ^= 1),
            ("no 01 separator", |db, _| {
                for byte in db.iter_mut().skip(32) {
                    *byte = 0;
                }
            }),
            ("02 in place of the separator", |db, _| {
                let one = db.iter().skip(32).position(|&b| b == 1).unwrap_or(0) + 32;
                db[one] = 2;
            }),
            ("a nonzero byte in PS", |db, _| db[100] = 7),
            ("random encoded message", |db, y| {
                for (i, byte) in db.iter_mut().enumerate() {
                    *byte = (i as u8).wrapping_mul(151) ^ 0x3c;
                }
                *y = 0;
            }),
        ];
        let classes: Vec<(&str, Vec<Vec<u8>>)> = cases
            .iter()
            .map(|(name, edit)| {
                let inputs = (0..16)
                    .map(|_| {
                        let mut message = vec![0u8; 32];
                        rng.fill_bytes(&mut message)
                            .unwrap_or_else(|err| panic!("{err}"));
                        encoded(k, &params, &message, edit)
                    })
                    .collect();
                (*name, inputs)
            })
            .collect();
        let results = ct::timing::measure(
            "OAEP decode (unmasking and padding check), SHA-256, RSA-2048",
            &classes,
            (0, 1),
            100_000,
            |em, _| {
                core::hint::black_box(decode(em, &lhash, Algorithm::Sha256));
            },
        );
        ct::timing::assert_flat(&results, 0..classes.len());
    }
}
