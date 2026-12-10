//! RSAES-PKCS1-v1_5 (RFC 8017 §7.2), with the implicit rejection of
//! draft-irtf-cfrg-rsa-guidance-10 (section 7) on decryption, OpenSSL's
//! default since 3.2.
//!
//! A padding check that answers is an oracle that recovers plaintexts
//! (Bleichenbacher 1998). With implicit rejection a ciphertext whose padding
//! does not check decrypts to a synthetic message derived from the private
//! exponent and the ciphertext, the same every time, so a caller that never
//! sees an error has none to leak. The only errors left are those anyone can
//! compute from the ciphertext and the public key: its length and its range.

use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_bignum::{Residue, Uint};
use oxi_ssl_hash::{Digest, Hmac, Sha256};
use oxi_ssl_rand::Rng;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};
use zeroize::Zeroizing;

use super::primitive::blinding;
use super::{Error, RsaPrivateKey, RsaPublicKey, ct};

/// The shortest modulus, in bytes, that holds the padding: `00 02`, eight
/// bytes of PS, and `00`.
const MIN_LEN: usize = 11;

/// Random draws for one nonzero padding byte before giving up, which a
/// working generator does with probability `2^-512`.
const NONZERO_ATTEMPTS: usize = 64;

/// The length of the random padding string PS for a `k`-byte key and an
/// `m_len`-byte message: at least 8 (RFC 8017 §7.2.1, step 1).
fn padding_len(k: usize, m_len: usize) -> Result<usize, Error> {
    k.checked_sub(m_len + 3)
        .filter(|&ps_len| ps_len >= 8)
        .ok_or(Error::MessageTooLong)
}

impl RsaPublicKey {
    /// RSAES-PKCS1-V1_5-ENCRYPT of `message`, with fresh random nonzero
    /// padding.
    ///
    /// # Errors
    ///
    /// The errors of [`RsaPublicKey::encrypt_pkcs1v15_with_padding`],
    /// [`Error::RandomnessRejected`] when the generator gives a zero byte
    /// 64 times running for one padding byte, and [`Error::Rng`] when it
    /// fails.
    pub fn encrypt_pkcs1v15(&self, message: &[u8], rng: &mut impl Rng) -> Result<Vec<u8>, Error> {
        self.check_exponent()?;
        let ps_len = padding_len(self.size(), message.len())?;
        let mut padding = Zeroizing::new(vec![0u8; ps_len]);
        rng.fill_bytes(&mut padding)?;
        for byte in padding.iter_mut() {
            let mut attempts = 0;
            while *byte == 0 {
                if attempts == NONZERO_ATTEMPTS {
                    return Err(Error::RandomnessRejected);
                }
                rng.fill_bytes(core::slice::from_mut(byte))?;
                attempts += 1;
            }
        }
        self.encrypt_pkcs1v15_with_padding(message, &padding)
    }

    /// RSAES-PKCS1-V1_5-ENCRYPT with a given padding string PS, which must be
    /// `k - mLen - 3` nonzero bytes: the deterministic encryption that
    /// known-answer tests check. The encoded message lives in one buffer
    /// that is wiped when the call returns, under the stack wipe.
    ///
    /// # Errors
    ///
    /// In this order, which is OpenSSL's: [`Error::BadExponent`] for an `e`
    /// its public operation refuses, as [`RsaPublicKey::verify_raw`] gives
    /// it; [`Error::MessageTooLong`] for a message longer than `k - 11`
    /// bytes; and [`Error::InvalidRandomInput`] for a padding string of the
    /// wrong length or with a zero byte.
    pub fn encrypt_pkcs1v15_with_padding(
        &self,
        message: &[u8],
        padding: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.check_exponent()?;
        let ps_len = padding_len(self.size(), message.len())?;
        if padding.len() != ps_len || padding.contains(&0) {
            return Err(Error::InvalidRandomInput);
        }
        super::wiping_stack(|| self.encrypt_pkcs1v15_checked(message, padding))
    }

    /// RSAES-PKCS1-V1_5-ENCRYPT of `message` with the padding string
    /// `padding` once both have checked. Not generic and kept out of line,
    /// so that the constant-time scan (`scripts/ct-scans/rsa.scan`) roots it
    /// with the message and the padding named secret.
    #[inline(never)]
    fn encrypt_pkcs1v15_checked(&self, message: &[u8], padding: &[u8]) -> Result<Vec<u8>, Error> {
        // EM = 00 || 02 || PS || 00 || M, in a buffer of exactly k bytes, at
        // offsets that depend on the lengths only.
        let mut em = Zeroizing::new(vec![0u8; self.size()]);
        let (ps, m) = em
            .get_mut(2..)
            .and_then(|rest| rest.split_at_mut_checked(padding.len()))
            .ok_or(Error::MessageTooLong)?;
        ps.copy_from_slice(padding);
        let m = m
            .get_mut(1..)
            .filter(|m| m.len() == message.len())
            .ok_or(Error::MessageTooLong)?;
        m.copy_from_slice(message);
        if let Some(second) = em.get_mut(1) {
            *second = 0x02;
        }
        self.rsaep(&em)
    }
}

impl RsaPrivateKey {
    /// RSAES-PKCS1-V1_5-DECRYPT with implicit rejection
    /// (draft-irtf-cfrg-rsa-guidance-10, section 7.2), OpenSSL's default:
    /// when the padding does not check, the result is a synthetic message
    /// instead of an error, and the same synthetic message as OpenSSL's for
    /// the same key and ciphertext.
    ///
    /// The synthetic message and its length come from `KDK = HMAC-SHA-256(
    /// SHA-256(I2OSP(d, k)), C)`, with `d` as the key holds it and `C` the
    /// ciphertext left-padded to `k` bytes. Both messages are computed for
    /// every ciphertext and the result is chosen byte by byte, so nothing
    /// branches on, or reads at an address chosen by, whether the padding
    /// checked. The private operation is [`RsaPrivateKey::sign_raw`]'s,
    /// blinded and checked; `rng` supplies the blinding value only. The
    /// message comes back in a buffer that is wiped when it is dropped.
    ///
    /// # Errors
    ///
    /// Only for what the ciphertext and the public key show, in OpenSSL's
    /// order: [`Error::CiphertextTooSmall`], [`Error::CiphertextTooLong`],
    /// and [`Error::CiphertextOutOfRange`] for a ciphertext that is empty,
    /// longer than the modulus, or not below it, and [`Error::PkcsDecoding`]
    /// for a key shorter than 11 bytes, as RFC 8017 and the draft require;
    /// and [`Error::FaultDetected`], [`Error::RandomnessRejected`], and
    /// [`Error::Rng`] from the private operation.
    pub fn decrypt_pkcs1v15(
        &self,
        ciphertext: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let (em, len) = self.decrypt_pkcs1v15_block(ciphertext, rng)?;
        ct::release(em, Choice::from(1), len, Error::PkcsDecoding)
    }

    /// [`RsaPrivateKey::decrypt_pkcs1v15`] without cutting the result to
    /// the message's length, for a caller that must not let that length
    /// show either, such as a TLS server reading an RSA-encrypted
    /// pre-master secret, which checks the length and the first two bytes
    /// in constant time (RFC 5246 §7.4.7.1).
    ///
    /// Returns the `k`-byte block with the message, real or synthetic, at
    /// its front and zeros after it, and the message's length. The length
    /// is as secret as the message: read the two only through constant-time
    /// comparisons and selects. The block comes back in a buffer that is
    /// wiped when it is dropped.
    ///
    /// # Errors
    ///
    /// Those of [`RsaPrivateKey::decrypt_pkcs1v15`].
    pub fn decrypt_pkcs1v15_block(
        &self,
        ciphertext: &[u8],
        rng: &mut impl Rng,
    ) -> Result<(Zeroizing<Vec<u8>>, u32), Error> {
        let public = self.public_key();
        let c = public.ciphertext(ciphertext)?;
        let k = public.size();
        if k < MIN_LEN {
            return Err(Error::PkcsDecoding);
        }
        // The draft's C: the ciphertext left-padded to k bytes.
        let mut padded = vec![0u8; k];
        for (slot, byte) in padded.iter_mut().rev().zip(ciphertext.iter().rev()) {
            *slot = *byte;
        }
        super::wiping_stack(|| {
            let (r, r_inv) = blinding(self, rng)?;
            self.decrypt_pkcs1v15_blinded(&c, &r, &r_inv, &padded)
        })
    }

    /// [`RsaPrivateKey::decrypt_pkcs1v15_block`] after the blinding draw:
    /// RSADP of `c` blinded by `r`, then [`implicit_rejection`] with
    /// `padded`, the ciphertext left-padded to `k` bytes; the block and the
    /// message's length. Not generic and kept out of line, so that the
    /// constant-time scan (`scripts/ct-scans/rsa.scan`) roots it and sees
    /// every step from the private operation to the message, which has no
    /// branch on the padding or the length at all.
    #[inline(never)]
    fn decrypt_pkcs1v15_blinded(
        &self,
        c: &Uint,
        r: &Residue,
        r_inv: &Residue,
        padded: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, u32), Error> {
        let mut em = self.rsadp(c, r, r_inv)?;
        let len = implicit_rejection(self, padded, &mut em);
        Ok((em, len))
    }

    /// RSAES-PKCS1-V1_5-DECRYPT without implicit rejection (OpenSSL's
    /// `rsa_pkcs1_implicit_rejection:0`): a padding that does not check is
    /// the error [`Error::PkcsDecoding`].
    ///
    /// Every way the padding can be wrong gives that one error, and the
    /// decoding reads every byte in time that depends on the length only;
    /// the caller must keep the error itself from becoming an oracle, which
    /// [`RsaPrivateKey::decrypt_pkcs1v15`] does for it.
    ///
    /// # Errors
    ///
    /// Those of [`RsaPrivateKey::decrypt_pkcs1v15`], and
    /// [`Error::PkcsDecoding`].
    pub fn decrypt_pkcs1v15_explicit_rejection(
        &self,
        ciphertext: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let public = self.public_key();
        let c = public.ciphertext(ciphertext)?;
        if public.size() < MIN_LEN {
            return Err(Error::PkcsDecoding);
        }
        super::wiping_stack(|| {
            let (r, r_inv) = blinding(self, rng)?;
            self.decrypt_pkcs1v15_explicit_rejection_blinded(&c, &r, &r_inv)
        })
    }

    /// [`RsaPrivateKey::decrypt_pkcs1v15_explicit_rejection`] after the
    /// blinding draw: RSADP of `c` blinded by `r`, the decoding, and the
    /// answer. Not generic and kept out of line, so that the constant-time
    /// scan (`scripts/ct-scans/rsa.scan`) roots it and sees every step from
    /// the private operation to the one branch, in [`ct::release`], on
    /// whether the padding checked.
    #[inline(never)]
    fn decrypt_pkcs1v15_explicit_rejection_blinded(
        &self,
        c: &Uint,
        r: &Residue,
        r_inv: &Residue,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut em = self.rsadp(c, r, r_inv)?;
        let (good, len) = decode(&mut em);
        ct::release(em, good, len, Error::PkcsDecoding)
    }
}

/// EME-PKCS1-v1_5 decoding (RFC 8017 §7.2.2, step 3) of `em` in place, for
/// an `em` of at least 11 bytes: whether it checks, and the length of its
/// message, which ends up at the front of `em` with zeros after it.
///
/// Every check is computed in full and folded into one [`Choice`]: the
/// first byte is 00, the second 02, and the first 00 after them comes at
/// least eight bytes later. The separator is found by a scan over every byte, and
/// the message is moved by [`ct::shift_left`], so nothing branches on, or
/// reads at an address chosen by, a byte of `em`. Kept out of line so that
/// the constant-time scan (`scripts/ct-scans/rsa.scan`) can root it.
#[inline(never)]
fn decode(em: &mut [u8]) -> (Choice, u32) {
    let total = em.len() as u32;
    let zero = Choice::from(0);
    let mut good = em.first().map_or(zero, |byte| byte.ct_eq(&0x00))
        & em.get(1).map_or(zero, |byte| byte.ct_eq(&0x02));
    let mut found = Choice::from(0);
    let mut separator = 0u32;
    for (i, byte) in (0u32..).zip(em.iter()).skip(2) {
        let is_zero = byte.ct_eq(&0x00);
        separator.conditional_assign(&i, is_zero & !found);
        found |= is_zero;
    }
    // PS runs from byte 2 to the separator and must be 8 bytes or more, so
    // the separator must sit at byte 10 or later. Without a 00 it stays at
    // 0, which fails the same comparison.
    good &= separator.ct_gt(&9);
    ct::shift_left(em, separator + 1);
    (good, total - separator - 1)
}

/// Steps 3 to 5 of the draft's decryption, on `em`, the `k`-byte RSADP
/// output, for the ciphertext `c` left-padded to `k` bytes, `k` at least
/// 11: leaves the message to return at the front of `em` and returns its
/// length.
///
/// The synthetic message and its length are derived for every ciphertext,
/// [`decode`] runs on every one, and each byte of the result is selected
/// between the two, so the time and the memory read depend on the lengths
/// only. Kept out of line so that the constant-time scan can root it.
#[inline(never)]
fn implicit_rejection(key: &RsaPrivateKey, c: &[u8], em: &mut [u8]) -> u32 {
    let k = em.len();
    let mut kdk = Zeroizing::new([0u8; 32]);
    key_derivation_key(key, c, &mut kdk);
    let mut lengths = Zeroizing::new([0u8; 256]);
    irprf(&kdk, b"length", &mut *lengths);
    let mut synthetic = Zeroizing::new(vec![0u8; k]);
    irprf(&kdk, b"message", &mut synthetic);
    let synthetic_len = synthetic_length(&lengths, k.saturating_sub(MIN_LEN) as u32);
    // The last synthetic_len bytes of the synthetic message, at the front.
    ct::shift_left(&mut synthetic, k as u32 - synthetic_len);
    let (good, len) = decode(em);
    for (byte, replacement) in em.iter_mut().zip(synthetic.iter()) {
        byte.conditional_assign(replacement, !good);
    }
    u32::conditional_select(&synthetic_len, &len, good)
}

/// The key derivation key (draft section 7.2, step 3.1): `HMAC-SHA-256(
/// SHA-256(I2OSP(d, k)), C)`, into `kdk`, for the `k`-byte padded
/// ciphertext `c`. Every intermediate lives in a buffer wiped on return.
fn key_derivation_key(key: &RsaPrivateKey, c: &[u8], kdk: &mut [u8; 32]) {
    let mut d = Zeroizing::new(vec![0u8; c.len()]);
    ct::write_be(key.private_exponent(), &mut d);
    let mut d_hash = Zeroizing::new([0u8; 32]);
    let mut hasher = Sha256::default();
    hasher.update(&d);
    hasher.finalize_into(&mut d_hash);
    let mut mac = Hmac::<Sha256>::default();
    mac.set_key(&*d_hash);
    mac.update(c);
    mac.finalize_into(kdk);
}

/// IRPRF (draft section 7.1): `out.len()` bytes, the HMAC-SHA-256 under
/// `kdk` of `I || label || bitLength` for `I` = 0, 1, and so on, each
/// counter and the output length in bits two bytes big-endian, concatenated
/// and cut to length. `out` is at most 2048 bytes (a 16384-bit modulus), so
/// its length in bits fits two bytes and the draft's 8192-byte limit is
/// never reached.
fn irprf(kdk: &[u8; 32], label: &[u8], out: &mut [u8]) {
    let mut mac = Hmac::<Sha256>::default();
    mac.set_key(kdk);
    let bits = ((out.len() * 8) as u16).to_be_bytes();
    let mut block = Zeroizing::new([0u8; 32]);
    for (counter, chunk) in (0u16..).zip(out.chunks_mut(32)) {
        mac.update(&counter.to_be_bytes());
        mac.update(label);
        mac.update(&bits);
        mac.finalize_into(&mut block);
        for (byte, value) in chunk.iter_mut().zip(block.iter()) {
            *byte = *value;
        }
    }
}

/// The synthetic message's length (draft section 7.2, step 3.3): of the
/// 128 two-byte big-endian candidates in `lengths`, each cut to a bit
/// length, the last one that is at most `max`, or 0 when none is. Every
/// candidate is read and compared alike.
///
/// The draft cuts each candidate to the bit length of `max`, `k - 11`;
/// OpenSSL cuts it to the bit length of `max + 1`, and this follows OpenSSL,
/// whose synthetic messages it must match byte for byte. The two differ
/// only when `k - 10` is a power of two (keys of 12, 14, 18, 26, 42, 74,
/// 138, 266, 522, and 1034 bytes), where OpenSSL's mask has one bit more;
/// the draft's vectors, at 256, 257, 384, and 512 bytes, agree with both
/// (docs/research/rsa-oracle.md).
fn synthetic_length(lengths: &[u8; 256], max: u32) -> u32 {
    let mask = (1u32 << (u32::BITS - (max + 1).leading_zeros())) - 1;
    let mut chosen = 0u32;
    let (pairs, _) = lengths.as_chunks::<2>();
    for &pair in pairs {
        let candidate = u32::from(u16::from_be_bytes(pair)) & mask;
        chosen.conditional_assign(&candidate, !candidate.ct_gt(&max));
    }
    chosen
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
        RsaPrivateKey::generate(bits, &F4, &mut TestRng(0x91c5_0000 + bits as u64))
            .unwrap_or_else(|err| panic!("{err}"))
    }

    /// Keys of 8, 10, and 11 bytes, from primes the 4.1.1 oracle drew with
    /// `openssl prime -generate -bits 32`, `40`, and `44`.
    fn small_key(k: usize) -> RsaPrivateKey {
        let (p, q): (&[u8], &[u8]) = match k {
            8 => (&[0xf3, 0x66, 0x4d, 0x3b], &[0xe6, 0x93, 0x52, 0xd7]),
            10 => (
                &[0xee, 0xbd, 0x04, 0x15, 0xb3],
                &[0xd6, 0x62, 0xea, 0xaa, 0x6f],
            ),
            _ => (
                &[0x0c, 0x85, 0x31, 0x77, 0x49, 0xc5],
                &[0x0e, 0xc6, 0x12, 0xc5, 0x1f, 0x21],
            ),
        };
        let key = RsaPrivateKey::from_primes(p, q, &F4).unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(key.public_key().size(), k);
        key
    }

    /// The ciphertext of an arbitrary encoded message.
    fn raw(key: &RsaPrivateKey, em: &[u8]) -> Vec<u8> {
        key.public_key()
            .rsaep(em)
            .unwrap_or_else(|err| panic!("{err}"))
    }

    /// `00 02 PS 00 M` with `ps_len` bytes of 0x5a padding.
    fn encoded(k: usize, ps_len: usize, message: &[u8]) -> Vec<u8> {
        let mut em = vec![0x00, 0x02];
        em.resize(2 + ps_len, 0x5a);
        em.push(0x00);
        em.extend_from_slice(message);
        assert_eq!(em.len(), k);
        em
    }

    /// A decryption under test, which says whether it gave a message.
    type Decrypt<'a> = &'a dyn Fn(&[u8]) -> bool;

    /// A ciphertext and what is wrong with its padding.
    type Case = (&'static str, Vec<u8>);

    /// How many decryptions of each ciphertext one trial times, interleaved.
    const RUNS: usize = 51;

    /// How many trials a padding gets before it counts as leaking. The
    /// fastest time of each side is kept across trials: noise only slows a
    /// run, so on a busy machine the two fastest times come closer as runs
    /// add up, while a real leak slows every run of the bad padding and
    /// keeps them [`BOUND`] apart however many there are.
    const TRIALS: usize = 20;

    /// The largest ratio of the two fastest times a trial allows.
    const BOUND: f64 = 1.5;

    /// The fastest of [`RUNS`] interleaved runs of `decrypt` on the good
    /// ciphertext and on `bad`, each timed on its own.
    fn fastest(
        decrypt: Decrypt<'_>,
        good: &[u8],
        bad: &[u8],
    ) -> (std::time::Duration, std::time::Duration) {
        let time = |ciphertext: &[u8], best: &mut std::time::Duration| {
            let start = std::time::Instant::now();
            core::hint::black_box(decrypt(core::hint::black_box(ciphertext)));
            *best = (*best).min(start.elapsed());
        };
        let (mut fast_good, mut fast_bad) = (std::time::Duration::MAX, std::time::Duration::MAX);
        for _ in 0..RUNS {
            time(good, &mut fast_good);
            time(bad, &mut fast_bad);
        }
        (fast_good, fast_bad)
    }

    /// Every padding failure decrypts in the time a good padding takes
    /// with a key of three primes, as
    /// `pkeyutl::rsa::tests::decryption_takes_as_long_whatever_the_padding_says`
    /// checks two-prime keys through the command, under PKCS#1 v1.5 with
    /// implicit rejection and without it, and under OAEP: the fastest of
    /// the interleaved runs of each, which noise on a busy machine only
    /// slows, differ by less than a factor of 1.5, and a padding fails only
    /// when the fastest of 20 trials of 51 runs each still do not. A bad
    /// padding that repeats the exponentiation fails, idle and under load.
    #[test]
    fn a_three_prime_decryption_takes_as_long_whatever_the_padding_says() {
        let key = RsaPrivateKey::generate_multi_prime(2048, 3, &F4, &mut TestRng(0x3a11))
            .unwrap_or_else(|err| panic!("{err}"));
        let good = encoded(256, 221, &[0x41; 32]);
        let changed = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut em = good.clone();
            f(&mut em);
            raw(&key, &em)
        };
        let pkcs1 = [
            ("good", raw(&key, &good)),
            ("first byte", changed(&|em| em[0] = 0x01)),
            ("block type 1", changed(&|em| em[1] = 0x01)),
            ("no separator", changed(&|em| em[223] = 0x5a)),
            ("seven bytes of padding", changed(&|em| em[9] = 0x00)),
        ];
        let params = crate::rsa::OaepParams::new(oxi_ssl_hash::Algorithm::Sha256);
        let ciphertext = key
            .public_key()
            .encrypt_oaep_with_seed(&params, &[0x41; 32], &[0x17; 32])
            .unwrap_or_else(|err| panic!("{err}"));
        let oaep_em = key
            .sign_raw(&ciphertext, &mut TestRng(1))
            .unwrap_or_else(|err| panic!("{err}"));
        let oaep_changed = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut em = oaep_em.clone();
            f(&mut em);
            raw(&key, &em)
        };
        let oaep = [
            ("good", ciphertext.clone()),
            ("first byte", oaep_changed(&|em| em[0] = 0x01)),
            ("label hash", oaep_changed(&|em| em[40] ^= 0x01)),
            ("last byte", oaep_changed(&|em| em[255] ^= 0x01)),
            ("masked seed", oaep_changed(&|em| em[5] ^= 0x80)),
        ];
        let implicit = |c: &[u8]| key.decrypt_pkcs1v15(c, &mut TestRng(2)).is_ok();
        let explicit = |c: &[u8]| {
            key.decrypt_pkcs1v15_explicit_rejection(c, &mut TestRng(3))
                .is_ok()
        };
        let oaep_decrypt = |c: &[u8]| key.decrypt_oaep(&params, c, &mut TestRng(4)).is_ok();
        let runs: [(&str, Decrypt<'_>, &[Case]); 3] = [
            ("implicit", &implicit, &pkcs1),
            ("explicit", &explicit, &pkcs1),
            ("oaep", &oaep_decrypt, &oaep),
        ];
        for (mode, decrypt, ciphertexts) in runs {
            let good = &ciphertexts[0].1;
            for (what, bad) in &ciphertexts[1..] {
                let (mut good_time, mut bad_time) =
                    (std::time::Duration::MAX, std::time::Duration::MAX);
                let mut ratio = f64::INFINITY;
                for trial in 1..=TRIALS {
                    let (good_now, bad_now) = fastest(decrypt, good, bad);
                    good_time = good_time.min(good_now);
                    bad_time = bad_time.min(bad_now);
                    ratio = good_time.max(bad_time).as_secs_f64()
                        / good_time.min(bad_time).as_secs_f64();
                    std::eprintln!(
                        "{mode}, {what}, trial {trial}: good {good_time:?}, bad {bad_time:?}, ratio {ratio:.3}"
                    );
                    if ratio < BOUND {
                        break;
                    }
                }
                assert!(
                    ratio < BOUND,
                    "{mode}, {what}: after {TRIALS} trials the fastest good and bad decryptions, {good_time:?} and {bad_time:?}, are still {ratio:.3} apart"
                );
            }
        }
    }

    #[test]
    fn messages_of_every_length_round_trip_both_ways() {
        let key = key(512);
        let k = key.public_key().size();
        let mut rng = TestRng(1);
        for len in 0..=k - 11 {
            let message: Vec<u8> = (0..len).map(|i| (i as u8) ^ 0x80).collect();
            let ciphertext = key.public_key().encrypt_pkcs1v15(&message, &mut rng);
            let ciphertext = ciphertext.unwrap_or_else(|err| panic!("{err}"));
            let implicit = key.decrypt_pkcs1v15(&ciphertext, &mut rng);
            let explicit = key.decrypt_pkcs1v15_explicit_rejection(&ciphertext, &mut rng);
            assert_eq!(implicit.as_deref(), Ok(&message), "length {len}");
            assert_eq!(explicit.as_deref(), Ok(&message), "length {len}");
        }
        assert_eq!(
            key.public_key()
                .encrypt_pkcs1v15(&vec![0; k - 10], &mut rng),
            Err(Error::MessageTooLong)
        );
    }

    #[test]
    fn the_padding_is_nonzero_even_from_a_generator_that_gives_zeros() {
        // The first draws of this generator hold zero bytes; every padding
        // byte must come out nonzero all the same.
        struct Zeros(usize);
        impl Rng for Zeros {
            fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
                for byte in dest {
                    self.0 += 1;
                    *byte = if self.0.is_multiple_of(3) {
                        0
                    } else {
                        self.0 as u8 | 1
                    };
                }
                Ok(())
            }
        }
        let key = key(512);
        let ciphertext = key.public_key().encrypt_pkcs1v15(b"m", &mut Zeros(0));
        let ciphertext = ciphertext.unwrap_or_else(|err| panic!("{err}"));
        // RSASP1 is RSADP: the encoded message back.
        let em = key
            .sign_raw(&ciphertext, &mut TestRng(2))
            .unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(&em[..2], &[0x00, 0x02]);
        assert!(em[2..em.len() - 2].iter().all(|&byte| byte != 0));
        assert_eq!(&em[em.len() - 2..], &[0x00, b'm']);

        struct AllZero;
        impl Rng for AllZero {
            fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
                dest.fill(0);
                Ok(())
            }
        }
        assert_eq!(
            key.public_key().encrypt_pkcs1v15(b"m", &mut AllZero),
            Err(Error::RandomnessRejected)
        );
    }

    #[test]
    fn the_padding_is_the_generators_next_bytes() {
        // RSADP (RSASP1 computes the same) recovers EM from each ciphertext:
        // its PS must be the next bytes the generator yields, each zero byte
        // redrawn alone where it falls, so a padding that is not drawn, or
        // not all drawn, shows here, and two encryptions of one message must
        // differ. The seed puts a zero byte in each encryption's first draw.
        let key = key(1024);
        let message = b"same message";
        let ps_len = key.public_key().size() - 3 - message.len();
        let mut rng = TestRng(0x9ad7);
        let mut expected = TestRng(0x9ad7);
        let mut blinding = TestRng(10);
        let mut ciphertexts = Vec::new();
        for _ in 0..2 {
            let ciphertext = key
                .public_key()
                .encrypt_pkcs1v15(message, &mut rng)
                .unwrap_or_else(|err| panic!("{err}"));
            let em = key
                .sign_raw(&ciphertext, &mut blinding)
                .unwrap_or_else(|err| panic!("{err}"));
            let mut drawn = vec![0u8; ps_len];
            expected
                .fill_bytes(&mut drawn)
                .unwrap_or_else(|err| panic!("{err}"));
            assert!(drawn.contains(&0), "the seed draws no zero byte");
            for byte in drawn.iter_mut() {
                while *byte == 0 {
                    expected
                        .fill_bytes(core::slice::from_mut(byte))
                        .unwrap_or_else(|err| panic!("{err}"));
                }
            }
            assert_eq!(&em[..2], &[0x00, 0x02]);
            assert_eq!(&em[2..2 + ps_len], drawn.as_slice());
            assert_eq!(&em[2 + ps_len..], [&[0x00][..], message].concat());
            ciphertexts.push(ciphertext);
        }
        assert_ne!(ciphertexts[0], ciphertexts[1]);
    }

    #[test]
    fn the_padding_string_must_fit_the_message() {
        let key = key(512);
        let public = key.public_key();
        let k = public.size();
        let ps_len = k - 3 - 5;
        assert!(
            public
                .encrypt_pkcs1v15_with_padding(b"hello", &vec![1; ps_len])
                .is_ok()
        );
        for padding in [vec![1; ps_len - 1], vec![1; ps_len + 1], {
            let mut zero = vec![1; ps_len];
            zero[3] = 0;
            zero
        }] {
            assert_eq!(
                public.encrypt_pkcs1v15_with_padding(b"hello", &padding),
                Err(Error::InvalidRandomInput)
            );
        }
    }

    /// Encoded messages that break one rule each, as `(name, EM)`.
    fn bad_encodings(k: usize) -> Vec<(&'static str, Vec<u8>)> {
        let good = encoded(k, k - 3 - 4, b"four");
        let edit = |index: usize, value: u8| {
            let mut em = good.clone();
            em[index] = value;
            em
        };
        vec![
            ("first byte 01", edit(0, 0x01)),
            ("second byte 01", edit(1, 0x01)),
            ("second byte 00", edit(1, 0x00)),
            ("second byte 03", edit(1, 0x03)),
            ("no separator", edit(k - 5, 0x5a)),
            ("seven bytes of padding", encoded(k, 7, &vec![0x33; k - 10])),
            ("zero in the eighth byte of padding", edit(9, 0x00)),
            ("zero in the first byte of padding", edit(2, 0x00)),
        ]
    }

    #[test]
    fn every_bad_padding_gives_one_error_without_implicit_rejection() {
        let key = key(512);
        let k = key.public_key().size();
        let mut rng = TestRng(3);
        let shortest = encoded(k, 8, &vec![0x44; k - 11]);
        let decrypted = key.decrypt_pkcs1v15_explicit_rejection(&raw(&key, &shortest), &mut rng);
        assert_eq!(decrypted.as_deref(), Ok(&vec![0x44; k - 11]));
        for (name, em) in bad_encodings(k) {
            assert_eq!(
                key.decrypt_pkcs1v15_explicit_rejection(&raw(&key, &em), &mut rng),
                Err(Error::PkcsDecoding),
                "{name}"
            );
        }
    }

    #[test]
    fn a_bad_padding_decrypts_to_a_fixed_synthetic_message() {
        let key = key(512);
        let k = key.public_key().size();
        for (name, em) in bad_encodings(k) {
            let ciphertext = raw(&key, &em);
            let first = key.decrypt_pkcs1v15(&ciphertext, &mut TestRng(4));
            let second = key.decrypt_pkcs1v15(&ciphertext, &mut TestRng(5));
            let first = first.unwrap_or_else(|err| panic!("{name}: {err}"));
            assert_eq!(second.as_ref(), Ok(&first), "{name}");
            assert!(first.len() <= k - 11, "{name}");
            assert_ne!(first.as_slice(), b"four", "{name}");
        }
    }

    #[test]
    fn the_block_holds_the_message_at_its_front_and_zeros_after() {
        let key = key(512);
        let k = key.public_key().size();
        let good = encoded(k, k - 3 - 48, &[0x03; 48]);
        let cases = core::iter::once(("good", good)).chain(bad_encodings(k));
        for (name, em) in cases {
            let ciphertext = raw(&key, &em);
            let message = key
                .decrypt_pkcs1v15(&ciphertext, &mut TestRng(6))
                .unwrap_or_else(|err| panic!("{name}: {err}"));
            let (block, len) = key
                .decrypt_pkcs1v15_block(&ciphertext, &mut TestRng(7))
                .unwrap_or_else(|err| panic!("{name}: {err}"));
            assert_eq!(block.len(), k, "{name}");
            assert_eq!(len as usize, message.len(), "{name}");
            assert_eq!(&block[..message.len()], message.as_slice(), "{name}");
            assert!(
                block[message.len()..].iter().all(|&byte| byte == 0),
                "{name}"
            );
        }
    }

    #[test]
    fn a_shorter_ciphertext_is_read_as_its_number() {
        // A ciphertext with a leading zero byte decrypts the same with and
        // without it, synthetic messages included, since the key derivation
        // pads it back to k bytes.
        let key = key(512);
        let mut rng = TestRng(6);
        let mut seen = [false; 2];
        for seed in 0..2000u64 {
            let em = encoded(64, 64 - 3 - 4, &seed.to_be_bytes()[4..]);
            let mut bad = em.clone();
            bad[1] = 0x03;
            for (valid, em) in [(true, em), (false, bad)] {
                let ciphertext = raw(&key, &em);
                if ciphertext[0] != 0 {
                    continue;
                }
                seen[usize::from(valid)] = true;
                let full = key.decrypt_pkcs1v15(&ciphertext, &mut rng);
                let short = key.decrypt_pkcs1v15(&ciphertext[1..], &mut rng);
                assert_eq!(full, short, "seed {seed}");
            }
            if seen == [true, true] {
                break;
            }
        }
        assert_eq!(seen, [true, true]);
    }

    /// A generator that counts the bytes drawn from it.
    struct Counting(usize, TestRng);

    impl Rng for Counting {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
            self.0 += dest.len();
            self.1.fill_bytes(dest)
        }
    }

    #[test]
    fn a_key_under_eleven_bytes_refuses_before_the_private_operation() {
        // The padding cannot fit, which the key's size shows, so neither
        // decryption blinds and exponentiates first: no randomness is drawn.
        for k in [8, 10] {
            let key = small_key(k);
            let mut rng = Counting(0, TestRng(12));
            assert_eq!(
                key.decrypt_pkcs1v15(&[2], &mut rng),
                Err(Error::PkcsDecoding)
            );
            assert_eq!(
                key.decrypt_pkcs1v15_explicit_rejection(&[2], &mut rng),
                Err(Error::PkcsDecoding)
            );
            assert_eq!(rng.0, 0, "{k} bytes");
        }
        let key = small_key(11);
        let mut rng = Counting(0, TestRng(13));
        assert!(key.decrypt_pkcs1v15(&[2], &mut rng).is_ok());
        assert!(rng.0 > 0);
    }

    #[test]
    fn keys_shorter_than_eleven_bytes_refuse_to_decrypt() {
        let mut rng = TestRng(7);
        for k in [8, 10] {
            let key = small_key(k);
            for decrypted in [
                key.decrypt_pkcs1v15(&[2], &mut rng),
                key.decrypt_pkcs1v15_explicit_rejection(&[2], &mut rng),
            ] {
                assert_eq!(decrypted, Err(Error::PkcsDecoding), "{k} bytes");
            }
            assert_eq!(
                key.public_key().encrypt_pkcs1v15(&[], &mut rng),
                Err(Error::MessageTooLong)
            );
        }
        // At 11 bytes the padding fits an empty message, and every synthetic
        // message is empty too.
        let key = small_key(11);
        let ciphertext = key.public_key().encrypt_pkcs1v15(&[], &mut rng);
        let ciphertext = ciphertext.unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(
            key.decrypt_pkcs1v15(&ciphertext, &mut rng).as_deref(),
            Ok(&Vec::new())
        );
        assert_eq!(
            key.decrypt_pkcs1v15(&[2], &mut rng).as_deref(),
            Ok(&Vec::new())
        );
    }

    #[test]
    fn synthetic_lengths_take_the_last_candidate_that_fits() {
        let mut lengths = [0u8; 256];
        // max 245 (k = 256): mask 0xff. Candidates 0x01f5 -> 0xf5 = 245
        // fits; 0x00f6 -> 246 does not.
        lengths[0..2].copy_from_slice(&[0x01, 0xf5]);
        lengths[254..256].copy_from_slice(&[0x00, 0xf6]);
        assert_eq!(synthetic_length(&lengths, 245), 0);
        let last_fits = {
            let mut l = [0xffu8; 256];
            l[100..102].copy_from_slice(&[0x12, 0x34]);
            l
        };
        // 0x1234 & 0xff = 0x34 = 52 fits; every 0xffff -> 255 does not.
        assert_eq!(synthetic_length(&last_fits, 245), 52);
        assert_eq!(synthetic_length(&[0xff; 256], 245), 0);
        // max 0 (k = 11): every candidate is cut to one bit, and only 0
        // fits.
        assert_eq!(synthetic_length(&[0xab; 256], 0), 0);
        assert_eq!(synthetic_length(&[0x01; 256], 0), 0);
    }

    #[test]
    fn candidates_are_cut_to_the_bit_length_of_k_minus_10() {
        // k = 12, max 1: OpenSSL cuts to two bits, the bit length of 2, not
        // to one, the bit length of 1. The last candidate, 0x0002, is then 2
        // and does not fit, so the one before it, 1, is taken; cut to one
        // bit it would be 0 and fit.
        let mut lengths = [0u8; 256];
        lengths[252..254].copy_from_slice(&[0x00, 0x01]);
        lengths[254..256].copy_from_slice(&[0x00, 0x02]);
        assert_eq!(synthetic_length(&lengths, 1), 1);
        // k = 18, max 7: four bits, so 0x000f is 15 and does not fit, where
        // three bits would make it 7.
        lengths[254..256].copy_from_slice(&[0x00, 0x0f]);
        assert_eq!(synthetic_length(&lengths, 7), 1);
        // k = 19, max 8: four bits either way.
        assert_eq!(synthetic_length(&lengths, 8), 1);
        lengths[254..256].copy_from_slice(&[0x00, 0x18]);
        assert_eq!(synthetic_length(&lengths, 8), 8);
        // k = 13, max 2: two bits, the bit length of 3, so the mask is 3 and
        // 0x0006 is cut to 2, which fits. Three bits, the bit length of
        // k - 9 = 4, would leave it 6 and take the 1 before it.
        lengths[254..256].copy_from_slice(&[0x00, 0x06]);
        assert_eq!(synthetic_length(&lengths, 2), 2);
    }

    #[test]
    fn a_bad_exponent_is_named_before_a_long_message() {
        // e = n is refused by the public operation, which OpenSSL checks
        // before it pads.
        let key = key(512);
        let n = key.public_key().n();
        let public = RsaPublicKey::new(&n, &n).unwrap_or_else(|err| panic!("{err}"));
        let mut rng = TestRng(9);
        assert_eq!(
            public.encrypt_pkcs1v15(&[0; 100], &mut rng),
            Err(Error::BadExponent)
        );
        assert_eq!(
            public.encrypt_pkcs1v15_with_padding(&[0; 100], &[]),
            Err(Error::BadExponent)
        );
    }

    #[test]
    fn ciphertexts_are_checked_in_openssl_order() {
        let key = key(512);
        let mut rng = TestRng(8);
        let n = key.public_key().n();
        let mut long = vec![0u8];
        long.extend_from_slice(&n);
        let cases: [(&[u8], Error); 3] = [
            (&[], Error::CiphertextTooSmall),
            (&long, Error::CiphertextTooLong),
            (&n, Error::CiphertextOutOfRange),
        ];
        for (ciphertext, error) in cases {
            assert_eq!(key.decrypt_pkcs1v15(ciphertext, &mut rng), Err(error));
            assert_eq!(
                key.decrypt_pkcs1v15_explicit_rejection(ciphertext, &mut rng),
                Err(error)
            );
        }
    }

    /// `00 02 PS 00 M` with random nonzero PS of `ps_len` bytes and a random
    /// message filling the rest.
    fn random_encoded(k: usize, ps_len: usize, rng: &mut TestRng) -> Vec<u8> {
        let mut em = vec![0x00, 0x02];
        let mut ps = vec![0u8; ps_len];
        rng.fill_bytes(&mut ps)
            .unwrap_or_else(|err| panic!("{err}"));
        em.extend(ps.iter().map(|&b| b | 0x01));
        em.push(0x00);
        let mut message = vec![0u8; k - em.len()];
        rng.fill_bytes(&mut message)
            .unwrap_or_else(|err| panic!("{err}"));
        em.extend(message);
        em
    }

    /// The decoders alone, without the RSA operation, timed by padding
    /// class as `ct::timing` describes; input `i` of every class goes with
    /// the same ciphertext, which feeds the key derivation. Ignored in the
    /// normal run; run it with `taskset -c 3 cargo test --release -p
    /// oxi-ssl-pkey --lib rsaes_pkcs1v15::tests::decoding -- --ignored
    /// --nocapture`.
    #[test]
    #[ignore = "timing measurement; run alone on a pinned core"]
    fn decoding_time_does_not_depend_on_the_padding() {
        let key = key(2048);
        let k = key.public_key().size();
        let mut rng = TestRng(10);
        type Make = fn(usize, &mut TestRng) -> Vec<u8>;
        let makers: [(&str, Make); 12] = [
            ("valid, 32-byte message", |k, rng| {
                random_encoded(k, k - 35, rng)
            }),
            ("valid, drawn again", |k, rng| {
                random_encoded(k, k - 35, rng)
            }),
            ("valid, empty message", |k, rng| {
                random_encoded(k, k - 3, rng)
            }),
            ("valid, longest message", |k, rng| random_encoded(k, 8, rng)),
            ("first byte 01", |k, rng| {
                let mut em = random_encoded(k, k - 35, rng);
                em[0] = 0x01;
                em
            }),
            ("second byte 03", |k, rng| {
                let mut em = random_encoded(k, k - 35, rng);
                em[1] = 0x03;
                em
            }),
            ("no separator", |k, rng| {
                let mut em = random_encoded(k, k - 35, rng);
                for byte in em.iter_mut().skip(2) {
                    *byte |= 0x01;
                }
                em
            }),
            ("padding of 7 bytes", |k, rng| random_encoded(k, 7, rng)),
            ("zero at padding byte 3", |k, rng| {
                let mut em = random_encoded(k, k - 35, rng);
                em[5] = 0x00;
                em
            }),
            ("random encoded message", |k, rng| {
                let mut em = vec![0u8; k];
                rng.fill_bytes(&mut em)
                    .unwrap_or_else(|err| panic!("{err}"));
                em
            }),
            ("small m: 64 leading zero bytes", |k, rng| {
                let mut em = vec![0u8; k];
                rng.fill_bytes(&mut em[64..])
                    .unwrap_or_else(|err| panic!("{err}"));
                em
            }),
            ("small m: k - 8 leading zero bytes", |k, rng| {
                let mut em = vec![0u8; k];
                rng.fill_bytes(&mut em[k - 8..])
                    .unwrap_or_else(|err| panic!("{err}"));
                em
            }),
        ];
        let ciphertexts: Vec<Vec<u8>> = (0..16)
            .map(|_| {
                let mut c = vec![0u8; k];
                rng.fill_bytes(&mut c).unwrap_or_else(|err| panic!("{err}"));
                c
            })
            .collect();
        let classes: Vec<(&str, Vec<Vec<u8>>)> = makers
            .iter()
            .map(|(name, make)| (*name, (0..16).map(|_| make(k, &mut rng)).collect()))
            .collect();
        let implicit = ct::timing::measure(
            "implicit_rejection (decoding, key derivation, and choice), RSA-2048",
            &classes,
            (0, 1),
            100_000,
            |em, i| {
                core::hint::black_box(implicit_rejection(&key, &ciphertexts[i], em));
            },
        );
        ct::timing::assert_flat(&implicit, 0..classes.len());
        let explicit = ct::timing::measure(
            "decode (PKCS#1 v1.5 padding check), RSA-2048",
            &classes,
            (0, 1),
            100_000,
            |em, _| {
                core::hint::black_box(decode(em));
            },
        );
        ct::timing::assert_flat(&explicit, 0..classes.len());
    }
}
