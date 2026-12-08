//! The RSA primitives: RSAVP1 and RSASP1 (RFC 8017 §5.2), and RSAEP and
//! RSADP (§5.1) for the encryption schemes.

use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_bignum::{Residue, Uint};
use oxi_ssl_rand::Rng;
use subtle::{ConstantTimeEq, ConstantTimeLess};
use zeroize::Zeroizing;

use super::{Error, MAX_LARGE_KEY_EXPONENT_BITS, RsaPrivateKey, RsaPublicKey, SMALL_MODULUS_BITS};

/// Random draws for a blinding value before giving up. A draw fails only
/// when it shares a factor with `n`, which a working generator does with
/// probability near `2^-(nlen / 2)`.
const BLINDING_ATTEMPTS: usize = 8;

/// Extra random bits drawn for a blinding value beyond the modulus width,
/// so its reduction modulo `n` is within `2^-64` of uniform.
const BLINDING_EXTRA_BYTES: usize = 8;

impl RsaPublicKey {
    /// RSAVP1: `s^e mod n` for a signature `s` of exactly [`Self::size`]
    /// (Self::size) bytes, big-endian at that length.
    ///
    /// # Errors
    ///
    /// In OpenSSL's order: [`Error::SignatureLength`] when the signature is
    /// not [`size`](Self::size) bytes; [`Error::BadExponent`] when `e >= n`,
    /// or when `n` has more than [`SMALL_MODULUS_BITS`] bits and `e` more
    /// than [`MAX_LARGE_KEY_EXPONENT_BITS`]; and
    /// [`Error::SignatureOutOfRange`] when `s >= n`.
    pub fn verify_raw(&self, signature: &[u8]) -> Result<Vec<u8>, Error> {
        if signature.len() != self.size() {
            return Err(Error::SignatureLength);
        }
        self.check_exponent()?;
        let n = self.modulus();
        let e = self.exponent();
        let s = Uint::from_be_bytes_with_limbs(signature, n.nlimbs())
            .map_err(|_| Error::SignatureOutOfRange)?;
        if !bool::from(s.ct_lt(n.modulus())) {
            return Err(Error::SignatureOutOfRange);
        }
        let m = n.pow_uint_vartime(&s, e);
        m.to_be_bytes(self.size())
            .map_err(|_| Error::SignatureOutOfRange)
    }

    /// Refuses an `e` that OpenSSL's public operation refuses: one at least
    /// `n`, or longer than [`MAX_LARGE_KEY_EXPONENT_BITS`] with a modulus
    /// over [`SMALL_MODULUS_BITS`] bits ([`Error::BadExponent`]).
    pub(super) fn check_exponent(&self) -> Result<(), Error> {
        let e = self.exponent();
        let large_e =
            self.bits() > SMALL_MODULUS_BITS && e.bits_vartime() > MAX_LARGE_KEY_EXPONENT_BITS;
        if large_e || !bool::from(e.ct_lt(self.modulus().modulus())) {
            return Err(Error::BadExponent);
        }
        Ok(())
    }

    /// RSAEP for the encryption schemes: `em^e mod n` for an encoded
    /// message `em` of [`size`](Self::size) bytes below `n`, as as many
    /// bytes. The time depends on the lengths and on `e` only.
    ///
    /// Every caller's `em` is below `n`, which is not checked again here: a
    /// check would branch on the secret message. The encodings start with
    /// a zero byte, so they are below `256^(k - 1)`, and RSASVE checks its
    /// secret's range before it calls this.
    ///
    /// # Errors
    ///
    /// [`Error::BadExponent`] as [`RsaPublicKey::verify_raw`] gives it, and
    /// [`Error::MessageOutOfRange`] when `em` is not [`size`](Self::size)
    /// bytes, which no caller in this module produces.
    pub(super) fn rsaep(&self, em: &[u8]) -> Result<Vec<u8>, Error> {
        self.check_exponent()?;
        if em.len() != self.size() {
            return Err(Error::MessageOutOfRange);
        }
        let m = Uint::from_be_bytes(em);
        let c = self.modulus().pow_uint_vartime(&m, self.exponent());
        public_ciphertext(&c, self.size())
    }

    /// A ciphertext of the decryption schemes as an integer below `n`, with
    /// OpenSSL's checks in its order: [`Error::CiphertextTooSmall`] when it
    /// is empty, [`Error::CiphertextTooLong`] when it is longer than
    /// [`size`](Self::size) bytes, even with leading zero bytes, and
    /// [`Error::CiphertextOutOfRange`] when it is not below `n`. A shorter
    /// ciphertext is read as the number it spells, as OpenSSL reads it.
    pub(super) fn ciphertext(&self, ciphertext: &[u8]) -> Result<Uint, Error> {
        if ciphertext.is_empty() {
            return Err(Error::CiphertextTooSmall);
        }
        if ciphertext.len() > self.size() {
            return Err(Error::CiphertextTooLong);
        }
        let n = self.modulus();
        let c = Uint::from_be_bytes_with_limbs(ciphertext, n.nlimbs())
            .map_err(|_| Error::CiphertextOutOfRange)?;
        if !bool::from(c.ct_lt(n.modulus())) {
            return Err(Error::CiphertextOutOfRange);
        }
        Ok(c)
    }
}

impl RsaPrivateKey {
    /// RSADP for the decryption schemes: `I2OSP(c^d mod n, k)` for a `c`
    /// below `n` at `n`'s width, through the blinded CRT path of
    /// [`RsaPrivateKey::sign_raw`], with the blinding value `r` and its
    /// inverse that [`blinding`] drew. The caller runs it under the stack
    /// wipe.
    ///
    /// Not generic and kept out of line, so that the constant-time scan
    /// (`scripts/ct-scans/rsa.scan`) sees it from each decryption that calls
    /// it: everything after the blinding draw.
    ///
    /// # Errors
    ///
    /// [`Error::FaultDetected`], as [`RsaPrivateKey::sign_raw`] gives it.
    #[inline(never)]
    pub(super) fn rsadp(
        &self,
        c: &Uint,
        r: &Residue,
        r_inv: &Residue,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let m = self.private_op(c, r, r_inv)?;
        let mut em = Zeroizing::new(vec![0u8; self.public_key().size()]);
        super::ct::write_be(&m, &mut em);
        Ok(em)
    }

    /// RSASP1: `m^d mod n` for a big-endian `m < n` of any length, as
    /// [`size`](RsaPublicKey::size) bytes.
    ///
    /// The result does not depend on `rng`, which supplies the blinding
    /// value only. The time depends on the key's size and the input's
    /// length only, and on `e`, which is public.
    ///
    /// # Errors
    ///
    /// [`Error::MessageOutOfRange`] when `m >= n`, [`Error::FaultDetected`]
    /// when the result fails its check, [`Error::RandomnessRejected`] when no
    /// usable blinding value came from `rng`, and [`Error::Rng`] when the
    /// generator fails.
    pub fn sign_raw(&self, message: &[u8], rng: &mut impl Rng) -> Result<Vec<u8>, Error> {
        let n = self.public_key().modulus();
        let m = Uint::from_be_bytes_with_limbs(message, n.nlimbs())
            .map_err(|_| Error::MessageOutOfRange)?;
        if !bool::from(m.ct_lt(n.modulus())) {
            return Err(Error::MessageOutOfRange);
        }
        let s = super::wiping_stack(|| {
            let (r, r_inv) = blinding(self, rng)?;
            self.private_op(&m, &r, &r_inv)
        })?;
        s.to_be_bytes(self.public_key().size())
            .map_err(|_| Error::FaultDetected)
    }

    /// `m^d mod n` for `m < n` at `n`'s width, blinded by `r^e` for the
    /// residue `r` and its inverse `r_inv`, computed by the CRT, and checked
    /// against `e` before release.
    fn private_op(&self, m: &Uint, r: &Residue, r_inv: &Residue) -> Result<Uint, Error> {
        let n = self.public_key().modulus();
        let e = self.public_key().exponent();
        let blinded = n.to_uint(&n.mul(&n.to_residue(m), &n.pow_vartime(r, e)));

        // Garner: s = sq + q ((sp - sq) qInv mod p).
        let crt = self.crt();
        let (p, q) = (crt.p, crt.q);
        let sp = p.pow(&p.to_residue(&blinded), crt.dp);
        let sq = q.to_uint(&q.pow(&q.to_residue(&blinded), crt.dq));
        let h = p.to_uint(&p.mul(&p.sub(&sp, &p.to_residue(&sq)), crt.qinv_p));
        let mut s = q.modulus().mul(&h);
        s.add_assign(&sq);
        let s = s.resize(n.nlimbs()).map_err(|_| Error::FaultDetected)?;

        let s = n.to_uint(&n.mul(&n.to_residue(&s), r_inv));
        let check = n.pow_uint_vartime(&s, e);
        if !crate::reveal::reveal(check.ct_eq(m)) {
            return Err(Error::FaultDetected);
        }
        Ok(s)
    }
}

/// RSAEP's result `c` as `len` big-endian bytes: the ciphertext, which every
/// caller sends, so public. The constant-time scan
/// (`scripts/ct-scans/rsa.scan`) counts `c` as secret, since the encoded
/// message decides it, and with it whether `c` fits in `len` bytes, which it
/// always does below `n`. It names this function with `declassify` and takes
/// what it returns as public. Out of line, so the scan sees the call.
///
/// # Errors
///
/// [`Error::MessageOutOfRange`] when `c` does not fit in `len` bytes.
#[inline(never)]
fn public_ciphertext(c: &Uint, len: usize) -> Result<Vec<u8>, Error> {
    c.to_be_bytes(len).map_err(|_| Error::MessageOutOfRange)
}

/// A random `r` modulo `n` and its inverse, both in Montgomery form: the
/// blinding draw of every private operation with `key`.
///
/// Whether a draw has an inverse shows in the timing, as one more draw. A
/// draw without one shares a factor with `n` and is discarded.
///
/// # Errors
///
/// [`Error::RandomnessRejected`] when no usable value came from `rng`, and
/// [`Error::Rng`] when the generator fails.
pub(super) fn blinding(
    key: &RsaPrivateKey,
    rng: &mut impl Rng,
) -> Result<(Residue, Residue), Error> {
    let n = key.public_key().modulus();
    let mut bytes = Zeroizing::new(vec![0u8; 8 * n.nlimbs() + BLINDING_EXTRA_BYTES]);
    for _ in 0..BLINDING_ATTEMPTS {
        rng.fill_bytes(&mut bytes)?;
        if let Some(pair) = key.blinding_pair(&bytes) {
            return Ok(pair);
        }
    }
    Err(Error::RandomnessRejected)
}

impl RsaPrivateKey {
    /// The blinding value `r`, the big-endian `bytes` reduced modulo `n`,
    /// and its inverse, both in Montgomery form; `None` when `r` shares a
    /// factor with `n`.
    ///
    /// The inverse is found modulo `p` and modulo `q` and joined by
    /// Garner's formula, `r^-1 = x_q + q ((x_p - x_q) qInv mod p)`: an
    /// inversion's work grows with the square of the width, so the two
    /// halves take about half of one inversion modulo `n`. The value is the
    /// same. Not generic and kept out of line, so that the constant-time
    /// scan (`scripts/ct-scans/rsa.scan`) roots it with `bytes` secret.
    #[inline(never)]
    fn blinding_pair(&self, bytes: &[u8]) -> Option<(Residue, Residue)> {
        let n = self.public_key().modulus();
        let crt = self.crt();
        let (p, q) = (crt.p, crt.q);
        let drawn = Uint::from_be_bytes(bytes);
        let (x_p, has_p) = p.invert_parts(&p.to_residue(&drawn));
        let (x_q, has_q) = q.invert_parts(&q.to_residue(&drawn));
        if !crate::reveal::reveal(has_p & has_q) {
            return None;
        }
        let x_q = q.to_uint(&x_q);
        let h = p.to_uint(&p.mul(&p.sub(&x_p, &p.to_residue(&x_q)), crt.qinv_p));
        let mut inverse = q.modulus().mul(&h);
        inverse.add_assign(&x_q);
        Some((n.to_residue(&drawn), n.to_residue(&inverse)))
    }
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

    /// Gives `zeros` all-zero draws, then [`TestRng`]'s bytes, and keeps
    /// every draw.
    struct Recording {
        zeros: usize,
        inner: TestRng,
        draws: Vec<Vec<u8>>,
    }

    impl Rng for Recording {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
            if self.zeros > 0 {
                self.zeros -= 1;
                dest.fill(0);
            } else {
                self.inner.fill_bytes(dest)?;
            }
            self.draws.push(dest.to_vec());
            Ok(())
        }
    }

    #[test]
    fn the_blinding_value_is_the_generators_draw_modulo_n() {
        // r must be the bytes the generator gave, read as an integer and
        // reduced modulo n (by shift and subtract here, not the Montgomery
        // reduction), and r_inv its inverse. A zero draw has no inverse
        // and is drawn again, and each call takes a fresh draw, so a value
        // that is not the draw, or not the draw kept, shows here.
        let key = RsaPrivateKey::generate(1024, &F4, &mut TestRng(0xb11d))
            .unwrap_or_else(|err| panic!("{err}"));
        let n = key.public_key().modulus();
        let mut rng = Recording {
            zeros: 1,
            inner: TestRng(0xb11d_0001),
            draws: Vec::new(),
        };
        let mut values = Vec::new();
        for call in 0..2 {
            let (r, r_inv) = blinding(&key, &mut rng).unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(rng.draws.len(), call + 2, "a zero draw is drawn again");
            let drawn = rng.draws.last().unwrap_or_else(|| panic!("no draw"));
            assert_eq!(drawn.len(), 8 * n.nlimbs() + BLINDING_EXTRA_BYTES);
            let r_value = n.to_uint(&r);
            assert!(r_value == Uint::from_be_bytes(drawn).rem(n.modulus()));
            assert!(bool::from(n.mul(&r, &r_inv).ct_eq(&n.one())));
            let product = r_value.mul(&n.to_uint(&r_inv)).rem(n.modulus());
            assert!(product == Uint::one(1));
            values.push(r_value);
        }
        assert!(values[0] != values[1]);
    }

    /// Gives `first` as its first draw, then [`TestRng`]'s bytes, and
    /// counts the draws.
    struct Scripted {
        first: Option<Vec<u8>>,
        inner: TestRng,
        draws: usize,
    }

    impl Rng for Scripted {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
            self.draws += 1;
            match self.first.take() {
                Some(first) => dest.copy_from_slice(&first),
                None => self.inner.fill_bytes(dest)?,
            }
            Ok(())
        }
    }

    #[test]
    fn a_blinding_value_sharing_one_prime_with_n_is_drawn_again() {
        // A draw of p, or of q, has an inverse modulo the other prime but
        // none modulo n, so both halves' outcomes must count.
        let key = RsaPrivateKey::generate(1024, &F4, &mut TestRng(0xb11d))
            .unwrap_or_else(|err| panic!("{err}"));
        let n = key.public_key().modulus();
        for prime in [key.p(), key.q()] {
            let mut first = vec![0u8; 8 * n.nlimbs() + BLINDING_EXTRA_BYTES];
            let at = first.len() - prime.len();
            first[at..].copy_from_slice(&prime);
            let mut rng = Scripted {
                first: Some(first),
                inner: TestRng(0xb11d_0002),
                draws: 0,
            };
            let (r, r_inv) = blinding(&key, &mut rng).unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(rng.draws, 2, "a draw sharing a prime is drawn again");
            assert!(bool::from(n.mul(&r, &r_inv).ct_eq(&n.one())));
        }
    }
}
