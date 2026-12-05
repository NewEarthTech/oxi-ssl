//! The RSA primitives RSAVP1 and RSASP1 (RFC 8017 §5.2).

use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_bignum::{Modulus, Residue, Uint};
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
        let n = self.modulus();
        let e = self.exponent();
        let large_e =
            self.bits() > SMALL_MODULUS_BITS && e.bits_vartime() > MAX_LARGE_KEY_EXPONENT_BITS;
        if large_e || !bool::from(e.ct_lt(n.modulus())) {
            return Err(Error::BadExponent);
        }
        let s = Uint::from_be_bytes_with_limbs(signature, n.nlimbs())
            .map_err(|_| Error::SignatureOutOfRange)?;
        if !bool::from(s.ct_lt(n.modulus())) {
            return Err(Error::SignatureOutOfRange);
        }
        let m = n.pow_uint_vartime(&s, e);
        m.to_be_bytes(self.size())
            .map_err(|_| Error::SignatureOutOfRange)
    }
}

impl RsaPrivateKey {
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
            let (r, r_inv) = blinding(n, rng)?;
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
        if !bool::from(check.ct_eq(m)) {
            return Err(Error::FaultDetected);
        }
        Ok(s)
    }
}

/// A random `r` modulo `n` and its inverse, both in Montgomery form.
///
/// Whether a draw has an inverse shows in the timing, as one more draw. A
/// draw without one shares a factor with `n` and is discarded.
fn blinding(n: &Modulus, rng: &mut impl Rng) -> Result<(Residue, Residue), Error> {
    let mut bytes = Zeroizing::new(vec![0u8; 8 * n.nlimbs() + BLINDING_EXTRA_BYTES]);
    for _ in 0..BLINDING_ATTEMPTS {
        rng.fill_bytes(&mut bytes)?;
        let r = n.to_residue(&Uint::from_be_bytes(&bytes));
        if let Some(r_inv) = Option::<Residue>::from(n.invert(&r)) {
            return Ok((r, r_inv));
        }
    }
    Err(Error::RandomnessRejected)
}
