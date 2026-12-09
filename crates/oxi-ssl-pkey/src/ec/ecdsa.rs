//! ECDSA signing and verification over a message digest (FIPS 186-5,
//! section 6.4), with random nonces (appendix A.3.2) or deterministic ones
//! (RFC 6979, in `rfc6979`).
//!
//! Signing is constant time in the private key and the nonce; only the count
//! of rejected nonce candidates, which is independent of the nonce used, can
//! show in its timing. Verification handles only public data and runs in
//! variable time: it inverts `s` by the binary extended Euclidean algorithm,
//! computes `u1 G + u2 Q` with interleaved width-5 NAFs, and compares the
//! sum's x-coordinate with `r` without inverting `Z`.

use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_hash::Algorithm;
use oxi_ssl_rand::Rng;

use super::curves::{Fe, P256, P384, P521, Params, Scalar};
use super::der::{decode_signature, encode_signature};
use super::keys::{
    ATTEMPTS, MAX_LEN, Point, PrivateKey, PublicKey, Secret, public_point, random_scalar,
};
use super::point::{Affine, Projective};
use super::residue::Modulus;
use super::secret::{SecretScalar, wiping_stack};
use super::{Curve, Error, rfc6979};
use crate::reveal::reveal;

/// An ECDSA signature `(r, s)` with both values in `[1, n - 1]`, held
/// big-endian at the curve's order length.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature {
    curve: Curve,
    r: [u8; MAX_LEN],
    s: [u8; MAX_LEN],
}

impl Signature {
    /// Builds a signature from big-endian `r` and `s`. Leading zero bytes are
    /// allowed.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] when either value is zero, at least the
    /// group order, or longer than the order's length.
    pub fn from_scalars(curve: Curve, r: &[u8], s: &[u8]) -> Result<Self, Error> {
        let len = curve.order_len();
        let mut signature = Self {
            curve,
            r: [0; MAX_LEN],
            s: [0; MAX_LEN],
        };
        for (value, out) in [(r, &mut signature.r), (s, &mut signature.s)] {
            let start = value.iter().position(|&b| b != 0).unwrap_or(value.len());
            let value = &value[start..];
            let field = out.get_mut(..len).ok_or(Error::InvalidSignature)?;
            let offset = len
                .checked_sub(value.len())
                .ok_or(Error::InvalidSignature)?;
            field[offset..].copy_from_slice(value);
        }
        let in_range = match curve {
            Curve::P256 => signature.scalars::<P256, 4>().is_some(),
            Curve::P384 => signature.scalars::<P384, 6>().is_some(),
            Curve::P521 => signature.scalars::<P521, 9>().is_some(),
        };
        in_range.then_some(signature).ok_or(Error::InvalidSignature)
    }

    /// Decodes the DER `SEQUENCE { INTEGER r, INTEGER s }`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] when the bytes are not strict DER or a
    /// value is out of range.
    pub fn from_der(curve: Curve, der: &[u8]) -> Result<Self, Error> {
        let (r, s) = decode_signature(der).ok_or(Error::InvalidSignature)?;
        Self::from_scalars(curve, r, s)
    }

    /// The DER `SEQUENCE { INTEGER r, INTEGER s }`.
    pub fn to_der(&self) -> Vec<u8> {
        encode_signature(self.r(), self.s())
    }

    /// The curve the signature was made on.
    pub fn curve(&self) -> Curve {
        self.curve
    }

    /// `r`, big-endian at the curve's order length.
    pub fn r(&self) -> &[u8] {
        &self.r[..self.curve.order_len()]
    }

    /// `s`, big-endian at the curve's order length.
    pub fn s(&self) -> &[u8] {
        &self.s[..self.curve.order_len()]
    }

    /// All zeros on `curve`, for [`sign_with`] to write a signature into.
    pub(super) fn empty(curve: Curve) -> Self {
        Self {
            curve,
            r: [0; MAX_LEN],
            s: [0; MAX_LEN],
        }
    }

    fn from_parts<C: Params<N>, const N: usize>(r: &Scalar<C, N>, s: &Scalar<C, N>) -> Self {
        let len = C::CURVE.order_len();
        let mut signature = Self::empty(C::CURVE);
        r.write_be_bytes(&mut signature.r[..len]);
        s.write_be_bytes(&mut signature.s[..len]);
        signature
    }

    /// `r` and `s` as scalars, or None when either is outside `[1, n - 1]`.
    fn scalars<C: Params<N>, const N: usize>(&self) -> Option<(Scalar<C, N>, Scalar<C, N>)> {
        let parse = |bytes: &[u8]| {
            let value = Option::<Scalar<C, N>>::from(Scalar::<C, N>::from_be_bytes(bytes))?;
            (!bool::from(value.is_zero())).then_some(value)
        };
        Some((parse(self.r())?, parse(self.s())?))
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({:?}, r = ", self.curve)?;
        for byte in self.r() {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(", s = ")?;
        for byte in self.s() {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

impl PrivateKey {
    /// Signs `digest` with a nonce drawn from `rng` by rejection sampling
    /// (FIPS 186-5, appendix A.3.2). The digest is truncated to the order's
    /// bit length (bits2int) and may have any length.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] when the generator fails, and
    /// [`Error::RandomnessRejected`] when it gives no usable nonce.
    pub fn sign_digest(&self, digest: &[u8], rng: &mut impl Rng) -> Result<Signature, Error> {
        self.sign_digest_dyn(digest, rng)
    }

    /// [`Self::sign_digest`] through a `dyn` generator, as
    /// `PrivateKey::generate` is.
    #[inline(never)]
    fn sign_digest_dyn(&self, digest: &[u8], rng: &mut dyn Rng) -> Result<Signature, Error> {
        match &self.secret {
            Secret::P256(d) => {
                wiping_stack(Curve::P256, move || sign_random::<P256, 4>(d, digest, rng))
            }
            Secret::P384(d) => {
                wiping_stack(Curve::P384, move || sign_random::<P384, 6>(d, digest, rng))
            }
            Secret::P521(d) => {
                wiping_stack(Curve::P521, move || sign_random::<P521, 9>(d, digest, rng))
            }
        }
    }

    /// Signs `digest` with the caller's nonce `k`, big-endian at the order's
    /// length. This is FIPS 186-5's signature generation with the secret
    /// number given, for known-answer tests. A nonce must be secret, uniform
    /// in `[1, n - 1]`, and never reused: two signatures with one nonce
    /// reveal the private key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidNonce`] when `k` has the wrong length, is outside
    /// `[1, n - 1]`, or gives `r = 0` or `s = 0`.
    pub fn sign_digest_with_nonce(&self, digest: &[u8], k: &[u8]) -> Result<Signature, Error> {
        match &self.secret {
            Secret::P256(d) => wiping_stack(Curve::P256, move || {
                sign_with_nonce::<P256, 4>(d, digest, k)
            }),
            Secret::P384(d) => wiping_stack(Curve::P384, move || {
                sign_with_nonce::<P384, 6>(d, digest, k)
            }),
            Secret::P521(d) => wiping_stack(Curve::P521, move || {
                sign_with_nonce::<P521, 9>(d, digest, k)
            }),
        }
    }

    /// Signs `digest` with the deterministic nonce of RFC 6979 (FIPS 186-5,
    /// section 6.3.2), derived by HMAC with `hash` from the private key and
    /// the digest. `hash` must be the function that made `digest`: the
    /// signature is then the one every RFC 6979 implementation gives.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidDigest`] when `hash` is SHAKE128 or SHAKE256, or when
    /// `digest` is not `hash`'s output length. Every other hash is supported.
    pub fn sign_digest_deterministic(
        &self,
        digest: &[u8],
        hash: Algorithm,
    ) -> Result<Signature, Error> {
        match &self.secret {
            Secret::P256(d) => wiping_stack(Curve::P256, move || {
                rfc6979::sign::<P256, 4>(d, digest, hash)
            }),
            Secret::P384(d) => wiping_stack(Curve::P384, move || {
                rfc6979::sign::<P384, 6>(d, digest, hash)
            }),
            Secret::P521(d) => wiping_stack(Curve::P521, move || {
                rfc6979::sign::<P521, 9>(d, digest, hash)
            }),
        }
    }
}

impl PublicKey {
    /// Verifies `signature` over `digest` (FIPS 186-5, section 6.4.2).
    ///
    /// # Errors
    ///
    /// [`Error::CurveMismatch`] when the signature is for another curve, and
    /// [`Error::InvalidSignature`] when it does not verify.
    pub fn verify_digest(&self, digest: &[u8], signature: &Signature) -> Result<(), Error> {
        if signature.curve() != self.curve() {
            return Err(Error::CurveMismatch);
        }
        let valid = match &self.point {
            Point::P256(q) => verify::<P256, 4>(q, digest, signature),
            Point::P384(q) => verify::<P384, 6>(q, digest, signature),
            Point::P521(q) => verify::<P521, 9>(q, digest, signature),
        };
        valid.then_some(()).ok_or(Error::InvalidSignature)
    }
}

/// bits2int (FIPS 186-5, section 6.4.1; RFC 6979, section 2.3.2): the
/// leftmost `qlen` bits of `input` as a big-endian integer in `out`, which
/// is the order's length. The result is below `2^qlen` but not reduced.
pub(super) fn bits2int<C: Params<N>, const N: usize>(input: &[u8], out: &mut [u8]) {
    let qlen = <C::Order as Modulus<N>>::BITS;
    out.fill(0);
    if 8 * input.len() > qlen {
        let shift = 8 * out.len() - qlen;
        let mut carry = 0u8;
        for (out, &byte) in out.iter_mut().zip(input) {
            *out = (byte >> shift) | carry;
            carry = ((u16::from(byte) << (8 - shift)) & 0xff) as u8;
        }
    } else {
        for (out, &byte) in out.iter_mut().rev().zip(input.iter().rev()) {
            *out = byte;
        }
    }
}

/// `bits2int(digest) mod n`, the value `e` that ECDSA signs.
pub(super) fn digest_scalar<C: Params<N>, const N: usize>(digest: &[u8]) -> Scalar<C, N> {
    let mut bytes = [0u8; MAX_LEN];
    let truncated = &mut bytes[..C::CURVE.order_len()];
    bits2int::<C, N>(digest, truncated);
    Scalar::<C, N>::from_be_bytes_reduced(truncated)
}

/// `r = x(k G) mod n` and `s = k^-1 (e + r d) mod n` into `signature`, and
/// whether both are nonzero, the outcome that shows
/// ([`reveal`]): when one is zero, `signature` is left as it
/// was and the caller tries another nonce. The secret intermediates `k^-1`,
/// `r d`, and `e + r d` wipe themselves.
pub(super) fn sign_with<C: Params<N>, const N: usize>(
    d: &SecretScalar<C, N>,
    e: &Scalar<C, N>,
    k: &SecretScalar<C, N>,
    signature: &mut Signature,
) -> bool {
    let mut point = Affine::<C, N>::ZERO;
    if !public_point(k, &mut point) {
        return false;
    }
    let r = x_mod_n(&point);
    let k_inverse = k.invert();
    let r_d = d.mul(&r);
    let e_plus_r_d = r_d.add(e);
    let s = k_inverse.mul(e_plus_r_d.expose());
    if reveal(r.is_zero() | s.expose().is_zero()) {
        return false;
    }
    *signature = Signature::from_parts::<C, N>(&r, s.expose());
    true
}

fn x_mod_n<C: Params<N>, const N: usize>(point: &Affine<C, N>) -> Scalar<C, N> {
    let mut bytes = [0u8; MAX_LEN];
    let x = &mut bytes[..C::CURVE.field_len()];
    point.x().write_be_bytes(x);
    Scalar::<C, N>::from_be_bytes_reduced(x)
}

fn sign_random<C: Params<N>, const N: usize>(
    d: &SecretScalar<C, N>,
    digest: &[u8],
    rng: &mut dyn Rng,
) -> Result<Signature, Error> {
    let e = digest_scalar::<C, N>(digest);
    let mut signature = Signature::empty(C::CURVE);
    for _ in 0..ATTEMPTS {
        let mut k = SecretScalar::<C, N>::ZERO;
        random_scalar(rng, &mut k)?;
        if sign_with::<C, N>(d, &e, &k, &mut signature) {
            return Ok(signature);
        }
    }
    Err(Error::RandomnessRejected)
}

fn sign_with_nonce<C: Params<N>, const N: usize>(
    d: &SecretScalar<C, N>,
    digest: &[u8],
    k: &[u8],
) -> Result<Signature, Error> {
    let mut nonce = SecretScalar::<C, N>::ZERO;
    let mut signature = Signature::empty(C::CURVE);
    if nonce.assign_be_bytes(k)
        && sign_with::<C, N>(d, &digest_scalar::<C, N>(digest), &nonce, &mut signature)
    {
        return Ok(signature);
    }
    Err(Error::InvalidNonce)
}

fn verify<C: Params<N>, const N: usize>(
    q: &Affine<C, N>,
    digest: &[u8],
    signature: &Signature,
) -> bool {
    let Some((r, s)) = signature.scalars::<C, N>() else {
        return false;
    };
    let w = s.invert_public();
    let u1 = digest_scalar::<C, N>(digest).mul(&w);
    let u2 = r.mul(&w);
    let sum = Projective::<C, N>::mul_base_add_public(&u1, &q.to_projective(), &u2);
    x_candidates::<C, N>(&r)
        .iter()
        .flatten()
        .any(|x| sum.has_affine_x(x))
}

/// The field elements `x` with `x mod n = r`: `r` itself, and `r + n` when
/// that is below `p`. Comparing each with the sum's projective x-coordinate
/// checks FIPS 186-5's `x mod n = r` without inverting `Z`.
fn x_candidates<C: Params<N>, const N: usize>(r: &Scalar<C, N>) -> [Option<Fe<C, N>>; 2] {
    let r = r.canonical();
    let n = <C::Order as Modulus<N>>::M;
    let mut sum = [0u64; N];
    let mut carry = false;
    for ((sum, &r), &n) in sum.iter_mut().zip(&r).zip(&n) {
        let (value, first) = r.overflowing_add(n);
        let (value, second) = value.overflowing_add(u64::from(carry));
        *sum = value;
        carry = first | second;
    }
    let plus_n = (!carry)
        .then(|| Option::from(Fe::<C, N>::from_limbs(&sum)))
        .flatten();
    [Option::from(Fe::<C, N>::from_limbs(&r)), plus_n]
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use oxi_ssl_hash::{Algorithm, Hasher};
    use oxi_ssl_rand::Rng;

    use super::super::curves::{P256, P384, P521, Params, Scalar};
    use super::super::keys::Point;
    use super::super::point::{Affine, Projective};
    use super::super::residue::Modulus;
    use super::super::{Curve, Error, PrivateKey, PublicKey};
    use super::{Signature, bits2int, digest_scalar};

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    struct CountingRng(u8);

    impl Rng for CountingRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
            for byte in dest {
                self.0 = self.0.wrapping_mul(29).wrapping_add(7);
                *byte = self.0;
            }
            Ok(())
        }
    }

    struct Rfc6979 {
        curve: Curve,
        hash: Algorithm,
        x: &'static str,
        ux: &'static str,
        uy: &'static str,
        digest: &'static str,
        k: &'static str,
        r: &'static str,
        s: &'static str,
    }

    /// RFC 6979, appendix A.2.5, message "sample" with SHA-256.
    const P256_SAMPLE: Rfc6979 = Rfc6979 {
        curve: Curve::P256,
        hash: Algorithm::Sha256,
        x: "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
        ux: "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
        uy: "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
        digest: "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
        k: "A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60",
        r: "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
        s: "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
    };

    /// RFC 6979, appendix A.2.7, message "test" with SHA-512.
    const P521_TEST: Rfc6979 = Rfc6979 {
        curve: Curve::P521,
        hash: Algorithm::Sha512,
        x: "00FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75CAA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538",
        ux: "01894550D0785932E00EAA23B694F213F8C3121F86DC97A04E5A7167DB4E5BCD371123D46E45DB6B5D5370A7F20FB633155D38FFA16D2BD761DCAC474B9A2F5023A4",
        uy: "00493101C962CD4D2FDDF782285E64584139C2F91B47F87FF82354D6630F746A28A0DB25741B5B34A828008B22ACC23F924FAAFBD4D33F81EA66956DFEAA2BFDFCF5",
        digest: "ee26b0dd4af7e749aa1a8ee3c10ae9923f618980772e473f8819a5d4940e0db27ac185f8a0e1d5f84f88bc887fd67b143732c304cc5fa9ad8e6f57f50028a8ff",
        k: "016200813020EC986863BEDFC1B121F605C1215645018AEA1A7B215A564DE9EB1B38A67AA1128B80CE391C4FB71187654AAA3431027BFC7F395766CA988C964DC56D",
        r: "013E99020ABF5CEE7525D16B69B229652AB6BDF2AFFCAEF38773B4B7D08725F10CDB93482FDCC54EDCEE91ECA4166B2A7C6265EF0CE2BD7051B7CEF945BABD47EE6D",
        s: "01FBD0013C674AA79CB39849527916CE301C66EA7CE8B80682786AD60F98F7E78A19CA69EFF5C57400E3B3A0AD66CE0978214D13BAF4E9AC60752F7B155E2DE4DCE3",
    };

    fn check_rfc6979(vector: &Rfc6979) {
        let key = PrivateKey::from_bytes(vector.curve, &hex(vector.x)).unwrap();
        let mut sec1 = alloc::vec![0x04];
        sec1.extend(hex(vector.ux));
        sec1.extend(hex(vector.uy));
        assert_eq!(key.public_key().to_sec1(false), sec1);

        let digest = hex(vector.digest);
        let signature = key.sign_digest_with_nonce(&digest, &hex(vector.k)).unwrap();
        assert_eq!(signature.r(), hex(vector.r));
        assert_eq!(signature.s(), hex(vector.s));
        assert_eq!(key.public_key().verify_digest(&digest, &signature), Ok(()));
        assert_eq!(
            key.sign_digest_deterministic(&digest, vector.hash),
            Ok(signature)
        );

        let mut wrong = digest.clone();
        wrong[0] ^= 1;
        assert_eq!(
            key.public_key().verify_digest(&wrong, &signature),
            Err(Error::InvalidSignature)
        );
        let mut s = hex(vector.s);
        let last = s.len() - 1;
        s[last] ^= 1;
        let tampered = Signature::from_scalars(vector.curve, &hex(vector.r), &s).unwrap();
        assert_eq!(
            key.public_key().verify_digest(&digest, &tampered),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn signs_and_verifies_the_rfc6979_p256_sample() {
        check_rfc6979(&P256_SAMPLE);
    }

    #[test]
    fn signs_and_verifies_the_rfc6979_p521_test() {
        check_rfc6979(&P521_TEST);
    }

    #[test]
    fn random_nonce_signatures_verify_on_every_curve() {
        let mut rng = CountingRng(1);
        for curve in [Curve::P256, Curve::P384, Curve::P521] {
            let key = PrivateKey::generate(curve, &mut rng).unwrap();
            let digest = [0x5au8; 48];
            let first = key.sign_digest(&digest, &mut rng).unwrap();
            let second = key.sign_digest(&digest, &mut rng).unwrap();
            assert_ne!(first, second);
            for signature in [first, second] {
                assert_eq!(key.public_key().verify_digest(&digest, &signature), Ok(()));
                let mut wrong = digest;
                wrong[0] ^= 0x80;
                assert_eq!(
                    key.public_key().verify_digest(&wrong, &signature),
                    Err(Error::InvalidSignature)
                );
                let expected = if curve == Curve::P256 {
                    Ok(())
                } else {
                    Err(Error::InvalidSignature)
                };
                assert_eq!(
                    key.public_key().verify_digest(&digest[..32], &signature),
                    expected
                );
                let decoded = Signature::from_der(curve, &signature.to_der()).unwrap();
                assert_eq!(decoded, signature);
            }
        }
    }

    #[test]
    fn verify_rejects_another_curve_or_another_key() {
        let mut rng = CountingRng(3);
        let p256 = PrivateKey::generate(Curve::P256, &mut rng).unwrap();
        let other = PrivateKey::generate(Curve::P256, &mut rng).unwrap();
        let p384 = PrivateKey::generate(Curve::P384, &mut rng).unwrap();
        let signature = p256.sign_digest(&[1; 32], &mut rng).unwrap();
        assert_eq!(
            p384.public_key().verify_digest(&[1; 32], &signature),
            Err(Error::CurveMismatch)
        );
        assert_eq!(
            other.public_key().verify_digest(&[1; 32], &signature),
            Err(Error::InvalidSignature)
        );
        let point = PublicKey::from_sec1(Curve::P256, &p256.public_key().to_sec1(true)).unwrap();
        assert_eq!(point.verify_digest(&[1; 32], &signature), Ok(()));
    }

    #[test]
    fn nonce_must_be_in_range_and_at_the_order_length() {
        let key = PrivateKey::from_bytes(Curve::P256, &hex(P256_SAMPLE.x)).unwrap();
        let digest = hex(P256_SAMPLE.digest);
        for k in [[0u8; 32], [0xff; 32]] {
            assert_eq!(
                key.sign_digest_with_nonce(&digest, &k),
                Err(Error::InvalidNonce)
            );
        }
        let k = hex(P256_SAMPLE.k);
        assert_eq!(
            key.sign_digest_with_nonce(&digest, &k[1..]),
            Err(Error::InvalidNonce)
        );
    }

    #[test]
    fn deterministic_signing_takes_every_fixed_length_hash() {
        let key = PrivateKey::from_bytes(Curve::P256, &hex(P256_SAMPLE.x)).unwrap();
        for &hash in Algorithm::ALL {
            let mut digest = vec![0u8; hash.output_len()];
            let mut hasher = Hasher::new(hash);
            let finished = if hash.is_xof() {
                hasher.finalize_xof_into(&mut digest)
            } else {
                hasher.finalize_into(&mut digest)
            };
            assert_eq!(finished, Ok(()), "{hash:?}");
            let signed = key.sign_digest_deterministic(&digest, hash);
            if hash.is_xof() {
                assert_eq!(signed, Err(Error::InvalidDigest), "{hash:?}");
            } else {
                let signature = signed.unwrap_or_else(|err| panic!("{hash:?}: {err}"));
                assert_eq!(
                    key.public_key().verify_digest(&digest, &signature),
                    Ok(()),
                    "{hash:?}"
                );
            }
        }
    }

    #[test]
    fn deterministic_signing_needs_a_fixed_length_hash_and_its_digest() {
        let key = PrivateKey::from_bytes(Curve::P256, &hex(P256_SAMPLE.x)).unwrap();
        let digest = hex(P256_SAMPLE.digest);
        for hash in [Algorithm::Shake128, Algorithm::Shake256, Algorithm::Sha384] {
            assert_eq!(
                key.sign_digest_deterministic(&digest, hash),
                Err(Error::InvalidDigest)
            );
        }
        let first = key.sign_digest_deterministic(&digest, Algorithm::Sha3_256);
        assert_eq!(
            first,
            key.sign_digest_deterministic(&digest, Algorithm::Sha3_256)
        );
        assert_ne!(
            first,
            key.sign_digest_deterministic(&digest, Algorithm::Sha256)
        );
        assert_eq!(
            key.public_key().verify_digest(&digest, &first.unwrap()),
            Ok(())
        );
    }

    #[test]
    fn signature_values_must_be_in_range() {
        let n = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        let one = [1u8];
        assert_eq!(
            Signature::from_scalars(Curve::P256, &[0], &one),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            Signature::from_scalars(Curve::P256, &one, &n),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            Signature::from_scalars(Curve::P256, &one, &[1; 33]),
            Err(Error::InvalidSignature)
        );
        let mut below = n.clone();
        below[31] -= 1;
        let signature = Signature::from_scalars(Curve::P256, &[0, 0, 1], &below).unwrap();
        assert_eq!(signature.r()[31], 1);
        assert_eq!(signature.s(), below);
    }

    /// Builds, for a point `R` with `x(R) < n`, signatures `(r, s)` whose
    /// verification computes `u1 G + u2 Q = R`, with the public key
    /// `Q = u2^-1 (R - u1 G)`: one with `r = x(R)`, which verifies, and one
    /// with `r = x(R) + 2^(64 N) - n`, which must not. For the second, `r + n`
    /// carries out of the limbs, so `r` is the only candidate for `x`, and a
    /// sum that dropped the carry would find `x(R)` among them.
    fn signature_with_r_plus_n_past_the_limbs_fails<C: Params<N>, const N: usize>(
        point: fn(Affine<C, N>) -> Point,
    ) {
        let digest = [0x5a; 32];
        let e = digest_scalar::<C, N>(&digest);
        let s = Scalar::<C, N>::from_be_bytes(&[0x07]).unwrap();
        let big_r = Projective::<C, N>::GENERATOR.add(&Projective::GENERATOR);
        let x = big_r.affine().unwrap().x().canonical();
        let n = <C::Order as Modulus<N>>::M;
        let mut wrapped = [0u64; N];
        let mut borrow = false;
        for ((wrapped, &x), &n) in wrapped.iter_mut().zip(&x).zip(&n) {
            let (value, first) = x.overflowing_sub(n);
            let (value, second) = value.overflowing_sub(u64::from(borrow));
            *wrapped = value;
            borrow = first | second;
        }
        assert!(borrow, "x(R) must be below n");
        let key_for = |r: &Scalar<C, N>| {
            let w = s.invert_public();
            let u2_inverse = r.mul(&w).invert_public();
            let a = e.mul(&w).mul(&u2_inverse).neg();
            let q = Projective::<C, N>::mul_base_add_public(&a, &big_r, &u2_inverse);
            PublicKey {
                point: point(q.affine().unwrap()),
            }
        };
        let honest = Scalar::<C, N>::from_limbs(&x).unwrap();
        let signature = Signature::from_parts::<C, N>(&honest, &s);
        assert_eq!(key_for(&honest).verify_digest(&digest, &signature), Ok(()));
        let r = Scalar::<C, N>::from_limbs(&wrapped).unwrap();
        let signature = Signature::from_parts::<C, N>(&r, &s);
        assert_eq!(
            key_for(&r).verify_digest(&digest, &signature),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn r_plus_n_past_the_limbs_is_not_a_candidate() {
        signature_with_r_plus_n_past_the_limbs_fails::<P256, 4>(Point::P256);
        signature_with_r_plus_n_past_the_limbs_fails::<P384, 6>(Point::P384);
    }

    #[test]
    fn bits2int_keeps_the_leftmost_521_bits() {
        let input = [0xffu8; 67];
        let mut out = [0u8; 66];
        bits2int::<P521, 9>(&input, &mut out);
        let mut expected = [0xffu8; 66];
        expected[0] = 0x01;
        assert_eq!(out, expected);
    }

    #[test]
    fn bits2int_left_pads_a_short_digest() {
        let mut out = [0u8; 32];
        bits2int::<P256, 4>(&[0xab, 0xcd], &mut out);
        assert_eq!(out[29..], [0x00, 0xab, 0xcd]);
    }

    #[test]
    fn bits2int_truncates_a_long_digest_on_a_byte_boundary() {
        let input: [u8; 64] = core::array::from_fn(|i| i as u8);
        let mut out = [0u8; 32];
        bits2int::<P256, 4>(&input, &mut out);
        assert_eq!(out[..], input[..32]);
    }

    #[test]
    fn bits2int_takes_a_65_byte_input_whole_on_p521() {
        let input = [0x80u8; 65];
        let mut out = [0u8; 66];
        bits2int::<P521, 9>(&input, &mut out);
        assert_eq!((out[0], out[1], out[65]), (0x00, 0x80, 0x80));
    }
}
