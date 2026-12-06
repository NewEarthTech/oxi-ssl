//! RSA keys: import with OpenSSL's checks, derivation from primes, and
//! generation (FIPS 186-5 Appendix A.1.3).

use alloc::vec::Vec;

use oxi_ssl_bignum::{Modulus, Residue, Uint, prime};
use oxi_ssl_rand::Rng;
use subtle::{
    ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater, ConstantTimeLess, CtOption,
};
use zeroize::Zeroizing;

use super::{Error, KeyProblem, MAX_MODULUS_BITS, MIN_GENERATE_BITS};

/// Fresh prime pairs [`RsaPrivateKey::generate`] tries before it gives up
/// on `d > 2^(nlen / 2)` (FIPS 186-5 Appendix A.1.1, step 3.c), which fails
/// for a random pair with probability near `2^-(nlen / 2)`.
const GENERATE_ATTEMPTS: usize = 8;

/// The smallest modulus, in bits, for which OpenSSL derives `d` modulo
/// `lcm(p - 1, q - 1)` (with `e >= 65537`).
const LAMBDA_MIN_BITS: usize = 2048;

/// An RSA public key `(n, e)`.
#[derive(Clone)]
pub struct RsaPublicKey {
    n: Modulus,
    e: Uint,
    bits: usize,
}

impl RsaPublicKey {
    /// The key with modulus `n` and public exponent `e`, both big-endian
    /// with any number of leading zero bytes.
    ///
    /// The checks are the ones OpenSSL applies to a key before it uses it,
    /// as far as they concern the key alone. `e` is not otherwise checked
    /// here: OpenSSL imports any `e`, and [`RsaPublicKey::verify_raw`] and
    /// the verifiers built on it refuse the ones it refuses.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidModulus`] for an even `n` or one below 3,
    /// [`Error::ModulusTooLarge`] above [`MAX_MODULUS_BITS`], and
    /// [`Error::BadExponent`] for an `e` longer than that.
    pub fn new(n: &[u8], e: &[u8]) -> Result<Self, Error> {
        Self::from_uints(&Uint::from_be_bytes(n), &Uint::from_be_bytes(e))
    }

    pub(super) fn from_uints(n: &Uint, e: &Uint) -> Result<Self, Error> {
        let n = minimal(n);
        let bits = n.bits_vartime();
        if bits > MAX_MODULUS_BITS {
            return Err(Error::ModulusTooLarge);
        }
        let e = minimal(e);
        if e.bits_vartime() > MAX_MODULUS_BITS {
            return Err(Error::BadExponent);
        }
        let n = Modulus::new(&n).map_err(|_| Error::InvalidModulus)?;
        Ok(Self { n, e, bits })
    }

    /// The modulus, big-endian at [`size`](Self::size) bytes.
    pub fn n(&self) -> Vec<u8> {
        self.n
            .modulus()
            .to_be_bytes(self.size())
            .unwrap_or_default()
    }

    /// The public exponent, big-endian with no leading zeros (one zero byte
    /// for `e = 0`).
    pub fn e(&self) -> Vec<u8> {
        let len = self.e.bits_vartime().div_ceil(8).max(1);
        self.e.to_be_bytes(len).unwrap_or_default()
    }

    /// The modulus length in bits.
    pub fn bits(&self) -> usize {
        self.bits
    }

    /// The modulus length in bytes, `k` in RFC 8017, which is also the
    /// length of every signature.
    pub fn size(&self) -> usize {
        self.bits.div_ceil(8)
    }

    pub(super) fn modulus(&self) -> &Modulus {
        &self.n
    }

    pub(super) fn exponent(&self) -> &Uint {
        &self.e
    }
}

impl PartialEq for RsaPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.n.modulus() == other.n.modulus() && self.e == other.e
    }
}

impl Eq for RsaPublicKey {}

impl core::fmt::Debug for RsaPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RsaPublicKey")
            .field("bits", &self.bits)
            .finish_non_exhaustive()
    }
}

/// A two-prime RSA private key with its CRT values (RFC 8017 §3.2, the
/// second representation).
///
/// It keeps Montgomery contexts for `n`, `p`, and `q` and `qInv` in `p`'s
/// Montgomery form, so a signature does no set-up work. Every secret value
/// is wiped on drop.
#[derive(Clone)]
pub struct RsaPrivateKey {
    public: RsaPublicKey,
    d: Uint,
    p: Modulus,
    q: Modulus,
    dp: Uint,
    dq: Uint,
    qinv: Uint,
    qinv_p: Residue,
    prime_len: usize,
}

impl RsaPrivateKey {
    /// The key from its parts, big-endian: `n`, `e`, `d`, the primes `[p,
    /// q]`, and optionally the CRT values `[dP, dQ, qInv]`, which are
    /// derived when absent.
    ///
    /// The parts must fit together the way `openssl rsa -check` requires:
    /// `e` odd and above 1, `n = p q`, `d e = 1 mod lcm(p - 1, q - 1)`,
    /// `dP = d mod (p - 1)`, `dQ = d mod (q - 1)`, and `qInv = q^-1 mod p`,
    /// each CRT value fully reduced. Unlike OpenSSL, which accepts any `d`
    /// with no more bits than `n`, `d` must also be below `n`. Primality,
    /// which needs a random generator, is [`RsaPrivateKey::check`]'s job.
    /// `p` may be smaller than `q`.
    ///
    /// # Errors
    ///
    /// [`Error::MissingPrimes`] for fewer than two primes and
    /// [`Error::MultiPrime`] for more; the errors of [`RsaPublicKey::new`];
    /// [`Error::InvalidPrivateKey`] with the first problem found.
    pub fn from_components(
        n: &[u8],
        e: &[u8],
        d: &[u8],
        primes: &[&[u8]],
        crt: Option<[&[u8]; 3]>,
    ) -> Result<Self, Error> {
        super::wiping_stack(|| Self::import(n, e, d, primes, crt))
    }

    /// [`RsaPrivateKey::from_components`] without the stack wipe.
    ///
    /// Each check is the cheapest that decides it. `d e = 1 mod lcm(p - 1,
    /// q - 1)` holds exactly when `d e = 1` modulo `p - 1` and modulo `q -
    /// 1`, and `d e mod (p - 1)` is `dP e mod (p - 1)` for the `dP` derived
    /// here, a product below `2^64 (p - 1)` for an `e` of one limb. A given
    /// `qInv` is checked by one product, `qInv q = 1 mod p`, and the inverse
    /// is derived only to name the first problem of a key that fails.
    fn import(
        n: &[u8],
        e: &[u8],
        d: &[u8],
        primes: &[&[u8]],
        crt: Option<[&[u8]; 3]>,
    ) -> Result<Self, Error> {
        let (p, q) = match primes {
            [p, q] => (significant(p), significant(q)),
            [] | [_] => return Err(Error::MissingPrimes),
            more => return Err(Error::MultiPrime(more.len())),
        };
        let public = RsaPublicKey::new(n, e)?;
        let problem = Error::InvalidPrivateKey;
        check_e(&public.e)?;
        // A prime longer than n cannot divide it. Refusing one here keeps
        // the Montgomery contexts and the product below within n's size,
        // which RsaPublicKey::new caps; every later step reads d and the
        // CRT values in time linear in their length.
        if p.len() > public.size() || q.len() > public.size() {
            return Err(problem(KeyProblem::NNotPq));
        }
        let p =
            Modulus::new(&Uint::from_be_bytes(p)).map_err(|_| problem(KeyProblem::PNotPrime))?;
        let q =
            Modulus::new(&Uint::from_be_bytes(q)).map_err(|_| problem(KeyProblem::QNotPrime))?;
        let product = p.modulus().mul(q.modulus());
        if !bool::from(product.ct_eq(public.n.modulus())) {
            return Err(problem(KeyProblem::NNotPq));
        }
        let d = Uint::from_be_bytes(significant(d))
            .resize(public.n.nlimbs())
            .map_err(|_| problem(KeyProblem::DNotBelowN))?;
        if !bool::from(d.ct_lt(public.n.modulus())) {
            return Err(problem(KeyProblem::DNotBelowN));
        }
        let (p1, q1) = (minus_one(p.modulus()), minus_one(q.modulus()));
        let (dp, dq) = (d.rem(&p1), d.rem(&q1));
        let one = Uint::one(1);
        let de_one =
            dp.mul(&public.e).rem(&p1).ct_eq(&one) & dq.mul(&public.e).rem(&q1).ct_eq(&one);
        if !bool::from(de_one) {
            return Err(problem(KeyProblem::DeNotOne));
        }
        let Some([given_dp, given_dq, given_qinv]) = crt else {
            let qinv = Option::<Uint>::from(q.modulus().inv_mod(p.modulus()))
                .ok_or(problem(KeyProblem::QinvNotInverse))?;
            return Ok(Self::with_crt(public, d, p, q, dp, dq, qinv));
        };
        let qinv = Uint::from_be_bytes(significant(given_qinv));
        let qinv_ok = bool::from(
            qinv.ct_lt(p.modulus())
                & p.mul(&p.to_residue(&qinv), &p.to_residue(q.modulus()))
                    .ct_eq(&p.one()),
        );
        let checks = [
            (given_dp, &dp, KeyProblem::DpNotD),
            (given_dq, &dq, KeyProblem::DqNotD),
        ];
        if !qinv_ok {
            // Name the problem as a derivation would: no inverse first,
            // then the exponents in order, then qInv itself.
            if bool::from(q.modulus().inv_mod(p.modulus()).is_none()) {
                return Err(problem(KeyProblem::QinvNotInverse));
            }
        }
        for (given, derived, why) in checks {
            if !bool::from(Uint::from_be_bytes(given).ct_eq(derived)) {
                return Err(problem(why));
            }
        }
        if !qinv_ok {
            return Err(problem(KeyProblem::QinvNotInverse));
        }
        let qinv = qinv
            .resize(p.nlimbs())
            .map_err(|_| problem(KeyProblem::QinvNotInverse))?;
        Ok(Self::with_crt(public, d, p, q, dp, dq, qinv))
    }

    /// The key with primes `p` and `q` and public exponent `e`, big-endian,
    /// with `d` derived as OpenSSL's generator derives it, so the same
    /// primes give the same key: `e^-1 mod lcm(p - 1, q - 1)` when `n` has
    /// at least 2048 bits and `e >= 65537`, otherwise `e^-1 mod (p - 1)(q -
    /// 1)`. `qInv` is `q^-1 mod p`, so the order of the primes matters.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPrivateKey`] for an even or too-small prime
    /// ([`KeyProblem::PNotPrime`], [`KeyProblem::QNotPrime`]), an even `e`
    /// or `e = 1` ([`KeyProblem::BadE`]), or `p = q`
    /// ([`KeyProblem::QinvNotInverse`]); [`Error::ExponentNotInvertible`];
    /// the errors of [`RsaPublicKey::new`] for `n = p q`.
    pub fn from_primes(p: &[u8], q: &[u8], e: &[u8]) -> Result<Self, Error> {
        super::wiping_stack(|| {
            Self::derive(&secret_uint(p), &secret_uint(q), &Uint::from_be_bytes(e))
        })
    }

    /// A new key of `bits` bits with public exponent `e` (big-endian, such
    /// as [`F4`](super::F4)).
    ///
    /// Each prime is FIPS 186-5 Appendix A.1.3's, with its top two bits set
    /// and `gcd(p - 1, e) = 1`, and `|p - q| > 2^(nlen / 2 - 100)`. The
    /// size and `d` follow OpenSSL, which takes its FIPS 186-5 path when
    /// `bits >= 2048` and `e >= 65537`: an odd `bits` is rounded down, both
    /// primes have `nlen / 2` bits, and `d` is reduced modulo
    /// `lcm(p - 1, q - 1)`. Otherwise the
    /// key has exactly `bits` bits, with `p` one bit longer than `q` when
    /// `bits` is odd, and `d` is reduced modulo `(p - 1)(q - 1)`. Either way
    /// `p > q` and `d > 2^(nlen / 2)`.
    ///
    /// # Errors
    ///
    /// [`Error::KeySizeTooSmall`] below [`MIN_GENERATE_BITS`],
    /// [`Error::ModulusTooLarge`] above [`MAX_MODULUS_BITS`],
    /// [`Error::ExponentOutOfRange`] for an even `e` or one below 3,
    /// [`Error::BadExponent`] for an `e` over [`MAX_MODULUS_BITS`] bits,
    /// [`Error::KeyGenerationFailed`] at FIPS 186-5's iteration limits, and
    /// [`Error::Rng`] when the generator fails.
    pub fn generate(bits: usize, e: &[u8], rng: &mut impl Rng) -> Result<Self, Error> {
        if bits < MIN_GENERATE_BITS {
            return Err(Error::KeySizeTooSmall);
        }
        if bits > MAX_MODULUS_BITS {
            return Err(Error::ModulusTooLarge);
        }
        let e = minimal(&Uint::from_be_bytes(e));
        if !bool::from(e.is_odd()) || e.bits_vartime() < 2 {
            return Err(Error::ExponentOutOfRange);
        }
        if e.bits_vartime() > MAX_MODULUS_BITS {
            return Err(Error::BadExponent);
        }
        let nlen = if uses_lambda(bits, &e) {
            bits & !1
        } else {
            bits
        };
        let (p_bits, q_bits) = (nlen.div_ceil(2), nlen / 2);
        super::wiping_stack(|| {
            for _ in 0..GENERATE_ATTEMPTS {
                let first =
                    prime::generate_rsa_prime(p_bits, &e, None, rng).map_err(generate_error)?;
                let second = prime::generate_rsa_prime(q_bits, &e, Some(&first), rng)
                    .map_err(generate_error)?;
                if let Some(key) = Self::from_generated_primes(&first, &second, &e)? {
                    return Ok(key);
                }
            }
            Err(Error::KeyGenerationFailed)
        })
    }

    /// The key from two primes [`prime::generate_rsa_prime`] made, the
    /// first at least as long as the second, ordered `p > q` as OpenSSL
    /// orders them; `None` when `d <= 2^(nlen / 2)` (FIPS 186-5 Appendix
    /// A.1.1, step 3.c), which calls for fresh primes.
    fn from_generated_primes(first: &Uint, second: &Uint, e: &Uint) -> Result<Option<Self>, Error> {
        // When the sizes differ the first is already the larger, so a swap
        // only ever trades values of one width.
        let mut p = first.clone();
        let mut q = second
            .resize(first.nlimbs())
            .map_err(|_| Error::KeyGenerationFailed)?;
        let swap = q.ct_gt(&p);
        Uint::conditional_swap(&mut p, &mut q, swap);
        let q = q
            .resize(second.nlimbs())
            .map_err(|_| Error::KeyGenerationFailed)?;
        let key = Self::derive(&p, &q, e)?;
        let half = power_of_two(key.public.bits / 2);
        Ok(crate::reveal::reveal(key.d.ct_gt(&half)).then_some(key))
    }

    /// Tests `p` and `q` for primality with 64 rounds of Miller-Rabin each,
    /// the half of `openssl rsa -check` that [`Self::from_components`]
    /// (Self::from_components) leaves out.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPrivateKey`] with [`KeyProblem::PNotPrime`] or
    /// [`KeyProblem::QNotPrime`], and [`Error::Rng`] when the generator
    /// fails.
    pub fn check(&self, rng: &mut impl Rng) -> Result<(), Error> {
        super::wiping_stack(|| {
            for (prime, why) in [
                (&self.p, KeyProblem::PNotPrime),
                (&self.q, KeyProblem::QNotPrime),
            ] {
                let is_prime =
                    prime::is_probable_prime(prime.modulus(), rng).map_err(generate_error)?;
                if !bool::from(is_prime) {
                    return Err(Error::InvalidPrivateKey(why));
                }
            }
            Ok(())
        })
    }

    /// The public half.
    pub fn public_key(&self) -> &RsaPublicKey {
        &self.public
    }

    /// The private exponent, big-endian at the modulus length.
    pub fn d(&self) -> Zeroizing<Vec<u8>> {
        secret_bytes(&self.d, self.public.size())
    }

    /// The first prime, big-endian at the longer prime's length.
    pub fn p(&self) -> Zeroizing<Vec<u8>> {
        secret_bytes(self.p.modulus(), self.prime_len)
    }

    /// The second prime, big-endian at the longer prime's length.
    pub fn q(&self) -> Zeroizing<Vec<u8>> {
        secret_bytes(self.q.modulus(), self.prime_len)
    }

    /// `dP = d mod (p - 1)`, big-endian at the longer prime's length.
    pub fn dp(&self) -> Zeroizing<Vec<u8>> {
        secret_bytes(&self.dp, self.prime_len)
    }

    /// `dQ = d mod (q - 1)`, big-endian at the longer prime's length.
    pub fn dq(&self) -> Zeroizing<Vec<u8>> {
        secret_bytes(&self.dq, self.prime_len)
    }

    /// `qInv = q^-1 mod p`, big-endian at the longer prime's length.
    pub fn qinv(&self) -> Zeroizing<Vec<u8>> {
        secret_bytes(&self.qinv, self.prime_len)
    }

    /// The private exponent as the key holds it, never recomputed from the
    /// CRT values, which is what implicit rejection's key derivation reads
    /// (draft-irtf-cfrg-rsa-guidance, section 7.2, step 3.1.a).
    pub(super) fn private_exponent(&self) -> &Uint {
        &self.d
    }

    pub(super) fn crt(&self) -> Crt<'_> {
        Crt {
            p: &self.p,
            q: &self.q,
            dp: &self.dp,
            dq: &self.dq,
            qinv_p: &self.qinv_p,
        }
    }

    /// The key from its primes, with `d` derived by OpenSSL's rule.
    fn derive(p: &Uint, q: &Uint, e: &Uint) -> Result<Self, Error> {
        let problem = Error::InvalidPrivateKey;
        check_e(e)?;
        let p = Modulus::new(p).map_err(|_| problem(KeyProblem::PNotPrime))?;
        let q = Modulus::new(q).map_err(|_| problem(KeyProblem::QNotPrime))?;
        let public = RsaPublicKey::from_uints(&p.modulus().mul(q.modulus()), e)?;
        let (p1, q1) = (minus_one(p.modulus()), minus_one(q.modulus()));
        let totient = if uses_lambda(public.bits, &public.e) {
            p1.lcm(&q1)
        } else {
            p1.mul(&q1)
        };
        let d = revealed(public.e.inv_mod(&totient))
            .ok_or(Error::ExponentNotInvertible)?
            .resize(public.n.nlimbs())
            .map_err(|_| Error::ExponentNotInvertible)?;
        Self::assemble(public, d, p, q)
    }

    /// Derives the CRT values and caches what signing needs.
    fn assemble(public: RsaPublicKey, d: Uint, p: Modulus, q: Modulus) -> Result<Self, Error> {
        let dp = d.rem(&minus_one(p.modulus()));
        let dq = d.rem(&minus_one(q.modulus()));
        let qinv = revealed(q.modulus().inv_mod(p.modulus()))
            .ok_or(Error::InvalidPrivateKey(KeyProblem::QinvNotInverse))?;
        Ok(Self::with_crt(public, d, p, q, dp, dq, qinv))
    }

    /// The key from all its parts, with `qInv` in `p`'s Montgomery form for
    /// signing.
    fn with_crt(
        public: RsaPublicKey,
        d: Uint,
        p: Modulus,
        q: Modulus,
        dp: Uint,
        dq: Uint,
        qinv: Uint,
    ) -> Self {
        let qinv_p = p.to_residue(&qinv);
        // The longer prime's length, chosen without a branch on which.
        let (p_bits, q_bits) = (p.modulus().bits() as u64, q.modulus().bits() as u64);
        let longer = u64::conditional_select(&q_bits, &p_bits, p_bits.ct_gt(&q_bits));
        let prime_len = (longer as usize).div_ceil(8);
        Self {
            public,
            d,
            p,
            q,
            dp,
            dq,
            qinv,
            qinv_p,
            prime_len,
        }
    }
}

impl core::fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RsaPrivateKey")
            .field("bits", &self.public.bits)
            .finish_non_exhaustive()
    }
}

/// What the CRT private operation reads from a key.
pub(super) struct Crt<'a> {
    pub(super) p: &'a Modulus,
    pub(super) q: &'a Modulus,
    pub(super) dp: &'a Uint,
    pub(super) dq: &'a Uint,
    pub(super) qinv_p: &'a Residue,
}

/// `e` must be odd and above 1 (OpenSSL's "bad e value").
fn check_e(e: &Uint) -> Result<(), Error> {
    if !bool::from(e.is_odd()) || bool::from(e.ct_eq(&Uint::one(1))) {
        return Err(Error::InvalidPrivateKey(KeyProblem::BadE));
    }
    Ok(())
}

/// Whether OpenSSL takes the FIPS 186-5 path for this size and exponent.
fn uses_lambda(bits: usize, e: &Uint) -> bool {
    bits >= LAMBDA_MIN_BITS && bool::from(e.ct_gt(&Uint::from_u64(65536, 1)))
}

/// A public value at the fewest limbs that hold it.
fn minimal(x: &Uint) -> Uint {
    let limbs = x.bits_vartime().div_ceil(64).max(1);
    x.resize(limbs).unwrap_or_else(|_| x.clone())
}

/// A secret prime from its big-endian bytes, at the fewest limbs its
/// significant bytes need: DER writes a 1024-bit prime in 129 bytes, the
/// first a zero sign byte, and at 17 limbs an RSA-2048 signature took a
/// sixth more instructions than at 16 (23.21 M against 19.93 M with
/// 14fe3e8's kernels).
fn secret_uint(bytes: &[u8]) -> Uint {
    Uint::from_be_bytes(significant(bytes))
}

/// `bytes` without its leading zero bytes. Their number shows in the timing
/// here and in the length this returns, which every number read from the
/// bytes takes in its limbs and in the loops that read it, so counting them
/// in constant time would hide nothing. What shows is the value's length in
/// bytes. A DER INTEGER has at most one leading zero byte, the sign byte
/// before a first byte of 0x80 or more, so for a part read from DER, `p`,
/// `q`, `d` or `qInv`, this shows one bit beyond the encoding's length:
/// whether the value's length in bits is a multiple of 8. Input padded with
/// more zero bytes shows how many. Out of line, so that the constant-time
/// scan (`scripts/ct-scans/rsa.scan`), which names it with `declassify`,
/// takes the length it returns as public.
#[inline(never)]
fn significant(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(bytes.len());
    bytes.get(start..).unwrap_or_default()
}

/// `x`'s value, if it has one. Whether it has one is an outcome the caller
/// reports: an exponent or a `q` with no inverse refuses the key. Out of
/// line, so that the constant-time scan (`scripts/ct-scans/rsa.scan`), which
/// names it with `declassify`, releases that outcome here and nowhere else.
#[inline(never)]
fn revealed(x: CtOption<Uint>) -> Option<Uint> {
    Option::from(x)
}

/// `x - 1` at `x`'s width, for `x >= 1`.
fn minus_one(x: &Uint) -> Uint {
    let mut out = x.clone();
    out.sub_assign(&Uint::one(1));
    out
}

/// `2^bit`, in the fewest limbs.
fn power_of_two(bit: usize) -> Uint {
    let mut bytes = alloc::vec![0u8; bit / 8 + 1];
    if let Some(first) = bytes.first_mut() {
        *first = 1 << (bit % 8);
    }
    Uint::from_be_bytes(&bytes)
}

fn secret_bytes(x: &Uint, len: usize) -> Zeroizing<Vec<u8>> {
    // Every caller's length holds its value: d < n, and each CRT value is
    // below its prime.
    let mut out = Zeroizing::new(alloc::vec![0u8; len]);
    super::wiping_stack(|| {
        if x.write_be_bytes(&mut out).is_err() {
            out.fill(0);
        }
    });
    out
}

fn generate_error(err: oxi_ssl_bignum::Error) -> Error {
    match err {
        oxi_ssl_bignum::Error::Rng(err) => Error::Rng(err),
        _ => Error::KeyGenerationFailed,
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

    fn rng() -> TestRng {
        TestRng(0x5eed_0f01_2345_6789)
    }

    /// The textbook key p = 61, q = 53, e = 17, d = 2753 (mod phi).
    fn textbook() -> RsaPrivateKey {
        RsaPrivateKey::from_primes(&[61], &[53], &[17]).unwrap_or_else(|err| panic!("{err}"))
    }

    #[test]
    fn from_primes_derives_the_textbook_values() {
        let key = textbook();
        assert_eq!(key.public_key().n(), [0x0c, 0xa1]);
        assert_eq!(key.d().as_slice(), [0x0a, 0xc1]);
        assert_eq!(key.dp().as_slice(), [53]);
        assert_eq!(key.dq().as_slice(), [49]);
        assert_eq!(key.qinv().as_slice(), [38]);
    }

    #[test]
    fn sign_raw_matches_the_textbook_signature() {
        // 2790^2753 mod 3233 = 65.
        let signature = textbook().sign_raw(&[0x0a, 0xe6], &mut rng());
        assert_eq!(signature, Ok(alloc::vec![0x00, 0x41]));
    }

    #[test]
    fn a_faulty_crt_half_is_withheld() {
        let mut key = textbook();
        key.dq = Uint::from_u64(48, 1);
        assert_eq!(
            key.sign_raw(&[0x0a, 0xe6], &mut rng()),
            Err(Error::FaultDetected)
        );
    }

    /// Hands out zero bytes only.
    struct ZeroRng;

    impl Rng for ZeroRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
            dest.fill(0);
            Ok(())
        }
    }

    #[test]
    fn sign_raw_refuses_a_generator_that_gives_no_blinding_value() {
        // r = 0 has no inverse, so every draw fails.
        assert_eq!(
            textbook().sign_raw(&[0x0a, 0xe6], &mut ZeroRng),
            Err(Error::RandomnessRejected)
        );
    }

    #[test]
    fn the_crt_runs_on_the_blinded_message() {
        // 54 is 1 modulo q = 53, so the wrong dQ = 48 gives the right half
        // for 54 itself, and only a blinded input exposes the fault.
        let mut key = textbook();
        key.dq = Uint::from_u64(48, 1);
        for seed in 1..=4u64 {
            let mut rng = TestRng(0x5eed_0000 + seed);
            assert_eq!(
                key.sign_raw(&[54], &mut rng),
                Err(Error::FaultDetected),
                "seed {seed}"
            );
        }
    }

    #[test]
    fn verify_raw_takes_exactly_the_modulus_length() {
        let public = textbook().public_key().clone();
        assert_eq!(public.verify_raw(&[0x41]), Err(Error::SignatureLength));
        assert_eq!(
            public.verify_raw(&[0, 0, 0x41]),
            Err(Error::SignatureLength)
        );
        assert_eq!(public.verify_raw(&[0, 0x41]), Ok(alloc::vec![0x0a, 0xe6]));
    }

    #[test]
    fn generated_primes_are_ordered_p_above_q() -> Result<(), Error> {
        let (small, large) = (Uint::from_u64(53, 1), Uint::from_u64(61, 1));
        let key = RsaPrivateKey::from_generated_primes(&small, &large, &Uint::from_u64(17, 1))?
            .ok_or(Error::KeyGenerationFailed)?;
        assert_eq!(key.p().as_slice(), [61]);
        assert_eq!(key.q().as_slice(), [53]);
        Ok(())
    }

    #[test]
    fn generated_primes_whose_d_is_too_small_are_refused() -> Result<(), Error> {
        // n = 3233 has 12 bits. e = 1783 gives d = 7 modulo 3120, not above
        // 2^6; e = 17 gives d = 2753.
        let (p, q) = (Uint::from_u64(61, 1), Uint::from_u64(53, 1));
        let small_d = RsaPrivateKey::from_generated_primes(&p, &q, &Uint::from_u64(1783, 1))?;
        assert!(small_d.is_none());
        let large_d = RsaPrivateKey::from_generated_primes(&p, &q, &Uint::from_u64(17, 1))?;
        assert_eq!(large_d.map(|key| key.d().to_vec()), Some(D.to_vec()));
        Ok(())
    }

    #[test]
    fn generate_orders_the_primes_at_an_even_size() {
        for seed in 1..=4u64 {
            let key = RsaPrivateKey::generate(1024, &F4, &mut TestRng(0x0dd5_0000 + seed));
            let key = key.unwrap_or_else(|err| panic!("{err}"));
            assert!(key.p().as_slice() > key.q().as_slice(), "seed {seed}");
        }
    }

    #[test]
    fn public_key_import_takes_an_e_of_up_to_16384_bits() {
        let mut e = alloc::vec![0u8; 2048];
        e[0] = 0x80;
        e[2047] = 0x01;
        assert!(RsaPublicKey::new(N, &e).is_ok());
        e.insert(0, 0x01);
        assert_eq!(RsaPublicKey::new(N, &e).err(), Some(Error::BadExponent));
    }

    #[test]
    fn sign_raw_refuses_a_message_at_the_modulus() {
        assert_eq!(
            textbook().sign_raw(&[0x0c, 0xa1], &mut rng()),
            Err(Error::MessageOutOfRange)
        );
    }

    fn components(fields: [&[u8]; 8]) -> Result<RsaPrivateKey, Error> {
        let [n, e, d, p, q, dp, dq, qinv] = fields;
        RsaPrivateKey::from_components(n, e, d, &[p, q], Some([dp, dq, qinv]))
    }

    const N: &[u8] = &[0x0c, 0xa1];
    const D: &[u8] = &[0x0a, 0xc1];

    #[test]
    fn from_components_accepts_the_textbook_key() {
        let key = components([N, &[17], D, &[61], &[53], &[53], &[49], &[38]]);
        assert_eq!(key.map(|key| key.d().to_vec()), Ok(D.to_vec()));
    }

    #[test]
    fn from_components_names_each_problem() {
        let problem = |fields| components(fields).err();
        // d + 52 = 2805 still fits q - 1 = 52 but not p - 1 = 60, and
        // d + 60 = 2813 the other way round. With p = q = 61 (n = 3721, d =
        // 53) q has no inverse modulo p, which is named before a wrong dP.
        let cases: [([&[u8]; 8], KeyProblem); 12] = [
            (
                [N, &[17], &[0x0a, 0xf5], &[61], &[53], &[53], &[49], &[38]],
                KeyProblem::DeNotOne,
            ),
            (
                [N, &[17], &[0x0a, 0xfd], &[61], &[53], &[53], &[49], &[38]],
                KeyProblem::DeNotOne,
            ),
            (
                [
                    &[0x0e, 0x89],
                    &[17],
                    &[53],
                    &[61],
                    &[61],
                    &[54],
                    &[53],
                    &[1],
                ],
                KeyProblem::QinvNotInverse,
            ),
            (
                [N, &[16], D, &[61], &[53], &[53], &[49], &[38]],
                KeyProblem::BadE,
            ),
            (
                [N, &[1], D, &[61], &[53], &[53], &[49], &[38]],
                KeyProblem::BadE,
            ),
            (
                [N, &[17], D, &[59], &[53], &[53], &[49], &[38]],
                KeyProblem::NNotPq,
            ),
            (
                [N, &[17], D, &[62], &[53], &[53], &[49], &[38]],
                KeyProblem::PNotPrime,
            ),
            (
                [N, &[17], &[0x0a, 0xc3], &[61], &[53], &[53], &[49], &[38]],
                KeyProblem::DeNotOne,
            ),
            (
                [N, &[17], &[0x0c, 0xa3], &[61], &[53], &[53], &[49], &[38]],
                KeyProblem::DNotBelowN,
            ),
            (
                [N, &[17], D, &[61], &[53], &[113], &[49], &[38]],
                KeyProblem::DpNotD,
            ),
            (
                [N, &[17], D, &[61], &[53], &[53], &[101], &[38]],
                KeyProblem::DqNotD,
            ),
            (
                [N, &[17], D, &[61], &[53], &[53], &[49], &[99]],
                KeyProblem::QinvNotInverse,
            ),
        ];
        for (fields, why) in cases {
            assert_eq!(
                problem(fields),
                Some(Error::InvalidPrivateKey(why)),
                "{why}"
            );
        }
    }

    /// Each part 64 KiB long, as in a key file with 64 KiB primes that took
    /// 34 seconds to refuse when the primes were read before their length
    /// was compared with n's.
    #[test]
    fn from_components_refuses_parts_longer_than_n_at_once() {
        let mut long = alloc::vec![0xc3u8; 65537];
        long[65536] = 0xc5;
        let cases: [([&[u8]; 8], KeyProblem); 6] = [
            (
                [N, &[17], D, &long, &long, &[53], &[49], &[38]],
                KeyProblem::NNotPq,
            ),
            (
                [N, &[17], D, &[61], &long, &[53], &[49], &[38]],
                KeyProblem::NNotPq,
            ),
            (
                [N, &[17], &long, &[61], &[53], &[53], &[49], &[38]],
                KeyProblem::DNotBelowN,
            ),
            (
                [N, &[17], D, &[61], &[53], &long, &[49], &[38]],
                KeyProblem::DpNotD,
            ),
            (
                [N, &[17], D, &[61], &[53], &[53], &long, &[38]],
                KeyProblem::DqNotD,
            ),
            (
                [N, &[17], D, &[61], &[53], &[53], &[49], &long],
                KeyProblem::QinvNotInverse,
            ),
        ];
        for (fields, why) in cases {
            let start = std::time::Instant::now();
            let refused = components(fields).err();
            let elapsed = start.elapsed();
            assert_eq!(refused, Some(Error::InvalidPrivateKey(why)), "{why}");
            assert!(elapsed.as_millis() < 500, "{why} took {elapsed:?}");
        }
    }

    /// DER writes a prime whose top bit is set with a zero sign byte; the
    /// key keeps each prime at the limbs its value needs, since one limb
    /// more made every signature a sixth slower at 2048 bits. Eight zero
    /// bytes in front of a one-byte prime would make it two limbs.
    #[test]
    fn from_components_keeps_each_prime_at_its_fewest_limbs() {
        let (p, q) = ([0, 0, 0, 0, 0, 0, 0, 0, 61], [0, 0, 0, 0, 0, 0, 0, 0, 53]);
        let key = components([N, &[17], D, &p, &q, &[53], &[49], &[38]]);
        let key = key.unwrap_or_else(|err| panic!("{err}"));
        assert_eq!((key.p.nlimbs(), key.q.nlimbs()), (1, 1));
    }

    /// Each part's length is checked just before the first check that
    /// reads it, and `e` before any of them, so a key with an overlong part
    /// and another problem is named by whichever check comes first: the
    /// four keys of the opus review of the RSA speed unit, on the textbook
    /// key.
    #[test]
    fn an_overlong_part_is_named_where_its_check_runs() {
        let mut long = alloc::vec![0xc3u8; 65537];
        long[65536] = 0xc5;
        let cases: [([&[u8]; 8], KeyProblem); 4] = [
            // e is checked before the primes' length.
            (
                [N, &[16], D, &long, &[53], &[53], &[49], &[38]],
                KeyProblem::BadE,
            ),
            // n = p q is checked before d is read.
            (
                [N, &[17], &long, &[59], &[53], &[53], &[49], &[38]],
                KeyProblem::NNotPq,
            ),
            (
                [N, &[16], D, &[61], &[53], &long, &[49], &[38]],
                KeyProblem::BadE,
            ),
            // d e = 1 is checked before the CRT values are read.
            (
                [N, &[17], &[0x0a, 0xc3], &[61], &[53], &[53], &[49], &long],
                KeyProblem::DeNotOne,
            ),
        ];
        for (fields, why) in cases {
            assert_eq!(
                components(fields).err(),
                Some(Error::InvalidPrivateKey(why)),
                "{why}"
            );
        }
    }

    /// A prime as long as `n`, after its leading zero bytes, reaches the
    /// prime checks, and one octet longer is refused before them: an even
    /// prime shows which side of the bound it fell on.
    #[test]
    fn a_prime_may_be_as_long_as_n_and_no_longer() {
        let cases: [(&[u8], &[u8], KeyProblem); 5] = [
            (&[0x0c, 0xa2], &[53], KeyProblem::PNotPrime),
            (&[0, 0, 0x0c, 0xa2], &[53], KeyProblem::PNotPrime),
            (&[61], &[0x0c, 0xa2], KeyProblem::QNotPrime),
            (&[0x01, 0x0c, 0xa2], &[53], KeyProblem::NNotPq),
            (&[61], &[0x01, 0x0c, 0xa2], KeyProblem::NNotPq),
        ];
        for (p, q, why) in cases {
            assert_eq!(
                components([N, &[17], D, p, q, &[53], &[49], &[38]]).err(),
                Some(Error::InvalidPrivateKey(why)),
                "p {p:?}, q {q:?}"
            );
        }
        // n = 3093 = 1031 * 3, with p as long as n: d = 3^-1 mod 1030 =
        // 687, dP = 687, dQ = 1, and qInv = 3^-1 mod 1031 = 344.
        let key = components([
            &[0x0c, 0x15],
            &[3],
            &[0x02, 0xaf],
            &[0x04, 0x07],
            &[3],
            &[0x02, 0xaf],
            &[1],
            &[0x01, 0x58],
        ]);
        assert_eq!(key.map(|key| key.p().to_vec()), Ok(alloc::vec![0x04, 0x07]));
    }

    /// With `p = q` there is no `qInv`, whether the key gives its CRT
    /// values, leaves them to be derived, or comes from its primes.
    #[test]
    fn equal_primes_have_no_qinv_in_every_import() {
        let (n, d): (&[u8], &[u8]) = (&[0x0e, 0x89], &[53]);
        let problem = Some(Error::InvalidPrivateKey(KeyProblem::QinvNotInverse));
        assert_eq!(
            components([n, &[17], d, &[61], &[61], &[53], &[53], &[1]]).err(),
            problem
        );
        assert_eq!(
            RsaPrivateKey::from_components(n, &[17], d, &[&[61], &[61]], None).err(),
            problem
        );
        assert_eq!(
            RsaPrivateKey::from_primes(&[61], &[61], &[17]).err(),
            problem
        );
    }

    #[test]
    fn from_primes_keeps_each_prime_at_its_fewest_limbs() {
        let (p, q) = ([0, 0, 0, 0, 0, 0, 0, 0, 61], [0, 0, 0, 0, 0, 0, 0, 0, 53]);
        let key = RsaPrivateKey::from_primes(&p, &q, &[17]);
        let key = key.unwrap_or_else(|err| panic!("{err}"));
        assert_eq!((key.p.nlimbs(), key.q.nlimbs()), (1, 1));
        assert_eq!(key.d().as_slice(), D);
    }

    #[test]
    fn from_components_takes_leading_zero_bytes_on_every_part() {
        let pad = |bytes: &[u8]| {
            let mut out = alloc::vec![0u8; 3];
            out.extend_from_slice(bytes);
            out
        };
        let fields = [N, &[17], D, &[61], &[53], &[53], &[49], &[38]].map(pad);
        let key = components([
            &fields[0], &fields[1], &fields[2], &fields[3], &fields[4], &fields[5], &fields[6],
            &fields[7],
        ]);
        assert_eq!(key.map(|key| key.d().to_vec()), Ok(D.to_vec()));
    }

    #[test]
    fn from_components_derives_missing_crt_values() {
        let key = RsaPrivateKey::from_components(N, &[17], D, &[&[53], &[61]], None);
        let qinv = key.map(|key| key.qinv().to_vec());
        // 61^-1 mod 53 = 20.
        assert_eq!(qinv, Ok(alloc::vec![20]));
    }

    #[test]
    fn from_components_refuses_other_prime_counts() {
        let three: [&[u8]; 3] = [&[61], &[53], &[59]];
        assert_eq!(
            RsaPrivateKey::from_components(N, &[17], D, &three, None).err(),
            Some(Error::MultiPrime(3))
        );
        assert_eq!(
            RsaPrivateKey::from_components(N, &[17], D, &[&[61]], None).err(),
            Some(Error::MissingPrimes)
        );
    }

    #[test]
    fn generate_refuses_what_openssl_refuses() {
        let mut rng = rng();
        let cases: [(usize, &[u8], Error); 5] = [
            (511, &F4, Error::KeySizeTooSmall),
            (16385, &F4, Error::ModulusTooLarge),
            (2048, &[1], Error::ExponentOutOfRange),
            (2048, &[2], Error::ExponentOutOfRange),
            (2048, &[0x01, 0x00, 0x00], Error::ExponentOutOfRange),
        ];
        for (bits, e, error) in cases {
            assert_eq!(
                RsaPrivateKey::generate(bits, e, &mut rng).err(),
                Some(error)
            );
        }
    }

    #[test]
    fn generate_keeps_an_odd_size_below_2048_bits() {
        let key = RsaPrivateKey::generate(513, &F4, &mut rng());
        let key = key.unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(key.public_key().bits(), 513);
        assert_eq!(key.check(&mut rng()), Ok(()));
        assert!(key.p().as_slice() > key.q().as_slice());
    }

    #[test]
    fn public_key_import_refuses_even_and_oversized_moduli() {
        assert_eq!(
            RsaPublicKey::new(&[0x0c, 0xa2], &[3]).err(),
            Some(Error::InvalidModulus)
        );
        let mut big = alloc::vec![0xff; 2049];
        big[0] = 0x01;
        assert_eq!(
            RsaPublicKey::new(&big, &[3]).err(),
            Some(Error::ModulusTooLarge)
        );
    }
}
