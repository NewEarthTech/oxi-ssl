//! RSA keys of two primes or more (RFC 8017, section 3.2): import with
//! OpenSSL's checks, derivation from primes, and generation (FIPS 186-5
//! Appendix A.1.3, and OpenSSL's shape for keys of more than two primes).

use alloc::vec::Vec;

use oxi_ssl_bignum::{Modulus, Residue, Uint, prime};
use oxi_ssl_rand::Rng;
use subtle::{
    Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater, ConstantTimeLess,
    CtOption,
};
use zeroize::Zeroizing;

use super::{Error, KeyProblem, MAX_MODULUS_BITS, MIN_GENERATE_BITS, max_primes};

/// Fresh prime pairs [`RsaPrivateKey::generate`] tries before it gives up
/// on `d > 2^(nlen / 2)` (FIPS 186-5 Appendix A.1.1, step 3.c), which fails
/// for a random pair with probability near `2^-(nlen / 2)`.
const GENERATE_ATTEMPTS: usize = 8;

/// Fresh prime sets [`RsaPrivateKey::generate_multi_prime`] draws for a key
/// of more than two primes before it gives up. A set is drawn again when
/// its product falls short of the size asked, which each prime's top two
/// bits leave possible: for five primes about half the sets, so 64 fail
/// together with probability near `2^-61`.
const MULTI_PRIME_ATTEMPTS: usize = 64;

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

/// An RSA private key of two primes or more, in both of RFC 8017's
/// representations (section 3.2): `(n, d)`, and the primes `r_1 = p`,
/// `r_2 = q`, ..., `r_u` with their CRT values, the quintuple `(p, q, dP,
/// dQ, qInv)` and a triplet `(r_i, d_i, t_i)` for each further prime.
///
/// It keeps those values as it was given them, which its accessors return
/// and a key file writes back, and beside them the CRT its private
/// operation runs: a Montgomery context for each prime, each exponent at
/// its prime's width, and each coefficient in its prime's Montgomery form,
/// so a signature does no set-up work. A key read with
/// [`RsaPrivateKey::read_components`] may hold values that do not fit
/// together, as OpenSSL reads them; [`RsaPrivateKey::problem`] names the
/// first. Every secret value is wiped on drop.
#[derive(Clone)]
pub struct RsaPrivateKey {
    public: RsaPublicKey,
    d: Uint,
    held: Factors,
    /// The CRT the private operation runs; none for a key read leniently
    /// whose primes give none, which then exponentiates by `d` modulo `n`.
    crt: Option<Crt>,
    problem: Option<KeyProblem>,
    /// The length of every prime, CRT exponent, and coefficient the
    /// accessors return: the longest held value's.
    prime_len: usize,
}

/// RFC 8017's second representation as a key holds it.
#[derive(Clone)]
struct Factors {
    p: Uint,
    q: Uint,
    dp: Uint,
    dq: Uint,
    qinv: Uint,
    /// `[r_i, d_i, t_i]` for `i = 3, ..., u`.
    others: Vec<[Uint; 3]>,
}

impl Factors {
    /// The values in the key's order: the primes, the exponents, and the
    /// coefficients each in the order of their primes, `qInv` first.
    fn new(primes: Vec<Uint>, exponents: Vec<Uint>, coefficients: Vec<Uint>) -> Option<Self> {
        let mut primes = primes.into_iter();
        let mut exponents = exponents.into_iter();
        let mut coefficients = coefficients.into_iter();
        let (p, q) = (primes.next()?, primes.next()?);
        let (dp, dq) = (exponents.next()?, exponents.next()?);
        let qinv = coefficients.next()?;
        let others: Vec<[Uint; 3]> = primes
            .zip(exponents)
            .zip(coefficients)
            .map(|((r, d), t)| [r, d, t])
            .collect();
        Some(Self {
            p,
            q,
            dp,
            dq,
            qinv,
            others,
        })
    }

    /// The primes in the key's order: `p`, `q`, then `r_3` to `r_u`.
    fn primes(&self) -> impl Iterator<Item = &Uint> {
        [&self.p, &self.q]
            .into_iter()
            .chain(self.others.iter().map(|[r, _, _]| r))
    }

    /// Every value the key holds in its second representation.
    fn values(&self) -> impl Iterator<Item = &Uint> {
        [&self.p, &self.q, &self.dp, &self.dq, &self.qinv]
            .into_iter()
            .chain(self.others.iter().flatten())
    }
}

/// The CRT the private operation runs, in the order RSADP combines the
/// primes (RFC 8017, section 5.1.2, step 2.b): `q` first, since `qInv`
/// inverts it modulo `p`, then `p`, then `r_3` to `r_u`, each with the
/// coefficient that inverts the product of the primes before it. Every
/// value fits the rest of the key.
#[derive(Clone)]
struct Crt {
    /// `q` and `dQ`.
    first: CrtPrime,
    /// `p` with `dP` and `qInv`, then each `r_i` with `d_i` and `t_i`.
    steps: Vec<CrtStep>,
}

/// A prime and its CRT exponent, at the prime's width.
#[derive(Clone)]
struct CrtPrime {
    modulus: Modulus,
    exponent: Uint,
}

/// One step of Garner's recombination.
#[derive(Clone)]
struct CrtStep {
    prime: CrtPrime,
    /// The coefficient, in the prime's Montgomery form.
    coefficient: Residue,
    /// `R`, the product of the primes before this one.
    before: Uint,
}

impl Crt {
    /// The CRT of `moduli` in the key's order, with each prime's exponent at
    /// its width and the coefficients `qInv`, `t_3`, ..., `t_u`; `None` when
    /// the counts do not match.
    fn new(moduli: &[Modulus], exponents: &[Uint], coefficients: &[Uint]) -> Option<Self> {
        let ([p, q, rest @ ..], [dp, dq, rest_exponents @ ..], [qinv, rest_coefficients @ ..]) =
            (moduli, exponents, coefficients)
        else {
            return None;
        };
        if rest.len() != rest_exponents.len() || rest.len() != rest_coefficients.len() {
            return None;
        }
        let prime = |modulus: &Modulus, exponent: &Uint| CrtPrime {
            modulus: modulus.clone(),
            exponent: exponent.clone(),
        };
        let mut before = q.modulus().clone();
        let mut steps = Vec::with_capacity(1 + rest.len());
        let primes = core::iter::once((p, dp)).chain(rest.iter().zip(rest_exponents));
        let coefficients = core::iter::once(qinv).chain(rest_coefficients);
        for ((modulus, exponent), coefficient) in primes.zip(coefficients) {
            let next = before.mul(modulus.modulus());
            steps.push(CrtStep {
                prime: prime(modulus, exponent),
                coefficient: modulus.to_residue(coefficient),
                before,
            });
            before = next;
        }
        Some(Self {
            first: prime(q, dq),
            steps,
        })
    }

    /// `c^d` modulo the product of the primes by RSADP's CRT: `c^(d_i) mod
    /// r_i` for each prime, recombined, at the width of the product.
    fn exponentiate(&self, c: &Uint) -> Uint {
        let q = &self.first.modulus;
        let first = q.to_uint(&q.pow(&q.to_residue(c), &self.first.exponent));
        let rest: Vec<Residue> = self
            .steps
            .iter()
            .map(|step| {
                let r = &step.prime.modulus;
                r.pow(&r.to_residue(c), &step.prime.exponent)
            })
            .collect();
        self.combine(first, &rest)
    }

    /// `x^-1` modulo the product of the primes, found modulo each prime and
    /// recombined, and whether it exists: an inversion's work grows with the
    /// square of the width, so the parts take a fraction of one inversion
    /// modulo `n`. The value is meaningless when there is none.
    fn invert(&self, x: &Uint) -> (Uint, Choice) {
        let q = &self.first.modulus;
        let (first, mut exists) = q.invert_parts(&q.to_residue(x));
        let mut rest = Vec::with_capacity(self.steps.len());
        for step in &self.steps {
            let r = &step.prime.modulus;
            let (inverse, has) = r.invert_parts(&r.to_residue(x));
            exists &= has;
            rest.push(inverse);
        }
        (self.combine(q.to_uint(&first), &rest), exists)
    }

    /// Garner's recombination (RFC 8017, section 5.1.2, steps 2.b.iii to
    /// 2.b.v): the integer below the product of the primes that is `first`
    /// modulo `q` and `rest[i]` modulo step `i`'s prime, each of those in its
    /// prime's Montgomery form. With `m = first`, each step takes `h = (m_i -
    /// m) t mod r` for its prime `r` and coefficient `t` and adds `R h`, for
    /// the product `R` of the primes before `r`: for two primes `m_2 + q ((m_1
    /// - m_2) qInv mod p)`.
    fn combine(&self, first: Uint, rest: &[Residue]) -> Uint {
        let mut m = first;
        for (step, m_i) in self.steps.iter().zip(rest) {
            let r = &step.prime.modulus;
            let h = r.to_uint(&r.mul(&r.sub(m_i, &r.to_residue(&m)), &step.coefficient));
            let mut next = step.before.mul(&h);
            next.add_assign(&m);
            m = next;
        }
        m
    }
}

/// How an import treats parts that do not fit together.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// Refuses the key with the first problem.
    Strict,
    /// Keeps the key, as OpenSSL reads a key file, and the first problem
    /// with it.
    Lenient,
}

/// The first problem an import finds, and what it does with one.
struct Found {
    reading: Reading,
    first: Option<KeyProblem>,
}

impl Found {
    /// Notes `why`: a strict import stops with it, and a lenient one keeps
    /// the first and goes on.
    fn note(&mut self, why: KeyProblem) -> Result<(), Error> {
        match self.reading {
            Reading::Strict => Err(Error::InvalidPrivateKey(why)),
            Reading::Lenient => {
                self.first.get_or_insert(why);
                Ok(())
            }
        }
    }

    /// The error for a key no import keeps: the first problem noted, or
    /// `why`.
    fn refuse(&self, why: KeyProblem) -> Error {
        Error::InvalidPrivateKey(self.first.unwrap_or(why))
    }
}

impl RsaPrivateKey {
    /// The key from its parts, big-endian: `n`, `e`, `d`, its primes `[p,
    /// q, r_3, ..., r_u]`, and optionally the CRT values of the first two,
    /// `[dP, dQ, qInv]`. The CRT values not given are derived: `d_i = d mod
    /// (r_i - 1)`, `qInv = q^-1 mod p`, and `t_i`, the inverse modulo `r_i`
    /// of the product of the primes before it.
    ///
    /// The parts must fit together the way `openssl rsa -check` requires:
    /// `e` odd and above 1, no more primes than [`max_primes`] allows for
    /// the size, `n` the product of the primes, `d e = 1` modulo every `r_i
    /// - 1` (which together are `λ(n)`), and each CRT value given equal to
    /// the one derived, `qInv` below `p` with `qInv q = 1 mod p`. Unlike
    /// OpenSSL, which accepts any `d` with no more bits than `n`, `d` must
    /// also be below `n`. Primality, which needs a random generator, is
    /// [`RsaPrivateKey::check`]'s job. `p` may be smaller than `q`. A key
    /// with every prime's CRT values, as a key file holds it, is
    /// [`RsaPrivateKey::read_components`]'s.
    ///
    /// # Errors
    ///
    /// [`Error::MissingPrimes`] for fewer than two primes; the errors of
    /// [`RsaPublicKey::new`]; [`Error::InvalidPrivateKey`] with the first
    /// problem found.
    pub fn from_components(
        n: &[u8],
        e: &[u8],
        d: &[u8],
        primes: &[&[u8]],
        crt: Option<[&[u8]; 3]>,
    ) -> Result<Self, Error> {
        let (exponents, coefficients) = crt.map_or((Vec::new(), Vec::new()), |[dp, dq, qinv]| {
            (alloc::vec![dp, dq], alloc::vec![qinv])
        });
        super::wiping_stack(|| {
            Self::import(n, e, d, primes, &exponents, &coefficients, Reading::Strict)
        })
    }

    /// A key as a key file holds it (RSAPrivateKey, RFC 8017 appendix
    /// A.1.2), big-endian: `n`, `e`, `d`, the quintuple `[p, q, dP, dQ,
    /// qInv]`, and a triplet `[r_i, d_i, t_i]` for each further prime, read
    /// as OpenSSL reads a key file.
    ///
    /// The checks are [`RsaPrivateKey::from_components`]', but a key whose
    /// values do not fit together is kept as it was given, with
    /// [`RsaPrivateKey::problem`] naming the first problem: OpenSSL reads
    /// every key file so, and writes keys of four and five primes whose
    /// `t_i` invert the wrong product (`docs/research/rsa-multi-prime.md`).
    /// The private operation of such a key runs on a CRT derived from its
    /// primes and `e` alone, or, when the primes do not multiply to `n` or
    /// give no CRT, on `d` modulo `n`; either way it releases only a result
    /// that checks against `e`, and fails with [`Error::FaultDetected`]
    /// when none does.
    ///
    /// # Errors
    ///
    /// The errors of [`RsaPublicKey::new`], and [`Error::InvalidPrivateKey`]
    /// for a key no reading keeps, named by the first problem found: an
    /// even `e` or `e = 1`, a prime longer than `n`, a `d` not below `n`,
    /// or a CRT value longer than `n`.
    pub fn read_components(
        n: &[u8],
        e: &[u8],
        d: &[u8],
        [p, q, dp, dq, qinv]: [&[u8]; 5],
        others: &[[&[u8]; 3]],
    ) -> Result<Self, Error> {
        let mut primes = alloc::vec![p, q];
        let mut exponents = alloc::vec![dp, dq];
        let mut coefficients = alloc::vec![qinv];
        for &[r, d_i, t_i] in others {
            primes.push(r);
            exponents.push(d_i);
            coefficients.push(t_i);
        }
        super::wiping_stack(|| {
            Self::import(
                n,
                e,
                d,
                &primes,
                &exponents,
                &coefficients,
                Reading::Lenient,
            )
        })
    }

    /// [`RsaPrivateKey::from_components`] and
    /// [`RsaPrivateKey::read_components`] without the stack wipe: the key
    /// from its primes and the CRT values given for the first of them, up
    /// to one exponent per prime and one coefficient per prime after the
    /// first.
    ///
    /// Each check is the cheapest that decides it, in the order of
    /// `docs/research/rsa-oracle.md`, "Loading a private key". `d e = 1`
    /// modulo every `r_i - 1` holds exactly when it holds modulo `λ(n)`, and
    /// `d e mod (r_i - 1)` is `d_i e mod (r_i - 1)` for the `d_i` derived
    /// here, a product below `2^64 (r_i - 1)` for an `e` of one limb. A
    /// given coefficient is checked by one product, and its inverse derived
    /// only to name the first problem of a key that fails. A lenient import
    /// stops checking at the first problem, and still refuses the parts that
    /// would make later work grow: a prime longer than `n`, a `d` not below
    /// `n`, and a CRT value longer than `n`.
    fn import(
        n: &[u8],
        e: &[u8],
        d: &[u8],
        primes: &[&[u8]],
        exponents: &[&[u8]],
        coefficients: &[&[u8]],
        reading: Reading,
    ) -> Result<Self, Error> {
        if primes.len() < 2 {
            return Err(Error::MissingPrimes);
        }
        let public = RsaPublicKey::new(n, e)?;
        let mut found = Found {
            reading,
            first: None,
        };
        check_e(&public.e)?;
        let product_problem = if primes.len() == 2 {
            KeyProblem::NNotPq
        } else {
            KeyProblem::NNotProduct
        };
        // A prime longer than n cannot divide it. Refusing one here keeps
        // the Montgomery contexts and the product within the primes' count
        // times n's size, which RsaPublicKey::new caps; every later step
        // reads d and the CRT values in time linear in their length.
        let primes: Vec<&[u8]> = primes.iter().map(|prime| significant(prime)).collect();
        if primes.iter().any(|prime| prime.len() > public.size()) {
            return Err(found.refuse(product_problem));
        }
        if primes.len() > max_primes(public.bits) {
            found.note(KeyProblem::InvalidMultiPrime)?;
        }
        let values: Vec<Uint> = primes
            .iter()
            .map(|prime| Uint::from_be_bytes(prime))
            .collect();
        let mut moduli = Vec::with_capacity(values.len());
        for (index, value) in values.iter().enumerate() {
            match Modulus::new(value) {
                Ok(modulus) => moduli.push(modulus),
                Err(_) => found.note(prime_problem(index))?,
            }
        }
        if found.first.is_none() && !bool::from(product(&values).ct_eq(public.n.modulus())) {
            found.note(product_problem)?;
        }
        let d = Uint::from_be_bytes(significant(d))
            .resize(public.n.nlimbs())
            .map_err(|_| found.refuse(KeyProblem::DNotBelowN))?;
        if !bool::from(d.ct_lt(public.n.modulus())) {
            return Err(found.refuse(KeyProblem::DNotBelowN));
        }
        if found.first.is_none() {
            match crt_values(&public.e, &d, &moduli, exponents, coefficients) {
                Ok((exponents, coefficients)) => {
                    return Self::with_crt(public, d, &moduli, exponents, coefficients);
                }
                Err(why) => found.note(why)?,
            }
        }
        // A lenient import of a key with a problem keeps its values as
        // given, every one of them, since a key file gives them all.
        let given = |values: &[&[u8]], count: usize, why: KeyProblem| {
            if values.len() != count {
                return Err(found.refuse(why));
            }
            values
                .iter()
                .map(|value| {
                    let value = significant(value);
                    if value.len() > public.size() {
                        return Err(found.refuse(why));
                    }
                    Ok(Uint::from_be_bytes(value))
                })
                .collect::<Result<Vec<_>, _>>()
        };
        let exponents = given(exponents, values.len(), KeyProblem::DpNotD)?;
        let coefficients = given(coefficients, values.len() - 1, KeyProblem::QinvNotInverse)?;
        let crt = derived_crt(&public, &values);
        let held = Factors::new(values, exponents, coefficients).ok_or(Error::MissingPrimes)?;
        let prime_len = longest(held.values());
        Ok(Self {
            public,
            d,
            held,
            crt,
            problem: found.first,
            prime_len,
        })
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
            Self::derive(&[secret_uint(p), secret_uint(q)], &Uint::from_be_bytes(e))
        })
    }

    /// A new two-prime key of `bits` bits with public exponent `e`
    /// (big-endian, such as [`F4`](super::F4)).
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
        Self::generate_multi_prime(bits, 2, e, rng)
    }

    /// A new key of `bits` bits and `primes` primes with public exponent
    /// `e`: for two, [`RsaPrivateKey::generate`]'s key, and for more, a key
    /// shaped as OpenSSL's multi-prime generator shapes it.
    ///
    /// The key then has exactly `bits` bits, its first `bits mod primes`
    /// primes `bits / primes + 1` bits and the others `bits / primes`, each
    /// drawn as FIPS 186-5 Appendix A.1.3 draws `p`, with its top two bits
    /// set and `gcd(r_i - 1, e) = 1`. A set whose product falls short of
    /// `bits` bits, or that repeats a prime, is drawn again; for five primes
    /// about every other set falls short. `d` is reduced modulo the product
    /// of every `r_i - 1`, and must exceed `2^(bits / 2)`. The first two
    /// primes are ordered `p > q`, as OpenSSL orders them, and the rest kept
    /// in the order drawn, each `t_i` inverting the product of the primes
    /// before it, as RFC 8017 defines it.
    ///
    /// # Errors
    ///
    /// [`RsaPrivateKey::generate`]'s, and [`Error::InvalidPrimeCount`] for
    /// fewer than two primes or more than [`max_primes`] allows for `bits`.
    pub fn generate_multi_prime(
        bits: usize,
        primes: usize,
        e: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Self, Error> {
        if bits < MIN_GENERATE_BITS {
            return Err(Error::KeySizeTooSmall);
        }
        if bits > MAX_MODULUS_BITS {
            return Err(Error::ModulusTooLarge);
        }
        if !(2..=max_primes(bits)).contains(&primes) {
            return Err(Error::InvalidPrimeCount);
        }
        let e = minimal(&Uint::from_be_bytes(e));
        if !bool::from(e.is_odd()) || e.bits_vartime() < 2 {
            return Err(Error::ExponentOutOfRange);
        }
        if e.bits_vartime() > MAX_MODULUS_BITS {
            return Err(Error::BadExponent);
        }
        if primes > 2 {
            let sizes: Vec<usize> = (0..primes)
                .map(|index| bits / primes + usize::from(index < bits % primes))
                .collect();
            return super::wiping_stack(|| {
                let mut drawn = Vec::with_capacity(primes);
                for _ in 0..MULTI_PRIME_ATTEMPTS {
                    drawn.clear();
                    for &size in &sizes {
                        drawn.push(
                            prime::generate_rsa_prime(size, &e, None, rng)
                                .map_err(generate_error)?,
                        );
                    }
                    if let Some(key) = Self::from_generated_primes(&drawn, &e, bits)? {
                        return Ok(key);
                    }
                }
                Err(Error::KeyGenerationFailed)
            });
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
                if let Some(key) = Self::from_generated_primes(&[first, second], &e, nlen)? {
                    return Ok(key);
                }
            }
            Err(Error::KeyGenerationFailed)
        })
    }

    /// The key from primes [`prime::generate_rsa_prime`] made, each at
    /// least as long as the next, with the first two ordered `p > q` as
    /// OpenSSL orders them; `None` when the set calls for fresh primes: a
    /// repeated prime, a product short of `nlen` bits, or `d <= 2^(nlen /
    /// 2)` (FIPS 186-5 Appendix A.1.1, step 3.c).
    fn from_generated_primes(
        primes: &[Uint],
        e: &Uint,
        nlen: usize,
    ) -> Result<Option<Self>, Error> {
        let [first, second, rest @ ..] = primes else {
            return Err(Error::KeyGenerationFailed);
        };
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
        let mut ordered = alloc::vec![p, q];
        ordered.extend(rest.iter().cloned());
        let mut repeated = Choice::from(0);
        for (index, prime) in ordered.iter().enumerate() {
            for other in ordered.iter().skip(index + 1) {
                repeated |= prime.ct_eq(other);
            }
        }
        if crate::reveal::reveal(repeated) {
            return Ok(None);
        }
        let key = Self::derive(&ordered, e)?;
        if key.public.bits != nlen {
            return Ok(None);
        }
        let half = power_of_two(nlen / 2);
        Ok(crate::reveal::reveal(key.d.ct_gt(&half)).then_some(key))
    }

    /// Tests every prime for primality with 64 rounds of Miller-Rabin, the
    /// half of `openssl rsa -check` that [`Self::from_components`] leaves
    /// out, after the problem a lenient import found.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPrivateKey`] with [`RsaPrivateKey::problem`], or
    /// with [`KeyProblem::PNotPrime`], [`KeyProblem::QNotPrime`], or
    /// [`KeyProblem::RNotPrime`]; and [`Error::Rng`] when the generator
    /// fails.
    pub fn check(&self, rng: &mut impl Rng) -> Result<(), Error> {
        if let Some(problem) = self.problem {
            return Err(Error::InvalidPrivateKey(problem));
        }
        super::wiping_stack(|| {
            for (index, prime) in self.held.primes().enumerate() {
                let is_prime = prime::is_probable_prime(prime, rng).map_err(generate_error)?;
                if !bool::from(is_prime) {
                    return Err(Error::InvalidPrivateKey(prime_problem(index)));
                }
            }
            Ok(())
        })
    }

    /// The first problem [`RsaPrivateKey::read_components`] found in the
    /// key, the one [`RsaPrivateKey::from_components`] would have refused it
    /// with; `None` for a key whose parts fit together, as every key made or
    /// imported otherwise does.
    pub fn problem(&self) -> Option<KeyProblem> {
        self.problem
    }

    /// The public half.
    pub fn public_key(&self) -> &RsaPublicKey {
        &self.public
    }

    /// The number of primes, `u` in RFC 8017.
    pub fn prime_count(&self) -> usize {
        2 + self.held.others.len()
    }

    /// The private exponent, big-endian at the modulus length.
    pub fn d(&self) -> Zeroizing<Vec<u8>> {
        secret_bytes(&self.d, self.public.size())
    }

    /// The first prime, big-endian at the longest prime's length.
    pub fn p(&self) -> Zeroizing<Vec<u8>> {
        secret_bytes(&self.held.p, self.prime_len)
    }

    /// The second prime, big-endian at the longest prime's length.
    pub fn q(&self) -> Zeroizing<Vec<u8>> {
        secret_bytes(&self.held.q, self.prime_len)
    }

    /// `dP = d mod (p - 1)`, big-endian at the longest prime's length.
    pub fn dp(&self) -> Zeroizing<Vec<u8>> {
        secret_bytes(&self.held.dp, self.prime_len)
    }

    /// `dQ = d mod (q - 1)`, big-endian at the longest prime's length.
    pub fn dq(&self) -> Zeroizing<Vec<u8>> {
        secret_bytes(&self.held.dq, self.prime_len)
    }

    /// `qInv = q^-1 mod p`, big-endian at the longest prime's length.
    pub fn qinv(&self) -> Zeroizing<Vec<u8>> {
        secret_bytes(&self.held.qinv, self.prime_len)
    }

    /// The triplet `[r_i, d_i, t_i]` of each prime after the second (RFC
    /// 8017, appendix A.1.2's OtherPrimeInfos), in order: the prime, `d mod
    /// (r_i - 1)`, and the inverse modulo `r_i` of the product of the primes
    /// before it, each big-endian at the longest prime's length. Empty for
    /// a two-prime key.
    pub fn other_primes(&self) -> Vec<[Zeroizing<Vec<u8>>; 3]> {
        self.held
            .others
            .iter()
            .map(|triplet| {
                triplet
                    .each_ref()
                    .map(|value| secret_bytes(value, self.prime_len))
            })
            .collect()
    }

    /// The private exponent as the key holds it, never recomputed from the
    /// CRT values, which is what implicit rejection's key derivation reads
    /// (draft-irtf-cfrg-rsa-guidance, section 7.2, step 3.1.a).
    pub(super) fn private_exponent(&self) -> &Uint {
        &self.d
    }

    /// `c^d` for a `c` below `n`, unchecked: RSADP's step 2 (RFC 8017,
    /// section 5.1.2) by the CRT over every prime, or by `d` modulo `n` for
    /// a key whose primes give no CRT. The CRT's result has the width of the
    /// product of the primes, which may exceed `n`'s.
    pub(super) fn exponentiate(&self, c: &Uint) -> Uint {
        match &self.crt {
            Some(crt) => crt.exponentiate(c),
            None => {
                let n = self.public.modulus();
                n.to_uint(&n.pow(&n.to_residue(c), &self.d))
            }
        }
    }

    /// `x^-1 mod n` and whether it exists, by the CRT where the key has one.
    pub(super) fn invert(&self, x: &Uint) -> (Uint, Choice) {
        match &self.crt {
            Some(crt) => crt.invert(x),
            None => {
                let n = self.public.modulus();
                let (inverse, exists) = n.invert_parts(&n.to_residue(x));
                (n.to_uint(&inverse), exists)
            }
        }
    }

    /// The key from its primes, with `d` derived by OpenSSL's rule: modulo
    /// `λ(n)` on its FIPS 186-5 path for two primes, otherwise modulo the
    /// product of every `r_i - 1`.
    fn derive(primes: &[Uint], e: &Uint) -> Result<Self, Error> {
        let problem = Error::InvalidPrivateKey;
        check_e(e)?;
        let mut moduli = Vec::with_capacity(primes.len());
        for (index, prime) in primes.iter().enumerate() {
            moduli.push(Modulus::new(prime).map_err(|_| problem(prime_problem(index)))?);
        }
        let n = product(
            &moduli
                .iter()
                .map(|r| r.modulus().clone())
                .collect::<Vec<_>>(),
        );
        let public = RsaPublicKey::from_uints(&n, e)?;
        let minus_ones: Vec<Uint> = moduli.iter().map(|r| minus_one(r.modulus())).collect();
        let totient = match minus_ones.as_slice() {
            [p1, q1] if uses_lambda(public.bits, &public.e) => p1.lcm(q1),
            _ => product(&minus_ones),
        };
        let d = revealed(public.e.inv_mod(&totient))
            .ok_or(Error::ExponentNotInvertible)?
            .resize(public.n.nlimbs())
            .map_err(|_| Error::ExponentNotInvertible)?;
        Self::assemble(public, d, &moduli)
    }

    /// Derives the CRT values of `d` and the primes and caches what signing
    /// needs.
    fn assemble(public: RsaPublicKey, d: Uint, moduli: &[Modulus]) -> Result<Self, Error> {
        let exponents: Vec<Uint> = moduli
            .iter()
            .map(|r| d.rem(&minus_one(r.modulus())))
            .collect();
        let mut coefficients = Vec::with_capacity(moduli.len().saturating_sub(1));
        for (index, (r, before)) in coefficient_primes(moduli).enumerate() {
            let (inverse, exists) = r.invert_parts(&r.to_residue(&before));
            if !crate::reveal::reveal(exists) {
                return Err(Error::InvalidPrivateKey(coefficient_problem(index)));
            }
            coefficients.push(r.to_uint(&inverse));
        }
        Self::with_crt(public, d, moduli, exponents, coefficients)
    }

    /// The key from parts that fit together: the primes' contexts in the
    /// key's order, each prime's exponent at its width, and the
    /// coefficients, `qInv` first, each below its prime.
    fn with_crt(
        public: RsaPublicKey,
        d: Uint,
        moduli: &[Modulus],
        exponents: Vec<Uint>,
        coefficients: Vec<Uint>,
    ) -> Result<Self, Error> {
        let crt = Crt::new(moduli, &exponents, &coefficients).ok_or(Error::MissingPrimes)?;
        let primes = moduli.iter().map(|r| r.modulus().clone()).collect();
        let held = Factors::new(primes, exponents, coefficients).ok_or(Error::MissingPrimes)?;
        // The longest prime's length, chosen without a branch on which.
        let prime_len = longest(held.primes());
        Ok(Self {
            public,
            d,
            held,
            crt: Some(crt),
            problem: None,
            prime_len,
        })
    }
}

impl core::fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RsaPrivateKey")
            .field("bits", &self.public.bits)
            .field("primes", &self.prime_count())
            .finish_non_exhaustive()
    }
}

/// The CRT values of a key whose primes are `moduli`, which multiply to
/// `n`, and whose `d` is below `n`, checked in order: `d e = 1` modulo every
/// `r_i - 1`; a given coefficient whose prime has no inverse to give; each
/// given exponent against `d mod (r_i - 1)`; and each given coefficient
/// against its prime. Returns every exponent, at its prime's width, and
/// every coefficient, given or derived, at its prime's width; or the first
/// problem.
fn crt_values(
    e: &Uint,
    d: &Uint,
    moduli: &[Modulus],
    exponents: &[&[u8]],
    coefficients: &[&[u8]],
) -> Result<(Vec<Uint>, Vec<Uint>), KeyProblem> {
    let one = Uint::one(1);
    let mut derived = Vec::with_capacity(moduli.len());
    let mut de_one = Choice::from(1);
    for r in moduli {
        let r1 = minus_one(r.modulus());
        let d_i = d.rem(&r1);
        de_one &= d_i.mul(e).rem(&r1).ct_eq(&one);
        derived.push(d_i);
    }
    if !bool::from(de_one) {
        return Err(KeyProblem::DeNotOne);
    }
    let mut values = Vec::with_capacity(moduli.len().saturating_sub(1));
    let mut wrong = None;
    for (index, (r, before)) in coefficient_primes(moduli).enumerate() {
        let why = coefficient_problem(index);
        let (inverse, exists) = r.invert_parts(&r.to_residue(&before));
        let Some(given) = coefficients.get(index) else {
            if !bool::from(exists) {
                return Err(why);
            }
            values.push(r.to_uint(&inverse));
            continue;
        };
        let value = Uint::from_be_bytes(significant(given));
        let fits = value.ct_lt(r.modulus())
            & r.mul(&r.to_residue(&value), &r.to_residue(&before))
                .ct_eq(&r.one());
        if !bool::from(fits) {
            // Name the problem as a derivation would: no inverse first,
            // then the exponents in order, then the coefficient itself.
            if !bool::from(exists) {
                return Err(why);
            }
            wrong.get_or_insert(why);
        }
        values.push(value.resize(r.nlimbs()).map_err(|_| why)?);
    }
    for (index, (given, derived)) in exponents.iter().zip(&derived).enumerate() {
        if !bool::from(Uint::from_be_bytes(given).ct_eq(derived)) {
            return Err(match index {
                0 => KeyProblem::DpNotD,
                1 => KeyProblem::DqNotD,
                _ => KeyProblem::ExponentNotD,
            });
        }
    }
    match wrong {
        Some(why) => Err(why),
        None => Ok((derived, values)),
    }
}

/// Each prime that has a coefficient, with the product of the primes before
/// it, in the order of the coefficients: `p` with `q`, for `qInv`, then
/// each `r_i` with `r_1 ... r_(i-1)`, for `t_i`.
fn coefficient_primes(moduli: &[Modulus]) -> impl Iterator<Item = (&Modulus, Uint)> {
    let (first, rest) = match moduli {
        [p, q, rest @ ..] => (Some((p, q.modulus().clone())), rest),
        _ => (None, &[][..]),
    };
    let mut before = first.as_ref().map(|(p, q)| q.mul(p.modulus()));
    first.into_iter().chain(rest.iter().map(move |r| {
        let product = before.take().unwrap_or_else(|| Uint::one(1));
        before = Some(product.mul(r.modulus()));
        (r, product)
    }))
}

/// The CRT of a key whose given values do not all fit: from its primes and
/// `e` alone, `d_i = e^-1 mod (r_i - 1)` and every coefficient derived,
/// when the primes are odd, at least 3, multiply to `n`, and give each
/// value; `None` otherwise.
fn derived_crt(public: &RsaPublicKey, primes: &[Uint]) -> Option<Crt> {
    let moduli = primes
        .iter()
        .map(|prime| Modulus::new(prime).ok())
        .collect::<Option<Vec<_>>>()?;
    if !bool::from(product(primes).ct_eq(public.n.modulus())) {
        return None;
    }
    let exponents = moduli
        .iter()
        .map(|r| revealed(public.e.inv_mod(&minus_one(r.modulus()))))
        .collect::<Option<Vec<_>>>()?;
    let coefficients = coefficient_primes(&moduli)
        .map(|(r, before)| {
            let (inverse, exists) = r.invert_parts(&r.to_residue(&before));
            bool::from(exists).then(|| r.to_uint(&inverse))
        })
        .collect::<Option<Vec<_>>>()?;
    Crt::new(&moduli, &exponents, &coefficients)
}

/// The problem of a prime that is not one, by its place in the key.
fn prime_problem(index: usize) -> KeyProblem {
    match index {
        0 => KeyProblem::PNotPrime,
        1 => KeyProblem::QNotPrime,
        _ => KeyProblem::RNotPrime,
    }
}

/// The problem of a coefficient that does not fit, by its place: `qInv`,
/// then `t_3` onwards.
fn coefficient_problem(index: usize) -> KeyProblem {
    if index == 0 {
        KeyProblem::QinvNotInverse
    } else {
        KeyProblem::CoefficientNotInverse
    }
}

/// The product of `values`, at the sum of their widths; 1 for none.
fn product(values: &[Uint]) -> Uint {
    match values {
        [first, rest @ ..] => rest.iter().fold(first.clone(), |acc, value| acc.mul(value)),
        [] => Uint::one(1),
    }
}

/// The byte length of the longest value, found without a branch on which.
fn longest<'a>(values: impl Iterator<Item = &'a Uint>) -> usize {
    let bits = values.fold(0u64, |longest, value| {
        let bits = value.bits() as u64;
        u64::conditional_select(&longest, &bits, bits.ct_gt(&longest))
    });
    (bits as usize).div_ceil(8)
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

    /// Sets the CRT exponent of `q`, which the recombination starts from.
    fn set_dq(key: &mut RsaPrivateKey, dq: u64) {
        if let Some(crt) = key.crt.as_mut() {
            crt.first.exponent = Uint::from_u64(dq, crt.first.exponent.nlimbs());
        }
    }

    /// The limbs of each prime's Montgomery context, in the key's order.
    fn prime_limbs(key: &RsaPrivateKey) -> Vec<usize> {
        let Some(crt) = &key.crt else {
            return Vec::new();
        };
        let mut limbs: Vec<usize> = crt.steps.iter().map(|s| s.prime.modulus.nlimbs()).collect();
        limbs.insert(1, crt.first.modulus.nlimbs());
        limbs
    }

    #[test]
    fn a_faulty_crt_half_is_withheld() {
        let mut key = textbook();
        set_dq(&mut key, 48);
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
        set_dq(&mut key, 48);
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
        let key =
            RsaPrivateKey::from_generated_primes(&[small, large], &Uint::from_u64(17, 1), 12)?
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
        let primes = [p, q];
        let small_d = RsaPrivateKey::from_generated_primes(&primes, &Uint::from_u64(1783, 1), 12)?;
        assert!(small_d.is_none());
        let large_d = RsaPrivateKey::from_generated_primes(&primes, &Uint::from_u64(17, 1), 12)?;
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
        assert_eq!(prime_limbs(&key), [1, 1]);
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
        assert_eq!(prime_limbs(&key), [1, 1]);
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
    fn from_components_refuses_fewer_than_two_primes() {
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

    /// A three-prime key of 1,024 bits from the test generator.
    fn three_prime() -> RsaPrivateKey {
        RsaPrivateKey::generate_multi_prime(1024, 3, &F4, &mut TestRng(0x3_0001))
            .unwrap_or_else(|err| panic!("{err}"))
    }

    /// `m^d mod n` by the first representation alone, as a check of the
    /// CRT that does not share its code.
    fn by_d(key: &RsaPrivateKey, m: &[u8]) -> Vec<u8> {
        let n = key.public_key().modulus();
        let d = Uint::from_be_bytes(&key.d());
        let s = n.to_uint(&n.pow(&n.to_residue(&Uint::from_be_bytes(m)), &d));
        s.to_be_bytes(key.public_key().size())
            .unwrap_or_else(|err| panic!("{err}"))
    }

    fn bits_of(bytes: &[u8]) -> usize {
        Uint::from_be_bytes(bytes).bits_vartime()
    }

    /// The parts of `key` as a key file holds them, for read_components.
    struct Parts {
        n: Vec<u8>,
        e: Vec<u8>,
        d: Vec<u8>,
        quintuple: [Vec<u8>; 5],
        others: Vec<[Vec<u8>; 3]>,
    }

    impl Parts {
        fn of(key: &RsaPrivateKey) -> Self {
            Self {
                n: key.public_key().n(),
                e: key.public_key().e(),
                d: key.d().to_vec(),
                quintuple: [key.p(), key.q(), key.dp(), key.dq(), key.qinv()].map(|v| v.to_vec()),
                others: key
                    .other_primes()
                    .into_iter()
                    .map(|triplet| triplet.map(|v| v.to_vec()))
                    .collect(),
            }
        }

        fn read(&self) -> Result<RsaPrivateKey, Error> {
            let quintuple = self.quintuple.each_ref().map(Vec::as_slice);
            let others: Vec<[&[u8]; 3]> = self
                .others
                .iter()
                .map(|triplet| triplet.each_ref().map(Vec::as_slice))
                .collect();
            RsaPrivateKey::read_components(&self.n, &self.e, &self.d, quintuple, &others)
        }
    }

    fn add(bytes: &[u8], value: u64) -> Vec<u8> {
        let mut x = Uint::from_be_bytes(bytes)
            .resize(bytes.len().div_ceil(8) + 1)
            .unwrap_or_else(|err| panic!("{err}"));
        x.add_assign(&Uint::from_u64(value, 1));
        let len = x.bits_vartime().div_ceil(8).max(1);
        x.to_be_bytes(len).unwrap_or_else(|err| panic!("{err}"))
    }

    #[test]
    fn three_primes_are_shaped_as_openssl_shapes_them() {
        for (bits, sizes) in [(1024, [342, 341, 341]), (1025, [342, 342, 341])] {
            let key = RsaPrivateKey::generate_multi_prime(
                bits,
                3,
                &F4,
                &mut TestRng(0x3_0000 + bits as u64),
            )
            .unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(key.public_key().bits(), bits);
            assert_eq!(key.prime_count(), 3);
            let others = key.other_primes();
            let [r, _, _] = &others[0];
            assert_eq!([bits_of(&key.p()), bits_of(&key.q()), bits_of(r)], sizes);
            assert!(key.p().as_slice() > key.q().as_slice());
            assert_eq!(key.check(&mut rng()), Ok(()));
            assert_eq!(key.problem(), None);
            assert_eq!(key.p().len(), 43);
            assert!(others[0].iter().all(|value| value.len() == 43));
        }
    }

    #[test]
    fn a_multi_prime_signature_is_m_to_the_d() {
        let key = three_prime();
        for m in [&[0x02][..], &[0x5a; 100], &key.public_key().n()[1..]] {
            let signature = key
                .sign_raw(m, &mut rng())
                .unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(signature, by_d(&key, m));
            let recovered = key.public_key().verify_raw(&signature);
            let recovered = recovered.unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(Uint::from_be_bytes(&recovered), Uint::from_be_bytes(m));
        }
    }

    /// OpenSSL's multi-prime generator reduces d modulo the product of
    /// every r_i - 1, never modulo lambda(n), whatever the size and e.
    #[test]
    fn a_multi_prime_d_inverts_e_modulo_the_product_of_every_r_minus_1() {
        let key = RsaPrivateKey::generate_multi_prime(2048, 3, &F4, &mut TestRng(0x3_0003))
            .unwrap_or_else(|err| panic!("{err}"));
        let others = key.other_primes();
        let primes = [key.p().to_vec(), key.q().to_vec(), others[0][0].to_vec()];
        let phi = product(
            &primes
                .each_ref()
                .map(|prime| minus_one(&Uint::from_be_bytes(prime))),
        );
        let d = Uint::from_be_bytes(&key.d());
        assert!(d.mul(&Uint::from_be_bytes(&F4)).rem(&phi) == Uint::one(1));
        assert!(bool::from(d.ct_lt(&phi)));
    }

    /// A drawn set calls for fresh primes when its product falls short of
    /// the size asked or it repeats a prime.
    #[test]
    fn generated_primes_short_of_the_size_or_repeated_are_drawn_again() -> Result<(), Error> {
        let primes = |values: [u64; 3]| values.map(|value| Uint::from_u64(value, 1));
        let e = Uint::from_u64(17, 1);
        // 61 * 53 * 59 = 190,747 has 18 bits.
        assert!(RsaPrivateKey::from_generated_primes(&primes([61, 53, 59]), &e, 19)?.is_none());
        let key = RsaPrivateKey::from_generated_primes(&primes([61, 53, 59]), &e, 18)?;
        assert_eq!(key.map(|key| key.prime_count()), Some(3));
        assert!(RsaPrivateKey::from_generated_primes(&primes([61, 53, 53]), &e, 18)?.is_none());
        Ok(())
    }

    #[test]
    fn generate_multi_prime_refuses_counts_the_size_does_not_allow() {
        let mut rng = rng();
        for (bits, primes) in [
            (1023, 3),
            (1024, 4),
            (4095, 4),
            (2048, 1),
            (2048, 0),
            (8192, 6),
        ] {
            assert_eq!(
                RsaPrivateKey::generate_multi_prime(bits, primes, &F4, &mut rng).err(),
                Some(Error::InvalidPrimeCount),
                "{bits} bits, {primes} primes"
            );
        }
        assert_eq!(
            RsaPrivateKey::generate_multi_prime(511, 3, &F4, &mut rng).err(),
            Some(Error::KeySizeTooSmall)
        );
    }

    #[test]
    fn max_primes_follows_openssl() {
        let cases = [
            (512, 2),
            (1023, 2),
            (1024, 3),
            (4095, 3),
            (4096, 4),
            (8191, 4),
            (8192, 5),
            (16384, 5),
        ];
        for (bits, most) in cases {
            assert_eq!(super::super::max_primes(bits), most, "{bits} bits");
        }
    }

    #[test]
    fn a_multi_prime_key_reads_back_from_its_parts() {
        let key = three_prime();
        let parts = Parts::of(&key);
        let read = parts.read().unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(read.problem(), None);
        assert_eq!(Parts::of(&read).others, parts.others);
        let m = [0x42; 64];
        assert_eq!(read.sign_raw(&m, &mut rng()), key.sign_raw(&m, &mut rng()));
        // from_components derives t_3 and d_3 from the quintuple and r_3.
        let [r, _, _] = &parts.others[0];
        let [p, q, dp, dq, qinv] = parts.quintuple.each_ref().map(Vec::as_slice);
        let derived = RsaPrivateKey::from_components(
            &parts.n,
            &parts.e,
            &parts.d,
            &[p, q, r],
            Some([dp, dq, qinv]),
        );
        let derived = derived.unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(Parts::of(&derived).others, parts.others);
        let bare = RsaPrivateKey::from_components(&parts.n, &parts.e, &parts.d, &[p, q, r], None);
        assert_eq!(bare.map(|key| key.qinv().to_vec()), Ok(qinv.to_vec()));
    }

    /// A change to one value of a key's parts.
    type Change = fn(&mut Parts);

    /// Each value of a three-prime key changed one way, with the problem
    /// `openssl rsa -check` names. The private operation is still right: by
    /// a CRT derived from the primes and e, or by d modulo n.
    #[test]
    fn a_lenient_read_keeps_each_problem_and_still_signs_right() {
        let key = three_prime();
        let m = [0x42; 64];
        let expected = by_d(&key, &m);
        let cases: [(&str, Change, KeyProblem); 7] = [
            (
                "t_3 + 1",
                |parts: &mut Parts| parts.others[0][2] = add(&parts.others[0][2], 1),
                KeyProblem::CoefficientNotInverse,
            ),
            (
                "d_3 + 2",
                |parts: &mut Parts| parts.others[0][1] = add(&parts.others[0][1], 2),
                KeyProblem::ExponentNotD,
            ),
            (
                "qInv + 1",
                |parts: &mut Parts| parts.quintuple[4] = add(&parts.quintuple[4], 1),
                KeyProblem::QinvNotInverse,
            ),
            (
                "dP + 2",
                |parts: &mut Parts| parts.quintuple[2] = add(&parts.quintuple[2], 2),
                KeyProblem::DpNotD,
            ),
            (
                "d + 2",
                |parts: &mut Parts| parts.d = add(&parts.d, 2),
                KeyProblem::DeNotOne,
            ),
            (
                "r_3 + 2",
                |parts: &mut Parts| parts.others[0][0] = add(&parts.others[0][0], 2),
                KeyProblem::NNotProduct,
            ),
            (
                "r_3 even",
                |parts: &mut Parts| parts.others[0][0] = add(&parts.others[0][0], 1),
                KeyProblem::RNotPrime,
            ),
        ];
        for (what, change, why) in cases {
            let mut parts = Parts::of(&key);
            change(&mut parts);
            let read = parts.read().unwrap_or_else(|err| panic!("{what}: {err}"));
            assert_eq!(read.problem(), Some(why), "{what}");
            assert_eq!(
                read.check(&mut rng()),
                Err(Error::InvalidPrivateKey(why)),
                "{what}"
            );
            let written = Parts::of(&read);
            assert_eq!(written.quintuple, parts.quintuple, "{what}");
            assert_eq!(written.others, parts.others, "{what}");
            let signature = read.sign_raw(&m, &mut rng());
            assert_eq!(signature, Ok(expected.clone()), "{what}");
            let others: Vec<&[u8]> = parts.others.iter().map(|[r, _, _]| r.as_slice()).collect();
            let [p, q, dp, dq, qinv] = parts.quintuple.each_ref().map(Vec::as_slice);
            let primes = [&[p, q][..], &others].concat();
            let strict = RsaPrivateKey::from_components(
                &parts.n,
                &parts.e,
                &parts.d,
                &primes,
                Some([dp, dq, qinv]),
            );
            // from_components derives d_3 and t_3, so only the others reach it.
            if what != "d_3 + 2" && what != "t_3 + 1" {
                assert_eq!(strict.err(), Some(Error::InvalidPrivateKey(why)), "{what}");
            }
        }
    }

    /// A key whose primes do not multiply to n and whose d is wrong too has
    /// no way to a right result, and releases none.
    #[test]
    fn a_key_with_no_right_representation_withholds_its_result() {
        let key = three_prime();
        let mut parts = Parts::of(&key);
        parts.others[0][0] = add(&parts.others[0][0], 2);
        parts.d = add(&parts.d, 2);
        let read = parts.read().unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(read.problem(), Some(KeyProblem::NNotProduct));
        assert_eq!(
            read.sign_raw(&[0x42; 64], &mut rng()),
            Err(Error::FaultDetected)
        );
    }

    /// A repeated prime leaves a coefficient with no inverse, which is
    /// named before the exponents, as for p = q.
    #[test]
    fn a_repeated_prime_has_no_coefficient() {
        let key = three_prime();
        let parts = Parts::of(&key);
        // p p q has 1,025 bits, which three primes may make; d inverts e
        // modulo (p - 1)^2 (q - 1), so only qInv = p^-1 mod p is missing.
        let (p, q) = (&parts.quintuple[0], &parts.quintuple[1]);
        let primes = [p, p, q].map(|prime| Uint::from_be_bytes(prime));
        let n = product(&primes);
        let n_bytes = n
            .to_be_bytes(n.bits_vartime().div_ceil(8))
            .unwrap_or_else(|err| panic!("{err}"));
        let phi = product(&primes.each_ref().map(minus_one));
        let d = Option::<Uint>::from(Uint::from_be_bytes(&F4).inv_mod(&phi))
            .unwrap_or_else(|| panic!("no d"));
        let d_bytes = d
            .to_be_bytes(n_bytes.len())
            .unwrap_or_else(|err| panic!("{err}"));
        let refused = RsaPrivateKey::from_components(&n_bytes, &F4, &d_bytes, &[p, p, q], None);
        assert_eq!(
            refused.err(),
            Some(Error::InvalidPrivateKey(KeyProblem::QinvNotInverse))
        );
    }

    #[test]
    fn a_blinding_inverse_needs_every_prime() {
        let key = three_prime();
        let n = key.public_key().modulus();
        let r = key.other_primes().remove(0);
        for prime in [key.p().to_vec(), key.q().to_vec(), r[0].to_vec()] {
            let (_, exists) = key.invert(&Uint::from_be_bytes(&prime));
            assert!(!bool::from(exists));
        }
        let x = Uint::from_u64(0x1234_5678_9abc_def1, 1);
        let (inverse, exists) = key.invert(&x);
        assert!(bool::from(exists));
        let product = x.mul(&inverse).rem(n.modulus());
        assert!(product == Uint::one(1));
    }

    #[test]
    fn too_many_primes_for_the_size_is_a_problem_of_a_valid_key() {
        // 61 * 53 * 59 = 190,747: three primes of an 18-bit key, which
        // OpenSSL's check calls an invalid multi-prime key and still uses.
        // d = 17^-1 mod 60 * 52 * 58 = 74,513.
        let (n, d): (&[u8], &[u8]) = (&[0x02, 0xe9, 0x1b], &[0x01, 0x23, 0x11]);
        let refused = RsaPrivateKey::from_components(n, &[17], d, &[&[61], &[53], &[59]], None);
        assert_eq!(
            refused.err(),
            Some(Error::InvalidPrivateKey(KeyProblem::InvalidMultiPrime))
        );
        // d mod 60, 52, and 58 are 53, 49, and 41; 53^-1 mod 61 = 38 and
        // (61 * 53)^-1 mod 59 = 54.
        let read = RsaPrivateKey::read_components(
            n,
            &[17],
            d,
            [&[61], &[53], &[53], &[49], &[38]],
            &[[&[59], &[41], &[54]]],
        );
        let read = read.unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(read.problem(), Some(KeyProblem::InvalidMultiPrime));
        assert_eq!(
            read.sign_raw(&[0x01, 0x00, 0x00], &mut rng())
                .map(|s| by_d(&read, &[0x01, 0x00, 0x00]) == s),
            Ok(true)
        );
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
