//! X9.42 parameter generation with a prime `q` and a seed that proves `p`
//! and `q` (FIPS 186-4 Appendix A.1.1.2 and A.2), as `openssl genpkey
//! -genparam -algorithm DHX` makes it, by either of OpenSSL's two methods:
//!
//! - **FIPS 186-4**: `U = Hash(seed) mod 2^(N-1)`, `q = 2^(N-1) + U + 1 - (U
//!   mod 2)`; then `p` from `W`, the hashes of `seed + offset + j`, with
//!   `offset` starting at 1 and moving on `n + 1` for each counter value,
//!   `n = ceil(L / outlen) - 1`. Only `(L, N)` of (1024, 160), (2048, 224),
//!   and (2048, 256) are generated, as OpenSSL 4.1.1 allows, and the hash
//!   must be at least `N` bits long.
//! - **FIPS 186-2**, OpenSSL's default: `q` is the top `N` bits of
//!   `Hash(seed) ^ Hash(seed + 1)` with its top and bottom bits set (FIPS
//!   186-2 Appendix 2.2 with the hash widened past SHA-1); then `p` as
//!   above, but with `offset` starting at 2 and moving on
//!   `(L - 1) / 160 + 1`, SHA-1's step, whatever the hash. `L` is at
//!   least 512 and rounded up to a multiple of 64, and `N` is 160, 224, or
//!   256.
//!
//! The hash defaults to SHA-1, SHA-224, or SHA-256 by `N`. A FIPS 186-4
//! seed is as long as the hash, a FIPS 186-2 one `N` bits. A given seed
//! shorter than `N` bits fails; FIPS 186-2 cuts a longer one to `N` bits.
//! When it yields no prime `q` or no `p` within the counter's bound, FIPS
//! 186-4 fails and FIPS 186-2 draws seeds of its own, as OpenSSL does. `g`
//! is `2^((p - 1) / q)` (A.2.1 with `h = 2`), or with an index under FIPS
//! 186-4 the verifiable canonical generator of A.2.3,
//! `Hash(seed || "ggen" || index || count)^((p - 1) / q)`.
//!
//! Every value is public, so everything here runs in variable time.
//! `docs/research/genpkey-params.md` holds the runs that fixed each rule.

use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_bignum::prime::is_probable_prime_vartime;
use oxi_ssl_bignum::{Modulus, Uint};
use oxi_ssl_hash::{Algorithm, Hasher};
use oxi_ssl_rand::Rng;
use subtle::{ConstantTimeEq, ConstantTimeLess};

use super::generate::{fermat, small_rem};
use super::params::minimal;
use super::{Error, MAX_MODULUS_BITS, MIN_MODULUS_BITS, Params};

/// Which of OpenSSL's methods generates the parameters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Fips186Method {
    /// FIPS 186-2's method widened to longer hashes, OpenSSL's default.
    #[default]
    Fips186_2,
    /// FIPS 186-4 Appendix A.1.1.2.
    Fips186_4,
}

/// What a generation asks for. [`Default`] is OpenSSL's: FIPS 186-2,
/// 2048 bits, a 224-bit `q`, the hash `N` calls for, a fresh seed, and
/// `g = 2^((p - 1) / q)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fips186Request<'a> {
    /// The method.
    pub method: Fips186Method,
    /// `L`, the length of `p` in bits.
    pub pbits: usize,
    /// `N`, the length of `q` in bits.
    pub qbits: usize,
    /// The hash, or `None` for the one `N` calls for.
    pub digest: Option<Algorithm>,
    /// The domain parameter seed to start from.
    pub seed: Option<&'a [u8]>,
    /// The index of A.2.3's verifiable generator, which only FIPS 186-4
    /// uses.
    pub gindex: Option<u8>,
}

impl Default for Fips186Request<'_> {
    fn default() -> Self {
        Self {
            method: Fips186Method::Fips186_2,
            pbits: 2048,
            qbits: 224,
            digest: None,
            seed: None,
            gindex: None,
        }
    }
}

/// Generated parameters and what proves them: the seed and the counter at
/// which `p` was found, X9.42's validationParms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fips186Params {
    /// The parameters, with `q`.
    pub params: Params,
    /// The domain parameter seed.
    pub seed: Vec<u8>,
    /// The counter (pgenCounter).
    pub counter: u32,
    /// The `h` of `g = h^((p - 1) / q)`, or `None` for A.2.3's verifiable
    /// generator.
    pub h: Option<u64>,
}

/// How many seeds a generation draws before it gives up, which a working
/// random generator never reaches.
const MAX_SEEDS: usize = 1 << 20;

impl Params {
    /// New X9.42 parameters by `request`.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedGeneration`] for sizes or a hash the method does
    /// not take, or a FIPS 186-4 seed that yields no parameters;
    /// [`Error::Rng`] when the generator fails.
    pub fn generate_fips186(
        request: &Fips186Request<'_>,
        rng: &mut impl Rng,
    ) -> Result<Fips186Params, Error> {
        let plan = Plan::new(request)?;
        if let Some(seed) = request.seed {
            // A seed shorter than N bits fails; FIPS 186-2 cuts a longer
            // one to N bits, and FIPS 186-4 takes it whole.
            if 8 * seed.len() < plan.n {
                return Err(Error::UnsupportedGeneration);
            }
            let seed = match request.method {
                Fips186Method::Fips186_4 => seed,
                Fips186Method::Fips186_2 => seed.get(..plan.seed_len).unwrap_or(seed),
            };
            if let Some(found) = plan.try_seed(seed, rng)? {
                return Ok(found);
            }
            if request.method == Fips186Method::Fips186_4 {
                return Err(Error::UnsupportedGeneration);
            }
        }
        let mut seed = vec![0u8; plan.seed_len];
        for _ in 0..MAX_SEEDS {
            rng.fill_bytes(&mut seed)?;
            if let Some(found) = plan.try_seed(&seed, rng)? {
                return Ok(found);
            }
        }
        Err(Error::UnsupportedGeneration)
    }
}

/// The odd primes below this bound rule out most candidates before the
/// full test: about five in six of them, for a remainder by each group of
/// [`small_prime_groups`].
const QUICK_BOUND: u32 = 1024;

/// The odd primes below [`QUICK_BOUND`], multiplied into groups whose
/// product fits 32 bits, each with its primes.
fn small_prime_groups() -> Vec<(u32, Vec<u32>)> {
    let mut groups: Vec<(u32, Vec<u32>)> = Vec::new();
    let mut product = 1u64;
    let mut members = Vec::new();
    for n in (3..QUICK_BOUND).step_by(2) {
        if (3..n)
            .step_by(2)
            .take_while(|d| d * d <= n)
            .any(|d| n.is_multiple_of(d))
        {
            continue;
        }
        if product * u64::from(n) > u64::from(u32::MAX) {
            groups.push((product as u32, core::mem::take(&mut members)));
            product = 1;
        }
        product *= u64::from(n);
        members.push(n);
    }
    groups.push((product as u32, members));
    groups
}

/// Whether one of the small primes divides `x`, which is above them all.
fn has_small_factor(x: &Uint, groups: &[(u32, Vec<u32>)]) -> bool {
    groups.iter().any(|(product, primes)| {
        let rem = small_rem(x, *product);
        primes.iter().any(|prime| rem.is_multiple_of(*prime))
    })
}

/// The settled sizes and hash of a generation.
struct Plan {
    method: Fips186Method,
    l: usize,
    n: usize,
    hash: Algorithm,
    /// The hash's output length in bits, `outlen`.
    outlen: usize,
    seed_len: usize,
    gindex: Option<u8>,
    small_primes: Vec<(u32, Vec<u32>)>,
}

impl Plan {
    fn new(request: &Fips186Request<'_>) -> Result<Self, Error> {
        let n = request.qbits;
        let l = match request.method {
            Fips186Method::Fips186_4 => request.pbits,
            // A length too long to round is longer than any the method takes.
            Fips186Method::Fips186_2 => request
                .pbits
                .checked_next_multiple_of(64)
                .ok_or(Error::UnsupportedGeneration)?,
        };
        let sizes_ok = match request.method {
            Fips186Method::Fips186_4 => matches!((l, n), (1024, 160) | (2048, 224) | (2048, 256)),
            // The length asked for is checked before it is rounded up.
            Fips186Method::Fips186_2 => {
                matches!(n, 160 | 224 | 256)
                    && request.pbits >= MIN_MODULUS_BITS
                    && l <= MAX_MODULUS_BITS
            }
        };
        if !sizes_ok || n >= l {
            return Err(Error::UnsupportedGeneration);
        }
        let hash = match request.digest {
            Some(hash) => hash,
            None => match n {
                160 => Algorithm::Sha1,
                224 => Algorithm::Sha224,
                _ => Algorithm::Sha256,
            },
        };
        if hash.is_xof() || hash == Algorithm::Md5 || hash == Algorithm::Md5Sha1 {
            return Err(Error::UnsupportedGeneration);
        }
        let outlen = 8 * hash.output_len();
        if outlen < n {
            return Err(Error::UnsupportedGeneration);
        }
        let seed_len = match request.method {
            Fips186Method::Fips186_4 => outlen / 8,
            Fips186Method::Fips186_2 => n / 8,
        };
        Ok(Self {
            method: request.method,
            l,
            n,
            hash,
            outlen,
            seed_len,
            gindex: request
                .gindex
                .filter(|_| request.method == Fips186Method::Fips186_4),
            small_primes: small_prime_groups(),
        })
    }

    fn hash(&self, parts: &[&[u8]]) -> Vec<u8> {
        let mut hasher = Hasher::new(self.hash);
        for part in parts {
            hasher.update(part);
        }
        let mut out = vec![0u8; self.outlen / 8];
        // The hash is fixed-length, which `Plan::new` checked.
        let _ = hasher.finalize_into(&mut out);
        out
    }

    /// The parameters `seed` yields, or `None` when its `q` is not prime
    /// or no `p` comes within the counter's bound.
    fn try_seed(&self, seed: &[u8], rng: &mut impl Rng) -> Result<Option<Fips186Params>, Error> {
        let q = Uint::from_be_bytes(&self.q_bytes(seed));
        if has_small_factor(&q, &self.small_primes) || !prime(&q, rng)? {
            return Ok(None);
        }
        let (start, step) = match self.method {
            Fips186Method::Fips186_4 => (1, self.blocks()),
            Fips186Method::Fips186_2 => (2, (self.l - 1) / 160 + 1),
        };
        let two_q = {
            let mut two_q = q.resize(q.nlimbs() + 1).unwrap_or_else(|_| q.clone());
            let copy = two_q.clone();
            two_q.add_assign(&copy);
            two_q
        };
        let mut offset = start;
        for counter in 0..4 * self.l {
            let p = self.p_candidate(seed, offset, &two_q);
            offset += step;
            if p.bits_vartime() < self.l
                || has_small_factor(&p, &self.small_primes)
                || !prime(&p, rng)?
            {
                continue;
            }
            let Some((g, h)) = self.generator(seed, &p, &q) else {
                return Ok(None);
            };
            let len = self.l.div_ceil(8);
            let params = Params::new(
                &p.to_be_bytes(len).map_err(|_| Error::InvalidModulus)?,
                &g.to_be_bytes(len).map_err(|_| Error::InvalidGenerator)?,
                Some(
                    &q.to_be_bytes(self.n / 8)
                        .map_err(|_| Error::InvalidSubgroupOrder)?,
                ),
            )?;
            return Ok(Some(Fips186Params {
                params,
                seed: seed.to_vec(),
                counter: u32::try_from(counter).unwrap_or(u32::MAX),
                h,
            }));
        }
        Ok(None)
    }

    /// `n + 1`, the hashes one `p` candidate takes.
    fn blocks(&self) -> usize {
        self.l.div_ceil(self.outlen)
    }

    /// `q` from the seed, by the method's rule, `N / 8` bytes big-endian.
    fn q_bytes(&self, seed: &[u8]) -> Vec<u8> {
        let len = self.n / 8;
        let mut q = match self.method {
            Fips186Method::Fips186_4 => {
                let u = self.hash(&[seed]);
                u.get(u.len() - len..).unwrap_or_default().to_vec()
            }
            Fips186Method::Fips186_2 => {
                let next = add_small(seed, 1);
                let (a, b) = (self.hash(&[seed]), self.hash(&[&next]));
                a.iter().zip(&b).take(len).map(|(x, y)| x ^ y).collect()
            }
        };
        if let Some(top) = q.first_mut() {
            *top |= 0x80;
        }
        if let Some(low) = q.last_mut() {
            *low |= 1;
        }
        q
    }

    /// `X - (X mod 2q - 1)` for `X = W + 2^(L-1)`, `W` built from the
    /// hashes of `seed + offset + j`.
    fn p_candidate(&self, seed: &[u8], offset: usize, two_q: &Uint) -> Uint {
        let blocks = self.blocks();
        let block_len = self.outlen / 8;
        // W + 2^(L-1), little-endian bytes: the hashes in order from the
        // lowest, the last cut to its low `L - 1 - n outlen` bits, which
        // end just below the top bit.
        let mut x = vec![0u8; self.l.div_ceil(8)];
        for j in 0..blocks {
            let v = self.hash(&[&add_small(seed, offset + j)]);
            let at = j * block_len;
            for (slot, byte) in x.iter_mut().skip(at).zip(v.iter().rev()) {
                *slot = *byte;
            }
        }
        let top = self.l - 1;
        for (index, byte) in x.iter_mut().enumerate() {
            let low_bit = 8 * index;
            if low_bit > top {
                *byte = 0;
            } else if low_bit + 8 > top {
                *byte &= (1u8 << (top - low_bit)) - 1;
                *byte |= 1 << (top - low_bit);
            }
        }
        x.reverse();
        let x = Uint::from_be_bytes(&x)
            .resize(two_q.nlimbs().max(self.l.div_ceil(64)) + 1)
            .unwrap_or_else(|_| Uint::from_be_bytes(&x));
        let mut c = x.rem(two_q);
        c.sub_assign(&Uint::one(1));
        let mut p = x;
        p.sub_assign(&c);
        minimal(&p)
    }

    /// `g` for `p` and `q`: A.2.3's verifiable generator with an index,
    /// else `h^e` for the first `h` from 2 that is not 1, `e = (p - 1) / q`,
    /// with that `h`. `None` when no count or `h` gives one.
    fn generator(&self, seed: &[u8], p: &Uint, q: &Uint) -> Option<(Uint, Option<u64>)> {
        let modulus = Modulus::new(p).ok()?;
        let e = exact_quotient(&minus_one(p), q);
        let one = modulus.one();
        match self.gindex {
            Some(index) => (1u16..=u16::MAX).find_map(|count| {
                let w = self.hash(&[seed, b"ggen", &[index], &count.to_be_bytes()]);
                let w = modulus.reduce(&Uint::from_be_bytes(&w).resize(p.nlimbs()).ok()?);
                let g = modulus.pow_vartime(&modulus.to_residue(&w), &e);
                let small = bool::from(g.ct_eq(&one)) || bool::from(g.ct_eq(&modulus.zero()));
                (!small).then(|| (modulus.to_uint(&g), None))
            }),
            None => (2u64..).take(1 << 16).find_map(|h| {
                let base = modulus.to_residue(&Uint::from_u64(h, p.nlimbs()));
                let g = modulus.pow_vartime(&base, &e);
                (!bool::from(g.ct_eq(&one))).then(|| (modulus.to_uint(&g), Some(h)))
            }),
        }
    }
}

/// Whether the public value `x`, odd and above the small primes, is a
/// probable prime: a Fermat test to base 2 first, which squares and doubles
/// but multiplies nothing and turns away nearly every composite the small
/// primes let through, then the full test.
fn prime(x: &Uint, rng: &mut impl Rng) -> Result<bool, Error> {
    let x = minimal(x);
    if !fermat(&x)? {
        return Ok(false);
    }
    is_probable_prime_vartime(&x, rng).map_err(|err| match err {
        oxi_ssl_bignum::Error::Rng(err) => Error::Rng(err),
        _ => Error::InvalidModulus,
    })
}

/// `x - 1`.
fn minus_one(x: &Uint) -> Uint {
    let mut out = x.clone();
    out.sub_assign(&Uint::one(1));
    out
}

/// `(seed + k) mod 2^seedlen`, big-endian at the seed's length.
fn add_small(seed: &[u8], k: usize) -> Vec<u8> {
    let mut out = seed.to_vec();
    let mut carry = k as u128;
    for byte in out.iter_mut().rev() {
        if carry == 0 {
            break;
        }
        let sum = u128::from(*byte) + (carry & 0xff);
        *byte = (sum & 0xff) as u8;
        carry = (carry >> 8) + (sum >> 8);
    }
    out
}

/// `a / b` for `b` dividing `a`, by binary long division on public values.
fn exact_quotient(a: &Uint, b: &Uint) -> Uint {
    let bits = a.bits_vartime();
    let width = b.nlimbs() + 1;
    let divisor = b.resize(width).unwrap_or_else(|_| b.clone());
    let mut remainder = Uint::zero(width);
    let mut quotient = vec![0u8; bits.div_ceil(8)];
    for index in (0..bits).rev() {
        let copy = remainder.clone();
        remainder.add_assign(&copy);
        if bool::from(a.bit(index)) {
            remainder.add_assign(&Uint::one(1));
        }
        if !bool::from(remainder.ct_lt(&divisor)) {
            remainder.sub_assign(&divisor);
            let at = quotient.len() - 1 - index / 8;
            if let Some(byte) = quotient.get_mut(at) {
                *byte |= 1 << (index % 8);
            }
        }
    }
    Uint::from_be_bytes(&quotient)
}

#[cfg(test)]
mod tests {
    use oxi_ssl_bignum::Uint;
    use oxi_ssl_hash::Algorithm;

    use super::{Fips186Method, Fips186Request, add_small, exact_quotient};
    use crate::dh::{Error, Params};

    struct TestRng(u64);

    impl oxi_ssl_rand::Rng for TestRng {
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

    fn hex(text: &str) -> alloc::vec::Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn the_quick_test_finds_each_small_prime() {
        let groups = super::small_prime_groups();
        let primes: alloc::vec::Vec<u32> = groups.iter().flat_map(|(_, p)| p.clone()).collect();
        assert_eq!(primes.first(), Some(&3));
        assert_eq!(primes.last(), Some(&1021));
        assert_eq!(primes.len(), 171);
        for (product, members) in &groups {
            assert_eq!(
                members.iter().map(|&p| u64::from(p)).product::<u64>(),
                u64::from(*product)
            );
        }
        // 2^127 - 1 is prime; 1021 times it is not.
        let mersenne = Uint::from_be_bytes(&[
            0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff,
        ]);
        assert!(!super::has_small_factor(&mersenne, &groups));
        assert!(super::has_small_factor(
            &mersenne.mul(&Uint::from_u64(1021, 1)),
            &groups
        ));
    }

    #[test]
    fn the_seed_wraps_at_its_length() {
        assert_eq!(add_small(&[0x00, 0xff], 1), [0x01, 0x00]);
        assert_eq!(add_small(&[0xff, 0xff], 2), [0x00, 0x01]);
        assert_eq!(add_small(&[0x12, 0x34], 0x0100), [0x13, 0x34]);
    }

    #[test]
    fn long_division_is_exact() {
        let b = Uint::from_be_bytes(&hex("fffffffb"));
        let a = b.mul(&Uint::from_be_bytes(&hex("0123456789abcdef0123")));
        assert_eq!(
            exact_quotient(&a, &b).to_be_bytes(10).expect("fits"),
            hex("0123456789abcdef0123")
        );
    }

    /// OpenSSL 4.1.1's FIPS 186-4 parameters from the seed it drew,
    /// regenerated from that seed alone: `genpkey -genparam -algorithm DHX
    /// -pkeyopt type:fips186_4 -pkeyopt pbits:1024 -pkeyopt qbits:160`,
    /// whose seed and counter `pkeyparam -text` shows.
    #[test]
    fn a_fips186_4_seed_gives_the_oracles_parameters() {
        let seed = hex("d64970bdc9a5d58e88db53455afb0fcf3c233148");
        let request = Fips186Request {
            method: Fips186Method::Fips186_4,
            pbits: 1024,
            qbits: 160,
            seed: Some(&seed),
            ..Fips186Request::default()
        };
        let found = Params::generate_fips186(&request, &mut TestRng(7)).expect("found");
        assert_eq!(found.counter, 45);
        assert_eq!(found.h, Some(2));
        assert_eq!(found.seed, seed);
        assert_eq!(found.params.bits(), 1024);
        assert_eq!(found.params.q().map(|q| q.len()), Some(20));
        assert_eq!(found.params.check(&mut TestRng(9)), Ok(()));
    }

    /// And the FIPS 186-2 method's, from `-pkeyopt pbits:1024` with the
    /// default 224-bit `q` and SHA-224, counter 152.
    #[test]
    fn a_fips186_2_seed_gives_the_oracles_parameters() {
        let seed = hex("add19cffd8b99d9d35af2e1f057867965df7a1ca58acb2c1012de23b");
        let request = Fips186Request {
            pbits: 1024,
            seed: Some(&seed),
            ..Fips186Request::default()
        };
        let found = Params::generate_fips186(&request, &mut TestRng(7)).expect("found");
        assert_eq!(found.counter, 152);
        assert_eq!(
            found.params.q(),
            Some(hex(
                "8c8da06cda61c700993a81c259ad91e8a4ad5afcc76b99bfe8ee9ec9"
            ))
        );
        assert_eq!(found.params.g().len(), 128);
    }

    /// With a hash longer than `q`, FIPS 186-4 takes `q` from the hash's
    /// low bits: OpenSSL 4.1.1's 1024/160 parameters under SHA-256, from
    /// the seed it drew, counter 148.
    #[test]
    fn a_fips186_4_seed_with_a_longer_hash_gives_the_oracles_q() {
        let seed = hex("ad8b4d47daec5b2ed9e0bc8887c6926f3015fda7f456d694f3e7d39efa3f75d7");
        let request = Fips186Request {
            method: Fips186Method::Fips186_4,
            pbits: 1024,
            qbits: 160,
            digest: Some(Algorithm::Sha256),
            seed: Some(&seed),
            ..Fips186Request::default()
        };
        let found = Params::generate_fips186(&request, &mut TestRng(3)).expect("found");
        assert_eq!(found.counter, 148);
        assert_eq!(
            found.params.q(),
            Some(hex("a315aadb98c3234bcaa27e122dd10e62ee6e2aed"))
        );
    }

    /// The counter runs to 4L: 4.1.1 finds `p` from this seed at counter
    /// 2,278 of 4,096 for (1024, 160), past the half (found by trying
    /// seeds `SHA-1("oxi-ssl seed N")`, N = 17,897).
    #[test]
    fn a_counter_past_2l_finds_the_oracles_parameters() {
        let seed = hex("138ebbb4813149f026708903ad3b5055bbecf03c");
        let request = Fips186Request {
            method: Fips186Method::Fips186_4,
            pbits: 1024,
            qbits: 160,
            seed: Some(&seed),
            ..Fips186Request::default()
        };
        let found = Params::generate_fips186(&request, &mut TestRng(5)).expect("found");
        assert_eq!(found.counter, 2278);
        assert_eq!(
            found.params.q(),
            Some(hex("95d241df9461b3f1748b13887b234f38c5e60fc5"))
        );
    }

    #[test]
    fn sizes_and_hashes_outside_the_methods_are_refused() {
        let refused =
            |request: Fips186Request<'_>| Params::generate_fips186(&request, &mut TestRng(1)).err();
        let fips186_4 = Fips186Request {
            method: Fips186Method::Fips186_4,
            ..Fips186Request::default()
        };
        assert_eq!(
            refused(Fips186Request {
                pbits: 3072,
                qbits: 256,
                ..fips186_4
            }),
            Some(Error::UnsupportedGeneration)
        );
        assert_eq!(
            refused(Fips186Request {
                qbits: 256,
                digest: Some(Algorithm::Sha1),
                ..fips186_4
            }),
            Some(Error::UnsupportedGeneration)
        );
        assert_eq!(
            refused(Fips186Request {
                qbits: 192,
                ..Fips186Request::default()
            }),
            Some(Error::UnsupportedGeneration)
        );
        assert_eq!(
            refused(Fips186Request {
                pbits: 511,
                qbits: 160,
                ..Fips186Request::default()
            }),
            Some(Error::UnsupportedGeneration)
        );
        // FIPS 186-2 rounds the length up to a multiple of 64; one too long
        // to round is refused, not wrapped (the test profile checks for
        // overflow).
        for pbits in [usize::MAX, usize::MAX - 62] {
            assert_eq!(
                refused(Fips186Request {
                    pbits,
                    ..Fips186Request::default()
                }),
                Some(Error::UnsupportedGeneration)
            );
        }
        // A FIPS 186-4 seed whose q is not prime fails; FIPS 186-2 then
        // draws its own.
        let seed = [0x11u8; 28];
        assert_eq!(
            refused(Fips186Request {
                seed: Some(&seed),
                ..fips186_4
            }),
            Some(Error::UnsupportedGeneration)
        );
    }
}
