//! Domain parameters `(p, g, q)`, their checks, and the private-key lengths
//! they call for.

use alloc::vec::Vec;

use oxi_ssl_bignum::{Modulus, Uint};
use subtle::{ConstantTimeEq, ConstantTimeLess};

use super::{Error, Group, MAX_MODULUS_BITS, MIN_MODULUS_BITS};

/// The shortest private key [`super::PrivateKey::generate_with_private_bits`]
/// makes for parameters without `q`: `2 s` for the smallest security
/// strength OpenSSL gives a named group, `dh_1024_160`'s 80 bits.
const MIN_UNNAMED_PRIVATE_BITS: usize = 160;

/// Finite-field Diffie-Hellman domain parameters: a prime `p`, a generator
/// `g`, and, when known, the order `q` of the subgroup `g` generates.
///
/// `q` is known for every named group, given or not, and for parameters
/// that carry it, as X9.42's do (RFC 3279, section 2.3.3). PKCS #3
/// parameters leave it out; a public key on such parameters can be checked
/// only for its range.
///
/// Two values are equal when their `p`, `g`, and `q` are.
#[derive(Clone)]
pub struct Params {
    p: Modulus,
    g: Uint,
    q: Option<Uint>,
    group: Option<Group>,
    bits: usize,
}

/// How a private key is drawn for a set of parameters.
pub(super) enum Draw {
    /// SP 800-56A Rev. 3, section 5.6.1.1.4: `bits` random bits `c`,
    /// accepted when `c <= limit`, the key `c + 1`; `limit` is
    /// `min(2^bits, q) - 2`.
    Below { bits: usize, limit: Uint },
    /// OpenSSL's rule for parameters without `q`: exactly `bits` bits, the
    /// top one set.
    TopBit { bits: usize },
}

impl Params {
    /// Parameters from big-endian `p`, `g`, and optionally `q`, each with
    /// any number of leading zero bytes.
    ///
    /// When `(p, g)` are a named group's, and `q`, if given, is too, the
    /// parameters are that group ([`Params::group`]), as OpenSSL detects a
    /// group in a key file.
    ///
    /// The checks are those that cost no primality test, which
    /// [`Params::check`] adds: `p` odd with [`MIN_MODULUS_BITS`] to
    /// [`MAX_MODULUS_BITS`] bits, `1 < g < p - 1`, and for a given `q`
    /// that is not a named group's: `q` odd, `1 < q < p`, `q` dividing
    /// `p - 1`, and `g^q = 1 mod p`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidModulus`], [`Error::ModulusTooSmall`],
    /// [`Error::ModulusTooLarge`], [`Error::InvalidGenerator`], and
    /// [`Error::InvalidSubgroupOrder`], as above.
    pub fn new(p: &[u8], g: &[u8], q: Option<&[u8]>) -> Result<Self, Error> {
        let p = minimal(&Uint::from_be_bytes(p));
        let bits = p.bits_vartime();
        if bits > MAX_MODULUS_BITS {
            return Err(Error::ModulusTooLarge);
        }
        if bits < MIN_MODULUS_BITS {
            return Err(Error::ModulusTooSmall);
        }
        let g = minimal(&Uint::from_be_bytes(g));
        let q = q.map(|q| minimal(&Uint::from_be_bytes(q)));
        if let Some(group) = Group::ALL
            .into_iter()
            .find(|group| is_group(*group, &p, &g, q.as_ref()))
        {
            return Ok(Self::named(group));
        }
        let modulus = Modulus::new(&p).map_err(|_| Error::InvalidModulus)?;
        let g = g.resize(p.nlimbs()).map_err(|_| Error::InvalidGenerator)?;
        let mut p_minus_1 = p.clone();
        p_minus_1.sub_assign(&Uint::one(1));
        if !bool::from(Uint::one(1).ct_lt(&g) & g.ct_lt(&p_minus_1)) {
            return Err(Error::InvalidGenerator);
        }
        if let Some(q) = &q {
            let one = Uint::one(1);
            let in_range = bool::from(one.ct_lt(q) & q.ct_lt(&p) & q.is_odd());
            if !in_range || !bool::from(p_minus_1.rem(q).is_zero()) {
                return Err(Error::InvalidSubgroupOrder);
            }
            let power = modulus.pow_vartime(&modulus.to_residue(&g), q);
            if !bool::from(power.ct_eq(&modulus.one())) {
                return Err(Error::InvalidGenerator);
            }
        }
        Ok(Self {
            p: modulus,
            g,
            q,
            group: None,
            bits,
        })
    }

    /// A named group's parameters, from its constants.
    pub(super) fn named(group: Group) -> Self {
        let p = Uint::from_be_bytes(group.p());
        let bits = p.bits_vartime();
        let q = match group.explicit_q() {
            Some(q) => Uint::from_be_bytes(q),
            None => {
                let mut q = minimal(&p);
                q.sub_assign(&Uint::one(1));
                halve(&q)
            }
        };
        let g = Uint::from_be_bytes(group.g())
            .resize(p.nlimbs())
            .unwrap_or_else(|_| Uint::from_u64(2, p.nlimbs()));
        Self {
            p: Modulus::new(&p).expect("a named group's p is an odd prime"),
            g,
            q: Some(q),
            group: Some(group),
            bits,
        }
    }

    /// The named group these parameters are, if any.
    pub fn group(&self) -> Option<Group> {
        self.group
    }

    /// The length of `p` in bits.
    pub fn bits(&self) -> usize {
        self.bits
    }

    /// The length of `p` in bytes, which is the length of a padded shared
    /// secret.
    pub fn size(&self) -> usize {
        self.bits.div_ceil(8)
    }

    /// `p`, big-endian at [`size`](Self::size) bytes.
    pub fn p(&self) -> Vec<u8> {
        to_bytes(self.p.modulus(), self.size())
    }

    /// `g`, big-endian with no leading zeros.
    pub fn g(&self) -> Vec<u8> {
        to_bytes(&self.g, self.g.bits_vartime().div_ceil(8))
    }

    /// `q`, big-endian with no leading zeros, when known.
    pub fn q(&self) -> Option<Vec<u8>> {
        self.q
            .as_ref()
            .map(|q| to_bytes(q, q.bits_vartime().div_ceil(8)))
    }

    /// Tests `p` and `q` for primality, and for parameters without `q` that
    /// `p` is a safe prime, the checks `openssl pkeyparam -check` adds to
    /// those [`Params::new`] makes. A named group passes without a test.
    ///
    /// Every value here is public, so the test is variable time
    /// ([`oxi_ssl_bignum::prime::is_probable_prime_vartime`]): trial division
    /// by the odd primes below 4096, then up to 64 rounds of Miller-Rabin
    /// with random bases, stopping at the first that shows a value
    /// composite. A composite `p` or `q` passes with probability at most
    /// 2^-128 each, whoever chose it; a prime runs all 64 rounds, which for
    /// a 10000-bit `p` takes tens of seconds.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidModulus`] when `p` is not prime, or not a safe prime
    /// for parameters without `q`; [`Error::InvalidSubgroupOrder`] when `q`
    /// is not prime; [`Error::Rng`] when the generator fails.
    pub fn check(&self, rng: &mut impl oxi_ssl_rand::Rng) -> Result<(), Error> {
        if self.group.is_some() {
            return Ok(());
        }
        let mut prime = |value: &Uint| {
            oxi_ssl_bignum::prime::is_probable_prime_vartime(value, &mut *rng).map_err(|err| {
                match err {
                    oxi_ssl_bignum::Error::Rng(err) => Error::Rng(err),
                    _ => Error::InvalidModulus,
                }
            })
        };
        if !prime(self.p.modulus())? {
            return Err(Error::InvalidModulus);
        }
        let q = match &self.q {
            Some(q) => q.clone(),
            None => halve(&minus_one(self.p.modulus())),
        };
        if !prime(&q)? {
            return Err(match self.q {
                Some(_) => Error::InvalidSubgroupOrder,
                None => Error::InvalidModulus,
            });
        }
        Ok(())
    }

    pub(super) fn modulus(&self) -> &Modulus {
        &self.p
    }

    pub(super) fn generator(&self) -> &Uint {
        &self.g
    }

    pub(super) fn order(&self) -> Option<&Uint> {
        self.q.as_ref()
    }

    /// Whether these are a named safe-prime group's parameters, whose `p`
    /// is a known prime `2 q + 1`, so that the Jacobi symbol decides
    /// membership of the subgroup of order `q` (Euler's criterion). Other
    /// parameters of that shape are not taken on trust: [`Params::new`]
    /// never tests `p` for primality, and for a composite `p` the symbol
    /// can be 1 off the subgroup.
    pub(super) fn is_safe_prime_group(&self) -> bool {
        self.group.is_some_and(Group::is_safe_prime)
    }

    /// How a private key of `private_bits` bits, or of OpenSSL's default
    /// length when `None`, is drawn for these parameters.
    ///
    /// - A named group takes a length from `2 s`, for its security strength
    ///   `s`, to the length of `q`, and draws below `min(2^bits, q)`.
    /// - Parameters with an explicit `q` draw below `q`, whatever the length
    ///   asked for, as OpenSSL does.
    /// - Parameters without `q` give the key exactly `bits` bits, the length
    ///   of `p` less 2 by default and at most, as OpenSSL does; a length
    ///   below 160 bits is refused, which OpenSSL allows down to 1.
    pub(super) fn draw(&self, private_bits: Option<usize>) -> Result<Draw, Error> {
        match (self.group, &self.q) {
            (Some(group), Some(q)) => {
                let bits = private_bits.unwrap_or(group.default_private_bits());
                if bits < 2 * group.security_bits() || bits > q.bits_vartime() {
                    return Err(Error::InvalidPrivateLength);
                }
                Ok(Draw::Below {
                    bits,
                    limit: below_limit(bits, q),
                })
            }
            (None, Some(q)) => Ok(Draw::Below {
                bits: q.bits_vartime(),
                limit: below_limit(q.bits_vartime(), q),
            }),
            (_, None) => {
                let most = self.bits - 2;
                let bits = private_bits.map_or(most, |bits| bits.min(most));
                if bits < MIN_UNNAMED_PRIVATE_BITS {
                    return Err(Error::InvalidPrivateLength);
                }
                Ok(Draw::TopBit { bits })
            }
        }
    }
}

impl PartialEq for Params {
    fn eq(&self, other: &Self) -> bool {
        self.p.modulus() == other.p.modulus() && self.g == other.g && self.q == other.q
    }
}

impl Eq for Params {}

impl core::fmt::Debug for Params {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Params")
            .field("bits", &self.bits)
            .field("group", &self.group)
            .field("q", &self.q.as_ref().map(Uint::bits_vartime))
            .finish()
    }
}

/// Whether `(p, g, q)` are `group`'s, with `q` optional.
fn is_group(group: Group, p: &Uint, g: &Uint, q: Option<&Uint>) -> bool {
    let named = |value: &Uint, bytes: &[u8]| *value == minimal(&Uint::from_be_bytes(bytes));
    if !named(p, group.p()) || !named(g, group.g()) {
        return false;
    }
    match (q, group.explicit_q()) {
        (None, _) => true,
        (Some(q), Some(known)) => named(q, known),
        (Some(q), None) => *q == halve(&minus_one(p)),
    }
}

/// `min(2^bits, q) - 2`: the largest candidate SP 800-56A's draw keeps.
fn below_limit(bits: usize, q: &Uint) -> Uint {
    let mut limit = if bits >= q.bits_vartime() {
        q.clone()
    } else {
        // 2^bits as big-endian bytes, below q and so within its width.
        let mut bytes = alloc::vec![0u8; bits / 8 + 1];
        if let Some(top) = bytes.first_mut() {
            *top = 1 << (bits % 8);
        }
        Uint::from_be_bytes_with_limbs(&bytes, q.nlimbs()).unwrap_or_else(|_| q.clone())
    };
    limit.sub_assign(&Uint::from_u64(2, 1));
    limit
}

/// `x` in its fewest limbs.
pub(super) fn minimal(x: &Uint) -> Uint {
    x.resize(x.bits_vartime().div_ceil(64))
        .unwrap_or_else(|_| x.clone())
}

/// `x - 1`.
pub(super) fn minus_one(x: &Uint) -> Uint {
    let mut out = x.clone();
    out.sub_assign(&Uint::one(1));
    out
}

/// `x / 2` for even `x`, in its fewest limbs.
pub(super) fn halve(x: &Uint) -> Uint {
    let bytes = to_bytes(x, 8 * x.nlimbs());
    let mut shifted = alloc::vec![0u8; bytes.len()];
    let mut carry = 0u8;
    for (out, byte) in shifted.iter_mut().zip(&bytes) {
        *out = (byte >> 1) | carry;
        carry = byte << 7;
    }
    minimal(&Uint::from_be_bytes(&shifted))
}

/// A public value, big-endian at `len` bytes.
fn to_bytes(x: &Uint, len: usize) -> Vec<u8> {
    x.to_be_bytes(len).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use oxi_ssl_bignum::{Modulus, Uint};
    use subtle::ConstantTimeEq;

    use super::super::{Error, Group};
    use super::Params;

    /// An odd value of exactly `bits` bits, as big-endian bytes.
    fn odd(bits: usize) -> alloc::vec::Vec<u8> {
        let mut bytes = vec![0x5au8; bits.div_ceil(8)];
        bytes[0] = 1 << ((bits - 1) % 8);
        let last = bytes.len() - 1;
        bytes[last] |= 1;
        bytes
    }

    #[test]
    fn the_modulus_is_bounded_as_openssl_bounds_it() {
        let check = |bits| Params::new(&odd(bits), &[2], None).err();
        assert_eq!(check(511), Some(Error::ModulusTooSmall));
        assert_eq!(check(512), None);
        assert_eq!(check(10_000), None);
        assert_eq!(check(10_001), Some(Error::ModulusTooLarge));
        let mut even = odd(1024);
        let last = even.len() - 1;
        even[last] &= 0xfe;
        assert_eq!(
            Params::new(&even, &[2], None).err(),
            Some(Error::InvalidModulus)
        );
    }

    #[test]
    fn the_generator_is_in_range() {
        let p = odd(1024);
        let p_minus_1 = {
            let mut bytes = p.clone();
            let last = bytes.len() - 1;
            bytes[last] -= 1;
            bytes
        };
        for g in [&[0u8][..], &[1], &p_minus_1, &p] {
            assert_eq!(
                Params::new(&p, g, None).err(),
                Some(Error::InvalidGenerator)
            );
        }
        assert!(Params::new(&p, &[2], None).is_ok());
    }

    /// Every named group's p passes Fermat's test to base 2 and its g has
    /// order q, so that a changed constant shows.
    #[test]
    fn named_groups_are_primes_with_a_generator_of_order_q() {
        for group in Group::ALL {
            let params = group.params();
            let p = params.modulus();
            let mut p_minus_1 = p.modulus().clone();
            p_minus_1.sub_assign(&Uint::one(1));
            let two = p.to_residue(&Uint::from_u64(2, 1));
            let fermat = p.pow_vartime(&two, &p_minus_1);
            assert!(bool::from(fermat.ct_eq(&p.one())), "{group}: p");
            let q = Uint::from_be_bytes(&params.q().unwrap_or_default());
            let order = p.pow_vartime(&p.to_residue(params.generator()), &q);
            assert!(bool::from(order.ct_eq(&p.one())), "{group}: g^q");
            assert!(q.bits_vartime() >= 2 * group.security_bits(), "{group}: q");
            if group.is_safe_prime() {
                let q_modulus = Modulus::new(&q).expect("odd");
                let two = q_modulus.to_residue(&Uint::from_u64(2, 1));
                let mut q_minus_1 = q.clone();
                q_minus_1.sub_assign(&Uint::one(1));
                let fermat = q_modulus.pow_vartime(&two, &q_minus_1);
                assert!(bool::from(fermat.ct_eq(&q_modulus.one())), "{group}: q");
            }
        }
    }

    #[test]
    fn a_named_group_is_found_from_its_values() {
        for group in Group::ALL {
            let named = group.params();
            let q = named.q().unwrap_or_default();
            let found = Params::new(&named.p(), &named.g(), Some(&q)).expect("valid");
            assert_eq!(found.group(), Some(group));
            let without_q = Params::new(&named.p(), &named.g(), None).expect("valid");
            assert_eq!(without_q.group(), Some(group));
            assert_eq!(without_q, named);
        }
    }
}
