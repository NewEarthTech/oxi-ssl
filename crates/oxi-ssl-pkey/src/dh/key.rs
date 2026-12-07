//! Public and private keys, key generation, and key agreement.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_bignum::{Modulus, Residue, Uint};
use oxi_ssl_rand::Rng;
use subtle::{
    Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater, ConstantTimeLess,
};
use zeroize::Zeroizing;

use super::params::{Draw, Params};
use super::{Error, PublicKeyProblem, wiping_stack};

/// Draws before [`Error::RandomnessRejected`]. A candidate is refused with
/// probability at most 1/2 (a draw of `q`'s length below `q`), and for the
/// named groups' default lengths below 2^-200.
const ATTEMPTS: usize = 64;

/// A Diffie-Hellman public key `y`, checked against its parameters.
///
/// Every key is fully validated when it is made (SP 800-56A Rev. 3,
/// section 5.6.2.3.1): `2 <= y <= p - 2`, and `y^q = 1 mod p` when `q` is
/// known. In a named safe-prime group, whose `p = 2 q + 1` is a known
/// prime, the subgroup test is the Jacobi symbol `(y / p) = 1`, which
/// Euler's criterion makes the same test; other parameters of that shape
/// take `y^q`, since their `p` is never tested for primality.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    params: Params,
    /// `y`, at the width of `p`.
    y: Uint,
}

impl PublicKey {
    /// The key `y`, big-endian with any number of leading zero bytes, on
    /// `params`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPublicKey`] with [`PublicKeyProblem::TooSmall`] for
    /// `y <= 1`, [`PublicKeyProblem::TooLarge`] for `y >= p - 1`, and
    /// [`PublicKeyProblem::NotInSubgroup`] when `q` is known and `y^q` is
    /// not 1.
    pub fn new(params: &Params, y: &[u8]) -> Result<Self, Error> {
        Self::validated(params, &Uint::from_be_bytes(y), true)
    }

    /// The key `y` after the range check, and the subgroup check when
    /// `subgroup` is set and `q` is known. Every value here is public.
    fn validated(params: &Params, y: &Uint, subgroup: bool) -> Result<Self, Error> {
        let p = params.modulus();
        let mut p_minus_1 = p.modulus().clone();
        p_minus_1.sub_assign(&Uint::one(1));
        if bool::from(y.ct_lt(&Uint::from_u64(2, 1))) {
            return Err(Error::InvalidPublicKey(PublicKeyProblem::TooSmall));
        }
        if !bool::from(y.ct_lt(&p_minus_1)) {
            return Err(Error::InvalidPublicKey(PublicKeyProblem::TooLarge));
        }
        let y = y
            .resize(p.nlimbs())
            .map_err(|_| Error::InvalidPublicKey(PublicKeyProblem::TooLarge))?;
        if let (true, Some(q)) = (subgroup, params.order()) {
            let member = if params.is_safe_prime_group() {
                y.jacobi_vartime(p.modulus()) == Some(1)
            } else {
                bool::from(p.pow_vartime(&p.to_residue(&y), q).ct_eq(&p.one()))
            };
            if !member {
                return Err(Error::InvalidPublicKey(PublicKeyProblem::NotInSubgroup));
            }
        }
        Ok(Self {
            params: params.clone(),
            y,
        })
    }

    /// The parameters the key belongs to.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// `y`, big-endian at the length of `p`, as TLS 1.3 sends it (RFC 8446,
    /// section 4.2.8.1).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.y.to_be_bytes(self.params.size()).unwrap_or_default()
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({:?}, ", self.params)?;
        for byte in self.to_bytes() {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// A Diffie-Hellman private key `x` with its public key `g^x mod p`.
///
/// `x` lives on the heap, at a width fixed by how the key was made (the
/// length drawn, or the length of the bytes it was read from), and is
/// wiped on drop; every operation with it runs in time that depends on
/// that width and on `p`'s, and wipes the stack it used.
pub struct PrivateKey {
    x: Uint,
    /// A public bound on `x`: it is below `2^bits`. The length it was drawn
    /// with, or for a key read from bytes the shorter of their length in
    /// bits and the length of the bound it was checked below. Exponentiation
    /// reads these bits of `x` only.
    bits: usize,
    public: PublicKey,
}

impl PrivateKey {
    /// Generates a key of OpenSSL's default length for `params`
    /// ([`PrivateKey::generate_with_private_bits`] describes the draw).
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKey::generate_with_private_bits`].
    pub fn generate(params: &Params, rng: &mut impl Rng) -> Result<Self, Error> {
        Self::generate_dyn(params, None, rng)
    }

    /// Generates a key whose private value has at most `private_bits`
    /// bits, OpenSSL's `priv_len`.
    ///
    /// - For a named group, `x` is drawn by SP 800-56A Rev. 3, section
    ///   5.6.1.1.4, from `[1, min(2^N, q) - 1]` with `N = private_bits`,
    ///   which must lie from `2 s` for the group's security strength `s` to
    ///   the length of `q`. [`PrivateKey::generate`] takes OpenSSL's default
    ///   [`Group::default_private_bits`](super::Group::default_private_bits).
    /// - For parameters with an explicit `q`, `x` is drawn from
    ///   `[1, q - 1]`; `private_bits` is ignored, as OpenSSL ignores it.
    /// - For parameters without `q`, `x` has exactly `N` bits, the top one
    ///   set, with `N` the length of `p` less 2 at most and by default, as
    ///   OpenSSL makes it; `N` below 160 is refused.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPrivateLength`] for a length out of range,
    /// [`Error::RandomnessRejected`] when the generator gives no candidate
    /// in range, and [`Error::Rng`] when it fails.
    pub fn generate_with_private_bits(
        params: &Params,
        private_bits: usize,
        rng: &mut impl Rng,
    ) -> Result<Self, Error> {
        Self::generate_dyn(params, Some(private_bits), rng)
    }

    /// Key generation through a `dyn` generator, so that the library holds
    /// one copy whatever generator the caller uses, which the constant-time
    /// scan and the stack bound read.
    fn generate_dyn(
        params: &Params,
        private_bits: Option<usize>,
        rng: &mut dyn Rng,
    ) -> Result<Self, Error> {
        let draw = params.draw(private_bits)?;
        let bits = draw.bits();
        let mut x = Uint::zero(bits.div_ceil(64));
        let mut candidate = Zeroizing::new(vec![0u8; bits.div_ceil(8)]);
        // The closure holds the buffer itself, its length included, rather
        // than a pointer to the vector, so the constant-time scan
        // (scripts/ct-scans/dh.scan) reads the length where the closure
        // keeps it and not behind a pointer, which it takes for the heap.
        let (key, buffer, draw) = (&mut x, &mut candidate[..], &draw);
        wiping_stack(move || {
            for _ in 0..ATTEMPTS {
                crate::reveal::draw_secret(rng, buffer)?;
                if assign_candidate(key, buffer, draw) {
                    return Ok(());
                }
            }
            Err(Error::RandomnessRejected)
        })?;
        Self::with_x(params, x, bits)
    }

    /// The key `x`, big-endian with any number of leading zero bytes, on
    /// `params`. The time depends on the length of `x` as given and on
    /// `p`'s, not on its value.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPrivateKey`] unless `1 <= x <= q - 1`, or
    /// `1 <= x <= p - 2` when `q` is not known (SP 800-56A Rev. 3,
    /// section 5.6.2.1.2). OpenSSL loads such a key and refuses it only in
    /// `openssl pkey -check`.
    pub fn from_bytes(params: &Params, x: &[u8]) -> Result<Self, Error> {
        let below = match params.order() {
            Some(q) => q.clone(),
            None => {
                let mut below = params.modulus().modulus().clone();
                below.sub_assign(&Uint::one(1));
                below
            }
        };
        let mut key = Uint::zero(x.len().div_ceil(8));
        if !wiping_stack(|| parse_private(&mut key, x, &below)) {
            return Err(Error::InvalidPrivateKey);
        }
        let bits = (8 * x.len()).min(below.bits_vartime());
        Self::with_x(params, key, bits)
    }

    /// The key with private value `x`, already in range and below
    /// `2^bits`, and `y = g^x`.
    fn with_x(params: &Params, x: Uint, bits: usize) -> Result<Self, Error> {
        let y = wiping_stack(|| public_value(params.modulus(), params.generator(), &x, bits));
        // y is in the subgroup g generates. It is out of range only for
        // parameters without q whose g has a small order dividing x.
        let public =
            PublicKey::validated(params, &y, false).map_err(|_| Error::InvalidPrivateKey)?;
        Ok(Self { x, bits, public })
    }

    /// The parameters the key belongs to.
    pub fn params(&self) -> &Params {
        &self.public.params
    }

    /// The public key `g^x mod p`.
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// `x`, big-endian at the length of `p`.
    pub fn to_bytes(&self) -> SecretBytes {
        let mut out = Zeroizing::new(vec![0u8; self.params().size()]);
        wiping_stack(|| write_be(&self.x, &mut out));
        SecretBytes(out)
    }

    /// The shared secret with `peer` (SP 800-56A Rev. 3, section 5.7.1.1,
    /// FFC DH): `Z = y^x mod p`, big-endian at the length of `p`, as
    /// SP 800-56A's FE2OS and OpenSSL's `pad:1` write it.
    ///
    /// # Errors
    ///
    /// [`Error::ParameterMismatch`] when `peer` is on other parameters, and
    /// [`Error::InvalidSharedSecret`] when `Z <= 1` or `Z = p - 1`
    /// (SP 800-56A Rev. 3, section 5.7.1.1, step 2; OpenSSL's "invalid
    /// secret"), which a validated key on parameters with `q` cannot give:
    /// only parameters without `q` let a peer's key of small order through.
    pub fn diffie_hellman(&self, peer: &PublicKey) -> Result<SharedSecret, Error> {
        self.agree(peer, true)
    }

    /// [`PrivateKey::diffie_hellman`] with the leading zero bytes of `Z`
    /// removed, as OpenSSL derives by default (`pad:0`) and as TLS 1.2's
    /// premaster secret is (RFC 5246, section 8.1.2). The length of the
    /// result tells the number of leading zeros, which the Raccoon attack
    /// (Merget and others, 2020) turns against TLS 1.2; use the padded form
    /// wherever the protocol allows it.
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKey::diffie_hellman`].
    pub fn diffie_hellman_unpadded(&self, peer: &PublicKey) -> Result<SharedSecret, Error> {
        self.agree(peer, false)
    }

    fn agree(&self, peer: &PublicKey, padded: bool) -> Result<SharedSecret, Error> {
        if peer.params != self.public.params {
            return Err(Error::ParameterMismatch);
        }
        let p = self.params().modulus();
        let y = p.to_residue(&peer.y);
        let mut out = Zeroizing::new(vec![0u8; self.params().size()]);
        let ok = wiping_stack(|| {
            let ok = shared_secret(p, &self.x, self.bits, &y, &mut out);
            if !padded {
                let len = strip_leading_zeros(&mut out);
                out.truncate(len);
            }
            ok
        });
        if !ok {
            return Err(Error::InvalidSharedSecret);
        }
        Ok(SharedSecret(out))
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("params", self.params())
            .finish_non_exhaustive()
    }
}

/// A Diffie-Hellman shared secret, zeroized on drop.
pub struct SharedSecret(Zeroizing<Vec<u8>>);

impl SharedSecret {
    /// The secret: padded to the length of `p` or not, as it was asked for.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret(..)")
    }
}

/// A private key's value as bytes, zeroized on drop.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(..)")
    }
}

impl Draw {
    fn bits(&self) -> usize {
        match self {
            Self::Below { bits, .. } | Self::TopBit { bits } => *bits,
        }
    }
}

/// Turns the random bytes `c`, of the draw's length in bytes, into the
/// private value `x`, and says whether to keep it: the bits above the
/// draw's length are cleared, then for [`Draw::Below`] `x = c + 1`, kept
/// when `c <= limit`, and for [`Draw::TopBit`] `x = c` with its top bit
/// set, always kept. Out of line, so that the constant-time scan
/// (`scripts/ct-scans/dh.scan`) can start here with `c` secret.
#[inline(never)]
fn assign_candidate(x: &mut Uint, c: &mut [u8], draw: &Draw) -> bool {
    let bits = draw.bits();
    let excess = 8 * c.len() - bits;
    if let Some(top) = c.first_mut() {
        *top &= 0xff >> excess;
        if let Draw::TopBit { .. } = draw {
            *top |= 0x80 >> excess;
        }
    }
    *x = Uint::from_be_bytes(c);
    match draw {
        Draw::TopBit { .. } => true,
        Draw::Below { limit, .. } => {
            let keep = !x.ct_gt(limit);
            x.add_assign(&Uint::one(1));
            crate::reveal::reveal(keep)
        }
    }
}

/// Reads `x` from its big-endian `bytes` into `key`, of their width, and
/// says whether `0 < x < below`.
#[inline(never)]
fn parse_private(key: &mut Uint, bytes: &[u8], below: &Uint) -> bool {
    *key = Uint::from_be_bytes(bytes);
    bool::from(!key.is_zero() & key.ct_lt(below))
}

/// `g^x mod p`, for `x` below `2^bits`.
#[inline(never)]
fn public_value(p: &Modulus, g: &Uint, x: &Uint, bits: usize) -> Uint {
    p.to_uint(&p.pow_bounded(&p.to_residue(g), x, bits))
}

/// Writes `Z = y^x mod p` into `out`, big-endian at the length of `p`, and
/// says whether `1 < Z < p - 1`, for `x` below `2^bits`.
#[inline(never)]
fn shared_secret(p: &Modulus, x: &Uint, bits: usize, y: &Residue, out: &mut [u8]) -> bool {
    let z = p.to_uint(&p.pow_bounded(y, x, bits));
    write_be(&z, out);
    let mut p_minus_1 = p.modulus().clone();
    p_minus_1.sub_assign(&Uint::one(1));
    bool::from(Uint::one(1).ct_lt(&z) & z.ct_lt(&p_minus_1))
}

/// Moves `buf` past its leading zero bytes to the front, fills the rest
/// with zeros, and returns the length that remains. The count and the move
/// take time that depends on `buf.len()` only.
#[inline(never)]
fn strip_leading_zeros(buf: &mut [u8]) -> usize {
    let mut zeros = 0u32;
    let mut seen = Choice::from(0);
    for byte in buf.iter() {
        seen |= !byte.ct_eq(&0);
        zeros += u32::conditional_select(&1, &0, seen);
    }
    // A barrel shifter: stage j moves every byte down 2^j places, or leaves
    // it, as bit j of the count says, reading and writing every byte.
    let len = buf.len();
    let mut distance = 1usize;
    let mut stage = 0u32;
    while distance <= len {
        let take = Choice::from(((zeros >> stage) & 1) as u8);
        for i in 0..len {
            let moved = buf.get(i + distance).copied().unwrap_or(0);
            if let Some(byte) = buf.get_mut(i) {
                byte.conditional_assign(&moved, take);
            }
        }
        distance <<= 1;
        stage += 1;
    }
    len - zeros as usize
}

/// I2OSP of `x` into `out`, the low `out.len()` bytes, reading the limbs at
/// positions that depend on the lengths only.
fn write_be(x: &Uint, out: &mut [u8]) {
    let limbs = x.as_limbs();
    for (index, slot) in out.iter_mut().rev().enumerate() {
        let limb = limbs.get(index / 8).copied().unwrap_or(0);
        *slot = (limb >> (8 * (index % 8))) as u8;
    }
}

#[cfg(test)]
mod tests {
    use super::super::Group;
    use super::*;

    /// `value - small`, big-endian at the same length.
    fn minus(value: &[u8], small: u8) -> Vec<u8> {
        let mut out = value.to_vec();
        let mut borrow = small;
        for byte in out.iter_mut().rev() {
            let (next, under) = byte.overflowing_sub(borrow);
            *byte = next;
            borrow = u8::from(under);
        }
        out
    }

    /// `value + 1`, big-endian at the same length.
    fn plus_one(value: &[u8]) -> Vec<u8> {
        let mut out = value.to_vec();
        for byte in out.iter_mut().rev() {
            let (next, over) = byte.overflowing_add(1);
            *byte = next;
            if !over {
                break;
            }
        }
        out
    }

    #[test]
    fn private_values_must_lie_from_1_to_q_minus_1() {
        for group in [Group::Ffdhe2048, Group::Dh2048_224] {
            let params = group.params();
            let q = params.q().unwrap_or_default();
            let p = params.p();
            for (x, valid) in [
                (vec![0u8], false),
                (vec![1u8], true),
                (minus(&q, 1), true),
                (q.clone(), false),
                // q + 1 gives y = g, a valid public key: only the range
                // check refuses it.
                (plus_one(&q), false),
                (minus(&p, 1), false),
                (p.clone(), false),
            ] {
                let refused = PrivateKey::from_bytes(&params, &x).err();
                let expected = (!valid).then_some(Error::InvalidPrivateKey);
                assert_eq!(refused, expected, "{group}");
            }
        }
    }

    /// In a safe-prime group a quadratic non-residue, such as `p - 2` when
    /// `p = 7 mod 8`, lies outside the subgroup of order `q`, and 2, the
    /// generator, inside it.
    /// xorshift64, for draws in tests only.
    struct TestRng(u64);

    impl Rng for TestRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
            for byte in dest {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                *byte = (self.0 >> 24) as u8;
            }
            Ok(())
        }
    }

    /// A generated key's public value is `g` to its whole private value,
    /// the top bit of the length it was drawn with included, which about
    /// half the draws set.
    #[test]
    fn a_generated_public_value_is_g_to_the_whole_private_value() {
        let mut rng = TestRng(0x00d1_ffe1_4e11_0001);
        for group in [Group::Ffdhe2048, Group::Modp1536] {
            let params = group.params();
            let p = params.modulus();
            let g = p.to_residue(params.generator());
            for _ in 0..8 {
                let key =
                    PrivateKey::generate(&params, &mut rng).unwrap_or_else(|err| panic!("{err}"));
                let x = Uint::from_be_bytes(key.to_bytes().as_bytes());
                let y = p.to_uint(&p.pow_vartime(&g, &x));
                assert!(y == key.public_key().y, "{group}");
            }
        }
    }

    #[test]
    fn safe_prime_groups_refuse_keys_outside_the_subgroup() {
        for group in [Group::Ffdhe2048, Group::Modp1536, Group::Ffdhe8192] {
            let params = group.params();
            let p = params.p();
            assert_eq!(
                PublicKey::new(&params, &minus(&p, 2)).err(),
                Some(Error::InvalidPublicKey(PublicKeyProblem::NotInSubgroup)),
                "{group}"
            );
            assert!(PublicKey::new(&params, &[2]).is_ok(), "{group}");
            assert!(PublicKey::new(&params, &[4]).is_ok(), "{group}");
        }
    }

    #[test]
    fn strip_leading_zeros_matches_a_plain_strip() {
        for len in [1usize, 2, 3, 8, 9, 256] {
            for zeros in 0..=len {
                let mut buf: Vec<u8> = (0..len).map(|i| (i as u8) | 1).collect();
                buf[..zeros].fill(0);
                let expected = buf[zeros..].to_vec();
                let kept = strip_leading_zeros(&mut buf);
                assert_eq!(
                    &buf[..kept],
                    expected.as_slice(),
                    "len {len}, zeros {zeros}"
                );
                assert!(buf[kept..].iter().all(|&b| b == 0));
            }
        }
    }
}
