//! RSASVE, RSA secret-value encapsulation (NIST SP 800-56B Rev. 2, section
//! 7.2.1): the RSA key encapsulation OpenSSL offers as `EVP_KEM-RSA(7)`, and
//! `openssl pkeyutl -encap` and `-decap` run for an RSA key.

use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_bignum::Uint;
use oxi_ssl_rand::Rng;
use subtle::{ConstantTimeGreater, ConstantTimeLess};
use zeroize::Zeroizing;

use super::primitive::blinding;
use super::{Error, RsaPrivateKey, RsaPublicKey};

/// Random draws for a secret before giving up. Each draw is cut to the
/// modulus's bit length, so it lands from 2 to `n - 2` with probability
/// above one half, and 64 failures in a row happen with probability below
/// `2^-64`.
const SECRET_ATTEMPTS: usize = 64;

impl RsaPublicKey {
    /// RSASVE.GENERATE (SP 800-56B Rev. 2, section 7.2.1.2): a random
    /// secret `Z` of [`size`](Self::size) bytes with `1 < Z < n - 1`, and
    /// its ciphertext `Z^e mod n`, returned as `(ciphertext, secret)`.
    ///
    /// The standard draws `Z` as `k` random bytes until one falls in range;
    /// this draws the same way after clearing the bits above `n`'s top bit,
    /// which changes how often a draw is redrawn and not which secrets come
    /// out or how likely each is. The secret is kept in a buffer that is
    /// wiped when it is dropped.
    ///
    /// # Errors
    ///
    /// [`Error::BadExponent`] for an `e` of 0 or 1, which OpenSSL's RSASVE
    /// refuses as an invalid key, or one its public operation refuses;
    /// [`Error::RandomnessRejected`] when 64 draws in a row fall out of
    /// range; and [`Error::Rng`] when the generator fails.
    pub fn encapsulate(&self, rng: &mut impl Rng) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        self.check_kem_exponent()?;
        let top_mask = 0xffu8 >> (8 * self.size() - self.bits());
        let mut secret = Zeroizing::new(vec![0u8; self.size()]);
        for _ in 0..SECRET_ATTEMPTS {
            rng.fill_bytes(&mut secret)?;
            if let Some(first) = secret.first_mut() {
                *first &= top_mask;
            }
            if self.secret_in_range(&secret) {
                let ciphertext = super::wiping_stack(|| self.rsaep(&secret))?;
                return Ok((ciphertext, secret));
            }
        }
        Err(Error::RandomnessRejected)
    }

    /// RSASVE.GENERATE with a given secret, `k` bytes with `1 < Z < n - 1`:
    /// the ciphertext `Z^e mod n`, deterministic for known-answer tests.
    ///
    /// # Errors
    ///
    /// [`Error::BadExponent`] as [`RsaPublicKey::encapsulate`] gives it,
    /// then [`Error::InvalidRandomInput`] for a secret of another length or
    /// out of range.
    pub fn encapsulate_with_secret(&self, secret: &[u8]) -> Result<Vec<u8>, Error> {
        self.check_kem_exponent()?;
        if secret.len() != self.size() || !self.secret_in_range(secret) {
            return Err(Error::InvalidRandomInput);
        }
        super::wiping_stack(|| self.rsaep(secret))
    }

    /// Refuses an `e` of 0 or 1, as OpenSSL's RSASVE does before anything
    /// else, and an `e` its public operation refuses.
    fn check_kem_exponent(&self) -> Result<(), Error> {
        if !bool::from(self.exponent().ct_gt(&Uint::one(1))) {
            return Err(Error::BadExponent);
        }
        self.check_exponent()
    }

    /// Whether the `k`-byte `secret` satisfies `1 < z < n - 1`. A draw out
    /// of range shows in the timing as one more draw; the secret kept does
    /// not.
    fn secret_in_range(&self, secret: &[u8]) -> bool {
        let n = self.modulus();
        let Ok(z) = Uint::from_be_bytes_with_limbs(secret, n.nlimbs()) else {
            return false;
        };
        bool::from(z.ct_gt(&Uint::one(1)) & z.ct_lt(&n_minus_one(n.modulus())))
    }
}

impl RsaPrivateKey {
    /// RSASVE.RECOVER (SP 800-56B Rev. 2, section 7.2.1.3): the secret `Z`,
    /// [`size`](RsaPublicKey::size) bytes, from its ciphertext.
    ///
    /// The private operation is [`RsaPrivateKey::sign_raw`]'s, blinded and
    /// checked, and the secret comes back in a buffer that is wiped when it
    /// is dropped. `rng` supplies the blinding value only.
    ///
    /// # Errors
    ///
    /// In OpenSSL's order: [`Error::CiphertextLength`] for a ciphertext that
    /// is not exactly the modulus length, [`Error::CiphertextTooSmall`] for
    /// one that is 0 or 1, and [`Error::CiphertextOutOfRange`] for one above
    /// `n - 2`, the range SP 800-56B's RSADP requires; and
    /// [`Error::FaultDetected`], [`Error::RandomnessRejected`], and
    /// [`Error::Rng`] from the private operation.
    pub fn decapsulate(
        &self,
        ciphertext: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let public = self.public_key();
        if ciphertext.len() != public.size() {
            return Err(Error::CiphertextLength);
        }
        let n = public.modulus();
        let c = Uint::from_be_bytes_with_limbs(ciphertext, n.nlimbs())
            .map_err(|_| Error::CiphertextOutOfRange)?;
        if !bool::from(c.ct_gt(&Uint::one(1))) {
            return Err(Error::CiphertextTooSmall);
        }
        if !bool::from(c.ct_lt(&n_minus_one(n.modulus()))) {
            return Err(Error::CiphertextOutOfRange);
        }
        super::wiping_stack(|| {
            let (r, r_inv) = blinding(self, rng)?;
            self.rsadp(&c, &r, &r_inv)
        })
    }
}

/// `n - 1` at `n`'s width, for an odd `n` of at least 3.
fn n_minus_one(n: &Uint) -> Uint {
    let mut out = n.clone();
    out.sub_assign(&Uint::one(1));
    out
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
        RsaPrivateKey::generate(bits, &F4, &mut TestRng(0x05fe_0000 + bits as u64))
            .unwrap_or_else(|err| panic!("{err}"))
    }

    /// `n + delta` as `k` big-endian bytes, for a small `delta` of either
    /// sign.
    fn near_n(key: &RsaPrivateKey, delta: i64) -> Vec<u8> {
        let mut bytes = key.public_key().n();
        let mut carry = delta;
        for byte in bytes.iter_mut().rev() {
            let sum = i64::from(*byte) + carry;
            *byte = sum.rem_euclid(256) as u8;
            carry = sum.div_euclid(256);
        }
        bytes
    }

    #[test]
    fn the_secret_round_trips_at_odd_and_even_sizes() {
        for bits in [512, 520, 1025] {
            let key = key(bits);
            let mut rng = TestRng(1);
            for _ in 0..4 {
                let (ciphertext, secret) = key
                    .public_key()
                    .encapsulate(&mut rng)
                    .unwrap_or_else(|err| panic!("{err}"));
                assert_eq!(secret.len(), key.public_key().size());
                assert_eq!(ciphertext.len(), key.public_key().size());
                assert_eq!(key.decapsulate(&ciphertext, &mut rng), Ok(secret));
            }
        }
    }

    #[test]
    fn the_secret_is_the_generators_draw() {
        // Each secret must be the generator's next k bytes with the bits
        // above n's top bit cleared, drawn again while out of range, so a
        // secret that is not drawn, or not the draw kept, shows here, and
        // two encapsulations must differ. At 1025 bits a cleared draw is out
        // of range almost half the time, and the seed puts one such draw
        // before the first secret.
        let key = key(1025);
        let public = key.public_key();
        let k = public.size();
        let mut rng = TestRng(0x5ec7);
        let mut expected = TestRng(0x5ec7);
        let mut redrawn = 0;
        let mut seen = Vec::new();
        for _ in 0..2 {
            let (ciphertext, secret) = public
                .encapsulate(&mut rng)
                .unwrap_or_else(|err| panic!("{err}"));
            let mut drawn = vec![0u8; k];
            loop {
                expected
                    .fill_bytes(&mut drawn)
                    .unwrap_or_else(|err| panic!("{err}"));
                drawn[0] &= 0x01;
                if public.secret_in_range(&drawn) {
                    break;
                }
                redrawn += 1;
            }
            assert_eq!(secret.as_slice(), drawn.as_slice());
            assert_eq!(
                public.encapsulate_with_secret(&drawn).as_ref(),
                Ok(&ciphertext)
            );
            assert_eq!(key.decapsulate(&ciphertext, &mut TestRng(3)), Ok(secret));
            seen.push((ciphertext, drawn));
        }
        assert!(redrawn > 0, "the seed draws nothing out of range");
        assert_ne!(seen[0].0, seen[1].0);
        assert_ne!(seen[0].1, seen[1].1);
    }

    #[test]
    fn the_ciphertext_range_is_two_to_n_minus_two() {
        let key = key(512);
        let mut rng = TestRng(2);
        let k = key.public_key().size();
        let small = |value: u8| {
            let mut bytes = vec![0u8; k];
            bytes[k - 1] = value;
            bytes
        };
        let cases = [
            (small(0), Err(Error::CiphertextTooSmall)),
            (small(1), Err(Error::CiphertextTooSmall)),
            (small(2), Ok(())),
            (near_n(&key, -2), Ok(())),
            (near_n(&key, -1), Err(Error::CiphertextOutOfRange)),
            (near_n(&key, 0), Err(Error::CiphertextOutOfRange)),
            (vec![0xff; k], Err(Error::CiphertextOutOfRange)),
            (small(5)[1..].to_vec(), Err(Error::CiphertextLength)),
            ([&[0][..], &small(5)].concat(), Err(Error::CiphertextLength)),
            (Vec::new(), Err(Error::CiphertextLength)),
        ];
        for (ciphertext, expected) in cases {
            let result = key.decapsulate(&ciphertext, &mut rng).map(|_| ());
            assert_eq!(result, expected, "{ciphertext:02x?}");
        }
    }

    #[test]
    fn a_given_secret_must_be_in_range() {
        let key = key(512);
        let public = key.public_key();
        let k = public.size();
        let mut two = vec![0u8; k];
        two[k - 1] = 2;
        let mut one = vec![0u8; k];
        one[k - 1] = 1;
        assert!(public.encapsulate_with_secret(&two).is_ok());
        assert!(public.encapsulate_with_secret(&near_n(&key, -2)).is_ok());
        for secret in [one, near_n(&key, -1), two[1..].to_vec()] {
            assert_eq!(
                public.encapsulate_with_secret(&secret),
                Err(Error::InvalidRandomInput)
            );
        }
    }

    #[test]
    fn an_exponent_of_zero_or_one_is_refused_first() {
        let key = key(512);
        let n = key.public_key().n();
        let mut two = vec![0u8; n.len()];
        two[n.len() - 1] = 2;
        for e in [&[0u8][..], &[1]] {
            let public = RsaPublicKey::new(&n, e).unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(
                public.encapsulate(&mut TestRng(9)).map(|_| ()),
                Err(Error::BadExponent)
            );
            assert_eq!(
                public.encapsulate_with_secret(&two),
                Err(Error::BadExponent)
            );
            assert_eq!(public.encapsulate_with_secret(&[]), Err(Error::BadExponent));
        }
    }

    #[test]
    fn a_generator_that_never_lands_in_range_is_refused() {
        struct Ones;
        impl Rng for Ones {
            fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
                dest.fill(0xff);
                Ok(())
            }
        }
        // All ones cut to n's length is 2^bits - 1, above n - 2.
        let key = key(512);
        assert_eq!(
            key.public_key().encapsulate(&mut Ones),
            Err(Error::RandomnessRejected)
        );
    }
}
