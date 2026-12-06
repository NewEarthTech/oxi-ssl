//! ML-KEM, the module-lattice-based key-encapsulation mechanism (FIPS 203).
//!
//! A [`DecapsulationKey`] is the private key and its [`EncapsulationKey`] the
//! public one. Encapsulating to the public key gives a ciphertext and a
//! [`SharedSecret`]; decapsulating the ciphertext gives the same secret.
//! The parameter set is chosen at run time, so the CLI and TLS can take it
//! from a name or a group.
//!
//! FIPS 203's deterministic functions (section 6) are public, for
//! known-answer tests: [`DecapsulationKey::from_seed`] is
//! ML-KEM.KeyGen_internal, [`EncapsulationKey::encapsulate_internal`] is
//! ML-KEM.Encaps_internal, and [`DecapsulationKey::decapsulate`] is
//! ML-KEM.Decaps_internal after the ciphertext check.
//! [`DecapsulationKey::generate`] and [`EncapsulationKey::encapsulate`] draw
//! their randomness from an [`Rng`].
//!
//! Decapsulation runs in time independent of the secret key and of whether
//! the ciphertext was valid. A wrong ciphertext of the right length gives the
//! implicit-rejection secret, not an error.
//!
//! Every secret, the seed, z, ŝ and the shared secret included, lives in a
//! heap allocation it is built in and that wipes it on drop, so moving a key
//! or a secret copies pointers, never secret bytes.
//!
//! # Examples
//!
//! ```
//! use oxi_ssl_pkey::ml_kem::{DecapsulationKey, EncapsulationKey, ParameterSet};
//!
//! let set = ParameterSet::from_name("ML-KEM-768").ok_or("unknown name")?;
//! // In practice the seed comes from `DecapsulationKey::generate`.
//! let dk = DecapsulationKey::from_seed(set, &[7; 64]);
//! let ek = EncapsulationKey::from_bytes(set, dk.encapsulation_key().as_bytes())?;
//! let (ciphertext, sent) = ek.encapsulate_internal(&[9; 32]);
//! assert_eq!(ciphertext.len(), set.ciphertext_len());
//! assert_eq!(dk.decapsulate(&ciphertext)?, sent);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_rand::Rng;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

use kpke::Rank;
use poly::{ENCODED12_LEN, Poly};

use crate::reveal::{draw_secret, reveal};

mod kpke;
mod poly;

/// The length of a key-generation seed d ‖ z.
pub const SEED_LEN: usize = 64;
/// The length of a shared secret.
pub const SHARED_SECRET_LEN: usize = 32;

/// Runs `$body` with the const `$k` set to the module rank of `$set`, which is
/// how a parameter set chosen at run time reaches code written for const K.
macro_rules! with_rank {
    ($set:expr, $k:ident => $body:expr) => {
        match $set {
            ParameterSet::MlKem512 => {
                const $k: usize = 2;
                $body
            }
            ParameterSet::MlKem768 => {
                const $k: usize = 3;
                $body
            }
            ParameterSet::MlKem1024 => {
                const $k: usize = 4;
                $body
            }
        }
    };
}

/// An ML-KEM parameter set (FIPS 203 section 8).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParameterSet {
    /// ML-KEM-512, security category 1.
    MlKem512,
    /// ML-KEM-768, security category 3.
    MlKem768,
    /// ML-KEM-1024, security category 5.
    MlKem1024,
}

impl ParameterSet {
    /// Every parameter set, smallest first.
    pub const ALL: &'static [ParameterSet] = &[Self::MlKem512, Self::MlKem768, Self::MlKem1024];

    /// The name OpenSSL prints first, then every other name and the OID it
    /// accepts for the set (OpenSSL 3.5 and 4.1).
    const fn names(self) -> [&'static str; 4] {
        match self {
            Self::MlKem512 => [
                "ML-KEM-512",
                "MLKEM512",
                "id-alg-ml-kem-512",
                "2.16.840.1.101.3.4.4.1",
            ],
            Self::MlKem768 => [
                "ML-KEM-768",
                "MLKEM768",
                "id-alg-ml-kem-768",
                "2.16.840.1.101.3.4.4.2",
            ],
            Self::MlKem1024 => [
                "ML-KEM-1024",
                "MLKEM1024",
                "id-alg-ml-kem-1024",
                "2.16.840.1.101.3.4.4.3",
            ],
        }
    }

    /// The name OpenSSL prints, such as `ML-KEM-768`.
    pub const fn name(self) -> &'static str {
        self.names()[0]
    }

    /// The parameter set with a name or OID that OpenSSL accepts, in any
    /// case: `ML-KEM-768`, `MLKEM768`, `id-alg-ml-kem-768`, or
    /// `2.16.840.1.101.3.4.4.2`.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|set| {
            set.names()
                .iter()
                .any(|known| known.eq_ignore_ascii_case(name))
        })
    }

    /// The length of an encapsulation key: 800, 1184, or 1568 bytes.
    pub const fn encapsulation_key_len(self) -> usize {
        with_rank!(self, K => Rank::<K>::ENCAPSULATION_KEY_LEN)
    }

    /// The length of an expanded decapsulation key: 1632, 2400, or 3168
    /// bytes.
    pub const fn decapsulation_key_len(self) -> usize {
        with_rank!(self, K => Rank::<K>::DECAPSULATION_KEY_LEN)
    }

    /// The length of a ciphertext: 768, 1088, or 1568 bytes.
    pub const fn ciphertext_len(self) -> usize {
        with_rank!(self, K => Rank::<K>::CIPHERTEXT_LEN)
    }

    /// The module rank k.
    const fn rank(self) -> usize {
        with_rank!(self, K => K)
    }
}

/// An error from ML-KEM.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A key is not the length its parameter set requires (the type checks of
    /// FIPS 203 sections 7.2 and 7.3).
    KeyLength,
    /// A ciphertext is not the length its parameter set requires (the
    /// ciphertext type check of section 7.3).
    CiphertextLength,
    /// A key encodes a coefficient at or above q: one of t̂ in an
    /// encapsulation key (the modulus check of section 7.2), or one of ŝ in
    /// an expanded decapsulation key, which OpenSSL refuses too.
    KeyModulus,
    /// A decapsulation key holds a hash that does not match its encapsulation
    /// key (the hash check of section 7.3).
    KeyHash,
    /// The random generator failed.
    Rng(oxi_ssl_rand::Error),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::KeyLength => f.write_str("ML-KEM key has the wrong length"),
            Self::CiphertextLength => f.write_str("ML-KEM ciphertext has the wrong length"),
            Self::KeyModulus => f.write_str("ML-KEM key is not reduced modulo q"),
            Self::KeyHash => f.write_str("ML-KEM decapsulation key fails its hash check"),
            Self::Rng(err) => write!(f, "random generator failed: {err}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Rng(err) => Some(err),
            _ => None,
        }
    }
}

/// A 32-byte shared secret, kept on the heap and zeroized on drop. `==`
/// compares in constant time.
#[derive(Clone)]
pub struct SharedSecret(Box<Zeroizing<[u8; SHARED_SECRET_LEN]>>);

impl SharedSecret {
    /// The secret's bytes.
    pub fn as_bytes(&self) -> &[u8; SHARED_SECRET_LEN] {
        &self.0
    }

    /// A zero secret in its heap home, for the secret to be written into.
    fn zero() -> Self {
        Self(Box::new(Zeroizing::new([0; SHARED_SECRET_LEN])))
    }
}

impl ConstantTimeEq for SharedSecret {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0[..].ct_eq(&other.0[..])
    }
}

impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for SharedSecret {}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SharedSecret").finish_non_exhaustive()
    }
}

/// An ML-KEM encapsulation key, the public key, checked as FIPS 203 section
/// 7.2 requires.
#[derive(Clone)]
pub struct EncapsulationKey {
    set: ParameterSet,
    /// ek: ByteEncode12(t̂) ‖ ρ.
    bytes: Box<[u8]>,
    /// The k polynomials of t̂, in NTT form.
    t_hat: Box<[Poly]>,
    /// The k × k matrix Â from ρ, in NTT form, which FIPS 203 section 3.3
    /// lets the key keep.
    a_hat: Box<[Poly]>,
    /// H(ek).
    h: [u8; 32],
}

impl core::fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EncapsulationKey")
            .field("parameter_set", &self.set)
            .finish_non_exhaustive()
    }
}

impl EncapsulationKey {
    /// Reads an encapsulation key, running the input check of FIPS 203
    /// section 7.2: the length, then the modulus check of equation 7.1,
    /// `ByteEncode12(ByteDecode12(ek[0:384k])) = ek[0:384k]`.
    ///
    /// # Errors
    ///
    /// [`Error::KeyLength`] for the wrong length and [`Error::KeyModulus`]
    /// when a coefficient is at or above q.
    pub fn from_bytes(set: ParameterSet, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != set.encapsulation_key_len() {
            return Err(Error::KeyLength);
        }
        let (t_bytes, rho) = bytes.split_last_chunk::<32>().ok_or(Error::KeyLength)?;
        let mut t_hat = Poly::zeros(set.rank());
        for (t, bytes) in t_hat.iter_mut().zip(t_bytes.as_chunks::<ENCODED12_LEN>().0) {
            t.decode12(bytes);
        }
        let mut reencoded = Vec::with_capacity(t_bytes.len());
        kpke::encode12_into(&t_hat, &mut reencoded);
        if reencoded != t_bytes {
            return Err(Error::KeyModulus);
        }
        let a_hat = with_rank!(set, K => kpke::sample_matrix::<K>(rho));
        Ok(Self::new(set, bytes.into(), t_hat, a_hat))
    }

    fn new(set: ParameterSet, bytes: Box<[u8]>, t_hat: Box<[Poly]>, a_hat: Box<[Poly]>) -> Self {
        let h = kpke::h(&bytes);
        Self {
            set,
            bytes,
            t_hat,
            a_hat,
            h,
        }
    }

    /// The encoded key, ek.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The key's parameter set.
    pub fn parameter_set(&self) -> ParameterSet {
        self.set
    }

    /// ML-KEM.Encaps (FIPS 203 Algorithm 20): a ciphertext and the shared
    /// secret it carries, with 32 bytes from `rng` as the message m.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] when the generator fails.
    pub fn encapsulate(&self, rng: &mut impl Rng) -> Result<(Vec<u8>, SharedSecret), Error> {
        self.encapsulate_dyn(rng)
    }

    /// [`Self::encapsulate`] through a `dyn` generator: the library then
    /// holds one body whatever generator the caller uses, so the
    /// constant-time scan (`scripts/ct-scans/ml-kem.scan`) starts at it with
    /// the generator's state secret and sees m from the draw on.
    #[inline(never)]
    fn encapsulate_dyn(&self, rng: &mut dyn Rng) -> Result<(Vec<u8>, SharedSecret), Error> {
        let mut m = Box::new(Zeroizing::new([0u8; 32]));
        draw_secret(rng, &mut **m).map_err(Error::Rng)?;
        Ok(self.encapsulate_internal(&m))
    }

    /// ML-KEM.Encaps_internal (FIPS 203 Algorithm 17): the ciphertext and the
    /// shared secret for the message `m`. The same `m` always gives the same
    /// output, so `m` must be secret and fresh; use [`Self::encapsulate`]
    /// outside known-answer tests.
    pub fn encapsulate_internal(&self, m: &[u8; 32]) -> (Vec<u8>, SharedSecret) {
        let mut k_r = Box::new(Zeroizing::new([[0u8; 32]; 2]));
        kpke::g(&[m, &self.h], &mut k_r);
        let [k, r] = &**k_r;
        let mut c = vec![0; self.set.ciphertext_len()];
        self.encrypt(m, r, &mut c);
        let mut secret = SharedSecret::zero();
        secret.0.copy_from_slice(k);
        (c, secret)
    }

    /// K-PKE.Encrypt (Algorithm 14) under this key.
    fn encrypt(&self, m: &[u8; 32], r: &[u8; 32], c: &mut [u8]) {
        with_rank!(self.set, K => kpke::encrypt::<K>(&self.t_hat, &self.a_hat, m, r, c));
    }
}

/// An ML-KEM decapsulation key, the private key. Its secret parts and seed
/// live on the heap and are zeroized on drop.
#[derive(Clone)]
pub struct DecapsulationKey {
    ek: EncapsulationKey,
    /// The k polynomials of ŝ, in NTT form.
    s_hat: Box<[Poly]>,
    /// The implicit-rejection value z.
    z: Box<Zeroizing<[u8; 32]>>,
    /// d ‖ z, when the key was made from it.
    seed: Option<Box<Zeroizing<[u8; SEED_LEN]>>>,
}

impl core::fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DecapsulationKey")
            .field("parameter_set", &self.ek.set)
            .finish_non_exhaustive()
    }
}

impl DecapsulationKey {
    /// ML-KEM.KeyGen (FIPS 203 Algorithm 19): a new key from 64 bytes of
    /// `rng`, the seed d ‖ z.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] when the generator fails.
    pub fn generate(set: ParameterSet, rng: &mut impl Rng) -> Result<Self, Error> {
        Self::generate_dyn(set, rng)
    }

    /// [`Self::generate`] through a `dyn` generator, as
    /// [`EncapsulationKey::encapsulate`] is.
    #[inline(never)]
    fn generate_dyn(set: ParameterSet, rng: &mut dyn Rng) -> Result<Self, Error> {
        let mut seed = Box::new(Zeroizing::new([0u8; SEED_LEN]));
        draw_secret(rng, &mut **seed).map_err(Error::Rng)?;
        Ok(Self::from_heap_seed(set, seed))
    }

    /// ML-KEM.KeyGen_internal (FIPS 203 Algorithm 16) on the seed d ‖ z, the
    /// form OpenSSL's `hexseed` option and RFC 9935's seed take.
    pub fn from_seed(set: ParameterSet, seed: &[u8; SEED_LEN]) -> Self {
        let mut owned = Box::new(Zeroizing::new([0u8; SEED_LEN]));
        owned.copy_from_slice(seed);
        Self::from_heap_seed(set, owned)
    }

    /// KeyGen_internal on a seed already in its heap home, which the key
    /// keeps.
    fn from_heap_seed(set: ParameterSet, seed: Box<Zeroizing<[u8; SEED_LEN]>>) -> Self {
        let (d, z) = seed.split_at(32);
        let keys = with_rank!(set, K => kpke::key_gen::<K>(d));
        let mut ek = Vec::with_capacity(set.encapsulation_key_len());
        kpke::encode12_into(&keys.t_hat, &mut ek);
        ek.extend_from_slice(&keys.rho);
        Self {
            ek: EncapsulationKey::new(set, ek.into(), keys.t_hat, keys.a_hat),
            s_hat: keys.s_hat,
            z: heap_copy(z),
            seed: Some(seed),
        }
    }

    /// Reads an expanded decapsulation key, dk = ByteEncode12(ŝ) ‖ ek ‖
    /// H(ek) ‖ z, running the checks of FIPS 203 section 7.3 (the length and
    /// the hash check of equation 7.2) and the section 7.2 check of the ek it
    /// holds. Like OpenSSL, it also refuses a coefficient of ŝ at or above
    /// q, comparing the re-encoded ŝ with its bytes in constant time.
    ///
    /// # Errors
    ///
    /// [`Error::KeyLength`] for the wrong length, [`Error::KeyModulus`] when
    /// the embedded ek fails its modulus check or ŝ is not reduced, and
    /// [`Error::KeyHash`] when the stored H(ek) is wrong.
    pub fn from_expanded(set: ParameterSet, dk: &[u8]) -> Result<Self, Error> {
        if dk.len() != set.decapsulation_key_len() {
            return Err(Error::KeyLength);
        }
        let (s_bytes, rest) = dk
            .split_at_checked(ENCODED12_LEN * set.rank())
            .ok_or(Error::KeyLength)?;
        let (rest, z) = rest.split_last_chunk::<32>().ok_or(Error::KeyLength)?;
        let (ek_bytes, h) = rest.split_last_chunk::<32>().ok_or(Error::KeyLength)?;
        let ek = EncapsulationKey::from_bytes(set, ek_bytes)?;
        if ek.h != *h {
            return Err(Error::KeyHash);
        }
        let s_hat = decode_s_hat(set.rank(), s_bytes).ok_or(Error::KeyModulus)?;
        Ok(Self {
            ek,
            s_hat,
            z: heap_copy(z),
            seed: None,
        })
    }

    /// The expanded key dk = ByteEncode12(ŝ) ‖ ek ‖ H(ek) ‖ z, in a buffer
    /// that zeroizes on drop.
    pub fn to_expanded(&self) -> Zeroizing<Vec<u8>> {
        let mut dk = Zeroizing::new(Vec::with_capacity(self.ek.set.decapsulation_key_len()));
        kpke::encode12_into(&self.s_hat, &mut dk);
        dk.extend_from_slice(&self.ek.bytes);
        dk.extend_from_slice(&self.ek.h);
        dk.extend_from_slice(&**self.z);
        dk
    }

    /// The seed d ‖ z, or `None` for a key read from its expanded form.
    pub fn seed(&self) -> Option<&[u8; SEED_LEN]> {
        self.seed.as_deref().map(|seed| &**seed)
    }

    /// The matching encapsulation key.
    pub fn encapsulation_key(&self) -> &EncapsulationKey {
        &self.ek
    }

    /// The key's parameter set.
    pub fn parameter_set(&self) -> ParameterSet {
        self.ek.set
    }

    /// ML-KEM.Decaps (FIPS 203 Algorithm 21): the shared secret a ciphertext
    /// carries.
    ///
    /// A ciphertext of the right length that was not made for this key gives
    /// J(z ‖ c), the implicit-rejection secret, never an error. The
    /// re-encryption compare and the choice between the two secrets do not
    /// branch on secret data.
    ///
    /// # Errors
    ///
    /// [`Error::CiphertextLength`] when `ciphertext` has the wrong length.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret, Error> {
        if ciphertext.len() != self.ek.set.ciphertext_len() {
            return Err(Error::CiphertextLength);
        }
        // ML-KEM.Decaps_internal (Algorithm 18).
        let mut m = Box::new(Zeroizing::new([0u8; 32]));
        with_rank!(self.ek.set, K => kpke::decrypt::<K>(&self.s_hat, ciphertext, &mut m));
        let mut k_r = Box::new(Zeroizing::new([[0u8; 32]; 2]));
        kpke::g(&[&**m, &self.ek.h], &mut k_r);
        let [k, r] = &**k_r;
        let mut secret = SharedSecret::zero();
        kpke::j(&self.z, ciphertext, &mut secret.0);
        let mut reencrypted = Zeroizing::new(vec![0; ciphertext.len()]);
        self.ek.encrypt(&m, r, &mut reencrypted);
        let matches = ciphertext.ct_eq(&reencrypted);
        for (out, k) in secret.0.iter_mut().zip(k) {
            out.conditional_assign(k, matches);
        }
        Ok(secret)
    }
}

/// The `rank` polynomials of ŝ from their encoding `s_bytes`, or None when a
/// coefficient is at or above q: ŝ re-encoded is compared with `s_bytes` in
/// constant time, and only that outcome shows ([`reveal`]). Kept
/// out of line, so that the constant-time scan
/// (`scripts/ct-scans/ml-kem.scan`) starts at it with `s_bytes` secret; the
/// rest of an expanded key is public.
#[inline(never)]
fn decode_s_hat(rank: usize, s_bytes: &[u8]) -> Option<Box<[Poly]>> {
    let mut s_hat = Poly::zeros(rank);
    for (s, bytes) in s_hat.iter_mut().zip(s_bytes.as_chunks::<ENCODED12_LEN>().0) {
        s.decode12(bytes);
    }
    let mut reencoded = Zeroizing::new(Vec::with_capacity(s_bytes.len()));
    kpke::encode12_into(&s_hat, &mut reencoded);
    reveal(reencoded.ct_eq(s_bytes)).then_some(s_hat)
}

/// A copy of 32 secret bytes in a zeroed heap allocation of its own.
fn heap_copy(bytes: &[u8]) -> Box<Zeroizing<[u8; 32]>> {
    let mut copy = Box::new(Zeroizing::new([0; 32]));
    copy.copy_from_slice(bytes);
    copy
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{
        DecapsulationKey, EncapsulationKey, ParameterSet, SEED_LEN, SHARED_SECRET_LEN, SharedSecret,
    };

    /// The secrets stay behind pointers, so a move copies no secret byte: a
    /// shared secret is one pointer, and a decapsulation key is its public
    /// key and the pointers to ŝ, z and the seed.
    #[test]
    fn moving_a_key_or_a_secret_copies_pointers_not_secrets() {
        let pointer = size_of::<usize>();
        assert_eq!(size_of::<SharedSecret>(), pointer);
        assert_eq!(
            size_of::<DecapsulationKey>(),
            size_of::<EncapsulationKey>() + 4 * pointer
        );
    }

    #[test]
    fn shared_secrets_that_differ_in_any_one_byte_are_not_equal() {
        let secret = |position: usize, value: u8| {
            let mut secret = SharedSecret::zero();
            secret.0[position] = value;
            secret
        };
        for position in 0..SHARED_SECRET_LEN {
            assert_eq!(secret(position, 7), secret(position, 7), "{position}");
            assert_ne!(secret(position, 7), secret(position, 8), "{position}");
        }
    }

    #[test]
    fn seed_is_the_seed_of_the_key_and_none_for_an_expanded_key() {
        let seed: [u8; SEED_LEN] = core::array::from_fn(|i| i as u8);
        for &set in ParameterSet::ALL {
            let dk = DecapsulationKey::from_seed(set, &seed);
            assert_eq!(dk.seed(), Some(&seed), "{}", set.name());
            let expanded = DecapsulationKey::from_expanded(set, &dk.to_expanded());
            assert_eq!(
                expanded.map(|dk| dk.seed().copied()),
                Ok(None),
                "{}",
                set.name()
            );
        }
    }

    #[test]
    fn lengths_match_fips_203_table_3() {
        let lengths: Vec<_> = ParameterSet::ALL
            .iter()
            .map(|set| {
                (
                    set.encapsulation_key_len(),
                    set.decapsulation_key_len(),
                    set.ciphertext_len(),
                    SHARED_SECRET_LEN,
                )
            })
            .collect();
        assert_eq!(
            lengths,
            [
                (800, 1632, 768, 32),
                (1184, 2400, 1088, 32),
                (1568, 3168, 1568, 32)
            ]
        );
    }

    #[test]
    fn from_name_accepts_every_name_the_oracle_accepts_in_any_case() {
        for &set in ParameterSet::ALL {
            for name in set.names() {
                for spelling in [name.to_ascii_lowercase(), name.to_ascii_uppercase()] {
                    assert_eq!(ParameterSet::from_name(&spelling), Some(set), "{spelling}");
                }
            }
        }
    }

    #[test]
    fn from_name_rejects_names_the_oracle_rejects() {
        for name in ["ML-KEM768", "MLKEM-768", "ML-KEM-769", "X25519MLKEM768", ""] {
            assert_eq!(ParameterSet::from_name(name), None, "{name}");
        }
    }

    #[test]
    fn name_is_the_name_openssl_prints() {
        let names: Vec<_> = ParameterSet::ALL.iter().map(|set| set.name()).collect();
        assert_eq!(names, ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]);
    }
}
