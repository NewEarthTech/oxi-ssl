//! The six forms an ML-KEM or ML-DSA private key takes inside PKCS#8, and
//! the options that choose among them on reading and writing.
//!
//! RFC 9935 (ML-KEM) and RFC 9881 (ML-DSA) define a CHOICE of three: the
//! seed, the expanded key, or both. OpenSSL also reads and writes the
//! oqsprovider key pair and the untagged seed and expanded key, under the
//! names its `input_formats` and `output_formats` parameters take
//! (EVP_PKEY-ML-KEM(7), EVP_PKEY-ML-DSA(7)).

use alloc::borrow::Cow;
use alloc::vec::Vec;

use oxi_ssl_asn1::{OctetString, Reader, Tag, Writer};
use oxi_ssl_pkey::{ml_dsa, ml_kem};
use oxi_ssl_rand::Rng;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::Error;

/// A form of an ML-KEM or ML-DSA private key inside the PKCS#8 privateKey
/// OCTET STRING.
///
/// ```
/// use oxi_ssl_pkcs::MlKeyFormat;
///
/// assert_eq!(MlKeyFormat::from_name("Seed-Only"), Some(MlKeyFormat::SeedOnly));
/// assert_eq!(MlKeyFormat::PrivOnly.name(), "priv-only");
/// assert_eq!(
///     MlKeyFormat::parse_list("bogus, seed-only\tpriv-only"),
///     [MlKeyFormat::SeedOnly, MlKeyFormat::PrivOnly]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MlKeyFormat {
    /// `seed-priv`, the CHOICE `both`:
    /// `SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }`.
    SeedPriv,
    /// `seed-only`, the CHOICE `seed`: `[0] IMPLICIT OCTET STRING`.
    SeedOnly,
    /// `priv-only`, the CHOICE `expandedKey`: an OCTET STRING.
    PrivOnly,
    /// `oqskeypair`: an OCTET STRING holding the expanded key and then the
    /// public key, as oqsprovider wrote it.
    OqsKeypair,
    /// `bare-seed`: the seed with no tag.
    BareSeed,
    /// `bare-priv`: the expanded key with no tag.
    BarePriv,
}

impl MlKeyFormat {
    /// The six forms, in the order OpenSSL's manual lists them.
    pub const ALL: [Self; 6] = [
        Self::SeedPriv,
        Self::SeedOnly,
        Self::PrivOnly,
        Self::OqsKeypair,
        Self::BareSeed,
        Self::BarePriv,
    ];

    /// OpenSSL's name for the form, such as `seed-priv`.
    pub fn name(self) -> &'static str {
        match self {
            Self::SeedPriv => "seed-priv",
            Self::SeedOnly => "seed-only",
            Self::PrivOnly => "priv-only",
            Self::OqsKeypair => "oqskeypair",
            Self::BareSeed => "bare-seed",
            Self::BarePriv => "bare-priv",
        }
    }

    /// The form with this name, in any letter case.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|format| format.name().eq_ignore_ascii_case(name))
    }

    /// Whether the form holds the seed, so that only a key that knows its
    /// seed can be written in it.
    pub fn needs_seed(self) -> bool {
        matches!(self, Self::SeedPriv | Self::SeedOnly | Self::BareSeed)
    }

    /// Reads a format list the way OpenSSL reads `input_formats` and
    /// `output_formats`: names separated by commas, spaces, or tabs, in
    /// order. Unknown names and empty items are skipped, so a list of only
    /// unknown names gives no forms, which OpenSSL then refuses.
    pub fn parse_list(text: &str) -> Vec<Self> {
        text.split([',', ' ', '\t'])
            .filter_map(Self::from_name)
            .collect()
    }
}

impl core::fmt::Display for MlKeyFormat {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

/// How ML-KEM and ML-DSA private keys are written, mirroring OpenSSL's
/// `output_formats` and `retain_seed` parameters. Other keys ignore it.
///
/// ```
/// use oxi_ssl_pkcs::{EncodeOptions, MlKeyFormat, PrivateKey};
/// use oxi_ssl_pkey::ml_dsa::{ParameterSet, SigningKey};
///
/// let key = PrivateKey::from(SigningKey::from_seed(ParameterSet::MlDsa44, &[0; 32]));
/// let mut options = EncodeOptions::default();
/// options.output_formats = vec![MlKeyFormat::SeedOnly];
/// assert_eq!(key.to_der_with(&options)?.len(), 54);
/// options.retain_seed = false;
/// assert!(key.to_der_with(&options).is_err());
/// # Ok::<(), oxi_ssl_pkcs::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct EncodeOptions {
    /// The forms to try, in order. The first that can be written wins. A
    /// form that needs the seed is skipped when the key does not know it or
    /// `retain_seed` is false, and a list with no writable form is an error.
    /// Defaults to `seed-priv` then `priv-only`, OpenSSL's default.
    pub output_formats: Vec<MlKeyFormat>,
    /// Whether the seed may be written. Defaults to true. OpenSSL 4.1's
    /// `-encopt output_formats:` sets the forms with this left true, since
    /// it overrides `retain_seed=no`.
    pub retain_seed: bool,
}

impl Default for EncodeOptions {
    fn default() -> Self {
        Self {
            output_formats: Vec::from([MlKeyFormat::SeedPriv, MlKeyFormat::PrivOnly]),
            retain_seed: true,
        }
    }
}

/// How private keys and parameters are read: the ML-KEM and ML-DSA forms
/// taken, mirroring OpenSSL's `input_formats` and `prefer_seed` parameters,
/// which other keys ignore, the most PBKDF2 iterations an encrypted key may
/// ask for, and the longest DH or DHX prime a file may hold.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecodeOptions {
    /// The forms accepted. A key in any other form is refused with
    /// [`Error::FormatDisabled`]. Defaults to all six.
    pub input_formats: Vec<MlKeyFormat>,
    /// Whether a `seed-priv` key is rebuilt from its seed, which must then
    /// give its expanded key. When false the expanded key is loaded and the
    /// seed dropped, after the one check an expanded key allows: an ML-KEM
    /// key's z must be the seed's second half. Defaults to true.
    pub prefer_seed: bool,
    /// The most PBKDF2 iterations an encrypted key may ask for, or of
    /// scrypt's N r p. Its file sets the count, and so how long reading it
    /// takes: at 2^31 − 1, over an hour under the slowest PRF. A key that
    /// asks for more is refused with [`Error::TooManyIterations`] before
    /// anything is derived. Defaults to 500,000, about one second under the
    /// slowest PRF on one core and about 0.1 s of scrypt, whose own limit,
    /// N r p of 2^24, takes 2.9 s at N 16,384, r 8, p 128
    /// (`pkcs12_robustness.rs`, `scrypt_cost_against_the_limits`); `openssl pkcs8 -scrypt` writes
    /// N 16,384, r 8, and p 1, which is 131,072. OpenSSL sets no such limit
    /// and reads up to 2^31 − 1 iterations, which `u32::MAX` matches; counts
    /// above that are refused whatever the limit, with
    /// [`Error::InvalidParameters`].
    pub max_iterations: u32,
    /// The longest DH or DHX `p`, in bits, a key or parameters file may
    /// hold. Its file sets the size, and so how long checking the
    /// parameters and every operation with them take. A longer one is
    /// refused with [`oxi_ssl_pkey::dh::Error::ModulusTooLarge`] before any
    /// arithmetic. Defaults to OpenSSL's limit,
    /// [`oxi_ssl_pkey::dh::MAX_MODULUS_BITS`], 10,000 bits, which is also
    /// the most it may be.
    pub max_dh_modulus_bits: usize,
}

impl Default for DecodeOptions {
    fn default() -> Self {
        Self {
            input_formats: Vec::from(MlKeyFormat::ALL),
            prefer_seed: true,
            max_iterations: crate::encrypted::DEFAULT_MAX_ITERATIONS,
            max_dh_modulus_bits: oxi_ssl_pkey::dh::MAX_MODULUS_BITS,
        }
    }
}

/// What the six forms need from an ML-KEM or ML-DSA private key.
pub(crate) trait SeededKey: Sized {
    /// The key's parameter set.
    type Set: Copy;
    /// The seed length: 64 bytes for ML-KEM, 32 for ML-DSA.
    const SEED_LEN: usize;

    /// The length of the expanded key.
    fn expanded_len(set: Self::Set) -> usize;
    /// The length of the public key.
    fn public_len(set: Self::Set) -> usize;
    /// The key a seed of [`Self::SEED_LEN`] bytes gives.
    fn from_seed_bytes(set: Self::Set, seed: &[u8]) -> Result<Self, Error>;
    /// The key with this expanded encoding, which has no seed. A check
    /// that needs randomness draws it from `rng`.
    fn from_expanded_bytes(
        set: Self::Set,
        expanded: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Self, Error>;
    /// The seed, when the key knows it.
    fn seed_bytes(&self) -> Option<&[u8]>;
    /// The expanded encoding.
    fn expanded(&self) -> Zeroizing<Vec<u8>>;
    /// The public key.
    fn public_bytes(&self) -> Cow<'_, [u8]>;
    /// Whether the parts of `seed` that `expanded` repeats match it.
    fn seed_agrees(seed: &[u8], expanded: &[u8]) -> Choice;
}

impl SeededKey for ml_kem::DecapsulationKey {
    type Set = ml_kem::ParameterSet;
    const SEED_LEN: usize = ml_kem::SEED_LEN;

    fn expanded_len(set: Self::Set) -> usize {
        set.decapsulation_key_len()
    }

    fn public_len(set: Self::Set) -> usize {
        set.encapsulation_key_len()
    }

    fn from_seed_bytes(set: Self::Set, seed: &[u8]) -> Result<Self, Error> {
        let seed = seed.try_into().map_err(|_| Error::InvalidPrivateKey)?;
        Ok(Self::from_seed(set, seed))
    }

    /// Loads dk with the checks of FIPS 203 section 7.3, then runs the
    /// pairwise test OpenSSL runs when it imports an expanded key: dk must
    /// decapsulate what its own ek encapsulates. The test catches a changed
    /// ŝ, which the hash check cannot see. Its message comes from `rng`
    /// each time, as with OpenSSL's default `import_pct_type=random`: a
    /// fixed message gives a fixed ciphertext, and ŝ can be changed so that
    /// this one ciphertext still decrypts while every other one fails.
    fn from_expanded_bytes(
        set: Self::Set,
        expanded: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Self, Error> {
        let key = Self::from_expanded(set, expanded).map_err(|_| Error::InvalidPrivateKey)?;
        let (ciphertext, sent) =
            key.encapsulation_key()
                .encapsulate(rng)
                .map_err(|err| match err {
                    ml_kem::Error::Rng(err) => Error::Rng(err),
                    _ => Error::InvalidPrivateKey,
                })?;
        let received = key
            .decapsulate(&ciphertext)
            .map_err(|_| Error::InvalidPrivateKey)?;
        if bool::from(sent.ct_eq(&received)) {
            Ok(key)
        } else {
            Err(Error::KeyMismatch)
        }
    }

    fn seed_bytes(&self) -> Option<&[u8]> {
        self.seed().map(|seed| &seed[..])
    }

    fn expanded(&self) -> Zeroizing<Vec<u8>> {
        self.to_expanded()
    }

    fn public_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(self.encapsulation_key().as_bytes())
    }

    /// FIPS 203 dk ends with z, the second half of the seed d ‖ z.
    fn seed_agrees(seed: &[u8], expanded: &[u8]) -> Choice {
        match (seed.last_chunk::<32>(), expanded.last_chunk::<32>()) {
            (Some(from_seed), Some(from_key)) => from_seed.as_slice().ct_eq(from_key.as_slice()),
            _ => Choice::from(0),
        }
    }
}

impl SeededKey for ml_dsa::SigningKey {
    type Set = ml_dsa::ParameterSet;
    const SEED_LEN: usize = ml_dsa::ParameterSet::SEED_LEN;

    fn expanded_len(set: Self::Set) -> usize {
        set.private_key_len()
    }

    fn public_len(set: Self::Set) -> usize {
        set.public_key_len()
    }

    fn from_seed_bytes(set: Self::Set, seed: &[u8]) -> Result<Self, Error> {
        let seed = seed.try_into().map_err(|_| Error::InvalidPrivateKey)?;
        Ok(Self::from_seed(set, seed))
    }

    fn from_expanded_bytes(
        set: Self::Set,
        expanded: &[u8],
        _rng: &mut impl Rng,
    ) -> Result<Self, Error> {
        Self::from_expanded(set, expanded).map_err(|_| Error::InvalidPrivateKey)
    }

    fn seed_bytes(&self) -> Option<&[u8]> {
        self.seed().map(|seed| &seed[..])
    }

    fn expanded(&self) -> Zeroizing<Vec<u8>> {
        self.to_expanded()
    }

    fn public_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.verifying_key().as_bytes().to_vec())
    }

    /// FIPS 204 sk repeats nothing of ξ.
    fn seed_agrees(_seed: &[u8], _expanded: &[u8]) -> Choice {
        Choice::from(1)
    }
}

/// The key material a form holds, borrowed from the input.
enum Material<'a> {
    Seed(&'a [u8]),
    Expanded(&'a [u8]),
    Both { seed: &'a [u8], expanded: &'a [u8] },
}

/// The material in `bytes` when they are exactly `format` for a key of
/// `set`. The six forms have six different lengths, so at most one matches.
fn parse_form<'a, K: SeededKey>(
    format: MlKeyFormat,
    set: K::Set,
    bytes: &'a [u8],
    depth: &Reader<'a>,
) -> Option<Material<'a>> {
    let (seed_len, expanded_len) = (K::SEED_LEN, K::expanded_len(set));
    match format {
        MlKeyFormat::SeedPriv => {
            let mut outer = depth.encapsulated(bytes).ok()?;
            let mut both = outer.read_sequence().ok()?;
            outer.finish().ok()?;
            let seed = both.read::<OctetString>().ok()?.as_bytes();
            let expanded = both.read::<OctetString>().ok()?.as_bytes();
            both.finish().ok()?;
            (seed.len() == seed_len && expanded.len() == expanded_len)
                .then_some(Material::Both { seed, expanded })
        }
        MlKeyFormat::SeedOnly => {
            let mut reader = depth.encapsulated(bytes).ok()?;
            let seed = reader.read_implicit::<OctetString>(0).ok()?.as_bytes();
            reader.finish().ok()?;
            (seed.len() == seed_len).then_some(Material::Seed(seed))
        }
        MlKeyFormat::PrivOnly => octet_string(bytes, depth)
            .filter(|expanded| expanded.len() == expanded_len)
            .map(Material::Expanded),
        MlKeyFormat::OqsKeypair => octet_string(bytes, depth)
            .filter(|pair| pair.len() == expanded_len + K::public_len(set))
            .and_then(|pair| pair.get(..expanded_len))
            .map(Material::Expanded),
        MlKeyFormat::BareSeed => (bytes.len() == seed_len).then_some(Material::Seed(bytes)),
        MlKeyFormat::BarePriv => (bytes.len() == expanded_len).then_some(Material::Expanded(bytes)),
    }
}

/// The contents of `bytes` when they are exactly one OCTET STRING.
fn octet_string<'a>(bytes: &'a [u8], depth: &Reader<'a>) -> Option<&'a [u8]> {
    let mut reader = depth.encapsulated(bytes).ok()?;
    let contents = reader.read::<OctetString>().ok()?.as_bytes();
    reader.finish().ok()?;
    Some(contents)
}

/// Reads the privateKey contents of an ML-KEM or ML-DSA PrivateKeyInfo,
/// whose DER sits one level below `depth`, drawing from `rng` for the
/// ML-KEM pairwise test of an expanded key.
///
/// The public half of an `oqskeypair` key is not checked, as OpenSSL does
/// not check it.
pub(crate) fn decode<'a, K: SeededKey>(
    set: K::Set,
    private_key: &'a [u8],
    depth: &Reader<'a>,
    options: &DecodeOptions,
    rng: &mut impl Rng,
) -> Result<K, Error> {
    let (format, material) = MlKeyFormat::ALL
        .into_iter()
        .find_map(|format| parse_form::<K>(format, set, private_key, depth).map(|m| (format, m)))
        .ok_or(Error::InvalidPrivateKey)?;
    if !options.input_formats.contains(&format) {
        return Err(Error::FormatDisabled);
    }
    match material {
        Material::Seed(seed) => K::from_seed_bytes(set, seed),
        Material::Expanded(expanded) => K::from_expanded_bytes(set, expanded, rng),
        Material::Both { seed, expanded } if options.prefer_seed => {
            let key = K::from_seed_bytes(set, seed)?;
            if bool::from(key.expanded().as_slice().ct_eq(expanded)) {
                Ok(key)
            } else {
                Err(Error::KeyMismatch)
            }
        }
        Material::Both { seed, expanded } => {
            if !bool::from(K::seed_agrees(seed, expanded)) {
                return Err(Error::KeyMismatch);
            }
            K::from_expanded_bytes(set, expanded, rng)
        }
    }
}

/// The form chosen to write one key, holding the key's seed when the form
/// writes it, so a form that needs the seed cannot be chosen without it.
pub(crate) enum Chosen<'k> {
    SeedPriv(&'k [u8]),
    SeedOnly(&'k [u8]),
    PrivOnly,
    OqsKeypair,
    BareSeed(&'k [u8]),
    BarePriv,
}

impl<'k> Chosen<'k> {
    /// OpenSSL's default: `seed-priv` when the seed is known, `priv-only`
    /// when it is not.
    pub(crate) fn default_for(seed: Option<&'k [u8]>) -> Self {
        seed.map_or(Self::PrivOnly, Self::SeedPriv)
    }

    /// The first form in `options.output_formats` that a key with `seed`
    /// can be written in.
    pub(crate) fn choose(options: &EncodeOptions, seed: Option<&'k [u8]>) -> Result<Self, Error> {
        let seed = seed.filter(|_| options.retain_seed);
        options
            .output_formats
            .iter()
            .find_map(|format| match (format, seed) {
                (MlKeyFormat::SeedPriv, Some(seed)) => Some(Self::SeedPriv(seed)),
                (MlKeyFormat::SeedOnly, Some(seed)) => Some(Self::SeedOnly(seed)),
                (MlKeyFormat::BareSeed, Some(seed)) => Some(Self::BareSeed(seed)),
                (MlKeyFormat::PrivOnly, _) => Some(Self::PrivOnly),
                (MlKeyFormat::OqsKeypair, _) => Some(Self::OqsKeypair),
                (MlKeyFormat::BarePriv, _) => Some(Self::BarePriv),
                (MlKeyFormat::SeedPriv | MlKeyFormat::SeedOnly | MlKeyFormat::BareSeed, None) => {
                    None
                }
            })
            .ok_or(Error::NoOutputFormat)
    }
}

/// Writes the privateKey OCTET STRING of `key` in the `chosen` form, or in
/// OpenSSL's default form when `chosen` is `None`.
pub(crate) fn encode<K: SeededKey>(writer: &mut Writer, key: &K, chosen: Option<&Chosen<'_>>) {
    let default;
    let chosen = match chosen {
        Some(chosen) => chosen,
        None => {
            default = Chosen::default_for(key.seed_bytes());
            &default
        }
    };
    match chosen {
        Chosen::SeedPriv(seed) => writer.constructed(Tag::OCTET_STRING, |w| {
            w.sequence(|w| {
                w.element(Tag::OCTET_STRING, seed);
                w.element(Tag::OCTET_STRING, &key.expanded());
            });
        }),
        Chosen::SeedOnly(seed) => {
            writer.constructed(Tag::OCTET_STRING, |w| w.element(Tag::context(0), seed));
        }
        Chosen::PrivOnly => writer.constructed(Tag::OCTET_STRING, |w| {
            w.element(Tag::OCTET_STRING, &key.expanded());
        }),
        Chosen::OqsKeypair => {
            let expanded = key.expanded();
            let public = key.public_bytes();
            let mut pair = Zeroizing::new(Vec::with_capacity(expanded.len() + public.len()));
            pair.extend_from_slice(&expanded);
            pair.extend_from_slice(&public);
            writer.constructed(Tag::OCTET_STRING, |w| w.element(Tag::OCTET_STRING, &pair));
        }
        Chosen::BareSeed(seed) => writer.element(Tag::OCTET_STRING, seed),
        Chosen::BarePriv => writer.element(Tag::OCTET_STRING, &key.expanded()),
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{Chosen, EncodeOptions, MlKeyFormat};
    use crate::Error;

    #[test]
    fn lists_read_as_the_oracle_reads_them() {
        use MlKeyFormat::{PrivOnly, SeedOnly};
        let cases: [(&str, &[MlKeyFormat]); 8] = [
            ("SEED-ONLY", &[SeedOnly]),
            ("bogus,priv-only", &[PrivOnly]),
            ("bogus", &[]),
            ("seed-only;priv-only", &[]),
            (" priv-only", &[PrivOnly]),
            ("priv-only,", &[PrivOnly]),
            ("seed-only,,priv-only", &[SeedOnly, PrivOnly]),
            ("seed-only\tpriv-only", &[SeedOnly, PrivOnly]),
        ];
        for (text, formats) in cases {
            assert_eq!(MlKeyFormat::parse_list(text), formats, "{text:?}");
        }
    }

    #[test]
    fn the_first_writable_form_wins() {
        let seed = [7u8; 32];
        let mut options = EncodeOptions {
            output_formats: vec![MlKeyFormat::SeedOnly, MlKeyFormat::BarePriv],
            ..EncodeOptions::default()
        };
        assert!(matches!(
            Chosen::choose(&options, Some(&seed)),
            Ok(Chosen::SeedOnly(_))
        ));
        assert!(matches!(
            Chosen::choose(&options, None),
            Ok(Chosen::BarePriv)
        ));
        options.retain_seed = false;
        assert!(matches!(
            Chosen::choose(&options, Some(&seed)),
            Ok(Chosen::BarePriv)
        ));
        options.output_formats = vec![MlKeyFormat::SeedPriv];
        assert!(matches!(
            Chosen::choose(&options, Some(&seed)),
            Err(Error::NoOutputFormat)
        ));
        options.output_formats.clear();
        options.retain_seed = true;
        assert!(matches!(
            Chosen::choose(&options, Some(&seed)),
            Err(Error::NoOutputFormat)
        ));
    }
}
