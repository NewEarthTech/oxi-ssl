//! Typed keys and their key files: PKCS#8 and SPKI, as DER and as PEM.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

use oxi_ssl_asn1::{BitString, OctetString, Reader, Tag, Writer, ber_to_der};
use oxi_ssl_pkey::ec::{self, Curve};
use oxi_ssl_pkey::{ed448, ed25519, ml_dsa, ml_kem, slh_dsa, x448, x25519};
use oxi_ssl_rand::Rng;
#[cfg(feature = "std")]
use oxi_ssl_rand::SystemRng;
use zeroize::Zeroizing;

use crate::ec_der::{self, PointFormat};
use crate::ml::{self, Chosen, SeededKey};
use crate::{
    AlgorithmIdentifier, DecodeOptions, EncodeOptions, Error, KeyAlgorithm, PrivateKeyInfo,
    SubjectPublicKeyInfo,
};

const PRIVATE_KEY_LABEL: &str = "PRIVATE KEY";
const PUBLIC_KEY_LABEL: &str = "PUBLIC KEY";

/// The IMPLICIT component of OneAsymmetricKey that BER can split into
/// segments: `publicKey [1] BIT STRING` (RFC 5958 section 2). The `[0]`
/// attributes need no hint: a SET OF is constructed in BER as in DER, and
/// leaving them unsorted keeps them in the order read.
const ONE_ASYMMETRIC_KEY_IMPLICIT: [(u32, Tag); 1] = [(1, Tag::BIT_STRING)];

/// The most DER a key file's BER may rewrite to. The largest key oxi-ssl
/// reads, RSA at 16,384 bits in PKCS#8, takes under 10 KiB.
const MAX_KEY_DER: usize = 1 << 20;

/// A private key of any algorithm oxi-ssl reads from a key file.
///
/// It reads and writes PKCS#8 (RFC 5208, RFC 5958) the way OpenSSL 4.1
/// does, byte for byte:
///
/// ```
/// use oxi_ssl_pkcs::{KeyAlgorithm, PrivateKey};
/// use oxi_ssl_pkey::ed25519::SigningKey;
///
/// let key = PrivateKey::from(SigningKey::from_seed(&[7; 32]));
/// let der = key.to_der();
/// let read = PrivateKey::from_der(&der)?;
/// assert_eq!(read.algorithm(), KeyAlgorithm::Ed25519);
/// assert_eq!(read.public_key(), key.public_key());
/// assert!(key.to_pem().starts_with("-----BEGIN PRIVATE KEY-----\n"));
/// # Ok::<(), oxi_ssl_pkcs::Error>(())
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub enum PrivateKey {
    /// An X25519 key.
    X25519(x25519::PrivateKey),
    /// An X448 key.
    X448(x448::PrivateKey),
    /// An Ed25519 key.
    Ed25519(ed25519::SigningKey),
    /// An Ed448 key.
    Ed448(ed448::SigningKey),
    /// An elliptic-curve key on a named curve.
    Ec {
        /// The key.
        key: ec::PrivateKey,
        /// The form the public key takes when written.
        point_format: PointFormat,
        /// Whether the ECPrivateKey carries the public key. OpenSSL writes
        /// it unless the key was read without one.
        public_key_included: bool,
    },
    /// An ML-KEM key, with its seed when it was made or read with one.
    MlKem(ml_kem::DecapsulationKey),
    /// An ML-DSA key, with its seed when it was made or read with one.
    MlDsa(ml_dsa::SigningKey),
    /// An SLH-DSA key.
    SlhDsa(slh_dsa::SigningKey),
}

impl PrivateKey {
    /// The key's algorithm.
    pub fn algorithm(&self) -> KeyAlgorithm {
        match self {
            Self::X25519(_) => KeyAlgorithm::X25519,
            Self::X448(_) => KeyAlgorithm::X448,
            Self::Ed25519(_) => KeyAlgorithm::Ed25519,
            Self::Ed448(_) => KeyAlgorithm::Ed448,
            Self::Ec { .. } => KeyAlgorithm::Ec,
            Self::MlKem(key) => KeyAlgorithm::MlKem(key.parameter_set()),
            Self::MlDsa(key) => KeyAlgorithm::MlDsa(key.parameter_set()),
            Self::SlhDsa(key) => KeyAlgorithm::SlhDsa(key.parameter_set()),
        }
    }

    /// The public half of the key.
    pub fn public_key(&self) -> PublicKey {
        match self {
            Self::X25519(key) => PublicKey::X25519(key.public_key()),
            Self::X448(key) => PublicKey::X448(key.public_key()),
            Self::Ed25519(key) => PublicKey::Ed25519(key.verifying_key()),
            Self::Ed448(key) => PublicKey::Ed448(key.verifying_key()),
            Self::Ec {
                key, point_format, ..
            } => PublicKey::Ec {
                key: *key.public_key(),
                point_format: *point_format,
            },
            Self::MlKem(key) => PublicKey::MlKem(key.encapsulation_key().clone()),
            Self::MlDsa(key) => PublicKey::MlDsa(key.verifying_key()),
            Self::SlhDsa(key) => PublicKey::SlhDsa(key.verifying_key()),
        }
    }

    /// The key in a PrivateKeyInfo, read with the default
    /// [`DecodeOptions`] and the operating system's generator for the
    /// ML-KEM pairwise test.
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKey::from_pkcs8_with`].
    #[cfg(feature = "std")]
    pub fn from_pkcs8(info: &PrivateKeyInfo<'_>) -> Result<Self, Error> {
        Self::from_pkcs8_with(info, &DecodeOptions::default(), &mut SystemRng)
    }

    /// The key in a PrivateKeyInfo.
    ///
    /// The private key must be a form its algorithm defines: an OCTET
    /// STRING inside the OCTET STRING for the RFC 8410 curves, an
    /// ECPrivateKey for EC, one of the [`MlKeyFormat`](crate::MlKeyFormat)
    /// forms that `options` enables for ML-KEM and ML-DSA, and the raw 4n
    /// bytes for SLH-DSA. A v2 public key and attributes are read past, as
    /// OpenSSL reads past them.
    ///
    /// An ML-KEM key loaded from its expanded form, without its seed, must
    /// pass a pairwise test, as OpenSSL's import does by default: it
    /// decapsulates an encapsulation of a fresh 32-byte message drawn from
    /// `rng`. No other key draws from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownAlgorithm`] for an algorithm oxi-ssl does not
    /// implement, [`Error::InvalidParameters`], [`Error::ExplicitParameters`]
    /// or [`Error::UnsupportedCurve`] for parameters the algorithm does not
    /// take, [`Error::InvalidPrivateKey`] for a key in no form, of the wrong
    /// length, or out of range, [`Error::FormatDisabled`] for an ML-KEM or
    /// ML-DSA form `options` leaves out, and [`Error::KeyMismatch`] for an
    /// EC key whose public key is not its own, an ML-KEM or ML-DSA key whose
    /// seed and expanded key disagree, an ML-KEM key that fails its pairwise
    /// test, or an SLH-DSA key whose PK.root does not match its seeds, and
    /// [`Error::Rng`] when `rng` fails.
    pub fn from_pkcs8_with(
        info: &PrivateKeyInfo<'_>,
        options: &DecodeOptions,
        rng: &mut impl Rng,
    ) -> Result<Self, Error> {
        let algorithm =
            KeyAlgorithm::from_oid(info.algorithm.oid()).ok_or(Error::UnknownAlgorithm)?;
        if algorithm != KeyAlgorithm::Ec {
            no_parameters(&info.algorithm)?;
        }
        let private_key = info.private_key;
        let key = match algorithm {
            KeyAlgorithm::X25519 => Self::X25519(x25519::PrivateKey::from_bytes(
                curve_private_key(private_key)?,
            )),
            KeyAlgorithm::X448 => Self::X448(x448::PrivateKey::from_bytes(curve_private_key(
                private_key,
            )?)),
            KeyAlgorithm::Ed25519 => Self::Ed25519(ed25519::SigningKey::from_seed(
                curve_private_key(private_key)?,
            )),
            KeyAlgorithm::Ed448 => Self::Ed448(ed448::SigningKey::from_seed(curve_private_key(
                private_key,
            )?)),
            KeyAlgorithm::Ec => {
                let curve = ec_der::named_curve(&info.algorithm)?;
                let decoded = ec_der::decode_private_key(curve, private_key)?;
                Self::Ec {
                    key: decoded.key,
                    point_format: decoded.point_format,
                    public_key_included: decoded.public_key_included,
                }
            }
            KeyAlgorithm::MlKem(set) => Self::MlKem(ml::decode(set, private_key, options, rng)?),
            KeyAlgorithm::MlDsa(set) => Self::MlDsa(ml::decode(set, private_key, options, rng)?),
            KeyAlgorithm::SlhDsa(set) => Self::SlhDsa(
                slh_dsa::SigningKey::from_bytes(set, private_key).map_err(|error| {
                    if matches!(error, slh_dsa::Error::RootMismatch) {
                        Error::KeyMismatch
                    } else {
                        Error::InvalidPrivateKey
                    }
                })?,
            ),
        };
        Ok(key)
    }

    /// Reads PKCS#8 DER with the default [`DecodeOptions`] and the
    /// operating system's generator for the ML-KEM pairwise test.
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKeyInfo::from_der`] and
    /// [`PrivateKey::from_pkcs8_with`].
    #[cfg(feature = "std")]
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        Self::from_der_with(der, &DecodeOptions::default(), &mut SystemRng)
    }

    /// Reads PKCS#8 DER, drawing from `rng` for the ML-KEM pairwise test.
    ///
    /// RFC 5958 section 2 asks readers to accept BER as well, so `der` may
    /// be in BER: it is rewritten as DER with [`oxi_ssl_asn1::ber_to_der`]
    /// before it is read.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when `der` is not BER, and the errors of
    /// [`PrivateKeyInfo::from_der`] and [`PrivateKey::from_pkcs8_with`].
    pub fn from_der_with(
        der: &[u8],
        options: &DecodeOptions,
        rng: &mut impl Rng,
    ) -> Result<Self, Error> {
        let der = ber_to_der(der, &ONE_ASYMMETRIC_KEY_IMPLICIT, MAX_KEY_DER)?;
        Self::from_pkcs8_with(&PrivateKeyInfo::from_der(&der)?, options, rng)
    }

    /// Reads the first `PRIVATE KEY` block of PEM text that decodes, with
    /// the default [`DecodeOptions`] and the operating system's generator
    /// for the ML-KEM pairwise test.
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKey::from_pem_with`].
    #[cfg(feature = "std")]
    pub fn from_pem(text: &[u8]) -> Result<Self, Error> {
        Self::from_pem_with(text, &DecodeOptions::default(), &mut SystemRng)
    }

    /// Reads the first `PRIVATE KEY` block of PEM text that decodes,
    /// drawing from `rng` for the ML-KEM pairwise test. Other blocks before
    /// it are skipped, as OpenSSL skips them.
    ///
    /// # Errors
    ///
    /// [`Error::MissingPemBlock`] when the text has no `PRIVATE KEY` block,
    /// [`Error::Pem`] with the first one's error when none decodes, and the
    /// errors of [`PrivateKey::from_der_with`].
    pub fn from_pem_with(
        text: &[u8],
        options: &DecodeOptions,
        rng: &mut impl Rng,
    ) -> Result<Self, Error> {
        Self::from_der_with(pem_block(text, PRIVATE_KEY_LABEL)?.contents(), options, rng)
    }

    /// Writes the key as a PrivateKeyInfo, v1 with no attributes, as
    /// OpenSSL writes it by default: an ML-KEM or ML-DSA key in `seed-priv`
    /// when it knows its seed and in `priv-only` when it does not.
    pub fn encode(&self, writer: &mut Writer) {
        self.write(writer, None);
    }

    /// Writes the key as a PrivateKeyInfo, an ML-KEM or ML-DSA key in the
    /// first form of `options` it can be written in. Other keys ignore
    /// `options`.
    ///
    /// # Errors
    ///
    /// [`Error::NoOutputFormat`] when an ML-KEM or ML-DSA key can be written
    /// in none of the forms. Nothing is written then.
    pub fn encode_with(&self, writer: &mut Writer, options: &EncodeOptions) -> Result<(), Error> {
        let seed = match self {
            Self::MlKem(key) => Some(key.seed_bytes()),
            Self::MlDsa(key) => Some(key.seed_bytes()),
            _ => None,
        };
        let chosen = seed.map(|seed| Chosen::choose(options, seed)).transpose()?;
        self.write(writer, chosen.as_ref());
        Ok(())
    }

    /// Writes the PrivateKeyInfo, with an ML-KEM or ML-DSA key in the
    /// `chosen` form, or in OpenSSL's default form when it is `None`.
    fn write(&self, writer: &mut Writer, chosen: Option<&Chosen<'_>>) {
        writer.sequence(|w| {
            w.write(&0u64);
            write_algorithm(w, self.algorithm(), self.curve());
            // The privateKey OCTET STRING holds the algorithm's own form,
            // written straight into it so no other buffer holds the key.
            match self {
                Self::X25519(key) => write_curve_private_key(w, key.as_bytes()),
                Self::X448(key) => write_curve_private_key(w, key.as_bytes()),
                Self::Ed25519(key) => write_curve_private_key(w, key.seed()),
                Self::Ed448(key) => write_curve_private_key(w, key.seed()),
                Self::Ec {
                    key,
                    point_format,
                    public_key_included,
                } => w.constructed(Tag::OCTET_STRING, |w| {
                    ec_der::encode_private_key(w, key, *point_format, *public_key_included);
                }),
                Self::MlKem(key) => ml::encode(w, key, chosen),
                Self::MlDsa(key) => ml::encode(w, key, chosen),
                Self::SlhDsa(key) => w.element(Tag::OCTET_STRING, &key.to_bytes()),
            }
        });
    }

    /// The PKCS#8 DER, zeroized on drop.
    pub fn to_der(&self) -> Zeroizing<Vec<u8>> {
        let mut writer = Writer::new();
        self.encode(&mut writer);
        Zeroizing::new(writer.into_vec())
    }

    /// The PKCS#8 DER written with `options`, zeroized on drop.
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKey::encode_with`].
    pub fn to_der_with(&self, options: &EncodeOptions) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut writer = Writer::new();
        self.encode_with(&mut writer, options)?;
        Ok(Zeroizing::new(writer.into_vec()))
    }

    /// The PKCS#8 DER in a `PRIVATE KEY` PEM block, zeroized on drop.
    pub fn to_pem(&self) -> Zeroizing<String> {
        oxi_ssl_pem::encode(PRIVATE_KEY_LABEL, &self.to_der())
    }

    /// The PKCS#8 DER written with `options` in a `PRIVATE KEY` PEM block,
    /// zeroized on drop.
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKey::encode_with`].
    pub fn to_pem_with(&self, options: &EncodeOptions) -> Result<Zeroizing<String>, Error> {
        let der = self.to_der_with(options)?;
        Ok(oxi_ssl_pem::encode(PRIVATE_KEY_LABEL, &der))
    }

    fn curve(&self) -> Option<Curve> {
        match self {
            Self::Ec { key, .. } => Some(key.curve()),
            _ => None,
        }
    }
}

impl From<x25519::PrivateKey> for PrivateKey {
    fn from(key: x25519::PrivateKey) -> Self {
        Self::X25519(key)
    }
}

impl From<x448::PrivateKey> for PrivateKey {
    fn from(key: x448::PrivateKey) -> Self {
        Self::X448(key)
    }
}

impl From<ed25519::SigningKey> for PrivateKey {
    fn from(key: ed25519::SigningKey) -> Self {
        Self::Ed25519(key)
    }
}

impl From<ed448::SigningKey> for PrivateKey {
    fn from(key: ed448::SigningKey) -> Self {
        Self::Ed448(key)
    }
}

/// An EC key with an uncompressed public key included, as `genpkey` writes.
impl From<ec::PrivateKey> for PrivateKey {
    fn from(key: ec::PrivateKey) -> Self {
        Self::Ec {
            key,
            point_format: PointFormat::Uncompressed,
            public_key_included: true,
        }
    }
}

impl From<ml_kem::DecapsulationKey> for PrivateKey {
    fn from(key: ml_kem::DecapsulationKey) -> Self {
        Self::MlKem(key)
    }
}

impl From<ml_dsa::SigningKey> for PrivateKey {
    fn from(key: ml_dsa::SigningKey) -> Self {
        Self::MlDsa(key)
    }
}

impl From<slh_dsa::SigningKey> for PrivateKey {
    fn from(key: slh_dsa::SigningKey) -> Self {
        Self::SlhDsa(key)
    }
}

/// A public key of any algorithm oxi-ssl reads from a key file.
///
/// It reads and writes SubjectPublicKeyInfo (RFC 5280, section 4.1.2.7) the
/// way OpenSSL 4.1 does, byte for byte. Two keys are equal when they would
/// be written the same.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum PublicKey {
    /// An X25519 key.
    X25519(x25519::PublicKey),
    /// An X448 key.
    X448(x448::PublicKey),
    /// An Ed25519 key.
    Ed25519(ed25519::VerifyingKey),
    /// An Ed448 key.
    Ed448(ed448::VerifyingKey),
    /// An elliptic-curve key on a named curve.
    Ec {
        /// The key.
        key: ec::PublicKey,
        /// The form the point takes when written.
        point_format: PointFormat,
    },
    /// An ML-KEM encapsulation key.
    MlKem(ml_kem::EncapsulationKey),
    /// An ML-DSA key.
    MlDsa(ml_dsa::VerifyingKey),
    /// An SLH-DSA key.
    SlhDsa(slh_dsa::VerifyingKey),
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.algorithm() == other.algorithm() && self.key_bytes() == other.key_bytes()
    }
}

impl Eq for PublicKey {}

impl PublicKey {
    /// The key's algorithm.
    pub fn algorithm(&self) -> KeyAlgorithm {
        match self {
            Self::X25519(_) => KeyAlgorithm::X25519,
            Self::X448(_) => KeyAlgorithm::X448,
            Self::Ed25519(_) => KeyAlgorithm::Ed25519,
            Self::Ed448(_) => KeyAlgorithm::Ed448,
            Self::Ec { .. } => KeyAlgorithm::Ec,
            Self::MlKem(key) => KeyAlgorithm::MlKem(key.parameter_set()),
            Self::MlDsa(key) => KeyAlgorithm::MlDsa(key.parameter_set()),
            Self::SlhDsa(key) => KeyAlgorithm::SlhDsa(key.parameter_set()),
        }
    }

    /// The key in a SubjectPublicKeyInfo.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownAlgorithm`] for an algorithm oxi-ssl does not
    /// implement, [`Error::InvalidParameters`], [`Error::ExplicitParameters`]
    /// or [`Error::UnsupportedCurve`] for parameters the algorithm does not
    /// take, and [`Error::InvalidPublicKey`] for a key of the wrong length,
    /// a BIT STRING with unused bits, or an Ed25519, Ed448, or EC key that is
    /// not a point on its curve.
    pub fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, Error> {
        let algorithm =
            KeyAlgorithm::from_oid(spki.algorithm.oid()).ok_or(Error::UnknownAlgorithm)?;
        let bits = &spki.subject_public_key;
        if bits.unused_bits() != 0 {
            return Err(Error::InvalidPublicKey);
        }
        let bytes = bits.as_bytes();
        if algorithm != KeyAlgorithm::Ec {
            no_parameters(&spki.algorithm)?;
        }
        let key = match algorithm {
            KeyAlgorithm::X25519 => {
                Self::X25519(x25519::PublicKey::from_bytes(public_bytes(bytes)?))
            }
            KeyAlgorithm::X448 => Self::X448(x448::PublicKey::from_bytes(public_bytes(bytes)?)),
            KeyAlgorithm::Ed25519 => ed25519::VerifyingKey::from_bytes(public_bytes(bytes)?)
                .map(Self::Ed25519)
                .map_err(|_| Error::InvalidPublicKey)?,
            KeyAlgorithm::Ed448 => ed448::VerifyingKey::from_bytes(public_bytes(bytes)?)
                .map(Self::Ed448)
                .map_err(|_| Error::InvalidPublicKey)?,
            KeyAlgorithm::Ec => {
                let curve = ec_der::named_curve(&spki.algorithm)?;
                let (key, point_format) = ec_der::decode_point(curve, bytes)?;
                Self::Ec { key, point_format }
            }
            KeyAlgorithm::MlKem(set) => ml_kem::EncapsulationKey::from_bytes(set, bytes)
                .map(Self::MlKem)
                .map_err(|_| Error::InvalidPublicKey)?,
            KeyAlgorithm::MlDsa(set) => ml_dsa::VerifyingKey::from_bytes(set, bytes)
                .map(Self::MlDsa)
                .map_err(|_| Error::InvalidPublicKey)?,
            KeyAlgorithm::SlhDsa(set) => slh_dsa::VerifyingKey::from_bytes(set, bytes)
                .map(Self::SlhDsa)
                .map_err(|_| Error::InvalidPublicKey)?,
        };
        Ok(key)
    }

    /// Reads SubjectPublicKeyInfo DER. BER is accepted as well, as it is
    /// for a private key: it is rewritten as DER with
    /// [`oxi_ssl_asn1::ber_to_der`] before it is read.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when `der` is not BER, and the errors of
    /// [`SubjectPublicKeyInfo::from_der`] and [`PublicKey::from_spki`].
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let der = ber_to_der(der, &[], MAX_KEY_DER)?;
        Self::from_spki(&SubjectPublicKeyInfo::from_der(&der)?)
    }

    /// Reads the first `PUBLIC KEY` block of PEM text that decodes. Other
    /// blocks before it are skipped, as OpenSSL skips them.
    ///
    /// # Errors
    ///
    /// [`Error::MissingPemBlock`] when the text has no `PUBLIC KEY` block,
    /// [`Error::Pem`] with the first one's error when none decodes, and the
    /// errors of [`PublicKey::from_der`].
    pub fn from_pem(text: &[u8]) -> Result<Self, Error> {
        Self::from_der(pem_block(text, PUBLIC_KEY_LABEL)?.contents())
    }

    /// Writes the key as a SubjectPublicKeyInfo.
    pub fn encode(&self, writer: &mut Writer) {
        let bytes = self.key_bytes();
        writer.sequence(|w| {
            write_algorithm(w, self.algorithm(), self.curve());
            if let Ok(bits) = BitString::new(0, &bytes) {
                w.write(&bits);
            }
        });
    }

    /// The contents of the subjectPublicKey BIT STRING.
    fn key_bytes(&self) -> Cow<'_, [u8]> {
        match self {
            Self::X25519(key) => Cow::Borrowed(key.as_bytes()),
            Self::X448(key) => Cow::Borrowed(key.as_bytes()),
            Self::Ed25519(key) => Cow::Borrowed(key.as_bytes()),
            Self::Ed448(key) => Cow::Borrowed(key.as_bytes()),
            Self::Ec { key, point_format } => Cow::Owned(ec_der::encode_point(key, *point_format)),
            Self::MlKem(key) => Cow::Borrowed(key.as_bytes()),
            Self::MlDsa(key) => Cow::Borrowed(key.as_bytes()),
            Self::SlhDsa(key) => Cow::Borrowed(key.as_bytes()),
        }
    }

    /// The SubjectPublicKeyInfo DER.
    pub fn to_der(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        self.encode(&mut writer);
        writer.into_vec()
    }

    /// The SubjectPublicKeyInfo DER in a `PUBLIC KEY` PEM block.
    pub fn to_pem(&self) -> String {
        let mut pem = oxi_ssl_pem::encode(PUBLIC_KEY_LABEL, &self.to_der());
        core::mem::take(&mut *pem)
    }

    fn curve(&self) -> Option<Curve> {
        match self {
            Self::Ec { key, .. } => Some(key.curve()),
            _ => None,
        }
    }
}

impl From<x25519::PublicKey> for PublicKey {
    fn from(key: x25519::PublicKey) -> Self {
        Self::X25519(key)
    }
}

impl From<x448::PublicKey> for PublicKey {
    fn from(key: x448::PublicKey) -> Self {
        Self::X448(key)
    }
}

impl From<ed25519::VerifyingKey> for PublicKey {
    fn from(key: ed25519::VerifyingKey) -> Self {
        Self::Ed25519(key)
    }
}

impl From<ed448::VerifyingKey> for PublicKey {
    fn from(key: ed448::VerifyingKey) -> Self {
        Self::Ed448(key)
    }
}

/// An EC key with an uncompressed point, as `genpkey` writes.
impl From<ec::PublicKey> for PublicKey {
    fn from(key: ec::PublicKey) -> Self {
        Self::Ec {
            key,
            point_format: PointFormat::Uncompressed,
        }
    }
}

impl From<ml_kem::EncapsulationKey> for PublicKey {
    fn from(key: ml_kem::EncapsulationKey) -> Self {
        Self::MlKem(key)
    }
}

impl From<ml_dsa::VerifyingKey> for PublicKey {
    fn from(key: ml_dsa::VerifyingKey) -> Self {
        Self::MlDsa(key)
    }
}

impl From<slh_dsa::VerifyingKey> for PublicKey {
    fn from(key: slh_dsa::VerifyingKey) -> Self {
        Self::SlhDsa(key)
    }
}

/// Writes the algorithm identifier of a key: the algorithm's identifier,
/// with the named curve as parameters for EC and no parameters otherwise
/// (RFC 8410, section 3; RFC 5480, section 2.1.1).
fn write_algorithm(writer: &mut Writer, algorithm: KeyAlgorithm, curve: Option<Curve>) {
    writer.sequence(|w| {
        w.write(&algorithm.oid());
        if let Some(curve) = curve {
            ec_der::write_parameters(w, curve);
        }
    });
}

fn no_parameters(algorithm: &AlgorithmIdentifier<'_>) -> Result<(), Error> {
    match algorithm.parameters() {
        None => Ok(()),
        Some(_) => Err(Error::InvalidParameters),
    }
}

/// The private key of an RFC 8410 curve: `CurvePrivateKey ::= OCTET STRING`
/// inside the privateKey OCTET STRING, of the curve's key length.
fn curve_private_key<const N: usize>(private_key: &[u8]) -> Result<&[u8; N], Error> {
    let mut reader = Reader::new(private_key);
    let key = reader.read::<OctetString>()?.as_bytes();
    reader.finish()?;
    key.try_into().map_err(|_| Error::InvalidPrivateKey)
}

/// Writes the privateKey OCTET STRING of an RFC 8410 curve key.
fn write_curve_private_key(writer: &mut Writer, key: &[u8]) {
    writer.constructed(Tag::OCTET_STRING, |w| w.element(Tag::OCTET_STRING, key));
}

fn public_bytes<const N: usize>(bytes: &[u8]) -> Result<&[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::InvalidPublicKey)
}

/// The first block of `text` labeled `label` that decodes, read as OpenSSL
/// reads a key file.
fn pem_block(text: &[u8], label: &str) -> Result<oxi_ssl_pem::Pem, Error> {
    oxi_ssl_pem::decode_labeled(text, label).map_err(|err| match err {
        oxi_ssl_pem::Error::NoBlock => Error::MissingPemBlock,
        err => Error::Pem(err),
    })
}
