//! Typed keys and their key files: PKCS#8 and SPKI, as DER and as PEM.

use alloc::string::String;
use alloc::vec::Vec;

use oxi_ssl_asn1::{BitString, OctetString, Reader, Tag, Writer};
use oxi_ssl_pkey::ec::{self, Curve};
use oxi_ssl_pkey::{ed448, ed25519, x448, x25519};
use zeroize::Zeroizing;

use crate::ec_der::{self, PointFormat};
use crate::{AlgorithmIdentifier, Error, KeyAlgorithm, PrivateKeyInfo, SubjectPublicKeyInfo};

const PRIVATE_KEY_LABEL: &str = "PRIVATE KEY";
const PUBLIC_KEY_LABEL: &str = "PUBLIC KEY";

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
        }
    }

    /// The key in a PrivateKeyInfo.
    ///
    /// The private key must be the one form its algorithm defines: an OCTET
    /// STRING inside the OCTET STRING for the RFC 8410 curves, an
    /// ECPrivateKey for EC. A v2 public key and attributes are read past, as
    /// OpenSSL reads past them.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownAlgorithm`] for an algorithm oxi-ssl does not
    /// implement, [`Error::InvalidParameters`], [`Error::ExplicitParameters`]
    /// or [`Error::UnsupportedCurve`] for parameters the algorithm does not
    /// take, [`Error::InvalidPrivateKey`] for a key of the wrong length or
    /// out of range, and [`Error::KeyMismatch`] for an EC key whose public
    /// key is not its own.
    pub fn from_pkcs8(info: &PrivateKeyInfo<'_>) -> Result<Self, Error> {
        let algorithm =
            KeyAlgorithm::from_oid(info.algorithm.oid()).ok_or(Error::UnknownAlgorithm)?;
        let key = match algorithm {
            KeyAlgorithm::X25519 => {
                Self::X25519(x25519::PrivateKey::from_bytes(curve_private_key(info)?))
            }
            KeyAlgorithm::X448 => {
                Self::X448(x448::PrivateKey::from_bytes(curve_private_key(info)?))
            }
            KeyAlgorithm::Ed25519 => {
                Self::Ed25519(ed25519::SigningKey::from_seed(curve_private_key(info)?))
            }
            KeyAlgorithm::Ed448 => {
                Self::Ed448(ed448::SigningKey::from_seed(curve_private_key(info)?))
            }
            KeyAlgorithm::Ec => {
                let curve = ec_der::named_curve(&info.algorithm)?;
                let decoded = ec_der::decode_private_key(curve, info.private_key)?;
                Self::Ec {
                    key: decoded.key,
                    point_format: decoded.point_format,
                    public_key_included: decoded.public_key_included,
                }
            }
        };
        Ok(key)
    }

    /// Reads PKCS#8 DER.
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKeyInfo::from_der`] and
    /// [`PrivateKey::from_pkcs8`].
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        Self::from_pkcs8(&PrivateKeyInfo::from_der(der)?)
    }

    /// Reads the first `PRIVATE KEY` block of PEM text.
    ///
    /// # Errors
    ///
    /// [`Error::Pem`] when the text does not decode,
    /// [`Error::MissingPemBlock`] when it has no `PRIVATE KEY` block, and
    /// the errors of [`PrivateKey::from_der`].
    pub fn from_pem(text: &[u8]) -> Result<Self, Error> {
        Self::from_der(&pem_block(text, PRIVATE_KEY_LABEL)?.contents)
    }

    /// Writes the key as a PrivateKeyInfo, v1 with no attributes, as OpenSSL
    /// writes it.
    pub fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.write(&0u64);
            write_algorithm(w, self.algorithm(), self.curve());
            // The privateKey OCTET STRING holds the algorithm's own DER,
            // written straight into it so no other buffer holds the key.
            w.constructed(Tag::OCTET_STRING, |w| match self {
                Self::X25519(key) => w.element(Tag::OCTET_STRING, key.as_bytes()),
                Self::X448(key) => w.element(Tag::OCTET_STRING, key.as_bytes()),
                Self::Ed25519(key) => w.element(Tag::OCTET_STRING, key.seed()),
                Self::Ed448(key) => w.element(Tag::OCTET_STRING, key.seed()),
                Self::Ec {
                    key,
                    point_format,
                    public_key_included,
                } => ec_der::encode_private_key(w, key, *point_format, *public_key_included),
            });
        });
    }

    /// The PKCS#8 DER, zeroized on drop.
    pub fn to_der(&self) -> Zeroizing<Vec<u8>> {
        let mut writer = Writer::new();
        self.encode(&mut writer);
        Zeroizing::new(writer.into_vec())
    }

    /// The PKCS#8 DER in a `PRIVATE KEY` PEM block, zeroized on drop.
    pub fn to_pem(&self) -> Zeroizing<String> {
        // `encode` sizes its string once, so it leaves no copy behind.
        Zeroizing::new(oxi_ssl_pem::encode(PRIVATE_KEY_LABEL, &self.to_der()))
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

/// A public key of any algorithm oxi-ssl reads from a key file.
///
/// It reads and writes SubjectPublicKeyInfo (RFC 5280, section 4.1.2.7) the
/// way OpenSSL 4.1 does, byte for byte.
#[derive(Clone, Debug, PartialEq, Eq)]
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
}

impl PublicKey {
    /// The key's algorithm.
    pub fn algorithm(&self) -> KeyAlgorithm {
        match self {
            Self::X25519(_) => KeyAlgorithm::X25519,
            Self::X448(_) => KeyAlgorithm::X448,
            Self::Ed25519(_) => KeyAlgorithm::Ed25519,
            Self::Ed448(_) => KeyAlgorithm::Ed448,
            Self::Ec { .. } => KeyAlgorithm::Ec,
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
        if algorithm == KeyAlgorithm::Ec {
            let curve = ec_der::named_curve(&spki.algorithm)?;
            let (key, point_format) = ec_der::decode_point(curve, bytes)?;
            return Ok(Self::Ec { key, point_format });
        }
        no_parameters(&spki.algorithm)?;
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
            KeyAlgorithm::Ec => return Err(Error::UnknownAlgorithm),
        };
        Ok(key)
    }

    /// Reads SubjectPublicKeyInfo DER.
    ///
    /// # Errors
    ///
    /// The errors of [`SubjectPublicKeyInfo::from_der`] and
    /// [`PublicKey::from_spki`].
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        Self::from_spki(&SubjectPublicKeyInfo::from_der(der)?)
    }

    /// Reads the first `PUBLIC KEY` block of PEM text.
    ///
    /// # Errors
    ///
    /// [`Error::Pem`] when the text does not decode,
    /// [`Error::MissingPemBlock`] when it has no `PUBLIC KEY` block, and the
    /// errors of [`PublicKey::from_der`].
    pub fn from_pem(text: &[u8]) -> Result<Self, Error> {
        Self::from_der(&pem_block(text, PUBLIC_KEY_LABEL)?.contents)
    }

    /// Writes the key as a SubjectPublicKeyInfo.
    pub fn encode(&self, writer: &mut Writer) {
        let point;
        let bytes: &[u8] = match self {
            Self::X25519(key) => key.as_bytes(),
            Self::X448(key) => key.as_bytes(),
            Self::Ed25519(key) => key.as_bytes(),
            Self::Ed448(key) => key.as_bytes(),
            Self::Ec { key, point_format } => {
                point = ec_der::encode_point(key, *point_format);
                &point
            }
        };
        writer.sequence(|w| {
            write_algorithm(w, self.algorithm(), self.curve());
            if let Ok(bits) = BitString::new(0, bytes) {
                w.write(&bits);
            }
        });
    }

    /// The SubjectPublicKeyInfo DER.
    pub fn to_der(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        self.encode(&mut writer);
        writer.into_vec()
    }

    /// The SubjectPublicKeyInfo DER in a `PUBLIC KEY` PEM block.
    pub fn to_pem(&self) -> String {
        oxi_ssl_pem::encode(PUBLIC_KEY_LABEL, &self.to_der())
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
fn curve_private_key<'a, const N: usize>(info: &PrivateKeyInfo<'a>) -> Result<&'a [u8; N], Error> {
    no_parameters(&info.algorithm)?;
    let mut reader = Reader::new(info.private_key);
    let key = reader.read::<OctetString>()?.as_bytes();
    reader.finish()?;
    key.try_into().map_err(|_| Error::InvalidPrivateKey)
}

fn public_bytes<const N: usize>(bytes: &[u8]) -> Result<&[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::InvalidPublicKey)
}

fn pem_block(text: &[u8], label: &str) -> Result<oxi_ssl_pem::Pem, Error> {
    oxi_ssl_pem::decode_all(text)?
        .into_iter()
        .find(|block| block.label == label)
        .ok_or(Error::MissingPemBlock)
}
