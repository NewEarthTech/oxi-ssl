//! Typed keys and their key files: PKCS#8, encrypted PKCS#8, and SPKI for
//! every algorithm, SEC1 for EC keys, and PKCS#1 for RSA keys, as DER and as
//! PEM.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

use oxi_ssl_asn1::{
    BitString, Null, OctetString, Reader, Tag, Writer, ber_to_der, ber_to_der_prefix,
};
use oxi_ssl_pkey::dh;
use oxi_ssl_pkey::ec::{self, Curve};
use oxi_ssl_pkey::rsa::{RsaPrivateKey, RsaPublicKey};
use oxi_ssl_pkey::{ed448, ed25519, ml_dsa, ml_kem, slh_dsa, x448, x25519};
use oxi_ssl_rand::Rng;
#[cfg(feature = "std")]
use oxi_ssl_rand::SystemRng;
use zeroize::Zeroizing;

use crate::dh_der::{self, DhForm, DhParameters, Pkcs3, X942};
use crate::ec_der::{self, PointFormat};
use crate::encrypted::Padding;
use crate::ml::{self, Chosen, SeededKey};
use crate::pkcs12::EncryptionScheme;
use crate::rsa_der;
use crate::traditional::{self, DekInfo, PemCipher};
use crate::{
    AlgorithmIdentifier, DecodeOptions, EncodeOptions, EncryptOptions, EncryptedPrivateKeyInfo,
    Error, KeyAlgorithm, Pbes2Parameters, PrivateKeyInfo, RsaPssParameters, SubjectPublicKeyInfo,
};

const PRIVATE_KEY_LABEL: &str = "PRIVATE KEY";
const PUBLIC_KEY_LABEL: &str = "PUBLIC KEY";
const ENCRYPTED_PRIVATE_KEY_LABEL: &str = "ENCRYPTED PRIVATE KEY";
const EC_PRIVATE_KEY_LABEL: &str = "EC PRIVATE KEY";
const RSA_PRIVATE_KEY_LABEL: &str = "RSA PRIVATE KEY";
const RSA_PUBLIC_KEY_LABEL: &str = "RSA PUBLIC KEY";

/// The IMPLICIT component of OneAsymmetricKey that BER can split into
/// segments: `publicKey [1] BIT STRING` (RFC 5958 section 2). The `[0]`
/// attributes need no hint: a SET OF is constructed in BER as in DER, and
/// leaving them unsorted keeps them in the order read.
const ONE_ASYMMETRIC_KEY_IMPLICIT: [(u32, Tag); 1] = [(1, Tag::BIT_STRING)];

/// The most DER a key file's BER may rewrite to. The largest key oxi-ssl
/// reads, RSA at 16,384 bits in PKCS#8, takes under 10 KiB.
const MAX_KEY_DER: usize = 1 << 20;

/// What a key's AlgorithmIdentifier carries besides the identifier: nothing
/// (RFC 8410 and the post-quantum keys), NULL (`rsaEncryption`, RFC 3279
/// section 2.3.1), a named curve (RFC 5480), or an RSA-PSS key's optional
/// RSASSA-PSS-params (RFC 4055 section 3.1).
#[derive(Clone, Copy)]
enum Parameters {
    Absent,
    Null,
    Curve(Curve),
    Pss(Option<RsaPssParameters>),
}

impl Parameters {
    /// The parameters `algorithm` takes, read from `identifier`, whose
    /// nested DER sits one level below `depth`.
    fn decode(
        algorithm: KeyAlgorithm,
        identifier: &AlgorithmIdentifier<'_>,
        depth: &Reader<'_>,
    ) -> Result<Self, Error> {
        match (algorithm, identifier.parameters()) {
            (KeyAlgorithm::Ec, _) => ec_der::named_curve(identifier).map(Self::Curve),
            (KeyAlgorithm::Rsa, Some([0x05, 0x00])) => Ok(Self::Null),
            (KeyAlgorithm::RsaPss, None) => Ok(Self::Pss(None)),
            (KeyAlgorithm::RsaPss, Some(der)) => {
                RsaPssParameters::decode(der, depth).map(|p| Self::Pss(Some(p)))
            }
            (KeyAlgorithm::Rsa, _) | (_, Some(_)) => Err(Error::InvalidParameters),
            (_, None) => Ok(Self::Absent),
        }
    }

    fn encode(self, writer: &mut Writer) {
        match self {
            Self::Absent | Self::Pss(None) => {}
            Self::Null => writer.write(&Null),
            Self::Curve(curve) => ec_der::write_parameters(writer, curve),
            Self::Pss(Some(parameters)) => parameters.encode(writer),
        }
    }
}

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
    /// An RSA key under `rsaEncryption`.
    Rsa(RsaPrivateKey),
    /// An RSA key restricted to RSASSA-PSS signatures.
    RsaPss {
        /// The key.
        key: RsaPrivateKey,
        /// The restrictions on its signatures, or `None` for a key whose
        /// identifier carries no parameters.
        parameters: Option<RsaPssParameters>,
    },
    /// A finite-field Diffie-Hellman key under `dhKeyAgreement`, with
    /// PKCS #3 parameters.
    Dh(Pkcs3<dh::PrivateKey>),
    /// A finite-field Diffie-Hellman key under `dhpublicnumber`, with X9.42
    /// parameters.
    Dhx(X942<dh::PrivateKey>),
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
            Self::Rsa(_) => KeyAlgorithm::Rsa,
            Self::RsaPss { .. } => KeyAlgorithm::RsaPss,
            Self::Dh(_) => KeyAlgorithm::Dh,
            Self::Dhx(_) => KeyAlgorithm::Dhx,
        }
    }

    /// The DH key, of a DH or DHX private key, to agree a secret with, and
    /// `None` for every other key.
    pub fn dh_key(&self) -> Option<&dh::PrivateKey> {
        match self {
            Self::Dh(key) => Some(key.get()),
            Self::Dhx(key) => Some(key.get()),
            _ => None,
        }
    }

    /// The RSA key to decrypt and decapsulate with: an `rsaEncryption` key's
    /// own, and `None` for every other key. An RSA-PSS key is restricted to
    /// signatures, so it has none: OpenSSL refuses to decrypt or decapsulate
    /// with one ("operation not supported for this keytype").
    pub fn rsa_decryption_key(&self) -> Option<&RsaPrivateKey> {
        match self {
            Self::Rsa(key) => Some(key),
            _ => None,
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
            Self::Rsa(key) => PublicKey::Rsa(key.public_key().clone()),
            Self::RsaPss { key, parameters } => PublicKey::RsaPss {
                key: key.public_key().clone(),
                parameters: *parameters,
            },
            Self::Dh(key) => PublicKey::Dh(dh_der::public_of_pkcs3(key)),
            Self::Dhx(key) => PublicKey::Dhx(dh_der::public_of_x942(key)),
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
    /// ECPrivateKey for EC, an RSAPrivateKey for RSA and RSA-PSS, one of the
    /// [`MlKeyFormat`](crate::MlKeyFormat) forms that `options` enables for
    /// ML-KEM and ML-DSA, and the raw 4n bytes for SLH-DSA. A v2 public key
    /// and attributes are read past, as OpenSSL reads past them.
    ///
    /// An ML-KEM key loaded from its expanded form, without its seed, must
    /// pass a pairwise test, as OpenSSL's import does by default: it
    /// decapsulates an encapsulation of a fresh 32-byte message drawn from
    /// `rng`. No other key draws from `rng`. An RSA key, of two primes or
    /// more, is read as OpenSSL reads one
    /// ([`RsaPrivateKey::read_components`]): one whose values do not fit
    /// together is kept, with its first problem.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownAlgorithm`] for an algorithm oxi-ssl does not
    /// implement, [`Error::InvalidParameters`], [`Error::ExplicitParameters`]
    /// or [`Error::UnsupportedCurve`] for parameters the algorithm does not
    /// take, [`Error::InvalidPrivateKey`] for a key in no form, of the wrong
    /// length, or out of range, an RSA value that is negative or longer than
    /// the modulus allows, [`Error::FormatDisabled`] for an ML-KEM or
    /// ML-DSA form `options` leaves out, and [`Error::KeyMismatch`] for an
    /// EC key whose public key is not its own, an ML-KEM or ML-DSA key whose
    /// seed and expanded key disagree, an ML-KEM key that fails its pairwise
    /// test, or an SLH-DSA key whose PK.root does not match its seeds,
    /// [`Error::Rsa`] for an RSA key the RSA module cannot hold, and
    /// [`Error::Rng`] when `rng` fails.
    pub fn from_pkcs8_with(
        info: &PrivateKeyInfo<'_>,
        options: &DecodeOptions,
        rng: &mut impl Rng,
    ) -> Result<Self, Error> {
        Self::from_info(info, &Reader::new(&[]), options, rng)
    }

    /// [`PrivateKey::from_pkcs8_with`] with the private key's DER read one
    /// level below `depth`, the reader over the PrivateKeyInfo's fields, so
    /// nesting counts on through every DER inside an OCTET STRING.
    fn from_info(
        info: &PrivateKeyInfo<'_>,
        depth: &Reader<'_>,
        options: &DecodeOptions,
        rng: &mut impl Rng,
    ) -> Result<Self, Error> {
        let algorithm =
            KeyAlgorithm::from_oid(info.algorithm.oid()).ok_or(Error::UnknownAlgorithm)?;
        if matches!(algorithm, KeyAlgorithm::Dh | KeyAlgorithm::Dhx) {
            let parameters = dh_parameters(algorithm, &info.algorithm, depth, options)?;
            return Ok(
                match dh_der::decode_private_key(parameters, info.private_key, depth)? {
                    DhForm::Pkcs3(key) => Self::Dh(key),
                    DhForm::X942(key) => Self::Dhx(key),
                },
            );
        }
        let parameters = Parameters::decode(algorithm, &info.algorithm, depth)?;
        let private_key = info.private_key;
        let key = match (algorithm, parameters) {
            (KeyAlgorithm::X25519, _) => Self::X25519(x25519::PrivateKey::from_bytes(
                curve_private_key(private_key, depth)?,
            )),
            (KeyAlgorithm::X448, _) => Self::X448(x448::PrivateKey::from_bytes(curve_private_key(
                private_key,
                depth,
            )?)),
            (KeyAlgorithm::Ed25519, _) => Self::Ed25519(ed25519::SigningKey::from_seed(
                curve_private_key(private_key, depth)?,
            )),
            (KeyAlgorithm::Ed448, _) => Self::Ed448(ed448::SigningKey::from_seed(
                curve_private_key(private_key, depth)?,
            )),
            (KeyAlgorithm::Ec, Parameters::Curve(curve)) => {
                let mut inner = depth.encapsulated(private_key)?;
                let decoded = ec_der::decode_private_key(Some(curve), &mut inner)?;
                inner.finish()?;
                Self::Ec {
                    key: decoded.key,
                    point_format: decoded.point_format,
                    public_key_included: decoded.public_key_included,
                }
            }
            (KeyAlgorithm::MlKem(set), _) => {
                Self::MlKem(ml::decode(set, private_key, depth, options, rng)?)
            }
            (KeyAlgorithm::MlDsa(set), _) => {
                Self::MlDsa(ml::decode(set, private_key, depth, options, rng)?)
            }
            (KeyAlgorithm::SlhDsa(set), _) => Self::SlhDsa(
                slh_dsa::SigningKey::from_bytes(set, private_key).map_err(|error| {
                    if matches!(error, slh_dsa::Error::RootMismatch) {
                        Error::KeyMismatch
                    } else {
                        Error::InvalidPrivateKey
                    }
                })?,
            ),
            (KeyAlgorithm::Rsa, _) => Self::Rsa(rsa_private_key(private_key, depth)?),
            (KeyAlgorithm::RsaPss, Parameters::Pss(parameters)) => Self::RsaPss {
                key: rsa_private_key(private_key, depth)?,
                parameters,
            },
            // DH and DHX keys were read above, with their parameters.
            (KeyAlgorithm::Ec | KeyAlgorithm::RsaPss | KeyAlgorithm::Dh | KeyAlgorithm::Dhx, _) => {
                return Err(Error::InvalidParameters);
            }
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
        let mut reader = Reader::new(&der);
        let (info, depth) = PrivateKeyInfo::decode_fields(&mut reader)?;
        reader.finish()?;
        Self::from_info(&info, &depth, options, rng)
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
            match self {
                Self::Dh(key) => write_dh_algorithm(w, KeyAlgorithm::Dh, |w| {
                    dh_der::encode_pkcs3_parameters(w, key);
                }),
                Self::Dhx(key) => write_dh_algorithm(w, KeyAlgorithm::Dhx, |w| {
                    dh_der::encode_x942_parameters(w, key);
                }),
                _ => write_algorithm(w, self.algorithm(), self.parameters()),
            }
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
                    ec_der::encode_private_key(w, key, *point_format, *public_key_included, false);
                }),
                Self::MlKem(key) => ml::encode(w, key, chosen),
                Self::MlDsa(key) => ml::encode(w, key, chosen),
                Self::SlhDsa(key) => w.element(Tag::OCTET_STRING, &key.to_bytes()),
                Self::Rsa(key) | Self::RsaPss { key, .. } => {
                    w.constructed(Tag::OCTET_STRING, |w| rsa_der::encode_private_key(w, key));
                }
                Self::Dh(key) => dh_der::encode_private_key(w, key.get()),
                Self::Dhx(key) => dh_der::encode_private_key(w, key.get()),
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

    fn parameters(&self) -> Parameters {
        match self {
            Self::Ec { key, .. } => Parameters::Curve(key.curve()),
            Self::Rsa(_) => Parameters::Null,
            Self::RsaPss { parameters, .. } => Parameters::Pss(*parameters),
            _ => Parameters::Absent,
        }
    }

    /// Reads an encrypted PKCS#8 key, an EncryptedPrivateKeyInfo, with the
    /// default [`DecodeOptions`] and the operating system's generator for
    /// the ML-KEM pairwise test.
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKey::from_encrypted_der_with`].
    #[cfg(feature = "std")]
    pub fn from_encrypted_der(der: &[u8], passphrase: &[u8]) -> Result<Self, Error> {
        Self::from_encrypted_der_with(der, passphrase, &DecodeOptions::default(), &mut SystemRng)
    }

    /// Reads an encrypted PKCS#8 key (RFC 5958, section 3), decrypting it
    /// with `passphrase`, taken as bytes, then reading the PrivateKeyInfo
    /// inside as [`PrivateKey::from_der_with`] does.
    ///
    /// The file and the decrypted PrivateKeyInfo may each be BER, as for
    /// [`PrivateKey::from_der_with`]. The decrypted bytes stay in wiped
    /// buffers, and the DER inside them is read with the nesting count of
    /// the file around it.
    ///
    /// ```
    /// use oxi_ssl_pkcs::{EncryptOptions, PrivateKey};
    /// use oxi_ssl_pkey::ed25519::SigningKey;
    /// use oxi_ssl_rand::SystemRng;
    ///
    /// let key = PrivateKey::from(SigningKey::from_seed(&[7; 32]));
    /// let der = key.to_encrypted_der(b"passphrase", &EncryptOptions::default(), &mut SystemRng)?;
    /// let read = PrivateKey::from_encrypted_der(&der, b"passphrase")?;
    /// assert_eq!(read.public_key(), key.public_key());
    /// assert!(PrivateKey::from_encrypted_der(&der, b"wrong").is_err());
    /// # Ok::<(), oxi_ssl_pkcs::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when `der` is not an EncryptedPrivateKeyInfo, the
    /// errors of [`EncryptedPrivateKeyInfo::decrypt`], so
    /// [`Error::UnsupportedEncryption`] for a scheme oxi-ssl lacks,
    /// [`Error::TooManyIterations`] for more PBKDF2 iterations, or of
    /// scrypt's N r p, than `options.max_iterations`, checked before
    /// anything is derived, and
    /// [`Error::DecryptionFailed`] for a wrong passphrase, which is also the
    /// error for every failure once the decryption has run: padding that
    /// does not check or does not end where the PrivateKeyInfo does,
    /// decrypted bytes that are not a PrivateKeyInfo, and a key inside that
    /// [`PrivateKey::from_pkcs8_with`] refuses. A tampered ciphertext so
    /// shows neither by the error nor by the time taken whether its padding
    /// checked: the key inside is read either way. PBES2 carries no
    /// integrity check, though: the DER reader stops at the first byte that
    /// does not parse, so whoever can alter a ciphertext and time its
    /// reading learns how far the decrypted bytes parse.
    pub fn from_encrypted_der_with(
        der: &[u8],
        passphrase: &[u8],
        options: &DecodeOptions,
        rng: &mut impl Rng,
    ) -> Result<Self, Error> {
        let der = EncryptedPrivateKeyInfo::ber_to_der(der, MAX_KEY_DER)?;
        let mut reader = Reader::new(&der);
        let (encrypted, depth) = EncryptedPrivateKeyInfo::decode_fields(&mut reader)?;
        reader.finish()?;
        let scheme = EncryptionScheme::decode_at(&encrypted.algorithm, &depth)?;
        scheme.check(encrypted.encrypted_data, options.max_iterations)?;
        let (plaintext, padding) = scheme.decrypt(encrypted.encrypted_data, Some(passphrase));
        // The PrivateKeyInfo is read as far as its own encoding goes, never
        // as far as the padding says, and the key inside it whether or not
        // the padding checks and ends it there, so neither the time taken
        // nor the error tells the padding's verdict: every failure from here
        // on is the one a wrong passphrase gives.
        let read = ber_to_der_prefix(&plaintext, &ONE_ASYMMETRIC_KEY_IMPLICIT, MAX_KEY_DER).ok();
        let ends = padding.ends_at(read.as_ref().map_or(0, |(_, len)| *len));
        let key = read.ok_or(Error::DecryptionFailed).and_then(|(der, _)| {
            let mut inner = depth.encapsulated(&der)?;
            let (info, info_depth) = PrivateKeyInfo::decode_fields(&mut inner)?;
            Self::from_info(&info, &info_depth, options, rng)
        });
        match key {
            Ok(key) if bool::from(ends) => Ok(key),
            _ => Err(Error::DecryptionFailed),
        }
    }

    /// Reads the first `ENCRYPTED PRIVATE KEY` block of PEM text that
    /// decodes, with the default [`DecodeOptions`] and the operating
    /// system's generator for the ML-KEM pairwise test.
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKey::from_encrypted_pem_with`].
    #[cfg(feature = "std")]
    pub fn from_encrypted_pem(text: &[u8], passphrase: &[u8]) -> Result<Self, Error> {
        Self::from_encrypted_pem_with(text, passphrase, &DecodeOptions::default(), &mut SystemRng)
    }

    /// Reads the first `ENCRYPTED PRIVATE KEY` block of PEM text that
    /// decodes, as [`PrivateKey::from_encrypted_der_with`] reads DER.
    ///
    /// # Errors
    ///
    /// [`Error::MissingPemBlock`] when the text has no `ENCRYPTED PRIVATE
    /// KEY` block, [`Error::Pem`] with the first one's error when none
    /// decodes, and the errors of [`PrivateKey::from_encrypted_der_with`].
    pub fn from_encrypted_pem_with(
        text: &[u8],
        passphrase: &[u8],
        options: &DecodeOptions,
        rng: &mut impl Rng,
    ) -> Result<Self, Error> {
        let block = pem_block(text, ENCRYPTED_PRIVATE_KEY_LABEL)?;
        Self::from_encrypted_der_with(block.contents(), passphrase, options, rng)
    }

    /// The key's default PKCS#8 encoding, encrypted under `passphrase` with
    /// PBES2 as `options` sets it, and a fresh salt and IV from `rng`: the
    /// DER of an EncryptedPrivateKeyInfo, as `openssl pkcs8 -topk8` writes
    /// it. The plaintext is wiped once encrypted.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] when `rng` fails, and the errors of
    /// [`EncryptedPrivateKeyInfo::encrypt`].
    pub fn to_encrypted_der(
        &self,
        passphrase: &[u8],
        options: &EncryptOptions,
        rng: &mut impl Rng,
    ) -> Result<Vec<u8>, Error> {
        let parameters = Pbes2Parameters::generate(options, rng)?;
        EncryptedPrivateKeyInfo::encrypt(&self.to_der(), passphrase, &parameters)
    }

    /// [`PrivateKey::to_encrypted_der`] in an `ENCRYPTED PRIVATE KEY` PEM
    /// block.
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKey::to_encrypted_der`].
    pub fn to_encrypted_pem(
        &self,
        passphrase: &[u8],
        options: &EncryptOptions,
        rng: &mut impl Rng,
    ) -> Result<String, Error> {
        let der = self.to_encrypted_der(passphrase, options, rng)?;
        let mut pem = oxi_ssl_pem::encode(ENCRYPTED_PRIVATE_KEY_LABEL, &der);
        Ok(core::mem::take(&mut *pem))
    }

    /// Reads a bare SEC1 ECPrivateKey (RFC 5915), the form OpenSSL calls
    /// traditional: `pkey -traditional`, `ec`, and OpenSSL 3.5's
    /// `genpkey -outform DER` write it. The `[0]` parameters must name the
    /// curve, and the `[1]` public key, when present, must be the scalar's.
    /// BER is accepted, as for PKCS#8.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when `der` is not an ECPrivateKey,
    /// [`Error::UnsupportedVersion`] for a version other than 1,
    /// [`Error::InvalidParameters`] when the parameters are missing or are
    /// not a named curve, [`Error::ExplicitParameters`] and
    /// [`Error::UnsupportedCurve`] as for PKCS#8, [`Error::InvalidPrivateKey`]
    /// for a scalar out of range, and [`Error::InvalidPublicKey`] or
    /// [`Error::KeyMismatch`] for a public key that is not a point or not
    /// the scalar's.
    pub fn from_sec1_der(der: &[u8]) -> Result<Self, Error> {
        let der = ber_to_der(der, &[], MAX_KEY_DER)?;
        let mut reader = Reader::new(&der);
        let decoded = ec_der::decode_private_key(None, &mut reader)?;
        reader.finish()?;
        Ok(Self::Ec {
            key: decoded.key,
            point_format: decoded.point_format,
            public_key_included: decoded.public_key_included,
        })
    }

    /// Reads the first `EC PRIVATE KEY` block of PEM text that decodes.
    ///
    /// # Errors
    ///
    /// [`Error::MissingPemBlock`] when the text has no `EC PRIVATE KEY`
    /// block, [`Error::Pem`] with the first one's error when none decodes
    /// (an encrypted legacy block, with `Proc-Type` and `DEK-Info` headers,
    /// gives [`oxi_ssl_pem::Error::Headers`]), and the errors of
    /// [`PrivateKey::from_sec1_der`].
    pub fn from_sec1_pem(text: &[u8]) -> Result<Self, Error> {
        Self::from_sec1_der(pem_block(text, EC_PRIVATE_KEY_LABEL)?.contents())
    }

    /// An EC key as a SEC1 ECPrivateKey, written as OpenSSL writes it: the
    /// scalar, the named curve in `[0]`, and the public key in `[1]` unless
    /// the key was read without one. Zeroized on drop.
    ///
    /// # Errors
    ///
    /// [`Error::NoOutputFormat`] for a key that is not EC.
    pub fn to_sec1_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let Self::Ec {
            key,
            point_format,
            public_key_included,
        } = self
        else {
            return Err(Error::NoOutputFormat);
        };
        let mut writer = Writer::new();
        ec_der::encode_private_key(&mut writer, key, *point_format, *public_key_included, true);
        Ok(Zeroizing::new(writer.into_vec()))
    }

    /// [`PrivateKey::to_sec1_der`] in an `EC PRIVATE KEY` PEM block, as
    /// `openssl pkey -traditional` writes it. Zeroized on drop.
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKey::to_sec1_der`].
    pub fn to_sec1_pem(&self) -> Result<Zeroizing<String>, Error> {
        Ok(oxi_ssl_pem::encode(
            EC_PRIVATE_KEY_LABEL,
            &self.to_sec1_der()?,
        ))
    }

    /// Reads a PKCS#1 RSAPrivateKey (RFC 8017, appendix A.1.2), the form
    /// OpenSSL calls traditional for RSA, as an `rsaEncryption` key. The
    /// key must pass the RSA module's import checks. BER is accepted, as
    /// for PKCS#8.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when `der` is not an RSAPrivateKey,
    /// [`Error::UnsupportedVersion`] for a version other than 0 (two primes)
    /// and 1 with more primes, [`Error::InvalidPrivateKey`] for a negative
    /// value or one longer than the modulus allows, refused before any
    /// arithmetic, and [`Error::Rsa`] for a key the RSA module cannot hold.
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, Error> {
        let der = ber_to_der(der, &[], MAX_KEY_DER)?;
        let mut reader = Reader::new(&der);
        let key = rsa_der::decode_private_key(&mut reader)?;
        reader.finish()?;
        Ok(Self::Rsa(key))
    }

    /// Reads the first `RSA PRIVATE KEY` block of PEM text that decodes.
    ///
    /// # Errors
    ///
    /// [`Error::MissingPemBlock`] when the text has no `RSA PRIVATE KEY`
    /// block, [`Error::Pem`] with the first one's error when none decodes
    /// (an encrypted legacy block gives [`oxi_ssl_pem::Error::Headers`]),
    /// and the errors of [`PrivateKey::from_pkcs1_der`].
    pub fn from_pkcs1_pem(text: &[u8]) -> Result<Self, Error> {
        Self::from_pkcs1_der(pem_block(text, RSA_PRIVATE_KEY_LABEL)?.contents())
    }

    /// Reads the first `EC PRIVATE KEY` or `RSA PRIVATE KEY` block of PEM
    /// text that carries the traditional PEM encryption's headers, as
    /// [`PrivateKey::from_encrypted_traditional_block`] reads it.
    ///
    /// ```
    /// use oxi_ssl_pkcs::{PemCipher, PrivateKey};
    /// use oxi_ssl_pkey::ec::{Curve, PrivateKey as EcKey};
    ///
    /// let key = PrivateKey::from(EcKey::from_bytes(Curve::P256, &[7; 32]).expect("scalar"));
    /// let cipher = PemCipher::from_name("aes-256-cbc").expect("known");
    /// let pem = key.to_encrypted_traditional_pem_with_iv(cipher, b"secret", &[1; 16])?;
    /// assert!(pem.starts_with("-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"));
    /// let read = PrivateKey::from_encrypted_traditional_pem(pem.as_bytes(), b"secret")?;
    /// assert_eq!(read.public_key(), key.public_key());
    /// assert!(PrivateKey::from_encrypted_traditional_pem(pem.as_bytes(), b"wrong").is_err());
    /// # Ok::<(), oxi_ssl_pkcs::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::MissingPemBlock`] when no such block carries headers,
    /// [`Error::Pem`] when the text does not decode, and the errors of
    /// [`PrivateKey::from_encrypted_traditional_block`].
    pub fn from_encrypted_traditional_pem(text: &[u8], passphrase: &[u8]) -> Result<Self, Error> {
        let blocks = oxi_ssl_pem::decode_all_with_headers(text).map_err(Error::Pem)?;
        let block = blocks
            .iter()
            .find(|block| {
                !block.headers().is_empty()
                    && matches!(block.label(), EC_PRIVATE_KEY_LABEL | RSA_PRIVATE_KEY_LABEL)
            })
            .ok_or(Error::MissingPemBlock)?;
        Self::from_encrypted_traditional_block(block, passphrase)
    }

    /// Reads a SEC 1 `EC PRIVATE KEY` or PKCS#1 `RSA PRIVATE KEY` block
    /// under the traditional PEM encryption, decrypting it with
    /// `passphrase`, taken as bytes: its `Proc-Type: 4,ENCRYPTED` and
    /// `DEK-Info` headers name a cipher of [`PemCipher`] and the IV, and the
    /// key is derived from the passphrase and the IV by `EVP_BytesToKey`
    /// over MD5, as OpenSSL reads such a block.
    ///
    /// # Errors
    ///
    /// [`Error::MissingPemBlock`] for another label, [`Error::InvalidParameters`]
    /// for headers that are not `Proc-Type: 4,ENCRYPTED` then a `DEK-Info`
    /// with an IV in hex, [`Error::UnsupportedEncryption`] for a cipher
    /// [`PemCipher`] does not name, and [`Error::DecryptionFailed`] for a
    /// ciphertext the cipher cannot have written, a wrong passphrase, and
    /// every failure once the decryption has run: padding that does not
    /// check or does not end where the key's DER does, and decrypted bytes
    /// that are not a key. The key inside is read either way, so neither
    /// the error nor the time taken tells a tampered ciphertext's padding
    /// apart from a wrong passphrase. Nothing authenticates the ciphertext,
    /// though: the DER reader stops at the first byte that does not parse,
    /// so whoever can alter a ciphertext and time its reading learns how far
    /// the decrypted bytes parse.
    pub fn from_encrypted_traditional_block(
        block: &oxi_ssl_pem::Pem,
        passphrase: &[u8],
    ) -> Result<Self, Error> {
        let sec1 = match block.label() {
            EC_PRIVATE_KEY_LABEL => true,
            RSA_PRIVATE_KEY_LABEL => false,
            _ => return Err(Error::MissingPemBlock),
        };
        let dek = DekInfo::parse(block.headers())?;
        dek.check(block.contents())?;
        let (plaintext, padding) =
            traditional::open(dek.cipher, &dek.iv, block.contents(), passphrase);
        Self::from_traditional_plaintext(sec1, &plaintext, padding)
    }

    /// The key in decrypted traditional DER, SEC 1 when `sec1` and PKCS#1
    /// otherwise, read as far as its own encoding goes, never as far as the
    /// padding says, and refused unless the padding checks and ends it
    /// there: every failure is the one a wrong passphrase gives, after the
    /// same reading.
    fn from_traditional_plaintext(
        sec1: bool,
        plaintext: &[u8],
        padding: Padding,
    ) -> Result<Self, Error> {
        let read = ber_to_der_prefix(plaintext, &[], MAX_KEY_DER).ok();
        let ends = padding.ends_at(read.as_ref().map_or(0, |(_, len)| *len));
        let key = read.ok_or(Error::DecryptionFailed).and_then(|(der, _)| {
            if sec1 {
                Self::from_sec1_der(&der)
            } else {
                Self::from_pkcs1_der(&der)
            }
        });
        match key {
            Ok(key) if bool::from(ends) => Ok(key),
            _ => Err(Error::DecryptionFailed),
        }
    }

    /// The key's traditional form, SEC 1 for EC and PKCS#1 for RSA, under
    /// the traditional PEM encryption with `cipher`, keyed from
    /// `passphrase`, and an IV drawn from `rng`, as `openssl ec` and
    /// `rsa -traditional` write it under a cipher option.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] when `rng` fails, and the errors of
    /// [`PrivateKey::to_encrypted_traditional_pem_with_iv`].
    pub fn to_encrypted_traditional_pem(
        &self,
        cipher: PemCipher,
        passphrase: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Zeroizing<String>, Error> {
        let mut iv = alloc::vec![0; cipher.iv_len()];
        rng.fill_bytes(&mut iv).map_err(Error::Rng)?;
        self.to_encrypted_traditional_pem_with_iv(cipher, passphrase, &iv)
    }

    /// [`PrivateKey::to_encrypted_traditional_pem`] with the IV given, which
    /// writes a file back byte for byte: the `Proc-Type` and `DEK-Info`
    /// headers, then the ciphertext in base64, in a block labeled for the
    /// key's form. Zeroized on drop.
    ///
    /// # Errors
    ///
    /// [`Error::NoOutputFormat`] for a key that is neither EC nor
    /// `rsaEncryption`, which has no traditional form, and
    /// [`Error::InvalidParameters`] for an IV that is not the cipher's
    /// length.
    pub fn to_encrypted_traditional_pem_with_iv(
        &self,
        cipher: PemCipher,
        passphrase: &[u8],
        iv: &[u8],
    ) -> Result<Zeroizing<String>, Error> {
        if iv.len() != cipher.iv_len() {
            return Err(Error::InvalidParameters);
        }
        let (label, der) = match self {
            Self::Ec { .. } => (EC_PRIVATE_KEY_LABEL, self.to_sec1_der()?),
            Self::Rsa(_) => (RSA_PRIVATE_KEY_LABEL, self.to_pkcs1_der()?),
            _ => return Err(Error::NoOutputFormat),
        };
        let dek = DekInfo {
            cipher,
            iv: iv.to_vec(),
        };
        let ciphertext = traditional::seal(&dek, &der, passphrase);
        let block = oxi_ssl_pem::encode(label, &ciphertext);
        let headers = dek.headers();
        let (begin, body) = block.split_at(block.find('\n').map_or(0, |end| end + 1));
        let mut pem = Zeroizing::new(String::with_capacity(block.len() + headers.len() + 1));
        pem.push_str(begin);
        pem.push_str(&headers);
        pem.push('\n');
        pem.push_str(body);
        Ok(pem)
    }

    /// An `rsaEncryption` key as a PKCS#1 RSAPrivateKey, as `openssl pkey
    /// -traditional` writes it. Zeroized on drop.
    ///
    /// # Errors
    ///
    /// [`Error::NoOutputFormat`] for a key that is not `rsaEncryption`,
    /// RSA-PSS included: OpenSSL writes an RSA-PSS key's RSAPrivateKey under
    /// `RSA-PSS PRIVATE KEY`, a label no reader takes, and oxi-ssl does not.
    pub fn to_pkcs1_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let Self::Rsa(key) = self else {
            return Err(Error::NoOutputFormat);
        };
        let mut writer = Writer::new();
        rsa_der::encode_private_key(&mut writer, key);
        Ok(Zeroizing::new(writer.into_vec()))
    }

    /// [`PrivateKey::to_pkcs1_der`] in an `RSA PRIVATE KEY` PEM block.
    /// Zeroized on drop.
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKey::to_pkcs1_der`].
    pub fn to_pkcs1_pem(&self) -> Result<Zeroizing<String>, Error> {
        Ok(oxi_ssl_pem::encode(
            RSA_PRIVATE_KEY_LABEL,
            &self.to_pkcs1_der()?,
        ))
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

/// An `rsaEncryption` key.
impl From<RsaPrivateKey> for PrivateKey {
    fn from(key: RsaPrivateKey) -> Self {
        Self::Rsa(key)
    }
}

/// A DH key with PKCS #3 parameters and no privateValueLength, as `genpkey
/// -algorithm DH` writes, or a DHX key with X9.42 parameters when the key's
/// carry a `q` that is no named group's, which PKCS #3 would drop.
impl From<dh::PrivateKey> for PrivateKey {
    fn from(key: dh::PrivateKey) -> Self {
        match DhForm::of(key) {
            DhForm::Pkcs3(key) => Self::Dh(key),
            DhForm::X942(key) => Self::Dhx(key),
        }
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
    /// An RSA key under `rsaEncryption`.
    Rsa(RsaPublicKey),
    /// An RSA key restricted to RSASSA-PSS signatures.
    RsaPss {
        /// The key.
        key: RsaPublicKey,
        /// The restrictions on its signatures, or `None` for a key whose
        /// identifier carries no parameters.
        parameters: Option<RsaPssParameters>,
    },
    /// A finite-field Diffie-Hellman key under `dhKeyAgreement`, with
    /// PKCS #3 parameters.
    Dh(Pkcs3<dh::PublicKey>),
    /// A finite-field Diffie-Hellman key under `dhpublicnumber`, with X9.42
    /// parameters.
    Dhx(X942<dh::PublicKey>),
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_der() == other.to_der()
    }
}

impl Eq for PublicKey {}

impl PublicKey {
    /// The RSA key to encrypt and encapsulate to: an `rsaEncryption` key's
    /// own, and `None` for every other key. An RSA-PSS key is restricted to
    /// signatures, so it has none: OpenSSL refuses to encrypt or encapsulate
    /// to one ("operation not supported for this keytype").
    pub fn rsa_encryption_key(&self) -> Option<&RsaPublicKey> {
        match self {
            Self::Rsa(key) => Some(key),
            _ => None,
        }
    }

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
            Self::Rsa(_) => KeyAlgorithm::Rsa,
            Self::RsaPss { .. } => KeyAlgorithm::RsaPss,
            Self::Dh(_) => KeyAlgorithm::Dh,
            Self::Dhx(_) => KeyAlgorithm::Dhx,
        }
    }

    /// The DH key, of a DH or DHX public key, to agree a secret with, and
    /// `None` for every other key.
    pub fn dh_key(&self) -> Option<&dh::PublicKey> {
        match self {
            Self::Dh(key) => Some(key.get()),
            Self::Dhx(key) => Some(key.get()),
            _ => None,
        }
    }

    /// The key in a SubjectPublicKeyInfo.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownAlgorithm`] for an algorithm oxi-ssl does not
    /// implement, [`Error::InvalidParameters`], [`Error::ExplicitParameters`]
    /// or [`Error::UnsupportedCurve`] for parameters the algorithm does not
    /// take, [`Error::InvalidPublicKey`] for a key of the wrong length,
    /// a BIT STRING with unused bits, an Ed25519, Ed448, or EC key that is
    /// not a point on its curve, or a negative RSA value, [`Error::Der`] for
    /// an RSAPublicKey that is not DER, and [`Error::Rsa`] for an RSA key the
    /// RSA module refuses.
    pub fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, Error> {
        Self::from_spki_at(spki, &Reader::new(&[]))
    }

    /// [`PublicKey::from_spki`] with the key's DER read one level below
    /// `depth`, the reader over the SubjectPublicKeyInfo's fields.
    fn from_spki_at(spki: &SubjectPublicKeyInfo<'_>, depth: &Reader<'_>) -> Result<Self, Error> {
        let algorithm =
            KeyAlgorithm::from_oid(spki.algorithm.oid()).ok_or(Error::UnknownAlgorithm)?;
        let bits = &spki.subject_public_key;
        if bits.unused_bits() != 0 {
            return Err(Error::InvalidPublicKey);
        }
        let bytes = bits.as_bytes();
        if matches!(algorithm, KeyAlgorithm::Dh | KeyAlgorithm::Dhx) {
            let options = DecodeOptions::default();
            let parameters = dh_parameters(algorithm, &spki.algorithm, depth, &options)?;
            return Ok(match dh_der::decode_public_key(parameters, bytes, depth)? {
                DhForm::Pkcs3(key) => Self::Dh(key),
                DhForm::X942(key) => Self::Dhx(key),
            });
        }
        let parameters = Parameters::decode(algorithm, &spki.algorithm, depth)?;
        let key = match (algorithm, parameters) {
            (KeyAlgorithm::X25519, _) => {
                Self::X25519(x25519::PublicKey::from_bytes(public_bytes(bytes)?))
            }
            (KeyAlgorithm::X448, _) => {
                Self::X448(x448::PublicKey::from_bytes(public_bytes(bytes)?))
            }
            (KeyAlgorithm::Ed25519, _) => ed25519::VerifyingKey::from_bytes(public_bytes(bytes)?)
                .map(Self::Ed25519)
                .map_err(|_| Error::InvalidPublicKey)?,
            (KeyAlgorithm::Ed448, _) => ed448::VerifyingKey::from_bytes(public_bytes(bytes)?)
                .map(Self::Ed448)
                .map_err(|_| Error::InvalidPublicKey)?,
            (KeyAlgorithm::Ec, Parameters::Curve(curve)) => {
                let (key, point_format) = ec_der::decode_point(curve, bytes)?;
                Self::Ec { key, point_format }
            }
            (KeyAlgorithm::MlKem(set), _) => ml_kem::EncapsulationKey::from_bytes(set, bytes)
                .map(Self::MlKem)
                .map_err(|_| Error::InvalidPublicKey)?,
            (KeyAlgorithm::MlDsa(set), _) => ml_dsa::VerifyingKey::from_bytes(set, bytes)
                .map(Self::MlDsa)
                .map_err(|_| Error::InvalidPublicKey)?,
            (KeyAlgorithm::SlhDsa(set), _) => slh_dsa::VerifyingKey::from_bytes(set, bytes)
                .map(Self::SlhDsa)
                .map_err(|_| Error::InvalidPublicKey)?,
            (KeyAlgorithm::Rsa, _) => Self::Rsa(rsa_public_key(bytes, depth)?),
            (KeyAlgorithm::RsaPss, Parameters::Pss(parameters)) => Self::RsaPss {
                key: rsa_public_key(bytes, depth)?,
                parameters,
            },
            // DH and DHX keys were read above, with their parameters.
            (KeyAlgorithm::Ec | KeyAlgorithm::RsaPss | KeyAlgorithm::Dh | KeyAlgorithm::Dhx, _) => {
                return Err(Error::InvalidParameters);
            }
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
        let mut reader = Reader::new(&der);
        let (spki, depth) = SubjectPublicKeyInfo::decode_fields(&mut reader)?;
        reader.finish()?;
        Self::from_spki_at(&spki, &depth)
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
            match self {
                Self::Dh(key) => write_dh_algorithm(w, KeyAlgorithm::Dh, |w| {
                    dh_der::encode_pkcs3_parameters(w, key);
                }),
                Self::Dhx(key) => write_dh_algorithm(w, KeyAlgorithm::Dhx, |w| {
                    dh_der::encode_x942_parameters(w, key);
                }),
                _ => write_algorithm(w, self.algorithm(), self.parameters()),
            }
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
            Self::Rsa(key) | Self::RsaPss { key, .. } => {
                let mut writer = Writer::new();
                rsa_der::encode_public_key(&mut writer, key);
                Cow::Owned(writer.into_vec())
            }
            Self::Dh(key) => Cow::Owned(dh_der::public_key_bytes(key.get())),
            Self::Dhx(key) => Cow::Owned(dh_der::public_key_bytes(key.get())),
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

    fn parameters(&self) -> Parameters {
        match self {
            Self::Ec { key, .. } => Parameters::Curve(key.curve()),
            Self::Rsa(_) => Parameters::Null,
            Self::RsaPss { parameters, .. } => Parameters::Pss(*parameters),
            _ => Parameters::Absent,
        }
    }

    /// Reads a PKCS#1 RSAPublicKey (RFC 8017, appendix A.1.1), as `openssl
    /// rsa -RSAPublicKey_out` writes it, as an `rsaEncryption` key. BER is
    /// accepted, as for a SubjectPublicKeyInfo.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when `der` is not an RSAPublicKey,
    /// [`Error::InvalidPublicKey`] for a negative value, and [`Error::Rsa`]
    /// for a key the RSA module refuses.
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, Error> {
        let der = ber_to_der(der, &[], MAX_KEY_DER)?;
        let mut reader = Reader::new(&der);
        let key = rsa_der::decode_public_key(&mut reader)?;
        reader.finish()?;
        Ok(Self::Rsa(key))
    }

    /// Reads the first `RSA PUBLIC KEY` block of PEM text that decodes.
    ///
    /// # Errors
    ///
    /// [`Error::MissingPemBlock`] when the text has no `RSA PUBLIC KEY`
    /// block, [`Error::Pem`] with the first one's error when none decodes,
    /// and the errors of [`PublicKey::from_pkcs1_der`].
    pub fn from_pkcs1_pem(text: &[u8]) -> Result<Self, Error> {
        Self::from_pkcs1_der(pem_block(text, RSA_PUBLIC_KEY_LABEL)?.contents())
    }

    /// An `rsaEncryption` key as a PKCS#1 RSAPublicKey, as `openssl rsa
    /// -RSAPublicKey_out` writes it.
    ///
    /// # Errors
    ///
    /// [`Error::NoOutputFormat`] for a key that is not `rsaEncryption`,
    /// RSA-PSS included: OpenSSL writes an RSA-PSS key's RSAPublicKey under
    /// `RSA-PSS PUBLIC KEY`, a label no reader takes, and oxi-ssl does not.
    pub fn to_pkcs1_der(&self) -> Result<Vec<u8>, Error> {
        let Self::Rsa(key) = self else {
            return Err(Error::NoOutputFormat);
        };
        let mut writer = Writer::new();
        rsa_der::encode_public_key(&mut writer, key);
        Ok(writer.into_vec())
    }

    /// [`PublicKey::to_pkcs1_der`] in an `RSA PUBLIC KEY` PEM block.
    ///
    /// # Errors
    ///
    /// The errors of [`PublicKey::to_pkcs1_der`].
    pub fn to_pkcs1_pem(&self) -> Result<String, Error> {
        let mut pem = oxi_ssl_pem::encode(RSA_PUBLIC_KEY_LABEL, &self.to_pkcs1_der()?);
        Ok(core::mem::take(&mut *pem))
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

/// An `rsaEncryption` key.
impl From<RsaPublicKey> for PublicKey {
    fn from(key: RsaPublicKey) -> Self {
        Self::Rsa(key)
    }
}

/// A DH key with PKCS #3 parameters, or a DHX key with X9.42 parameters
/// when the key's carry a `q` that is no named group's, which PKCS #3 would
/// drop.
impl From<dh::PublicKey> for PublicKey {
    fn from(key: dh::PublicKey) -> Self {
        match DhForm::of(key) {
            DhForm::Pkcs3(key) => Self::Dh(key),
            DhForm::X942(key) => Self::Dhx(key),
        }
    }
}

/// Writes the algorithm identifier of a key: the algorithm's identifier,
/// then its parameters (RFC 8410, section 3; RFC 5480, section 2.1.1;
/// RFC 3279, section 2.3.1; RFC 4055, section 3.1).
fn write_algorithm(writer: &mut Writer, algorithm: KeyAlgorithm, parameters: Parameters) {
    writer.sequence(|w| {
        w.write(&algorithm.oid());
        parameters.encode(w);
    });
}

/// Writes the algorithm identifier of a DH or DHX key, whose parameters
/// `parameters` writes.
fn write_dh_algorithm(
    writer: &mut Writer,
    algorithm: KeyAlgorithm,
    parameters: impl FnOnce(&mut Writer),
) {
    writer.sequence(|w| {
        w.write(&algorithm.oid());
        parameters(w);
    });
}

/// The DH or DHX parameters of a key's algorithm identifier, which it must
/// carry, read one level below `depth`.
fn dh_parameters(
    algorithm: KeyAlgorithm,
    identifier: &AlgorithmIdentifier<'_>,
    depth: &Reader<'_>,
    options: &DecodeOptions,
) -> Result<DhParameters, Error> {
    let der = identifier.parameters().ok_or(Error::InvalidParameters)?;
    let mut reader = depth.encapsulated(der)?;
    let parameters = dh_der::decode(algorithm, &mut reader, options)?;
    reader.finish()?;
    Ok(parameters)
}

/// The private key of an RFC 8410 curve: `CurvePrivateKey ::= OCTET STRING`
/// inside the privateKey OCTET STRING, of the curve's key length.
fn curve_private_key<'a, const N: usize>(
    private_key: &'a [u8],
    depth: &Reader<'a>,
) -> Result<&'a [u8; N], Error> {
    let mut reader = depth.encapsulated(private_key)?;
    let key = reader.read::<OctetString>()?.as_bytes();
    reader.finish()?;
    key.try_into().map_err(|_| Error::InvalidPrivateKey)
}

/// The RSAPrivateKey inside the privateKey OCTET STRING.
fn rsa_private_key<'a>(private_key: &'a [u8], depth: &Reader<'a>) -> Result<RsaPrivateKey, Error> {
    let mut reader = depth.encapsulated(private_key)?;
    let key = rsa_der::decode_private_key(&mut reader)?;
    reader.finish()?;
    Ok(key)
}

/// The RSAPublicKey inside the subjectPublicKey BIT STRING.
fn rsa_public_key<'a>(bytes: &'a [u8], depth: &Reader<'a>) -> Result<RsaPublicKey, Error> {
    let mut reader = depth.encapsulated(bytes)?;
    let key = rsa_der::decode_public_key(&mut reader)?;
    reader.finish()?;
    Ok(key)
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
pub(crate) fn pem_block(text: &[u8], label: &str) -> Result<oxi_ssl_pem::Pem, Error> {
    oxi_ssl_pem::decode_labeled(text, label).map_err(|err| match err {
        oxi_ssl_pem::Error::NoBlock => Error::MissingPemBlock,
        err => Error::Pem(err),
    })
}
