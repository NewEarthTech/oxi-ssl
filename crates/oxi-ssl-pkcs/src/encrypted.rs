//! Encrypted private keys: EncryptedPrivateKeyInfo (RFC 5958, section 3)
//! under PBES2 (RFC 8018, section 6.2) with PBKDF2 (section 5.2) and
//! AES-CBC, as `openssl pkcs8 -topk8 -v2` and `genpkey -<cipher>` write
//! them.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU32;

use oxi_ssl_asn1::{Null, ObjectIdentifier, OctetString, Reader, Tag, Writer};
use oxi_ssl_hash::{Algorithm, pbkdf2};
use oxi_ssl_rand::Rng;
use oxi_ssl_symm::{Aes, BLOCK_SIZE, CbcDecryptor, CbcEncryptor, Padding};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};
use zeroize::Zeroizing;

use crate::{AlgorithmIdentifier, Error};

/// `id-PBES2` (RFC 8018, appendix A.4).
const PBES2: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.5.13");
/// `id-PBKDF2` (RFC 8018, appendix A.2).
const PBKDF2: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.5.12");

/// The salt and IV lengths OpenSSL draws, and its iteration count.
const SALT_LEN: usize = 16;
const DEFAULT_ITERATIONS: NonZeroU32 = match NonZeroU32::new(2048) {
    Some(iterations) => iterations,
    None => NonZeroU32::MIN,
};

/// The highest iteration count read or written. Both OpenSSL 4.1.1 and
/// 3.5.10 refuse 2^31 and above, as a negative value, on reading as on
/// writing.
const MAX_ITERATIONS: u32 = (1 << 31) - 1;

/// The default of [`DecodeOptions::max_iterations`](crate::DecodeOptions):
/// about one second of PBKDF2 under the slowest PRF, HMAC-SHA3-224, which
/// takes 2.2 us an iteration to derive an AES-256 key on one core of a
/// Ryzen 7 6800H (`keys_encrypted.rs`, `pbkdf2_at_the_default_limit`).
pub(crate) const DEFAULT_MAX_ITERATIONS: u32 = 500_000;

/// A cipher PBES2 encrypts a key with: AES in CBC mode with the padding of
/// RFC 8018, appendix B.2.5 (the PKCS#7 padding).
///
/// ```
/// use oxi_ssl_pkcs::Pbes2Cipher;
///
/// assert_eq!(Pbes2Cipher::from_name("aes256"), Some(Pbes2Cipher::Aes256Cbc));
/// assert_eq!(Pbes2Cipher::Aes128Cbc.name(), "AES-128-CBC");
/// assert_eq!(Pbes2Cipher::Aes192Cbc.key_len(), 24);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Pbes2Cipher {
    /// AES-128 in CBC mode, `aes128-CBC`.
    Aes128Cbc,
    /// AES-192 in CBC mode, `aes192-CBC`.
    Aes192Cbc,
    /// AES-256 in CBC mode, `aes256-CBC`, OpenSSL's default.
    Aes256Cbc,
}

/// One row of the cipher registry.
struct CipherRow {
    name: &'static str,
    aliases: &'static [&'static str],
    oid: ObjectIdentifier,
    key_len: usize,
}

impl Pbes2Cipher {
    /// The three ciphers.
    pub const ALL: [Self; 3] = [Self::Aes128Cbc, Self::Aes192Cbc, Self::Aes256Cbc];

    /// The registry: OpenSSL's name, the aliases `-v2` accepts, and the
    /// NIST identifier (RFC 3565, section 4.1).
    fn row(self) -> CipherRow {
        let (name, aliases, oid, key_len): (_, &[&str], _, _) = match self {
            Self::Aes128Cbc => (
                "AES-128-CBC",
                &["aes128", "id-aes128-CBC"],
                const { ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.1.2") },
                16,
            ),
            Self::Aes192Cbc => (
                "AES-192-CBC",
                &["aes192", "id-aes192-CBC"],
                const { ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.1.22") },
                24,
            ),
            Self::Aes256Cbc => (
                "AES-256-CBC",
                &["aes256", "id-aes256-CBC"],
                const { ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.1.42") },
                32,
            ),
        };
        CipherRow {
            name,
            aliases,
            oid,
            key_len,
        }
    }

    /// OpenSSL's name, such as `AES-256-CBC`.
    pub fn name(self) -> &'static str {
        self.row().name
    }

    /// The object identifier of the encryption scheme.
    pub fn oid(self) -> ObjectIdentifier {
        self.row().oid
    }

    /// The key length in bytes.
    pub fn key_len(self) -> usize {
        self.row().key_len
    }

    /// The cipher a name `openssl pkcs8 -v2` accepts for it names, in any
    /// letter case: its name, an alias such as `aes256`, or its object
    /// identifier in dotted form.
    pub fn from_name(name: &str) -> Option<Self> {
        let oid = name.parse::<ObjectIdentifier>().ok();
        Self::ALL.into_iter().find(|cipher| {
            let row = cipher.row();
            oid == Some(row.oid)
                || core::iter::once(row.name)
                    .chain(row.aliases.iter().copied())
                    .any(|known| known.eq_ignore_ascii_case(name))
        })
    }

    fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        Self::ALL.into_iter().find(|cipher| cipher.oid() == *oid)
    }
}

impl fmt::Display for Pbes2Cipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The pseudorandom function of PBKDF2: HMAC over a hash.
///
/// Every hash `openssl pkcs8 -v2prf` offers that oxi-ssl has: SHA-1, the
/// six SHA-2 hashes, and the four SHA-3 hashes.
///
/// ```
/// use oxi_ssl_hash::Algorithm;
/// use oxi_ssl_pkcs::Pbkdf2Prf;
///
/// let prf = Pbkdf2Prf::new(Algorithm::Sha512_256).expect("an HMAC PRF");
/// assert_eq!(prf.name(), "hmacWithSHA512-256");
/// assert_eq!(Pbkdf2Prf::from_name("id-hmacWithSHA3-256").map(Pbkdf2Prf::digest), Some(Algorithm::Sha3_256));
/// assert_eq!(Pbkdf2Prf::new(Algorithm::Shake128), None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Pbkdf2Prf(Algorithm);

/// One row of the PRF registry: the hash, OpenSSL's name and aliases, and
/// the identifier (RFC 8018 appendix B.1, NIST CSOR for SHA-3).
struct PrfRow {
    digest: Algorithm,
    name: &'static str,
    aliases: &'static [&'static str],
    oid: ObjectIdentifier,
}

const fn prf_row(
    digest: Algorithm,
    name: &'static str,
    aliases: &'static [&'static str],
    oid: &str,
) -> PrfRow {
    PrfRow {
        digest,
        name,
        aliases,
        oid: ObjectIdentifier::from_dotted(oid),
    }
}

const PRFS: [PrfRow; 11] = [
    prf_row(Algorithm::Sha1, "hmacWithSHA1", &[], "1.2.840.113549.2.7"),
    prf_row(
        Algorithm::Sha224,
        "hmacWithSHA224",
        &[],
        "1.2.840.113549.2.8",
    ),
    prf_row(
        Algorithm::Sha256,
        "hmacWithSHA256",
        &[],
        "1.2.840.113549.2.9",
    ),
    prf_row(
        Algorithm::Sha384,
        "hmacWithSHA384",
        &[],
        "1.2.840.113549.2.10",
    ),
    prf_row(
        Algorithm::Sha512,
        "hmacWithSHA512",
        &[],
        "1.2.840.113549.2.11",
    ),
    prf_row(
        Algorithm::Sha512_224,
        "hmacWithSHA512-224",
        &[],
        "1.2.840.113549.2.12",
    ),
    prf_row(
        Algorithm::Sha512_256,
        "hmacWithSHA512-256",
        &[],
        "1.2.840.113549.2.13",
    ),
    prf_row(
        Algorithm::Sha3_224,
        "hmac-sha3-224",
        &["id-hmacWithSHA3-224"],
        "2.16.840.1.101.3.4.2.13",
    ),
    prf_row(
        Algorithm::Sha3_256,
        "hmac-sha3-256",
        &["id-hmacWithSHA3-256"],
        "2.16.840.1.101.3.4.2.14",
    ),
    prf_row(
        Algorithm::Sha3_384,
        "hmac-sha3-384",
        &["id-hmacWithSHA3-384"],
        "2.16.840.1.101.3.4.2.15",
    ),
    prf_row(
        Algorithm::Sha3_512,
        "hmac-sha3-512",
        &["id-hmacWithSHA3-512"],
        "2.16.840.1.101.3.4.2.16",
    ),
];

impl Pbkdf2Prf {
    /// HMAC-SHA-1, the PRF a PBKDF2-params that names none uses.
    pub const HMAC_SHA1: Self = Self(Algorithm::Sha1);
    /// HMAC-SHA-256, the PRF OpenSSL writes by default.
    pub const HMAC_SHA256: Self = Self(Algorithm::Sha256);

    /// HMAC over `digest`, or `None` for a hash with no PRF identifier:
    /// SHAKE128 and SHAKE256.
    pub fn new(digest: Algorithm) -> Option<Self> {
        PRFS.iter()
            .any(|row| row.digest == digest)
            .then_some(Self(digest))
    }

    /// Every PRF, in the order of the hashes' identifiers.
    pub fn all() -> impl Iterator<Item = Self> {
        PRFS.iter().map(|row| Self(row.digest))
    }

    /// The hash HMAC runs.
    pub fn digest(self) -> Algorithm {
        self.0
    }

    fn row(self) -> &'static PrfRow {
        // `new` and the registry are the only ways to make a PRF, so its
        // hash has a row; the first row stands in for the impossible case.
        PRFS.iter()
            .find(|row| row.digest == self.0)
            .unwrap_or(&PRFS[0])
    }

    /// OpenSSL's name, such as `hmacWithSHA256` or `hmac-sha3-256`.
    pub fn name(self) -> &'static str {
        self.row().name
    }

    /// The object identifier.
    pub fn oid(self) -> ObjectIdentifier {
        self.row().oid.clone()
    }

    /// The PRF a name `openssl pkcs8 -v2prf` accepts names, in any letter
    /// case: its name, an alias, or its object identifier in dotted form.
    pub fn from_name(name: &str) -> Option<Self> {
        let oid = name.parse::<ObjectIdentifier>().ok();
        PRFS.iter()
            .find(|row| {
                oid.as_ref() == Some(&row.oid)
                    || core::iter::once(row.name)
                        .chain(row.aliases.iter().copied())
                        .any(|known| known.eq_ignore_ascii_case(name))
            })
            .map(|row| Self(row.digest))
    }

    fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        PRFS.iter()
            .find(|row| row.oid == *oid)
            .map(|row| Self(row.digest))
    }
}

impl fmt::Display for Pbkdf2Prf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// How a private key is encrypted: the cipher, the PRF, and the iteration
/// count of `openssl pkcs8 -v2`, `-v2prf`, and `-iter`. The default is what
/// OpenSSL 4.1 writes: AES-256-CBC, HMAC-SHA-256, and 2,048 iterations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct EncryptOptions {
    /// The cipher.
    pub cipher: Pbes2Cipher,
    /// The pseudorandom function of PBKDF2.
    pub prf: Pbkdf2Prf,
    /// The PBKDF2 iteration count, at most 2^31 − 1, the most any reader
    /// takes.
    pub iterations: NonZeroU32,
}

impl Default for EncryptOptions {
    fn default() -> Self {
        Self {
            cipher: Pbes2Cipher::Aes256Cbc,
            prf: Pbkdf2Prf::HMAC_SHA256,
            iterations: DEFAULT_ITERATIONS,
        }
    }
}

/// The PBES2 parameters of one encrypted key, parsed whole: PBKDF2's salt,
/// iteration count, and PRF, and the cipher and its IV. The key length is
/// the cipher's.
///
/// [`Pbes2Parameters::generate`] draws the salt and IV as OpenSSL does;
/// building the value by hand gives the deterministic encryption that
/// [`EncryptedPrivateKeyInfo::encrypt`] runs, which writes a key file back
/// byte for byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pbes2Parameters {
    /// The PBKDF2 salt, the `specified` choice of RFC 8018.
    pub salt: Vec<u8>,
    /// The PBKDF2 iteration count.
    pub iterations: NonZeroU32,
    /// The PBKDF2 pseudorandom function.
    pub prf: Pbkdf2Prf,
    /// The cipher.
    pub cipher: Pbes2Cipher,
    /// The CBC initialization vector.
    pub iv: [u8; BLOCK_SIZE],
}

impl Pbes2Parameters {
    /// Parameters for `options` with a 16-byte salt and an IV drawn from
    /// `rng`, salt first.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] when `rng` fails.
    pub fn generate(options: &EncryptOptions, rng: &mut impl Rng) -> Result<Self, Error> {
        let mut salt = vec![0; SALT_LEN];
        let mut iv = [0; BLOCK_SIZE];
        rng.fill_bytes(&mut salt).map_err(Error::Rng)?;
        rng.fill_bytes(&mut iv).map_err(Error::Rng)?;
        Ok(Self {
            salt,
            iterations: options.iterations,
            prf: options.prf,
            cipher: options.cipher,
            iv,
        })
    }

    /// The parameters of an encryptionAlgorithm identifier.
    ///
    /// # Errors
    ///
    /// The errors of [`EncryptedPrivateKeyInfo::parameters`].
    pub fn from_algorithm(algorithm: &AlgorithmIdentifier<'_>) -> Result<Self, Error> {
        Self::decode(algorithm, &Reader::new(&[]))
    }

    /// Reads PBES2-params, each nested element one level below `depth`:
    ///
    /// ```text
    /// PBES2-params ::= SEQUENCE {
    ///   keyDerivationFunc AlgorithmIdentifier {{PBES2-KDFs}},
    ///   encryptionScheme  AlgorithmIdentifier {{PBES2-Encs}} }
    /// PBKDF2-params ::= SEQUENCE {
    ///   salt CHOICE { specified OCTET STRING, otherSource AlgorithmIdentifier },
    ///   iterationCount INTEGER (1..MAX),
    ///   keyLength INTEGER (1..MAX) OPTIONAL,
    ///   prf AlgorithmIdentifier {{PBKDF2-PRFs}} DEFAULT algid-hmacWithSHA1 }
    /// ```
    fn decode(algorithm: &AlgorithmIdentifier<'_>, depth: &Reader<'_>) -> Result<Self, Error> {
        if *algorithm.oid() != PBES2 {
            return Err(Error::UnsupportedEncryption);
        }
        let parameters = algorithm.parameters().ok_or(Error::InvalidParameters)?;
        let mut outer = depth.encapsulated(parameters)?;
        let mut fields = outer.read_sequence()?;
        outer.finish()?;
        let kdf = AlgorithmIdentifier::decode(&mut fields)?;
        let scheme = AlgorithmIdentifier::decode(&mut fields)?;
        let depth = fields.clone();
        fields.finish()?;
        if *kdf.oid() != PBKDF2 {
            return Err(Error::UnsupportedEncryption);
        }
        let cipher = Pbes2Cipher::from_oid(scheme.oid()).ok_or(Error::UnsupportedEncryption)?;

        let mut outer = depth.encapsulated(kdf.parameters().ok_or(Error::InvalidParameters)?)?;
        let mut kdf_fields = outer.read_sequence()?;
        outer.finish()?;
        if kdf_fields.peek_tag()? == Some(Tag::SEQUENCE) {
            return Err(Error::UnsupportedEncryption);
        }
        let salt = kdf_fields.read::<OctetString>()?.as_bytes().to_vec();
        let iterations = u32::try_from(kdf_fields.read::<u64>()?)
            .ok()
            .filter(|&count| count <= MAX_ITERATIONS)
            .and_then(NonZeroU32::new)
            .ok_or(Error::InvalidParameters)?;
        if let Some(key_len) = kdf_fields.read_optional::<u64>()?
            && usize::try_from(key_len).ok() != Some(cipher.key_len())
        {
            return Err(Error::InvalidParameters);
        }
        let prf = if kdf_fields.is_empty() {
            Pbkdf2Prf::HMAC_SHA1
        } else {
            let prf = AlgorithmIdentifier::decode(&mut kdf_fields)?;
            if !matches!(prf.parameters(), None | Some([0x05, 0x00])) {
                return Err(Error::InvalidParameters);
            }
            Pbkdf2Prf::from_oid(prf.oid()).ok_or(Error::UnsupportedEncryption)?
        };
        kdf_fields.finish()?;

        let mut outer = depth.encapsulated(scheme.parameters().ok_or(Error::InvalidParameters)?)?;
        let iv = outer.read::<OctetString>()?.as_bytes();
        outer.finish()?;
        let iv = iv.try_into().map_err(|_| Error::InvalidParameters)?;
        Ok(Self {
            salt,
            iterations,
            prf,
            cipher,
            iv,
        })
    }

    /// Writes the encryptionAlgorithm identifier as OpenSSL does: no
    /// keyLength, the PRF left out when it is HMAC-SHA-1 and given NULL
    /// parameters otherwise.
    pub fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.write(&PBES2);
            w.sequence(|w| {
                w.sequence(|w| {
                    w.write(&PBKDF2);
                    w.sequence(|w| {
                        w.write(&OctetString::new(&self.salt));
                        w.write(&u64::from(self.iterations.get()));
                        if self.prf != Pbkdf2Prf::HMAC_SHA1 {
                            w.sequence(|w| {
                                w.write(&self.prf.oid());
                                w.write(&Null);
                            });
                        }
                    });
                });
                w.sequence(|w| {
                    w.write(&self.cipher.oid());
                    w.write(&OctetString::new(&self.iv));
                });
            });
        });
    }

    /// The cipher keyed from `passphrase`: the one place PBKDF2 runs. The
    /// derived key lives in a wiped buffer of its exact length and is
    /// copied only into the cipher's key schedule.
    fn keyed_cipher(&self, passphrase: &[u8]) -> Result<Aes, Error> {
        let mut key = Zeroizing::new(vec![0; self.cipher.key_len()]);
        pbkdf2::derive_dyn(
            self.prf.digest(),
            passphrase,
            &self.salt,
            self.iterations.get(),
            &mut key,
        )
        .map_err(|_| Error::UnsupportedEncryption)?;
        Aes::new(&key).map_err(|_| Error::UnsupportedEncryption)
    }
}

/// The length of `plaintext` without its padding (RFC 8018, appendix
/// B.2.5: 1 to 16 bytes, each holding the count), and whether the last block
/// ends in valid padding. When it does not, the length is the whole
/// plaintext's, so whatever reads the plaintext next runs either way. Every
/// byte of the last block is examined whatever the padding holds, and no
/// branch, index, or division depends on its bytes (CONTRIBUTING.md, rule 1).
/// Kept out of line so that the constant-time scan
/// (`scripts/ct-scans/pkcs-padding.scan`) can start at it.
#[inline(never)]
fn unpadded_len(plaintext: &[u8]) -> (usize, Choice) {
    let Some(last) = plaintext.last_chunk::<BLOCK_SIZE>() else {
        return (plaintext.len(), Choice::from(0));
    };
    let pad = last[BLOCK_SIZE - 1];
    let mut valid = !pad.ct_eq(&0) & !pad.ct_gt(&(BLOCK_SIZE as u8));
    for (from_end, byte) in (1..=BLOCK_SIZE as u8).rev().zip(last) {
        let in_padding = !from_end.ct_gt(&pad);
        valid &= !in_padding | byte.ct_eq(&pad);
    }
    let removed = u8::conditional_select(&0, &pad, valid);
    (plaintext.len() - usize::from(removed), valid)
}

/// An EncryptedPrivateKeyInfo, borrowed from the input:
///
/// ```text
/// EncryptedPrivateKeyInfo ::= SEQUENCE {
///   encryptionAlgorithm  EncryptionAlgorithmIdentifier,
///   encryptedData        EncryptedData }
/// EncryptedData ::= OCTET STRING
/// ```
///
/// [`EncryptedPrivateKeyInfo::decrypt`] gives the PrivateKeyInfo inside, and
/// [`EncryptedPrivateKeyInfo::encrypt`] makes one around it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedPrivateKeyInfo<'a> {
    /// The encryption scheme and its parameters.
    pub algorithm: AlgorithmIdentifier<'a>,
    /// The encrypted PrivateKeyInfo.
    pub encrypted_data: &'a [u8],
}

impl<'a> EncryptedPrivateKeyInfo<'a> {
    /// Parses DER that holds one EncryptedPrivateKeyInfo and nothing after
    /// it.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when `der` is not that structure.
    pub fn from_der(der: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(der);
        let info = Self::decode(&mut reader)?;
        reader.finish()?;
        Ok(info)
    }

    /// Reads an EncryptedPrivateKeyInfo.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when the next element is not that structure.
    pub fn decode(reader: &mut Reader<'a>) -> Result<Self, Error> {
        Self::decode_fields(reader).map(|(info, _)| info)
    }

    /// Reads an EncryptedPrivateKeyInfo, and returns with it a reader at
    /// the depth of its fields, whose nesting what it holds continues.
    pub(crate) fn decode_fields(reader: &mut Reader<'a>) -> Result<(Self, Reader<'a>), Error> {
        let mut fields = reader.read_sequence()?;
        let algorithm = AlgorithmIdentifier::decode(&mut fields)?;
        let encrypted_data = fields.read::<OctetString>()?.as_bytes();
        let depth = fields.clone();
        fields.finish()?;
        Ok((
            Self {
                algorithm,
                encrypted_data,
            },
            depth,
        ))
    }

    /// The PBES2 parameters, parsed whole before any key is derived.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedEncryption`] for a scheme other than PBES2, a key
    /// derivation function other than PBKDF2, a salt from another source, a
    /// PRF other than HMAC with SHA-1, SHA-2 or SHA-3, or a cipher other
    /// than AES-CBC; [`Error::InvalidParameters`] for missing parameters, an
    /// iteration count of 0 or above 2^31 − 1, a keyLength that is not the
    /// cipher's, PRF parameters other than NULL, or an IV that is not 16
    /// bytes; and [`Error::Der`] for parameters that are not DER.
    pub fn parameters(&self) -> Result<Pbes2Parameters, Error> {
        Pbes2Parameters::from_algorithm(&self.algorithm)
    }

    /// Decrypts the PrivateKeyInfo with `passphrase`, taken as bytes.
    ///
    /// The parameters are parsed whole first, so an unsupported scheme
    /// derives nothing, and an iteration count above the default of
    /// [`DecodeOptions::max_iterations`](crate::DecodeOptions::max_iterations)
    /// is refused before anything is derived. The plaintext is written into a
    /// wiped buffer whose capacity is set once, to the ciphertext's length, so
    /// it never moves.
    ///
    /// # Errors
    ///
    /// The errors of [`EncryptedPrivateKeyInfo::parameters`],
    /// [`Error::TooManyIterations`] above the default limit, and
    /// [`Error::DecryptionFailed`] when the ciphertext is not a whole number
    /// of blocks or its padding does not check, which a wrong passphrase
    /// gives.
    pub fn decrypt(&self, passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let (plaintext, padding_valid) =
            self.decrypt_at(passphrase, &Reader::new(&[]), DEFAULT_MAX_ITERATIONS)?;
        if bool::from(padding_valid) {
            Ok(plaintext)
        } else {
            Err(Error::DecryptionFailed)
        }
    }

    /// [`EncryptedPrivateKeyInfo::decrypt`] with the parameters read one
    /// level below `depth`, refusing more than `max_iterations` iterations,
    /// and leaving the padding's verdict to the caller: the plaintext comes
    /// back without its padding when the padding checks and whole when it
    /// does not, with whether it checked.
    pub(crate) fn decrypt_at(
        &self,
        passphrase: &[u8],
        depth: &Reader<'_>,
        max_iterations: u32,
    ) -> Result<(Zeroizing<Vec<u8>>, Choice), Error> {
        let parameters = Pbes2Parameters::decode(&self.algorithm, depth)?;
        if parameters.iterations.get() > max_iterations {
            return Err(Error::TooManyIterations);
        }
        let ciphertext = self.encrypted_data;
        if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(BLOCK_SIZE) {
            return Err(Error::DecryptionFailed);
        }
        let cipher = parameters.keyed_cipher(passphrase)?;
        // The decryptor runs without padding, so it holds no plaintext of
        // its own: every block goes straight into `plaintext`, whose
        // capacity is the ciphertext's length, and the padding is checked
        // there.
        let mut plaintext = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
        CbcDecryptor::new(&cipher, &parameters.iv, Padding::None)
            .update(ciphertext, &mut plaintext);
        let (unpadded, padding_valid) = unpadded_len(&plaintext);
        plaintext.truncate(unpadded);
        Ok((plaintext, padding_valid))
    }

    /// The DER of an EncryptedPrivateKeyInfo holding `private_key_info`
    /// encrypted under `passphrase` with `parameters`: PBES2's encryption
    /// operation (RFC 8018, section 6.2.1), with no randomness of its own.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameters`] for an iteration count above 2^31 − 1,
    /// which no reader takes, before anything is derived.
    /// [`Error::UnsupportedEncryption`] stands for a key derivation the hash
    /// crate refuses, which no [`Pbes2Parameters`] value gives.
    pub fn encrypt(
        private_key_info: &[u8],
        passphrase: &[u8],
        parameters: &Pbes2Parameters,
    ) -> Result<Vec<u8>, Error> {
        if parameters.iterations.get() > MAX_ITERATIONS {
            return Err(Error::InvalidParameters);
        }
        let cipher = parameters.keyed_cipher(passphrase)?;
        // The encryptor runs without padding and takes only whole blocks, so
        // it never holds plaintext of its own; the padded last block is
        // built here, in a wiped buffer.
        let (whole, tail) = private_key_info.as_chunks::<BLOCK_SIZE>();
        let mut last = Zeroizing::new([0u8; BLOCK_SIZE]);
        let pad = BLOCK_SIZE - tail.len();
        for (index, byte) in last.iter_mut().enumerate() {
            *byte = tail.get(index).copied().unwrap_or(pad as u8);
        }
        let mut ciphertext = Vec::with_capacity((whole.len() + 1) * BLOCK_SIZE);
        let mut encryptor = CbcEncryptor::new(&cipher, &parameters.iv, Padding::None);
        encryptor.update(whole.as_flattened(), &mut ciphertext);
        encryptor.update(&*last, &mut ciphertext);
        let mut writer = Writer::new();
        writer.sequence(|w| {
            parameters.encode(w);
            w.write(&OctetString::new(&ciphertext));
        });
        Ok(writer.into_vec())
    }

    /// Writes the EncryptedPrivateKeyInfo.
    pub fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            self.algorithm.encode(w);
            w.write(&OctetString::new(self.encrypted_data));
        });
    }

    /// The DER encoding.
    pub fn to_der(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        self.encode(&mut writer);
        writer.into_vec()
    }
}

#[cfg(test)]
mod tests {
    use core::num::NonZeroU32;

    use oxi_ssl_hash::Algorithm;

    use super::{EncryptedPrivateKeyInfo, Pbes2Cipher, Pbes2Parameters, Pbkdf2Prf};
    use crate::Error;

    fn parameters(cipher: Pbes2Cipher, prf: Pbkdf2Prf) -> Pbes2Parameters {
        Pbes2Parameters {
            salt: vec![1; 16],
            iterations: NonZeroU32::new(3).expect("nonzero"),
            prf,
            cipher,
            iv: [2; 16],
        }
    }

    #[test]
    fn every_cipher_and_prf_decrypts_what_it_encrypts() {
        let plaintext = [0x30, 0x03, 0x02, 0x01, 0x00];
        for cipher in Pbes2Cipher::ALL {
            for prf in Pbkdf2Prf::all() {
                let parameters = parameters(cipher, prf);
                let der = EncryptedPrivateKeyInfo::encrypt(&plaintext, b"pass", &parameters)
                    .expect("encrypts");
                let info = EncryptedPrivateKeyInfo::from_der(&der).expect("parses");
                assert_eq!(info.parameters(), Ok(parameters));
                assert_eq!(
                    info.decrypt(b"pass").expect("decrypts").as_slice(),
                    plaintext
                );
                assert_eq!(info.to_der(), der);
            }
        }
    }

    #[test]
    fn names_find_their_rows() {
        for cipher in Pbes2Cipher::ALL {
            assert_eq!(Pbes2Cipher::from_name(cipher.name()), Some(cipher));
            assert_eq!(
                Pbes2Cipher::from_name(&cipher.oid().to_string()),
                Some(cipher)
            );
        }
        for prf in Pbkdf2Prf::all() {
            assert_eq!(Pbkdf2Prf::from_name(prf.name()), Some(prf));
            assert_eq!(Pbkdf2Prf::from_name(&prf.oid().to_string()), Some(prf));
            assert_eq!(Pbkdf2Prf::new(prf.digest()), Some(prf));
        }
        assert_eq!(Pbkdf2Prf::all().count(), 11);
        assert_eq!(Pbkdf2Prf::new(Algorithm::Shake256), None);
    }

    /// The length `unpadded_len` gives, or `None` when it finds the
    /// padding invalid, in which case the length must be the whole input's.
    fn unpadded(plaintext: &[u8]) -> Option<usize> {
        let (len, valid) = super::unpadded_len(plaintext);
        if bool::from(valid) {
            Some(len)
        } else {
            assert_eq!(len, plaintext.len(), "invalid padding keeps the length");
            None
        }
    }

    #[test]
    fn padding_is_valid_for_exactly_the_pkcs7_endings() {
        for pad in 0..=255u8 {
            let count = usize::from(pad).clamp(1, 16);
            let mut block = [0xa5u8; 20];
            block[20 - count..].fill(pad);
            let expected = (1..=16).contains(&pad).then(|| 20 - usize::from(pad));
            assert_eq!(unpadded(&block), expected, "pad {pad}");
            // Every padding byte but the last, which holds the count, is
            // changed in turn.
            for at in 20 - count..19 {
                let mut changed = block;
                changed[at] ^= 1;
                assert_eq!(unpadded(&changed), None, "pad {pad}, byte {at} changed");
            }
        }
        assert_eq!(unpadded(&[1; 15]), None);
    }

    #[test]
    fn every_length_round_trips() {
        let parameters = parameters(Pbes2Cipher::Aes128Cbc, Pbkdf2Prf::HMAC_SHA1);
        for len in 0..50 {
            let plaintext: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let der =
                EncryptedPrivateKeyInfo::encrypt(&plaintext, b"p", &parameters).expect("encrypts");
            let info = EncryptedPrivateKeyInfo::from_der(&der).expect("parses");
            assert_eq!(info.encrypted_data.len(), (len / 16 + 1) * 16);
            assert_eq!(info.decrypt(b"p").expect("decrypts").as_slice(), plaintext);
        }
    }

    #[test]
    fn a_wrong_passphrase_fails_to_decrypt() {
        let parameters = parameters(Pbes2Cipher::Aes128Cbc, Pbkdf2Prf::HMAC_SHA256);
        let der =
            EncryptedPrivateKeyInfo::encrypt(&[7; 40], b"right", &parameters).expect("encrypts");
        let info = EncryptedPrivateKeyInfo::from_der(&der).expect("parses");
        // A wrong key decrypts the last block to random bytes, which end in
        // valid padding about once in 256 tries; this passphrase does not.
        assert_eq!(info.decrypt(b"wrong").err(), Some(Error::DecryptionFailed));
    }
}
