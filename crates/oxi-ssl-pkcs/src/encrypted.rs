//! Encrypted private keys: EncryptedPrivateKeyInfo (RFC 5958, section 3)
//! under PBES2 (RFC 8018, section 6.2) with PBKDF2 (section 5.2) and AES,
//! Triple DES, Camellia, or ARIA in CBC mode, or AES, Camellia, or ARIA in
//! ECB mode, as `openssl pkcs8 -topk8 -v2` and `genpkey -<cipher>` write
//! them, or with scrypt (RFC 7914, section 7) in place of PBKDF2, as `pkcs8
//! -topk8 -scrypt` writes them.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU32;

use oxi_ssl_asn1::{Null, ObjectIdentifier, OctetString, Reader, Tag, Writer};
use oxi_ssl_hash::{Algorithm, pbkdf2, scrypt};
use oxi_ssl_rand::Rng;
use oxi_ssl_symm::{
    Aes128, Aes192, Aes256, Aria128, Aria192, Aria256, BlockCipher, Camellia128, Camellia192,
    Camellia256, DesEde3, cbc_decrypt_in_place, cbc_encrypt_in_place, pkcs7_unpadded_len,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::{AlgorithmIdentifier, Error};

/// `id-PBES2` (RFC 8018, appendix A.4).
const PBES2: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.5.13");
/// `id-PBKDF2` (RFC 8018, appendix A.2).
const PBKDF2: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.5.12");
/// `id-scrypt` (RFC 7914, section 7).
pub(crate) const SCRYPT: ObjectIdentifier = ObjectIdentifier::from_dotted("1.3.6.1.4.1.11591.4.11");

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

/// A cipher PBES2 encrypts a key with, with the padding of RFC 8018,
/// appendix B.2.5 (the PKCS#7 padding): AES, Triple DES, Camellia, or ARIA
/// in CBC mode, the CBC ciphers of OpenSSL 4.1's default provider, or AES,
/// Camellia, or ARIA in ECB mode, which OpenSSL writes with an empty IV
/// (an OCTET STRING of no bytes) as the scheme's parameters.
///
/// ```
/// use oxi_ssl_pkcs::Pbes2Cipher;
///
/// assert_eq!(Pbes2Cipher::from_name("aes256"), Some(Pbes2Cipher::Aes256Cbc));
/// assert_eq!(Pbes2Cipher::from_name("des3"), Some(Pbes2Cipher::DesEde3Cbc));
/// assert_eq!(Pbes2Cipher::Aes128Cbc.name(), "AES-128-CBC");
/// assert_eq!(Pbes2Cipher::Camellia192Cbc.key_len(), 24);
/// assert_eq!(Pbes2Cipher::DesEde3Cbc.block_len(), 8);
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
    /// Three-key Triple DES in CBC mode, `des-EDE3-CBC` (RFC 8018, appendix
    /// B.2.2), with an 8-byte IV.
    DesEde3Cbc,
    /// Camellia-128 in CBC mode, `camellia128-cbc` (RFC 3657).
    Camellia128Cbc,
    /// Camellia-192 in CBC mode, `camellia192-cbc` (RFC 3657).
    Camellia192Cbc,
    /// Camellia-256 in CBC mode, `camellia256-cbc` (RFC 3657).
    Camellia256Cbc,
    /// ARIA-128 in CBC mode, `aria128-cbc` (RFC 5794).
    Aria128Cbc,
    /// ARIA-192 in CBC mode, `aria192-cbc` (RFC 5794).
    Aria192Cbc,
    /// ARIA-256 in CBC mode, `aria256-cbc` (RFC 5794).
    Aria256Cbc,
    /// AES-128 in ECB mode, `aes-128-ecb`.
    Aes128Ecb,
    /// AES-192 in ECB mode, `aes-192-ecb`.
    Aes192Ecb,
    /// AES-256 in ECB mode, `aes-256-ecb`.
    Aes256Ecb,
    /// Camellia-128 in ECB mode, `camellia-128-ecb`.
    Camellia128Ecb,
    /// Camellia-192 in ECB mode, `camellia-192-ecb`.
    Camellia192Ecb,
    /// Camellia-256 in ECB mode, `camellia-256-ecb`.
    Camellia256Ecb,
    /// ARIA-128 in ECB mode, `aria-128-ecb`.
    Aria128Ecb,
    /// ARIA-192 in ECB mode, `aria-192-ecb`.
    Aria192Ecb,
    /// ARIA-256 in ECB mode, `aria-256-ecb`.
    Aria256Ecb,
}

/// One row of the cipher registry.
struct CipherRow {
    name: &'static str,
    aliases: &'static [&'static str],
    oid: ObjectIdentifier,
    key_len: usize,
    block_len: usize,
    ecb: bool,
}

impl Pbes2Cipher {
    /// Every cipher, AES first, the CBC ones before the ECB ones.
    pub const ALL: [Self; 19] = [
        Self::Aes128Cbc,
        Self::Aes192Cbc,
        Self::Aes256Cbc,
        Self::DesEde3Cbc,
        Self::Camellia128Cbc,
        Self::Camellia192Cbc,
        Self::Camellia256Cbc,
        Self::Aria128Cbc,
        Self::Aria192Cbc,
        Self::Aria256Cbc,
        Self::Aes128Ecb,
        Self::Aes192Ecb,
        Self::Aes256Ecb,
        Self::Camellia128Ecb,
        Self::Camellia192Ecb,
        Self::Camellia256Ecb,
        Self::Aria128Ecb,
        Self::Aria192Ecb,
        Self::Aria256Ecb,
    ];

    /// The registry: OpenSSL's name, the aliases `-v2` accepts besides the
    /// name, the identifier (RFC 3565 section 4.1 and NIST's registry for
    /// AES, RFC 8018 appendix B.2.2 for Triple DES, RFC 3657 section 2.1 and
    /// NTT's arc for Camellia, and RFC 5794 for ARIA), and the key and
    /// block lengths.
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
            Self::DesEde3Cbc => (
                "DES-EDE3-CBC",
                &["des3"],
                const { ObjectIdentifier::from_dotted("1.2.840.113549.3.7") },
                24,
            ),
            Self::Camellia128Cbc => (
                "CAMELLIA-128-CBC",
                &["camellia128"],
                const { ObjectIdentifier::from_dotted("1.2.392.200011.61.1.1.1.2") },
                16,
            ),
            Self::Camellia192Cbc => (
                "CAMELLIA-192-CBC",
                &["camellia192"],
                const { ObjectIdentifier::from_dotted("1.2.392.200011.61.1.1.1.3") },
                24,
            ),
            Self::Camellia256Cbc => (
                "CAMELLIA-256-CBC",
                &["camellia256"],
                const { ObjectIdentifier::from_dotted("1.2.392.200011.61.1.1.1.4") },
                32,
            ),
            Self::Aria128Cbc => (
                "ARIA-128-CBC",
                &["aria128"],
                const { ObjectIdentifier::from_dotted("1.2.410.200046.1.1.2") },
                16,
            ),
            Self::Aria192Cbc => (
                "ARIA-192-CBC",
                &["aria192"],
                const { ObjectIdentifier::from_dotted("1.2.410.200046.1.1.7") },
                24,
            ),
            Self::Aria256Cbc => (
                "ARIA-256-CBC",
                &["aria256"],
                const { ObjectIdentifier::from_dotted("1.2.410.200046.1.1.12") },
                32,
            ),
            Self::Aes128Ecb => (
                "AES-128-ECB",
                &[],
                const { ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.1.1") },
                16,
            ),
            Self::Aes192Ecb => (
                "AES-192-ECB",
                &[],
                const { ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.1.21") },
                24,
            ),
            Self::Aes256Ecb => (
                "AES-256-ECB",
                &[],
                const { ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.1.41") },
                32,
            ),
            Self::Camellia128Ecb => (
                "CAMELLIA-128-ECB",
                &[],
                const { ObjectIdentifier::from_dotted("0.3.4401.5.3.1.9.1") },
                16,
            ),
            Self::Camellia192Ecb => (
                "CAMELLIA-192-ECB",
                &[],
                const { ObjectIdentifier::from_dotted("0.3.4401.5.3.1.9.21") },
                24,
            ),
            Self::Camellia256Ecb => (
                "CAMELLIA-256-ECB",
                &[],
                const { ObjectIdentifier::from_dotted("0.3.4401.5.3.1.9.41") },
                32,
            ),
            Self::Aria128Ecb => (
                "ARIA-128-ECB",
                &[],
                const { ObjectIdentifier::from_dotted("1.2.410.200046.1.1.1") },
                16,
            ),
            Self::Aria192Ecb => (
                "ARIA-192-ECB",
                &[],
                const { ObjectIdentifier::from_dotted("1.2.410.200046.1.1.6") },
                24,
            ),
            Self::Aria256Ecb => (
                "ARIA-256-ECB",
                &[],
                const { ObjectIdentifier::from_dotted("1.2.410.200046.1.1.11") },
                32,
            ),
        };
        let block_len = if self == Self::DesEde3Cbc { 8 } else { 16 };
        let ecb = matches!(
            self,
            Self::Aes128Ecb
                | Self::Aes192Ecb
                | Self::Aes256Ecb
                | Self::Camellia128Ecb
                | Self::Camellia192Ecb
                | Self::Camellia256Ecb
                | Self::Aria128Ecb
                | Self::Aria192Ecb
                | Self::Aria256Ecb
        );
        CipherRow {
            name,
            aliases,
            oid,
            key_len,
            block_len,
            ecb,
        }
    }

    /// OpenSSL's name, such as `AES-256-CBC`.
    pub fn name(self) -> &'static str {
        self.row().name
    }

    /// The aliases OpenSSL takes for the cipher besides its name, such as
    /// `aes256` or `des3`.
    pub fn aliases(self) -> &'static [&'static str] {
        self.row().aliases
    }

    /// The object identifier of the encryption scheme.
    pub fn oid(self) -> ObjectIdentifier {
        self.row().oid
    }

    /// The key length in bytes.
    pub fn key_len(self) -> usize {
        self.row().key_len
    }

    /// The block length in bytes: 8 for Triple DES and 16 for the others.
    pub fn block_len(self) -> usize {
        self.row().block_len
    }

    /// The IV length in bytes: a block in CBC mode, and none in ECB mode.
    pub fn iv_len(self) -> usize {
        if self.row().ecb {
            0
        } else {
            self.row().block_len
        }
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

    pub(crate) fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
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
/// Every hash `openssl pkcs8 -v2prf` offers that oxi-ssl has: MD5, SHA-1,
/// the six SHA-2 hashes, and the four SHA-3 hashes.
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

const PRFS: [PrfRow; 12] = [
    prf_row(Algorithm::Md5, "hmacWithMD5", &[], "1.2.840.113549.2.6"),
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
        // hash has a row; SHA-1's row stands in for the impossible case.
        PRFS.iter()
            .find(|row| row.digest == self.0)
            .unwrap_or(&PRFS[1])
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
    /// The CBC initialization vector, one block of the cipher.
    pub iv: Vec<u8>,
}

impl Pbes2Parameters {
    /// Parameters for `options` with a 16-byte salt and an IV of the
    /// cipher's block drawn from `rng`, salt first.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] when `rng` fails.
    pub fn generate(options: &EncryptOptions, rng: &mut impl Rng) -> Result<Self, Error> {
        let mut salt = vec![0; SALT_LEN];
        let mut iv = vec![0; options.cipher.iv_len()];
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
    pub(crate) fn decode(
        algorithm: &AlgorithmIdentifier<'_>,
        depth: &Reader<'_>,
    ) -> Result<Self, Error> {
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

        let iv = pbes2_iv(&scheme, cipher, &depth)?;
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

    /// Refuses what [`Pbes2Parameters::decrypt`] cannot decrypt, before
    /// anything is derived: more than `max_iterations` iterations, an IV
    /// that is not one block of the cipher, which hand-built parameters can
    /// hold, and a ciphertext that is not a whole, nonzero number of the
    /// cipher's blocks, which a wrong passphrase cannot give.
    pub(crate) fn check(&self, ciphertext: &[u8], max_iterations: u32) -> Result<(), Error> {
        if self.iterations.get() > max_iterations {
            return Err(Error::TooManyIterations);
        }
        let block = self.cipher.block_len();
        if self.iv.len() != self.cipher.iv_len() {
            return Err(Error::InvalidParameters);
        }
        if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(block) {
            return Err(Error::DecryptionFailed);
        }
        Ok(())
    }

    /// PBES2's decryption (RFC 8018, section 6.2.2) of `ciphertext`, which
    /// [`Pbes2Parameters::check`] passed, with `passphrase`: the key from
    /// PBKDF2, CBC over the cipher's blocks in a wiped buffer the
    /// ciphertext's length, and the padding checked. Returns the plaintext
    /// whole, padding and all, with what the padding says, which stays
    /// secret: the caller reads the plaintext as far as its own encoding
    /// goes and then asks [`Padding::ends_at`] whether the padding checks
    /// and ends it there. Nothing here fails, so nothing a secret decides
    /// comes back as an error. Not generic and kept out of line, so that the
    /// constant-time scans start at it: `pkcs8.scan`, and `pkcs12.scan`
    /// through the PKCS #12 roots that call it.
    #[inline(never)]
    pub(crate) fn decrypt(
        &self,
        ciphertext: &[u8],
        passphrase: &[u8],
    ) -> (Zeroizing<Vec<u8>>, Padding) {
        let mut plaintext = Zeroizing::new(ciphertext.to_vec());
        self.cbc(passphrase, &mut plaintext, Direction::Decrypt);
        let padding = Padding::of(&plaintext, self.cipher.block_len());
        (plaintext, padding)
    }

    /// PBES2's encryption (RFC 8018, section 6.2.1) of `plaintext` with
    /// `passphrase`: the padding of appendix B.2.5, then CBC in place in the
    /// buffer the ciphertext is returned in, whose capacity is set once, so
    /// the plaintext copied into it is encrypted where it lies and leaves no
    /// copy behind.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameters`] for an iteration count above 2^31 − 1,
    /// which no reader takes, or an IV that is not one block of the cipher,
    /// before anything is derived.
    pub(crate) fn encrypt(&self, plaintext: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, Error> {
        let block = self.cipher.block_len();
        if self.iterations.get() > MAX_ITERATIONS || self.iv.len() != self.cipher.iv_len() {
            return Err(Error::InvalidParameters);
        }
        let pad = block - plaintext.len() % block;
        let mut ciphertext = Vec::with_capacity(plaintext.len() + pad);
        ciphertext.extend_from_slice(plaintext);
        ciphertext.resize(plaintext.len() + pad, pad as u8);
        self.seal(passphrase, &mut ciphertext);
        Ok(ciphertext)
    }

    /// The CBC encryption of [`Pbes2Parameters::encrypt`], on the padded
    /// plaintext in `buffer`. Not generic and kept out of line, so that the
    /// constant-time scan starts at it.
    #[inline(never)]
    fn seal(&self, passphrase: &[u8], buffer: &mut [u8]) {
        self.cbc(passphrase, buffer, Direction::Encrypt);
    }

    /// CBC under the cipher keyed from `passphrase`, over `buffer` in place:
    /// the one place PBKDF2 runs. Each derived key lives in a wiped buffer
    /// of its exact length and is copied only into the cipher's key
    /// schedule, and the CBC itself is oxi-ssl-symm's core.
    fn cbc(&self, passphrase: &[u8], buffer: &mut [u8], direction: Direction) {
        cbc_keyed(
            self.cipher,
            passphrase,
            &self.iv,
            buffer,
            direction,
            |passphrase, key| self.key(passphrase, key),
        );
    }

    /// PBES2's key from `passphrase`, by PBKDF2 under the parameters, into
    /// `key`, a wiped buffer of the cipher's key length. Each PRF's hash
    /// runs as the generic PBKDF2 that `scripts/ct-scans/hash.scan` roots.
    fn key(&self, passphrase: &[u8], key: &mut [u8]) {
        // PBKDF2 refuses only no iterations and keys past 2^32 - 1 blocks of
        // its PRF, which parsed parameters never hold, and every PRF is a
        // hash with a fixed output, so the derivation cannot fail.
        let _ = with_prf_digest!(self.prf.digest(), D => pbkdf2::derive::<D>(
            passphrase,
            &self.salt,
            self.iterations.get(),
            key,
        ));
    }
}

/// `cipher`'s mode, CBC from `iv` or ECB, over `buffer` in place, its key
/// derived from `passphrase` by `derive` into a wiped buffer of its exact
/// length and copied only into the cipher's key schedule; the blocks run
/// through oxi-ssl-symm's cores.
fn cbc_keyed(
    cipher: Pbes2Cipher,
    passphrase: &[u8],
    iv: &[u8],
    buffer: &mut [u8],
    direction: Direction,
    derive: impl FnOnce(&[u8], &mut [u8]),
) {
    let ecb = cipher.row().ecb;
    match cipher {
        Pbes2Cipher::Aes128Cbc | Pbes2Cipher::Aes128Ecb => {
            let cipher = Aes128::new(&keyed(passphrase, derive));
            run(&cipher, ecb, iv, buffer, direction);
        }
        Pbes2Cipher::Aes192Cbc | Pbes2Cipher::Aes192Ecb => {
            let cipher = Aes192::new(&keyed(passphrase, derive));
            run(&cipher, ecb, iv, buffer, direction);
        }
        Pbes2Cipher::Aes256Cbc | Pbes2Cipher::Aes256Ecb => {
            let cipher = Aes256::new(&keyed(passphrase, derive));
            run(&cipher, ecb, iv, buffer, direction);
        }
        Pbes2Cipher::DesEde3Cbc => {
            let cipher = DesEde3::new(&keyed(passphrase, derive));
            run(&cipher, ecb, iv, buffer, direction);
        }
        Pbes2Cipher::Camellia128Cbc | Pbes2Cipher::Camellia128Ecb => {
            let cipher = Camellia128::new(&keyed(passphrase, derive));
            run(&cipher, ecb, iv, buffer, direction);
        }
        Pbes2Cipher::Camellia192Cbc | Pbes2Cipher::Camellia192Ecb => {
            let cipher = Camellia192::new(&keyed(passphrase, derive));
            run(&cipher, ecb, iv, buffer, direction);
        }
        Pbes2Cipher::Camellia256Cbc | Pbes2Cipher::Camellia256Ecb => {
            let cipher = Camellia256::new(&keyed(passphrase, derive));
            run(&cipher, ecb, iv, buffer, direction);
        }
        Pbes2Cipher::Aria128Cbc | Pbes2Cipher::Aria128Ecb => {
            let cipher = Aria128::new(&keyed(passphrase, derive));
            run(&cipher, ecb, iv, buffer, direction);
        }
        Pbes2Cipher::Aria192Cbc | Pbes2Cipher::Aria192Ecb => {
            let cipher = Aria192::new(&keyed(passphrase, derive));
            run(&cipher, ecb, iv, buffer, direction);
        }
        Pbes2Cipher::Aria256Cbc | Pbes2Cipher::Aria256Ecb => {
            let cipher = Aria256::new(&keyed(passphrase, derive));
            run(&cipher, ecb, iv, buffer, direction);
        }
    }
}

/// An `N`-byte key `derive` fills from `passphrase`, in a wiped buffer.
fn keyed<const N: usize>(
    passphrase: &[u8],
    derive: impl FnOnce(&[u8], &mut [u8]),
) -> Zeroizing<[u8; N]> {
    let mut key = Zeroizing::new([0u8; N]);
    derive(passphrase, &mut *key);
    key
}

/// The IV a PBES2 encryptionScheme carries in its parameters, an OCTET
/// STRING of the cipher's IV length read one level below `depth`. An ECB
/// cipher takes no IV, and its parameters may be left out, as OpenSSL
/// reads them; NULL in their place is refused, as OpenSSL refuses it.
fn pbes2_iv(
    scheme: &AlgorithmIdentifier<'_>,
    cipher: Pbes2Cipher,
    depth: &Reader<'_>,
) -> Result<Vec<u8>, Error> {
    let Some(parameters) = scheme.parameters() else {
        return match cipher.iv_len() {
            0 => Ok(Vec::new()),
            _ => Err(Error::InvalidParameters),
        };
    };
    let mut outer = depth.encapsulated(parameters)?;
    let iv = outer.read::<OctetString>()?.as_bytes().to_vec();
    outer.finish()?;
    if iv.len() != cipher.iv_len() {
        return Err(Error::InvalidParameters);
    }
    Ok(iv)
}

/// The parameters of PBES2 with scrypt in place of PBKDF2 (RFC 7914,
/// section 7), parsed whole: scrypt's salt and cost, and the cipher and its
/// IV. The key length is the cipher's.
///
/// ```text
/// scrypt-params ::= SEQUENCE {
///   salt OCTET STRING,
///   costParameter INTEGER (1..MAX),
///   blockSize INTEGER (1..MAX),
///   parallelizationParameter INTEGER (1..MAX),
///   keyLength INTEGER (1..MAX) OPTIONAL }
/// ```
///
/// Building the value by hand gives the deterministic encryption of
/// [`EncryptedPrivateKeyInfo::encrypt_with_scheme`](crate::EncryptedPrivateKeyInfo::encrypt_with_scheme).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScryptParameters {
    /// The scrypt salt.
    pub salt: Vec<u8>,
    /// N, r, and p.
    pub params: scrypt::Params,
    /// The cipher.
    pub cipher: Pbes2Cipher,
    /// The CBC initialization vector, one block of the cipher.
    pub iv: Vec<u8>,
}

impl ScryptParameters {
    /// The parameters of a PBES2 identifier whose key derivation is
    /// scrypt, each nested element one level below `depth`.
    pub(crate) fn decode(
        algorithm: &AlgorithmIdentifier<'_>,
        depth: &Reader<'_>,
    ) -> Result<Self, Error> {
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
        if *kdf.oid() != SCRYPT {
            return Err(Error::UnsupportedEncryption);
        }
        let cipher = Pbes2Cipher::from_oid(scheme.oid()).ok_or(Error::UnsupportedEncryption)?;
        let mut outer = depth.encapsulated(kdf.parameters().ok_or(Error::InvalidParameters)?)?;
        let mut kdf_fields = outer.read_sequence()?;
        outer.finish()?;
        let salt = kdf_fields.read::<OctetString>()?.as_bytes().to_vec();
        let n = kdf_fields.read::<u64>()?;
        let r = u32::try_from(kdf_fields.read::<u64>()?).map_err(|_| Error::InvalidParameters)?;
        let p = u32::try_from(kdf_fields.read::<u64>()?).map_err(|_| Error::InvalidParameters)?;
        if let Some(key_len) = kdf_fields.read_optional::<u64>()?
            && usize::try_from(key_len).ok() != Some(cipher.key_len())
        {
            return Err(Error::InvalidParameters);
        }
        kdf_fields.finish()?;
        let iv = pbes2_iv(&scheme, cipher, &depth)?;
        let params = scrypt::Params { n, r, p };
        if !valid_scrypt(&params) {
            return Err(Error::InvalidParameters);
        }
        Ok(Self {
            salt,
            params,
            cipher,
            iv,
        })
    }

    /// Writes the encryptionAlgorithm identifier as OpenSSL does: no
    /// keyLength.
    pub fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.write(&PBES2);
            w.sequence(|w| {
                w.sequence(|w| {
                    w.write(&SCRYPT);
                    w.sequence(|w| {
                        w.write(&OctetString::new(&self.salt));
                        w.write(&self.params.n);
                        w.write(&u64::from(self.params.r));
                        w.write(&u64::from(self.params.p));
                    });
                });
                w.sequence(|w| {
                    w.write(&self.cipher.oid());
                    w.write(&OctetString::new(&self.iv));
                });
            });
        });
    }

    /// Refuses, before anything is derived, what [`ScryptParameters::decrypt`]
    /// cannot decrypt or would take longer than `limits` allow: scrypt's
    /// cost over the limits gives [`Error::TooManyIterations`], an IV that is
    /// not one block of the cipher [`Error::InvalidParameters`], and a
    /// ciphertext that is not a whole, nonzero number of blocks
    /// [`Error::DecryptionFailed`].
    pub(crate) fn check(&self, ciphertext: &[u8], limits: &scrypt::Limits) -> Result<(), Error> {
        self.check_cost(limits)?;
        let block = self.cipher.block_len();
        if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(block) {
            return Err(Error::DecryptionFailed);
        }
        Ok(())
    }

    /// The checks of [`ScryptParameters::check`] that do not look at the
    /// ciphertext.
    fn check_cost(&self, limits: &scrypt::Limits) -> Result<(), Error> {
        if !valid_scrypt(&self.params) || self.iv.len() != self.cipher.iv_len() {
            return Err(Error::InvalidParameters);
        }
        if self.params.memory() > u128::from(limits.max_memory)
            || self.params.work() > u128::from(limits.max_work)
        {
            return Err(Error::TooManyIterations);
        }
        Ok(())
    }

    /// The decryption of `ciphertext`, which [`ScryptParameters::check`]
    /// passed under `limits`, with `passphrase`, as
    /// [`Pbes2Parameters::decrypt`] runs it with scrypt's key: the plaintext
    /// whole, with what its padding says. Not generic and kept out of line,
    /// so that `scripts/ct-scans/pkcs8.scan` starts at it; scrypt.scan roots
    /// `oxi_ssl_hash::scrypt::derive`, which reads its memory at addresses
    /// the passphrase decides, as RFC 7914 defines it
    /// (`oxi_ssl_hash::scrypt`).
    #[inline(never)]
    pub(crate) fn decrypt(
        &self,
        ciphertext: &[u8],
        passphrase: &[u8],
        limits: &scrypt::Limits,
    ) -> (Zeroizing<Vec<u8>>, Padding) {
        let mut plaintext = Zeroizing::new(ciphertext.to_vec());
        self.cbc(passphrase, limits, &mut plaintext, Direction::Decrypt);
        let padding = Padding::of(&plaintext, self.cipher.block_len());
        (plaintext, padding)
    }

    /// The encryption of `plaintext` with `passphrase`, as
    /// [`Pbes2Parameters::encrypt`] runs it with scrypt's key, under
    /// OpenSSL's default limits.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameters`] for scrypt parameters RFC 7914 refuses,
    /// or an IV that is not one block of the cipher, and
    /// [`Error::TooManyIterations`] for a cost over the default limits.
    pub(crate) fn encrypt(&self, plaintext: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, Error> {
        let limits = scrypt::Limits::default();
        self.check_cost(&limits)?;
        let block = self.cipher.block_len();
        let pad = block - plaintext.len() % block;
        let mut ciphertext = Vec::with_capacity(plaintext.len() + pad);
        ciphertext.extend_from_slice(plaintext);
        ciphertext.resize(plaintext.len() + pad, pad as u8);
        self.seal(passphrase, &limits, &mut ciphertext);
        Ok(ciphertext)
    }

    /// The CBC encryption of [`ScryptParameters::encrypt`], on the padded
    /// plaintext in `buffer`. Not generic and kept out of line, so that the
    /// constant-time scan starts at it.
    #[inline(never)]
    fn seal(&self, passphrase: &[u8], limits: &scrypt::Limits, buffer: &mut [u8]) {
        self.cbc(passphrase, limits, buffer, Direction::Encrypt);
    }

    fn cbc(
        &self,
        passphrase: &[u8],
        limits: &scrypt::Limits,
        buffer: &mut [u8],
        direction: Direction,
    ) {
        cbc_keyed(
            self.cipher,
            passphrase,
            &self.iv,
            buffer,
            direction,
            |passphrase, key| {
                // `check` has passed the parameters and the limits, and the
                // key is at most 32 bytes, so the derivation fails only when
                // the memory cannot be allocated, which leaves the key zero
                // and the decryption failing as a wrong passphrase does.
                let _ = scrypt::derive(passphrase, &self.salt, &self.params, limits, key);
            },
        );
    }
}

/// RFC 7914's rules on N, r, and p, which OpenSSL checks: N a power of
/// two above 1 and below 2^(16 r), r and p at least 1, and `p r` below
/// 2^30.
fn valid_scrypt(params: &scrypt::Params) -> bool {
    let (n, r, p) = (params.n, params.r, params.p);
    let n_fits = u64::from(r) >= 4 || n < 1 << (16 * r);
    n >= 2
        && n.is_power_of_two()
        && r > 0
        && p > 0
        && n_fits
        && u64::from(p) * u64::from(r) < 1 << 30
}

/// Which way the cipher runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    Encrypt,
    Decrypt,
}

/// `cipher`'s `N`-byte blocks over `buffer`, in place: each block alone
/// in ECB mode, or chained in CBC mode from `iv`. [`Pbes2Parameters::check`]
/// and [`Pbes2Parameters::encrypt`] have made the IV the mode's length and
/// the buffer whole blocks; anything else leaves the buffer as it is.
fn run<const N: usize, C: BlockCipher<N>>(
    cipher: &C,
    ecb: bool,
    iv: &[u8],
    buffer: &mut [u8],
    direction: Direction,
) {
    let (blocks, []) = buffer.as_chunks_mut::<N>() else {
        return;
    };
    if ecb {
        // ECB runs each block alone and takes no IV: each block is a
        // one-block CBC message under a zero IV, through the CBC core the
        // constant-time scans root.
        for block in blocks.iter_mut() {
            let mut chain = [0u8; N];
            let block = core::slice::from_mut(block);
            match direction {
                Direction::Decrypt => cbc_decrypt_in_place(cipher, &mut chain, block),
                Direction::Encrypt => cbc_encrypt_in_place(cipher, &mut chain, block),
            }
        }
        return;
    }
    let Ok(mut chain) = <[u8; N]>::try_from(iv) else {
        return;
    };
    match direction {
        Direction::Decrypt => cbc_decrypt_in_place(cipher, &mut chain, blocks),
        Direction::Encrypt => cbc_encrypt_in_place(cipher, &mut chain, blocks),
    }
}

/// Runs `$body` with `$d` the [`Digest`](oxi_ssl_hash::Digest) type of a
/// PBKDF2 PRF's hash, giving `Some` of what it gives, or `None` for a hash
/// no PRF runs over, which a [`Pbkdf2Prf`] never holds.
macro_rules! with_prf_digest {
    ($digest:expr, $d:ident => $body:expr) => {
        match $digest {
            Algorithm::Md5 => with_prf_digest!(@run oxi_ssl_hash::Md5, $d, $body),
            Algorithm::Sha1 => with_prf_digest!(@run oxi_ssl_hash::Sha1, $d, $body),
            Algorithm::Sha224 => with_prf_digest!(@run oxi_ssl_hash::Sha224, $d, $body),
            Algorithm::Sha256 => with_prf_digest!(@run oxi_ssl_hash::Sha256, $d, $body),
            Algorithm::Sha384 => with_prf_digest!(@run oxi_ssl_hash::Sha384, $d, $body),
            Algorithm::Sha512 => with_prf_digest!(@run oxi_ssl_hash::Sha512, $d, $body),
            Algorithm::Sha512_224 => with_prf_digest!(@run oxi_ssl_hash::Sha512_224, $d, $body),
            Algorithm::Sha512_256 => with_prf_digest!(@run oxi_ssl_hash::Sha512_256, $d, $body),
            Algorithm::Sha3_224 => with_prf_digest!(@run oxi_ssl_hash::Sha3_224, $d, $body),
            Algorithm::Sha3_256 => with_prf_digest!(@run oxi_ssl_hash::Sha3_256, $d, $body),
            Algorithm::Sha3_384 => with_prf_digest!(@run oxi_ssl_hash::Sha3_384, $d, $body),
            Algorithm::Sha3_512 => with_prf_digest!(@run oxi_ssl_hash::Sha3_512, $d, $body),
            _ => None,
        }
    };
    (@run $digest:ty, $d:ident, $body:expr) => {{
        type $d = $digest;
        Some($body)
    }};
}
use with_prf_digest;

/// What the PKCS #7 padding at the end of a decrypted buffer says (RFC
/// 8018, appendix B.2.5): how long the plaintext is without it, and whether
/// it checks. Both are secret: a reader learns them only through
/// [`Padding::ends_at`], once it has read the plaintext as far as the
/// plaintext's own encoding goes, so neither how far it reads nor how long
/// that takes depends on the padding.
#[derive(Clone, Copy)]
pub(crate) struct Padding {
    len: usize,
    valid: Choice,
}

impl Padding {
    /// The padding of `plaintext` for `block`-byte blocks, checked in
    /// constant time by oxi-ssl-symm.
    pub(crate) fn of(plaintext: &[u8], block: usize) -> Self {
        let (len, valid) = pkcs7_unpadded_len(plaintext, block);
        Self { len, valid }
    }

    /// What a mode with no padding says: the plaintext is all `len`
    /// bytes, which are as public as the ciphertext's length.
    pub(crate) fn whole(len: usize) -> Self {
        Self {
            len,
            valid: Choice::from(1),
        }
    }

    /// Whether the padding checks and the plaintext without it is exactly
    /// `end` bytes, where the reading of the plaintext stopped: one
    /// [`Choice`], folded in constant time, which the caller releases as the
    /// outcome the decryption shows by failing. Not generic and kept out of
    /// line, so that `scripts/ct-scans/pkcs8.scan` roots it.
    #[inline(never)]
    pub(crate) fn ends_at(self, end: usize) -> Choice {
        self.valid & self.len.ct_eq(&end)
    }
}

/// A length the constant-time scans take as public: a password's
/// BMPString's, which its characters decide and the derivation's work shows
/// anyway. The scans count every value computed from a secret as secret,
/// so `scripts/ct-scans/pkcs12.scan` names this function with `declassify`,
/// and the callers read the length here once and pass it on as a value. Out
/// of line, so the scans see the call, and through `black_box`, so the
/// compiler cannot see through it and drop the call.
#[inline(never)]
pub(crate) fn release_len(len: &usize) -> usize {
    core::hint::black_box(*len)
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
    /// than AES, Triple DES, Camellia or ARIA in CBC mode;
    /// [`Error::InvalidParameters`] for missing parameters, an iteration
    /// count of 0 or above 2^31 − 1, a keyLength that is not the cipher's,
    /// PRF parameters other than NULL, or an IV that is not one block of the
    /// cipher; and [`Error::Der`] for parameters that are not DER.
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
        let (mut plaintext, padding) =
            self.decrypt_at(passphrase, &Reader::new(&[]), DEFAULT_MAX_ITERATIONS)?;
        if bool::from(padding.valid) {
            plaintext.truncate(padding.len);
            Ok(plaintext)
        } else {
            Err(Error::DecryptionFailed)
        }
    }

    /// [`EncryptedPrivateKeyInfo::decrypt`] with the parameters read one
    /// level below `depth`, refusing more than `max_iterations` iterations,
    /// and leaving the padding to the caller: the plaintext comes back
    /// whole, with what its padding says. Everything that can fail is
    /// checked first, before anything is derived; the decryption itself,
    /// [`Pbes2Parameters::decrypt`], cannot fail.
    pub(crate) fn decrypt_at(
        &self,
        passphrase: &[u8],
        depth: &Reader<'_>,
        max_iterations: u32,
    ) -> Result<(Zeroizing<Vec<u8>>, Padding), Error> {
        let parameters = Pbes2Parameters::decode(&self.algorithm, depth)?;
        parameters.check(self.encrypted_data, max_iterations)?;
        Ok(parameters.decrypt(self.encrypted_data, passphrase))
    }

    /// The DER of an EncryptedPrivateKeyInfo holding `private_key_info`
    /// encrypted under `passphrase` with `parameters`: PBES2's encryption
    /// operation (RFC 8018, section 6.2.1), with no randomness of its own.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameters`] for an iteration count above 2^31 − 1,
    /// which no reader takes, or an IV that is not one block of the cipher,
    /// before anything is derived.
    pub fn encrypt(
        private_key_info: &[u8],
        passphrase: &[u8],
        parameters: &Pbes2Parameters,
    ) -> Result<Vec<u8>, Error> {
        let ciphertext = parameters.encrypt(private_key_info, passphrase)?;
        let mut writer = Writer::new();
        writer.sequence(|w| {
            parameters.encode(w);
            w.write(&OctetString::new(&ciphertext));
        });
        Ok(writer.into_vec())
    }

    /// The DER of an EncryptedPrivateKeyInfo holding `private_key_info`
    /// encrypted under `passphrase` with `scheme`, with no randomness of its
    /// own: PBES2 with PBKDF2 or scrypt, or a PKCS #12 scheme over Triple
    /// DES, as `openssl pkcs8 -topk8 -v2`, `-scrypt`, and `-v1` write them.
    /// The PKCS #12 schemes key from the passphrase's BMPString, as OpenSSL
    /// keys them in a PKCS#8 file too.
    ///
    /// ```
    /// use std::num::NonZeroU32;
    ///
    /// use oxi_ssl_pkcs::pkcs12::{EncryptionScheme, Pkcs12PbeCipher, Pkcs12PbeParameters};
    /// use oxi_ssl_pkcs::{EncryptedPrivateKeyInfo, PrivateKey};
    /// use oxi_ssl_pkey::ed25519::SigningKey;
    ///
    /// let key = PrivateKey::from(SigningKey::from_seed(&[7; 32]));
    /// let scheme = EncryptionScheme::Pkcs12Pbe(Pkcs12PbeParameters {
    ///     cipher: Pkcs12PbeCipher::DesEde3Cbc,
    ///     salt: vec![1; 8],
    ///     iterations: NonZeroU32::new(2048).expect("nonzero"),
    /// });
    /// let der = EncryptedPrivateKeyInfo::encrypt_with_scheme(&key.to_der(), b"secret", &scheme)?;
    /// let read = PrivateKey::from_encrypted_der(&der, b"secret")?;
    /// assert_eq!(read.public_key(), key.public_key());
    /// # Ok::<(), oxi_ssl_pkcs::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameters`] for parameters no reader takes: an
    /// iteration count above 2^31 − 1, scrypt parameters RFC 7914 refuses,
    /// or an IV that is not one block of the cipher;
    /// [`Error::TooManyIterations`] for scrypt's cost over OpenSSL's
    /// default limits.
    pub fn encrypt_with_scheme(
        private_key_info: &[u8],
        passphrase: &[u8],
        scheme: &crate::pkcs12::EncryptionScheme,
    ) -> Result<Vec<u8>, Error> {
        if scheme.iterations().get() > MAX_ITERATIONS {
            return Err(Error::InvalidParameters);
        }
        let ciphertext = scheme
            .encrypt(private_key_info, Some(passphrase))
            .map_err(Error::from)?;
        let mut writer = Writer::new();
        writer.sequence(|w| {
            scheme.encode(w);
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

    use oxi_ssl_asn1::{ObjectIdentifier, Reader, Writer};

    use super::{
        EncryptedPrivateKeyInfo, Pbes2Cipher, Pbes2Parameters, Pbkdf2Prf, ScryptParameters,
    };
    use crate::{AlgorithmIdentifier, Error};

    fn parameters(cipher: Pbes2Cipher, prf: Pbkdf2Prf) -> Pbes2Parameters {
        Pbes2Parameters {
            salt: vec![1; 16],
            iterations: NonZeroU32::new(3).expect("nonzero"),
            prf,
            cipher,
            iv: vec![2; cipher.iv_len()],
        }
    }

    /// A PBES2 AlgorithmIdentifier `der` with the encryptionScheme's
    /// parameters replaced by the DER `parameters`, or left out.
    fn scheme_parameters(der: &[u8], parameters: Option<&[u8]>) -> Vec<u8> {
        let mut reader = Reader::new(der);
        let mut outer = reader.read_sequence().expect("AlgorithmIdentifier");
        let oid = outer.read::<ObjectIdentifier>().expect("PBES2");
        let mut fields = outer.read_sequence().expect("PBES2-params");
        let kdf = fields.read_element().expect("keyDerivationFunc");
        let mut scheme = fields.read_sequence().expect("encryptionScheme");
        let cipher = scheme.read::<ObjectIdentifier>().expect("cipher");
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.write(&oid);
            w.sequence(|w| {
                w.element(kdf.tag(), kdf.contents());
                w.sequence(|w| {
                    w.write(&cipher);
                    if let Some(element) =
                        parameters.and_then(|der| Reader::new(der).read_element().ok())
                    {
                        w.element(element.tag(), element.contents());
                    }
                });
            });
        });
        writer.into_vec()
    }

    /// PBES2 over an ECB cipher whose encryptionScheme leaves out its
    /// parameters reads as an empty IV, with PBKDF2 and with scrypt, as
    /// OpenSSL reads it; NULL in their place is refused, as OpenSSL refuses
    /// it, and a cipher with an IV still needs one.
    #[test]
    fn an_ecb_scheme_may_leave_out_its_parameters() {
        let pbkdf2 = parameters(Pbes2Cipher::Aes128Ecb, Pbkdf2Prf::HMAC_SHA256);
        let mut der = Writer::new();
        pbkdf2.encode(&mut der);
        let der = der.into_vec();
        let scrypt = ScryptParameters {
            salt: vec![1; 16],
            params: oxi_ssl_hash::scrypt::Params {
                n: 1024,
                r: 8,
                p: 1,
            },
            cipher: Pbes2Cipher::Aria256Ecb,
            iv: Vec::new(),
        };
        let mut scrypt_der = Writer::new();
        scrypt.encode(&mut scrypt_der);
        let scrypt_der = scrypt_der.into_vec();
        for (parameters, read) in [
            (None, true),
            (Some(&[0x04, 0x00][..]), true),
            (Some(&[0x05, 0x00][..]), false),
        ] {
            let edited = scheme_parameters(&der, parameters);
            let algorithm = AlgorithmIdentifier::decode(&mut Reader::new(&edited)).expect("parses");
            assert_eq!(
                Pbes2Parameters::from_algorithm(&algorithm).ok().as_ref(),
                read.then_some(&pbkdf2),
                "{parameters:02x?}"
            );
            let edited = scheme_parameters(&scrypt_der, parameters);
            let algorithm = AlgorithmIdentifier::decode(&mut Reader::new(&edited)).expect("parses");
            assert_eq!(
                ScryptParameters::decode(&algorithm, &Reader::new(&[]))
                    .ok()
                    .as_ref(),
                read.then_some(&scrypt),
                "{parameters:02x?}"
            );
        }
        let cbc = parameters(Pbes2Cipher::Aes128Cbc, Pbkdf2Prf::HMAC_SHA256);
        let mut der = Writer::new();
        cbc.encode(&mut der);
        let edited = scheme_parameters(&der.into_vec(), None);
        let algorithm = AlgorithmIdentifier::decode(&mut Reader::new(&edited)).expect("parses");
        assert_eq!(
            Pbes2Parameters::from_algorithm(&algorithm),
            Err(Error::InvalidParameters)
        );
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
            for alias in cipher.aliases() {
                assert_eq!(Pbes2Cipher::from_name(alias), Some(cipher), "{alias}");
            }
        }
        assert_eq!(
            Pbes2Cipher::from_name("CAMELLIA256"),
            Some(Pbes2Cipher::Camellia256Cbc)
        );
        assert_eq!(
            Pbes2Cipher::from_name("aria-192-cbc"),
            Some(Pbes2Cipher::Aria192Cbc)
        );
        assert_eq!(Pbes2Cipher::from_name("des-ede3"), None);
        for prf in Pbkdf2Prf::all() {
            assert_eq!(Pbkdf2Prf::from_name(prf.name()), Some(prf));
            assert_eq!(Pbkdf2Prf::from_name(&prf.oid().to_string()), Some(prf));
            assert_eq!(Pbkdf2Prf::new(prf.digest()), Some(prf));
        }
        assert_eq!(Pbkdf2Prf::all().count(), 12);
        assert_eq!(Pbkdf2Prf::new(Algorithm::Shake256), None);
    }

    /// Every cipher writes a ciphertext of whole blocks one block longer at
    /// most, and reads back every plaintext length.
    #[test]
    fn every_length_round_trips() {
        for cipher in Pbes2Cipher::ALL {
            let parameters = parameters(cipher, Pbkdf2Prf::HMAC_SHA1);
            let block = cipher.block_len();
            for len in 0..40 {
                let plaintext: Vec<u8> = (0..len).map(|i| i as u8).collect();
                let der = EncryptedPrivateKeyInfo::encrypt(&plaintext, b"p", &parameters)
                    .expect("encrypts");
                let info = EncryptedPrivateKeyInfo::from_der(&der).expect("parses");
                assert_eq!(info.encrypted_data.len(), (len / block + 1) * block);
                assert_eq!(info.decrypt(b"p").expect("decrypts").as_slice(), plaintext);
            }
        }
    }

    /// The decryption gives the whole plaintext, and its padding ends it at
    /// exactly one length for the PKCS#7 endings, the plaintext's without
    /// them, and at none for every other: each last byte from 0 to 255, and
    /// each padding byte but the last changed in turn, sealed raw so the
    /// padding is whatever the test puts there, over 16-byte and 8-byte
    /// blocks.
    #[test]
    fn the_padding_alone_decides_where_the_plaintext_ends() {
        for cipher in [Pbes2Cipher::Aria192Cbc, Pbes2Cipher::DesEde3Cbc] {
            let parameters = parameters(cipher, Pbkdf2Prf::HMAC_SHA256);
            let block = cipher.block_len();
            let opened = |plaintext: &[u8]| {
                let mut ciphertext = plaintext.to_vec();
                parameters.seal(b"pass", &mut ciphertext);
                assert_eq!(parameters.check(&ciphertext, 3), Ok(()));
                let (plaintext, padding) = parameters.decrypt(&ciphertext, b"pass");
                let ends: Vec<usize> = (0..=3 * block)
                    .filter(|&end| bool::from(padding.ends_at(end)))
                    .collect();
                (plaintext.to_vec(), ends)
            };
            for pad in 0..=255u8 {
                let count = usize::from(pad).clamp(1, block);
                let mut plaintext = vec![0xa5u8; 2 * block];
                plaintext[2 * block - count..].fill(pad);
                if (1..=block).contains(&usize::from(pad)) {
                    let end = 2 * block - usize::from(pad);
                    assert_eq!(
                        opened(&plaintext),
                        (plaintext.clone(), vec![end]),
                        "{} {pad}",
                        cipher.name()
                    );
                    for at in 2 * block - count..2 * block - 1 {
                        let mut changed = plaintext.clone();
                        changed[at] ^= 1;
                        assert_eq!(opened(&changed), (changed, vec![]), "{pad}, byte {at}");
                    }
                } else {
                    assert_eq!(opened(&plaintext), (plaintext, vec![]), "{pad}");
                }
            }
        }
    }

    /// What the decryption cannot take is refused before anything is
    /// derived: too many iterations, an IV that is not one block of the
    /// cipher, and a ciphertext that is empty or not whole blocks.
    #[test]
    fn check_refuses_what_decrypt_cannot_take() {
        let des = parameters(Pbes2Cipher::DesEde3Cbc, Pbkdf2Prf::HMAC_SHA1);
        assert_eq!(des.check(&[0; 8], 3), Ok(()));
        assert_eq!(des.check(&[0; 8], 2), Err(Error::TooManyIterations));
        assert_eq!(des.check(&[], 3), Err(Error::DecryptionFailed));
        assert_eq!(des.check(&[0; 12], 3), Err(Error::DecryptionFailed));
        let mut long_iv = des.clone();
        long_iv.iv = vec![2; 16];
        assert_eq!(long_iv.check(&[0; 16], 3), Err(Error::InvalidParameters));
        assert_eq!(
            EncryptedPrivateKeyInfo::encrypt(&[1; 5], b"p", &long_iv),
            Err(Error::InvalidParameters)
        );
        let aes = parameters(Pbes2Cipher::Aes128Cbc, Pbkdf2Prf::HMAC_SHA1);
        assert_eq!(aes.check(&[0; 16], 3), Ok(()));
        assert_eq!(aes.check(&[0; 8], 3), Err(Error::DecryptionFailed));
    }

    /// A file whose IV is not one block of its cipher is refused as it is
    /// read: 16 bytes for Triple DES, 8 for AES and Camellia.
    #[test]
    fn an_iv_of_another_block_is_refused_when_read() {
        for (cipher, iv_len) in [
            (Pbes2Cipher::DesEde3Cbc, 16),
            (Pbes2Cipher::Aes256Cbc, 8),
            (Pbes2Cipher::Camellia128Cbc, 8),
            (Pbes2Cipher::Aes128Cbc, 0),
            (Pbes2Cipher::Aes128Ecb, 16),
            (Pbes2Cipher::Aria256Ecb, 1),
        ] {
            let mut wrong = parameters(cipher, Pbkdf2Prf::HMAC_SHA256);
            wrong.iv = vec![2; iv_len];
            let mut writer = oxi_ssl_asn1::Writer::new();
            writer.sequence(|w| {
                wrong.encode(w);
                w.write(&oxi_ssl_asn1::OctetString::new(&[0; 32]));
            });
            let der = writer.into_vec();
            let info = EncryptedPrivateKeyInfo::from_der(&der).expect("the container parses");
            assert_eq!(info.parameters(), Err(Error::InvalidParameters), "{cipher}");
            assert_eq!(info.decrypt(b"pass").err(), Some(Error::InvalidParameters));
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

    /// A P-256 key, 138 bytes of PKCS #8 whose last block holds 10 bytes of
    /// its public key and 6 of padding, encrypted under "pass", and the
    /// ciphertext changed each way a padding oracle attack changes it: the
    /// padding broken, the padding ending one byte late, the padding ending
    /// one byte early, and the padding intact with a byte of the public key
    /// changed two blocks back. Only the last decrypts to padding that
    /// checks and ends where the PrivateKeyInfo does.
    fn tampered_keys() -> (Vec<u8>, Vec<(&'static str, Vec<u8>)>) {
        let key = oxi_ssl_pkey::ec::PrivateKey::from_bytes(oxi_ssl_pkey::ec::Curve::P256, &[7; 32])
            .expect("scalar");
        let plaintext = crate::PrivateKey::from(key).to_der();
        let (len, pad) = (plaintext.len(), 6u8);
        assert_eq!(len % 16, 16 - usize::from(pad));
        let parameters = parameters(Pbes2Cipher::Aes128Cbc, Pbkdf2Prf::HMAC_SHA256);
        let der =
            EncryptedPrivateKeyInfo::encrypt(&plaintext, b"pass", &parameters).expect("encrypts");
        let info = EncryptedPrivateKeyInfo::from_der(&der).expect("parses");
        // XOR on this block lands on the last block of the plaintext.
        let previous = info.encrypted_data.len() - 32;
        let changed = |change: &dyn Fn(&mut [u8])| {
            let mut ciphertext = info.encrypted_data.to_vec();
            change(&mut ciphertext);
            EncryptedPrivateKeyInfo {
                algorithm: info.algorithm.clone(),
                encrypted_data: &ciphertext,
            }
            .to_der()
        };
        let tampers = vec![
            ("bad padding", changed(&|c| c[previous + 15] ^= 0x80)),
            ("padding of 1", changed(&|c| c[previous + 15] ^= pad ^ 1)),
            (
                "padding of 7",
                changed(&|c| {
                    for byte in &mut c[previous + 16 - usize::from(pad)..previous + 16] {
                        *byte ^= pad ^ (pad + 1);
                    }
                    c[previous + 15 - usize::from(pad)] ^= plaintext[len - 1] ^ (pad + 1);
                }),
            ),
            ("a key byte", changed(&|c| c[previous - 16] ^= 1)),
        ];
        (der, tampers)
    }

    /// Each change gives the error a wrong passphrase gives, whatever the
    /// padding says.
    #[test]
    fn a_tampered_key_fails_as_a_wrong_passphrase_does() {
        let (der, tampers) = tampered_keys();
        assert!(crate::PrivateKey::from_encrypted_der(&der, b"pass").is_ok());
        assert_eq!(
            crate::PrivateKey::from_encrypted_der(&der, b"wrong").err(),
            Some(Error::DecryptionFailed)
        );
        for (what, der) in tampers {
            assert_eq!(
                crate::PrivateKey::from_encrypted_der(&der, b"pass").err(),
                Some(Error::DecryptionFailed),
                "{what}"
            );
        }
    }

    /// And each takes as long: the key inside is read whether or not the
    /// padding checks. The fastest of 21 interleaved runs of the broken
    /// padding and of the changed key byte, which noise on a busy machine
    /// only slows, may differ by a factor of 1.5; reading the key only when
    /// the padding checked made the second take 8 times as long.
    #[test]
    fn a_tampered_key_takes_as_long_whatever_its_padding_says() {
        let (_, tampers) = tampered_keys();
        let (bad_padding, key_byte) = (&tampers[0].1, &tampers[3].1);
        let fastest = |der: &[u8], best: &mut std::time::Duration| {
            let start = std::time::Instant::now();
            let read = crate::PrivateKey::from_encrypted_der(der, b"pass");
            *best = (*best).min(start.elapsed());
            assert!(read.is_err());
        };
        let (mut padding, mut key) = (std::time::Duration::MAX, std::time::Duration::MAX);
        for _ in 0..21 {
            fastest(bad_padding, &mut padding);
            fastest(key_byte, &mut key);
        }
        let ratio = padding.max(key).as_secs_f64() / padding.min(key).as_secs_f64();
        assert!(ratio < 1.5, "bad padding {padding:?}, key byte {key:?}");
    }
}
