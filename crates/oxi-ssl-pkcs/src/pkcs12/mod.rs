//! PKCS #12 files (RFC 7292), read and written as OpenSSL 4.1 reads and
//! writes them with its default provider: a private key of any algorithm
//! with its certificates, CRLs, and secrets, encrypted with a password and
//! protected by a MAC.
//!
//! Reading has two layers:
//!
//! - [`Pfx::from_der`] reads the file without decrypting it. Its MAC is
//!   checked with [`Pfx::verify_mac`], its safes listed by [`Pfx::safes`] and
//!   each decrypted by [`Safe::contents`] into [`SafeBag`]s, and a shrouded
//!   key decrypted by [`Pfx::decrypt_key`]: each step as `openssl pkcs12
//!   -info` reports it, with separate MAC and encryption passwords if need
//!   be.
//! - [`Pfx::decrypt_all`] does it all with one password, finding the form of
//!   the password that opens the file as OpenSSL does
//!   ([`Pfx::resolve_password`]), and returns every bag, keys decrypted.
//!
//! Writing has two layers too. [`write()`] writes [`SafeContents`] and
//! [`MacParameters`] whose salts and IVs are given, so its output is
//! determined by its arguments; [`Export`] lays out a key and its
//! certificates as `pkcs12 -export` does and draws the salts and IVs.
//!
//! The encryption is PBES2 with PBKDF2 and AES-CBC, OpenSSL's default, or a
//! PKCS #12 scheme over Triple DES ([`EncryptionScheme`]); the schemes over
//! RC2, RC4, and DES, which OpenSSL 4.1 reads only with its legacy provider,
//! are refused with [`Error::LegacyAlgorithm`]. The MAC is HMAC keyed through
//! appendix B over SHA-1, SHA-2, SHA-3, MD5, RIPEMD-160, or BLAKE2, or
//! PBMAC1 (RFC 9579) ([`MacAlgorithm`]).
//!
//! Passwords are bytes. PBES2 and PBMAC1 take them as they are; appendix B
//! takes them as a BMPString, which OpenSSL forms from UTF-8 and, for bytes
//! that are not UTF-8, from ISO 8859-1. `None` is the absent password, which
//! appendix B keys differently from the empty one.
//!
//! A file sets how much work reading it takes: its size, its bags, how deep
//! they nest, and the iteration counts of its key derivations. [`Limits`]
//! bounds each before the work is done.
//!
//! ```
//! use oxi_ssl_pkcs::PrivateKey;
//! use oxi_ssl_pkcs::pkcs12::{BagValue, Export, ExportOptions, KeyBag, Limits, Pfx};
//! use oxi_ssl_pkey::ed25519::SigningKey;
//! use oxi_ssl_rand::SystemRng;
//!
//! let key = PrivateKey::from(SigningKey::from_seed(&[7; 32]));
//! let mut export = Export::default();
//! export.key = Some(KeyBag::from_key(&key));
//! export.name = Some("my key".into());
//! let der = export.to_der(Some(b"password"), &ExportOptions::openssl(), &mut SystemRng)?;
//!
//! let pfx = Pfx::from_der(&der, &Limits::default())?;
//! let (_, bags) = pfx.decrypt_all(b"password")?;
//! let BagValue::Key(read) = &bags[0].value else { panic!("a key") };
//! assert_eq!(read.private_key()?.public_key(), key.public_key());
//! assert_eq!(bags[0].attributes.friendly_name().as_deref(), Some("my key"));
//! assert!(pfx.decrypt_all(b"wrong").is_err());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod bag;
mod export;
mod kdf;
mod mac;
mod password;
mod pfx;
mod scheme;

use core::fmt;

use oxi_ssl_hash::Algorithm;

pub use bag::{
    Attribute, Attributes, BagValue, CSP_NAME, CertBag, FRIENDLY_NAME, KEY_USAGE, KeyBag,
    LOCAL_KEY_ID, LOCAL_MACHINE_KEYSET, OtherBag, SafeBag, SecretBag, ShroudedKeyBag,
    TRUSTED_KEY_USAGE, X509_CERTIFICATE, X509_CRL,
};
pub use export::{Export, ExportOptions, KeyUsage};
pub use mac::{MacAlgorithm, MacData, MacOptions, MacParameters, Pbmac1Parameters};
pub use pfx::{Pfx, ResolvedPassword, Safe, SafeContent, SafeContents, write, write_twopass};
pub use scheme::{Encryption, EncryptionScheme, Pkcs12PbeCipher, Pkcs12PbeParameters};

/// The key derivation of RFC 7292, appendix B.2, as `openssl kdf
/// PKCS12KDF` runs it: `out.len()` bytes for the purpose `id` (1 for a
/// cipher key, 2 for an IV, 3 for a MAC key) from `password`, taken as the
/// bytes given, `salt`, and `iterations` rounds of `digest`, whose input
/// block length is the derivation's block. The password of a PKCS #12 file
/// is the BMPString form of its text, terminator included.
///
/// # Errors
///
/// [`Error::UnsupportedMac`] for SHAKE128 and SHAKE256, which have no fixed
/// output, and [`Error::InvalidParameters`] for zero iterations.
pub fn derive_key(
    digest: Algorithm,
    id: u8,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<(), Error> {
    if iterations == 0 {
        return Err(Error::InvalidParameters);
    }
    kdf::derive(digest, id, password, salt, iterations, out).ok_or(Error::UnsupportedMac)
}

/// A length the constant-time scan takes as public: the length of a
/// password's BMPString, which its characters decide and the derivation's
/// work shows anyway, and the length of a Triple DES plaintext without its
/// padding, which the reading of its structure shows. The scan counts every
/// value computed from a secret as secret, so `scripts/ct-scans/pkcs12.scan`
/// names this function with `declassify`, and the callers read the length
/// here once and pass it on as a value. Out of line, so the scan sees the
/// call, and through `black_box`, so the compiler cannot see through it and
/// drop the call.
#[inline(never)]
pub(crate) fn release_len(len: &usize) -> usize {
    core::hint::black_box(*len)
}

/// Bounds on the work a file can make its reader do, each checked before
/// the work is done.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// The most bytes the file may take, as given and as DER. Defaults to
    /// 16 MiB.
    pub max_size: usize,
    /// The most safes and bags reading the file may give, bags nested in
    /// safeContentsBags included. Every safe and bag read counts, so a safe
    /// read twice counts twice. Defaults to 10,000.
    pub max_bags: usize,
    /// How deep safeContentsBags may nest. Defaults to 8.
    pub max_nesting: usize,
    /// The most iterations one key derivation may ask for, for the MAC, a
    /// safe, or a key. Defaults to 500,000, as for an encrypted PKCS #8 key
    /// ([`DecodeOptions::max_iterations`](crate::DecodeOptions)). OpenSSL
    /// sets no limit and reads up to 2^31 − 1.
    pub max_iterations: u32,
    /// The most iterations every key derivation of the file may ask for
    /// together. Defaults to 1,000,000.
    pub max_total_iterations: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_size: 16 << 20,
            max_bags: 10_000,
            max_nesting: 8,
            max_iterations: crate::encrypted::DEFAULT_MAX_ITERATIONS,
            max_total_iterations: 1_000_000,
        }
    }
}

/// A way a PKCS #12 file can fail to read or to write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The DER or BER breaks a rule of X.690 or does not have the structure
    /// PKCS #12 gives it.
    Der(oxi_ssl_asn1::Error),
    /// A key in the file, or a key given to write, is not one oxi-ssl reads.
    Key(crate::Error),
    /// The authSafe, or one of its safes, is neither `data` nor
    /// `encryptedData`: public-key integrity and privacy modes, which sign
    /// and envelop with certificates, are not read.
    UnsupportedContentType,
    /// The MAC uses a digest or scheme oxi-ssl lacks, such as SM3.
    UnsupportedMac,
    /// A scheme's parameters are not ones it takes: an iteration count of 0
    /// or above 2^31 − 1, PBMAC1 without a key length from 20 to 64 bytes,
    /// or parameters where NULL or nothing belongs.
    InvalidParameters,
    /// The MAC does not verify under the password.
    MacMismatch,
    /// The file has no MAC to verify.
    MissingMac,
    /// The encryption uses a scheme oxi-ssl does not implement, such as
    /// PBES2 over a cipher other than AES-CBC.
    UnsupportedEncryption,
    /// The encryption is one OpenSSL 4.1 reads only with its legacy
    /// provider, which its default provider refuses as `unsupported`: the
    /// PKCS #12 schemes over RC2 and RC4, PBES1, and PBES2 over DES or RC2.
    /// Holds the name of the cipher OpenSSL fails to fetch, such as
    /// `RC2-40-CBC`.
    LegacyAlgorithm(&'static str),
    /// A safe or a key does not decrypt under the password. A wrong
    /// password, padding that does not check, and decrypted bytes of the
    /// wrong structure give this one error.
    DecryptionFailed,
    /// A key derivation asks for more iterations than
    /// [`Limits::max_iterations`], refused before anything is derived.
    TooManyIterations,
    /// The file's key derivations together ask for more iterations than
    /// [`Limits::max_total_iterations`].
    WorkLimit,
    /// The file is longer than [`Limits::max_size`].
    TooLarge,
    /// The file holds more safes and bags than [`Limits::max_bags`].
    TooManyBags,
    /// safeContentsBags nest deeper than [`Limits::max_nesting`].
    NestingTooDeep,
    /// A friendly name holds a character outside the Basic Multilingual
    /// Plane, which a BMPString cannot hold.
    InvalidName,
    /// The random generator failed while drawing a salt or IV.
    Rng(oxi_ssl_rand::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Der(err) => write!(f, "PKCS #12 DER is not valid: {err}"),
            Self::Key(err) => write!(f, "PKCS #12 key: {err}"),
            Self::UnsupportedContentType => f.write_str("unsupported PKCS #12 content type"),
            Self::UnsupportedMac => f.write_str("unsupported PKCS #12 MAC algorithm"),
            Self::InvalidParameters => f.write_str("invalid PKCS #12 algorithm parameters"),
            Self::MacMismatch => f.write_str("the MAC does not verify: invalid password?"),
            Self::MissingMac => f.write_str("the file has no MAC"),
            Self::UnsupportedEncryption => f.write_str("unsupported PKCS #12 encryption"),
            Self::LegacyAlgorithm(name) => {
                write!(f, "{name} needs OpenSSL's legacy provider: unsupported")
            }
            Self::DecryptionFailed => f.write_str("decryption failed: wrong password?"),
            Self::TooManyIterations => {
                f.write_str("a key derivation asks for more iterations than allowed")
            }
            Self::WorkLimit => {
                f.write_str("the file's key derivations ask for more iterations than allowed")
            }
            Self::TooLarge => f.write_str("the PKCS #12 file is larger than allowed"),
            Self::TooManyBags => f.write_str("the PKCS #12 file holds more bags than allowed"),
            Self::NestingTooDeep => f.write_str("PKCS #12 bags nest deeper than allowed"),
            Self::InvalidName => {
                f.write_str("a friendly name holds a character a BMPString cannot hold")
            }
            Self::Rng(err) => write!(f, "random generator failed: {err}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(err) => Some(err),
            Self::Key(err) => Some(err),
            Self::Rng(err) => Some(err),
            _ => None,
        }
    }
}

impl From<oxi_ssl_asn1::Error> for Error {
    fn from(err: oxi_ssl_asn1::Error) -> Self {
        Self::Der(err)
    }
}

impl From<crate::Error> for Error {
    fn from(err: crate::Error) -> Self {
        match err {
            crate::Error::Der(err) => Self::Der(err),
            crate::Error::DecryptionFailed => Self::DecryptionFailed,
            crate::Error::TooManyIterations => Self::TooManyIterations,
            crate::Error::UnsupportedEncryption => Self::UnsupportedEncryption,
            crate::Error::InvalidParameters => Self::InvalidParameters,
            crate::Error::Rng(err) => Self::Rng(err),
            other => Self::Key(other),
        }
    }
}
