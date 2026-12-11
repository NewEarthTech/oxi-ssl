//! Encrypted private keys: EncryptedPrivateKeyInfo (RFC 5958, section 3)
//! under PBES2 (RFC 8018, section 6.2) with PBKDF2 (section 5.2) and AES,
//! Triple DES, Camellia, or ARIA in CBC mode, AES, Camellia, ARIA, or
//! two-key Triple DES in ECB mode, AES, Camellia, or ARIA in OFB or CFB
//! mode, Camellia or ARIA in CTR mode, AES's key wraps (RFC 3394 and RFC
//! 5649), or the Triple DES key wrap (RFC 3217), as `openssl pkcs8 -topk8
//! -v2` and `genpkey -<cipher>` write them, or with scrypt (RFC 7914, section 7) in place of PBKDF2, as
//! `pkcs8 -topk8 -scrypt` writes them.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU32;

use oxi_ssl_asn1::{Null, ObjectIdentifier, OctetString, Reader, Tag, Writer};
use oxi_ssl_hash::{Algorithm, Digest, Sha1, pbkdf2, scrypt};
use oxi_ssl_rand::Rng;
use oxi_ssl_symm::{
    Aes128, Aes192, Aes256, AesKw, AesKwp, Aria128, Aria192, Aria256, BlockCipher, Camellia128,
    Camellia192, Camellia256, Cfb, Ctr, DES3_WRAP_IV, DesEde, DesEde3, Ofb, cbc_decrypt_in_place,
    cbc_encrypt_in_place, pkcs7_unpadded_len,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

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

/// A cipher PBES2 encrypts a key with, each as OpenSSL 4.1's default
/// provider runs it under PBES2: AES, Triple DES, Camellia, or ARIA in CBC
/// mode and AES, Camellia, ARIA, or two-key Triple DES in ECB mode, with
/// the padding of RFC 8018, appendix B.2.5 (the PKCS#7 padding), ECB with
/// an empty IV (an OCTET STRING of no bytes) as the scheme's parameters;
/// AES, Camellia, or ARIA in OFB or CFB mode and Camellia or ARIA in CTR
/// mode, with no padding and a 16-byte IV; AES's key wraps, KW (RFC 3394)
/// and KWP (RFC 5649), under their default IVs; and the Triple DES key wrap
/// (RFC 3217), under a random IV it carries inside the wrapping, with NULL
/// as the scheme's parameters.
///
/// ```
/// use oxi_ssl_pkcs::Pbes2Cipher;
///
/// assert_eq!(Pbes2Cipher::from_name("aes256"), Some(Pbes2Cipher::Aes256Cbc));
/// assert_eq!(Pbes2Cipher::from_name("des3"), Some(Pbes2Cipher::DesEde3Cbc));
/// assert_eq!(Pbes2Cipher::from_name("id-aes128-wrap"), Some(Pbes2Cipher::Aes128Wrap));
/// assert_eq!(Pbes2Cipher::from_name("aes-192-cfb8"), Some(Pbes2Cipher::Aes192Cfb));
/// assert_eq!(Pbes2Cipher::Aes128Cbc.name(), "AES-128-CBC");
/// assert_eq!(Pbes2Cipher::Camellia192Cbc.key_len(), 24);
/// assert_eq!(Pbes2Cipher::DesEde3Cbc.block_len(), 8);
/// assert_eq!(Pbes2Cipher::Aria128Ctr.iv_len(), 16);
/// assert_eq!(Pbes2Cipher::Aes256WrapPad.iv_len(), 0);
/// assert_eq!(Pbes2Cipher::from_name("des-ede"), Some(Pbes2Cipher::DesEdeEcb));
/// assert_eq!(Pbes2Cipher::DesEdeEcb.key_len(), 16);
/// assert_eq!(Pbes2Cipher::from_name("des3-wrap"), Some(Pbes2Cipher::DesEde3Wrap));
/// assert_eq!(Pbes2Cipher::DesEde3Wrap.iv_len(), 8);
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
    /// AES-128 in OFB mode, `aes-128-ofb`.
    Aes128Ofb,
    /// AES-192 in OFB mode, `aes-192-ofb`.
    Aes192Ofb,
    /// AES-256 in OFB mode, `aes-256-ofb`.
    Aes256Ofb,
    /// AES-128 in CFB mode with 128-bit segments, `aes-128-cfb`, which
    /// OpenSSL also writes for `aes-128-cfb8` and `aes-128-cfb1`.
    Aes128Cfb,
    /// AES-192 in CFB mode with 128-bit segments, `aes-192-cfb`.
    Aes192Cfb,
    /// AES-256 in CFB mode with 128-bit segments, `aes-256-cfb`.
    Aes256Cfb,
    /// Camellia-128 in OFB mode, `camellia-128-ofb`.
    Camellia128Ofb,
    /// Camellia-192 in OFB mode, `camellia-192-ofb`.
    Camellia192Ofb,
    /// Camellia-256 in OFB mode, `camellia-256-ofb`.
    Camellia256Ofb,
    /// Camellia-128 in CFB mode with 128-bit segments, `camellia-128-cfb`.
    Camellia128Cfb,
    /// Camellia-192 in CFB mode with 128-bit segments, `camellia-192-cfb`.
    Camellia192Cfb,
    /// Camellia-256 in CFB mode with 128-bit segments, `camellia-256-cfb`.
    Camellia256Cfb,
    /// Camellia-128 in CTR mode, `camellia-128-ctr`.
    Camellia128Ctr,
    /// Camellia-192 in CTR mode, `camellia-192-ctr`.
    Camellia192Ctr,
    /// Camellia-256 in CTR mode, `camellia-256-ctr`.
    Camellia256Ctr,
    /// ARIA-128 in OFB mode, `aria-128-ofb`.
    Aria128Ofb,
    /// ARIA-192 in OFB mode, `aria-192-ofb`.
    Aria192Ofb,
    /// ARIA-256 in OFB mode, `aria-256-ofb`.
    Aria256Ofb,
    /// ARIA-128 in CFB mode with 128-bit segments, `aria-128-cfb`.
    Aria128Cfb,
    /// ARIA-192 in CFB mode with 128-bit segments, `aria-192-cfb`.
    Aria192Cfb,
    /// ARIA-256 in CFB mode with 128-bit segments, `aria-256-cfb`.
    Aria256Cfb,
    /// ARIA-128 in CTR mode, `aria-128-ctr`.
    Aria128Ctr,
    /// ARIA-192 in CTR mode, `aria-192-ctr`.
    Aria192Ctr,
    /// ARIA-256 in CTR mode, `aria-256-ctr`.
    Aria256Ctr,
    /// AES-128 key wrap, KW (RFC 3394), `id-aes128-wrap`: the key must be a
    /// whole number of 8-byte semiblocks, at least two.
    Aes128Wrap,
    /// AES-192 key wrap, KW (RFC 3394), `id-aes192-wrap`.
    Aes192Wrap,
    /// AES-256 key wrap, KW (RFC 3394), `id-aes256-wrap`.
    Aes256Wrap,
    /// AES-128 key wrap with padding, KWP (RFC 5649), `id-aes128-wrap-pad`.
    Aes128WrapPad,
    /// AES-192 key wrap with padding, KWP (RFC 5649), `id-aes192-wrap-pad`.
    Aes192WrapPad,
    /// AES-256 key wrap with padding, KWP (RFC 5649), `id-aes256-wrap-pad`.
    Aes256WrapPad,
    /// Two-key Triple DES in ECB mode, `des-ede` (1.3.14.3.2.17): a 16-byte
    /// key K1 K2 used as K1 K2 K1, and 8-byte blocks.
    DesEdeEcb,
    /// The Triple DES key wrap, `id-smime-alg-CMS3DESwrap` (RFC 3217,
    /// section 3), as `openssl enc -des3-wrap` runs it: a 24-byte key, a key
    /// of whole 8-byte blocks, at least one, and a wrapping 16 bytes longer,
    /// which carries the random IV the wrap draws.
    DesEde3Wrap,
}

/// The block cipher a PBES2 cipher runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Aes,
    DesEde,
    DesEde3,
    Camellia,
    Aria,
}

/// How a PBES2 cipher runs its block cipher.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// CBC from the IV, over the padded plaintext.
    Cbc,
    /// Each block alone, over the padded plaintext; no IV.
    Ecb,
    /// OFB from the IV, over the plaintext as it is.
    Ofb,
    /// CFB with 128-bit segments from the IV, over the plaintext as it is.
    Cfb,
    /// CTR from the IV as the first counter block, over the plaintext as it
    /// is.
    Ctr,
    /// KW under its default IV, over a plaintext of whole semiblocks.
    Wrap,
    /// KWP under its default IV, over any plaintext.
    WrapPad,
    /// RFC 3217's wrap under a random IV it carries inside the wrapping,
    /// over a plaintext of whole 8-byte blocks.
    Des3Wrap,
}

impl Mode {
    /// Whether the plaintext carries the PKCS#7 padding.
    const fn padded(self) -> bool {
        matches!(self, Self::Cbc | Self::Ecb)
    }

    /// Whether the mode runs in place over the ciphertext's length, which a
    /// key wrap's semiblock of integrity check, and the Triple DES wrap's
    /// IV, make longer.
    const fn in_place(self) -> bool {
        !matches!(self, Self::Wrap | Self::WrapPad | Self::Des3Wrap)
    }

    /// Whether the mode takes an IV from the scheme's parameters. ECB takes
    /// none, AES's key wraps run under their default IVs, and the Triple DES
    /// wrap under the one inside the wrapping, whatever the parameters hold.
    const fn has_iv(self) -> bool {
        matches!(self, Self::Cbc | Self::Ofb | Self::Cfb | Self::Ctr)
    }

    /// Whether a ciphertext of `len` bytes can be decrypted under `block`-
    /// byte blocks: a whole, nonzero number of blocks for the padded modes,
    /// any length for OFB, CFB, and CTR, for AES's key wraps a whole number
    /// of semiblocks past the semiblock of integrity check, at least two for
    /// KW and one for KWP, and for the Triple DES wrap a whole number of
    /// blocks past its IV and checksum, at least one.
    const fn takes_ciphertext(self, len: usize, block: usize) -> bool {
        match self {
            Self::Cbc | Self::Ecb => len != 0 && len.is_multiple_of(block),
            Self::Ofb | Self::Cfb | Self::Ctr => true,
            Self::Wrap | Self::Des3Wrap => len.is_multiple_of(SEMIBLOCK) && len >= 3 * SEMIBLOCK,
            Self::WrapPad => len.is_multiple_of(SEMIBLOCK) && len >= 2 * SEMIBLOCK,
        }
    }

    /// Whether a plaintext of `len` bytes can be encrypted: KW takes whole
    /// semiblocks, at least two, KWP at least a byte, the Triple DES wrap
    /// whole 8-byte blocks, at least one, and the other modes any length.
    const fn takes_plaintext(self, len: usize) -> bool {
        match self {
            Self::Wrap => len.is_multiple_of(SEMIBLOCK) && len >= 2 * SEMIBLOCK,
            Self::WrapPad => len != 0,
            Self::Des3Wrap => len.is_multiple_of(SEMIBLOCK) && len != 0,
            _ => true,
        }
    }
}

/// The 8-byte semiblock of AES's key wraps, and the block of the Triple DES
/// wrap.
const SEMIBLOCK: usize = 8;

/// The parameters OpenSSL 4.1.1 and 3.5.10 write in a key wrap's
/// encryptionScheme, the same four bytes every time: an identifier in the
/// long form with a leading 0x80 octet, which DER does not allow, for tag
/// number 0, constructed, and a length of 0. Both run the wraps under their
/// default IVs whatever the parameters hold, and read these bytes, any one
/// element, or none there; oxi-ssl writes these bytes, so that a key file
/// is OpenSSL's byte for byte, and reads what OpenSSL reads there but two
/// tags no BER reader takes, which nothing writes.
const WRAP_PARAMETERS: [u8; 4] = [0x3f, 0x80, 0x00, 0x00];

/// One row of the cipher registry: the cipher, OpenSSL's name, the aliases
/// `-v2` accepts besides the name, the identifier, the block cipher, the
/// key length, and the mode.
struct CipherRow {
    cipher: Pbes2Cipher,
    name: &'static str,
    aliases: &'static [&'static str],
    oid: ObjectIdentifier,
    family: Family,
    key_len: usize,
    mode: Mode,
}

const fn cipher_row(
    cipher: Pbes2Cipher,
    name: &'static str,
    aliases: &'static [&'static str],
    oid: &str,
    family: Family,
    key_len: usize,
    mode: Mode,
) -> CipherRow {
    CipherRow {
        cipher,
        name,
        aliases,
        oid: ObjectIdentifier::from_dotted(oid),
        family,
        key_len,
        mode,
    }
}

/// The registry, in the order of [`Pbes2Cipher`]'s variants, so a cipher's
/// row is at its discriminant: the identifiers are RFC 3565 section 4.1 and
/// NIST's registry for AES, RFC 8018 appendix B.2.2 for Triple DES, RFC
/// 3657 section 2.1 and NTT's arc for Camellia, RFC 5794 for ARIA, OIW's
/// arc for two-key Triple DES in ECB mode, and RFC 3217 section 3 for the
/// Triple DES key wrap, as `openssl list -cipher-algorithms` gives them,
/// one row a line.
#[rustfmt::skip]
const CIPHERS: [CipherRow; 51] = {
    use Family::{Aes, Aria, Camellia, DesEde, DesEde3};
    use Mode::{Cbc, Cfb, Ctr, Des3Wrap, Ecb, Ofb, Wrap, WrapPad};
    use Pbes2Cipher as C;
    let rows = [
        cipher_row(C::Aes128Cbc, "AES-128-CBC", &["aes128", "id-aes128-CBC"], "2.16.840.1.101.3.4.1.2", Aes, 16, Cbc),
        cipher_row(C::Aes192Cbc, "AES-192-CBC", &["aes192", "id-aes192-CBC"], "2.16.840.1.101.3.4.1.22", Aes, 24, Cbc),
        cipher_row(C::Aes256Cbc, "AES-256-CBC", &["aes256", "id-aes256-CBC"], "2.16.840.1.101.3.4.1.42", Aes, 32, Cbc),
        cipher_row(C::DesEde3Cbc, "DES-EDE3-CBC", &["des3"], "1.2.840.113549.3.7", DesEde3, 24, Cbc),
        cipher_row(C::Camellia128Cbc, "CAMELLIA-128-CBC", &["camellia128"], "1.2.392.200011.61.1.1.1.2", Camellia, 16, Cbc),
        cipher_row(C::Camellia192Cbc, "CAMELLIA-192-CBC", &["camellia192"], "1.2.392.200011.61.1.1.1.3", Camellia, 24, Cbc),
        cipher_row(C::Camellia256Cbc, "CAMELLIA-256-CBC", &["camellia256"], "1.2.392.200011.61.1.1.1.4", Camellia, 32, Cbc),
        cipher_row(C::Aria128Cbc, "ARIA-128-CBC", &["aria128"], "1.2.410.200046.1.1.2", Aria, 16, Cbc),
        cipher_row(C::Aria192Cbc, "ARIA-192-CBC", &["aria192"], "1.2.410.200046.1.1.7", Aria, 24, Cbc),
        cipher_row(C::Aria256Cbc, "ARIA-256-CBC", &["aria256"], "1.2.410.200046.1.1.12", Aria, 32, Cbc),
        cipher_row(C::Aes128Ecb, "AES-128-ECB", &[], "2.16.840.1.101.3.4.1.1", Aes, 16, Ecb),
        cipher_row(C::Aes192Ecb, "AES-192-ECB", &[], "2.16.840.1.101.3.4.1.21", Aes, 24, Ecb),
        cipher_row(C::Aes256Ecb, "AES-256-ECB", &[], "2.16.840.1.101.3.4.1.41", Aes, 32, Ecb),
        cipher_row(C::Camellia128Ecb, "CAMELLIA-128-ECB", &[], "0.3.4401.5.3.1.9.1", Camellia, 16, Ecb),
        cipher_row(C::Camellia192Ecb, "CAMELLIA-192-ECB", &[], "0.3.4401.5.3.1.9.21", Camellia, 24, Ecb),
        cipher_row(C::Camellia256Ecb, "CAMELLIA-256-ECB", &[], "0.3.4401.5.3.1.9.41", Camellia, 32, Ecb),
        cipher_row(C::Aria128Ecb, "ARIA-128-ECB", &[], "1.2.410.200046.1.1.1", Aria, 16, Ecb),
        cipher_row(C::Aria192Ecb, "ARIA-192-ECB", &[], "1.2.410.200046.1.1.6", Aria, 24, Ecb),
        cipher_row(C::Aria256Ecb, "ARIA-256-ECB", &[], "1.2.410.200046.1.1.11", Aria, 32, Ecb),
        cipher_row(C::Aes128Ofb, "AES-128-OFB", &[], "2.16.840.1.101.3.4.1.3", Aes, 16, Ofb),
        cipher_row(C::Aes192Ofb, "AES-192-OFB", &[], "2.16.840.1.101.3.4.1.23", Aes, 24, Ofb),
        cipher_row(C::Aes256Ofb, "AES-256-OFB", &[], "2.16.840.1.101.3.4.1.43", Aes, 32, Ofb),
        cipher_row(C::Aes128Cfb, "AES-128-CFB", &["AES-128-CFB8", "AES-128-CFB1"], "2.16.840.1.101.3.4.1.4", Aes, 16, Cfb),
        cipher_row(C::Aes192Cfb, "AES-192-CFB", &["AES-192-CFB8", "AES-192-CFB1"], "2.16.840.1.101.3.4.1.24", Aes, 24, Cfb),
        cipher_row(C::Aes256Cfb, "AES-256-CFB", &["AES-256-CFB8", "AES-256-CFB1"], "2.16.840.1.101.3.4.1.44", Aes, 32, Cfb),
        cipher_row(C::Camellia128Ofb, "CAMELLIA-128-OFB", &[], "0.3.4401.5.3.1.9.3", Camellia, 16, Ofb),
        cipher_row(C::Camellia192Ofb, "CAMELLIA-192-OFB", &[], "0.3.4401.5.3.1.9.23", Camellia, 24, Ofb),
        cipher_row(C::Camellia256Ofb, "CAMELLIA-256-OFB", &[], "0.3.4401.5.3.1.9.43", Camellia, 32, Ofb),
        cipher_row(C::Camellia128Cfb, "CAMELLIA-128-CFB", &[], "0.3.4401.5.3.1.9.4", Camellia, 16, Cfb),
        cipher_row(C::Camellia192Cfb, "CAMELLIA-192-CFB", &[], "0.3.4401.5.3.1.9.24", Camellia, 24, Cfb),
        cipher_row(C::Camellia256Cfb, "CAMELLIA-256-CFB", &[], "0.3.4401.5.3.1.9.44", Camellia, 32, Cfb),
        cipher_row(C::Camellia128Ctr, "CAMELLIA-128-CTR", &[], "0.3.4401.5.3.1.9.9", Camellia, 16, Ctr),
        cipher_row(C::Camellia192Ctr, "CAMELLIA-192-CTR", &[], "0.3.4401.5.3.1.9.29", Camellia, 24, Ctr),
        cipher_row(C::Camellia256Ctr, "CAMELLIA-256-CTR", &[], "0.3.4401.5.3.1.9.49", Camellia, 32, Ctr),
        cipher_row(C::Aria128Ofb, "ARIA-128-OFB", &[], "1.2.410.200046.1.1.4", Aria, 16, Ofb),
        cipher_row(C::Aria192Ofb, "ARIA-192-OFB", &[], "1.2.410.200046.1.1.9", Aria, 24, Ofb),
        cipher_row(C::Aria256Ofb, "ARIA-256-OFB", &[], "1.2.410.200046.1.1.14", Aria, 32, Ofb),
        cipher_row(C::Aria128Cfb, "ARIA-128-CFB", &[], "1.2.410.200046.1.1.3", Aria, 16, Cfb),
        cipher_row(C::Aria192Cfb, "ARIA-192-CFB", &[], "1.2.410.200046.1.1.8", Aria, 24, Cfb),
        cipher_row(C::Aria256Cfb, "ARIA-256-CFB", &[], "1.2.410.200046.1.1.13", Aria, 32, Cfb),
        cipher_row(C::Aria128Ctr, "ARIA-128-CTR", &[], "1.2.410.200046.1.1.5", Aria, 16, Ctr),
        cipher_row(C::Aria192Ctr, "ARIA-192-CTR", &[], "1.2.410.200046.1.1.10", Aria, 24, Ctr),
        cipher_row(C::Aria256Ctr, "ARIA-256-CTR", &[], "1.2.410.200046.1.1.15", Aria, 32, Ctr),
        cipher_row(C::Aes128Wrap, "AES-128-WRAP", &["AES128-WRAP", "id-aes128-wrap"], "2.16.840.1.101.3.4.1.5", Aes, 16, Wrap),
        cipher_row(C::Aes192Wrap, "AES-192-WRAP", &["AES192-WRAP", "id-aes192-wrap"], "2.16.840.1.101.3.4.1.25", Aes, 24, Wrap),
        cipher_row(C::Aes256Wrap, "AES-256-WRAP", &["AES256-WRAP", "id-aes256-wrap"], "2.16.840.1.101.3.4.1.45", Aes, 32, Wrap),
        cipher_row(C::Aes128WrapPad, "AES-128-WRAP-PAD", &["AES128-WRAP-PAD", "id-aes128-wrap-pad"], "2.16.840.1.101.3.4.1.8", Aes, 16, WrapPad),
        cipher_row(C::Aes192WrapPad, "AES-192-WRAP-PAD", &["AES192-WRAP-PAD", "id-aes192-wrap-pad"], "2.16.840.1.101.3.4.1.28", Aes, 24, WrapPad),
        cipher_row(C::Aes256WrapPad, "AES-256-WRAP-PAD", &["AES256-WRAP-PAD", "id-aes256-wrap-pad"], "2.16.840.1.101.3.4.1.48", Aes, 32, WrapPad),
        cipher_row(C::DesEdeEcb, "DES-EDE", &["DES-EDE-ECB"], "1.3.14.3.2.17", DesEde, 16, Ecb),
        cipher_row(C::DesEde3Wrap, "DES3-WRAP", &["id-smime-alg-CMS3DESwrap"], "1.2.840.113549.1.9.16.3.6", DesEde3, 24, Des3Wrap),
    ];
    let mut index = 0;
    while index < rows.len() {
        assert!(rows[index].cipher as usize == index, "a row out of order");
        index += 1;
    }
    rows
};

impl Pbes2Cipher {
    /// Every cipher, in the order of the variants: the CBC ones, the ECB
    /// ones, OFB and CFB over AES, OFB, CFB, and CTR over Camellia and over
    /// ARIA, AES's key wraps, two-key Triple DES in ECB mode, and the Triple
    /// DES key wrap.
    pub const ALL: [Self; 51] = {
        let mut all = [Self::Aes128Cbc; 51];
        let mut index = 0;
        while index < all.len() {
            all[index] = CIPHERS[index].cipher;
            index += 1;
        }
        all
    };

    fn row(self) -> &'static CipherRow {
        &CIPHERS[self as usize]
    }

    /// OpenSSL's name, such as `AES-256-CBC`.
    pub fn name(self) -> &'static str {
        self.row().name
    }

    /// The aliases OpenSSL takes for the cipher besides its name, such as
    /// `aes256`, `des3`, or `id-aes128-wrap`.
    pub fn aliases(self) -> &'static [&'static str] {
        self.row().aliases
    }

    /// The object identifier of the encryption scheme.
    pub fn oid(self) -> ObjectIdentifier {
        self.row().oid.clone()
    }

    /// The key length in bytes.
    pub fn key_len(self) -> usize {
        self.row().key_len
    }

    /// The block length in bytes: 8 for Triple DES and 16 for the others.
    pub fn block_len(self) -> usize {
        match self.row().family {
            Family::DesEde | Family::DesEde3 => 8,
            Family::Aes | Family::Camellia | Family::Aria => 16,
        }
    }

    /// The IV length in bytes: a block in CBC, OFB, CFB, and CTR mode, and
    /// for the Triple DES key wrap, whose random IV the encryption takes and
    /// the wrapping carries, as the parameters do not; none in ECB mode or
    /// under AES's key wraps, which run under their default IVs.
    pub fn iv_len(self) -> usize {
        if self.mode().has_iv() || self.mode() == Mode::Des3Wrap {
            self.block_len()
        } else {
            0
        }
    }

    /// Whether an IV of `len` bytes decrypts under the cipher: its IV
    /// length, or, for the Triple DES key wrap, none too, since the
    /// unwrap reads the IV from the wrapping and parameters read from a
    /// file carry none.
    fn decrypts_with_iv(self, len: usize) -> bool {
        len == self.iv_len() || (self.mode() == Mode::Des3Wrap && len == 0)
    }

    fn mode(self) -> Mode {
        self.row().mode
    }

    /// The cipher a name `openssl pkcs8 -v2` accepts for it names, in any
    /// letter case: its name, an alias such as `aes256`, or its object
    /// identifier in dotted form.
    pub fn from_name(name: &str) -> Option<Self> {
        let oid = name.parse::<ObjectIdentifier>().ok();
        CIPHERS
            .iter()
            .find(|row| {
                oid.as_ref() == Some(&row.oid)
                    || core::iter::once(row.name)
                        .chain(row.aliases.iter().copied())
                        .any(|known| known.eq_ignore_ascii_case(name))
            })
            .map(|row| row.cipher)
    }

    pub(crate) fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        CIPHERS
            .iter()
            .find(|row| row.oid == *oid)
            .map(|row| row.cipher)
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
    /// The IV: one block of the cipher in CBC, OFB, CFB, and CTR mode, and
    /// none in ECB mode or under AES's key wraps. Under the Triple DES key
    /// wrap it is the random IV the wrap puts inside the wrapping: an
    /// encryption takes 8 bytes, and parameters read from a file hold none,
    /// since the file carries it only encrypted.
    pub iv: Vec<u8>,
}

impl Pbes2Parameters {
    /// Parameters for `options` with a 16-byte salt and an IV of the
    /// cipher's IV length drawn from `rng`, salt first.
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
        let scheme = Scheme::decode(&mut fields)?;
        let depth = fields.clone();
        fields.finish()?;
        if *kdf.oid() != PBKDF2 {
            return Err(Error::UnsupportedEncryption);
        }
        let cipher = scheme.cipher.ok_or(Error::UnsupportedEncryption)?;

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

        let iv = scheme.iv(&depth)?;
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
    /// parameters otherwise, and the IV as the scheme's parameters, or, for
    /// a key wrap, the four bytes `3f 80 00 00` OpenSSL writes there.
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
                encode_scheme(w, self.cipher, &self.iv);
            });
        });
    }

    /// Refuses what [`Pbes2Parameters::decrypt`] cannot decrypt, before
    /// anything is derived: more than `max_iterations` iterations, an IV
    /// not of the cipher's IV length, which hand-built parameters can hold,
    /// and a ciphertext of a length the mode cannot give, which a wrong
    /// passphrase cannot give either: not a whole, nonzero number of blocks
    /// in CBC and ECB mode, and not a whole number of semiblocks past the
    /// integrity check under a key wrap.
    pub(crate) fn check(&self, ciphertext: &[u8], max_iterations: u32) -> Result<(), Error> {
        if self.iterations.get() > max_iterations {
            return Err(Error::TooManyIterations);
        }
        if !self.cipher.decrypts_with_iv(self.iv.len()) {
            return Err(Error::InvalidParameters);
        }
        check_ciphertext(self.cipher, ciphertext)
    }

    /// PBES2's decryption (RFC 8018, section 6.2.2) of `ciphertext`, which
    /// [`Pbes2Parameters::check`] passed, with `passphrase`: the key from
    /// PBKDF2, then the cipher (see [`open_keyed`]). Returns the plaintext
    /// whole, padding and all, with what the padding says, which stays
    /// secret: the caller reads the plaintext as far as its own encoding
    /// goes and then asks [`Padding::ends_at`] whether the padding checks
    /// and ends it there. Nothing here fails, so nothing a secret decides
    /// comes back as an error.
    pub(crate) fn decrypt(
        &self,
        ciphertext: &[u8],
        passphrase: &[u8],
    ) -> (Zeroizing<Vec<u8>>, Padding) {
        self.open(&self.iv, ciphertext, passphrase)
    }

    /// [`Pbes2Parameters::decrypt`] under `iv`, the parameters' own. Not
    /// generic and kept out of line, so that the constant-time scans start
    /// at it: `pkcs8.scan`, and `pkcs12.scan` through the PKCS #12 roots
    /// that call it. The IV comes as a parameter of its own, so that the
    /// scan holds it public, as the file it comes from is.
    #[inline(never)]
    fn open(
        &self,
        iv: &[u8],
        ciphertext: &[u8],
        passphrase: &[u8],
    ) -> (Zeroizing<Vec<u8>>, Padding) {
        open_keyed(
            self.cipher,
            iv,
            ciphertext,
            passphrase,
            |passphrase, key| {
                self.key(passphrase, key);
            },
        )
    }

    /// PBES2's encryption (RFC 8018, section 6.2.1) of `plaintext` with
    /// `passphrase` (see [`seal`](Self::seal)).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameters`] for an iteration count above 2^31 − 1,
    /// which no reader takes, an IV not of the cipher's IV length, or a
    /// plaintext a key wrap does not take, before anything is derived: KW
    /// takes whole 8-byte semiblocks, at least two, and KWP at least a
    /// byte.
    pub(crate) fn encrypt(&self, plaintext: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, Error> {
        if self.iterations.get() > MAX_ITERATIONS
            || self.iv.len() != self.cipher.iv_len()
            || !self.cipher.mode().takes_plaintext(plaintext.len())
        {
            return Err(Error::InvalidParameters);
        }
        Ok(self.seal(&self.iv, passphrase, plaintext))
    }

    /// The encryption of [`Pbes2Parameters::encrypt`] under `iv`, the
    /// parameters' own, which has checked them and the plaintext's length:
    /// the key from PBKDF2, then the cipher (see [`close_keyed`]). Not
    /// generic and kept out of line, so that the constant-time scan starts
    /// at it, with the IV public, as [`Pbes2Parameters::open`] takes it.
    #[inline(never)]
    fn seal(&self, iv: &[u8], passphrase: &[u8], plaintext: &[u8]) -> Vec<u8> {
        close_keyed(self.cipher, iv, plaintext, passphrase, |passphrase, key| {
            self.key(passphrase, key);
        })
    }

    /// PBES2's key from `passphrase`, by PBKDF2 under the parameters, into
    /// `key`, a wiped buffer of the cipher's key length: the one place
    /// PBKDF2 runs. Each PRF's hash runs as the generic PBKDF2 that
    /// `scripts/ct-scans/hash.scan` roots.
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

/// PBES2's encryptionScheme as read: the cipher its identifier names, if
/// oxi-ssl has it, and the DER of its parameters, unread.
struct Scheme<'a> {
    cipher: Option<Pbes2Cipher>,
    parameters: Option<&'a [u8]>,
}

impl<'a> Scheme<'a> {
    /// Reads `SEQUENCE { algorithm OBJECT IDENTIFIER, parameters ANY
    /// OPTIONAL }`, the parameters one DER element or, as OpenSSL writes a
    /// key wrap's, [`WRAP_PARAMETERS`], which [`Scheme::iv`] refuses for
    /// every other cipher.
    fn decode(reader: &mut Reader<'a>) -> Result<Self, Error> {
        let element = reader.read_element()?;
        if element.tag() != Tag::SEQUENCE {
            return Err(oxi_ssl_asn1::Error::UnexpectedTag {
                expected: Tag::SEQUENCE,
                found: element.tag(),
            }
            .into());
        }
        let contents = element.contents();
        let oid: ObjectIdentifier = Reader::new(contents).read()?;
        // An identifier holds at most 127 contents octets, so DER gives its
        // element one tag octet and one length octet.
        let parameters = contents
            .get(2 + oid.as_bytes().len()..)
            .filter(|rest| !rest.is_empty());
        let cipher = Pbes2Cipher::from_oid(&oid);
        if parameters != Some(WRAP_PARAMETERS.as_slice()) {
            AlgorithmIdentifier::new(oid, parameters)?;
        }
        Ok(Self { cipher, parameters })
    }

    /// The IV the parameters carry, an OCTET STRING of the cipher's IV
    /// length read one level below `depth`. An ECB cipher takes no IV, and
    /// its parameters may be left out, as OpenSSL reads them; NULL in their
    /// place is refused, as OpenSSL refuses it. A key wrap runs under its
    /// default IV, whatever its parameters hold.
    fn iv(&self, depth: &Reader<'_>) -> Result<Vec<u8>, Error> {
        let cipher = self.cipher.ok_or(Error::UnsupportedEncryption)?;
        if !cipher.mode().in_place() {
            return Ok(Vec::new());
        }
        let Some(parameters) = self.parameters else {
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
}

/// Writes the encryptionScheme for `cipher` and `iv` as OpenSSL does: the
/// IV as an OCTET STRING, NULL for the Triple DES key wrap, whose IV the
/// wrapping carries, or an AES key wrap's [`WRAP_PARAMETERS`].
fn encode_scheme(writer: &mut Writer, cipher: Pbes2Cipher, iv: &[u8]) {
    if cipher.mode().in_place() {
        writer.sequence(|w| {
            w.write(&cipher.oid());
            w.write(&OctetString::new(iv));
        });
    } else if cipher.mode() == Mode::Des3Wrap {
        writer.sequence(|w| {
            w.write(&cipher.oid());
            w.write(&Null);
        });
    } else {
        let mut contents = Writer::new();
        contents.write(&cipher.oid());
        let mut contents = contents.into_vec();
        contents.extend_from_slice(&WRAP_PARAMETERS);
        writer.element(Tag::SEQUENCE, &contents);
    }
}

/// What [`EncryptedPrivateKeyInfo::ber_to_der`] reads [`WRAP_PARAMETERS`]
/// as: an OCTET STRING of two zero bytes, which takes their four bytes'
/// place, so that no length around it changes.
const WRAP_PARAMETERS_READ: [u8; 4] = [0x04, 0x02, 0x00, 0x00];

/// Pushes onto `found` the offset, from the address `base`, of the
/// parameters of each key wrap encryptionScheme OpenSSL wrote among the
/// elements `reader` holds: a SEQUENCE of the wrap's identifier and
/// [`WRAP_PARAMETERS`]. It walks every constructed element as far as DER
/// reads it, one level deeper each time, and reads past every primitive
/// one; it fails where the input is not DER.
fn find_wrap_schemes(
    mut reader: Reader<'_>,
    base: usize,
    found: &mut Vec<usize>,
) -> Result<(), oxi_ssl_asn1::Error> {
    while !reader.is_empty() {
        let element = reader.clone().read_element()?;
        let contents = element.contents();
        let tag = element.tag();
        if tag == Tag::SEQUENCE
            && let Some(identifier) = contents.strip_suffix(&WRAP_PARAMETERS)
            && names_a_key_wrap(identifier)
        {
            found.push(contents.as_ptr().addr() - base + identifier.len());
            reader.read_element()?;
        } else if tag.is_constructed() {
            find_wrap_schemes(reader.read_constructed(tag)?, base, found)?;
        } else {
            reader.read_element()?;
        }
    }
    Ok(())
}

/// Whether `der` is the DER of exactly one object identifier, a key
/// wrap's.
fn names_a_key_wrap(der: &[u8]) -> bool {
    let mut reader = Reader::new(der);
    let cipher = reader
        .read::<ObjectIdentifier>()
        .ok()
        .and_then(|oid| Pbes2Cipher::from_oid(&oid));
    reader.finish().is_ok() && cipher.is_some_and(|cipher| !cipher.mode().in_place())
}

/// Refuses a ciphertext of a length `cipher`'s mode cannot give.
fn check_ciphertext(cipher: Pbes2Cipher, ciphertext: &[u8]) -> Result<(), Error> {
    if cipher
        .mode()
        .takes_ciphertext(ciphertext.len(), cipher.block_len())
    {
        Ok(())
    } else {
        Err(Error::DecryptionFailed)
    }
}

/// PBES2's decryption of `ciphertext` under `cipher` and `iv`, whose
/// lengths have been checked, with the key `derive` writes from
/// `passphrase` into a wiped buffer of the cipher's key length. The modes
/// that run in place decrypt a wiped copy of the ciphertext and return it
/// whole: the padded modes with what the PKCS #7 padding says, checked in
/// constant time by oxi-ssl-symm, the others with all of it as the
/// plaintext. A key wrap unwraps into a wiped buffer and returns the key
/// data, or nothing and a padding that never checks when the integrity
/// check fails, which the unwrap reveals as the decryption's outcome; the
/// Triple DES wrap reads its IV from the wrapping, not from `iv`
/// ([`des3_unwrap`]).
fn open_keyed(
    cipher: Pbes2Cipher,
    iv: &[u8],
    ciphertext: &[u8],
    passphrase: &[u8],
    derive: impl FnOnce(&[u8], &mut [u8]),
) -> (Zeroizing<Vec<u8>>, Padding) {
    let mode = cipher.mode();
    if mode == Mode::Des3Wrap {
        return des3_unwrap(&DesEde3::new(&keyed(passphrase, derive)), ciphertext);
    }
    if !mode.in_place() {
        return match wrap_keyed(cipher, passphrase, ciphertext, Direction::Decrypt, derive) {
            Some(plaintext) => {
                let len = plaintext.len();
                (plaintext, Padding::whole(len))
            }
            None => (Zeroizing::new(Vec::new()), Padding::refused()),
        };
    }
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    run_keyed(
        cipher,
        passphrase,
        iv,
        &mut plaintext,
        Direction::Decrypt,
        derive,
    );
    let padding = if mode.padded() {
        Padding::of(&plaintext, cipher.block_len())
    } else {
        Padding::whole(plaintext.len())
    };
    (plaintext, padding)
}

/// PBES2's encryption of `plaintext` under `cipher` and `iv`, whose
/// lengths have been checked, with the key `derive` writes from
/// `passphrase`: for CBC and ECB the padding of appendix B.2.5, then the
/// cipher in place in the buffer the ciphertext is returned in, whose
/// capacity is set once, so the plaintext copied into it is encrypted where
/// it lies and leaves no copy behind; under a key wrap, the wrap, which
/// does the same in a buffer of its own, the Triple DES wrap under `iv` as
/// its random IV.
fn close_keyed(
    cipher: Pbes2Cipher,
    iv: &[u8],
    plaintext: &[u8],
    passphrase: &[u8],
    derive: impl FnOnce(&[u8], &mut [u8]),
) -> Vec<u8> {
    let mode = cipher.mode();
    if mode == Mode::Des3Wrap {
        return des3_wrap(&DesEde3::new(&keyed(passphrase, derive)), iv, plaintext);
    }
    if !mode.in_place() {
        return wrap_keyed(cipher, passphrase, plaintext, Direction::Encrypt, derive)
            .map(|mut wrapped| core::mem::take(&mut *wrapped))
            .unwrap_or_default();
    }
    let block = cipher.block_len();
    let pad = if mode.padded() {
        block - plaintext.len() % block
    } else {
        0
    };
    let mut ciphertext = Vec::with_capacity(plaintext.len() + pad);
    ciphertext.extend_from_slice(plaintext);
    ciphertext.resize(plaintext.len() + pad, pad as u8);
    run_keyed(
        cipher,
        passphrase,
        iv,
        &mut ciphertext,
        Direction::Encrypt,
        derive,
    );
    ciphertext
}

/// `cipher`'s mode, which runs in place, over `buffer` from `iv`, its key
/// derived from `passphrase` by `derive` into a wiped buffer of its exact
/// length and copied only into the cipher's key schedule; the blocks run
/// through oxi-ssl-symm's cores.
fn run_keyed(
    cipher: Pbes2Cipher,
    passphrase: &[u8],
    iv: &[u8],
    buffer: &mut [u8],
    direction: Direction,
    derive: impl FnOnce(&[u8], &mut [u8]),
) {
    let mode = cipher.mode();
    match (cipher.row().family, cipher.key_len()) {
        (Family::Aes, 16) => {
            let cipher = Aes128::new(&keyed(passphrase, derive));
            run16(&cipher, mode, iv, buffer, direction);
        }
        (Family::Aes, 24) => {
            let cipher = Aes192::new(&keyed(passphrase, derive));
            run16(&cipher, mode, iv, buffer, direction);
        }
        (Family::Aes, _) => {
            let cipher = Aes256::new(&keyed(passphrase, derive));
            run16(&cipher, mode, iv, buffer, direction);
        }
        (Family::DesEde, _) => {
            let cipher = DesEde::new(&keyed(passphrase, derive));
            run(&cipher, mode == Mode::Ecb, iv, buffer, direction);
        }
        (Family::DesEde3, _) => {
            let cipher = DesEde3::new(&keyed(passphrase, derive));
            run(&cipher, mode == Mode::Ecb, iv, buffer, direction);
        }
        (Family::Camellia, 16) => {
            let cipher = Camellia128::new(&keyed(passphrase, derive));
            run16(&cipher, mode, iv, buffer, direction);
        }
        (Family::Camellia, 24) => {
            let cipher = Camellia192::new(&keyed(passphrase, derive));
            run16(&cipher, mode, iv, buffer, direction);
        }
        (Family::Camellia, _) => {
            let cipher = Camellia256::new(&keyed(passphrase, derive));
            run16(&cipher, mode, iv, buffer, direction);
        }
        (Family::Aria, 16) => {
            let cipher = Aria128::new(&keyed(passphrase, derive));
            run16(&cipher, mode, iv, buffer, direction);
        }
        (Family::Aria, 24) => {
            let cipher = Aria192::new(&keyed(passphrase, derive));
            run16(&cipher, mode, iv, buffer, direction);
        }
        (Family::Aria, _) => {
            let cipher = Aria256::new(&keyed(passphrase, derive));
            run16(&cipher, mode, iv, buffer, direction);
        }
    }
}

/// AES's key wrap `cipher` over `data`, its key derived from `passphrase`
/// by `derive` as [`run_keyed`] derives it: KW or KWP under the default IV,
/// wrapping or unwrapping, in oxi-ssl-symm's cores. Returns the result in a
/// wiped buffer, or `None` when an unwrap's integrity check fails or the
/// data's length does not fit, which the callers have ruled out.
fn wrap_keyed(
    cipher: Pbes2Cipher,
    passphrase: &[u8],
    data: &[u8],
    direction: Direction,
    derive: impl FnOnce(&[u8], &mut [u8]),
) -> Option<Zeroizing<Vec<u8>>> {
    let padded = cipher.mode() == Mode::WrapPad;
    match cipher.key_len() {
        16 => wrap_with(
            Aes128::new(&keyed(passphrase, derive)),
            padded,
            data,
            direction,
        ),
        24 => wrap_with(
            Aes192::new(&keyed(passphrase, derive)),
            padded,
            data,
            direction,
        ),
        _ => wrap_with(
            Aes256::new(&keyed(passphrase, derive)),
            padded,
            data,
            direction,
        ),
    }
}

/// KW, or KWP when `padded`, under `cipher` over `data`.
fn wrap_with<C: BlockCipher>(
    cipher: C,
    padded: bool,
    data: &[u8],
    direction: Direction,
) -> Option<Zeroizing<Vec<u8>>> {
    let result = match (padded, direction) {
        (false, Direction::Encrypt) => AesKw::new(cipher).wrap(data),
        (false, Direction::Decrypt) => AesKw::new(cipher).unwrap(data),
        (true, Direction::Encrypt) => AesKwp::new(cipher).wrap(data),
        (true, Direction::Decrypt) => AesKwp::new(cipher).unwrap(data),
    };
    result.ok().map(Zeroizing::new)
}

/// The Triple DES key wrap (RFC 3217, section 3.1) of `key`, whole 8-byte
/// blocks, under `cipher` with `iv` as its random IV, as OpenSSL's
/// DES3-WRAP runs it, which leaves the key's parity alone: the key and its
/// checksum in CBC under `iv`, the IV put in front, the whole reversed and
/// encrypted again in CBC under the fixed IV of step 8, 16 bytes longer
/// than the key. The key is copied only into the buffer returned, where it
/// is encrypted in place. The callers have checked the lengths; anything
/// else gives an empty wrapping. oxi-ssl-cms runs the same steps over a
/// content-encryption key.
fn des3_wrap(cipher: &DesEde3, iv: &[u8], key: &[u8]) -> Vec<u8> {
    let (Ok(iv), true) = (
        <&[u8; SEMIBLOCK]>::try_from(iv),
        Mode::Des3Wrap.takes_plaintext(key.len()),
    ) else {
        return Vec::new();
    };
    let mut out = vec![0; key.len() + 2 * SEMIBLOCK];
    if let Some((first, cek_icv)) = out.as_chunks_mut::<SEMIBLOCK>().0.split_first_mut() {
        *first = *iv;
        if let Some((icv, cek)) = cek_icv.split_last_mut() {
            cek.as_flattened_mut().copy_from_slice(key);
            sha1_checksum(cek.as_flattened(), icv);
        }
        let mut chain = *iv;
        cbc_encrypt_in_place(cipher, &mut chain, cek_icv);
    }
    out.reverse();
    let mut chain = DES3_WRAP_IV;
    cbc_encrypt_in_place(cipher, &mut chain, out.as_chunks_mut::<SEMIBLOCK>().0);
    out
}

/// The Triple DES key unwrap (RFC 3217, section 3.2) of `wrapped`, which
/// [`check_ciphertext`] passed, under `cipher`: the outer CBC pass under the
/// fixed IV undone, the whole reversed, then the inner pass under the IV
/// now in front. Returns the key in a wiped buffer, with a padding that
/// checks only when the key's checksum does, compared in constant time and
/// left for [`Padding::ends_at`] to fold with where the key's encoding
/// ends, so nothing branches on it here.
fn des3_unwrap(cipher: &DesEde3, wrapped: &[u8]) -> (Zeroizing<Vec<u8>>, Padding) {
    let mut work = Zeroizing::new(wrapped.to_vec());
    let mut chain = DES3_WRAP_IV;
    cbc_decrypt_in_place(cipher, &mut chain, work.as_chunks_mut::<SEMIBLOCK>().0);
    work.reverse();
    let mut valid = Choice::from(0);
    if let Some((first, temp1)) = work.as_chunks_mut::<SEMIBLOCK>().0.split_first_mut() {
        let mut chain = Zeroizing::new(*first);
        cbc_decrypt_in_place(cipher, &mut chain, temp1);
        if let Some((icv, cek)) = temp1.split_last() {
            let mut computed = Zeroizing::new([0; SEMIBLOCK]);
            sha1_checksum(cek.as_flattened(), &mut computed);
            valid = computed.ct_eq(icv);
        }
    }
    let len = work.len().saturating_sub(2 * SEMIBLOCK);
    if len > 0 {
        work.copy_within(SEMIBLOCK..SEMIBLOCK + len, 0);
    }
    work.truncate(len);
    (work, Padding { len, valid })
}

/// RFC 3217's key checksum, section 2: the first 8 bytes of the SHA-1 of
/// `key`, into `checksum`. Not generic and kept out of line, so that
/// `scripts/ct-scans/pkcs8.scan` roots it.
#[inline(never)]
fn sha1_checksum(key: &[u8], checksum: &mut [u8; SEMIBLOCK]) {
    let mut digest = Sha1::digest(key);
    for (out, byte) in checksum.iter_mut().zip(digest.as_ref()) {
        *out = *byte;
    }
    digest.zeroize();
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
    /// The IV: one block of the cipher in CBC, OFB, CFB, and CTR mode, and
    /// none in ECB mode or under AES's key wraps. Under the Triple DES key
    /// wrap it is the random IV the wrap puts inside the wrapping: an
    /// encryption takes 8 bytes, and parameters read from a file hold none,
    /// since the file carries it only encrypted.
    pub iv: Vec<u8>,
}

impl ScryptParameters {
    /// The limits scrypt runs under in PBES2, reading and writing: 32 MiB
    /// of memory, `128 r (N + p + 2)` bytes, as OpenSSL 4.1.1 and 3.5.10
    /// hold scrypt to in a password-based scheme, writing a key at 2^25
    /// bytes and refusing one at 2^25 + 128 ("memory limit exceeded",
    /// `docs/research/key-formats.md`); and scrypt's default work. The KDF
    /// itself, and OpenSSL's `kdf` command, default to 1025 MiB.
    pub fn limits() -> scrypt::Limits {
        scrypt::Limits {
            max_memory: 32 << 20,
            ..scrypt::Limits::default()
        }
    }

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
        let scheme = Scheme::decode(&mut fields)?;
        let depth = fields.clone();
        fields.finish()?;
        if *kdf.oid() != SCRYPT {
            return Err(Error::UnsupportedEncryption);
        }
        let cipher = scheme.cipher.ok_or(Error::UnsupportedEncryption)?;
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
        let iv = scheme.iv(&depth)?;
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
    /// keyLength, and the scheme's parameters as
    /// [`Pbes2Parameters::encode`] writes them.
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
                encode_scheme(w, self.cipher, &self.iv);
            });
        });
    }

    /// Refuses, before anything is derived, what [`ScryptParameters::decrypt`]
    /// cannot decrypt or would take longer than `limits` allow: scrypt's
    /// cost over the limits gives [`Error::TooManyIterations`], an IV not of
    /// the cipher's IV length [`Error::InvalidParameters`], and a ciphertext
    /// of a length the mode cannot give [`Error::DecryptionFailed`], as
    /// [`Pbes2Parameters::check`] gives them.
    pub(crate) fn check(&self, ciphertext: &[u8], limits: &scrypt::Limits) -> Result<(), Error> {
        self.check_cost(limits)?;
        check_ciphertext(self.cipher, ciphertext)
    }

    /// The checks of [`ScryptParameters::check`] that do not look at the
    /// ciphertext.
    fn check_cost(&self, limits: &scrypt::Limits) -> Result<(), Error> {
        if !valid_scrypt(&self.params) || !self.cipher.decrypts_with_iv(self.iv.len()) {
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
    /// whole, with what its padding says. scrypt.scan roots
    /// `oxi_ssl_hash::scrypt::derive`, which reads its memory at addresses
    /// the passphrase decides, as RFC 7914 defines it
    /// (`oxi_ssl_hash::scrypt`).
    pub(crate) fn decrypt(
        &self,
        ciphertext: &[u8],
        passphrase: &[u8],
        limits: &scrypt::Limits,
    ) -> (Zeroizing<Vec<u8>>, Padding) {
        self.open(&self.iv, ciphertext, passphrase, limits)
    }

    /// [`ScryptParameters::decrypt`] under `iv`, the parameters' own, as
    /// [`Pbes2Parameters::open`] takes it. Not generic and kept out of
    /// line, so that `scripts/ct-scans/pkcs8.scan` starts at it.
    #[inline(never)]
    fn open(
        &self,
        iv: &[u8],
        ciphertext: &[u8],
        passphrase: &[u8],
        limits: &scrypt::Limits,
    ) -> (Zeroizing<Vec<u8>>, Padding) {
        open_keyed(
            self.cipher,
            iv,
            ciphertext,
            passphrase,
            |passphrase, key| {
                self.key(passphrase, limits, key);
            },
        )
    }

    /// The encryption of `plaintext` with `passphrase`, as
    /// [`Pbes2Parameters::encrypt`] runs it with scrypt's key, under
    /// [`ScryptParameters::limits`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameters`] for scrypt parameters RFC 7914 refuses,
    /// an IV not of the cipher's IV length, or a plaintext AES's key wrap
    /// without padding does not take, and [`Error::TooManyIterations`] for a
    /// cost over those limits.
    pub(crate) fn encrypt(&self, plaintext: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, Error> {
        let limits = Self::limits();
        self.check_cost(&limits)?;
        if self.iv.len() != self.cipher.iv_len()
            || !self.cipher.mode().takes_plaintext(plaintext.len())
        {
            return Err(Error::InvalidParameters);
        }
        Ok(self.seal(&self.iv, passphrase, &limits, plaintext))
    }

    /// The encryption of [`ScryptParameters::encrypt`] under `iv`, as
    /// [`Pbes2Parameters::seal`] runs it with scrypt's key. Not generic and
    /// kept out of line, so that the constant-time scan starts at it.
    #[inline(never)]
    fn seal(
        &self,
        iv: &[u8],
        passphrase: &[u8],
        limits: &scrypt::Limits,
        plaintext: &[u8],
    ) -> Vec<u8> {
        close_keyed(self.cipher, iv, plaintext, passphrase, |passphrase, key| {
            self.key(passphrase, limits, key);
        })
    }

    /// scrypt's key from `passphrase` under the parameters and `limits`,
    /// into `key`, a wiped buffer of the cipher's key length.
    fn key(&self, passphrase: &[u8], limits: &scrypt::Limits, key: &mut [u8]) {
        // `check` has passed the parameters and the limits, and the key is
        // at most 32 bytes, so the derivation fails only when the memory
        // cannot be allocated, which leaves the key zero and the decryption
        // failing as a wrong passphrase does.
        let _ = scrypt::derive(passphrase, &self.salt, &self.params, limits, key);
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

/// A 16-byte block cipher in `mode`, which runs in place, over `buffer`
/// from `iv`: OFB, CFB, and CTR through oxi-ssl-symm's stream cores, and
/// CBC and ECB through [`run`]. The checks have made the IV the mode's
/// length; an IV that is not leaves the buffer as it is.
fn run16<C: BlockCipher>(
    cipher: &C,
    mode: Mode,
    iv: &[u8],
    buffer: &mut [u8],
    direction: Direction,
) {
    let stream_iv = <&[u8; 16]>::try_from(iv);
    match (mode, stream_iv) {
        (Mode::Ofb, Ok(iv)) => Ofb::new(cipher, iv).apply_keystream(buffer),
        (Mode::Ctr, Ok(iv)) => Ctr::new(cipher, iv).apply_keystream(buffer),
        (Mode::Cfb, Ok(iv)) if direction == Direction::Encrypt => {
            Cfb::new(cipher, iv).encrypt(buffer);
        }
        (Mode::Cfb, Ok(iv)) => Cfb::new(cipher, iv).decrypt(buffer),
        (Mode::Cbc | Mode::Ecb, _) => run(cipher, mode == Mode::Ecb, iv, buffer, direction),
        _ => {}
    }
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

    /// What a key wrap whose integrity check failed says: no plaintext
    /// ends anywhere, as the unwrap has already shown.
    fn refused() -> Self {
        Self {
            len: 0,
            valid: Choice::from(0),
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
    /// PRF other than HMAC with MD5, SHA-1, SHA-2 or SHA-3, or a cipher
    /// [`Pbes2Cipher`] does not have; [`Error::InvalidParameters`] for
    /// missing parameters, an iteration count of 0 or above 2^31 − 1, a
    /// keyLength that is not the cipher's, PRF parameters other than NULL,
    /// or an IV not of the cipher's IV length; and [`Error::Der`] for
    /// parameters that are not DER, but OpenSSL's for a key wrap
    /// (`3f 80 00 00`), and for an encryptionScheme whose parameters are
    /// more than one element.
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
    /// which no reader takes, an IV not of the cipher's IV length, or a key
    /// a key wrap does not take, before anything is derived: KW takes whole
    /// 8-byte semiblocks, two at least, as OpenSSL does.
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
    /// [`Error::InvalidParameters`] for parameters no reader takes or a key
    /// they cannot encrypt: an iteration count above 2^31 − 1, scrypt
    /// parameters RFC 7914 refuses, an IV not of the cipher's IV length, or
    /// a key a key wrap does not take; [`Error::TooManyIterations`] for
    /// scrypt's cost over [`ScryptParameters::limits`].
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

    /// [`ber_to_der`](oxi_ssl_asn1::ber_to_der) as the readers of encrypted
    /// keys, and of the PKCS #12 structures that hold them, run it: `ber`
    /// rewritten as DER at most `max_len` bytes long, or, when BER refuses
    /// it, the same of `ber` with the parameters of each key wrap's
    /// encryptionScheme as OpenSSL writes it read as an OCTET STRING of two
    /// zero bytes, which takes their place. OpenSSL 4.1.1 and 3.5.10 write a
    /// key wrap's parameters as the four bytes `3f 80 00 00`, whose
    /// identifier neither BER nor DER allows, and never read them; the wrap
    /// runs under its default IV. The schemes are found where the input is DER, walking its
    /// constructed elements and never into a string, so the contents of an
    /// OCTET STRING, such as a certificate, are never changed. Every input
    /// BER takes reads as [`ber_to_der`](oxi_ssl_asn1::ber_to_der) reads
    /// it.
    ///
    /// # Errors
    ///
    /// The errors of [`ber_to_der`](oxi_ssl_asn1::ber_to_der) on `ber`, or,
    /// when it holds OpenSSL's wrap parameters, on `ber` as read with them.
    pub fn ber_to_der(
        ber: &[u8],
        max_len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, oxi_ssl_asn1::Error> {
        oxi_ssl_asn1::ber_to_der(ber, &[], max_len).or_else(|error| {
            let mut found = Vec::new();
            if find_wrap_schemes(Reader::new(ber), ber.as_ptr().addr(), &mut found).is_err()
                || found.is_empty()
            {
                return Err(error);
            }
            let mut patched = Zeroizing::new(ber.to_vec());
            for at in found {
                if let Some(parameters) = patched.get_mut(at..at + WRAP_PARAMETERS.len()) {
                    parameters.copy_from_slice(&WRAP_PARAMETERS_READ);
                }
            }
            oxi_ssl_asn1::ber_to_der(&patched, &[], max_len)
        })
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
        Direction, EncryptedPrivateKeyInfo, Mode, Pbes2Cipher, Pbes2Parameters, Pbkdf2Prf,
        ScryptParameters, WRAP_PARAMETERS, des3_unwrap, des3_wrap, run_keyed,
    };
    use crate::{AlgorithmIdentifier, Error};
    use oxi_ssl_symm::DesEde3;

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
        // Two semiblocks, the least KW takes.
        let plaintext = *b"sixteen bytes!!!";
        for cipher in Pbes2Cipher::ALL {
            for prf in Pbkdf2Prf::all() {
                let parameters = parameters(cipher, prf);
                let der = EncryptedPrivateKeyInfo::encrypt(&plaintext, b"pass", &parameters)
                    .expect("encrypts");
                let info = EncryptedPrivateKeyInfo::from_der(&der).expect("parses");
                // The Triple DES wrap's IV travels inside the wrapping, so
                // the parameters read back hold none.
                let mut read = parameters;
                if cipher == Pbes2Cipher::DesEde3Wrap {
                    read.iv.clear();
                }
                assert_eq!(info.parameters(), Ok(read));
                assert_eq!(
                    info.decrypt(b"pass").expect("decrypts").as_slice(),
                    plaintext
                );
                assert_eq!(info.to_der(), der);
            }
        }
    }

    /// Bytes from hex digits, for the oracle's files below.
    fn unhex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|pair| {
                core::str::from_utf8(pair)
                    .ok()
                    .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                    .expect("hex")
            })
            .collect()
    }

    /// The fixed Ed25519 key of the corpus (`keys/ED25519.pem`) as OpenSSL
    /// 4.1.1 writes it under `pkcs8 -topk8 -v2 des-ede` and `-v2 des3-wrap`,
    /// with `-v2prf hmacWithSHA1 -iter 1` and the passphrase `x`: each reads
    /// as the scheme the oracle names and decrypts to the key, and the
    /// DES-EDE file writes back byte for byte from what it holds. The
    /// Triple DES wrap's IV is random and inside the wrapping, so that file
    /// cannot be written again from its parameters.
    #[test]
    fn the_oracles_des_ede_and_des3_wrap_files_decrypt() {
        let key = unhex(
            "302e020100300506032b657004220420c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf",
        );
        let des_ede = unhex(concat!(
            "3078303c06092a864886f70d01050d302f302206092a864886f70d01050c3015041008c3dec416",
            "e5ca84424440142d7d756c020101300906052b0e03021104000438cce2b8caae413645131e9ab4",
            "ebc78e3e5e65af7e37a84dcba050a54dc7ad88e55ca530d6739790933136df8deaa53a819b5831",
            "efd5031315",
        ));
        let des3_wrap = unhex(concat!(
            "308186304206092a864886f70d01050d3035302206092a864886f70d01050c30150410305fb8b2",
            "c364f827d8a098abdc42b2cc020101300f060b2a864886f70d010910030605000440acb79aa7da",
            "62197cd56332ba38a60fc0c58df9603d8cc82ba494522afb439852337cbc16c91435f22a7d53a7",
            "efe5651f6e2f56b75882f3dd94cad7ceffc83280",
        ));
        for (der, cipher) in [
            (&des_ede, Pbes2Cipher::DesEdeEcb),
            (&des3_wrap, Pbes2Cipher::DesEde3Wrap),
        ] {
            let info = EncryptedPrivateKeyInfo::from_der(der).expect("parses");
            let parameters = info.parameters().expect("PBES2");
            assert_eq!(
                (
                    parameters.cipher,
                    parameters.prf,
                    parameters.iterations.get()
                ),
                (cipher, Pbkdf2Prf::HMAC_SHA1, 1)
            );
            assert!(parameters.iv.is_empty());
            assert_eq!(info.decrypt(b"x").expect("decrypts").as_slice(), key);
            assert_eq!(info.decrypt(b"y"), Err(Error::DecryptionFailed));
        }
        let info = EncryptedPrivateKeyInfo::from_der(&des_ede).expect("parses");
        let parameters = info.parameters().expect("PBES2");
        assert_eq!(
            EncryptedPrivateKeyInfo::encrypt(&key, b"x", &parameters),
            Ok(des_ede)
        );
    }

    /// The Triple DES key wrap writes NULL as its scheme's parameters, as
    /// OpenSSL does, and reads any one element or none there, as OpenSSL
    /// reads them, since its IV is inside the wrapping. It wraps under the
    /// IV of its parameters, so two IVs give two wrappings of one key, and
    /// it takes keys of whole 8-byte blocks only; an encryption needs the
    /// IV, which parameters read from a file do not hold.
    #[test]
    fn the_triple_des_key_wrap_reads_any_parameters_and_writes_null() {
        let parameters = parameters(Pbes2Cipher::DesEde3Wrap, Pbkdf2Prf::HMAC_SHA256);
        assert_eq!(parameters.iv.len(), 8);
        let mut der = Writer::new();
        parameters.encode(&mut der);
        let der = der.into_vec();
        let mut scheme = Writer::new();
        scheme.sequence(|w| {
            w.write(&Pbes2Cipher::DesEde3Wrap.oid());
            w.write(&oxi_ssl_asn1::Null);
        });
        assert!(der.ends_with(&scheme.into_vec()), "{der:02x?}");
        let ciphertext =
            EncryptedPrivateKeyInfo::encrypt(&[7; 24], b"pass", &parameters).expect("encrypts");
        let encrypted = EncryptedPrivateKeyInfo::from_der(&ciphertext).expect("parses");
        assert_eq!(encrypted.encrypted_data.len(), 40);
        let mut read = parameters.clone();
        read.iv.clear();
        for replaced in [
            None,
            Some(&[0x05, 0x00][..]),
            Some(&[0x04, 0x08, 1, 2, 3, 4, 5, 6, 7, 8]),
            Some(&[0x04, 0x00]),
            Some(&[0x02, 0x01, 0x05]),
        ] {
            let mut edited = Writer::new();
            edited.sequence(|w| {
                w.element(
                    oxi_ssl_asn1::Tag::SEQUENCE,
                    &scheme_parameters(&der, replaced)[2..],
                );
                w.write(&oxi_ssl_asn1::OctetString::new(encrypted.encrypted_data));
            });
            let edited = edited.into_vec();
            let info = EncryptedPrivateKeyInfo::from_der(&edited).expect("parses");
            assert_eq!(info.parameters().as_ref(), Ok(&read), "{replaced:02x?}");
            assert_eq!(info.decrypt(b"pass").expect("decrypts").as_slice(), [7; 24]);
        }
        for (iv_len, decrypts) in [(0, true), (8, true), (4, false), (16, false)] {
            let mut held = parameters.clone();
            held.iv = vec![2; iv_len];
            assert_eq!(
                held.check(encrypted.encrypted_data, 3).is_ok(),
                decrypts,
                "{iv_len}"
            );
        }
        for len in [16, 39, 41] {
            assert_eq!(
                read.check(&vec![0; len], 3),
                Err(Error::DecryptionFailed),
                "{len}"
            );
        }
        let mut other = parameters.clone();
        other.iv = vec![3; 8];
        let again = EncryptedPrivateKeyInfo::encrypt(&[7; 24], b"pass", &other).expect("encrypts");
        assert_ne!(again, ciphertext);
        let info = EncryptedPrivateKeyInfo::from_der(&again).expect("parses");
        assert_eq!(info.decrypt(b"pass").expect("decrypts").as_slice(), [7; 24]);
        for len in [0, 4, 12, 47] {
            assert_eq!(
                EncryptedPrivateKeyInfo::encrypt(&vec![1; len], b"p", &parameters),
                Err(Error::InvalidParameters),
                "{len}"
            );
        }
        for iv_len in [0, 4, 16] {
            let mut wrong = parameters.clone();
            wrong.iv = vec![2; iv_len];
            assert_eq!(
                EncryptedPrivateKeyInfo::encrypt(&[1; 8], b"p", &wrong),
                Err(Error::InvalidParameters),
                "{iv_len}"
            );
        }
        let mut scrypt = ScryptParameters {
            salt: vec![1; 16],
            params: oxi_ssl_hash::scrypt::Params { n: 16, r: 1, p: 1 },
            cipher: Pbes2Cipher::DesEde3Wrap,
            iv: vec![2; 8],
        };
        let sealed = scrypt.encrypt(&[1; 8], b"p").expect("encrypts");
        assert_eq!(sealed.len(), 24);
        let limits = oxi_ssl_hash::scrypt::Limits::default();
        scrypt.iv.clear();
        assert_eq!(scrypt.check(&sealed, &limits), Ok(()));
        let (opened, padding) = scrypt.decrypt(&sealed, b"p", &limits);
        assert!(bool::from(padding.ends_at(8)));
        assert_eq!(opened.as_slice(), [1; 8]);
        assert_eq!(scrypt.encrypt(&[1; 8], b"p"), Err(Error::InvalidParameters));
    }

    /// scrypt in PBES2 takes 32 MiB at most, reading and writing, as
    /// OpenSSL does: N 4, r 32,768, p 2, exactly 2^25 bytes, encrypts and
    /// passes the check, and N 2, r 52,429, p 1, 2^25 + 128 bytes, the next
    /// size scrypt can ask for, is refused both ways before anything is
    /// allocated, though its work is within the limits.
    #[test]
    fn scrypt_in_pbes2_takes_32_mib_at_most() {
        let at = ScryptParameters {
            salt: vec![1; 16],
            params: oxi_ssl_hash::scrypt::Params {
                n: 4,
                r: 32_768,
                p: 2,
            },
            cipher: Pbes2Cipher::Aes128Cbc,
            iv: vec![2; 16],
        };
        assert_eq!(at.params.memory(), 1 << 25);
        let sealed = at.encrypt(&[1; 16], b"p").expect("at the limit");
        let limits = ScryptParameters::limits();
        assert_eq!(at.check(&sealed, &limits), Ok(()));
        let mut over = at.clone();
        over.params = oxi_ssl_hash::scrypt::Params {
            n: 2,
            r: 52_429,
            p: 1,
        };
        assert_eq!(over.params.memory(), (1 << 25) + 128);
        assert!(over.params.work() < u128::from(limits.max_work));
        assert_eq!(over.encrypt(&[1; 16], b"p"), Err(Error::TooManyIterations));
        assert_eq!(over.check(&sealed, &limits), Err(Error::TooManyIterations));
    }

    /// The Triple DES unwrap's padding checks exactly when the key's
    /// checksum does, and ends the key where it ends: a wrong key or any
    /// changed byte of the wrapping leaves it unchecked, whatever the bytes
    /// it returns would parse as.
    #[test]
    fn the_triple_des_unwrap_checks_its_checksum() {
        let key: Vec<u8> = (0..24).collect();
        let right = DesEde3::new(&[0x25; 24]);
        let wrapped = des3_wrap(&right, &[9; 8], &key);
        assert_eq!(wrapped.len(), 40);
        let (plaintext, padding) = des3_unwrap(&right, &wrapped);
        assert_eq!(plaintext.as_slice(), key);
        assert!(bool::from(padding.ends_at(24)));
        assert!(!bool::from(padding.ends_at(23)));
        let (_, padding) = des3_unwrap(&DesEde3::new(&[0x26; 24]), &wrapped);
        assert!(!bool::from(padding.ends_at(24)));
        for at in 0..wrapped.len() {
            let mut changed = wrapped.clone();
            changed[at] ^= 1;
            let (_, padding) = des3_unwrap(&right, &changed);
            assert!(!bool::from(padding.ends_at(24)), "byte {at}");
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
        assert_eq!(
            Pbes2Cipher::from_name("DES-EDE-ECB"),
            Some(Pbes2Cipher::DesEdeEcb)
        );
        assert_eq!(
            Pbes2Cipher::from_name("id-smime-alg-CMS3DESwrap"),
            Some(Pbes2Cipher::DesEde3Wrap)
        );
        assert_eq!(Pbes2Cipher::from_name("des-ede-cbc"), None);
        assert_eq!(
            Pbes2Cipher::from_name("aes-256-cfb1"),
            Some(Pbes2Cipher::Aes256Cfb)
        );
        assert_eq!(
            Pbes2Cipher::from_name("AES192-WRAP-PAD"),
            Some(Pbes2Cipher::Aes192WrapPad)
        );
        for unknown in [
            "aes-128-ctr",
            "camellia-128-cfb8",
            "des-ede3-ofb",
            "aes-128-wrap-inv",
        ] {
            assert_eq!(Pbes2Cipher::from_name(unknown), None, "{unknown}");
        }
        for (index, cipher) in Pbes2Cipher::ALL.into_iter().enumerate() {
            assert_eq!(cipher as usize, index);
            assert_eq!(cipher.row().cipher, cipher);
        }
        for prf in Pbkdf2Prf::all() {
            assert_eq!(Pbkdf2Prf::from_name(prf.name()), Some(prf));
            assert_eq!(Pbkdf2Prf::from_name(&prf.oid().to_string()), Some(prf));
            assert_eq!(Pbkdf2Prf::new(prf.digest()), Some(prf));
        }
        assert_eq!(Pbkdf2Prf::all().count(), 12);
        assert_eq!(Pbkdf2Prf::new(Algorithm::Shake256), None);
    }

    /// Every cipher reads back every plaintext length it writes: the padded
    /// modes write whole blocks, one block longer at most; OFB, CFB, and
    /// CTR the plaintext's length; KW a semiblock more, over whole
    /// semiblocks from two and nothing else; KWP a semiblock more than the
    /// plaintext padded to whole semiblocks, from one byte; and the Triple
    /// DES wrap two blocks more, over whole blocks from one.
    #[test]
    fn every_length_round_trips() {
        for cipher in Pbes2Cipher::ALL {
            let parameters = parameters(cipher, Pbkdf2Prf::HMAC_SHA1);
            let block = cipher.block_len();
            for len in 0..40 {
                let plaintext: Vec<u8> = (0..len).map(|i| i as u8).collect();
                let written = match cipher.mode() {
                    Mode::Cbc | Mode::Ecb => Some((len / block + 1) * block),
                    Mode::Ofb | Mode::Cfb | Mode::Ctr => Some(len),
                    Mode::Wrap => (len % 8 == 0 && len >= 16).then_some(len + 8),
                    Mode::WrapPad => (len > 0).then(|| len.next_multiple_of(8) + 8),
                    Mode::Des3Wrap => (len % 8 == 0 && len > 0).then_some(len + 16),
                };
                let der = EncryptedPrivateKeyInfo::encrypt(&plaintext, b"p", &parameters);
                let Some(written) = written else {
                    assert_eq!(der, Err(Error::InvalidParameters), "{cipher} {len}");
                    continue;
                };
                let der = der.expect("encrypts");
                let info = EncryptedPrivateKeyInfo::from_der(&der).expect("parses");
                assert_eq!(info.encrypted_data.len(), written, "{cipher} {len}");
                assert_eq!(info.decrypt(b"p").expect("decrypts").as_slice(), plaintext);
            }
        }
    }

    /// The modes with no padding run the keystream of their cipher over
    /// the plaintext: OFB, CFB, and CTR each give a different keystream from
    /// the same key and IV, which XORs back to the plaintext, and CFB's
    /// ciphertext feeds back where OFB's keystream does not, so the second
    /// block tells them apart.
    #[test]
    fn the_stream_modes_differ_after_the_first_block() {
        let plaintext = [1u8; 32];
        let sealed = |cipher: Pbes2Cipher| {
            let der = EncryptedPrivateKeyInfo::encrypt(
                &plaintext,
                b"p",
                &parameters(cipher, Pbkdf2Prf::HMAC_SHA1),
            )
            .expect("encrypts");
            EncryptedPrivateKeyInfo::from_der(&der)
                .expect("parses")
                .encrypted_data
                .to_vec()
        };
        let (ofb, cfb, ctr) = (
            sealed(Pbes2Cipher::Aria128Ofb),
            sealed(Pbes2Cipher::Aria128Cfb),
            sealed(Pbes2Cipher::Aria128Ctr),
        );
        // The first block of each is the plaintext's XOR E(IV), the IV
        // being CTR's first counter block; then OFB runs on E(E(IV)), CFB on
        // E of the first ciphertext block, and CTR on E(IV + 1).
        assert_eq!(ofb[..16], cfb[..16]);
        assert_eq!(ofb[..16], ctr[..16]);
        assert_ne!(ofb[16..], cfb[16..]);
        assert_ne!(ofb[16..], ctr[16..]);
        assert_ne!(cfb[16..], ctr[16..]);
    }

    /// A key wrap's encryptionScheme is written with OpenSSL's four bytes
    /// and read with any one element in their place, or none, since the
    /// wrap runs under its default IV; a key is written under KW only when
    /// it is whole semiblocks, two at least.
    #[test]
    fn a_key_wrap_reads_any_parameters_and_writes_openssls() {
        for cipher in [Pbes2Cipher::Aes128Wrap, Pbes2Cipher::Aes256WrapPad] {
            let parameters = parameters(cipher, Pbkdf2Prf::HMAC_SHA256);
            assert!(parameters.iv.is_empty());
            let mut der = Writer::new();
            parameters.encode(&mut der);
            let der = der.into_vec();
            let mut scheme = Writer::new();
            scheme.write(&cipher.oid());
            let mut scheme = scheme.into_vec();
            scheme.extend_from_slice(&WRAP_PARAMETERS);
            assert!(
                der.ends_with(&scheme) && der[der.len() - scheme.len() - 2..][..2] == [0x30, 0x0f],
                "{der:02x?}"
            );
            let ciphertext =
                EncryptedPrivateKeyInfo::encrypt(&[7; 24], b"pass", &parameters).expect("encrypts");
            let encrypted = EncryptedPrivateKeyInfo::from_der(&ciphertext).expect("parses");
            for replaced in [
                None,
                Some(&[0x05, 0x00][..]),
                Some(&[0x04, 0x08, 1, 2, 3, 4, 5, 6, 7, 8]),
                Some(&[0x04, 0x00]),
                Some(&[0x02, 0x01, 0x05]),
            ] {
                let mut edited = Writer::new();
                edited.sequence(|w| {
                    w.element(
                        oxi_ssl_asn1::Tag::SEQUENCE,
                        &scheme_parameters(&der, replaced)[2..],
                    );
                    w.write(&oxi_ssl_asn1::OctetString::new(encrypted.encrypted_data));
                });
                let edited = edited.into_vec();
                let info = EncryptedPrivateKeyInfo::from_der(&edited).expect("parses");
                assert_eq!(
                    info.parameters().as_ref(),
                    Ok(&parameters),
                    "{replaced:02x?}"
                );
                assert_eq!(info.decrypt(b"pass").expect("decrypts").as_slice(), [7; 24]);
            }
        }
        let kw = parameters(Pbes2Cipher::Aes192Wrap, Pbkdf2Prf::HMAC_SHA1);
        for len in [0, 8, 15, 17, 23] {
            assert_eq!(
                EncryptedPrivateKeyInfo::encrypt(&vec![1; len], b"p", &kw),
                Err(Error::InvalidParameters),
                "{len}"
            );
        }
        let kwp = parameters(Pbes2Cipher::Aes128WrapPad, Pbkdf2Prf::HMAC_SHA1);
        assert_eq!(
            EncryptedPrivateKeyInfo::encrypt(&[], b"p", &kwp),
            Err(Error::InvalidParameters)
        );
    }

    /// OpenSSL's wrap parameters, which BER refuses, are read where a wrap's
    /// encryptionScheme holds them and nowhere else: not inside an OCTET
    /// STRING, not after another cipher's identifier, and not after
    /// anything but the wrap's identifier, such as a NULL.
    #[test]
    fn ber_to_der_reads_openssls_wrap_parameters_only_where_they_belong() {
        let scheme_after = |oid: &str, between: &[u8]| {
            let mut writer = Writer::new();
            writer.write(&ObjectIdentifier::from_dotted(oid));
            let mut contents = writer.into_vec();
            contents.extend_from_slice(between);
            contents.extend_from_slice(&WRAP_PARAMETERS);
            let mut writer = Writer::new();
            writer.element(oxi_ssl_asn1::Tag::SEQUENCE, &contents);
            writer.into_vec()
        };
        let scheme = |oid: &str| scheme_after(oid, &[]);
        let wrap = scheme("2.16.840.1.101.3.4.1.5");
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.write(&oxi_ssl_asn1::OctetString::new(&wrap));
            w.element(oxi_ssl_asn1::Tag::SEQUENCE, &wrap[2..]);
        });
        let ber = writer.into_vec();
        assert!(oxi_ssl_asn1::ber_to_der(&ber, &[], 1024).is_err());
        let der = EncryptedPrivateKeyInfo::ber_to_der(&ber, 1024).expect("reads");
        let mut expected = ber.clone();
        let at = expected.len() - 4;
        expected[at..].copy_from_slice(&super::WRAP_PARAMETERS_READ);
        assert_eq!(*der, expected);
        assert_eq!(
            EncryptedPrivateKeyInfo::ber_to_der(&ber, ber.len() - 1).err(),
            Some(oxi_ssl_asn1::Error::TooLarge)
        );
        let cbc = scheme("2.16.840.1.101.3.4.1.2");
        assert!(EncryptedPrivateKeyInfo::ber_to_der(&cbc, 1024).is_err());
        let after_null = scheme_after("2.16.840.1.101.3.4.1.5", &[0x05, 0x00]);
        assert!(EncryptedPrivateKeyInfo::ber_to_der(&after_null, 1024).is_err());
    }

    /// `der`, an EncryptedPrivateKeyInfo under PBES2, with the bytes after
    /// its encryptionScheme's identifier replaced by `raw`, whatever they
    /// hold.
    fn with_scheme_bytes(der: &[u8], raw: &[u8]) -> Vec<u8> {
        let mut reader = Reader::new(der);
        let mut info = reader.read_sequence().expect("EncryptedPrivateKeyInfo");
        let mut algorithm = info.read_sequence().expect("AlgorithmIdentifier");
        let data = info.read_element().expect("encryptedData");
        let pbes2 = algorithm.read::<ObjectIdentifier>().expect("PBES2");
        let mut fields = algorithm.read_sequence().expect("PBES2-params");
        let kdf = fields.read_element().expect("keyDerivationFunc");
        let mut scheme = fields.read_sequence().expect("encryptionScheme");
        let mut contents = Writer::new();
        contents.write(&scheme.read::<ObjectIdentifier>().expect("cipher"));
        let mut contents = contents.into_vec();
        contents.extend_from_slice(raw);
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.sequence(|w| {
                w.write(&pbes2);
                w.sequence(|w| {
                    w.element(kdf.tag(), kdf.contents());
                    w.element(oxi_ssl_asn1::Tag::SEQUENCE, &contents);
                });
            });
            w.element(data.tag(), data.contents());
        });
        writer.into_vec()
    }

    /// Each form of a key wrap's parameters gets one answer from the strict
    /// readers (`from_der`, then `parameters` and `decrypt`, or
    /// `EncryptionScheme::from_algorithm` for scrypt) and from
    /// `PrivateKey::from_encrypted_der`, which reads BER: OpenSSL's four
    /// bytes, none, and one element are read, as both oracles read them,
    /// and the rest are refused, as both oracles refuse them. Two forms
    /// differ, each for a reason of its own: BER's indefinite length, which
    /// only the BER reader takes, and a high tag number with a leading zero
    /// group, which only OpenSSL takes and nothing writes.
    #[test]
    fn every_reader_gives_a_key_wraps_parameters_one_answer() {
        // (parameters, read as BER, read as DER)
        const FORMS: [(&[u8], bool, bool); 17] = [
            (&WRAP_PARAMETERS, true, true),
            (&[], true, true),
            (&[0x05, 0x00], true, true),
            (
                &[0x04, 0x08, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6],
                true,
                true,
            ),
            (&[0x04, 0x00], true, true),
            (&[0x30, 0x00], true, true),
            (&[0x3f, 0x81, 0x00, 0x00], true, true),
            (&[0x30, 0x80, 0x00, 0x00], true, false),
            (&[0x05, 0x00, 0x05, 0x00], false, false),
            (&[0xff], false, false),
            (&[0x04, 0x05, 0x00], false, false),
            (&[0x3f, 0x00, 0x00, 0x00], false, false),
            (&[0x3f, 0x80, 0x01, 0x00], false, false),
            (&[0x3f, 0x80, 0x00, 0x00, 0x05, 0x00], false, false),
            (&[0x05, 0x00, 0x3f, 0x80, 0x00, 0x00], false, false),
            (&[0x1f, 0x80, 0x00, 0x00], false, false),
            (&[0x3f, 0x80, 0x80, 0x00, 0x00], false, false),
        ];
        let key = crate::PrivateKey::from(oxi_ssl_pkey::ed25519::SigningKey::from_seed(&[7; 32]));
        let plaintext = key.to_der();
        let pbkdf2 = parameters(Pbes2Cipher::Aes128Wrap, Pbkdf2Prf::HMAC_SHA256);
        let scrypt = ScryptParameters {
            salt: vec![1; 16],
            params: oxi_ssl_hash::scrypt::Params { n: 16, r: 1, p: 1 },
            cipher: Pbes2Cipher::Aes256WrapPad,
            iv: Vec::new(),
        };
        for scheme in [
            crate::pkcs12::EncryptionScheme::Pbes2(pbkdf2),
            crate::pkcs12::EncryptionScheme::Scrypt(scrypt),
        ] {
            let der = EncryptedPrivateKeyInfo::encrypt_with_scheme(&plaintext, b"pass", &scheme)
                .expect("encrypts");
            for (raw, ber, strict) in FORMS {
                let edited = with_scheme_bytes(&der, raw);
                let full = crate::PrivateKey::from_encrypted_der(&edited, b"pass")
                    .is_ok_and(|read| *read.to_der() == *plaintext);
                let info = EncryptedPrivateKeyInfo::from_der(&edited).expect("parses");
                let parsed = match scheme {
                    crate::pkcs12::EncryptionScheme::Scrypt(_) => {
                        crate::pkcs12::EncryptionScheme::from_algorithm(&info.algorithm).is_ok()
                    }
                    _ => {
                        info.parameters().is_ok()
                            && info.decrypt(b"pass").is_ok_and(|read| *read == *plaintext)
                    }
                };
                assert_eq!((full, parsed), (ber, strict), "{scheme:?} {raw:02x?}");
            }
        }
    }

    /// A wrapped key that is changed anywhere, or opened under another
    /// passphrase, fails its integrity check and gives the error a wrong
    /// passphrase gives, and so does a ciphertext of a length no wrap
    /// gives.
    #[test]
    fn a_changed_wrapped_key_fails_as_a_wrong_passphrase_does() {
        for cipher in [Pbes2Cipher::Aes128Wrap, Pbes2Cipher::Aes192WrapPad] {
            let parameters = parameters(cipher, Pbkdf2Prf::HMAC_SHA256);
            let der =
                EncryptedPrivateKeyInfo::encrypt(&[9; 40], b"pass", &parameters).expect("encrypts");
            let info = EncryptedPrivateKeyInfo::from_der(&der).expect("parses");
            assert_eq!(info.decrypt(b"pass").expect("decrypts").as_slice(), [9; 40]);
            assert_eq!(info.decrypt(b"wrong").err(), Some(Error::DecryptionFailed));
            for at in 0..info.encrypted_data.len() {
                let mut changed = info.encrypted_data.to_vec();
                changed[at] ^= 1;
                let changed = EncryptedPrivateKeyInfo {
                    algorithm: info.algorithm.clone(),
                    encrypted_data: &changed,
                };
                assert_eq!(
                    changed.decrypt(b"pass").err(),
                    Some(Error::DecryptionFailed),
                    "{at}"
                );
            }
            for len in [0, 8, 47] {
                assert_eq!(
                    parameters.check(&info.encrypted_data[..len], 3),
                    Err(Error::DecryptionFailed),
                    "{cipher} {len}"
                );
            }
        }
        let kw = parameters(Pbes2Cipher::Aes256Wrap, Pbkdf2Prf::HMAC_SHA1);
        assert_eq!(kw.check(&[0; 16], 3), Err(Error::DecryptionFailed));
        assert_eq!(kw.check(&[0; 24], 3), Ok(()));
        let kwp = parameters(Pbes2Cipher::Aes256WrapPad, Pbkdf2Prf::HMAC_SHA1);
        assert_eq!(kwp.check(&[0; 16], 3), Ok(()));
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
                run_keyed(
                    cipher,
                    b"pass",
                    &parameters.iv,
                    &mut ciphertext,
                    Direction::Encrypt,
                    |passphrase, key| parameters.key(passphrase, key),
                );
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
        for cipher in [
            Pbes2Cipher::Aes192Ofb,
            Pbes2Cipher::Camellia256Cfb,
            Pbes2Cipher::Aria128Ctr,
        ] {
            let stream = parameters(cipher, Pbkdf2Prf::HMAC_SHA1);
            for len in [0, 1, 15, 17, 138] {
                assert_eq!(stream.check(&vec![0; len], 3), Ok(()), "{cipher} {len}");
            }
            let mut short_iv = stream.clone();
            short_iv.iv = vec![2; 8];
            assert_eq!(short_iv.check(&[0; 16], 3), Err(Error::InvalidParameters));
        }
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
            (Pbes2Cipher::Aes128Ofb, 8),
            (Pbes2Cipher::Camellia192Cfb, 17),
            (Pbes2Cipher::Aria256Ctr, 0),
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
    /// padding checks. Reading the key only when the padding checked makes
    /// a changed key byte take 3.4 times as long as a broken padding, and
    /// [`crate::timing::assert_same_time`] fails when one takes twice as
    /// long as the other.
    #[test]
    fn a_tampered_key_takes_as_long_whatever_its_padding_says() {
        let (_, tampers) = tampered_keys();
        let read = |der: &[u8]| {
            let read = crate::PrivateKey::from_encrypted_der(core::hint::black_box(der), b"pass");
            assert!(read.is_err());
        };
        crate::timing::assert_same_time(
            "bad padding against a key byte",
            || read(&tampers[0].1),
            || read(&tampers[3].1),
        );
    }
}
