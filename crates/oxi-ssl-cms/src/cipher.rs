//! The algorithms that encrypt content and wrap keys in EnvelopedData and
//! AuthEnvelopedData: AES-CBC and Triple-DES CBC (RFC 3565, RFC 3370),
//! Camellia-CBC (RFC 3657), ARIA in CBC, CFB, OFB, CTR and GCM mode under
//! its RFC 5794 identifiers, AES, Camellia, ARIA and two-key Triple-DES in
//! ECB mode and AES in CFB and OFB mode and Camellia in CFB, OFB and CTR
//! mode as OpenSSL writes them, AES-GCM and AES-CCM (RFC 5084), ARIA-GCM with RFC 5084's
//! parameters as OpenSSL writes them, ChaCha20-Poly1305 (RFC 8103), AES key
//! wrap with and without padding (RFC 3394, RFC 5649, RFC 3565), RFC 3217's
//! Triple-DES key wrap, of a key and, as OpenSSL writes it, of content, and
//! the password recipient's key wrap (RFC 3211). Each algorithm is one row
//! of a table; the code around it reads the row.
//!
//! Every key comes and goes in a buffer that is wiped when it is dropped,
//! and every check of secret data, a padding, a tag, a key wrap's integrity
//! value, runs in constant time in oxi-ssl-symm or in [`pwri_check`] here,
//! so a failure shows only that the check failed.

use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_asn1::{ObjectIdentifier, Tag, Writer};
use oxi_ssl_hash::{Digest, Sha1};
use oxi_ssl_rand::Rng;
use oxi_ssl_symm::{
    Aead, Aes, Aes128, Aes192, Aes256, AesCcm, AesGcm, AesKw, AesKwp, Aria, BlockCipher, Camellia,
    CbcEncryptor, Cfb128, ChaCha20Poly1305, ChaCha20Poly1305Sealer, Ctr, DesEde, DesEde3,
    DesEde3Wrap, GcmSealer, Ofb, Padding, cbc_decrypt_in_place, cbc_encrypt_in_place,
    pkcs7_unpadded_len,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use crate::ber::BerReader;
use crate::{AlgorithmIdentifier, Error};

/// A content-encryption algorithm (RFC 5652 section 6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContentCipher {
    /// AES-128 in CBC mode (RFC 3565).
    Aes128Cbc,
    /// AES-192 in CBC mode.
    Aes192Cbc,
    /// AES-256 in CBC mode, OpenSSL's default.
    Aes256Cbc,
    /// Triple-DES in CBC mode (RFC 3370 section 5.1), for old messages.
    DesEde3Cbc,
    /// AES-128 in GCM mode (RFC 5084), for AuthEnvelopedData.
    Aes128Gcm,
    /// AES-192 in GCM mode.
    Aes192Gcm,
    /// AES-256 in GCM mode.
    Aes256Gcm,
    /// AES-128 in CCM mode (RFC 5084), for AuthEnvelopedData.
    Aes128Ccm,
    /// AES-192 in CCM mode.
    Aes192Ccm,
    /// AES-256 in CCM mode.
    Aes256Ccm,
    /// ChaCha20-Poly1305 (RFC 8103), for AuthEnvelopedData.
    ChaCha20Poly1305,
    /// Camellia-128 in CBC mode (RFC 3657).
    Camellia128Cbc,
    /// Camellia-192 in CBC mode.
    Camellia192Cbc,
    /// Camellia-256 in CBC mode.
    Camellia256Cbc,
    /// AES-128 in ECB mode, which OpenSSL writes when asked to, an empty
    /// IV its parameters. ECB shows which blocks of the content repeat.
    Aes128Ecb,
    /// AES-192 in ECB mode.
    Aes192Ecb,
    /// AES-256 in ECB mode.
    Aes256Ecb,
    /// Camellia-128 in ECB mode.
    Camellia128Ecb,
    /// Camellia-192 in ECB mode.
    Camellia192Ecb,
    /// Camellia-256 in ECB mode.
    Camellia256Ecb,
    /// ARIA-128 in CBC mode, as OpenSSL writes it: the IV its parameters,
    /// as for Camellia (RFC 5794 names the identifiers).
    Aria128Cbc,
    /// ARIA-192 in CBC mode.
    Aria192Cbc,
    /// ARIA-256 in CBC mode.
    Aria256Cbc,
    /// ARIA-128 in ECB mode.
    Aria128Ecb,
    /// ARIA-192 in ECB mode.
    Aria192Ecb,
    /// ARIA-256 in ECB mode.
    Aria256Ecb,
    /// ARIA-128 in CFB mode with 128-bit segments, as OpenSSL writes it:
    /// no padding, and the IV its parameters, as for CBC.
    Aria128Cfb,
    /// ARIA-192 in CFB mode.
    Aria192Cfb,
    /// ARIA-256 in CFB mode.
    Aria256Cfb,
    /// ARIA-128 in OFB mode, as CFB.
    Aria128Ofb,
    /// ARIA-192 in OFB mode.
    Aria192Ofb,
    /// ARIA-256 in OFB mode.
    Aria256Ofb,
    /// ARIA-128 in CTR mode, as CFB, the IV the first counter block.
    Aria128Ctr,
    /// ARIA-192 in CTR mode.
    Aria192Ctr,
    /// ARIA-256 in CTR mode.
    Aria256Ctr,
    /// ARIA-128 in GCM mode, for AuthEnvelopedData, with RFC 5084's
    /// GCMParameters, as OpenSSL writes them for ARIA too.
    Aria128Gcm,
    /// ARIA-192 in GCM mode.
    Aria192Gcm,
    /// ARIA-256 in GCM mode.
    Aria256Gcm,
    /// AES-128 in CFB mode with 128-bit segments, as OpenSSL writes it:
    /// no padding, and the IV its parameters, as for CBC (NIST's
    /// identifiers).
    Aes128Cfb,
    /// AES-192 in CFB mode.
    Aes192Cfb,
    /// AES-256 in CFB mode.
    Aes256Cfb,
    /// AES-128 in OFB mode, as CFB.
    Aes128Ofb,
    /// AES-192 in OFB mode.
    Aes192Ofb,
    /// AES-256 in OFB mode.
    Aes256Ofb,
    /// Camellia-128 in CFB mode with 128-bit segments, as AES-128-CFB
    /// (the identifiers of the Camellia arc RFC 3657 uses).
    Camellia128Cfb,
    /// Camellia-192 in CFB mode.
    Camellia192Cfb,
    /// Camellia-256 in CFB mode.
    Camellia256Cfb,
    /// Camellia-128 in OFB mode.
    Camellia128Ofb,
    /// Camellia-192 in OFB mode.
    Camellia192Ofb,
    /// Camellia-256 in OFB mode.
    Camellia256Ofb,
    /// Camellia-128 in CTR mode, the IV the first counter block.
    Camellia128Ctr,
    /// Camellia-192 in CTR mode.
    Camellia192Ctr,
    /// Camellia-256 in CTR mode.
    Camellia256Ctr,
    /// Two-key Triple-DES in ECB mode (OpenSSL's `des-ede`, the OIW
    /// identifier 1.3.14.3.2.17), as OpenSSL writes it when asked to: an
    /// empty IV its parameters, as for AES in ECB mode, and a 16-byte key
    /// K1 K2 run as K1 K2 K1.
    DesEdeEcb,
    /// RFC 3217's Triple-DES key wrap run over the content, as OpenSSL
    /// writes it when asked to (`id-alg-CMS3DESwrap`, NULL parameters, or
    /// none in PKCS #7): the content, whole 8-byte blocks, and its SHA-1
    /// checksum encrypted under a 24-byte key and a random IV the wrapping
    /// carries, 16 bytes longer than the content. Empty content is an empty
    /// ciphertext, with no wrap.
    DesEde3Wrap,
}

/// The block cipher under a content cipher's mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Block {
    Aes,
    Camellia,
    Aria,
    DesEde3,
    /// Two-key Triple-DES.
    DesEde,
}

impl Block {
    /// The block size in bytes.
    fn size(self) -> usize {
        match self {
            Self::Aes | Self::Camellia | Self::Aria => 16,
            Self::DesEde3 | Self::DesEde => 8,
        }
    }
}

/// How a content cipher runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// CBC with PKCS #7 padding over this block cipher; the parameters
    /// are the IV.
    Cbc(Block),
    /// ECB with PKCS #7 padding over this block cipher; the parameters
    /// are an empty OCTET STRING.
    Ecb(Block),
    /// A 16-byte block cipher run as a stream cipher by this mode, with
    /// no padding; the parameters are the IV.
    Stream(Block, Stream),
    /// GCM over AES or ARIA; the parameters are GCMParameters.
    Gcm(Block),
    /// CCM; the parameters are CCMParameters.
    Ccm,
    /// ChaCha20-Poly1305; the parameters are the nonce.
    ChaChaPoly,
    /// RFC 3217's Triple-DES key wrap over the whole content; the
    /// parameters are NULL, and the IV is inside the wrapping.
    Des3Wrap,
}

/// A mode that runs a block cipher as a stream cipher (NIST SP 800-38A
/// section 6), as OpenSSL runs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stream {
    /// CFB with 128-bit segments.
    Cfb,
    /// OFB.
    Ofb,
    /// CTR, counting over the whole block from the IV.
    Ctr,
}

/// One content cipher: its identifier, key length, and mode.
struct Row {
    cipher: ContentCipher,
    name: &'static str,
    oid: ObjectIdentifier,
    key_len: usize,
    mode: Mode,
}

const fn row(
    cipher: ContentCipher,
    name: &'static str,
    oid: &str,
    key_len: usize,
    mode: Mode,
) -> Row {
    Row {
        cipher,
        name,
        oid: ObjectIdentifier::from_dotted(oid),
        key_len,
        mode,
    }
}

const ROWS: [Row; 55] = [
    row(
        ContentCipher::Aes128Cbc,
        "aes-128-cbc",
        "2.16.840.1.101.3.4.1.2",
        16,
        Mode::Cbc(Block::Aes),
    ),
    row(
        ContentCipher::Aes192Cbc,
        "aes-192-cbc",
        "2.16.840.1.101.3.4.1.22",
        24,
        Mode::Cbc(Block::Aes),
    ),
    row(
        ContentCipher::Aes256Cbc,
        "aes-256-cbc",
        "2.16.840.1.101.3.4.1.42",
        32,
        Mode::Cbc(Block::Aes),
    ),
    row(
        ContentCipher::DesEde3Cbc,
        "des-ede3-cbc",
        "1.2.840.113549.3.7",
        24,
        Mode::Cbc(Block::DesEde3),
    ),
    row(
        ContentCipher::Aes128Gcm,
        "aes-128-gcm",
        "2.16.840.1.101.3.4.1.6",
        16,
        Mode::Gcm(Block::Aes),
    ),
    row(
        ContentCipher::Aes192Gcm,
        "aes-192-gcm",
        "2.16.840.1.101.3.4.1.26",
        24,
        Mode::Gcm(Block::Aes),
    ),
    row(
        ContentCipher::Aes256Gcm,
        "aes-256-gcm",
        "2.16.840.1.101.3.4.1.46",
        32,
        Mode::Gcm(Block::Aes),
    ),
    row(
        ContentCipher::Aes128Ccm,
        "aes-128-ccm",
        "2.16.840.1.101.3.4.1.7",
        16,
        Mode::Ccm,
    ),
    row(
        ContentCipher::Aes192Ccm,
        "aes-192-ccm",
        "2.16.840.1.101.3.4.1.27",
        24,
        Mode::Ccm,
    ),
    row(
        ContentCipher::Aes256Ccm,
        "aes-256-ccm",
        "2.16.840.1.101.3.4.1.47",
        32,
        Mode::Ccm,
    ),
    row(
        ContentCipher::ChaCha20Poly1305,
        "chacha20-poly1305",
        "1.2.840.113549.1.9.16.3.18",
        32,
        Mode::ChaChaPoly,
    ),
    row(
        ContentCipher::Camellia128Cbc,
        "camellia-128-cbc",
        "1.2.392.200011.61.1.1.1.2",
        16,
        Mode::Cbc(Block::Camellia),
    ),
    row(
        ContentCipher::Camellia192Cbc,
        "camellia-192-cbc",
        "1.2.392.200011.61.1.1.1.3",
        24,
        Mode::Cbc(Block::Camellia),
    ),
    row(
        ContentCipher::Camellia256Cbc,
        "camellia-256-cbc",
        "1.2.392.200011.61.1.1.1.4",
        32,
        Mode::Cbc(Block::Camellia),
    ),
    row(
        ContentCipher::Aes128Ecb,
        "aes-128-ecb",
        "2.16.840.1.101.3.4.1.1",
        16,
        Mode::Ecb(Block::Aes),
    ),
    row(
        ContentCipher::Aes192Ecb,
        "aes-192-ecb",
        "2.16.840.1.101.3.4.1.21",
        24,
        Mode::Ecb(Block::Aes),
    ),
    row(
        ContentCipher::Aes256Ecb,
        "aes-256-ecb",
        "2.16.840.1.101.3.4.1.41",
        32,
        Mode::Ecb(Block::Aes),
    ),
    row(
        ContentCipher::Camellia128Ecb,
        "camellia-128-ecb",
        "0.3.4401.5.3.1.9.1",
        16,
        Mode::Ecb(Block::Camellia),
    ),
    row(
        ContentCipher::Camellia192Ecb,
        "camellia-192-ecb",
        "0.3.4401.5.3.1.9.21",
        24,
        Mode::Ecb(Block::Camellia),
    ),
    row(
        ContentCipher::Camellia256Ecb,
        "camellia-256-ecb",
        "0.3.4401.5.3.1.9.41",
        32,
        Mode::Ecb(Block::Camellia),
    ),
    row(
        ContentCipher::Aria128Cbc,
        "aria-128-cbc",
        "1.2.410.200046.1.1.2",
        16,
        Mode::Cbc(Block::Aria),
    ),
    row(
        ContentCipher::Aria192Cbc,
        "aria-192-cbc",
        "1.2.410.200046.1.1.7",
        24,
        Mode::Cbc(Block::Aria),
    ),
    row(
        ContentCipher::Aria256Cbc,
        "aria-256-cbc",
        "1.2.410.200046.1.1.12",
        32,
        Mode::Cbc(Block::Aria),
    ),
    row(
        ContentCipher::Aria128Ecb,
        "aria-128-ecb",
        "1.2.410.200046.1.1.1",
        16,
        Mode::Ecb(Block::Aria),
    ),
    row(
        ContentCipher::Aria192Ecb,
        "aria-192-ecb",
        "1.2.410.200046.1.1.6",
        24,
        Mode::Ecb(Block::Aria),
    ),
    row(
        ContentCipher::Aria256Ecb,
        "aria-256-ecb",
        "1.2.410.200046.1.1.11",
        32,
        Mode::Ecb(Block::Aria),
    ),
    row(
        ContentCipher::Aria128Cfb,
        "aria-128-cfb",
        "1.2.410.200046.1.1.3",
        16,
        Mode::Stream(Block::Aria, Stream::Cfb),
    ),
    row(
        ContentCipher::Aria192Cfb,
        "aria-192-cfb",
        "1.2.410.200046.1.1.8",
        24,
        Mode::Stream(Block::Aria, Stream::Cfb),
    ),
    row(
        ContentCipher::Aria256Cfb,
        "aria-256-cfb",
        "1.2.410.200046.1.1.13",
        32,
        Mode::Stream(Block::Aria, Stream::Cfb),
    ),
    row(
        ContentCipher::Aria128Ofb,
        "aria-128-ofb",
        "1.2.410.200046.1.1.4",
        16,
        Mode::Stream(Block::Aria, Stream::Ofb),
    ),
    row(
        ContentCipher::Aria192Ofb,
        "aria-192-ofb",
        "1.2.410.200046.1.1.9",
        24,
        Mode::Stream(Block::Aria, Stream::Ofb),
    ),
    row(
        ContentCipher::Aria256Ofb,
        "aria-256-ofb",
        "1.2.410.200046.1.1.14",
        32,
        Mode::Stream(Block::Aria, Stream::Ofb),
    ),
    row(
        ContentCipher::Aria128Ctr,
        "aria-128-ctr",
        "1.2.410.200046.1.1.5",
        16,
        Mode::Stream(Block::Aria, Stream::Ctr),
    ),
    row(
        ContentCipher::Aria192Ctr,
        "aria-192-ctr",
        "1.2.410.200046.1.1.10",
        24,
        Mode::Stream(Block::Aria, Stream::Ctr),
    ),
    row(
        ContentCipher::Aria256Ctr,
        "aria-256-ctr",
        "1.2.410.200046.1.1.15",
        32,
        Mode::Stream(Block::Aria, Stream::Ctr),
    ),
    row(
        ContentCipher::Aria128Gcm,
        "aria-128-gcm",
        "1.2.410.200046.1.1.34",
        16,
        Mode::Gcm(Block::Aria),
    ),
    row(
        ContentCipher::Aria192Gcm,
        "aria-192-gcm",
        "1.2.410.200046.1.1.35",
        24,
        Mode::Gcm(Block::Aria),
    ),
    row(
        ContentCipher::Aria256Gcm,
        "aria-256-gcm",
        "1.2.410.200046.1.1.36",
        32,
        Mode::Gcm(Block::Aria),
    ),
    row(
        ContentCipher::Aes128Cfb,
        "aes-128-cfb",
        "2.16.840.1.101.3.4.1.4",
        16,
        Mode::Stream(Block::Aes, Stream::Cfb),
    ),
    row(
        ContentCipher::Aes192Cfb,
        "aes-192-cfb",
        "2.16.840.1.101.3.4.1.24",
        24,
        Mode::Stream(Block::Aes, Stream::Cfb),
    ),
    row(
        ContentCipher::Aes256Cfb,
        "aes-256-cfb",
        "2.16.840.1.101.3.4.1.44",
        32,
        Mode::Stream(Block::Aes, Stream::Cfb),
    ),
    row(
        ContentCipher::Aes128Ofb,
        "aes-128-ofb",
        "2.16.840.1.101.3.4.1.3",
        16,
        Mode::Stream(Block::Aes, Stream::Ofb),
    ),
    row(
        ContentCipher::Aes192Ofb,
        "aes-192-ofb",
        "2.16.840.1.101.3.4.1.23",
        24,
        Mode::Stream(Block::Aes, Stream::Ofb),
    ),
    row(
        ContentCipher::Aes256Ofb,
        "aes-256-ofb",
        "2.16.840.1.101.3.4.1.43",
        32,
        Mode::Stream(Block::Aes, Stream::Ofb),
    ),
    row(
        ContentCipher::Camellia128Cfb,
        "camellia-128-cfb",
        "0.3.4401.5.3.1.9.4",
        16,
        Mode::Stream(Block::Camellia, Stream::Cfb),
    ),
    row(
        ContentCipher::Camellia192Cfb,
        "camellia-192-cfb",
        "0.3.4401.5.3.1.9.24",
        24,
        Mode::Stream(Block::Camellia, Stream::Cfb),
    ),
    row(
        ContentCipher::Camellia256Cfb,
        "camellia-256-cfb",
        "0.3.4401.5.3.1.9.44",
        32,
        Mode::Stream(Block::Camellia, Stream::Cfb),
    ),
    row(
        ContentCipher::Camellia128Ofb,
        "camellia-128-ofb",
        "0.3.4401.5.3.1.9.3",
        16,
        Mode::Stream(Block::Camellia, Stream::Ofb),
    ),
    row(
        ContentCipher::Camellia192Ofb,
        "camellia-192-ofb",
        "0.3.4401.5.3.1.9.23",
        24,
        Mode::Stream(Block::Camellia, Stream::Ofb),
    ),
    row(
        ContentCipher::Camellia256Ofb,
        "camellia-256-ofb",
        "0.3.4401.5.3.1.9.43",
        32,
        Mode::Stream(Block::Camellia, Stream::Ofb),
    ),
    row(
        ContentCipher::Camellia128Ctr,
        "camellia-128-ctr",
        "0.3.4401.5.3.1.9.9",
        16,
        Mode::Stream(Block::Camellia, Stream::Ctr),
    ),
    row(
        ContentCipher::Camellia192Ctr,
        "camellia-192-ctr",
        "0.3.4401.5.3.1.9.29",
        24,
        Mode::Stream(Block::Camellia, Stream::Ctr),
    ),
    row(
        ContentCipher::Camellia256Ctr,
        "camellia-256-ctr",
        "0.3.4401.5.3.1.9.49",
        32,
        Mode::Stream(Block::Camellia, Stream::Ctr),
    ),
    row(
        ContentCipher::DesEdeEcb,
        "des-ede",
        "1.3.14.3.2.17",
        16,
        Mode::Ecb(Block::DesEde),
    ),
    row(
        ContentCipher::DesEde3Wrap,
        "des3-wrap",
        "1.2.840.113549.1.9.16.3.6",
        24,
        Mode::Des3Wrap,
    ),
];

/// The AEAD nonce oxi-ssl writes: 12 bytes, as RFC 5084 recommends for GCM
/// and CCM and RFC 8103 requires.
const NONCE_LEN: usize = 12;
/// The tag length oxi-ssl writes, and OpenSSL: 16 bytes.
const TAG_LEN: usize = 16;
/// The aes-ICVlen when the parameters leave it out (RFC 5084 section 3).
const DEFAULT_ICV_LEN: u64 = 12;

/// A content cipher's parameters as read: the IV or nonce, and the tag
/// length of an authenticated cipher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Parameters {
    pub(crate) iv: Vec<u8>,
    pub(crate) tag_len: usize,
}

impl ContentCipher {
    fn row(self) -> &'static Row {
        ROWS.iter()
            .find(|row| row.cipher == self)
            .unwrap_or(&ROWS[2])
    }

    /// The cipher `oid` names, or `None`.
    pub fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        ROWS.iter()
            .find(|row| row.oid == *oid)
            .map(|row| row.cipher)
    }

    /// The cipher OpenSSL names `name`, as `-cipher` takes it (`aes-256-cbc`,
    /// `aes-128-gcm`, `des-ede3-cbc`, `chacha20-poly1305`), or `None`.
    pub fn from_name(name: &str) -> Option<Self> {
        ROWS.iter()
            .find(|row| row.name.eq_ignore_ascii_case(name))
            .map(|row| row.cipher)
    }

    /// OpenSSL's name for the cipher.
    pub fn name(self) -> &'static str {
        self.row().name
    }

    /// The object identifier.
    pub fn oid(self) -> ObjectIdentifier {
        self.row().oid.clone()
    }

    /// The key length in bytes.
    pub fn key_len(self) -> usize {
        self.row().key_len
    }

    /// Whether the cipher authenticates, which puts it in AuthEnvelopedData
    /// (RFC 5083) rather than EnvelopedData.
    pub fn is_authenticated(self) -> bool {
        matches!(self.row().mode, Mode::Gcm(_) | Mode::Ccm | Mode::ChaChaPoly)
    }

    /// The length of the IV or nonce oxi-ssl draws.
    pub(crate) fn iv_len(self) -> usize {
        match self.row().mode {
            Mode::Cbc(block) | Mode::Stream(block, _) => block.size(),
            Mode::Des3Wrap => 8,
            Mode::Ecb(_) => 0,
            Mode::Gcm(_) | Mode::Ccm | Mode::ChaChaPoly => NONCE_LEN,
        }
    }

    /// The contentEncryptionAlgorithm for `iv`, with the tag length
    /// oxi-ssl writes.
    pub(crate) fn identifier(self, iv: &[u8]) -> AlgorithmIdentifier {
        let mut writer = Writer::new();
        match self.row().mode {
            Mode::Des3Wrap => writer.element(Tag::NULL, &[]),
            Mode::Cbc(_) | Mode::Ecb(_) | Mode::Stream(..) | Mode::ChaChaPoly => {
                writer.element(Tag::OCTET_STRING, iv);
            }
            Mode::Gcm(_) | Mode::Ccm => writer.sequence(|w| {
                w.element(Tag::OCTET_STRING, iv);
                w.write(&(TAG_LEN as u64));
            }),
        }
        AlgorithmIdentifier::with_parameters(self.oid(), writer.into_vec())
    }

    /// The contentEncryptionAlgorithm OpenSSL's PKCS #7 code writes for
    /// `iv`: as [`ContentCipher::identifier`], but with no parameters for
    /// an ECB cipher's empty IV and the Triple-DES wrap's NULL.
    pub(crate) fn pkcs7_identifier(self, iv: &[u8]) -> AlgorithmIdentifier {
        match self.row().mode {
            Mode::Ecb(_) | Mode::Des3Wrap => AlgorithmIdentifier::new(self.oid()),
            _ => self.identifier(iv),
        }
    }

    /// Reads the parameters of `identifier`, this cipher's. An ECB cipher's
    /// and the Triple-DES wrap's may be absent, as OpenSSL's PKCS #7 code
    /// writes them.
    pub(crate) fn parameters(self, identifier: &AlgorithmIdentifier) -> Result<Parameters, Error> {
        let Some(der) = identifier.parameters() else {
            return match self.row().mode {
                Mode::Ecb(_) | Mode::Des3Wrap => Ok(Parameters {
                    iv: Vec::new(),
                    tag_len: 0,
                }),
                _ => Err(Error::InvalidParameters),
            };
        };
        let mut reader = BerReader::new(der, 4);
        let parameters = match self.row().mode {
            Mode::Cbc(block) => {
                let iv = reader.octets(None)?;
                if iv.len() != block.size() {
                    return Err(Error::InvalidParameters);
                }
                Parameters { iv, tag_len: 0 }
            }
            Mode::Stream(block, _) => {
                let iv = reader.octets(None)?;
                if iv.len() != block.size() {
                    return Err(Error::InvalidParameters);
                }
                Parameters { iv, tag_len: 0 }
            }
            Mode::Ecb(_) => {
                let iv = reader.octets(None)?;
                if !iv.is_empty() {
                    return Err(Error::InvalidParameters);
                }
                Parameters { iv, tag_len: 0 }
            }
            Mode::Des3Wrap => {
                if !reader.read(Tag::NULL)?.contents().is_empty() {
                    return Err(Error::InvalidParameters);
                }
                Parameters {
                    iv: Vec::new(),
                    tag_len: 0,
                }
            }
            Mode::ChaChaPoly => {
                let iv = reader.octets(None)?;
                if iv.len() != NONCE_LEN {
                    return Err(Error::InvalidParameters);
                }
                Parameters {
                    iv,
                    tag_len: TAG_LEN,
                }
            }
            Mode::Gcm(_) | Mode::Ccm => {
                let mut fields = reader.sequence()?;
                let iv = fields.octets(None)?;
                let tag_len = if fields.is_empty() {
                    DEFAULT_ICV_LEN
                } else {
                    fields.small_integer()?
                };
                fields.finish()?;
                let tag_len = usize::try_from(tag_len).map_err(|_| Error::InvalidParameters)?;
                let valid = if matches!(self.row().mode, Mode::Gcm(_)) {
                    // RFC 5084 section 3.2: a 12-byte nonce and a 12- to
                    // 16-byte tag; oxi-ssl-symm takes any nonce length.
                    !iv.is_empty() && (12..=16).contains(&tag_len)
                } else {
                    // Section 3.1: a 7- to 13-byte nonce and an even tag of
                    // 4 to 16 bytes.
                    (7..=13).contains(&iv.len()) && (4..=16).contains(&tag_len) && tag_len % 2 == 0
                };
                if !valid {
                    return Err(Error::InvalidParameters);
                }
                Parameters { iv, tag_len }
            }
        };
        reader.finish()?;
        Ok(parameters)
    }

    /// An encryptor of content that comes in pieces, under `key` and
    /// `parameters`, with `aad` for an authenticated cipher.
    pub(crate) fn encryptor(
        self,
        key: &[u8],
        parameters: &Parameters,
        aad: &[u8],
    ) -> Result<Encryptor, Error> {
        let iv = parameters.iv.as_slice();
        Ok(match self.row().mode {
            Mode::Cbc(Block::Aes) => {
                let iv: &[u8; 16] = iv.try_into().map_err(|_| Error::InvalidParameters)?;
                let cipher = Aes::new(key).map_err(|_| Error::InvalidKeyLength)?;
                Encryptor::Aes(CbcEncryptor::new(cipher, iv, Padding::Pkcs7))
            }
            Mode::Cbc(Block::Camellia) => {
                let iv: &[u8; 16] = iv.try_into().map_err(|_| Error::InvalidParameters)?;
                let cipher = Camellia::new(key).map_err(|_| Error::InvalidKeyLength)?;
                Encryptor::Camellia(CbcEncryptor::new(cipher, iv, Padding::Pkcs7))
            }
            Mode::Cbc(Block::Aria) => {
                let iv: &[u8; 16] = iv.try_into().map_err(|_| Error::InvalidParameters)?;
                let cipher = Aria::new(key).map_err(|_| Error::InvalidKeyLength)?;
                Encryptor::Aria(CbcEncryptor::new(cipher, iv, Padding::Pkcs7))
            }
            Mode::Ecb(Block::Camellia) => Encryptor::CamelliaEcb(EcbEncryptor::new(
                Camellia::new(key).map_err(|_| Error::InvalidKeyLength)?,
            )),
            Mode::Ecb(Block::Aria) => Encryptor::AriaEcb(EcbEncryptor::new(
                Aria::new(key).map_err(|_| Error::InvalidKeyLength)?,
            )),
            Mode::Ecb(Block::Aes) => Encryptor::AesEcb(EcbEncryptor::new(
                Aes::new(key).map_err(|_| Error::InvalidKeyLength)?,
            )),
            Mode::Ecb(Block::DesEde) => Encryptor::DesEcb(EcbEncryptor::new(DesEde::new(
                key.try_into().map_err(|_| Error::InvalidKeyLength)?,
            ))),
            Mode::Ecb(Block::DesEde3) | Mode::Cbc(Block::DesEde) => {
                return Err(Error::UnsupportedAlgorithm);
            }
            Mode::Cbc(Block::DesEde3) => {
                let iv: &[u8; 8] = iv.try_into().map_err(|_| Error::InvalidParameters)?;
                let cipher = DesEde3::new(key.try_into().map_err(|_| Error::InvalidKeyLength)?);
                Encryptor::Des(CbcEncryptor::new(cipher, iv, Padding::Pkcs7))
            }
            Mode::Stream(block, stream) => {
                let iv: &[u8; 16] = iv.try_into().map_err(|_| Error::InvalidParameters)?;
                match block {
                    Block::Aes => Encryptor::AesStream(StreamEncryptor::new(
                        stream,
                        Aes::new(key).map_err(|_| Error::InvalidKeyLength)?,
                        iv,
                    )),
                    Block::Camellia => Encryptor::CamelliaStream(StreamEncryptor::new(
                        stream,
                        Camellia::new(key).map_err(|_| Error::InvalidKeyLength)?,
                        iv,
                    )),
                    Block::Aria => Encryptor::AriaStream(StreamEncryptor::new(
                        stream,
                        Aria::new(key).map_err(|_| Error::InvalidKeyLength)?,
                        iv,
                    )),
                    Block::DesEde3 | Block::DesEde => return Err(Error::UnsupportedAlgorithm),
                }
            }
            Mode::Gcm(Block::Aria) => {
                let cipher =
                    AesGcm::with_cipher(Aria::new(key).map_err(|_| Error::InvalidKeyLength)?);
                Encryptor::AriaGcm {
                    sealer: cipher.sealer(iv, aad).map_err(Error::Symm)?,
                    tag_len: parameters.tag_len,
                }
            }
            Mode::Gcm(_) => {
                let cipher =
                    AesGcm::with_cipher(Aes::new(key).map_err(|_| Error::InvalidKeyLength)?);
                Encryptor::Gcm {
                    sealer: cipher.sealer(iv, aad).map_err(Error::Symm)?,
                    tag_len: parameters.tag_len,
                }
            }
            Mode::ChaChaPoly => {
                let cipher =
                    ChaCha20Poly1305::new(key.try_into().map_err(|_| Error::InvalidKeyLength)?);
                Encryptor::ChaChaPoly(cipher.sealer(iv, aad).map_err(Error::Symm)?)
            }
            Mode::Des3Wrap => Encryptor::Des3Wrap {
                wrap: DesEde3Wrap::new(
                    key.try_into().map_err(|_| Error::InvalidKeyLength)?,
                    des3_wrap_checksum,
                ),
                iv: iv.try_into().map_err(|_| Error::InvalidParameters)?,
                plaintext: Zeroizing::new(Vec::new()),
            },
            Mode::Ccm => Encryptor::Ccm {
                cipher: AesCcm::with_cipher(Aes::new(key).map_err(|_| Error::InvalidKeyLength)?),
                iv: iv.to_vec(),
                aad: aad.to_vec(),
                tag_len: parameters.tag_len,
                plaintext: Zeroizing::new(Vec::new()),
            },
        })
    }

    /// Decrypts `ciphertext` under `key` and `parameters`, checking `tag`
    /// over `aad` for an authenticated cipher. The padding and the tag are
    /// checked in constant time in oxi-ssl-symm; a failure of either is
    /// [`Error::BadDecrypt`], and no plaintext leaves.
    pub(crate) fn decrypt(
        self,
        key: &[u8],
        parameters: &Parameters,
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        if key.len() != self.key_len() {
            return Err(Error::InvalidKeyLength);
        }
        let iv = parameters.iv.as_slice();
        let opened = match self.row().mode {
            Mode::Cbc(Block::Aes) => cbc_open(key, iv, ciphertext).map(Zeroizing::new),
            Mode::Cbc(Block::Camellia) => {
                camellia_cbc_open(key, iv, ciphertext).map(Zeroizing::new)
            }
            Mode::Cbc(Block::Aria) => aria_cbc_open(key, iv, ciphertext).map(Zeroizing::new),
            Mode::Cbc(Block::DesEde3) => des_cbc_open(key, iv, ciphertext).map(Zeroizing::new),
            Mode::Ecb(block) => ecb_open(block, key, ciphertext).map(Zeroizing::new),
            Mode::Stream(block, stream) => {
                stream_open(block, stream, key, iv, ciphertext).map(Zeroizing::new)
            }
            // The key goes to oxi-ssl-symm's DesEde3::new as the wrap is
            // built (a symm-ciphers root), and the wrap to the cms.scan root.
            Mode::Des3Wrap => match <&[u8; 24]>::try_from(key) {
                Ok(key) => des3_wrap_open(&DesEde3Wrap::new(key, des3_wrap_checksum), ciphertext)
                    .map(Zeroizing::new),
                Err(_) => Err(oxi_ssl_symm::Error::InvalidKeyLength { len: key.len() }),
            },
            mode => {
                let mut buffer = Zeroizing::new(ciphertext.to_vec());
                aead_open(mode, key, iv, aad, &mut buffer, tag).map(|()| buffer)
            }
        };
        opened.map_err(|_| Error::BadDecrypt)
    }

    /// The mode of a CBC or ECB cipher, for the password recipient's key
    /// wrap, or `None` for an authenticated cipher, which RFC 3211 cannot
    /// wrap with. RFC 3211 names CBC; OpenSSL wraps under an ECB cipher
    /// too, each pass then encrypting every block alone.
    fn wrap_mode(self) -> Option<Mode> {
        match self.row().mode {
            mode @ (Mode::Cbc(_) | Mode::Ecb(_)) => Some(mode),
            _ => None,
        }
    }

    /// Whether the cipher runs in ECB mode, whose identifier as a password
    /// recipient's key-encryption cipher OpenSSL writes without
    /// parameters.
    pub(crate) fn is_ecb(self) -> bool {
        matches!(self.row().mode, Mode::Ecb(_))
    }
}

/// A content cipher encrypting content that comes in pieces: CBC, GCM and
/// ChaCha20-Poly1305 as the pieces come, and CCM and the Triple-DES wrap
/// over the pieces kept until the end.
pub(crate) enum Encryptor {
    Aes(CbcEncryptor<Aes>),
    Camellia(CbcEncryptor<Camellia>),
    Aria(CbcEncryptor<Aria>),
    Des(CbcEncryptor<DesEde3, 8>),
    AesEcb(EcbEncryptor<Aes>),
    CamelliaEcb(EcbEncryptor<Camellia>),
    AriaEcb(EcbEncryptor<Aria>),
    DesEcb(EcbEncryptor<DesEde, 8>),
    AesStream(StreamEncryptor<Aes>),
    CamelliaStream(StreamEncryptor<Camellia>),
    AriaStream(StreamEncryptor<Aria>),
    /// GCM, and the tag length the parameters give.
    Gcm {
        sealer: GcmSealer<Aes>,
        tag_len: usize,
    },
    /// ARIA-GCM, as GCM.
    AriaGcm {
        sealer: GcmSealer<Aria>,
        tag_len: usize,
    },
    ChaChaPoly(ChaCha20Poly1305Sealer),
    /// CCM, which cannot start before the content ends: its first block,
    /// B_0, holds the content's length (NIST SP 800-38C, appendix A.2.1).
    Ccm {
        cipher: AesCcm<Aes>,
        iv: Vec<u8>,
        aad: Vec<u8>,
        tag_len: usize,
        plaintext: Zeroizing<Vec<u8>>,
    },
    /// RFC 3217's wrap, one over the whole content, with the IV drawn.
    Des3Wrap {
        wrap: DesEde3Wrap,
        iv: [u8; 8],
        plaintext: Zeroizing<Vec<u8>>,
    },
}

impl Encryptor {
    /// Encrypts the next piece, appending the ciphertext it completes.
    ///
    /// # Errors
    ///
    /// [`Error::Symm`] when the content grows past what one key and nonce
    /// may encrypt; then nothing is appended.
    pub(crate) fn update(
        &mut self,
        plaintext: &[u8],
        ciphertext: &mut Vec<u8>,
    ) -> Result<(), Error> {
        match self {
            Self::Aes(cbc) => cbc.update(plaintext, ciphertext),
            Self::Camellia(cbc) => cbc.update(plaintext, ciphertext),
            Self::Aria(cbc) => cbc.update(plaintext, ciphertext),
            Self::Des(cbc) => cbc.update(plaintext, ciphertext),
            Self::AesEcb(ecb) => ecb.update(plaintext, ciphertext),
            Self::CamelliaEcb(ecb) => ecb.update(plaintext, ciphertext),
            Self::AriaEcb(ecb) => ecb.update(plaintext, ciphertext),
            Self::DesEcb(ecb) => ecb.update(plaintext, ciphertext),
            Self::AesStream(stream) => stream.update(plaintext, ciphertext),
            Self::CamelliaStream(stream) => stream.update(plaintext, ciphertext),
            Self::AriaStream(stream) => stream.update(plaintext, ciphertext),
            Self::Gcm { sealer, .. } => {
                return sealed(plaintext, ciphertext, |piece| sealer.update(piece));
            }
            Self::AriaGcm { sealer, .. } => {
                return sealed(plaintext, ciphertext, |piece| sealer.update(piece));
            }
            Self::ChaChaPoly(sealer) => {
                return sealed(plaintext, ciphertext, |piece| sealer.update(piece));
            }
            Self::Ccm {
                plaintext: kept, ..
            }
            | Self::Des3Wrap {
                plaintext: kept, ..
            } => kept.extend_from_slice(plaintext),
        }
        Ok(())
    }

    /// Appends the rest of the ciphertext and returns the tag, which is
    /// empty for CBC.
    ///
    /// # Errors
    ///
    /// [`Error::Symm`] when the Triple-DES wrap is given content that is not
    /// whole 8-byte blocks; then nothing is appended.
    pub(crate) fn finish(self, ciphertext: &mut Vec<u8>) -> Result<Vec<u8>, Error> {
        match self {
            Self::Aes(cbc) => cbc.finish(ciphertext).map_err(Error::Symm)?,
            Self::Camellia(cbc) => cbc.finish(ciphertext).map_err(Error::Symm)?,
            Self::Aria(cbc) => cbc.finish(ciphertext).map_err(Error::Symm)?,
            Self::Des(cbc) => cbc.finish(ciphertext).map_err(Error::Symm)?,
            Self::AesEcb(ecb) => ecb.finish(ciphertext),
            Self::CamelliaEcb(ecb) => ecb.finish(ciphertext),
            Self::AriaEcb(ecb) => ecb.finish(ciphertext),
            Self::DesEcb(ecb) => ecb.finish(ciphertext),
            Self::AesStream(_) | Self::CamelliaStream(_) | Self::AriaStream(_) => {}
            Self::Gcm { sealer, tag_len } => {
                return Ok(sealer.finish().as_bytes()[..tag_len].to_vec());
            }
            Self::AriaGcm { sealer, tag_len } => {
                return Ok(sealer.finish().as_bytes()[..tag_len].to_vec());
            }
            Self::ChaChaPoly(sealer) => return Ok(sealer.finish().as_bytes().to_vec()),
            Self::Ccm {
                cipher,
                iv,
                aad,
                tag_len,
                mut plaintext,
            } => {
                let mut tag = vec![0; tag_len];
                cipher
                    .encrypt_in_place_detached(&iv, &aad, &mut plaintext, &mut tag)
                    .map_err(Error::Symm)?;
                ciphertext.extend_from_slice(&plaintext);
                return Ok(tag);
            }
            // OpenSSL writes no wrap for empty content.
            Self::Des3Wrap {
                wrap,
                iv,
                plaintext,
            } if !plaintext.is_empty() => {
                ciphertext.extend(wrap.wrap(&plaintext, &iv).map_err(Error::Symm)?);
            }
            Self::Des3Wrap { .. } => {}
        }
        Ok(Vec::new())
    }
}

/// Appends `plaintext` to `ciphertext` and has `seal` encrypt it in place
/// there. When `seal` refuses it, the copy is wiped and taken off again.
fn sealed(
    plaintext: &[u8],
    ciphertext: &mut Vec<u8>,
    seal: impl FnOnce(&mut [u8]) -> Result<(), oxi_ssl_symm::Error>,
) -> Result<(), Error> {
    let start = ciphertext.len();
    ciphertext.extend_from_slice(plaintext);
    seal(&mut ciphertext[start..]).map_err(|error| {
        ciphertext[start..].zeroize();
        ciphertext.truncate(start);
        Error::Symm(error)
    })
}

/// ECB with PKCS #7 padding over a block cipher of `N`-byte blocks, fed
/// in pieces: each whole block is encrypted as it completes, and the rest
/// is held, in a buffer wiped on drop, until the next piece or the padding.
pub(crate) struct EcbEncryptor<C, const N: usize = 16> {
    cipher: C,
    pending: Zeroizing<Vec<u8>>,
}

impl<C: BlockCipher<N>, const N: usize> EcbEncryptor<C, N> {
    fn new(cipher: C) -> Self {
        Self {
            cipher,
            pending: Zeroizing::new(Vec::with_capacity(2 * N)),
        }
    }

    /// Appends the blocks `plaintext` completes, encrypted.
    fn update(&mut self, plaintext: &[u8], ciphertext: &mut Vec<u8>) {
        let held = self.pending.len();
        let whole = (held + plaintext.len()) / N * N;
        if whole == 0 {
            self.pending.extend_from_slice(plaintext);
            return;
        }
        let start = ciphertext.len();
        let (now, later) = plaintext.split_at(whole - held);
        ciphertext.extend_from_slice(&self.pending);
        ciphertext.extend_from_slice(now);
        self.pending.zeroize();
        self.pending.extend_from_slice(later);
        let (blocks, _) = ciphertext[start..].as_chunks_mut::<N>();
        self.cipher.encrypt_blocks(blocks);
    }

    /// Pads the held bytes to a block and appends it, encrypted.
    fn finish(mut self, ciphertext: &mut Vec<u8>) {
        let pad = N - self.pending.len();
        let start = ciphertext.len();
        ciphertext.extend_from_slice(&self.pending);
        ciphertext.resize(start + N, pad as u8);
        self.pending.zeroize();
        let (blocks, _) = ciphertext[start..].as_chunks_mut::<N>();
        self.cipher.encrypt_blocks(blocks);
    }
}

/// A 16-byte block cipher run as a stream cipher, in the mode a [`Stream`]
/// names: each byte is encrypted as it comes, so a piece's ciphertext is as
/// long as the piece. The keystream state wipes itself on drop in
/// oxi-ssl-symm.
pub(crate) enum StreamEncryptor<C: BlockCipher> {
    Cfb(Cfb128<C>),
    Ofb(Ofb<C>),
    Ctr(Ctr<C>),
}

impl<C: BlockCipher> StreamEncryptor<C> {
    fn new(stream: Stream, cipher: C, iv: &[u8; 16]) -> Self {
        match stream {
            Stream::Cfb => Self::Cfb(Cfb128::new(cipher, iv)),
            Stream::Ofb => Self::Ofb(Ofb::new(cipher, iv)),
            Stream::Ctr => Self::Ctr(Ctr::new(cipher, iv)),
        }
    }

    /// Appends `plaintext`, encrypted, to `ciphertext`.
    fn update(&mut self, plaintext: &[u8], ciphertext: &mut Vec<u8>) {
        let start = ciphertext.len();
        ciphertext.extend_from_slice(plaintext);
        let data = &mut ciphertext[start..];
        match self {
            Self::Cfb(cfb) => cfb.encrypt(data),
            Self::Ofb(ofb) => ofb.apply_keystream(data),
            Self::Ctr(ctr) => ctr.apply_keystream(data),
        }
    }
}

impl core::fmt::Debug for Encryptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Aes(_) => "Encryptor::Aes(..)",
            Self::Camellia(_) => "Encryptor::Camellia(..)",
            Self::Aria(_) => "Encryptor::Aria(..)",
            Self::Des(_) => "Encryptor::Des(..)",
            Self::AesEcb(_) => "Encryptor::AesEcb(..)",
            Self::CamelliaEcb(_) => "Encryptor::CamelliaEcb(..)",
            Self::AriaEcb(_) => "Encryptor::AriaEcb(..)",
            Self::DesEcb(_) => "Encryptor::DesEcb(..)",
            Self::AesStream(_) => "Encryptor::AesStream(..)",
            Self::CamelliaStream(_) => "Encryptor::CamelliaStream(..)",
            Self::AriaStream(_) => "Encryptor::AriaStream(..)",
            Self::Gcm { .. } => "Encryptor::Gcm(..)",
            Self::AriaGcm { .. } => "Encryptor::AriaGcm(..)",
            Self::ChaChaPoly(_) => "Encryptor::ChaChaPoly(..)",
            Self::Ccm { .. } => "Encryptor::Ccm(..)",
            Self::Des3Wrap { .. } => "Encryptor::Des3Wrap(..)",
        })
    }
}

/// AES-CBC with the key size `key`'s length picks, run over `ciphertext`
/// (NIST SP 800-38A section 6.2) and its padding checked (RFC 5652 section
/// 6.3). The key goes to oxi-ssl-symm's CBC core and nowhere else, and the
/// padding check runs there too; every branch, index and length here is
/// decided by the ciphertext's length, which is public, until
/// [`release_padding`] shows whether the padding checks and so how long the
/// content is, as a CBC decryption shows by failing or by its output. Not
/// generic and kept out of line, so that `scripts/ct-scans/cms.scan` roots
/// it.
#[inline(never)]
fn cbc_open(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, oxi_ssl_symm::Error> {
    let invalid = oxi_ssl_symm::Error::InvalidKeyLength { len: key.len() };
    let Ok(&iv) = <&[u8; 16]>::try_from(iv) else {
        return Err(invalid);
    };
    let mut plain = whole_blocks::<16>(ciphertext)?;
    let mut chain = iv;
    if let Ok(key) = <&[u8; 16]>::try_from(key) {
        cbc_decrypt_in_place(&Aes128::new(key), &mut chain, &mut plain);
    } else if let Ok(key) = <&[u8; 24]>::try_from(key) {
        cbc_decrypt_in_place(&Aes192::new(key), &mut chain, &mut plain);
    } else if let Ok(key) = <&[u8; 32]>::try_from(key) {
        cbc_decrypt_in_place(&Aes256::new(key), &mut chain, &mut plain);
    } else {
        return Err(invalid);
    }
    unpadded(plain)
}

/// Camellia-CBC, as [`cbc_open`]: the key goes to oxi-ssl-symm's Camellia
/// and its CBC core and nowhere else. Not generic and kept out of line, so
/// that `scripts/ct-scans/cms.scan` roots it.
#[inline(never)]
fn camellia_cbc_open(
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, oxi_ssl_symm::Error> {
    let Ok(&iv) = <&[u8; 16]>::try_from(iv) else {
        return Err(oxi_ssl_symm::Error::InvalidKeyLength { len: key.len() });
    };
    let cipher = Camellia::new(key)?;
    let mut plain = whole_blocks::<16>(ciphertext)?;
    let mut chain = iv;
    cbc_decrypt_in_place(&cipher, &mut chain, &mut plain);
    unpadded(plain)
}

/// ARIA-CBC, as [`camellia_cbc_open`]: the key goes to oxi-ssl-symm's ARIA
/// and its CBC core and nowhere else. Not generic and kept out of line, so
/// that `scripts/ct-scans/cms.scan` roots it.
#[inline(never)]
fn aria_cbc_open(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, oxi_ssl_symm::Error> {
    let Ok(&iv) = <&[u8; 16]>::try_from(iv) else {
        return Err(oxi_ssl_symm::Error::InvalidKeyLength { len: key.len() });
    };
    let cipher = Aria::new(key)?;
    let mut plain = whole_blocks::<16>(ciphertext)?;
    let mut chain = iv;
    cbc_decrypt_in_place(&cipher, &mut chain, &mut plain);
    unpadded(plain)
}

/// AES, Camellia, ARIA or two-key Triple-DES, as `block` picks, in ECB
/// mode over `ciphertext`, its padding checked as [`cbc_open`] checks it:
/// every block is decrypted alone, so the key goes to oxi-ssl-symm's block
/// cipher and nowhere else. Not generic and kept out of line, so that
/// `scripts/ct-scans/cms.scan` roots it.
#[inline(never)]
fn ecb_open(block: Block, key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, oxi_ssl_symm::Error> {
    let invalid = oxi_ssl_symm::Error::InvalidKeyLength { len: key.len() };
    if block == Block::DesEde {
        let Ok(key) = <&[u8; 16]>::try_from(key) else {
            return Err(invalid);
        };
        let mut plain = whole_blocks::<8>(ciphertext)?;
        DesEde::new(key).decrypt_blocks(&mut plain);
        return unpadded(plain);
    }
    let mut plain = whole_blocks::<16>(ciphertext)?;
    match block {
        Block::Aes => Aes::new(key)?.decrypt_blocks(&mut plain),
        Block::Camellia => Camellia::new(key)?.decrypt_blocks(&mut plain),
        Block::Aria => Aria::new(key)?.decrypt_blocks(&mut plain),
        Block::DesEde3 | Block::DesEde => return Err(invalid),
    }
    unpadded(plain)
}

/// AES, Camellia or ARIA, as `block` picks, in CFB, OFB or CTR mode, as
/// `stream` picks, over `ciphertext`: the key goes to oxi-ssl-symm's block
/// cipher and the mode's core and nowhere else. A stream mode has no
/// padding to check, so every branch, index and length here is decided by
/// the ciphertext's length, and a wrong key gives other bytes, as in the
/// oracle. Not generic and kept out of line, so that
/// `scripts/ct-scans/cms.scan` roots it.
#[inline(never)]
fn stream_open(
    block: Block,
    stream: Stream,
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, oxi_ssl_symm::Error> {
    let Ok(iv) = <&[u8; 16]>::try_from(iv) else {
        return Err(oxi_ssl_symm::Error::InvalidKeyLength { len: key.len() });
    };
    let mut plain = ciphertext.to_vec();
    // The cipher and the mode are picked from `block` and `stream`, public
    // values, not from a [`StreamEncryptor`] in memory beside the key
    // schedule.
    match block {
        Block::Aes => {
            let cipher = Aes::new(key)?;
            stream_decrypt(stream, cipher, iv, &mut plain);
        }
        Block::Camellia => {
            let cipher = Camellia::new(key)?;
            stream_decrypt(stream, cipher, iv, &mut plain);
        }
        Block::Aria => {
            let cipher = Aria::new(key)?;
            stream_decrypt(stream, cipher, iv, &mut plain);
        }
        Block::DesEde3 | Block::DesEde => {
            return Err(oxi_ssl_symm::Error::InvalidKeyLength { len: key.len() });
        }
    }
    Ok(plain)
}

/// Decrypts `data` in place with `cipher` in the mode `stream` names.
fn stream_decrypt<C: BlockCipher>(stream: Stream, cipher: C, iv: &[u8; 16], data: &mut [u8]) {
    match stream {
        Stream::Cfb => Cfb128::new(cipher, iv).decrypt(data),
        Stream::Ofb => Ofb::new(cipher, iv).apply_keystream(data),
        Stream::Ctr => Ctr::new(cipher, iv).apply_keystream(data),
    }
}

/// Triple-DES CBC, as [`cbc_open`]: the key goes to oxi-ssl-symm's 8-byte
/// CBC core and nowhere else. Not generic and kept out of line, so that
/// `scripts/ct-scans/cms.scan` roots it.
#[inline(never)]
fn des_cbc_open(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, oxi_ssl_symm::Error> {
    let (Ok(key), Ok(&iv)) = (<&[u8; 24]>::try_from(key), <&[u8; 8]>::try_from(iv)) else {
        return Err(oxi_ssl_symm::Error::InvalidKeyLength { len: key.len() });
    };
    let mut plain = whole_blocks::<8>(ciphertext)?;
    let mut chain = iv;
    cbc_decrypt_in_place(&DesEde3::new(key), &mut chain, &mut plain);
    unpadded(plain)
}

/// RFC 3217's Triple-DES key wrap over content, undone by `wrap`, which
/// holds the content key: oxi-ssl-symm's core decrypts and compares the
/// checksum in constant time, and on a mismatch zeroes what it decrypted
/// and gives no content. An empty ciphertext is empty content, as OpenSSL
/// writes no wrap for it. The caller builds the wrap: built here, with the
/// checksum's address beside the key, the scan would count that function
/// as a static the wrap may write the key into. Not generic and kept out of
/// line, so that `scripts/ct-scans/cms.scan` roots it.
#[inline(never)]
fn des3_wrap_open(wrap: &DesEde3Wrap, ciphertext: &[u8]) -> Result<Vec<u8>, oxi_ssl_symm::Error> {
    if ciphertext.is_empty() {
        return Ok(Vec::new());
    }
    let content = wrap.unwrap(ciphertext)?;
    Ok(content)
}

/// RFC 3217 section 2's checksum of `content`, the first 8 bytes of its
/// SHA-1, into `checksum`, for oxi-ssl-symm's wrap to call. The content is
/// secret; SHA-1 runs in constant time over it. Not generic and kept out of
/// line, so that `scripts/ct-scans/cms.scan` roots it.
#[inline(never)]
fn des3_wrap_checksum(content: &[u8], checksum: &mut [u8; 8]) {
    let mut content_digest = Sha1::digest(content);
    checksum.copy_from_slice(&content_digest[..8]);
    content_digest.zeroize();
}

/// `ciphertext` as `N`-byte blocks in a buffer wiped on drop, where CBC
/// decrypts it in place, or the error a padded decryption gives when it is
/// not a whole number of blocks. No blocks at all hold no padding, which
/// the padding check refuses.
fn whole_blocks<const N: usize>(
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<[u8; N]>>, oxi_ssl_symm::Error> {
    match ciphertext.as_chunks::<N>() {
        (blocks, []) => Ok(Zeroizing::new(blocks.to_vec())),
        _ => Err(oxi_ssl_symm::Error::InvalidPadding),
    }
}

/// The content of the decrypted blocks `plain` without their padding, once
/// [`release_padding`] shows that it checks, given back where it was
/// decrypted rather than copied; when it does not, `plain` is wiped as it
/// drops.
fn unpadded<const N: usize>(
    mut plain: Zeroizing<Vec<[u8; N]>>,
) -> Result<Vec<u8>, oxi_ssl_symm::Error> {
    let (len, valid) = pkcs7_unpadded_len(plain.as_flattened(), N);
    let len = release_padding(valid, len).ok_or(oxi_ssl_symm::Error::InvalidPadding)?;
    let mut content = core::mem::take(&mut *plain).into_flattened();
    content.truncate(len);
    Ok(content)
}

/// The content's length without its padding, `len`, once the padding
/// checks; the check ran in constant time, and decryption shows its outcome
/// by failing and the padding's length by the content's. The one place
/// [`cbc_open`] and [`des_cbc_open`] release what they found, named
/// declassify in `scripts/ct-scans/cms.scan`; an `Option` comes back in
/// registers, where the scan takes a declassified value as public.
#[inline(never)]
fn release_padding(valid: Choice, len: usize) -> Option<usize> {
    bool::from(valid).then_some(len)
}

/// The authenticated content cipher of `mode` under `key`: checks `tag`
/// over `aad` and `buffer`, then decrypts `buffer` in place. As
/// [`cbc_open`], it hands the key to oxi-ssl-symm and returns what comes
/// back unread. Not generic and kept out of line, so that
/// `scripts/ct-scans/cms.scan` roots it.
#[inline(never)]
fn aead_open(
    mode: Mode,
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8],
) -> Result<(), oxi_ssl_symm::Error> {
    let invalid = oxi_ssl_symm::Error::InvalidKeyLength { len: key.len() };
    if mode == Mode::ChaChaPoly {
        let (Ok(key), Ok(tag)) = (<&[u8; 32]>::try_from(key), <[u8; TAG_LEN]>::try_from(tag))
        else {
            return Err(invalid);
        };
        return ChaCha20Poly1305::new(key).open_in_place_detached(iv, aad, buffer, &tag.into());
    }
    if mode == Mode::Gcm(Block::Aria) {
        return authenticated_open(false, Aria::new(key)?, iv, aad, buffer, tag);
    }
    let ccm = mode == Mode::Ccm;
    if let Ok(key) = <&[u8; 16]>::try_from(key) {
        authenticated_open(ccm, Aes128::new(key), iv, aad, buffer, tag)
    } else if let Ok(key) = <&[u8; 24]>::try_from(key) {
        authenticated_open(ccm, Aes192::new(key), iv, aad, buffer, tag)
    } else if let Ok(key) = <&[u8; 32]>::try_from(key) {
        authenticated_open(ccm, Aes256::new(key), iv, aad, buffer, tag)
    } else {
        Err(invalid)
    }
}

/// CCM or GCM over `cipher`, AES or ARIA.
fn authenticated_open<C: oxi_ssl_symm::BlockCipher>(
    ccm: bool,
    cipher: C,
    iv: &[u8],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8],
) -> Result<(), oxi_ssl_symm::Error> {
    if ccm {
        AesCcm::with_cipher(cipher).decrypt_in_place_detached(iv, aad, buffer, tag)
    } else {
        AesGcm::with_cipher(cipher).decrypt_in_place_detached(iv, aad, buffer, tag)
    }
}

/// A key-wrap algorithm (RFC 3565 section 2.3.2, RFC 5649 section 3, RFC
/// 3217 section 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyWrap {
    /// `id-aes128-wrap`.
    Aes128,
    /// `id-aes192-wrap`.
    Aes192,
    /// `id-aes256-wrap`.
    Aes256,
    /// `id-aes128-wrap-pad`.
    Aes128Pad,
    /// `id-aes192-wrap-pad`.
    Aes192Pad,
    /// `id-aes256-wrap-pad`.
    Aes256Pad,
    /// `id-alg-CMS3DESwrap`, which OpenSSL wraps a Triple-DES key with.
    DesEde3,
}

/// How a key wrap runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WrapMode {
    /// AES key wrap, RFC 3394; parameters absent.
    Kw,
    /// AES key wrap with padding, RFC 5649; parameters absent.
    Kwp,
    /// RFC 3217's Triple-DES key wrap; parameters NULL.
    DesEde3,
}

const WRAPS: [(KeyWrap, &str, &str, usize, WrapMode); 7] = [
    (
        KeyWrap::Aes128,
        "id-aes128-wrap",
        "2.16.840.1.101.3.4.1.5",
        16,
        WrapMode::Kw,
    ),
    (
        KeyWrap::Aes192,
        "id-aes192-wrap",
        "2.16.840.1.101.3.4.1.25",
        24,
        WrapMode::Kw,
    ),
    (
        KeyWrap::Aes256,
        "id-aes256-wrap",
        "2.16.840.1.101.3.4.1.45",
        32,
        WrapMode::Kw,
    ),
    (
        KeyWrap::Aes128Pad,
        "id-aes128-wrap-pad",
        "2.16.840.1.101.3.4.1.8",
        16,
        WrapMode::Kwp,
    ),
    (
        KeyWrap::Aes192Pad,
        "id-aes192-wrap-pad",
        "2.16.840.1.101.3.4.1.28",
        24,
        WrapMode::Kwp,
    ),
    (
        KeyWrap::Aes256Pad,
        "id-aes256-wrap-pad",
        "2.16.840.1.101.3.4.1.48",
        32,
        WrapMode::Kwp,
    ),
    (
        KeyWrap::DesEde3,
        "id-alg-CMS3DESwrap",
        "1.2.840.113549.1.9.16.3.6",
        24,
        WrapMode::DesEde3,
    ),
];

/// RFC 3217 section 3.2's IV for the outer pass.
const DES_WRAP_IV: [u8; 8] = [0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05];

impl KeyWrap {
    /// The wrap `oid` names, or `None`.
    pub fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        WRAPS
            .iter()
            .find(|(_, _, dotted, ..)| ObjectIdentifier::from_dotted(dotted) == *oid)
            .map(|(wrap, ..)| *wrap)
    }

    /// The wrap OpenSSL names `name` (`id-aes128-wrap`, `aes128-wrap`,
    /// `id-aes256-wrap-pad`), or `None`.
    pub fn from_name(name: &str) -> Option<Self> {
        let name = name.to_ascii_lowercase();
        WRAPS
            .iter()
            .find(|(_, own, ..)| {
                own.eq_ignore_ascii_case(&name) || own.strip_prefix("id-") == Some(name.as_str())
            })
            .map(|(wrap, ..)| *wrap)
    }

    /// OpenSSL's wrap for a content-encryption key of `cipher`: the
    /// Triple-DES wrap for Triple-DES, else AES key wrap with a key as
    /// strong as the content's, AES-256 past 24 bytes.
    pub fn for_cipher(cipher: ContentCipher) -> Self {
        if cipher == ContentCipher::DesEde3Cbc {
            return Self::DesEde3;
        }
        Self::for_key_len(cipher.key_len())
    }

    /// AES key wrap with a key of `len` bytes, or the next longer one.
    pub fn for_key_len(len: usize) -> Self {
        match len {
            ..=16 => Self::Aes128,
            17..=24 => Self::Aes192,
            _ => Self::Aes256,
        }
    }

    fn entry(self) -> &'static (KeyWrap, &'static str, &'static str, usize, WrapMode) {
        WRAPS
            .iter()
            .find(|(wrap, ..)| *wrap == self)
            .unwrap_or(&WRAPS[2])
    }

    /// The object identifier.
    pub fn oid(self) -> ObjectIdentifier {
        ObjectIdentifier::from_dotted(self.entry().2)
    }

    /// The length of the key-encryption key in bytes.
    pub fn kek_len(self) -> usize {
        self.entry().3
    }

    /// The identifier: parameters absent for AES key wrap (RFC 3565 section
    /// 2.3.2, RFC 5649 section 3), NULL for the Triple-DES wrap (RFC 3217
    /// section 3.3).
    pub fn identifier(self) -> AlgorithmIdentifier {
        if self.entry().4 == WrapMode::DesEde3 {
            AlgorithmIdentifier::with_parameters(self.oid(), alloc::vec![0x05, 0x00])
        } else {
            AlgorithmIdentifier::new(self.oid())
        }
    }

    /// The wrap `identifier` names, or `None`. None of the wraps takes
    /// parameters: RFC 3565 section 2.3.2 leaves AES's absent and RFC 3217
    /// section 3 gives Triple-DES's as NULL, and NULL is taken as absent
    /// for each, as both oracles take it for a KEK recipient.
    pub(crate) fn of(identifier: &AlgorithmIdentifier) -> Option<Self> {
        let wrap = Self::from_oid(identifier.oid())?;
        matches!(identifier.parameters(), None | Some([0x05, 0x00])).then_some(wrap)
    }

    /// Wraps `key` under `kek`; the Triple-DES wrap draws its IV from
    /// `rng`.
    pub(crate) fn wrap(self, kek: &[u8], key: &[u8], rng: &mut dyn Rng) -> Result<Vec<u8>, Error> {
        match self.entry().4 {
            WrapMode::Kw => AesKw::new(Aes::new(kek).map_err(|_| Error::InvalidKeyLength)?)
                .wrap(key)
                .map_err(Error::Symm),
            WrapMode::Kwp => AesKwp::new(Aes::new(kek).map_err(|_| Error::InvalidKeyLength)?)
                .wrap(key)
                .map_err(Error::Symm),
            WrapMode::DesEde3 => des_wrap(kek, key, rng),
        }
    }

    /// Unwraps `wrapped` under `kek`, its integrity checked in constant
    /// time.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKeyLength`] for a key-encryption key of the wrong
    /// length and [`Error::KeyUnwrap`] when the integrity check fails.
    pub(crate) fn unwrap(self, kek: &[u8], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        if kek.len() != self.kek_len() {
            return Err(Error::InvalidKeyLength);
        }
        match self.entry().4 {
            WrapMode::Kw => aes_unwrap(false, kek, wrapped),
            WrapMode::Kwp => aes_unwrap(true, kek, wrapped),
            WrapMode::DesEde3 => return des_unwrap(kek, wrapped),
        }
        .map(Zeroizing::new)
        .map_err(|_| Error::KeyUnwrap)
    }
}

/// AES key wrap's unwrap, with padding when `padded` is set, under `kek`,
/// whose length picks AES-128, -192, or -256; its integrity check runs in
/// oxi-ssl-symm. The key-encryption key goes there and nowhere else, and
/// the result comes back unread. Not generic and kept out of line, so that
/// `scripts/ct-scans/cms.scan` roots it.
#[inline(never)]
fn aes_unwrap(padded: bool, kek: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, oxi_ssl_symm::Error> {
    if let Ok(kek) = <&[u8; 16]>::try_from(kek) {
        unwrap_under(padded, Aes128::new(kek), wrapped)
    } else if let Ok(kek) = <&[u8; 24]>::try_from(kek) {
        unwrap_under(padded, Aes192::new(kek), wrapped)
    } else if let Ok(kek) = <&[u8; 32]>::try_from(kek) {
        unwrap_under(padded, Aes256::new(kek), wrapped)
    } else {
        Err(oxi_ssl_symm::Error::InvalidKeyLength { len: kek.len() })
    }
}

fn unwrap_under<C: oxi_ssl_symm::BlockCipher>(
    padded: bool,
    cipher: C,
    wrapped: &[u8],
) -> Result<Vec<u8>, oxi_ssl_symm::Error> {
    if padded {
        AesKwp::new(cipher).unwrap(wrapped)
    } else {
        AesKw::new(cipher).unwrap(wrapped)
    }
}

/// RFC 3217 section 3.1: a Triple-DES key wrapped under a Triple-DES KEK,
/// with odd parity set, an 8-byte SHA-1 checksum, a random IV, and a
/// second CBC pass over the reversed result.
fn des_wrap(kek: &[u8], key: &[u8], rng: &mut dyn Rng) -> Result<Vec<u8>, Error> {
    if key.len() != 24 {
        return Err(Error::InvalidKeyLength);
    }
    let mut cek_icv = Zeroizing::new(Vec::with_capacity(32));
    cek_icv.extend(key.iter().map(|&byte| odd_parity(byte)));
    let checksum = Sha1::digest(&cek_icv[..24]);
    cek_icv.extend_from_slice(&checksum[..8]);
    let mut iv = Zeroizing::new([0u8; 8]);
    rng.fill_bytes(&mut *iv).map_err(|_| Error::Random)?;
    let temp1 = cbc_raw(Mode::Cbc(Block::DesEde3), kek, &*iv, &cek_icv, false)?;
    let mut temp3: Zeroizing<Vec<u8>> =
        Zeroizing::new(iv.iter().chain(temp1.iter()).copied().collect());
    temp3.reverse();
    Ok(cbc_raw(Mode::Cbc(Block::DesEde3), kek, &DES_WRAP_IV, &temp3, false)?.to_vec())
}

/// `byte` with its low bit set so it has an odd number of set bits, as a
/// DES key byte's parity is: a function of its other bits only, so the
/// key is as secret after as before, and no branch reads it.
fn odd_parity(byte: u8) -> u8 {
    let mut ones = byte >> 1;
    ones ^= ones >> 4;
    ones ^= ones >> 2;
    ones ^= ones >> 1;
    (byte & 0xfe) | (!ones & 1)
}

/// RFC 3217 section 3.2: undoes [`des_wrap`] and checks the checksum and
/// the parity in constant time ([`des_check`]).
fn des_unwrap(kek: &[u8], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if wrapped.len() != 40 {
        return Err(Error::KeyUnwrap);
    }
    let mut temp2 = cbc_raw(Mode::Cbc(Block::DesEde3), kek, &DES_WRAP_IV, wrapped, true)?;
    temp2.reverse();
    let cek_icv = cbc_raw(
        Mode::Cbc(Block::DesEde3),
        kek,
        &temp2[..8],
        &temp2[8..],
        true,
    )?;
    if bool::from(des_check(&cek_icv)) {
        Ok(Zeroizing::new(cek_icv[..24].to_vec()))
    } else {
        Err(Error::KeyUnwrap)
    }
}

/// Whether `cek_icv`, a 24-byte Triple-DES key and its 8-byte checksum,
/// checks: the checksum is SHA-1's first 8 bytes of the key, and every key
/// byte has odd parity. Every byte is secret, so the comparisons are
/// constant time and fold into one [`Choice`], which the caller releases
/// as the outcome the unwrap shows anyway. Not generic and kept out of
/// line, so that `scripts/ct-scans/cms.scan` roots it.
#[inline(never)]
fn des_check(cek_icv: &[u8]) -> Choice {
    let (cek, icv) = cek_icv.split_at(24);
    let mut checksum = Sha1::digest(cek);
    let mut valid = checksum[..8].ct_eq(icv);
    checksum.zeroize();
    for &byte in cek {
        let mut ones = byte;
        ones ^= ones >> 4;
        ones ^= ones >> 2;
        ones ^= ones >> 1;
        valid &= Choice::from(ones & 1);
    }
    valid
}

/// CBC without padding under `mode`'s block cipher, with the key size
/// `key`'s length picks, for the password recipient's key wrap and the
/// Triple-DES wrap: encrypts, or decrypts when `decrypt` is set, in place
/// in a copy of `data` that is wiped on drop, over oxi-ssl-symm's CBC core;
/// or, for ECB, each block alone, `iv` unused.
fn cbc_raw(
    mode: Mode,
    key: &[u8],
    iv: &[u8],
    data: &[u8],
    decrypt: bool,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (Mode::Cbc(block) | Mode::Ecb(block)) = mode else {
        return Err(Error::UnsupportedAlgorithm);
    };
    let iv = if let Mode::Ecb(_) = mode {
        None
    } else {
        Some(iv)
    };
    match block {
        Block::DesEde3 => {
            let des = DesEde3::new(key.try_into().map_err(|_| Error::InvalidKeyLength)?);
            cbc_whole(&des, iv, data, decrypt)
        }
        Block::DesEde => {
            let des = DesEde::new(key.try_into().map_err(|_| Error::InvalidKeyLength)?);
            cbc_whole(&des, iv, data, decrypt)
        }
        Block::Aes => {
            let aes = Aes::new(key).map_err(|_| Error::InvalidKeyLength)?;
            cbc_whole(&aes, iv, data, decrypt)
        }
        Block::Camellia => {
            let camellia = Camellia::new(key).map_err(|_| Error::InvalidKeyLength)?;
            cbc_whole(&camellia, iv, data, decrypt)
        }
        Block::Aria => {
            let aria = Aria::new(key).map_err(|_| Error::InvalidKeyLength)?;
            cbc_whole(&aria, iv, data, decrypt)
        }
    }
}

/// The block size of a CBC or ECB `mode`.
fn block_size(mode: Mode) -> usize {
    match mode {
        Mode::Cbc(block) | Mode::Ecb(block) | Mode::Gcm(block) | Mode::Stream(block, _) => {
            block.size()
        }
        Mode::Ccm | Mode::ChaChaPoly => 16,
        Mode::Des3Wrap => 8,
    }
}

/// [`cbc_raw`] over `cipher`'s `N`-byte blocks: CBC from `iv`, or ECB
/// without one.
fn cbc_whole<const N: usize, C: BlockCipher<N>>(
    cipher: &C,
    iv: Option<&[u8]>,
    data: &[u8],
    decrypt: bool,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut out = Zeroizing::new(data.to_vec());
    let (blocks, []) = out.as_chunks_mut::<N>() else {
        return Err(Error::Symm(oxi_ssl_symm::Error::PartialBlock {
            len: data.len(),
        }));
    };
    let Some(iv) = iv else {
        if decrypt {
            cipher.decrypt_blocks(blocks);
        } else {
            cipher.encrypt_blocks(blocks);
        }
        return Ok(out);
    };
    let mut chain: [u8; N] = iv.try_into().map_err(|_| Error::InvalidParameters)?;
    if decrypt {
        cbc_decrypt_in_place(cipher, &mut chain, blocks);
    } else {
        cbc_encrypt_in_place(cipher, &mut chain, blocks);
    }
    Ok(out)
}

/// RFC 3211 section 2.3.1: formats `key` (its length, the complement of its
/// first three bytes, the key, random padding to at least two blocks of
/// `cipher`) and encrypts it twice in CBC mode under `kek`, the second pass
/// chained from the first's last block. The cipher's block size and the
/// padding are found here, before [`pwri_seal`] does the work that holds
/// the key and the KEK.
pub(crate) fn pwri_wrap(
    cipher: ContentCipher,
    kek: &[u8],
    iv: &[u8],
    key: &[u8],
    rng: &mut dyn Rng,
) -> Result<Vec<u8>, Error> {
    let block = cipher.wrap_mode().ok_or(Error::UnsupportedAlgorithm)?;
    let size = block_size(block);
    let total = (4 + key.len()).next_multiple_of(size).max(2 * size);
    let mut padding = Zeroizing::new(vec![0; total - 4 - key.len()]);
    rng.fill_bytes(&mut padding).map_err(|_| Error::Random)?;
    pwri_seal(block, kek, iv, key, &padding)
}

/// The formatting and the two encryptions of [`pwri_wrap`], under the
/// block cipher and mode `block`, with `padding` drawn. It takes the mode
/// as a value, not the content cipher, whose table row the scan cannot
/// tell from secret memory. Not generic and kept out of line, so that
/// `scripts/ct-scans/cms.scan` roots it with the KEK and the key secret.
#[inline(never)]
fn pwri_seal(
    block: Mode,
    kek: &[u8],
    iv: &[u8],
    key: &[u8],
    padding: &[u8],
) -> Result<Vec<u8>, Error> {
    let (&[k0, k1, k2], len) = (
        key.first_chunk::<3>().ok_or(Error::InvalidKeyLength)?,
        u8::try_from(key.len()).map_err(|_| Error::InvalidKeyLength)?,
    );
    let mut formatted = Zeroizing::new(Vec::with_capacity(4 + key.len() + padding.len()));
    formatted.extend_from_slice(&[len, !k0, !k1, !k2]);
    formatted.extend_from_slice(key);
    formatted.extend_from_slice(padding);
    let inner = cbc_raw(block, kek, iv, &formatted, false)?;
    let chain = &inner[inner.len() - block_size(block)..];
    Ok(cbc_raw(block, kek, chain, &inner, false)?.to_vec())
}

/// RFC 3211 section 2.3.2: strips the two layers of `wrapped` under `kek`
/// and `iv` and checks the format for a key of `key_len` bytes, in constant
/// time, giving the key or [`Error::PasswordUnwrap`].
pub(crate) fn pwri_unwrap(
    cipher: ContentCipher,
    kek: &[u8],
    iv: &[u8],
    wrapped: &[u8],
    key_len: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    // OpenSSL wraps under ARIA in CFB, OFB or CTR mode too, and then
    // cannot unwrap what it wrote: RFC 3211's two passes need blocks.
    let block = cipher.wrap_mode().ok_or(Error::PasswordUnwrap)?;
    pwri_open(block, kek, iv, wrapped, key_len)
}

/// The work of [`pwri_unwrap`] under the block cipher and mode `block`,
/// which it takes as a value, as [`pwri_seal`] does. Not generic and kept
/// out of line, so that `scripts/ct-scans/cms.scan` roots it with the KEK
/// secret.
#[inline(never)]
fn pwri_open(
    block: Mode,
    kek: &[u8],
    iv: &[u8],
    wrapped: &[u8],
    key_len: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let len = wrapped.len();
    let size = block_size(block);
    if len < 2 * size || !len.is_multiple_of(size) || 4 + key_len > len || key_len < 3 {
        return Err(Error::PasswordUnwrap);
    }
    // Step 1: the last block's inner ciphertext, with the block before it
    // as the IV. Step 2: the whole outer layer with that block as the IV.
    // Step 3: the inner layer under the message's IV.
    let last = cbc_raw(
        block,
        kek,
        &wrapped[len - 2 * size..len - size],
        &wrapped[len - size..],
        true,
    )?;
    let inner = cbc_raw(block, kek, &last, wrapped, true)?;
    let formatted = cbc_raw(block, kek, iv, &inner, true)?;
    if release_check(pwri_check(&formatted, key_len)) {
        Ok(Zeroizing::new(formatted[4..4 + key_len].to_vec()))
    } else {
        Err(Error::PasswordUnwrap)
    }
}

/// [`pwri_check`]'s verdict, released as the outcome the unwrap shows by
/// failing: the one place [`pwri_open`] releases what it found, named
/// declassify in `scripts/ct-scans/cms.scan`.
#[inline(never)]
fn release_check(valid: Choice) -> bool {
    bool::from(valid)
}

/// Whether `formatted`, an unwrapped RFC 3211 key block of at least
/// `4 + key_len` bytes, holds a key of `key_len` bytes: its first byte is
/// the length and the next three the complement of the key's first three.
/// Every byte compared is secret, so each comparison is constant time and
/// the result is one [`Choice`], which the caller releases as the outcome
/// the operation shows anyway. Not generic and kept out of line, so that
/// `scripts/ct-scans/cms.scan` roots it.
#[inline(never)]
fn pwri_check(formatted: &[u8], key_len: usize) -> Choice {
    let mut valid = formatted[0].ct_eq(&(key_len as u8)) & Choice::from(u8::from(key_len < 256));
    for i in 1..4 {
        valid &= (formatted[i] ^ formatted[i + 3]).ct_eq(&0xff);
    }
    valid
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| {
                u8::from_str_radix(core::str::from_utf8(pair).expect("ascii"), 16).expect("hex")
            })
            .collect()
    }

    /// Gives back the bytes it was made with, as the padding RFC 3211's
    /// example drew.
    struct Fixed(Vec<u8>);

    impl Rng for Fixed {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
            let (head, rest) = self.0.split_at(dest.len());
            dest.copy_from_slice(head);
            self.0 = rest.to_vec();
            Ok(())
        }
    }

    const KEK: &str = "6A 89 70 BF 68 C9 2C AE A8 4A 8D F2 85 10 85 86 07 12 63 80 CC 47 AB 2D";
    const IV: &str = "BA F1 CA 79 31 21 3C 4E";
    const CEK: &str = "8C 63 7D 88 72 23 A2 F9 65 B5 66 EB 01 4B 0F A5
                       D5 23 00 A3 F7 EA 40 FF FC 57 72 03 C7 1B AF 3B";
    const WRAPPED: &str = "C0 3C 51 4A BD B9 E2 C5 AA C0 38 57 2B 5E 24 55
                           38 76 B3 77 AA FB 82 EC A5 A9 D7 3F 8A B1 43 D9
                           EC 74 E6 CA D7 DB 26 0C";

    /// RFC 3211 section 3: a 256-bit key wrapped under Triple-DES, with the
    /// padding the example drew.
    #[test]
    fn rfc3211_wraps_and_unwraps_its_triple_des_example() {
        let mut padding = Fixed(hex("FA 06 0A 45"));
        let wrapped = pwri_wrap(
            ContentCipher::DesEde3Cbc,
            &hex(KEK),
            &hex(IV),
            &hex(CEK),
            &mut padding,
        )
        .expect("wraps");
        assert_eq!(wrapped, hex(WRAPPED));
        let key = pwri_unwrap(
            ContentCipher::DesEde3Cbc,
            &hex(KEK),
            &hex(IV),
            &hex(WRAPPED),
            32,
        )
        .expect("unwraps");
        assert_eq!(*key, hex(CEK));
    }

    #[test]
    fn a_wrong_password_key_or_length_fails_the_check() {
        // DES ignores each key byte's low bit, its parity.
        let mut kek = hex(KEK);
        kek[0] ^= 2;
        for (kek, len) in [(kek, 32), (hex(KEK), 24), (hex(KEK), 16)] {
            assert_eq!(
                pwri_unwrap(
                    ContentCipher::DesEde3Cbc,
                    &kek,
                    &hex(IV),
                    &hex(WRAPPED),
                    len
                ),
                Err(Error::PasswordUnwrap)
            );
        }
    }

    #[test]
    fn the_check_needs_the_length_and_every_check_byte() {
        let mut block = vec![32, 0x73, 0x9c, 0x82, 0x8c, 0x63, 0x7d, 0x88];
        block.resize(40, 0);
        assert!(bool::from(pwri_check(&block, 32)));
        assert!(!bool::from(pwri_check(&block, 24)));
        for at in 1..7 {
            let mut changed = block.clone();
            changed[at] ^= 0x10;
            assert!(!bool::from(pwri_check(&changed, 32)), "byte {at}");
        }
    }

    #[test]
    fn every_cipher_round_trips_and_refuses_a_changed_byte() {
        for row in &ROWS {
            let cipher = row.cipher;
            let key = vec![7; cipher.key_len()];
            let iv = vec![9; cipher.iv_len()];
            let identifier = cipher.identifier(&iv);
            let parameters = Parameters {
                iv,
                ..cipher.parameters(&identifier).expect("parameters")
            };
            let mut encryptor = cipher
                .encryptor(&key, &parameters, b"aad")
                .expect("encryptor");
            let mut ciphertext = Vec::new();
            // Whole 8-byte blocks, as the Triple-DES wrap takes.
            let content = b"some content in 3 blocks";
            encryptor
                .update(content, &mut ciphertext)
                .expect("encrypts");
            let tag = encryptor.finish(&mut ciphertext).expect("encrypts");
            let plain = cipher
                .decrypt(&key, &parameters, b"aad", &ciphertext, &tag)
                .expect("decrypts");
            assert_eq!(*plain, content[..], "{}", cipher.name());
            if cipher.is_authenticated() {
                assert_eq!(
                    cipher.decrypt(&key, &parameters, b"aaD", &ciphertext, &tag),
                    Err(Error::BadDecrypt)
                );
            }
            let last = ciphertext.len() - 1;
            ciphertext[last] ^= 0x80;
            if cipher.is_authenticated() {
                assert_eq!(
                    cipher.decrypt(&key, &parameters, b"aad", &ciphertext, &tag),
                    Err(Error::BadDecrypt),
                    "{}",
                    cipher.name()
                );
            }
        }
    }

    #[test]
    fn every_key_wrap_round_trips_and_refuses_a_changed_byte() {
        for (wrap, ..) in WRAPS {
            let kek = vec![3; wrap.kek_len()];
            let key = [0x15; 24];
            let mut wrapped = wrap
                .wrap(&kek, &key, &mut Fixed(vec![1; 8]))
                .expect("wraps");
            assert_eq!(*wrap.unwrap(&kek, &wrapped).expect("unwraps"), key);
            wrapped[0] ^= 1;
            assert_eq!(wrap.unwrap(&kek, &wrapped), Err(Error::KeyUnwrap));
        }
    }

    /// RFC 3217 section 3.4.
    #[test]
    fn rfc3217_wraps_and_unwraps_its_example() {
        let cek = hex("2923 bf85 e06d d6ae 5291 49f1 f1ba e9ea b3a7 da3d 860d 3e98");
        let kek = hex("255e 0d1c 07b6 46df b313 4cc8 43ba 8aa7 1f02 5b7c 0838 251f");
        let result = hex("6901 0761 8ef0 92b3 b48c a179 6b23 4ae9 fa33 ebb4 1596 0403
                          7db5 d6a8 4eb3 aac2 768c 6327 75a4 67d4");
        let wrapped = KeyWrap::DesEde3
            .wrap(&kek, &cek, &mut Fixed(hex("5dd4 cbfc 96f5 453b")))
            .expect("wraps");
        assert_eq!(wrapped, result);
        assert_eq!(
            *KeyWrap::DesEde3.unwrap(&kek, &result).expect("unwraps"),
            cek
        );
    }

    /// A key and its checksum, or the key with byte `even` of even parity
    /// and the checksum of that key.
    fn cek_icv(even: Option<usize>) -> Vec<u8> {
        let mut cek: Vec<u8> = (0..24u8).map(odd_parity).collect();
        if let Some(at) = even {
            cek[at] ^= 1;
        }
        let checksum = Sha1::digest(&cek);
        cek.extend_from_slice(&checksum[..8]);
        cek
    }

    #[test]
    fn the_triple_des_check_needs_the_checksum_and_every_parity_bit() {
        assert!(bool::from(des_check(&cek_icv(None))));
        for at in [24, 31] {
            let mut changed = cek_icv(None);
            changed[at] ^= 1;
            assert!(!bool::from(des_check(&changed)), "checksum byte {at}");
        }
        for at in [0, 23] {
            assert!(!bool::from(des_check(&cek_icv(Some(at)))), "key byte {at}");
        }
    }

    #[test]
    fn a_triple_des_wrap_is_40_bytes() {
        let kek = vec![0x15; 24];
        for len in [16, 32, 48] {
            assert_eq!(
                KeyWrap::DesEde3.unwrap(&kek, &vec![0x5a; len]),
                Err(Error::KeyUnwrap),
                "{len}"
            );
        }
    }

    /// Each wrap takes a key-encryption key of its own length only: AES
    /// key wrap would otherwise pick AES-128 for a 16-byte key under
    /// id-aes256-wrap.
    #[test]
    fn a_key_wrap_refuses_a_kek_of_another_length() {
        let kek = [3; 16];
        let wrapped = KeyWrap::Aes128
            .wrap(&kek, &[0x15; 16], &mut Fixed(Vec::new()))
            .expect("wraps");
        for (wrap, ..) in WRAPS {
            if wrap.kek_len() != kek.len() {
                assert_eq!(
                    wrap.unwrap(&kek, &wrapped),
                    Err(Error::InvalidKeyLength),
                    "{wrap:?}"
                );
            }
        }
    }

    #[test]
    fn a_wrap_takes_absent_or_null_parameters_only() {
        for (wrap, ..) in WRAPS {
            let oid = wrap.oid();
            assert_eq!(
                KeyWrap::of(&AlgorithmIdentifier::new(oid.clone())),
                Some(wrap)
            );
            assert_eq!(
                KeyWrap::of(&AlgorithmIdentifier::with_parameters(
                    oid.clone(),
                    vec![0x05, 0x00]
                )),
                Some(wrap)
            );
            assert_eq!(
                KeyWrap::of(&AlgorithmIdentifier::with_parameters(oid, vec![0x04, 0x00])),
                None
            );
        }
    }

    #[test]
    fn a_content_key_of_another_length_is_refused() {
        for row in &ROWS {
            let cipher = row.cipher;
            let identifier = cipher.identifier(&vec![9; cipher.iv_len()]);
            let parameters = cipher.parameters(&identifier).expect("parameters");
            let key = vec![7; cipher.key_len() - 8];
            assert_eq!(
                cipher.decrypt(&key, &parameters, b"", &[0; 32], &[0; 16]),
                Err(Error::InvalidKeyLength),
                "{}",
                cipher.name()
            );
        }
    }

    /// RFC 5652 section 6.3: content padded with k - (l mod k) octets, each
    /// of that value, decrypts to the content without them, and every other
    /// ending of the last block is refused as a bad decryption, under AES,
    /// Camellia and Triple-DES alike: each last byte from 0 to 255, and
    /// each padding byte but the last changed in turn.
    #[test]
    fn cbc_content_decrypts_exactly_the_pkcs7_endings() {
        for (cipher, kind) in [
            (ContentCipher::Aes192Cbc, Block::Aes),
            (ContentCipher::DesEde3Cbc, Block::DesEde3),
            (ContentCipher::Camellia256Cbc, Block::Camellia),
        ] {
            let block = cipher.iv_len();
            let key = vec![7; cipher.key_len()];
            let iv = vec![3; block];
            let parameters = cipher
                .parameters(&cipher.identifier(&iv))
                .expect("parameters");
            let open = |plain: &[u8]| {
                let ciphertext =
                    cbc_raw(Mode::Cbc(kind), &key, &iv, plain, false).expect("encrypts");
                cipher
                    .decrypt(&key, &parameters, b"", &ciphertext, b"")
                    .map(|content| content.to_vec())
            };
            for pad in 0..=255u8 {
                let n = usize::from(pad).clamp(1, block);
                let mut plain = vec![0x5a; 2 * block];
                plain[2 * block - n..].fill(pad);
                if (1..=block).contains(&usize::from(pad)) {
                    let content = plain[..2 * block - usize::from(pad)].to_vec();
                    assert_eq!(open(&plain), Ok(content), "{} {pad}", cipher.name());
                    for at in 2 * block - n..2 * block - 1 {
                        let mut changed = plain.clone();
                        changed[at] ^= 0x01;
                        assert_eq!(open(&changed), Err(Error::BadDecrypt), "{pad} {at}");
                    }
                } else {
                    assert_eq!(open(&plain), Err(Error::BadDecrypt), "{pad}");
                    // Every byte holding the value, so only the block size
                    // rules it out.
                    assert_eq!(open(&vec![pad; 2 * block]), Err(Error::BadDecrypt), "{pad}");
                }
            }
            for len in [0, 1, block - 1, block + 1] {
                assert_eq!(
                    cipher.decrypt(&key, &parameters, b"", &vec![0; len], b""),
                    Err(Error::BadDecrypt),
                    "{} bytes",
                    len
                );
            }
        }
    }

    /// ECB content: NIST SP 800-38A's F.1.1 vector (AES-128, ECB) as the
    /// first blocks, the same ciphertext whatever pieces the content comes
    /// in, its PKCS #7 block last, and back again under AES, Camellia and
    /// ARIA.
    #[test]
    fn ecb_content_is_each_block_alone_and_comes_back() {
        let key = hex("2b7e151628aed2a6abf7158809cf4f3c");
        let plain = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        let expected = hex("3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf");
        for cipher in [
            ContentCipher::Aes128Ecb,
            ContentCipher::Camellia128Ecb,
            ContentCipher::Aria128Ecb,
        ] {
            let parameters = cipher
                .parameters(&cipher.identifier(&[]))
                .expect("parameters");
            let mut whole = Vec::new();
            let mut encryptor = cipher.encryptor(&key, &parameters, b"").expect("encryptor");
            encryptor.update(&plain, &mut whole).expect("update");
            encryptor.finish(&mut whole).expect("finish");
            assert_eq!(whole.len(), 48);
            if cipher == ContentCipher::Aes128Ecb {
                assert_eq!(whole[..32], expected[..]);
            }
            for cut in [1, 15, 16, 17, 31] {
                let mut pieces = Vec::new();
                let mut encryptor = cipher.encryptor(&key, &parameters, b"").expect("encryptor");
                for piece in plain.chunks(cut) {
                    encryptor.update(piece, &mut pieces).expect("update");
                }
                encryptor.finish(&mut pieces).expect("finish");
                assert_eq!(pieces, whole, "{} in pieces of {cut}", cipher.name());
            }
            let opened = cipher
                .decrypt(&key, &parameters, b"", &whole, b"")
                .expect("opens");
            assert_eq!(*opened, plain);
            let mut changed = whole.clone();
            changed[47] ^= 1;
            assert_eq!(
                cipher.decrypt(&key, &parameters, b"", &changed, b""),
                Err(Error::BadDecrypt)
            );
            let with_iv = AlgorithmIdentifier::with_parameters(cipher.oid(), vec![0x04, 1, 0]);
            assert_eq!(cipher.parameters(&with_iv), Err(Error::InvalidParameters));
            let absent = AlgorithmIdentifier::new(cipher.oid());
            assert_eq!(cipher.parameters(&absent), Ok(parameters.clone()));
        }
    }

    /// Two-key Triple-DES content in ECB mode, as 4.1.1 writes it under
    /// `des-ede`: with K1 = K2 it is single DES, so FIPS 81 appendix B's ECB
    /// example ("Now is the time for all " under 0123456789abcdef) gives the
    /// first blocks; with K1 and K2 apart it is Triple-DES under K1 K2 K1;
    /// the same ciphertext whatever pieces the content comes in, its PKCS #7
    /// block last, and back again.
    #[test]
    fn des_ede_content_is_two_key_triple_des_in_ecb() {
        let cipher = ContentCipher::DesEdeEcb;
        assert_eq!(ContentCipher::from_name("DES-EDE"), Some(cipher));
        assert_eq!(
            ContentCipher::from_oid(&ObjectIdentifier::from_dotted("1.3.14.3.2.17")),
            Some(cipher)
        );
        assert_eq!((cipher.key_len(), cipher.iv_len()), (16, 0));
        assert_eq!(cipher.identifier(&[]).parameters(), Some(&[0x04, 0x00][..]));
        let parameters = cipher
            .parameters(&cipher.identifier(&[]))
            .expect("parameters");
        let seal = |key: &[u8], plain: &[u8], cut: usize| {
            let mut out = Vec::new();
            let mut encryptor = cipher.encryptor(key, &parameters, b"").expect("encryptor");
            for piece in plain.chunks(cut) {
                encryptor.update(piece, &mut out).expect("update");
            }
            encryptor.finish(&mut out).expect("finish");
            out
        };
        let key = hex("0123456789abcdef0123456789abcdef");
        let plain = b"Now is the time for all ";
        let expected = hex("3fa40e8a984d48156a271787ab8883f9893d51ec4b563b53");
        let whole = seal(&key, plain, plain.len());
        assert_eq!(whole.len(), 32);
        assert_eq!(whole[..24], expected[..]);
        for cut in [1, 7, 8, 9, 23] {
            assert_eq!(seal(&key, plain, cut), whole, "in pieces of {cut}");
        }
        let opened = cipher
            .decrypt(&key, &parameters, b"", &whole, b"")
            .expect("opens");
        assert_eq!(*opened, plain[..]);
        let mut changed = whole.clone();
        changed[31] ^= 1;
        assert_eq!(
            cipher.decrypt(&key, &parameters, b"", &changed, b""),
            Err(Error::BadDecrypt)
        );
        assert_eq!(
            cipher.decrypt(&key, &parameters, b"", &whole[..28], b""),
            Err(Error::BadDecrypt)
        );
        let two = hex("0123456789abcdeffedcba9876543210");
        let three = [&two[..], &two[..8]].concat();
        let blocks = cbc_raw(Mode::Ecb(Block::DesEde3), &three, &[], plain, false).expect("ecb");
        assert_eq!(seal(&two, plain, 5)[..24], blocks[..]);
        let absent = AlgorithmIdentifier::new(cipher.oid());
        assert_eq!(cipher.parameters(&absent), Ok(parameters.clone()));
        let with_iv = AlgorithmIdentifier::with_parameters(cipher.oid(), vec![0x04, 1, 0]);
        assert_eq!(cipher.parameters(&with_iv), Err(Error::InvalidParameters));
    }

    /// RFC 3217's wrap over content: section 3.4's example, its key as the
    /// content, gives the example's wrapping whole or in pieces, and comes
    /// back; empty content is an empty ciphertext; content that is not
    /// whole blocks is refused when it ends; and a changed byte, a
    /// wrapping too short or not whole blocks, or another key is a bad
    /// decryption with no content. The identifier is OpenSSL's, with NULL
    /// parameters, none in PKCS #7, and either is read.
    #[test]
    fn des3_wrap_content_is_rfc_3217s_wrap_over_the_content() {
        let cipher = ContentCipher::DesEde3Wrap;
        assert_eq!(ContentCipher::from_name("DES3-WRAP"), Some(cipher));
        assert_eq!(
            ContentCipher::from_oid(&ObjectIdentifier::from_dotted("1.2.840.113549.1.9.16.3.6")),
            Some(cipher)
        );
        assert_eq!((cipher.key_len(), cipher.iv_len()), (24, 8));
        assert_eq!(
            cipher.identifier(&[1; 8]).parameters(),
            Some(&[0x05, 0x00][..])
        );
        assert_eq!(cipher.pkcs7_identifier(&[1; 8]).parameters(), None);
        let read = Parameters {
            iv: Vec::new(),
            tag_len: 0,
        };
        assert_eq!(
            cipher.parameters(&cipher.identifier(&[1; 8])),
            Ok(read.clone())
        );
        assert_eq!(
            cipher.parameters(&cipher.pkcs7_identifier(&[1; 8])),
            Ok(read.clone())
        );
        let octets = AlgorithmIdentifier::with_parameters(cipher.oid(), vec![0x04, 0x00]);
        assert!(cipher.parameters(&octets).is_err());
        let null_with_contents = AlgorithmIdentifier::with_parameters(cipher.oid(), vec![5, 1, 0]);
        assert_eq!(
            cipher.parameters(&null_with_contents),
            Err(Error::InvalidParameters)
        );

        let content = hex("2923 bf85 e06d d6ae 5291 49f1 f1ba e9ea b3a7 da3d 860d 3e98");
        let key = hex("255e 0d1c 07b6 46df b313 4cc8 43ba 8aa7 1f02 5b7c 0838 251f");
        let expected = hex("6901 0761 8ef0 92b3 b48c a179 6b23 4ae9 fa33 ebb4 1596 0403
                            7db5 d6a8 4eb3 aac2 768c 6327 75a4 67d4");
        let drawn = Parameters {
            iv: hex("5dd4 cbfc 96f5 453b"),
            tag_len: 0,
        };
        let seal = |plain: &[u8], cut: usize| {
            let mut out = Vec::new();
            let mut encryptor = cipher.encryptor(&key, &drawn, b"").expect("encryptor");
            for piece in plain.chunks(cut.max(1)) {
                encryptor.update(piece, &mut out).expect("update");
            }
            encryptor.finish(&mut out).map(|_| out)
        };
        for cut in [1, 5, 8, 23, 24] {
            assert_eq!(seal(&content, cut), Ok(expected.clone()), "pieces of {cut}");
        }
        let opened = cipher.decrypt(&key, &read, b"", &expected, b"");
        assert_eq!(opened.as_deref().map(Vec::as_slice), Ok(&content[..]));
        assert_eq!(seal(&[], 1), Ok(Vec::new()));
        let empty = cipher.decrypt(&key, &read, b"", &[], b"");
        assert_eq!(empty.as_deref().map(Vec::as_slice), Ok(&[][..]));
        for len in [1, 7, 9, 23] {
            assert!(
                matches!(seal(&content[..len], 4), Err(Error::Symm(_))),
                "{len} bytes"
            );
        }
        for at in [0, 7, 8, 39] {
            let mut changed = expected.clone();
            changed[at] ^= 0x10;
            assert_eq!(
                cipher.decrypt(&key, &read, b"", &changed, b""),
                Err(Error::BadDecrypt),
                "byte {at}"
            );
        }
        for len in [8, 16, 33, 39] {
            assert_eq!(
                cipher.decrypt(&key, &read, b"", &expected[..len], b""),
                Err(Error::BadDecrypt),
                "{len} bytes"
            );
        }
        let mut other = key.clone();
        other[0] ^= 2;
        assert_eq!(
            cipher.decrypt(&other, &read, b"", &expected, b""),
            Err(Error::BadDecrypt)
        );
    }

    /// ARIA content runs ARIA: RFC 5794 appendix A.1's block under the
    /// 128-bit key, as the first block of ECB content and, from a zero IV,
    /// of CBC content.
    #[test]
    fn aria_content_runs_rfc_5794s_example() {
        let key = hex("000102030405060708090a0b0c0d0e0f");
        let plain = hex("00112233445566778899aabbccddeeff");
        let expected = hex("d718fbd6ab644c739da95f3be6451778");
        for (cipher, iv) in [
            (ContentCipher::Aria128Ecb, &[][..]),
            (ContentCipher::Aria128Cbc, &[0; 16][..]),
        ] {
            let parameters = cipher
                .parameters(&cipher.identifier(iv))
                .expect("parameters");
            let mut out = Vec::new();
            let mut encryptor = cipher.encryptor(&key, &parameters, b"").expect("encryptor");
            encryptor.update(&plain, &mut out).expect("update");
            encryptor.finish(&mut out).expect("finish");
            assert_eq!(out[..16], expected[..], "{}", cipher.name());
            let opened = cipher.decrypt(&key, &parameters, b"", &out, b"");
            assert_eq!(*opened.expect("opens"), plain, "{}", cipher.name());
        }
    }

    /// ARIA's other modes under the identifiers 4.1.1 writes, with their
    /// parameters in its form: the IV as an OCTET STRING for CFB, OFB and
    /// CTR, and RFC 5084's GCMParameters with a 16-byte tag for GCM.
    #[test]
    fn aria_modes_take_the_oracles_identifiers_and_parameters() {
        for (cipher, name, dotted) in [
            (
                ContentCipher::Aria128Cfb,
                "aria-128-cfb",
                "1.2.410.200046.1.1.3",
            ),
            (
                ContentCipher::Aria128Ofb,
                "aria-128-ofb",
                "1.2.410.200046.1.1.4",
            ),
            (
                ContentCipher::Aria128Ctr,
                "aria-128-ctr",
                "1.2.410.200046.1.1.5",
            ),
            (
                ContentCipher::Aria192Cfb,
                "aria-192-cfb",
                "1.2.410.200046.1.1.8",
            ),
            (
                ContentCipher::Aria192Ofb,
                "aria-192-ofb",
                "1.2.410.200046.1.1.9",
            ),
            (
                ContentCipher::Aria192Ctr,
                "aria-192-ctr",
                "1.2.410.200046.1.1.10",
            ),
            (
                ContentCipher::Aria256Cfb,
                "aria-256-cfb",
                "1.2.410.200046.1.1.13",
            ),
            (
                ContentCipher::Aria256Ofb,
                "aria-256-ofb",
                "1.2.410.200046.1.1.14",
            ),
            (
                ContentCipher::Aria256Ctr,
                "aria-256-ctr",
                "1.2.410.200046.1.1.15",
            ),
            (
                ContentCipher::Aria128Gcm,
                "aria-128-gcm",
                "1.2.410.200046.1.1.34",
            ),
            (
                ContentCipher::Aria192Gcm,
                "aria-192-gcm",
                "1.2.410.200046.1.1.35",
            ),
            (
                ContentCipher::Aria256Gcm,
                "aria-256-gcm",
                "1.2.410.200046.1.1.36",
            ),
        ] {
            assert_eq!(ContentCipher::from_name(name), Some(cipher), "{name}");
            assert_eq!(
                cipher.oid(),
                ObjectIdentifier::from_dotted(dotted),
                "{name}"
            );
            let iv = vec![0xa5; cipher.iv_len()];
            let identifier = cipher.identifier(&iv);
            let mut expected = if cipher.is_authenticated() {
                vec![0x30, 0x11, 0x04, 0x0c]
            } else {
                vec![0x04, 0x10]
            };
            expected.extend_from_slice(&iv);
            if cipher.is_authenticated() {
                expected.extend_from_slice(&[0x02, 0x01, 0x10]);
            }
            assert_eq!(identifier.parameters(), Some(&expected[..]), "{name}");
            let short = AlgorithmIdentifier::with_parameters(
                cipher.oid(),
                vec![0x04, 0x08, 0, 0, 0, 0, 0, 0, 0, 0],
            );
            if !cipher.is_authenticated() {
                assert_eq!(
                    cipher.parameters(&short),
                    Err(Error::InvalidParameters),
                    "{name}"
                );
            }
        }
    }

    /// ARIA in CFB, OFB and CTR mode runs as NIST SP 800-38A section 6
    /// defines each over RFC 5794's example key: the first block of each is
    /// the example's ciphertext, and the second follows from the mode,
    /// worked out here with the block cipher alone. A piece is encrypted as
    /// it comes, so the content may split anywhere and keeps its length.
    #[test]
    fn aria_stream_modes_run_sp_800_38a_over_rfc_5794s_example() {
        let key = hex("000102030405060708090a0b0c0d0e0f");
        let iv: [u8; 16] = hex("00112233445566778899aabbccddeeff")
            .try_into()
            .expect("16 bytes");
        let first: [u8; 16] = hex("d718fbd6ab644c739da95f3be6451778")
            .try_into()
            .expect("16 bytes");
        let aria = oxi_ssl_symm::Aria128::new(key.as_slice().try_into().expect("16 bytes"));
        let encrypt = |block: [u8; 16]| {
            let mut block = block;
            aria.encrypt_blocks(core::slice::from_mut(&mut block));
            block
        };
        let plain = [0x3c; 37];
        let counter = (u128::from_be_bytes(iv) + 1).to_be_bytes();
        for (cipher, second) in [
            (
                ContentCipher::Aria128Cfb,
                encrypt(xor(&first, &plain[..16])),
            ),
            (ContentCipher::Aria128Ofb, encrypt(first)),
            (ContentCipher::Aria128Ctr, encrypt(counter)),
        ] {
            let parameters = cipher
                .parameters(&cipher.identifier(&iv))
                .expect("parameters");
            for split in [0, 1, 15, 16, 17, 37] {
                let mut encryptor = cipher.encryptor(&key, &parameters, b"").expect("encryptor");
                let mut out = Vec::new();
                encryptor.update(&plain[..split], &mut out).expect("update");
                encryptor.update(&plain[split..], &mut out).expect("update");
                assert_eq!(encryptor.finish(&mut out), Ok(Vec::new()));
                assert_eq!(out.len(), plain.len(), "{}", cipher.name());
                assert_eq!(xor(&out[..16], &plain[..16]), first, "{}", cipher.name());
                assert_eq!(
                    xor(&out[16..32], &plain[16..32]),
                    second,
                    "{}",
                    cipher.name()
                );
                let opened = cipher
                    .decrypt(&key, &parameters, b"", &out, b"")
                    .expect("opens");
                assert_eq!(*opened, plain, "{}", cipher.name());
            }
        }
    }

    /// AES in CFB and OFB mode and Camellia in CFB, OFB and CTR mode under
    /// the identifiers 4.1.1 writes, their parameters the IV as an OCTET
    /// STRING, and an IV of another length refused.
    #[test]
    fn aes_and_camellia_stream_modes_take_the_oracles_identifiers() {
        for (cipher, name, dotted) in [
            (
                ContentCipher::Aes128Cfb,
                "aes-128-cfb",
                "2.16.840.1.101.3.4.1.4",
            ),
            (
                ContentCipher::Aes192Cfb,
                "aes-192-cfb",
                "2.16.840.1.101.3.4.1.24",
            ),
            (
                ContentCipher::Aes256Cfb,
                "aes-256-cfb",
                "2.16.840.1.101.3.4.1.44",
            ),
            (
                ContentCipher::Aes128Ofb,
                "aes-128-ofb",
                "2.16.840.1.101.3.4.1.3",
            ),
            (
                ContentCipher::Aes192Ofb,
                "aes-192-ofb",
                "2.16.840.1.101.3.4.1.23",
            ),
            (
                ContentCipher::Aes256Ofb,
                "aes-256-ofb",
                "2.16.840.1.101.3.4.1.43",
            ),
            (
                ContentCipher::Camellia128Cfb,
                "camellia-128-cfb",
                "0.3.4401.5.3.1.9.4",
            ),
            (
                ContentCipher::Camellia192Cfb,
                "camellia-192-cfb",
                "0.3.4401.5.3.1.9.24",
            ),
            (
                ContentCipher::Camellia256Cfb,
                "camellia-256-cfb",
                "0.3.4401.5.3.1.9.44",
            ),
            (
                ContentCipher::Camellia128Ofb,
                "camellia-128-ofb",
                "0.3.4401.5.3.1.9.3",
            ),
            (
                ContentCipher::Camellia192Ofb,
                "camellia-192-ofb",
                "0.3.4401.5.3.1.9.23",
            ),
            (
                ContentCipher::Camellia256Ofb,
                "camellia-256-ofb",
                "0.3.4401.5.3.1.9.43",
            ),
            (
                ContentCipher::Camellia128Ctr,
                "camellia-128-ctr",
                "0.3.4401.5.3.1.9.9",
            ),
            (
                ContentCipher::Camellia192Ctr,
                "camellia-192-ctr",
                "0.3.4401.5.3.1.9.29",
            ),
            (
                ContentCipher::Camellia256Ctr,
                "camellia-256-ctr",
                "0.3.4401.5.3.1.9.49",
            ),
        ] {
            assert_eq!(ContentCipher::from_name(name), Some(cipher), "{name}");
            assert_eq!(cipher.name(), name);
            let oid = ObjectIdentifier::from_dotted(dotted);
            assert_eq!(cipher.oid(), oid, "{name}");
            assert_eq!(ContentCipher::from_oid(&oid), Some(cipher), "{name}");
            assert!(!cipher.is_authenticated(), "{name}");
            let iv = [0xa5; 16];
            let mut expected = vec![0x04, 0x10];
            expected.extend_from_slice(&iv);
            assert_eq!(
                cipher.identifier(&iv).parameters(),
                Some(&expected[..]),
                "{name}"
            );
            let short = AlgorithmIdentifier::with_parameters(
                cipher.oid(),
                vec![0x04, 0x08, 0, 0, 0, 0, 0, 0, 0, 0],
            );
            assert_eq!(
                cipher.parameters(&short),
                Err(Error::InvalidParameters),
                "{name}"
            );
        }
    }

    /// NIST SP 800-38A's CFB128-AES128 and OFB-AES128 examples (F.3.13,
    /// F.4.1) and RFC 5528's first Camellia-CTR vector, the counter block
    /// the IV, each encrypted in pieces split anywhere and decrypted back.
    #[test]
    fn aes_and_camellia_stream_modes_match_published_vectors() {
        let sp_key = hex("2b7e151628aed2a6abf7158809cf4f3c");
        let sp_iv = hex("000102030405060708090a0b0c0d0e0f");
        let sp_plain = hex(
            "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51 \
             30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710",
        );
        let rfc_key = hex("ae6852f8121067cc4bf7a5765577f39e");
        let rfc_iv = hex("00000030000000000000000000000001");
        let rfc_plain = b"Single block msg".to_vec();
        for (cipher, key, iv, plain, expected) in [
            (
                ContentCipher::Aes128Cfb,
                &sp_key,
                &sp_iv,
                &sp_plain,
                hex(
                    "3b3fd92eb72dad20333449f8e83cfb4a c8a64537a0b3a93fcde3cdad9f1ce58b \
                     26751f67a3cbb140b1808cf187a4f4df c04b05357c5d1c0eeac4c66f9ff7f2e6",
                ),
            ),
            (
                ContentCipher::Aes128Ofb,
                &sp_key,
                &sp_iv,
                &sp_plain,
                hex(
                    "3b3fd92eb72dad20333449f8e83cfb4a 7789508d16918f03f53c52dac54ed825 \
                     9740051e9c5fecf64344f7a82260edcc 304c6528f659c77866a510d9c1d6ae5e",
                ),
            ),
            (
                ContentCipher::Camellia128Ctr,
                &rfc_key,
                &rfc_iv,
                &rfc_plain,
                hex("d09dc29a8214619a20877c76db1f0b3f"),
            ),
        ] {
            let parameters = cipher
                .parameters(&cipher.identifier(iv))
                .expect("parameters");
            for split in [0, 1, 15, 16, 17, plain.len()] {
                let split = split.min(plain.len());
                let mut encryptor = cipher.encryptor(key, &parameters, b"").expect("encryptor");
                let mut out = Vec::new();
                encryptor.update(&plain[..split], &mut out).expect("update");
                encryptor.update(&plain[split..], &mut out).expect("update");
                assert_eq!(encryptor.finish(&mut out), Ok(Vec::new()));
                assert_eq!(out, expected, "{} split {split}", cipher.name());
                let opened = cipher
                    .decrypt(key, &parameters, b"", &out, b"")
                    .expect("opens");
                assert_eq!(*opened, **plain, "{}", cipher.name());
            }
        }
    }

    fn xor(a: &[u8], b: &[u8]) -> [u8; 16] {
        let mut out = [0; 16];
        for ((out, a), b) in out.iter_mut().zip(a).zip(b) {
            *out = a ^ b;
        }
        out
    }

    /// RFC 5084 section 3.2: a GCM nonce, and a tag of 12 to 16 bytes.
    #[test]
    fn gcm_parameters_need_a_nonce_and_a_tag_of_12_to_16() {
        let gcm = ContentCipher::Aes128Gcm;
        let parameters = |nonce: &[u8], icv: u8| {
            let mut fields = vec![0x04, u8::try_from(nonce.len()).expect("short")];
            fields.extend_from_slice(nonce);
            fields.extend_from_slice(&[0x02, 0x01, icv]);
            let mut der = vec![0x30, u8::try_from(fields.len()).expect("short")];
            der.extend_from_slice(&fields);
            gcm.parameters(&AlgorithmIdentifier::with_parameters(gcm.oid(), der))
                .map(|parameters| parameters.tag_len)
        };
        assert_eq!(parameters(&[1; 12], 12), Ok(12));
        assert_eq!(parameters(&[1; 12], 16), Ok(16));
        assert_eq!(parameters(&[1; 12], 11), Err(Error::InvalidParameters));
        assert_eq!(parameters(&[1; 12], 8), Err(Error::InvalidParameters));
        assert_eq!(parameters(&[1; 12], 17), Err(Error::InvalidParameters));
        assert_eq!(parameters(&[], 16), Err(Error::InvalidParameters));
    }

    /// A piece the sealer refuses, as AES-GCM refuses one past 2^36 − 32
    /// bytes, which no test can reach, leaves the ciphertext as it was.
    #[test]
    fn a_refused_piece_leaves_the_ciphertext_as_it_was() {
        let mut ciphertext = b"before".to_vec();
        let refusal = oxi_ssl_symm::Error::MessageTooLong;
        assert_eq!(
            sealed(b"the plaintext", &mut ciphertext, |_| Err(refusal)),
            Err(Error::Symm(refusal))
        );
        assert_eq!(ciphertext, b"before");
    }

    /// RFC 3211 section 2.3.1: the formatted key is padded to at least two
    /// blocks, which no content key of a supported cipher falls short of.
    #[test]
    fn a_short_key_is_padded_to_two_blocks() {
        let (kek, iv) = ([4; 16], [5; 16]);
        let wrapped = pwri_wrap(
            ContentCipher::Aes128Cbc,
            &kek,
            &iv,
            &[6; 8],
            &mut Fixed(vec![0; 32]),
        )
        .expect("wraps");
        assert_eq!(wrapped.len(), 32);
        assert_eq!(
            *pwri_unwrap(ContentCipher::Aes128Cbc, &kek, &iv, &wrapped, 8).expect("unwraps"),
            [6; 8]
        );
    }
}
