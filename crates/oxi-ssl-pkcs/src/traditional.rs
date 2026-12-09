//! The traditional PEM encryption of a private key: OpenSSL's use of RFC
//! 1421's `Proc-Type: 4,ENCRYPTED` and `DEK-Info: <cipher>,<IV>` headers
//! around a SEC 1 or PKCS#1 key, as `openssl ec`, `rsa -traditional`,
//! `genrsa -traditional`, and `pkey -traditional` write it under a cipher.
//!
//! The cipher's key is `EVP_BytesToKey` (EVP_BytesToKey(3)) over MD5 with
//! one round, from the passphrase and the IV's first 8 bytes as the salt;
//! the cipher runs over the DER in its mode from the IV, and CBC pads it as
//! PKCS #7 does. Nothing authenticates the ciphertext, so a reader learns
//! only from the padding and the DER whether the passphrase was right:
//! [`open`] returns the plaintext whole with what its padding says, and the
//! key reader in `key.rs` reads the plaintext as far as its own encoding
//! goes and folds in where the padding ends, so every failure after the
//! decryption is one error and takes the time a good key takes.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_hash::{Md5, bytes_to_key};
use oxi_ssl_symm::{
    Aes, Aes128, Aes192, Aes256, Aria, Aria128, Aria192, Aria256, BlockCipher, Camellia,
    Camellia128, Camellia192, Camellia256, Cfb, Cfb1, Cfb8, Ctr, CtsMode, DesEde, DesEde3, Ofb,
    cbc_cts_decrypt, cbc_cts_encrypt, cbc_decrypt_in_place, cbc_encrypt_in_place, chacha20_xor,
};
use zeroize::Zeroizing;

use crate::Error;
use crate::encrypted::Padding;

/// The block cipher under a mode, or ChaCha20 on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Family {
    Aes,
    Aria,
    Camellia,
    DesEde3,
    DesEde,
    ChaCha20,
}

/// How the cipher runs over the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Mode {
    /// CBC with the PKCS #7 padding.
    Cbc,
    /// CBC with ciphertext stealing, CS1 as OpenSSL runs it by default:
    /// no padding, and at least one block.
    CbcCts,
    /// CTR over the whole 16-byte IV.
    Ctr,
    /// OFB.
    Ofb,
    /// CFB with segments of a whole block.
    Cfb,
    /// CFB with 8-bit segments.
    Cfb8,
    /// CFB with 1-bit segments.
    Cfb1,
    /// ChaCha20's own: a 4-byte little-endian block counter, then the
    /// 12-byte nonce, in the 16-byte IV.
    Stream,
}

/// One row of the table: a cipher, the name the `DEK-Info` header gives
/// it, and the other names OpenSSL takes for it there.
#[derive(Debug, PartialEq, Eq, Hash)]
struct Spec {
    name: &'static str,
    aliases: &'static [&'static str],
    family: Family,
    key_len: usize,
    mode: Mode,
}

const fn spec(
    name: &'static str,
    aliases: &'static [&'static str],
    family: Family,
    key_len: usize,
    mode: Mode,
) -> Spec {
    Spec {
        name,
        aliases,
        family,
        key_len,
        mode,
    }
}

/// Every cipher the traditional PEM encryption runs here: AES, ARIA, and
/// Camellia in CBC, CTR, OFB, CFB, CFB8, and CFB1, and AES and Camellia in
/// CBC-CTS; Triple DES with three keys in CBC, CFB, OFB, CFB8, and CFB1,
/// and with two in CBC, CFB, and OFB; and ChaCha20. These are the ciphers
/// of OpenSSL 4.1's default provider that take an IV and are neither
/// authenticated nor XTS, less SM4 and the key wraps.
const TABLE: &[Spec] = &[
    spec("AES-128-CBC", &["AES128"], Family::Aes, 16, Mode::Cbc),
    spec("AES-192-CBC", &["AES192"], Family::Aes, 24, Mode::Cbc),
    spec("AES-256-CBC", &["AES256"], Family::Aes, 32, Mode::Cbc),
    spec("AES-128-CTR", &[], Family::Aes, 16, Mode::Ctr),
    spec("AES-192-CTR", &[], Family::Aes, 24, Mode::Ctr),
    spec("AES-256-CTR", &[], Family::Aes, 32, Mode::Ctr),
    spec("AES-128-OFB", &[], Family::Aes, 16, Mode::Ofb),
    spec("AES-192-OFB", &[], Family::Aes, 24, Mode::Ofb),
    spec("AES-256-OFB", &[], Family::Aes, 32, Mode::Ofb),
    spec("AES-128-CFB", &[], Family::Aes, 16, Mode::Cfb),
    spec("AES-192-CFB", &[], Family::Aes, 24, Mode::Cfb),
    spec("AES-256-CFB", &[], Family::Aes, 32, Mode::Cfb),
    spec("AES-128-CFB8", &[], Family::Aes, 16, Mode::Cfb8),
    spec("AES-192-CFB8", &[], Family::Aes, 24, Mode::Cfb8),
    spec("AES-256-CFB8", &[], Family::Aes, 32, Mode::Cfb8),
    spec("AES-128-CFB1", &[], Family::Aes, 16, Mode::Cfb1),
    spec("AES-192-CFB1", &[], Family::Aes, 24, Mode::Cfb1),
    spec("AES-256-CFB1", &[], Family::Aes, 32, Mode::Cfb1),
    spec("AES-128-CBC-CTS", &[], Family::Aes, 16, Mode::CbcCts),
    spec("AES-192-CBC-CTS", &[], Family::Aes, 24, Mode::CbcCts),
    spec("AES-256-CBC-CTS", &[], Family::Aes, 32, Mode::CbcCts),
    spec("ARIA-128-CBC", &["ARIA128"], Family::Aria, 16, Mode::Cbc),
    spec("ARIA-192-CBC", &["ARIA192"], Family::Aria, 24, Mode::Cbc),
    spec("ARIA-256-CBC", &["ARIA256"], Family::Aria, 32, Mode::Cbc),
    spec("ARIA-128-CTR", &[], Family::Aria, 16, Mode::Ctr),
    spec("ARIA-192-CTR", &[], Family::Aria, 24, Mode::Ctr),
    spec("ARIA-256-CTR", &[], Family::Aria, 32, Mode::Ctr),
    spec("ARIA-128-OFB", &[], Family::Aria, 16, Mode::Ofb),
    spec("ARIA-192-OFB", &[], Family::Aria, 24, Mode::Ofb),
    spec("ARIA-256-OFB", &[], Family::Aria, 32, Mode::Ofb),
    spec("ARIA-128-CFB", &[], Family::Aria, 16, Mode::Cfb),
    spec("ARIA-192-CFB", &[], Family::Aria, 24, Mode::Cfb),
    spec("ARIA-256-CFB", &[], Family::Aria, 32, Mode::Cfb),
    spec("ARIA-128-CFB8", &[], Family::Aria, 16, Mode::Cfb8),
    spec("ARIA-192-CFB8", &[], Family::Aria, 24, Mode::Cfb8),
    spec("ARIA-256-CFB8", &[], Family::Aria, 32, Mode::Cfb8),
    spec("ARIA-128-CFB1", &[], Family::Aria, 16, Mode::Cfb1),
    spec("ARIA-192-CFB1", &[], Family::Aria, 24, Mode::Cfb1),
    spec("ARIA-256-CFB1", &[], Family::Aria, 32, Mode::Cfb1),
    spec(
        "CAMELLIA-128-CBC",
        &["CAMELLIA128"],
        Family::Camellia,
        16,
        Mode::Cbc,
    ),
    spec(
        "CAMELLIA-192-CBC",
        &["CAMELLIA192"],
        Family::Camellia,
        24,
        Mode::Cbc,
    ),
    spec(
        "CAMELLIA-256-CBC",
        &["CAMELLIA256"],
        Family::Camellia,
        32,
        Mode::Cbc,
    ),
    spec("CAMELLIA-128-CTR", &[], Family::Camellia, 16, Mode::Ctr),
    spec("CAMELLIA-192-CTR", &[], Family::Camellia, 24, Mode::Ctr),
    spec("CAMELLIA-256-CTR", &[], Family::Camellia, 32, Mode::Ctr),
    spec("CAMELLIA-128-OFB", &[], Family::Camellia, 16, Mode::Ofb),
    spec("CAMELLIA-192-OFB", &[], Family::Camellia, 24, Mode::Ofb),
    spec("CAMELLIA-256-OFB", &[], Family::Camellia, 32, Mode::Ofb),
    spec("CAMELLIA-128-CFB", &[], Family::Camellia, 16, Mode::Cfb),
    spec("CAMELLIA-192-CFB", &[], Family::Camellia, 24, Mode::Cfb),
    spec("CAMELLIA-256-CFB", &[], Family::Camellia, 32, Mode::Cfb),
    spec("CAMELLIA-128-CFB8", &[], Family::Camellia, 16, Mode::Cfb8),
    spec("CAMELLIA-192-CFB8", &[], Family::Camellia, 24, Mode::Cfb8),
    spec("CAMELLIA-256-CFB8", &[], Family::Camellia, 32, Mode::Cfb8),
    spec("CAMELLIA-128-CFB1", &[], Family::Camellia, 16, Mode::Cfb1),
    spec("CAMELLIA-192-CFB1", &[], Family::Camellia, 24, Mode::Cfb1),
    spec("CAMELLIA-256-CFB1", &[], Family::Camellia, 32, Mode::Cfb1),
    spec(
        "CAMELLIA-128-CBC-CTS",
        &[],
        Family::Camellia,
        16,
        Mode::CbcCts,
    ),
    spec(
        "CAMELLIA-192-CBC-CTS",
        &[],
        Family::Camellia,
        24,
        Mode::CbcCts,
    ),
    spec(
        "CAMELLIA-256-CBC-CTS",
        &[],
        Family::Camellia,
        32,
        Mode::CbcCts,
    ),
    spec("DES-EDE3-CBC", &["DES3"], Family::DesEde3, 24, Mode::Cbc),
    spec("DES-EDE3-CFB", &[], Family::DesEde3, 24, Mode::Cfb),
    spec("DES-EDE3-OFB", &[], Family::DesEde3, 24, Mode::Ofb),
    spec("DES-EDE3-CFB8", &[], Family::DesEde3, 24, Mode::Cfb8),
    spec("DES-EDE3-CFB1", &[], Family::DesEde3, 24, Mode::Cfb1),
    spec("DES-EDE-CBC", &[], Family::DesEde, 16, Mode::Cbc),
    spec("DES-EDE-CFB", &[], Family::DesEde, 16, Mode::Cfb),
    spec("DES-EDE-OFB", &[], Family::DesEde, 16, Mode::Ofb),
    spec("ChaCha20", &[], Family::ChaCha20, 32, Mode::Stream),
];

/// The longest key a cipher here takes.
const MAX_KEY: usize = 32;

/// The salt `EVP_BytesToKey` takes from the IV, as OpenSSL's PEM writer
/// and reader pass it.
const SALT_LEN: usize = 8;

/// A cipher of the traditional PEM encryption ([`PrivateKey::
/// to_encrypted_traditional_pem`](crate::PrivateKey::to_encrypted_traditional_pem)).
///
/// ```
/// use oxi_ssl_pkcs::PemCipher;
///
/// let cipher = PemCipher::from_name("aes128").expect("known");
/// assert_eq!(cipher.name(), "AES-128-CBC");
/// assert_eq!((cipher.key_len(), cipher.iv_len()), (16, 16));
/// assert_eq!(PemCipher::from_name("des-ede3-cfb").map(PemCipher::iv_len), Some(8));
/// assert_eq!(PemCipher::from_name("aes-128-gcm"), None);
/// ```
///
/// The cipher is held by value, its family, key length, and mode, so the
/// code that runs it decides on values passed to it, never on memory read
/// after a secret was written.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PemCipher {
    family: Family,
    key_len: usize,
    mode: Mode,
}

impl PemCipher {
    /// Every cipher, in the table's order.
    pub fn all() -> impl Iterator<Item = Self> + Clone {
        TABLE.iter().map(Self::of)
    }

    fn of(spec: &Spec) -> Self {
        Self {
            family: spec.family,
            key_len: spec.key_len,
            mode: spec.mode,
        }
    }

    fn spec(self) -> Option<&'static Spec> {
        TABLE.iter().find(|spec| Self::of(spec) == self)
    }

    /// The cipher a `DEK-Info` header or a cipher option names, by its
    /// name or a short name (`aes128`, `des3`), in any letter case.
    pub fn from_name(name: &str) -> Option<Self> {
        TABLE
            .iter()
            .find(|spec| {
                spec.name.eq_ignore_ascii_case(name)
                    || spec
                        .aliases
                        .iter()
                        .any(|alias| alias.eq_ignore_ascii_case(name))
            })
            .map(Self::of)
    }

    /// The name the `DEK-Info` header gives it, as OpenSSL writes it:
    /// `AES-128-CBC`, `DES-EDE3-CBC`, `ChaCha20`.
    pub fn name(self) -> &'static str {
        self.spec().map_or("", |spec| spec.name)
    }

    /// The key length in bytes.
    pub fn key_len(self) -> usize {
        self.key_len
    }

    /// The IV length in bytes: the block for a block cipher, 8 for Triple
    /// DES and 16 for the rest, and 16 for ChaCha20.
    pub fn iv_len(self) -> usize {
        match self.family {
            Family::DesEde3 | Family::DesEde => 8,
            _ => 16,
        }
    }

    /// Whether the ciphertext is padded to whole blocks: CBC only.
    pub fn is_padded(self) -> bool {
        self.mode == Mode::Cbc
    }

    /// Whether a block under this cipher is read. OpenSSL writes CBC-CTS
    /// under a name its reader does not look up, so it reads none such, and
    /// neither does oxi-ssl.
    pub fn is_readable(self) -> bool {
        self.mode != Mode::CbcCts
    }
}

impl fmt::Debug for PemCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl fmt::Display for PemCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What a block's `Proc-Type` and `DEK-Info` headers say: the cipher and
/// its IV.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DekInfo {
    pub(crate) cipher: PemCipher,
    pub(crate) iv: Vec<u8>,
}

impl DekInfo {
    /// The headers as OpenSSL reads them: the first must be `Proc-Type:`
    /// with `4,ENCRYPTED`, the second `DEK-Info:` with a cipher name, a
    /// comma, and the IV in hex, upper or lower case, of which the first
    /// two digits per IV byte are read. Spaces and tabs may follow each
    /// colon and the cipher name, and further headers are ignored.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameters`] when the headers are not those two or
    /// the IV is not hex enough, and [`Error::UnsupportedEncryption`] for a
    /// cipher this module does not run or, as CBC-CTS, does not read.
    pub(crate) fn parse(headers: &[String]) -> Result<Self, Error> {
        let field = |line: Option<&String>, name: &str| -> Result<String, Error> {
            let line = line.ok_or(Error::InvalidParameters)?;
            let value = line
                .strip_prefix(name)
                .and_then(|rest| rest.strip_prefix(':'))
                .ok_or(Error::InvalidParameters)?;
            Ok(String::from(value.trim_start_matches([' ', '\t'])))
        };
        let proc_type = field(headers.first(), "Proc-Type")?;
        if proc_type.trim_end() != "4,ENCRYPTED" {
            return Err(Error::InvalidParameters);
        }
        let dek = field(headers.get(1), "DEK-Info")?;
        let (name, hex) = dek.split_once(',').ok_or(Error::InvalidParameters)?;
        let cipher = PemCipher::from_name(name.trim_end_matches([' ', '\t']))
            .filter(|cipher| cipher.is_readable())
            .ok_or(Error::UnsupportedEncryption)?;
        let digits = hex
            .as_bytes()
            .get(..2 * cipher.iv_len())
            .ok_or(Error::InvalidParameters)?;
        let iv = digits
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[high, low]| Some(hex_digit(*high)? << 4 | hex_digit(*low)?))
            .collect::<Option<Vec<u8>>>()
            .ok_or(Error::InvalidParameters)?;
        Ok(Self { cipher, iv })
    }

    /// The two header lines OpenSSL writes, each with its line feed: the IV
    /// in upper-case hex.
    pub(crate) fn headers(&self) -> String {
        let mut text = String::from("Proc-Type: 4,ENCRYPTED\nDEK-Info: ");
        text.push_str(self.cipher.name());
        text.push(',');
        for byte in &self.iv {
            for nibble in [byte >> 4, byte & 0x0f] {
                text.push(char::from(b"0123456789ABCDEF"[usize::from(nibble)]));
            }
        }
        text.push('\n');
        text
    }

    /// Refuses, before anything is derived, a ciphertext the cipher cannot
    /// have written: empty, in CBC not whole blocks, and in CBC-CTS shorter
    /// than a block. A wrong passphrase cannot give any of them.
    pub(crate) fn check(&self, ciphertext: &[u8]) -> Result<(), Error> {
        let block = self.cipher.iv_len();
        let whole = match self.cipher.mode {
            Mode::Cbc => ciphertext.len().is_multiple_of(block),
            Mode::CbcCts => ciphertext.len() >= block,
            _ => true,
        };
        if ciphertext.is_empty() || !whole {
            return Err(Error::DecryptionFailed);
        }
        Ok(())
    }
}

fn hex_digit(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

/// Decrypts `ciphertext`, which [`DekInfo::check`] passed, with
/// `passphrase`: the key from `EVP_BytesToKey`, the cipher over a wiped
/// copy of the ciphertext, and for CBC the padding checked in constant
/// time. Returns the plaintext whole with what its padding says, which
/// stays secret: the caller reads the plaintext as far as its own encoding
/// goes and only then asks [`Padding::ends_at`] whether the padding checks
/// and ends it there. A mode with no padding says the plaintext ends where
/// the ciphertext does. Nothing here fails, so nothing a secret decides
/// comes back as an error.
pub(crate) fn open(
    cipher: PemCipher,
    iv: &[u8],
    ciphertext: &[u8],
    passphrase: &[u8],
) -> (Zeroizing<Vec<u8>>, Padding) {
    if cipher.is_padded() {
        open_cbc(cipher, iv, ciphertext, passphrase)
    } else {
        open_stream(cipher, iv, ciphertext, passphrase)
    }
}

/// [`open`] in CBC, where the padding is: not generic and kept out of
/// line, so that `scripts/ct-scans/pkcs8.scan` starts at it.
#[inline(never)]
fn open_cbc(
    cipher: PemCipher,
    iv: &[u8],
    ciphertext: &[u8],
    passphrase: &[u8],
) -> (Zeroizing<Vec<u8>>, Padding) {
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    cbc(cipher, iv, passphrase, &mut plaintext, Direction::Decrypt);
    let padding = Padding::of(&plaintext, cipher.iv_len());
    (plaintext, padding)
}

/// [`open`] in the modes with no padding: not generic and kept out of
/// line, so that `scripts/ct-scans/pkcs8.scan` starts at it. oxi-ssl-symm's
/// modes take their positions and IVs by value, so the scan holds them
/// public.
#[inline(never)]
fn open_stream(
    cipher: PemCipher,
    iv: &[u8],
    ciphertext: &[u8],
    passphrase: &[u8],
) -> (Zeroizing<Vec<u8>>, Padding) {
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    stream(cipher, iv, passphrase, &mut plaintext, Direction::Decrypt);
    let len = plaintext.len();
    (plaintext, Padding::whole(len))
}

/// Encrypts `plaintext` with `passphrase` under `dek`: for CBC the PKCS #7
/// padding first, then the cipher in place in the buffer the ciphertext is
/// returned in, whose capacity is set once, so the plaintext copied into
/// it is encrypted where it lies and leaves no copy behind.
pub(crate) fn seal(dek: &DekInfo, plaintext: &[u8], passphrase: &[u8]) -> Vec<u8> {
    let pad = if dek.cipher.is_padded() {
        let block = dek.cipher.iv_len();
        block - plaintext.len() % block
    } else {
        0
    };
    let mut ciphertext = Vec::with_capacity(plaintext.len() + pad);
    ciphertext.extend_from_slice(plaintext);
    ciphertext.resize(plaintext.len() + pad, pad as u8);
    if dek.cipher.is_padded() {
        seal_cbc(dek.cipher, &dek.iv, passphrase, &mut ciphertext);
    } else {
        seal_stream(dek.cipher, &dek.iv, passphrase, &mut ciphertext);
    }
    ciphertext
}

/// The CBC encryption of [`seal`], on the padded plaintext in `buffer`. Not
/// generic and kept out of line, so that the constant-time scan starts at
/// it.
#[inline(never)]
fn seal_cbc(cipher: PemCipher, iv: &[u8], passphrase: &[u8], buffer: &mut [u8]) {
    cbc(cipher, iv, passphrase, buffer, Direction::Encrypt);
}

/// The encryption of [`seal`] in the modes with no padding, as
/// [`open_stream`] decrypts. Not generic and kept out of line, so that the
/// constant-time scan starts at it.
#[inline(never)]
fn seal_stream(cipher: PemCipher, iv: &[u8], passphrase: &[u8], buffer: &mut [u8]) {
    stream(cipher, iv, passphrase, buffer, Direction::Encrypt);
}

/// Which way the cipher runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    Encrypt,
    Decrypt,
}

/// CBC under `cipher` keyed from `passphrase` and `iv`, over `buffer`'s
/// whole blocks in place, as PBES2 runs it: the cipher chosen by its key
/// length before the key is derived, keyed with an array of that length,
/// and oxi-ssl-symm's CBC core. An IV or a buffer that does not fit,
/// which [`DekInfo`]'s parsing and [`DekInfo::check`] rule out, leaves the
/// buffer as it is.
fn cbc(cipher: PemCipher, iv: &[u8], passphrase: &[u8], buffer: &mut [u8], direction: Direction) {
    let Some(salt) = iv.get(..SALT_LEN) else {
        return;
    };
    match (cipher.family, cipher.key_len) {
        (Family::Aes, 16) => {
            cbc16::<16, Aes128>(Aes128::new, iv, salt, passphrase, buffer, direction)
        }
        (Family::Aes, 24) => {
            cbc16::<24, Aes192>(Aes192::new, iv, salt, passphrase, buffer, direction)
        }
        (Family::Aes, 32) => {
            cbc16::<32, Aes256>(Aes256::new, iv, salt, passphrase, buffer, direction)
        }
        (Family::Aria, 16) => {
            cbc16::<16, Aria128>(Aria128::new, iv, salt, passphrase, buffer, direction)
        }
        (Family::Aria, 24) => {
            cbc16::<24, Aria192>(Aria192::new, iv, salt, passphrase, buffer, direction)
        }
        (Family::Aria, 32) => {
            cbc16::<32, Aria256>(Aria256::new, iv, salt, passphrase, buffer, direction)
        }
        (Family::Camellia, 16) => {
            cbc16::<16, Camellia128>(Camellia128::new, iv, salt, passphrase, buffer, direction);
        }
        (Family::Camellia, 24) => {
            cbc16::<24, Camellia192>(Camellia192::new, iv, salt, passphrase, buffer, direction);
        }
        (Family::Camellia, 32) => {
            cbc16::<32, Camellia256>(Camellia256::new, iv, salt, passphrase, buffer, direction);
        }
        (Family::DesEde3, _) => {
            cbc8::<24, DesEde3>(DesEde3::new, iv, salt, passphrase, buffer, direction)
        }
        (Family::DesEde, _) => {
            cbc8::<16, DesEde>(DesEde::new, iv, salt, passphrase, buffer, direction)
        }
        _ => {}
    }
}

/// CBC over a 16-byte block cipher made from a `K`-byte key by `new`.
fn cbc16<const K: usize, C: BlockCipher>(
    new: fn(&[u8; K]) -> C,
    iv: &[u8],
    salt: &[u8],
    passphrase: &[u8],
    buffer: &mut [u8],
    direction: Direction,
) {
    let (Ok(iv), (blocks, [])) = (<&[u8; 16]>::try_from(iv), buffer.as_chunks_mut::<16>()) else {
        return;
    };
    let key = derive(passphrase, salt);
    let Ok(key) = <&[u8; K]>::try_from(&key[..K]) else {
        return;
    };
    cbc_blocks(&new(key), iv, blocks, direction);
}

/// CBC over an 8-byte block cipher made from a `K`-byte key by `new`.
fn cbc8<const K: usize, C: BlockCipher<8>>(
    new: fn(&[u8; K]) -> C,
    iv: &[u8],
    salt: &[u8],
    passphrase: &[u8],
    buffer: &mut [u8],
    direction: Direction,
) {
    let (Ok(iv), (blocks, [])) = (<&[u8; 8]>::try_from(iv), buffer.as_chunks_mut::<8>()) else {
        return;
    };
    let key = derive(passphrase, salt);
    let Ok(key) = <&[u8; K]>::try_from(&key[..K]) else {
        return;
    };
    cbc_blocks(&new(key), iv, blocks, direction);
}

/// oxi-ssl-symm's CBC core over `blocks` from `iv`.
fn cbc_blocks<const N: usize, C: BlockCipher<N>>(
    cipher: &C,
    iv: &[u8; N],
    blocks: &mut [[u8; N]],
    direction: Direction,
) {
    let mut chain = Zeroizing::new(*iv);
    if direction == Direction::Encrypt {
        cbc_encrypt_in_place(cipher, &mut chain, blocks);
    } else {
        cbc_decrypt_in_place(cipher, &mut chain, blocks);
    }
}

/// `cipher` in a mode with no padding keyed from `passphrase` and `iv`
/// over `buffer` in place, once the cipher is chosen and the IV taken. The
/// derived key lives in a wiped buffer and is copied only into the
/// cipher's key schedule; an IV that does not fit the cipher, which
/// [`DekInfo`]'s parsing rules out, leaves the buffer as it is.
fn stream(
    cipher: PemCipher,
    iv: &[u8],
    passphrase: &[u8],
    buffer: &mut [u8],
    direction: Direction,
) {
    let PemCipher {
        family,
        key_len,
        mode,
    } = cipher;
    let (Some(salt), Some(key_len)) = (iv.get(..SALT_LEN), (key_len <= MAX_KEY).then_some(key_len))
    else {
        return;
    };
    match family {
        Family::Aes | Family::Aria | Family::Camellia => {
            let Ok(iv) = <&[u8; 16]>::try_from(iv) else {
                return;
            };
            let key = derive(passphrase, salt);
            let key = &key[..key_len];
            match family {
                Family::Aes => {
                    if let Ok(block) = Aes::new(key) {
                        run16(block, mode, iv, buffer, direction);
                    }
                }
                Family::Aria => {
                    if let Ok(block) = Aria::new(key) {
                        run16(block, mode, iv, buffer, direction);
                    }
                }
                _ => {
                    if let Ok(block) = Camellia::new(key) {
                        run16(block, mode, iv, buffer, direction);
                    }
                }
            }
        }
        Family::DesEde3 | Family::DesEde => {
            let Ok(iv) = <&[u8; 8]>::try_from(iv) else {
                return;
            };
            let key = derive(passphrase, salt);
            if family == Family::DesEde3 {
                if let Ok(key) = <&[u8; 24]>::try_from(&key[..24]) {
                    run_n(DesEde3::new(key), mode, iv, buffer, direction);
                }
            } else if let Ok(key) = <&[u8; 16]>::try_from(&key[..16]) {
                run_n(DesEde::new(key), mode, iv, buffer, direction);
            }
        }
        Family::ChaCha20 => {
            let Some((counter, nonce)) = iv.split_first_chunk::<4>() else {
                return;
            };
            let (Ok(nonce), counter) = (<&[u8; 12]>::try_from(nonce), u32::from_le_bytes(*counter))
            else {
                return;
            };
            let key = derive(passphrase, salt);
            // A key holds far less than ChaCha20's 256 GiB of keystream, so
            // the stream cannot run out.
            let _ = chacha20_xor(&key, nonce, counter, buffer);
        }
    }
}

/// `EVP_BytesToKey` over MD5 with one round: the most key any cipher here
/// takes, from `passphrase` and `salt`, in a wiped buffer.
fn derive(passphrase: &[u8], salt: &[u8]) -> Zeroizing<[u8; MAX_KEY]> {
    let mut key = Zeroizing::new([0u8; MAX_KEY]);
    // MD5 has a fixed output and one round is not zero, so the derivation
    // cannot fail.
    let _ = bytes_to_key::derive::<Md5>(passphrase, salt, 1, &mut *key);
    key
}

/// A 16-byte block cipher in `mode` over `buffer`, from `iv`.
fn run16<C: BlockCipher>(
    cipher: C,
    mode: Mode,
    iv: &[u8; 16],
    buffer: &mut [u8],
    direction: Direction,
) {
    match mode {
        Mode::Ctr => Ctr::new(cipher, iv).apply_keystream(buffer),
        // A buffer shorter than a block, which `DekInfo::check` and the
        // DER's length rule out, is left as it is.
        // The cipher is lent, so it is dropped here and not under the stack
        // wipe, whose closure lets its address escape: the constant-time scan
        // would then count the enum's tag, which the drop matches on, as
        // secret.
        Mode::CbcCts if direction == Direction::Encrypt => {
            let _ = cbc_cts_encrypt(&cipher, iv, buffer, CtsMode::Cs1);
        }
        Mode::CbcCts => {
            let _ = cbc_cts_decrypt(&cipher, iv, buffer, CtsMode::Cs1);
        }
        _ => run_n(cipher, mode, iv, buffer, direction),
    }
}

/// The modes every block width runs with no padding: OFB and the three
/// CFBs.
fn run_n<const N: usize, C: BlockCipher<N>>(
    cipher: C,
    mode: Mode,
    iv: &[u8; N],
    buffer: &mut [u8],
    direction: Direction,
) {
    let encrypt = direction == Direction::Encrypt;
    match mode {
        Mode::Ofb => Ofb::new(cipher, iv).apply_keystream(buffer),
        Mode::Cfb if encrypt => Cfb::new(cipher, iv).encrypt(buffer),
        Mode::Cfb => Cfb::new(cipher, iv).decrypt(buffer),
        Mode::Cfb8 if encrypt => Cfb8::new(cipher, iv).encrypt(buffer),
        Mode::Cfb8 => Cfb8::new(cipher, iv).decrypt(buffer),
        Mode::Cfb1 if encrypt => Cfb1::new(cipher, iv).encrypt(buffer),
        Mode::Cfb1 => Cfb1::new(cipher, iv).decrypt(buffer),
        Mode::Cbc | Mode::Ctr | Mode::CbcCts | Mode::Stream => {}
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::{String, ToString};
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{DekInfo, PemCipher, open, seal};
    use crate::Error;

    fn headers(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|line| (*line).to_string()).collect()
    }

    /// The PEM text of an EC key under AES-128-CBC with `ciphertext`.
    fn pem_of(ciphertext: &[u8]) -> alloc::string::String {
        let dek = DekInfo {
            cipher: PemCipher::from_name("aes-128-cbc").expect("known"),
            iv: vec![2; 16],
        };
        let block = oxi_ssl_pem::encode("EC PRIVATE KEY", ciphertext);
        let (begin, body) = block.split_at(block.find('\n').map_or(0, |end| end + 1));
        [begin, &dek.headers(), "\n", body].concat()
    }

    /// A P-256 key in SEC 1 sealed under "pass" with AES-128-CBC, and its
    /// ciphertext changed each way a padding oracle attack changes it: the
    /// padding broken, the padding ending one byte early, the padding
    /// ending one byte late, and the padding intact with a byte of the key
    /// changed a block back. Only the last decrypts to padding that checks
    /// and ends where the key's DER does.
    fn tampered_keys() -> (
        alloc::string::String,
        Vec<(&'static str, alloc::string::String)>,
    ) {
        let key = oxi_ssl_pkey::ec::PrivateKey::from_bytes(oxi_ssl_pkey::ec::Curve::P256, &[7; 32])
            .expect("scalar");
        let plaintext = crate::PrivateKey::from(key).to_sec1_der().expect("SEC 1");
        let len = plaintext.len();
        let pad = 16 - len % 16;
        assert!((2..16).contains(&pad), "padding of {pad}");
        let dek = DekInfo {
            cipher: PemCipher::from_name("aes-128-cbc").expect("known"),
            iv: vec![2; 16],
        };
        let sealed = seal(&dek, &plaintext, b"pass");
        // XOR on this block lands on the last block of the plaintext.
        let previous = sealed.len() - 32;
        let changed = |change: &dyn Fn(&mut [u8])| {
            let mut ciphertext = sealed.clone();
            change(&mut ciphertext);
            pem_of(&ciphertext)
        };
        let pad = pad as u8;
        let tampers = vec![
            ("bad padding", changed(&|c| c[previous + 15] ^= 0x80)),
            ("padding of 1", changed(&|c| c[previous + 15] ^= pad ^ 1)),
            (
                "padding one longer",
                changed(&|c| {
                    for byte in &mut c[previous + 16 - usize::from(pad)..previous + 16] {
                        *byte ^= pad ^ (pad + 1);
                    }
                    c[previous + 15 - usize::from(pad)] ^= plaintext[len - 1] ^ (pad + 1);
                }),
            ),
            ("a key byte", changed(&|c| c[previous - 16] ^= 1)),
        ];
        (pem_of(&sealed), tampers)
    }

    /// Padding that does not check, and padding that checks but ends past
    /// where the key's DER does, are refused, the key's own bytes intact:
    /// the files `keys/P-256.trad.badpad.pem` and `.pad1.pem` of the corpus.
    #[test]
    fn padding_that_does_not_end_the_key_is_refused() {
        let key = oxi_ssl_pkey::ec::PrivateKey::from_bytes(oxi_ssl_pkey::ec::Curve::P256, &[7; 32])
            .expect("scalar");
        let der = crate::PrivateKey::from(key).to_sec1_der().expect("SEC 1");
        let cipher = PemCipher::from_name("aes-128-cbc").expect("known");
        let sealed = |plaintext: Vec<u8>| {
            let mut buffer = plaintext;
            super::cbc(
                cipher,
                &[2; 16],
                b"pass",
                &mut buffer,
                super::Direction::Encrypt,
            );
            pem_of(&buffer)
        };
        let fill = 16 - der.len() % 16;
        assert!(fill >= 2, "{fill}");
        let read = |pem: alloc::string::String| {
            crate::PrivateKey::from_encrypted_traditional_pem(pem.as_bytes(), b"pass").err()
        };
        let padded = [der.to_vec(), vec![fill as u8; fill]].concat();
        let unpadded = [der.to_vec(), vec![0x11; fill]].concat();
        let early = [der.to_vec(), vec![0; fill - 1], vec![1]].concat();
        assert_eq!(read(sealed(padded)), None);
        assert_eq!(read(sealed(unpadded)), Some(Error::DecryptionFailed));
        assert_eq!(read(sealed(early)), Some(Error::DecryptionFailed));
    }

    /// Each change gives the error a wrong passphrase gives, whatever the
    /// padding says.
    #[test]
    fn a_tampered_key_fails_as_a_wrong_passphrase_does() {
        let (pem, tampers) = tampered_keys();
        let read = |pem: &str, pass: &[u8]| {
            crate::PrivateKey::from_encrypted_traditional_pem(pem.as_bytes(), pass).err()
        };
        assert_eq!(read(&pem, b"pass"), None);
        assert_eq!(read(&pem, b"wrong"), Some(Error::DecryptionFailed));
        for (what, pem) in &tampers {
            assert_eq!(read(pem, b"pass"), Some(Error::DecryptionFailed), "{what}");
        }
    }

    /// And each takes as long: the key inside is read whether or not the
    /// padding checks. The fastest of 21 interleaved runs of the broken
    /// padding and of the changed key byte, which noise on a busy machine
    /// only slows, may differ by a factor of 1.5; reading the key only when
    /// the padding checked makes the first several times as fast.
    #[test]
    fn a_tampered_key_takes_as_long_whatever_its_padding_says() {
        let (_, tampers) = tampered_keys();
        let blocks: Vec<oxi_ssl_pem::Pem> = [&tampers[0].1, &tampers[3].1]
            .iter()
            .map(|pem| {
                oxi_ssl_pem::decode_all_with_headers(pem.as_bytes())
                    .expect("PEM")
                    .remove(0)
            })
            .collect();
        let fastest = |block: &oxi_ssl_pem::Pem, best: &mut std::time::Duration| {
            let start = std::time::Instant::now();
            let read = crate::PrivateKey::from_encrypted_traditional_block(block, b"pass");
            *best = (*best).min(start.elapsed());
            assert!(read.is_err());
        };
        let (mut padding, mut key) = (std::time::Duration::MAX, std::time::Duration::MAX);
        for _ in 0..21 {
            fastest(&blocks[0], &mut padding);
            fastest(&blocks[1], &mut key);
        }
        let ratio = padding.max(key).as_secs_f64() / padding.min(key).as_secs_f64();
        assert!(ratio < 1.5, "bad padding {padding:?}, key byte {key:?}");
    }

    #[test]
    fn cbc_cts_is_written_and_not_read() {
        let refused = DekInfo::parse(&headers(&[
            "Proc-Type: 4,ENCRYPTED",
            "DEK-Info: AES-128-CBC-CTS,101112131415161718191A1B1C1D1E1F",
        ]));
        assert_eq!(refused.err(), Some(Error::UnsupportedEncryption));
    }

    #[test]
    fn every_cipher_opens_what_it_seals() {
        let plaintext: Vec<u8> = (0..121).collect();
        for cipher in PemCipher::all() {
            let dek = DekInfo {
                cipher,
                iv: (16..16 + cipher.iv_len() as u8).collect(),
            };
            let sealed = seal(&dek, &plaintext, b"secret");
            assert_ne!(&sealed[..plaintext.len()], plaintext.as_slice(), "{cipher}");
            assert_eq!(dek.check(&sealed), Ok(()), "{cipher}");
            let (opened, padding) = open(dek.cipher, &dek.iv, &sealed, b"secret");
            assert!(bool::from(padding.ends_at(plaintext.len())), "{cipher}");
            assert_eq!(&opened[..plaintext.len()], plaintext.as_slice(), "{cipher}");
        }
    }

    #[test]
    fn headers_parse_as_openssl_reads_them() {
        let iv = "101112131415161718191A1B1C1D1E1F";
        let parsed = DekInfo::parse(&headers(&[
            "Proc-Type:  4,ENCRYPTED",
            &["DEK-Info: aes128,", &iv.to_lowercase(), "AB"].concat(),
            "Comment: ignored",
        ]))
        .expect("parses");
        assert_eq!(parsed.cipher.name(), "AES-128-CBC");
        assert_eq!(parsed.iv, (16..32).collect::<Vec<u8>>());
        assert_eq!(
            parsed.headers(),
            ["Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,", iv, "\n"].concat()
        );
        let refused = |lines: &[&str]| DekInfo::parse(&headers(lines)).err();
        let dek = ["DEK-Info: AES-128-CBC,", iv].concat();
        assert_eq!(
            refused(&[&dek, "Proc-Type: 4,ENCRYPTED"]),
            Some(Error::InvalidParameters)
        );
        assert_eq!(
            refused(&["Proc-Type: 4,MIC-ONLY", &dek]),
            Some(Error::InvalidParameters)
        );
        assert_eq!(
            refused(&["Proc-Type: 4,ENCRYPTED", "DEK-Info: BOGUS-CBC,00"]),
            Some(Error::UnsupportedEncryption)
        );
        assert_eq!(
            refused(&["Proc-Type: 4,ENCRYPTED", &dek[..dek.len() - 2]]),
            Some(Error::InvalidParameters)
        );
        assert_eq!(
            refused(&["Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC, 1011"]),
            Some(Error::InvalidParameters)
        );
        assert_eq!(
            refused(&["Proc-Type: 4,ENCRYPTED"]),
            Some(Error::InvalidParameters)
        );
    }

    #[test]
    fn a_cbc_ciphertext_of_part_of_a_block_is_refused_before_decryption() {
        let dek = DekInfo {
            cipher: PemCipher::from_name("des3").expect("known"),
            iv: vec![0; 8],
        };
        assert_eq!(dek.check(&[0; 15]), Err(Error::DecryptionFailed));
        assert_eq!(dek.check(&[]), Err(Error::DecryptionFailed));
        assert_eq!(dek.check(&[0; 16]), Ok(()));
        let stream = DekInfo {
            cipher: PemCipher::from_name("chacha20").expect("known"),
            iv: vec![0; 16],
        };
        assert_eq!(stream.check(&[0; 15]), Ok(()));
    }
}
