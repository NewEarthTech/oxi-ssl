//! The ciphers `enc` runs, the names the oracle takes for them, and the
//! engines that run them.
//!
//! AES, Camellia, and ARIA run in CBC, ECB, CTR, CFB, CFB8, CFB1, and OFB,
//! Triple DES with three keys in all but CTR and with two in CBC, ECB, CFB,
//! and OFB, ChaCha20 on its own, and the `NULL` cipher, which takes no key
//! and no IV and passes the data through as it is, as the oracle runs each
//! (the modes are `oxi_ssl::symm`'s). These engines take input in pieces of any length and
//! append output as the oracle writes it: a block cipher in CBC or ECB every
//! whole block as soon as it is known, holding back the last whole block of
//! a padded decryption until [`Engine::finish`] checks its padding, and the
//! other modes every byte at once.
//!
//! AES and Camellia with ciphertext stealing (CS1), AES's key wraps with and
//! without padding and with the inverse cipher, and Triple DES's key wrap
//! take whole messages instead. The oracle hands its cipher each read cut
//! into pieces of at most [`PIECE`] bytes, and these ciphers take a piece
//! as a message: ciphertext stealing and AES's wraps take the first piece
//! and refuse the next, and Triple DES's wrap wraps each piece alone under
//! an IV of its own. A refused piece fails the command after what the
//! pieces before it gave.
//!
//! Nothing an engine holds outlives it unwiped: the key schedules, chaining
//! blocks, shift registers, and keystreams live in the library's zeroizing
//! homes, and the ECB pending block and the copy of the ChaCha20 key the
//! stream keeps for its next nonce in zeroizing boxes here.

use oxi_ssl::hash::{Digest, Sha1};
use oxi_ssl::rand::{Rng, SystemRng};
use oxi_ssl::symm::{
    Aes, AesKw, AesKwp, Aria, BlockCipher, Camellia, CbcDecryptor, CbcEncryptor, Cfb, Cfb1, Cfb8,
    ChaCha20, Ctr, CtsMode, DesEde, DesEde3, DesEde3Wrap, KW_DEFAULT_IV, KWP_DEFAULT_IV, Ofb,
    Padding, cbc_cts_decrypt, cbc_cts_encrypt,
};
use zeroize::{Zeroize, Zeroizing};

/// The cipher a row runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// AES, 16-byte blocks.
    Aes,
    /// Camellia (RFC 3713), 16-byte blocks.
    Camellia,
    /// ARIA (RFC 5794), 16-byte blocks.
    Aria,
    /// Triple DES with three keys, 8-byte blocks.
    DesEde3,
    /// Triple DES with two keys, 8-byte blocks.
    DesEde,
    /// ChaCha20 with a 16-byte IV: a 4-byte little-endian block counter,
    /// then the 12-byte nonce.
    ChaCha20,
    /// The `NULL` cipher: no key, no IV, and the data as it is.
    Null,
}

/// How a block cipher runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// CBC, padded unless `-nopad`.
    Cbc,
    /// ECB, padded unless `-nopad`; it takes no IV.
    Ecb,
    /// CTR over the whole 16-byte IV.
    Ctr,
    /// CFB with segments of a whole block.
    Cfb,
    /// CFB with 8-bit segments.
    Cfb8,
    /// CFB with 1-bit segments.
    Cfb1,
    /// OFB.
    Ofb,
    /// A stream cipher's own: ChaCha20, and `NULL`'s, which leaves the data
    /// as it is.
    Stream,
    /// CBC with ciphertext stealing, CS1 (the addendum to SP 800-38A): each
    /// piece is a message of its own, and only one piece is taken.
    Cts,
    /// Key wrap: AES's of RFC 3394 under its integrity check value, or
    /// Triple DES's of RFC 3217 under a random IV. Each piece is a key of
    /// its own; AES takes only one.
    Wrap,
    /// AES key wrap with padding (RFC 5649), one piece only.
    WrapPad,
    /// AES key wrap with the inverse cipher as its forward function.
    WrapInv,
    /// AES key wrap with padding and the inverse cipher.
    WrapPadInv,
}

impl Mode {
    /// Whether `enc` takes the data however it comes: every mode but the key
    /// wraps, which the oracle refuses on stdin, and on a read that fills
    /// its buffer, with `Unstreamable cipher mode`.
    pub const fn streams(self) -> bool {
        !matches!(
            self,
            Self::Wrap | Self::WrapPad | Self::WrapInv | Self::WrapPadInv
        )
    }

    /// Whether each piece of the data is a message of its own rather than
    /// part of one stream: ciphertext stealing and the key wraps.
    const fn pieces(self) -> bool {
        matches!(
            self,
            Self::Cts | Self::Wrap | Self::WrapPad | Self::WrapInv | Self::WrapPadInv
        )
    }
}

/// A cipher `enc` runs.
#[derive(Debug, PartialEq, Eq)]
pub struct Cipher {
    /// The name the oracle prints, in its prompt: `AES-128-CBC`.
    pub name: &'static str,
    /// The names, aliases, and object identifier the oracle takes for it,
    /// in any case.
    pub names: &'static [&'static str],
    /// The key length in bytes.
    pub key_len: usize,
    /// The IV length in bytes; 0 for ECB.
    pub iv_len: usize,
    /// The cipher it runs.
    pub family: Family,
    /// How it runs.
    pub mode: Mode,
}

/// The names `enc -list` prints for the ciphers oxi-ssl runs, in the
/// oracle's order.
pub const LISTED: &[&str] = &[
    "aes-128-cbc",
    "aes-128-cfb",
    "aes-128-cfb1",
    "aes-128-cfb8",
    "aes-128-ctr",
    "aes-128-ecb",
    "aes-128-ofb",
    "aes-192-cbc",
    "aes-192-cfb",
    "aes-192-cfb1",
    "aes-192-cfb8",
    "aes-192-ctr",
    "aes-192-ecb",
    "aes-192-ofb",
    "aes-256-cbc",
    "aes-256-cfb",
    "aes-256-cfb1",
    "aes-256-cfb8",
    "aes-256-ctr",
    "aes-256-ecb",
    "aes-256-ofb",
    "aes128",
    "aes128-wrap",
    "aes128-wrap-pad",
    "aes192",
    "aes192-wrap",
    "aes192-wrap-pad",
    "aes256",
    "aes256-wrap",
    "aes256-wrap-pad",
    "aria-128-cbc",
    "aria-128-cfb",
    "aria-128-cfb1",
    "aria-128-cfb8",
    "aria-128-ctr",
    "aria-128-ecb",
    "aria-128-ofb",
    "aria-192-cbc",
    "aria-192-cfb",
    "aria-192-cfb1",
    "aria-192-cfb8",
    "aria-192-ctr",
    "aria-192-ecb",
    "aria-192-ofb",
    "aria-256-cbc",
    "aria-256-cfb",
    "aria-256-cfb1",
    "aria-256-cfb8",
    "aria-256-ctr",
    "aria-256-ecb",
    "aria-256-ofb",
    "aria128",
    "aria192",
    "aria256",
    "camellia-128-cbc",
    "camellia-128-cfb",
    "camellia-128-cfb1",
    "camellia-128-cfb8",
    "camellia-128-ctr",
    "camellia-128-ecb",
    "camellia-128-ofb",
    "camellia-192-cbc",
    "camellia-192-cfb",
    "camellia-192-cfb1",
    "camellia-192-cfb8",
    "camellia-192-ctr",
    "camellia-192-ecb",
    "camellia-192-ofb",
    "camellia-256-cbc",
    "camellia-256-cfb",
    "camellia-256-cfb1",
    "camellia-256-cfb8",
    "camellia-256-ctr",
    "camellia-256-ecb",
    "camellia-256-ofb",
    "camellia128",
    "camellia192",
    "camellia256",
    "chacha20",
    "des-ede",
    "des-ede-cbc",
    "des-ede-cfb",
    "des-ede-ecb",
    "des-ede-ofb",
    "des-ede3",
    "des-ede3-cbc",
    "des-ede3-cfb",
    "des-ede3-cfb1",
    "des-ede3-cfb8",
    "des-ede3-ecb",
    "des-ede3-ofb",
    "des3",
    "des3-wrap",
    "id-aes128-wrap",
    "id-aes128-wrap-pad",
    "id-aes192-wrap",
    "id-aes192-wrap-pad",
    "id-aes256-wrap",
    "id-aes256-wrap-pad",
    "id-smime-alg-CMS3DESwrap",
];

/// Every cipher `enc` runs.
pub const CIPHERS: &[Cipher] = &[
    block(
        "AES-128-CBC",
        &["AES-128-CBC", "AES128", "2.16.840.1.101.3.4.1.2"],
        Family::Aes,
        16,
        Mode::Cbc,
    ),
    block(
        "AES-192-CBC",
        &["AES-192-CBC", "AES192", "2.16.840.1.101.3.4.1.22"],
        Family::Aes,
        24,
        Mode::Cbc,
    ),
    block(
        "AES-256-CBC",
        &["AES-256-CBC", "AES256", "2.16.840.1.101.3.4.1.42"],
        Family::Aes,
        32,
        Mode::Cbc,
    ),
    block(
        "AES-128-ECB",
        &["AES-128-ECB", "2.16.840.1.101.3.4.1.1"],
        Family::Aes,
        16,
        Mode::Ecb,
    ),
    block(
        "AES-192-ECB",
        &["AES-192-ECB", "2.16.840.1.101.3.4.1.21"],
        Family::Aes,
        24,
        Mode::Ecb,
    ),
    block(
        "AES-256-ECB",
        &["AES-256-ECB", "2.16.840.1.101.3.4.1.41"],
        Family::Aes,
        32,
        Mode::Ecb,
    ),
    block("AES-128-CTR", &["AES-128-CTR"], Family::Aes, 16, Mode::Ctr),
    block("AES-192-CTR", &["AES-192-CTR"], Family::Aes, 24, Mode::Ctr),
    block("AES-256-CTR", &["AES-256-CTR"], Family::Aes, 32, Mode::Ctr),
    block(
        "AES-128-CFB",
        &["AES-128-CFB", "2.16.840.1.101.3.4.1.4"],
        Family::Aes,
        16,
        Mode::Cfb,
    ),
    block(
        "AES-192-CFB",
        &["AES-192-CFB", "2.16.840.1.101.3.4.1.24"],
        Family::Aes,
        24,
        Mode::Cfb,
    ),
    block(
        "AES-256-CFB",
        &["AES-256-CFB", "2.16.840.1.101.3.4.1.44"],
        Family::Aes,
        32,
        Mode::Cfb,
    ),
    block(
        "AES-128-CFB1",
        &["AES-128-CFB1"],
        Family::Aes,
        16,
        Mode::Cfb1,
    ),
    block(
        "AES-192-CFB1",
        &["AES-192-CFB1"],
        Family::Aes,
        24,
        Mode::Cfb1,
    ),
    block(
        "AES-256-CFB1",
        &["AES-256-CFB1"],
        Family::Aes,
        32,
        Mode::Cfb1,
    ),
    block(
        "AES-128-CFB8",
        &["AES-128-CFB8"],
        Family::Aes,
        16,
        Mode::Cfb8,
    ),
    block(
        "AES-192-CFB8",
        &["AES-192-CFB8"],
        Family::Aes,
        24,
        Mode::Cfb8,
    ),
    block(
        "AES-256-CFB8",
        &["AES-256-CFB8"],
        Family::Aes,
        32,
        Mode::Cfb8,
    ),
    block(
        "AES-128-OFB",
        &["AES-128-OFB", "2.16.840.1.101.3.4.1.3"],
        Family::Aes,
        16,
        Mode::Ofb,
    ),
    block(
        "AES-192-OFB",
        &["AES-192-OFB", "2.16.840.1.101.3.4.1.23"],
        Family::Aes,
        24,
        Mode::Ofb,
    ),
    block(
        "AES-256-OFB",
        &["AES-256-OFB", "2.16.840.1.101.3.4.1.43"],
        Family::Aes,
        32,
        Mode::Ofb,
    ),
    block(
        "AES-128-CBC-CTS",
        &["AES-128-CBC-CTS"],
        Family::Aes,
        16,
        Mode::Cts,
    ),
    block(
        "AES-192-CBC-CTS",
        &["AES-192-CBC-CTS"],
        Family::Aes,
        24,
        Mode::Cts,
    ),
    block(
        "AES-256-CBC-CTS",
        &["AES-256-CBC-CTS"],
        Family::Aes,
        32,
        Mode::Cts,
    ),
    block(
        "AES-128-WRAP",
        &[
            "AES-128-WRAP",
            "AES128-WRAP",
            "id-aes128-wrap",
            "2.16.840.1.101.3.4.1.5",
        ],
        Family::Aes,
        16,
        Mode::Wrap,
    ),
    block(
        "AES-192-WRAP",
        &[
            "AES-192-WRAP",
            "AES192-WRAP",
            "id-aes192-wrap",
            "2.16.840.1.101.3.4.1.25",
        ],
        Family::Aes,
        24,
        Mode::Wrap,
    ),
    block(
        "AES-256-WRAP",
        &[
            "AES-256-WRAP",
            "AES256-WRAP",
            "id-aes256-wrap",
            "2.16.840.1.101.3.4.1.45",
        ],
        Family::Aes,
        32,
        Mode::Wrap,
    ),
    block(
        "AES-128-WRAP-PAD",
        &[
            "AES-128-WRAP-PAD",
            "AES128-WRAP-PAD",
            "id-aes128-wrap-pad",
            "2.16.840.1.101.3.4.1.8",
        ],
        Family::Aes,
        16,
        Mode::WrapPad,
    ),
    block(
        "AES-192-WRAP-PAD",
        &[
            "AES-192-WRAP-PAD",
            "AES192-WRAP-PAD",
            "id-aes192-wrap-pad",
            "2.16.840.1.101.3.4.1.28",
        ],
        Family::Aes,
        24,
        Mode::WrapPad,
    ),
    block(
        "AES-256-WRAP-PAD",
        &[
            "AES-256-WRAP-PAD",
            "AES256-WRAP-PAD",
            "id-aes256-wrap-pad",
            "2.16.840.1.101.3.4.1.48",
        ],
        Family::Aes,
        32,
        Mode::WrapPad,
    ),
    block(
        "AES-128-WRAP-INV",
        &["AES-128-WRAP-INV", "AES128-WRAP-INV"],
        Family::Aes,
        16,
        Mode::WrapInv,
    ),
    block(
        "AES-192-WRAP-INV",
        &["AES-192-WRAP-INV", "AES192-WRAP-INV"],
        Family::Aes,
        24,
        Mode::WrapInv,
    ),
    block(
        "AES-256-WRAP-INV",
        &["AES-256-WRAP-INV", "AES256-WRAP-INV"],
        Family::Aes,
        32,
        Mode::WrapInv,
    ),
    block(
        "AES-128-WRAP-PAD-INV",
        &["AES-128-WRAP-PAD-INV", "AES128-WRAP-PAD-INV"],
        Family::Aes,
        16,
        Mode::WrapPadInv,
    ),
    block(
        "AES-192-WRAP-PAD-INV",
        &["AES-192-WRAP-PAD-INV", "AES192-WRAP-PAD-INV"],
        Family::Aes,
        24,
        Mode::WrapPadInv,
    ),
    block(
        "AES-256-WRAP-PAD-INV",
        &["AES-256-WRAP-PAD-INV", "AES256-WRAP-PAD-INV"],
        Family::Aes,
        32,
        Mode::WrapPadInv,
    ),
    Cipher {
        name: "ChaCha20",
        names: &["ChaCha20"],
        key_len: 32,
        iv_len: 16,
        family: Family::ChaCha20,
        mode: Mode::Stream,
    },
    Cipher {
        name: "NULL",
        names: &["NULL"],
        key_len: 0,
        iv_len: 0,
        family: Family::Null,
        mode: Mode::Stream,
    },
    block(
        "ARIA-128-CBC",
        &["ARIA-128-CBC", "ARIA128", "1.2.410.200046.1.1.2"],
        Family::Aria,
        16,
        Mode::Cbc,
    ),
    block(
        "ARIA-128-ECB",
        &["ARIA-128-ECB", "1.2.410.200046.1.1.1"],
        Family::Aria,
        16,
        Mode::Ecb,
    ),
    block(
        "ARIA-128-CTR",
        &["ARIA-128-CTR", "1.2.410.200046.1.1.5"],
        Family::Aria,
        16,
        Mode::Ctr,
    ),
    block(
        "ARIA-128-CFB",
        &["ARIA-128-CFB", "1.2.410.200046.1.1.3"],
        Family::Aria,
        16,
        Mode::Cfb,
    ),
    block(
        "ARIA-128-CFB1",
        &["ARIA-128-CFB1"],
        Family::Aria,
        16,
        Mode::Cfb1,
    ),
    block(
        "ARIA-128-CFB8",
        &["ARIA-128-CFB8"],
        Family::Aria,
        16,
        Mode::Cfb8,
    ),
    block(
        "ARIA-128-OFB",
        &["ARIA-128-OFB", "1.2.410.200046.1.1.4"],
        Family::Aria,
        16,
        Mode::Ofb,
    ),
    block(
        "ARIA-192-CBC",
        &["ARIA-192-CBC", "ARIA192", "1.2.410.200046.1.1.7"],
        Family::Aria,
        24,
        Mode::Cbc,
    ),
    block(
        "ARIA-192-ECB",
        &["ARIA-192-ECB", "1.2.410.200046.1.1.6"],
        Family::Aria,
        24,
        Mode::Ecb,
    ),
    block(
        "ARIA-192-CTR",
        &["ARIA-192-CTR", "1.2.410.200046.1.1.10"],
        Family::Aria,
        24,
        Mode::Ctr,
    ),
    block(
        "ARIA-192-CFB",
        &["ARIA-192-CFB", "1.2.410.200046.1.1.8"],
        Family::Aria,
        24,
        Mode::Cfb,
    ),
    block(
        "ARIA-192-CFB1",
        &["ARIA-192-CFB1"],
        Family::Aria,
        24,
        Mode::Cfb1,
    ),
    block(
        "ARIA-192-CFB8",
        &["ARIA-192-CFB8"],
        Family::Aria,
        24,
        Mode::Cfb8,
    ),
    block(
        "ARIA-192-OFB",
        &["ARIA-192-OFB", "1.2.410.200046.1.1.9"],
        Family::Aria,
        24,
        Mode::Ofb,
    ),
    block(
        "ARIA-256-CBC",
        &["ARIA-256-CBC", "ARIA256", "1.2.410.200046.1.1.12"],
        Family::Aria,
        32,
        Mode::Cbc,
    ),
    block(
        "ARIA-256-ECB",
        &["ARIA-256-ECB", "1.2.410.200046.1.1.11"],
        Family::Aria,
        32,
        Mode::Ecb,
    ),
    block(
        "ARIA-256-CTR",
        &["ARIA-256-CTR", "1.2.410.200046.1.1.15"],
        Family::Aria,
        32,
        Mode::Ctr,
    ),
    block(
        "ARIA-256-CFB",
        &["ARIA-256-CFB", "1.2.410.200046.1.1.13"],
        Family::Aria,
        32,
        Mode::Cfb,
    ),
    block(
        "ARIA-256-CFB1",
        &["ARIA-256-CFB1"],
        Family::Aria,
        32,
        Mode::Cfb1,
    ),
    block(
        "ARIA-256-CFB8",
        &["ARIA-256-CFB8"],
        Family::Aria,
        32,
        Mode::Cfb8,
    ),
    block(
        "ARIA-256-OFB",
        &["ARIA-256-OFB", "1.2.410.200046.1.1.14"],
        Family::Aria,
        32,
        Mode::Ofb,
    ),
    block(
        "CAMELLIA-128-CBC",
        &[
            "CAMELLIA-128-CBC",
            "CAMELLIA128",
            "1.2.392.200011.61.1.1.1.2",
        ],
        Family::Camellia,
        16,
        Mode::Cbc,
    ),
    block(
        "CAMELLIA-128-ECB",
        &["CAMELLIA-128-ECB", "0.3.4401.5.3.1.9.1"],
        Family::Camellia,
        16,
        Mode::Ecb,
    ),
    block(
        "CAMELLIA-128-CTR",
        &["CAMELLIA-128-CTR", "0.3.4401.5.3.1.9.9"],
        Family::Camellia,
        16,
        Mode::Ctr,
    ),
    block(
        "CAMELLIA-128-CFB",
        &["CAMELLIA-128-CFB", "0.3.4401.5.3.1.9.4"],
        Family::Camellia,
        16,
        Mode::Cfb,
    ),
    block(
        "CAMELLIA-128-CFB1",
        &["CAMELLIA-128-CFB1"],
        Family::Camellia,
        16,
        Mode::Cfb1,
    ),
    block(
        "CAMELLIA-128-CFB8",
        &["CAMELLIA-128-CFB8"],
        Family::Camellia,
        16,
        Mode::Cfb8,
    ),
    block(
        "CAMELLIA-128-OFB",
        &["CAMELLIA-128-OFB", "0.3.4401.5.3.1.9.3"],
        Family::Camellia,
        16,
        Mode::Ofb,
    ),
    block(
        "CAMELLIA-192-CBC",
        &[
            "CAMELLIA-192-CBC",
            "CAMELLIA192",
            "1.2.392.200011.61.1.1.1.3",
        ],
        Family::Camellia,
        24,
        Mode::Cbc,
    ),
    block(
        "CAMELLIA-192-ECB",
        &["CAMELLIA-192-ECB", "0.3.4401.5.3.1.9.21"],
        Family::Camellia,
        24,
        Mode::Ecb,
    ),
    block(
        "CAMELLIA-192-CTR",
        &["CAMELLIA-192-CTR", "0.3.4401.5.3.1.9.29"],
        Family::Camellia,
        24,
        Mode::Ctr,
    ),
    block(
        "CAMELLIA-192-CFB",
        &["CAMELLIA-192-CFB", "0.3.4401.5.3.1.9.24"],
        Family::Camellia,
        24,
        Mode::Cfb,
    ),
    block(
        "CAMELLIA-192-CFB1",
        &["CAMELLIA-192-CFB1"],
        Family::Camellia,
        24,
        Mode::Cfb1,
    ),
    block(
        "CAMELLIA-192-CFB8",
        &["CAMELLIA-192-CFB8"],
        Family::Camellia,
        24,
        Mode::Cfb8,
    ),
    block(
        "CAMELLIA-192-OFB",
        &["CAMELLIA-192-OFB", "0.3.4401.5.3.1.9.23"],
        Family::Camellia,
        24,
        Mode::Ofb,
    ),
    block(
        "CAMELLIA-256-CBC",
        &[
            "CAMELLIA-256-CBC",
            "CAMELLIA256",
            "1.2.392.200011.61.1.1.1.4",
        ],
        Family::Camellia,
        32,
        Mode::Cbc,
    ),
    block(
        "CAMELLIA-256-ECB",
        &["CAMELLIA-256-ECB", "0.3.4401.5.3.1.9.41"],
        Family::Camellia,
        32,
        Mode::Ecb,
    ),
    block(
        "CAMELLIA-256-CTR",
        &["CAMELLIA-256-CTR", "0.3.4401.5.3.1.9.49"],
        Family::Camellia,
        32,
        Mode::Ctr,
    ),
    block(
        "CAMELLIA-256-CFB",
        &["CAMELLIA-256-CFB", "0.3.4401.5.3.1.9.44"],
        Family::Camellia,
        32,
        Mode::Cfb,
    ),
    block(
        "CAMELLIA-256-CFB1",
        &["CAMELLIA-256-CFB1"],
        Family::Camellia,
        32,
        Mode::Cfb1,
    ),
    block(
        "CAMELLIA-256-CFB8",
        &["CAMELLIA-256-CFB8"],
        Family::Camellia,
        32,
        Mode::Cfb8,
    ),
    block(
        "CAMELLIA-256-OFB",
        &["CAMELLIA-256-OFB", "0.3.4401.5.3.1.9.43"],
        Family::Camellia,
        32,
        Mode::Ofb,
    ),
    block(
        "CAMELLIA-128-CBC-CTS",
        &["CAMELLIA-128-CBC-CTS"],
        Family::Camellia,
        16,
        Mode::Cts,
    ),
    block(
        "CAMELLIA-192-CBC-CTS",
        &["CAMELLIA-192-CBC-CTS"],
        Family::Camellia,
        24,
        Mode::Cts,
    ),
    block(
        "CAMELLIA-256-CBC-CTS",
        &["CAMELLIA-256-CBC-CTS"],
        Family::Camellia,
        32,
        Mode::Cts,
    ),
    block(
        "DES-EDE3-CBC",
        &["DES-EDE3-CBC", "DES3", "1.2.840.113549.3.7"],
        Family::DesEde3,
        24,
        Mode::Cbc,
    ),
    block(
        "DES-EDE3-ECB",
        &["DES-EDE3", "DES-EDE3-ECB"],
        Family::DesEde3,
        24,
        Mode::Ecb,
    ),
    block(
        "DES-EDE3-CFB",
        &["DES-EDE3-CFB"],
        Family::DesEde3,
        24,
        Mode::Cfb,
    ),
    block(
        "DES-EDE3-CFB1",
        &["DES-EDE3-CFB1"],
        Family::DesEde3,
        24,
        Mode::Cfb1,
    ),
    block(
        "DES-EDE3-CFB8",
        &["DES-EDE3-CFB8"],
        Family::DesEde3,
        24,
        Mode::Cfb8,
    ),
    block(
        "DES-EDE3-OFB",
        &["DES-EDE3-OFB"],
        Family::DesEde3,
        24,
        Mode::Ofb,
    ),
    block(
        "DES3-WRAP",
        &[
            "DES3-WRAP",
            "id-smime-alg-CMS3DESwrap",
            "1.2.840.113549.1.9.16.3.6",
        ],
        Family::DesEde3,
        24,
        Mode::Wrap,
    ),
    block(
        "DES-EDE-CBC",
        &["DES-EDE-CBC"],
        Family::DesEde,
        16,
        Mode::Cbc,
    ),
    block(
        "DES-EDE-ECB",
        &["DES-EDE", "DES-EDE-ECB", "1.3.14.3.2.17"],
        Family::DesEde,
        16,
        Mode::Ecb,
    ),
    block(
        "DES-EDE-CFB",
        &["DES-EDE-CFB"],
        Family::DesEde,
        16,
        Mode::Cfb,
    ),
    block(
        "DES-EDE-OFB",
        &["DES-EDE-OFB"],
        Family::DesEde,
        16,
        Mode::Ofb,
    ),
];

/// A block cipher's row: its IV is a block, 8 bytes for Triple DES and 16
/// for the others, except in ECB and Triple DES's key wrap, which take
/// none, and in AES's key wraps, whose IV is the integrity check value, 8
/// bytes, or 4 with padding.
const fn block(
    name: &'static str,
    names: &'static [&'static str],
    family: Family,
    key_len: usize,
    mode: Mode,
) -> Cipher {
    let iv_len = match (family, mode) {
        (_, Mode::Ecb) | (Family::DesEde3, Mode::Wrap) => 0,
        (_, Mode::WrapPad | Mode::WrapPadInv) => 4,
        (Family::DesEde3 | Family::DesEde, _) | (_, Mode::Wrap | Mode::WrapInv) => 8,
        _ => 16,
    };
    Cipher {
        name,
        names,
        key_len,
        iv_len,
        family,
        mode,
    }
}

/// The authenticated ciphers the oracle knows and `enc` refuses with
/// `AEAD ciphers not supported`, by every name it takes for them.
const AEAD: &[&str] = &[
    "1.2.156.10197.1.104.8",
    "1.2.156.10197.1.104.9",
    "1.2.410.200046.1.1.34",
    "1.2.410.200046.1.1.35",
    "1.2.410.200046.1.1.36",
    "1.2.410.200046.1.1.37",
    "1.2.410.200046.1.1.38",
    "1.2.410.200046.1.1.39",
    "2.16.840.1.101.3.4.1.26",
    "2.16.840.1.101.3.4.1.27",
    "2.16.840.1.101.3.4.1.46",
    "2.16.840.1.101.3.4.1.47",
    "2.16.840.1.101.3.4.1.6",
    "2.16.840.1.101.3.4.1.7",
    "AES-128-CBC-HMAC-SHA1",
    "AES-128-CBC-HMAC-SHA256",
    "AES-128-CCM",
    "AES-128-GCM",
    "AES-128-GCM-SIV",
    "AES-128-OCB",
    "AES-128-SIV",
    "AES-192-CCM",
    "AES-192-GCM",
    "AES-192-GCM-SIV",
    "AES-192-OCB",
    "AES-192-SIV",
    "AES-256-CBC-HMAC-SHA1",
    "AES-256-CBC-HMAC-SHA256",
    "AES-256-CCM",
    "AES-256-GCM",
    "AES-256-GCM-SIV",
    "AES-256-OCB",
    "AES-256-SIV",
    "ARIA-128-CCM",
    "ARIA-128-GCM",
    "ARIA-192-CCM",
    "ARIA-192-GCM",
    "ARIA-256-CCM",
    "ARIA-256-GCM",
    "ChaCha20-Poly1305",
    "id-aes128-CCM",
    "id-aes128-GCM",
    "id-aes192-CCM",
    "id-aes192-GCM",
    "id-aes256-CCM",
    "id-aes256-GCM",
    "SM4-CCM",
    "SM4-GCM",
];

/// The XTS ciphers the oracle knows and `enc` refuses with `XTS ciphers
/// not supported`.
const XTS: &[&str] = &[
    "1.2.156.10197.1.104.10",
    "1.3.111.2.1619.0.1.1",
    "1.3.111.2.1619.0.1.2",
    "AES-128-XTS",
    "AES-256-XTS",
    "SM4-XTS",
];

/// What a cipher option names.
#[derive(Debug, PartialEq, Eq)]
pub enum Lookup {
    /// A cipher `enc` runs.
    Cipher(&'static Cipher),
    /// An authenticated cipher, which the oracle refuses by kind.
    Aead,
    /// An XTS cipher, which the oracle refuses by kind.
    Xts,
    /// No cipher oxi-ssl knows: one the oracle does not know either, or
    /// one it runs that oxi-ssl does not implement.
    Unknown,
}

impl Lookup {
    /// The cipher `name` names, in any case.
    pub fn find(name: &[u8]) -> Self {
        let is = |known: &str| known.as_bytes().eq_ignore_ascii_case(name);
        if let Some(cipher) = CIPHERS
            .iter()
            .find(|cipher| cipher.names.iter().any(|known| is(known)))
        {
            return Self::Cipher(cipher);
        }
        if AEAD.iter().any(|known| is(known)) {
            return Self::Aead;
        }
        if XTS.iter().any(|known| is(known)) {
            return Self::Xts;
        }
        Self::Unknown
    }
}

impl Cipher {
    /// The IV an AES key wrap runs under when `-iv` gives none: its default
    /// integrity check value, whatever a passphrase derives. Every other
    /// cipher runs under the IV given or derived, and has no default.
    pub const fn default_iv(&self) -> Option<&'static [u8]> {
        match (self.family, self.mode) {
            (Family::Aes, Mode::Wrap | Mode::WrapInv) => Some(&KW_DEFAULT_IV),
            (Family::Aes, Mode::WrapPad | Mode::WrapPadInv) => Some(&KWP_DEFAULT_IV),
            _ => None,
        }
    }
}

/// Why the last block failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadFinal;

/// Why a cipher refused a piece of the data: a message too short for
/// ciphertext stealing or a key the wrap does not take, a wrapping whose
/// check fails, or a piece after the one a cipher takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

/// A cipher running in one direction, in its mode.
pub struct Engine(Box<dyn Run>, Mode);

/// What every mode does with the data, whatever the cipher under it.
trait Run {
    /// Runs `input` through, appending what it gives to `out`.
    fn update(&mut self, input: &[u8], out: &mut Zeroizing<Vec<u8>>) -> Result<(), Refused>;

    /// Ends the run, appending the last block when the mode holds one back.
    fn finish(self: Box<Self>, out: &mut Zeroizing<Vec<u8>>) -> Result<(), BadFinal>;
}

impl Engine {
    /// `cipher` keyed with `key` and `iv`, which are the cipher's lengths,
    /// encrypting or decrypting, with PKCS#7 padding in CBC and ECB unless
    /// `nopad`. `None` only for a key length the cipher does not take or a
    /// mode it does not run, which no row in the table has.
    pub fn new(cipher: &Cipher, key: &[u8], iv: &[u8], encrypt: bool, nopad: bool) -> Option<Self> {
        let mode = cipher.mode;
        if mode.pieces() {
            let pieces = Pieces {
                cipher: whole(cipher, key, iv)?,
                encrypt,
                again: cipher.family == Family::DesEde3,
                started: false,
            };
            return Some(Self(Box::new(pieces), mode));
        }
        let padding = if nopad { Padding::None } else { Padding::Pkcs7 };
        let run = Direction { encrypt, padding };
        let engine: Box<dyn Run> = match cipher.family {
            Family::Aes => run.wide(Aes::new(key).ok()?, mode, iv)?,
            Family::Camellia => run.wide(Camellia::new(key).ok()?, mode, iv)?,
            Family::Aria => run.wide(Aria::new(key).ok()?, mode, iv)?,
            Family::DesEde3 => {
                run.modes(DesEde3::new(key.try_into().ok()?), mode, &iv_block(iv))?
            }
            Family::DesEde => run.modes(DesEde::new(key.try_into().ok()?), mode, &iv_block(iv))?,
            Family::ChaCha20 => Box::new(Streaming(ChaChaStream::new(key, iv), encrypt)),
            Family::Null => Box::new(Streaming(Unchanged, encrypt)),
        };
        Some(Self(engine, mode))
    }

    /// Whether the engine takes the data however it comes ([`Mode::streams`]).
    pub fn streams(&self) -> bool {
        self.1.streams()
    }

    /// Whether the engine takes each piece of the data as a whole message,
    /// so that how the data is read changes what it gives.
    pub fn takes_pieces(&self) -> bool {
        self.1.pieces()
    }

    /// Runs `input` through the cipher, appending what it gives to `out`:
    /// at most `input.len()` bytes and two blocks more, or 16 bytes more
    /// for each piece a key wrap takes.
    ///
    /// # Errors
    ///
    /// [`Refused`] when a piece-taking cipher refuses a piece; `out` then
    /// holds what the pieces before it gave.
    pub fn update(&mut self, input: &[u8], out: &mut Zeroizing<Vec<u8>>) -> Result<(), Refused> {
        self.0.update(input, out)
    }

    /// Pads and encrypts, or checks and strips the padding of, the last
    /// block, appending at most one block to `out`.
    ///
    /// # Errors
    ///
    /// [`BadFinal`] when unpadded input is not a whole number of blocks, or
    /// a padded ciphertext does not end in valid padding.
    pub fn finish(self, out: &mut Zeroizing<Vec<u8>>) -> Result<(), BadFinal> {
        self.0.finish(out)
    }
}

/// The IV as one block of `N` bytes; the caller gives exactly that many.
fn iv_block<const N: usize>(iv: &[u8]) -> [u8; N] {
    let mut block = [0u8; N];
    block.copy_from_slice(iv.get(..N).unwrap_or(&[0; N]));
    block
}

/// Which way an engine runs, and the padding CBC and ECB use.
#[derive(Clone, Copy)]
struct Direction {
    encrypt: bool,
    padding: Padding,
}

impl Direction {
    /// A 16-byte block cipher in `mode`: CTR, or any mode the 8-byte ones
    /// run too.
    fn wide<C: BlockCipher + 'static>(
        self,
        cipher: C,
        mode: Mode,
        iv: &[u8],
    ) -> Option<Box<dyn Run>> {
        let iv = iv_block(iv);
        if mode == Mode::Ctr {
            return Some(Box::new(Streaming(Ctr::new(cipher, &iv), self.encrypt)));
        }
        self.modes(cipher, mode, &iv)
    }

    /// An `N`-byte block cipher in CBC, ECB, CFB, CFB8, CFB1, or OFB.
    fn modes<C: BlockCipher<N> + 'static, const N: usize>(
        self,
        cipher: C,
        mode: Mode,
        iv: &[u8; N],
    ) -> Option<Box<dyn Run>> {
        let Self { encrypt, padding } = self;
        Some(match (mode, encrypt) {
            (Mode::Cbc, true) => Box::new(CbcEncryptor::new(cipher, iv, padding)),
            (Mode::Cbc, false) => Box::new(CbcDecryptor::new(cipher, iv, padding)),
            (Mode::Ecb, _) => Box::new(Ecb::new(cipher, padding, encrypt)),
            (Mode::Cfb, _) => Box::new(Streaming(Cfb::new(cipher, iv), encrypt)),
            (Mode::Cfb8, _) => Box::new(Streaming(Cfb8::new(cipher, iv), encrypt)),
            (Mode::Cfb1, _) => Box::new(Streaming(Cfb1::new(cipher, iv), encrypt)),
            (Mode::Ofb, _) => Box::new(Streaming(Ofb::new(cipher, iv), encrypt)),
            (Mode::Ctr | Mode::Stream, _) => return None,
            (Mode::Cts | Mode::Wrap | Mode::WrapPad | Mode::WrapInv | Mode::WrapPadInv, _) => {
                return None;
            }
        })
    }
}

/// The most bytes the oracle's cipher stream hands its cipher at once: it
/// cuts every write into pieces this long, and a cipher that takes whole
/// messages takes each piece as one.
pub const PIECE: usize = 8192;

/// A cipher that takes whole messages, fed the data a piece at a time:
/// ciphertext stealing and the key wraps.
struct Pieces {
    cipher: Box<dyn Whole>,
    encrypt: bool,
    /// Whether a piece after the first is a message of its own, as Triple
    /// DES's key wrap takes it, rather than refused, as ciphertext stealing
    /// and AES's key wraps refuse it.
    again: bool,
    started: bool,
}

impl Run for Pieces {
    fn update(&mut self, input: &[u8], out: &mut Zeroizing<Vec<u8>>) -> Result<(), Refused> {
        for piece in input.chunks(PIECE) {
            if self.started && !self.again {
                return Err(Refused);
            }
            self.started = true;
            self.cipher.run(piece, self.encrypt, out)?;
        }
        Ok(())
    }

    fn finish(self: Box<Self>, _: &mut Zeroizing<Vec<u8>>) -> Result<(), BadFinal> {
        Ok(())
    }
}

/// One whole message through a cipher that does not stream.
trait Whole {
    /// Encrypts or decrypts `data`, appending the result to `out`.
    fn run(&self, data: &[u8], encrypt: bool, out: &mut Zeroizing<Vec<u8>>) -> Result<(), Refused>;
}

/// The cipher of a piece-taking row, keyed: `iv` is the CTS IV, or an AES
/// key wrap's integrity check value. `None` for a row that is not one.
fn whole(cipher: &Cipher, key: &[u8], iv: &[u8]) -> Option<Box<dyn Whole>> {
    Some(match (cipher.family, cipher.mode) {
        (Family::Aes, Mode::Cts) => Box::new(Cts(Aes::new(key).ok()?, iv_block(iv))),
        (Family::Camellia, Mode::Cts) => Box::new(Cts(Camellia::new(key).ok()?, iv_block(iv))),
        (Family::Aes, Mode::Wrap) => {
            Box::new(AesKw::new(Aes::new(key).ok()?).with_iv(&iv_block(iv)))
        }
        (Family::Aes, Mode::WrapInv) => {
            Box::new(AesKw::new_inverse(Aes::new(key).ok()?).with_iv(&iv_block(iv)))
        }
        (Family::Aes, Mode::WrapPad) => {
            Box::new(AesKwp::new(Aes::new(key).ok()?).with_iv(&iv_block(iv)))
        }
        (Family::Aes, Mode::WrapPadInv) => {
            Box::new(AesKwp::new_inverse(Aes::new(key).ok()?).with_iv(&iv_block(iv)))
        }
        (Family::DesEde3, Mode::Wrap) => {
            Box::new(DesEde3Wrap::new(key.try_into().ok()?, sha1_checksum))
        }
        _ => return None,
    })
}

/// CBC with ciphertext stealing, CS1 as the oracle runs it, under a cipher
/// and an IV.
struct Cts<C>(C, [u8; 16]);

impl<C: BlockCipher> Whole for Cts<C> {
    fn run(&self, data: &[u8], encrypt: bool, out: &mut Zeroizing<Vec<u8>>) -> Result<(), Refused> {
        let start = out.len();
        out.extend_from_slice(data);
        let buffer = out.get_mut(start..).unwrap_or_default();
        let done = if encrypt {
            cbc_cts_encrypt(&self.0, &self.1, buffer, CtsMode::Cs1)
        } else {
            cbc_cts_decrypt(&self.0, &self.1, buffer, CtsMode::Cs1)
        };
        if done.is_err() {
            buffer.zeroize();
            out.truncate(start);
        }
        done.map_err(|_| Refused)
    }
}

/// Appends a wrap's or unwrap's result to `out`, the result wiped as it
/// drops.
fn append(
    result: Result<Vec<u8>, oxi_ssl::symm::Error>,
    out: &mut Zeroizing<Vec<u8>>,
) -> Result<(), Refused> {
    let result = Zeroizing::new(result.map_err(|_| Refused)?);
    out.extend_from_slice(&result);
    Ok(())
}

impl<C: BlockCipher> Whole for AesKw<C> {
    fn run(&self, data: &[u8], encrypt: bool, out: &mut Zeroizing<Vec<u8>>) -> Result<(), Refused> {
        append(
            if encrypt {
                self.wrap(data)
            } else {
                self.unwrap(data)
            },
            out,
        )
    }
}

impl<C: BlockCipher> Whole for AesKwp<C> {
    fn run(&self, data: &[u8], encrypt: bool, out: &mut Zeroizing<Vec<u8>>) -> Result<(), Refused> {
        append(
            if encrypt {
                self.wrap(data)
            } else {
                self.unwrap(data)
            },
            out,
        )
    }
}

impl Whole for DesEde3Wrap {
    /// Wraps under a fresh random IV each time, as RFC 3217 asks.
    fn run(&self, data: &[u8], encrypt: bool, out: &mut Zeroizing<Vec<u8>>) -> Result<(), Refused> {
        if !encrypt {
            return append(self.unwrap(data), out);
        }
        let mut iv = [0u8; 8];
        SystemRng.fill_bytes(&mut iv).map_err(|_| Refused)?;
        append(self.wrap(data, &iv), out)
    }
}

/// RFC 3217's key checksum: the first 8 bytes of the key's SHA-1.
fn sha1_checksum(key: &[u8], checksum: &mut [u8; 8]) {
    let mut digest = Sha1::digest(key);
    checksum.copy_from_slice(digest.get(..8).unwrap_or(&[0; 8]));
    digest.zeroize();
}

impl<C: BlockCipher<N>, const N: usize> Run for CbcEncryptor<C, N> {
    fn update(&mut self, input: &[u8], out: &mut Zeroizing<Vec<u8>>) -> Result<(), Refused> {
        CbcEncryptor::update(self, input, out);
        Ok(())
    }

    fn finish(self: Box<Self>, out: &mut Zeroizing<Vec<u8>>) -> Result<(), BadFinal> {
        CbcEncryptor::finish(*self, out).map_err(|_| BadFinal)
    }
}

impl<C: BlockCipher<N>, const N: usize> Run for CbcDecryptor<C, N> {
    fn update(&mut self, input: &[u8], out: &mut Zeroizing<Vec<u8>>) -> Result<(), Refused> {
        CbcDecryptor::update(self, input, out);
        Ok(())
    }

    fn finish(self: Box<Self>, out: &mut Zeroizing<Vec<u8>>) -> Result<(), BadFinal> {
        CbcDecryptor::finish(*self, out).map_err(|_| BadFinal)
    }
}

/// A mode that turns data into data of the same length in place, the same
/// way whatever the pieces: CTR, CFB, OFB, and ChaCha20.
trait InPlace {
    fn apply(&mut self, data: &mut [u8], encrypt: bool);
}

/// The `NULL` cipher's stream, which leaves the data as it is.
struct Unchanged;

impl InPlace for Unchanged {
    fn apply(&mut self, _: &mut [u8], _: bool) {}
}

impl<C: BlockCipher> InPlace for Ctr<C> {
    fn apply(&mut self, data: &mut [u8], _: bool) {
        self.apply_keystream(data);
    }
}

impl<C: BlockCipher<N>, const N: usize> InPlace for Ofb<C, N> {
    fn apply(&mut self, data: &mut [u8], _: bool) {
        self.apply_keystream(data);
    }
}

impl<C: BlockCipher<N>, const N: usize> InPlace for Cfb<C, N> {
    fn apply(&mut self, data: &mut [u8], encrypt: bool) {
        if encrypt {
            self.encrypt(data);
        } else {
            self.decrypt(data);
        }
    }
}

impl<C: BlockCipher<N>, const N: usize> InPlace for Cfb8<C, N> {
    fn apply(&mut self, data: &mut [u8], encrypt: bool) {
        if encrypt {
            self.encrypt(data);
        } else {
            self.decrypt(data);
        }
    }
}

impl<C: BlockCipher<N>, const N: usize> InPlace for Cfb1<C, N> {
    fn apply(&mut self, data: &mut [u8], encrypt: bool) {
        if encrypt {
            self.encrypt(data);
        } else {
            self.decrypt(data);
        }
    }
}

impl InPlace for ChaChaStream {
    fn apply(&mut self, data: &mut [u8], _: bool) {
        ChaChaStream::apply(self, data);
    }
}

/// An in-place mode, and whether it encrypts.
struct Streaming<S>(S, bool);

impl<S: InPlace> Run for Streaming<S> {
    fn update(&mut self, input: &[u8], out: &mut Zeroizing<Vec<u8>>) -> Result<(), Refused> {
        let start = out.len();
        out.extend_from_slice(input);
        self.0
            .apply(out.get_mut(start..).unwrap_or_default(), self.1);
        Ok(())
    }

    fn finish(self: Box<Self>, _: &mut Zeroizing<Vec<u8>>) -> Result<(), BadFinal> {
        Ok(())
    }
}

/// A block cipher in ECB mode, fed in pieces of any length.
///
/// The bytes waiting for a whole block live in a zeroizing box, and every
/// block on its way through in a zeroizing value. A padded decryption holds
/// back the last whole ciphertext block, which is public, while the input
/// so far ends with it, as the oracle and the library's CBC do, and checks
/// its padding by decrypting it as a one-block CBC message under a zero IV,
/// which is its ECB decryption, so the check is the library's constant-time
/// one.
struct Ecb<C, const N: usize> {
    cipher: C,
    padding: Padding,
    encrypt: bool,
    pending: Box<Zeroizing<[u8; N]>>,
    pending_len: usize,
    /// The last whole ciphertext block of a padded decryption.
    held: Option<[u8; N]>,
}

impl<C: BlockCipher<N>, const N: usize> Ecb<C, N> {
    fn new(cipher: C, padding: Padding, encrypt: bool) -> Self {
        Self {
            cipher,
            padding,
            encrypt,
            pending: Box::new(Zeroizing::new([0; N])),
            pending_len: 0,
            held: None,
        }
    }

    /// Passes each whole block `input` completes after the pending bytes to
    /// `each`, in order, in a zeroizing scratch block; the bytes after the
    /// last whole block stay pending.
    fn whole_blocks(&mut self, mut input: &[u8], mut each: impl FnMut(&C, &mut [u8; N])) {
        let mut block = Zeroizing::new([0u8; N]);
        while !input.is_empty() {
            let take = (N - self.pending_len).min(input.len());
            let (head, rest) = input.split_at(take);
            self.pending
                .get_mut(self.pending_len..self.pending_len + take)
                .unwrap_or_default()
                .copy_from_slice(head);
            self.pending_len += take;
            input = rest;
            if self.pending_len == N {
                block.copy_from_slice(&self.pending[..]);
                self.pending.zeroize();
                self.pending_len = 0;
                each(&self.cipher, &mut block);
            }
        }
    }

    fn encrypt(&mut self, input: &[u8], out: &mut Zeroizing<Vec<u8>>) {
        self.whole_blocks(input, |cipher, block| {
            cipher.encrypt_blocks(core::slice::from_mut(block));
            out.extend_from_slice(&block[..]);
        });
    }

    fn decrypt(&mut self, input: &[u8], out: &mut Zeroizing<Vec<u8>>) {
        let padded = self.padding == Padding::Pkcs7;
        let mut held = self.held.take();
        self.whole_blocks(input, |cipher, block| {
            if padded {
                // Ciphertext is public, so the held copy needs no wiping.
                match held.replace(*block) {
                    Some(previous) => *block = previous,
                    None => return,
                }
            }
            cipher.decrypt_blocks(core::slice::from_mut(block));
            out.extend_from_slice(&block[..]);
        });
        // As the oracle does, the last whole block is held back only while
        // the ciphertext ends with it: bytes after it mean it is not last.
        if self.pending_len != 0
            && let Some(mut block) = held.take()
        {
            self.cipher
                .decrypt_blocks(core::slice::from_mut(&mut block));
            out.extend_from_slice(&block);
            block.zeroize();
        }
        self.held = held;
    }
}

impl<C: BlockCipher<N>, const N: usize> Run for Ecb<C, N> {
    fn update(&mut self, input: &[u8], out: &mut Zeroizing<Vec<u8>>) -> Result<(), Refused> {
        if self.encrypt {
            self.encrypt(input, out);
        } else {
            self.decrypt(input, out);
        }
        Ok(())
    }

    fn finish(mut self: Box<Self>, out: &mut Zeroizing<Vec<u8>>) -> Result<(), BadFinal> {
        match (self.encrypt, self.padding) {
            (_, Padding::None) if self.pending_len == 0 => Ok(()),
            (_, Padding::None) | (false, _) if self.pending_len != 0 => Err(BadFinal),
            (true, _) => {
                let pad = N - self.pending_len;
                let filler = [pad as u8; N];
                self.encrypt(filler.get(..pad).unwrap_or_default(), out);
                Ok(())
            }
            (false, _) => {
                let Self { cipher, held, .. } = *self;
                let held = held.ok_or(BadFinal)?;
                let mut last = CbcDecryptor::new(cipher, &[0; N], Padding::Pkcs7);
                last.update(&held, out);
                last.finish(out).map_err(|_| BadFinal)
            }
        }
    }
}

/// ChaCha20 as the oracle runs it with a 16-byte IV: the first 8 bytes are
/// a 64-bit little-endian block counter whose low half is RFC 8439's
/// counter and whose high half is the first word of its nonce, so the
/// counter carries into that word rather than stopping at block 2^32; the
/// last 8 bytes are the rest of the nonce.
pub struct ChaChaStream {
    /// The key, in a heap home of its own so that moving the stream copies
    /// only a pointer.
    key: Box<Zeroizing<[u8; 32]>>,
    /// The high half of the block counter of `inner`.
    high: u32,
    nonce_tail: [u8; 8],
    inner: ChaCha20,
}

impl ChaChaStream {
    fn new(key: &[u8], iv: &[u8]) -> Self {
        let mut own = Box::new(Zeroizing::new([0u8; 32]));
        own.copy_from_slice(key.get(..32).unwrap_or(&[0; 32]));
        let word = |at: usize| {
            let mut bytes = [0u8; 4];
            bytes.copy_from_slice(iv.get(at..at + 4).unwrap_or(&[0; 4]));
            u32::from_le_bytes(bytes)
        };
        let (low, high) = (word(0), word(4));
        let mut nonce_tail = [0u8; 8];
        nonce_tail.copy_from_slice(iv.get(8..16).unwrap_or(&[0; 8]));
        let inner = ChaCha20::new(&own, &nonce(high, &nonce_tail), low);
        Self {
            key: own,
            high,
            nonce_tail,
            inner,
        }
    }

    fn apply(&mut self, mut data: &mut [u8]) {
        while !data.is_empty() {
            let left = usize::try_from(self.inner.remaining()).unwrap_or(usize::MAX);
            if left == 0 {
                self.high = self.high.wrapping_add(1);
                self.inner = ChaCha20::new(&self.key, &nonce(self.high, &self.nonce_tail), 0);
                continue;
            }
            let (now, rest) = data.split_at_mut(left.min(data.len()));
            // `now` is within what `remaining` allows, so this cannot fail.
            let _ = self.inner.apply_keystream(now);
            data = rest;
        }
    }
}

fn nonce(high: u32, tail: &[u8; 8]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&high.to_le_bytes());
    nonce[4..].copy_from_slice(tail);
    nonce
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::{CIPHERS, Engine, Family, LISTED, Lookup, Mode};

    #[test]
    fn names_ignore_case_and_take_aliases_and_oids() {
        let name = |text: &str| match Lookup::find(text.as_bytes()) {
            Lookup::Cipher(cipher) => cipher.name,
            Lookup::Aead => "AEAD",
            Lookup::Xts => "XTS",
            Lookup::Unknown => "unknown",
        };
        assert_eq!(name("aes128"), "AES-128-CBC");
        assert_eq!(name("Aes-256-Ctr"), "AES-256-CTR");
        assert_eq!(name("2.16.840.1.101.3.4.1.41"), "AES-256-ECB");
        assert_eq!(name("CHACHA20"), "ChaCha20");
        assert_eq!(name("des3"), "DES-EDE3-CBC");
        assert_eq!(name("des-ede"), "DES-EDE-ECB");
        assert_eq!(name("1.3.14.3.2.17"), "DES-EDE-ECB");
        assert_eq!(name("Camellia128"), "CAMELLIA-128-CBC");
        assert_eq!(name("1.2.410.200046.1.1.3"), "ARIA-128-CFB");
        assert_eq!(name("aria-256-cfb1"), "ARIA-256-CFB1");
        assert_eq!(name("aes-128-gcm"), "AEAD");
        assert_eq!(name("aria-128-gcm"), "AEAD");
        assert_eq!(name("chacha20-poly1305"), "AEAD");
        assert_eq!(name("aes-128-xts"), "XTS");
        assert_eq!(name("aes-128-cfb"), "AES-128-CFB");
        assert_eq!(name("2.16.840.1.101.3.4.1.43"), "AES-256-OFB");
        assert_eq!(name("aes-192-cbc-cts"), "AES-192-CBC-CTS");
        assert_eq!(name("Camellia-128-CBC-CTS"), "CAMELLIA-128-CBC-CTS");
        assert_eq!(name("aes128-wrap"), "AES-128-WRAP");
        assert_eq!(name("id-aes256-wrap-pad"), "AES-256-WRAP-PAD");
        assert_eq!(name("2.16.840.1.101.3.4.1.28"), "AES-192-WRAP-PAD");
        assert_eq!(name("aes192-wrap-inv"), "AES-192-WRAP-INV");
        assert_eq!(name("id-smime-alg-CMS3DESwrap"), "DES3-WRAP");
        assert_eq!(name("1.2.840.113549.1.9.16.3.6"), "DES3-WRAP");
        assert_eq!(name("aria-128-cbc-cts"), "unknown");
        assert_eq!(name("des-ede-cfb8"), "unknown");
        assert_eq!(name("id-aes128-CBC"), "unknown");
    }

    #[test]
    fn only_ecb_triple_des_wrap_and_null_run_without_an_iv() {
        for cipher in CIPHERS {
            assert_eq!(
                cipher.iv_len == 0,
                cipher.mode == Mode::Ecb
                    || cipher.name == "DES3-WRAP"
                    || cipher.family == Family::Null,
                "{}",
                cipher.name
            );
        }
    }

    #[test]
    fn every_listed_name_finds_a_cipher_and_every_cipher_is_listed() {
        for name in LISTED {
            assert!(
                matches!(Lookup::find(name.as_bytes()), Lookup::Cipher(_)),
                "{name}"
            );
        }
        // The oracle runs ciphertext stealing, the inverse key wraps, and
        // NULL but does not list them.
        for cipher in CIPHERS.iter().filter(|cipher| {
            cipher.mode != Mode::Cts
                && !cipher.name.ends_with("-INV")
                && cipher.family != Family::Null
        }) {
            assert!(
                LISTED.iter().any(|name| cipher
                    .names
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(name))),
                "{}",
                cipher.name
            );
        }
    }

    /// Runs `data` through a new engine for `cipher` in pieces of `piece`
    /// bytes, or whole for 0.
    fn run(cipher: &super::Cipher, encrypt: bool, data: &[u8], piece: usize) -> Option<Vec<u8>> {
        let key: Vec<u8> = (0..cipher.key_len).map(|i| i as u8).collect();
        let iv: Vec<u8> = (0..cipher.iv_len).map(|i| 0xa0 + i as u8).collect();
        let mut engine = Engine::new(cipher, &key, &iv, encrypt, false)?;
        let mut out = Zeroizing::new(Vec::new());
        for chunk in data.chunks(if piece == 0 { data.len().max(1) } else { piece }) {
            engine.update(chunk, &mut out).ok()?;
        }
        engine.finish(&mut out).ok()?;
        Some(out.to_vec())
    }

    /// A padded ciphertext a block and a byte long decrypts its first
    /// block, then fails, whatever the pieces, as the oracle's does.
    #[test]
    fn a_short_padded_ciphertext_gives_its_whole_blocks_then_fails() {
        for cipher in CIPHERS
            .iter()
            .filter(|cipher| matches!(cipher.mode, Mode::Cbc | Mode::Ecb))
        {
            let block = if cipher.name.starts_with("DES") {
                8
            } else {
                16
            };
            let key: Vec<u8> = (0..cipher.key_len).map(|i| i as u8).collect();
            let iv: Vec<u8> = (0..cipher.iv_len).map(|i| 0xa0 + i as u8).collect();
            let sealed: Vec<u8> = (0..=block).map(|i| i as u8).collect();
            for piece in [0, 1, block] {
                let mut engine = Engine::new(cipher, &key, &iv, false, false);
                let mut out = Zeroizing::new(Vec::new());
                if let Some(engine) = engine.as_mut() {
                    for chunk in sealed.chunks(if piece == 0 { sealed.len() } else { piece }) {
                        assert!(engine.update(chunk, &mut out).is_ok());
                    }
                }
                assert_eq!(out.len(), block, "{} by {piece}", cipher.name);
                assert!(
                    engine.is_some_and(|engine| engine.finish(&mut out).is_err()),
                    "{}",
                    cipher.name
                );
            }
        }
    }

    /// Every streaming cipher's engine gives the same bytes however the
    /// input is split, and decrypts what it encrypts, padding included;
    /// NULL gives the input as it is.
    #[test]
    fn every_cipher_streams_and_round_trips() {
        let plain: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        let null = CIPHERS.iter().find(|cipher| cipher.family == Family::Null);
        for encrypt in [true, false] {
            for piece in [0, 1, 7] {
                let run = null.and_then(|cipher| run(cipher, encrypt, &plain, piece));
                assert_eq!(run.as_deref(), Some(&plain[..]), "NULL by {piece}");
            }
        }
        for cipher in CIPHERS
            .iter()
            .filter(|cipher| !cipher.mode.pieces() && cipher.family != Family::Null)
        {
            let whole = run(cipher, true, &plain, 0);
            assert!(whole.is_some(), "{}", cipher.name);
            for piece in [1, 7, 16, 33] {
                assert_eq!(
                    run(cipher, true, &plain, piece),
                    whole,
                    "{} by {piece}",
                    cipher.name
                );
            }
            let sealed = whole.unwrap_or_default();
            assert_ne!(
                sealed.get(..plain.len()),
                Some(&plain[..]),
                "{}",
                cipher.name
            );
            for piece in [0, 1, 9] {
                assert_eq!(
                    run(cipher, false, &sealed, piece).as_deref(),
                    Some(&plain[..]),
                    "{} by {piece}",
                    cipher.name
                );
            }
        }
    }

    /// A cipher that takes whole messages decrypts what it encrypts, takes
    /// a piece of 8,192 bytes but no more, and refuses a second piece,
    /// unless it is Triple DES's key wrap, which wraps each piece alone.
    #[test]
    fn whole_message_ciphers_take_one_piece_or_each_alone() {
        let plain: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        for cipher in CIPHERS.iter().filter(|cipher| cipher.mode.pieces()) {
            let sealed = run(cipher, true, &plain, 0).unwrap_or_default();
            assert_ne!(
                sealed.get(..plain.len()),
                Some(&plain[..]),
                "{}",
                cipher.name
            );
            assert_eq!(
                run(cipher, false, &sealed, 0).as_deref(),
                Some(&plain[..]),
                "{}",
                cipher.name
            );
            let triple = cipher.name == "DES3-WRAP";
            let halves = run(cipher, true, &plain, 504);
            assert_eq!(halves.is_some(), triple, "{}", cipher.name);
            let big: Vec<u8> = (0..8200u32).map(|i| i as u8).collect();
            let mut engine = Engine::new(
                cipher,
                &[1; 32][..cipher.key_len],
                &[2; 16][..cipher.iv_len],
                true,
                false,
            );
            let mut out = Zeroizing::new(Vec::new());
            let result = engine
                .as_mut()
                .map(|engine| engine.update(&big, &mut out).is_ok());
            assert_eq!(result, Some(triple), "{}", cipher.name);
            // The first 8,192 bytes went through as one message either way.
            let expected = if cipher.name.contains("WRAP") {
                8192 + 8
            } else {
                8192
            };
            assert!(out.len() >= expected, "{}", cipher.name);
        }
    }
}
