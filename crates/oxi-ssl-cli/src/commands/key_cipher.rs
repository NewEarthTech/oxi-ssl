//! The cipher option of `pkey`, `genpkey`, `rsa`, `ec`, `genrsa`, and
//! `pkcs8 -v2`, and how each key form is encrypted under it.
//!
//! The oracle takes any cipher its default provider fetches and refuses
//! authenticated and XTS ciphers by kind as it reads the command line. It
//! finds out only when it writes the key whether the cipher fits the form:
//! PKCS#8 needs PBES2, so a cipher with an object identifier, and the
//! traditional PEM encryption needs an IV, so no ECB. oxi-ssl takes the
//! names `enc` takes (`super::enc::cipher`), the key wraps and ciphertext
//! stealing among them, and the modes `enc` does not run that the PEM
//! encryption does ([`PemCipher`]). PBES2 runs those with an object
//! identifier ([`Pbes2Cipher`]), AES's CFB8 and CFB1 as AES's CFB, which
//! is how the oracle writes them, and the PEM encryption every one with an
//! IV but the key wraps. SM4 is taken by name too, so a command that writes
//! no key runs as the oracle does; it fails when a key is written under
//! it, and so does a key wrap in the PEM encryption.

use oxi_ssl::pkcs::{Pbes2Cipher, PemCipher};

use super::enc::cipher::Lookup;
use super::usage_error;
use crate::Io;
use crate::opts::{ParseError, Spec};

/// A cipher a key command was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyCipher {
    /// The cipher of the traditional PEM encryption, unless it has no IV.
    pub pem: Option<PemCipher>,
    /// The cipher of PBES2, for a cipher that has one.
    pub pbes2: Option<Pbes2Cipher>,
}

/// Why the oracle refuses a cipher option as it reads the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// An authenticated cipher: `AEAD ciphers not supported`.
    Aead,
    /// An XTS cipher: `XTS ciphers not supported`.
    Xts,
    /// No cipher oxi-ssl knows: `Unknown option or cipher`.
    Unknown,
}

/// The cipher `name` names, in any letter case, by name, short name, or
/// object identifier.
///
/// # Errors
///
/// The [`Refusal`] the oracle gives it.
pub fn lookup(name: &[u8]) -> Result<KeyCipher, Refusal> {
    match Lookup::find(name) {
        Lookup::Cipher(cipher) => Ok(KeyCipher {
            pem: PemCipher::from_name(cipher.name),
            pbes2: Pbes2Cipher::from_name(cipher.name),
        }),
        Lookup::Aead => Err(Refusal::Aead),
        Lookup::Xts => Err(Refusal::Xts),
        Lookup::Unknown => {
            let text = std::str::from_utf8(name).unwrap_or_default();
            if let Some(pem) = PemCipher::from_name(text) {
                return Ok(KeyCipher {
                    pem: Some(pem),
                    pbes2: None,
                });
            }
            UNWRITABLE
                .iter()
                .any(|known| known.eq_ignore_ascii_case(text))
                .then_some(KeyCipher {
                    pem: None,
                    pbes2: None,
                })
                .ok_or(Refusal::Unknown)
        }
    }
}

/// The ciphers the oracle takes here that `enc` does not run and oxi-ssl
/// writes no key under: SM4, which oxi-ssl does not implement.
const UNWRITABLE: &[&str] = &[
    "SM4",
    "SM4-CBC",
    "SM4-ECB",
    "SM4-CTR",
    "SM4-OFB",
    "SM4-CFB",
    "SM4-OFB128",
    "SM4-CFB128",
    "1.2.156.10197.1.104.1",
    "1.2.156.10197.1.104.2",
    "1.2.156.10197.1.104.3",
    "1.2.156.10197.1.104.4",
    "1.2.156.10197.1.104.7",
];

/// Says `refusal` of the cipher option `name` as `command` does, with the
/// usage line when `usage`, and returns the exit code 1. `genrsa` leaves
/// the usage line off every refusal.
pub fn refuse(
    command: &str,
    spec: &Spec,
    name: &[u8],
    refusal: Refusal,
    usage: bool,
    io: &mut Io<'_>,
) -> u8 {
    match refusal {
        Refusal::Xts if usage => {
            say!(io.stderr, command, " XTS ciphers not supported");
            usage_error(command, spec, &ParseError::Incomplete, io)
        }
        Refusal::Xts => {
            say!(io.stderr, command, " XTS ciphers not supported");
            1
        }
        Refusal::Aead if usage => {
            say!(io.stderr, command, ": AEAD ciphers not supported");
            usage_error(command, spec, &ParseError::Incomplete, io)
        }
        Refusal::Aead => {
            say!(io.stderr, command, ": AEAD ciphers not supported");
            1
        }
        Refusal::Unknown if usage => {
            usage_error(command, spec, &ParseError::UnknownCipher(name.to_vec()), io)
        }
        Refusal::Unknown => {
            say!(io.stderr, command, ": Unknown option or cipher: ", name);
            1
        }
    }
}
