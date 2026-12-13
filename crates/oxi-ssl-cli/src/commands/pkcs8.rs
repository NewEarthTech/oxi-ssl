//! `pkcs8`: convert a private key to PKCS#8, encrypted or not, and back
//! (openssl-pkcs8(1)).
//!
//! As the oracle orders it: the command line is read whole, the
//! passphrases are read, and the input is opened. With `-topk8` any
//! private key `pkey` reads is read and written as PKCS#8: as it is with
//! `-nocrypt`, or else encrypted under `-passout`. Without `-topk8` the
//! input must be PKCS#8, an EncryptedPrivateKeyInfo decrypted with
//! `-passin`, or with `-nocrypt` a PrivateKeyInfo, and the key is written
//! as PKCS#8 or, with `-traditional`, in its traditional form: SEC 1 for
//! EC, PKCS#1 for RSA, and nothing for a key that has none. That input is
//! PEM unless `-inform DER`, and DER output, as `i2d_PrivateKey` writes it,
//! is the traditional form of a key that has one.
//!
//! The encryption is PBES2 with PBKDF2 by default: AES-256-CBC,
//! HMAC-SHA-256, 2,048 iterations, and a 16-byte salt, each set by `-v2`,
//! `-v2prf`, `-iter` or `-noiter`, and `-saltlen`. `-scrypt` puts scrypt in
//! place of PBKDF2 with N 16,384, r 8, and p 1, and `-scrypt_N`, `-scrypt_r`,
//! and `-scrypt_p` set them; scrypt runs when all three are set. `-v1`
//! chooses a PKCS #12 scheme over Triple DES, with an 8-byte salt, by any
//! name or number the oracle's object table gives it; any other object it
//! knows is taken and fails to encrypt, and any other name is an unknown
//! PBE algorithm. `-v1` and `-v2prf` set one value, as in the oracle: the
//! last of them wins, and a PBES2 key under a `-v1` scheme fails to
//! encrypt.
//!
//! Not here: PBES2 under SM4, the PRFs over MD5 and SM3, and the PBES1
//! and PKCS #12 schemes OpenSSL 4.1 leaves to its legacy provider, which
//! the oracle refuses too; the provider options other than `-provider
//! default` and `base`.

use std::num::NonZeroU32;

use oxi_ssl::asn1::ber_to_der;
use oxi_ssl::hash::{Algorithm, scrypt};
use oxi_ssl::pkcs::pkcs12::{EncryptionScheme, Pkcs12PbeCipher, Pkcs12PbeParameters};
use oxi_ssl::pkcs::{
    EncryptedPrivateKeyInfo, KeyAlgorithm, Pbes2Cipher, Pbes2Parameters, Pbkdf2Prf, PrivateKey,
    PrivateKeyInfo, ScryptParameters,
};
use oxi_ssl::rand::{Rng, SystemRng};
use zeroize::Zeroizing;

use super::key_cipher::{self, KeyCipher};
use super::objects::{self, Object};
use super::params::Providers;
use super::random::{self, RandomState};
use super::usage_error;
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{
    Access, Input, KeySource, Output, create_output, open_input, read_secret_capped,
};
use crate::keys::pass::{self, PASSWORDS_FAILURE};
use crate::keys::write::{self, Encoding};
use crate::opts::{Entry, FileFormat, ParseError, Spec, Token, Value, integer};
use crate::stream::MAX_INPUT;

pub(super) const SPEC: Spec = Spec {
    command: "pkcs8",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::opt("v1", Value::Str, "Use PKCS#5 v1.5 and cipher"),
        Entry::opt("v2", Value::Str, "Use PKCS#5 v2.0 and cipher"),
        Entry::opt(
            "v2prf",
            Value::Str,
            "Set the PRF algorithm to use with PKCS#5 v2.0",
        ),
        Entry::Section("Input options"),
        Entry::opt("in", Value::InFile, "Input file"),
        Entry::opt("inform", Value::PemDer, "Input format (DER or PEM)"),
        Entry::opt("passin", Value::Str, "Input file pass phrase source"),
        Entry::flag("nocrypt", "Use or expect unencrypted private key"),
        Entry::Section("Output options"),
        Entry::opt("out", Value::OutFile, "Output file"),
        Entry::opt("outform", Value::PemDer, "Output format (DER or PEM)"),
        Entry::flag("topk8", "Output PKCS8 file"),
        Entry::opt("passout", Value::Str, "Output file pass phrase source"),
        Entry::flag("traditional", "use traditional format private key"),
        Entry::opt("iter", Value::Positive, "Specify the iteration count"),
        Entry::flag("noiter", "Use 1 as iteration count"),
        Entry::opt(
            "saltlen",
            Value::Positive,
            "Specify the salt length (in bytes)",
        ),
        Entry::Note("Default: 8 (For PBE1) or 16 (for PBE2)"),
        Entry::Section("Scrypt options"),
        Entry::flag("scrypt", "Use scrypt algorithm"),
        Entry::opt("scrypt_N", Value::Str, "Set scrypt N parameter"),
        Entry::opt("scrypt_r", Value::Str, "Set scrypt r parameter"),
        Entry::opt("scrypt_p", Value::Str, "Set scrypt p parameter"),
        Entry::Section("Random state options"),
        random::RAND,
        random::WRITERAND,
        Entry::Section("Provider options"),
        Entry::opt(
            "provider-path",
            Value::Str,
            "Provider load path (must be before 'provider' argument if required)",
        ),
        Entry::opt(
            "provider",
            Value::Str,
            "Provider to load (can be specified multiple times)",
        ),
        Entry::opt(
            "provparam",
            Value::Str,
            "Set a provider key-value parameter",
        ),
        Entry::opt(
            "propquery",
            Value::Str,
            "Property query used when fetching algorithms",
        ),
    ],
};

/// The salt lengths OpenSSL draws for PBES2 and for the `-v1` schemes.
const PBES2_SALT_LEN: usize = 16;
const PBE1_SALT_LEN: usize = 8;

/// OpenSSL's iteration count, `PKCS5_DEFAULT_ITER`.
const DEFAULT_ITERATIONS: NonZeroU32 = match NonZeroU32::new(2048) {
    Some(iterations) => iterations,
    None => NonZeroU32::MIN,
};

/// scrypt's cost under `-scrypt`.
const SCRYPT_DEFAULT: (u64, u64, u64) = (16384, 8, 1);

/// What `-v1` or `-v2prf` last named, the one value they share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scheme {
    /// A PKCS #12 scheme over Triple DES.
    Pkcs12(Pkcs12PbeCipher),
    /// Any other object the oracle knows by that name, which it takes and
    /// then fails to encrypt with: a scheme its default provider cannot
    /// run, a cipher, a digest, or anything else in its object table.
    Refused,
    /// A PBKDF2 PRF.
    Prf(Pbkdf2Prf),
}

/// A `pkcs8` command line, read before any work is done.
#[derive(Debug, Default)]
struct Pkcs8Request<'a> {
    input: Option<&'a [u8]>,
    /// `-inform`: PEM unless DER without `-topk8`, which otherwise reads
    /// any form when none is given.
    inform: Option<FileFormat>,
    der_in: bool,
    passin: Option<&'a [u8]>,
    nocrypt: bool,
    out: Option<&'a [u8]>,
    der_out: bool,
    topk8: bool,
    passout: Option<&'a [u8]>,
    traditional: bool,
    iterations: Option<u32>,
    salt_len: Option<usize>,
    /// `-v2`.
    cipher: Option<KeyCipher>,
    /// What `-v1` or `-v2prf` last named.
    scheme: Option<Scheme>,
    /// Whether `-v2prf` was given, which asks for PBES2 whatever comes.
    prf_given: bool,
    scrypt: (u64, u64, u64),
    codecs: KeyCodecs,
    providers: Providers,
}

/// Runs `pkcs8`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let mut random = RandomState::default();
    let code = match parse(args, &mut random, io).and_then(|request| {
        random.load(io)?;
        convert(&request, io)
    }) {
        Ok(code) | Err(code) => code,
    };
    random.finish(code, io)
}

fn fail(error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error("pkcs8", &SPEC, error, io)
}

/// A usage line of the oracle's own, then the usage hint.
fn usage_line(line: &[u8], io: &mut Io<'_>) -> u8 {
    say!(io.stderr, "pkcs8: ", line);
    fail(&ParseError::Incomplete, io)
}

fn parse<'a>(
    args: &'a [Vec<u8>],
    random: &mut RandomState,
    io: &mut Io<'_>,
) -> Result<Pkcs8Request<'a>, u8> {
    let mut request = Pkcs8Request::default();
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (opt, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value),
            Ok(Token::Unlisted(name)) => return Err(fail(&ParseError::Unknown(name.to_vec()), io)),
            Err(error) => return Err(fail(&error, io)),
        };
        if random.take(opt, value) {
            continue;
        }
        let value = value.unwrap_or_default();
        match opt {
            "v1" => {
                request.scheme =
                    Some(v1_scheme(value).ok_or_else(|| {
                        usage_line(&[b"Unknown PBE algorithm ", value].concat(), io)
                    })?)
            }
            "v2" => {
                let cipher = key_cipher::lookup(value).map_err(|refusal| {
                    key_cipher::refuse("pkcs8", &SPEC, value, refusal, true, io)
                })?;
                request.cipher = Some(cipher);
            }
            "v2prf" => {
                let prf = std::str::from_utf8(value)
                    .ok()
                    .and_then(Pbkdf2Prf::from_name)
                    .filter(|prf| !is_sha3(prf.digest()))
                    .ok_or_else(|| usage_line(&[b"Unknown PRF algorithm ", value].concat(), io))?;
                request.scheme = Some(Scheme::Prf(prf));
                request.prf_given = true;
            }
            "in" => request.input = Some(value),
            "inform" => {
                request.inform = FileFormat::parse(value).ok();
                request.der_in = request.inform == Some(FileFormat::Der);
            }
            "passin" => request.passin = Some(value),
            "nocrypt" => request.nocrypt = true,
            "out" => request.out = Some(value),
            "outform" => request.der_out = FileFormat::parse(value) == Ok(FileFormat::Der),
            "topk8" => request.topk8 = true,
            "passout" => request.passout = Some(value),
            "traditional" => request.traditional = true,
            "iter" => request.iterations = u32::try_from(integer(value).unwrap_or(1)).ok(),
            "noiter" => request.iterations = Some(1),
            "saltlen" => request.salt_len = usize::try_from(integer(value).unwrap_or(1)).ok(),
            "scrypt" => request.scrypt = SCRYPT_DEFAULT,
            "scrypt_N" => request.scrypt.0 = scrypt_value(value, io)?,
            "scrypt_r" => request.scrypt.1 = scrypt_value(value, io)?,
            "scrypt_p" => request.scrypt.2 = scrypt_value(value, io)?,
            "provider" => request.providers.load("pkcs8", value, io)?,
            "propquery" => {
                request.providers.query(value);
                request.codecs.propquery(value);
            }
            "provparam" => {
                if let Err(line) = request.codecs.provparam(value) {
                    say!(io.stderr, "pkcs8: ", line);
                    return Err(1);
                }
            }
            _ => {}
        }
    }
    if let Some(param) = parser.params().into_iter().next() {
        return Err(fail(&ParseError::Extra(param.to_vec()), io));
    }
    request.codecs.providers(&request.providers);
    Ok(request)
}

/// A scrypt parameter as the oracle reads it: a number, refused with the
/// usage line alone when it is not above zero.
fn scrypt_value(value: &[u8], io: &mut Io<'_>) -> Result<u64, u8> {
    let number = integer(value).map_err(|error| fail(&error, io))?;
    u64::try_from(number)
        .ok()
        .filter(|&number| number > 0)
        .ok_or_else(|| fail(&ParseError::Incomplete, io))
}

fn is_sha3(digest: Algorithm) -> bool {
    matches!(
        digest,
        Algorithm::Sha3_224 | Algorithm::Sha3_256 | Algorithm::Sha3_384 | Algorithm::Sha3_512
    )
}

/// The scheme `-v1` names, looked up as the oracle looks it up among the
/// objects it knows ([`objects::lookup`]): a PKCS #12 scheme over Triple
/// DES, or any other object, which it fails to encrypt with. `None` for a
/// name it does not know, which it refuses as an unknown PBE algorithm:
/// `aes128` and `des3`, a cipher's aliases and no object's names, an
/// identifier no object has, or a name in another letter case.
fn v1_scheme(value: &[u8]) -> Option<Scheme> {
    let name = std::str::from_utf8(value).ok()?;
    Some(match objects::lookup(name)? {
        Object::Oid(oid) => Pkcs12PbeCipher::ALL
            .into_iter()
            .find(|cipher| cipher.oid() == oid)
            .map_or(Scheme::Refused, Scheme::Pkcs12),
        Object::WithoutOid => Scheme::Refused,
    })
}

fn convert(request: &Pkcs8Request<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    let passphrases = pass::fetch(
        "pkcs8",
        request.passin,
        request.passout,
        PASSWORDS_FAILURE,
        io,
    )
    .map_err(|_| 1u8)?;
    let input = open_input(request.input.filter(|path| *path != b"-"), io).map_err(|_| 1u8)?;
    if request.topk8 {
        let source = KeySource {
            path: request.input,
            format: request.inform,
            description: Some("key"),
            passphrase: passphrases.input.as_deref().map(Vec::as_slice),
        };
        drop(input);
        let key = source.private_key(&request.codecs, io).map_err(|_| 1u8)?;
        // The oracle opens the output once it has the key, before it asks
        // for the passphrase, sets the scheme up, and encrypts, so each of
        // those failures leaves the file empty.
        let mut out = open_output(request, io)?;
        let encoded = if request.nocrypt {
            let encoding = Encoding {
                der: request.der_out,
                traditional: false,
                encryption: None,
            };
            write::encode_private(&key, &encoding, &request.codecs).ok_or_else(|| {
                say!(io.stderr, "Error encrypting key");
                1u8
            })?
        } else {
            encrypt(request, &key, passphrases.output, io)?
        };
        return write_output(&mut out, &encoded, io);
    }
    // A file that does not read, such as a folder, reads as nothing.
    let bytes = read_all(input, io).unwrap_or_default();
    let key = if request.nocrypt {
        plain_key(request, &bytes).ok_or_else(|| {
            say!(io.stderr, "Error decrypting key");
            1u8
        })?
    } else {
        let der = encrypted_der(request, &bytes).ok_or_else(|| {
            say!(io.stderr, "Error reading key");
            1u8
        })?;
        let passin = match passphrases.input {
            Some(passin) => passin,
            // pkcs8 asks for the password itself, naming no file.
            None => pass::prompt_password(b"Enter Password:", false, "-passin", io).ok_or_else(
                || {
                    say!(io.stderr, "Can't read Password");
                    1u8
                },
            )?,
        };
        let options = request.codecs.decode_options(KeyAlgorithm::Rsa);
        // The base provider alone has no cipher to decrypt with.
        PrivateKey::from_encrypted_der_with(&der, &passin, &options, &mut SystemRng)
            .ok()
            .filter(|_| !request.codecs.base_alone())
            .ok_or_else(|| {
                say!(io.stderr, "Error decrypting key");
                1u8
            })?
    };
    let encoded = if request.der_out {
        // DER is written as i2d_PrivateKey(3) writes it: the traditional
        // form of a key that has one, else PKCS#8.
        let encoding = Encoding {
            der: true,
            traditional: true,
            encryption: None,
        };
        write::encode_private(&key, &encoding, &request.codecs)
    } else if request.traditional {
        match key {
            PrivateKey::Ec { .. } | PrivateKey::Rsa(_) => {
                let encoding = Encoding {
                    der: request.der_out,
                    traditional: true,
                    encryption: None,
                };
                write::encode_private(&key, &encoding, &request.codecs)
            }
            _ => Some(Zeroizing::new(Vec::new())),
        }
    } else {
        let encoding = Encoding {
            der: request.der_out,
            traditional: false,
            encryption: None,
        };
        write::encode_private(&key, &encoding, &request.codecs)
    };
    // The base provider alone holds only the keys it reads alone.
    let encoded = encoded
        .filter(|_| !request.codecs.base_alone() || KeyCodecs::decodes_alone(key.algorithm()))
        .ok_or_else(|| {
            say!(io.stderr, "Error converting key");
            1u8
        })?;
    let mut out = open_output(request, io)?;
    write_output(&mut out, &encoded, io)
}

/// The whole input, in a buffer wiped on drop, up to 16 MiB: longer input
/// does not read, where the oracle reads `/dev/zero` for as long as it
/// lasts.
fn read_all(input: Input, io: &mut Io<'_>) -> Option<Zeroizing<Vec<u8>>> {
    match input {
        Input::File(file) => {
            let size = file.metadata().map_or(0, |meta| meta.len());
            read_secret_capped(file, size, MAX_INPUT).ok()
        }
        Input::Stdin { .. } => read_secret_capped(&mut io.stdin, 0, MAX_INPUT).ok(),
    }
}

/// The key of an unencrypted PrivateKeyInfo, PEM under `PRIVATE KEY` or
/// DER with `-inform DER`.
fn plain_key(request: &Pkcs8Request<'_>, bytes: &[u8]) -> Option<PrivateKey> {
    let der = if request.der_in {
        Zeroizing::new(bytes.to_vec())
    } else {
        let block = oxi_ssl::pem::decode_labeled(bytes, "PRIVATE KEY").ok()?;
        Zeroizing::new(block.contents().to_vec())
    };
    let der = ber_to_der(&der, &[(1, oxi_ssl::asn1::Tag::BIT_STRING)], 1 << 20).ok()?;
    let info = PrivateKeyInfo::from_der(&der).ok()?;
    let algorithm = KeyAlgorithm::from_oid(info.algorithm.oid())?;
    PrivateKey::from_pkcs8_with(
        &info,
        &request.codecs.decode_options(algorithm),
        &mut SystemRng,
    )
    .ok()
}

/// The DER of an EncryptedPrivateKeyInfo, PEM under `ENCRYPTED PRIVATE
/// KEY` or DER with `-inform DER`, once its container parses.
fn encrypted_der(request: &Pkcs8Request<'_>, bytes: &[u8]) -> Option<Vec<u8>> {
    let der = if request.der_in {
        bytes.to_vec()
    } else {
        oxi_ssl::pem::decode_labeled(bytes, "ENCRYPTED PRIVATE KEY")
            .ok()?
            .contents()
            .to_vec()
    };
    let canonical = EncryptedPrivateKeyInfo::ber_to_der(&der, 1 << 20).ok()?;
    EncryptedPrivateKeyInfo::from_der(&canonical).ok()?;
    Some(der)
}

/// Why the oracle fails to encrypt: when it sets the scheme up, or when
/// it encrypts under it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Setup,
    Encrypt,
}

impl Failure {
    fn say(self, io: &mut Io<'_>) -> u8 {
        match self {
            Self::Setup => say!(io.stderr, "Error setting PBE algorithm"),
            Self::Encrypt => say!(io.stderr, "Error encrypting key"),
        }
        1
    }
}

/// The key as PKCS#8 encrypted under the scheme the options set, with a
/// fresh salt and IV, as PEM or DER.
fn encrypt(
    request: &Pkcs8Request<'_>,
    key: &PrivateKey,
    passout: Option<pass::Passphrase>,
    io: &mut Io<'_>,
) -> Result<Zeroizing<Vec<u8>>, u8> {
    let passout = match passout {
        Some(passout) => passout,
        None => {
            pass::prompt_password(b"Enter Encryption Password:", true, "-passout", io).ok_or(1u8)?
        }
    };
    // The base provider alone has no cipher to set the scheme up with.
    if request.codecs.base_alone() {
        return Err(Failure::Setup.say(io));
    }
    let scheme = scheme(request).map_err(|failure| failure.say(io))?;
    let der = key
        .to_der_with(&request.codecs.encode_options(key.algorithm()))
        .map_err(|_| Failure::Encrypt.say(io))?;
    let encrypted = EncryptedPrivateKeyInfo::encrypt_with_scheme(&der, &passout, &scheme)
        .map_err(|_| Failure::Encrypt.say(io))?;
    Ok(if request.der_out {
        Zeroizing::new(encrypted)
    } else {
        write::pem_bytes(oxi_ssl::pem::encode("ENCRYPTED PRIVATE KEY", &encrypted))
    })
}

/// The scheme the options set, its salt and IV drawn fresh: scrypt when
/// N, r, and p are all set; PBES2 with PBKDF2 when `-v2` or `-v2prf` was
/// given or neither `-v1`; else `-v1`'s scheme.
fn scheme(request: &Pkcs8Request<'_>) -> Result<EncryptionScheme, Failure> {
    let iterations = request
        .iterations
        .and_then(NonZeroU32::new)
        .unwrap_or(DEFAULT_ITERATIONS);
    let (n, r, p) = request.scrypt;
    if n > 0 && r > 0 && p > 0 {
        let cipher = cipher_of(request).ok_or(Failure::Setup)?;
        let params = scrypt::Params {
            n,
            r: u32::try_from(r).map_err(|_| Failure::Setup)?,
            p: u32::try_from(p).map_err(|_| Failure::Setup)?,
        };
        // scrypt's parameters, and the memory and work they ask for, are
        // checked when the oracle sets the scheme up, against its 32 MiB; a
        // key the cipher does not take fails later, as the encryption.
        scrypt::check(&params, &ScryptParameters::limits(), cipher.key_len())
            .map_err(|_| Failure::Setup)?;
        return Ok(EncryptionScheme::Scrypt(ScryptParameters {
            salt: random_bytes(request.salt_len.unwrap_or(PBES2_SALT_LEN)),
            params,
            cipher,
            iv: random_bytes(cipher.iv_len()),
        }));
    }
    if request.cipher.is_some() || request.prf_given || request.scheme.is_none() {
        let cipher = cipher_of(request).ok_or(Failure::Setup)?;
        let prf = match request.scheme {
            None => Pbkdf2Prf::HMAC_SHA256,
            Some(Scheme::Prf(prf)) => prf,
            Some(Scheme::Pkcs12(_) | Scheme::Refused) => return Err(Failure::Encrypt),
        };
        return Ok(EncryptionScheme::Pbes2(Pbes2Parameters {
            salt: random_bytes(request.salt_len.unwrap_or(PBES2_SALT_LEN)),
            iterations,
            prf,
            cipher,
            iv: random_bytes(cipher.iv_len()),
        }));
    }
    match request.scheme {
        Some(Scheme::Pkcs12(cipher)) => Ok(EncryptionScheme::Pkcs12Pbe(Pkcs12PbeParameters {
            cipher,
            salt: random_bytes(request.salt_len.unwrap_or(PBE1_SALT_LEN)),
            iterations,
        })),
        _ => Err(Failure::Encrypt),
    }
}

/// PBES2's cipher: `-v2`'s, AES-256-CBC by default, or `None` for one with
/// no CBC object identifier.
fn cipher_of(request: &Pkcs8Request<'_>) -> Option<Pbes2Cipher> {
    match request.cipher {
        None => Some(Pbes2Cipher::Aes256Cbc),
        Some(cipher) => cipher.pbes2,
    }
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    // The system's generator fails only when the operating system's does,
    // which leaves the salt or IV zero; the key still decrypts.
    let _ = SystemRng.fill_bytes(&mut bytes);
    bytes
}

/// Opens `-out`, or stdout.
fn open_output<'a>(request: &Pkcs8Request<'a>, io: &mut Io<'_>) -> Result<Output<'a>, u8> {
    create_output(request.out, Access::Private, Some("pkcs8"), io).map_err(|_| 1u8)
}

/// Writes the encoded key to `out`.
fn write_output(out: &mut Output<'_>, encoded: &[u8], io: &mut Io<'_>) -> Result<u8, u8> {
    match out.write_all(encoded, io.stdout) {
        Ok(()) => Ok(0),
        Err(error) => Ok(out.failed("pkcs8", &error, io.stderr)),
    }
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

    #[test]
    fn v1_and_v2prf_names_are_checked_as_they_are_read() {
        assert_eq!(
            run(&["pkcs8", "-v1", "bogus", "-in", "missing.pem"], b"").2,
            "pkcs8: Unknown PBE algorithm bogus\npkcs8: Use -help for summary.\n"
        );
        assert_eq!(
            run(&["pkcs8", "-v2prf", "hmacWithSHA3-256"], b"").2,
            "pkcs8: Unknown PRF algorithm hmacWithSHA3-256\npkcs8: Use -help for summary.\n"
        );
    }

    #[test]
    fn a_scrypt_parameter_below_one_gets_the_usage_line_alone() {
        assert_eq!(
            run(&["pkcs8", "-scrypt_p", "0"], b"").2,
            "pkcs8: Use -help for summary.\n"
        );
    }

    #[test]
    fn without_topk8_the_input_must_be_encrypted_pkcs8() {
        assert_eq!(
            run(&["pkcs8", "-passin", "pass:x"], b"not a key"),
            (1, String::new(), "Error reading key\n".to_string())
        );
    }

    /// A key file past 16 MiB, and stdin past it, hold no key, as a long
    /// file of zeros and `/dev/zero` hold none for the oracle; each read
    /// stops at the bound.
    #[test]
    fn long_input_holds_no_key() {
        use crate::keys::file::flood::{self, TAKEN};

        let refused = (1, String::new(), "Error decrypting key\n".to_string());
        let key = std::fs::read("../../rust/app-cases/files/keys/ED25519.pem").expect("fixture");
        let big = flood::oversized("pkcs8", &key);
        assert_eq!(
            run(&["pkcs8", "-in", &big.name(), "-nocrypt"], b""),
            refused
        );
        #[cfg(unix)]
        assert_eq!(
            run(&["pkcs8", "-in", "/dev/zero", "-nocrypt"], b""),
            refused
        );
        let (code, out, err, taken) = flood::run(&["pkcs8", "-nocrypt"]);
        assert_eq!((code, out, err), refused);
        assert!(taken <= TAKEN, "{taken} bytes of stdin taken");
    }
}
