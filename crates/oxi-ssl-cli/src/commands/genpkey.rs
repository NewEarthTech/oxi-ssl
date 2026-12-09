//! `genpkey`: make a private key (openssl-genpkey(1)).
//!
//! The command line is read whole into a [`GenpkeyRequest`] first, so every
//! option error comes out before a key is made or a file is touched, in the
//! oracle's order: the option loop (`-provparam`, formats, a second unknown
//! option), then the missing `-algorithm`, the algorithm itself, each
//! `-pkeyopt` in turn, and the unknown option the oracle took for a cipher.
//! The key is encoded in memory before any file is opened, so a key that
//! cannot be written leaves no file behind; `-outpubkey` is written before
//! `-out`, and a file that does not open is reported without failing the
//! command, as the oracle does.
//!
//! A cipher option encrypts the key under the `-pass` passphrase, or one
//! asked for when the key is written. RSA keys take `rsa_keygen_bits`,
//! `rsa_keygen_pubexp`, and `rsa_keygen_primes`, up to the primes the size
//! allows (RFC 8017, section 3.2; `max_primes`); RSA-PSS keys
//! take those and the restrictions `rsa_pss_keygen_md`,
//! `rsa_pss_keygen_mgf1_md`, and `rsa_pss_keygen_saltlen`. DH and DHX keys
//! take a named group, by `group`, `dh_param`, or `dh_rfc5114` (1 to 3 for
//! RFC 5114's groups), and `priv_len`, which a DH key's file records.
//!
//! Not here: parameter generation (`-genparam`, `-paramfile`, and DH's
//! settings for it), and the provider and random-state options other than
//! `-provparam`.

use oxi_ssl::hash::Algorithm;
use oxi_ssl::pkcs::{KeyAlgorithm, Pbes2Cipher, Pkcs3, PrivateKey, RsaPssParameters, X942};
use oxi_ssl::pkey::rsa::{F4, RsaPrivateKey};
use oxi_ssl::pkey::{dh, ec};
use oxi_ssl::pkey::{ed448, ed25519, ml_dsa, ml_kem, slh_dsa, x448, x25519};
use oxi_ssl::rand::SystemRng;
use zeroize::Zeroizing;

use super::usage_error;
use crate::Io;
use crate::keys::codec::{EncoptError, KeyCodecs};
use crate::keys::file::{Access, create_output};
use crate::keys::pass::{self, PASSWORD_FAILURE};
use crate::keys::table::KeyType;
use crate::keys::write::{self, Encoding};
use crate::keys::{int_value, signed_magnitude, split_pkeyopt, text, text_or_hex};
use crate::opts::{Entry, FileFormat, ParseError, Spec, Token, Value};

const SPEC: Spec = Spec {
    command: "genpkey",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::opt("algorithm", Value::Str, "The public key algorithm"),
        Entry::flag("verbose", "Output status while generating keys"),
        Entry::flag("quiet", "Do not output status while generating keys"),
        Entry::opt(
            "pkeyopt",
            Value::Str,
            "Set the public key algorithm option as opt:value",
        ),
        Entry::Section("Output options"),
        Entry::opt("out", Value::OutFile, "Output (private key) file"),
        Entry::opt("outpubkey", Value::OutFile, "Output public key file"),
        Entry::opt("outform", Value::PemDer, "output format (DER or PEM)"),
        Entry::opt("encopt", Value::Str, "Private key encoder parameter"),
        Entry::opt("pass", Value::Str, "Output file pass phrase source"),
        Entry::flag("text", "Print the private key in text"),
        Entry::flag("", "Cipher to use to encrypt the key"),
        Entry::Section("Provider options"),
        Entry::opt(
            "provparam",
            Value::Str,
            "Set a provider key-value parameter",
        ),
    ],
};

/// A `genpkey` command line, read before any work is done.
#[derive(Debug, Default)]
struct GenpkeyRequest<'a> {
    /// The last `-algorithm`, as typed.
    algorithm: Option<&'a [u8]>,
    /// Every `-pkeyopt`, in order.
    pkeyopts: Vec<&'a [u8]>,
    out: Option<&'a [u8]>,
    outpubkey: Option<&'a [u8]>,
    der: bool,
    text: bool,
    verbose: bool,
    codecs: KeyCodecs,
    /// `-pass`, the source of the passphrase a cipher encrypts with.
    pass: Option<&'a [u8]>,
    /// The one option the table does not list, which the oracle tries as a
    /// cipher name once the key's options are set.
    cipher: Option<&'a [u8]>,
}

/// The longest SLH-DSA seed the oracle takes when it is set: the three
/// 32-byte seeds of the largest sets.
const SLH_DSA_SEED_ROOM: usize = 96;

/// What the `-pkeyopt` values ask of key generation.
#[derive(Debug, Default)]
pub(super) struct KeygenParams {
    /// The FIPS keygen seed of an ML-KEM, ML-DSA, or SLH-DSA key, wiped on
    /// drop. Empty asks for a random key, except for ML-KEM.
    seed: Option<Zeroizing<Vec<u8>>>,
    /// The curve of an EC key. A name the oracle does not know is taken
    /// when set and fails when the key is made, like no curve at all.
    curve: Option<ec::Curve>,
    /// The last `ec_param_enc` or `encoding` asked for anything but a
    /// named curve, which oxi-ssl does not write, or named no encoding.
    unnamed_encoding: bool,
    /// The last `point-format` named no format. A known one changes
    /// nothing: the oracle writes a new key's point uncompressed anyway.
    unknown_point_format: bool,
    /// An RSA key's modulus length, 2,048 bits unless set.
    bits: Option<u32>,
    /// An RSA key's public exponent, big-endian; 65,537 unless set.
    exponent: Option<Vec<u8>>,
    /// An RSA key's number of primes, two unless set.
    primes: Option<u32>,
    /// An RSA-PSS key's restrictions, each `None` until set.
    pss_digest: Option<Algorithm>,
    pss_mgf1: Option<Algorithm>,
    pss_salt: Option<i64>,
    /// A restriction the oracle makes the key under and then fails to
    /// write: a SHA-3 or SHAKE digest, or a salt below -1.
    unwritable: bool,
    /// A DH or DHX key's group.
    group: Option<dh::Group>,
    /// A DH or DHX key's `priv_len`; 0 and below ask for the default.
    priv_len: Option<i32>,
}

/// Runs `genpkey`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    match parse(args, io).and_then(|request| generate(&request, io)) {
        Ok(code) | Err(code) => code,
    }
}

fn parse<'a>(args: &'a [Vec<u8>], io: &mut Io<'_>) -> Result<GenpkeyRequest<'a>, u8> {
    let mut request = GenpkeyRequest::default();
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (opt, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value),
            Ok(Token::Unlisted(name)) => match request.cipher.take() {
                None => {
                    request.cipher = Some(name);
                    continue;
                }
                Some(first) => {
                    let error = ParseError::MultipleCiphers(first.to_vec(), name.to_vec());
                    return Err(fail(&error, io));
                }
            },
            Err(error) => return Err(fail(&error, io)),
        };
        let value = value.unwrap_or_default();
        match opt {
            "algorithm" => request.algorithm = Some(value),
            "pkeyopt" => request.pkeyopts.push(value),
            "out" => request.out = Some(value),
            "outpubkey" => request.outpubkey = Some(value),
            "outform" => request.der = FileFormat::parse(value) == Ok(FileFormat::Der),
            "encopt" => request.codecs.encopt(value),
            "pass" => request.pass = Some(value),
            "text" => request.text = true,
            "verbose" => request.verbose = true,
            "quiet" => request.verbose = false,
            "provparam" => {
                if let Err(line) = request.codecs.provparam(value) {
                    say!(io.stderr, "genpkey: ", line);
                    return Err(1);
                }
            }
            _ => {}
        }
    }
    if let Some(param) = parser.params().into_iter().next() {
        let error = match request.cipher.take() {
            Some(cipher) => ParseError::ExtraUnknown(cipher.to_vec(), param.to_vec()),
            None => ParseError::Extra(param.to_vec()),
        };
        return Err(fail(&error, io));
    }
    Ok(request)
}

fn fail(error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error("genpkey", &SPEC, error, io)
}

fn generate(request: &GenpkeyRequest<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    let Some(name) = request.algorithm else {
        return Err(fail(&ParseError::Incomplete, io));
    };
    let Some(key_type) = std::str::from_utf8(name).ok().and_then(KeyType::find) else {
        say!(io.stderr, "Error initializing ", name, " context");
        return Err(1);
    };
    let params = keygen_params(key_type.algorithm, &request.pkeyopts).map_err(|opt| {
        say!(io.stderr, "genpkey: Error setting ", opt, " parameter:");
        1u8
    })?;
    let cipher = match request.cipher {
        Some(name) => match write::cipher(name) {
            Some(cipher) => Some(cipher),
            None => return Err(fail(&ParseError::UnknownCipher(name.to_vec()), io)),
        },
        None => None,
    };
    let passphrases =
        pass::fetch("genpkey", None, request.pass, PASSWORD_FAILURE, io).map_err(|_| 1u8)?;
    if request.verbose {
        say!(io.stderr, "Generating ", name, " key");
    }
    let Some(key) = new_key(key_type.algorithm, &params) else {
        say!(io.stderr, "genpkey: Error generating ", name, " key");
        return Err(1);
    };
    let encoded = if params.unwritable {
        None
    } else {
        encode(&key, request, cipher, passphrases.output, io)
    };
    let Some(encoded) = encoded else {
        if let Some(EncoptError::MissingValue(text)) = request.codecs.encopt_error() {
            say!(io.stderr, "Missing encoder option value: ", text);
        }
        say!(io.stderr, "Error writing key(s)");
        return Err(1);
    };
    let mut code = 0;
    if let Some(path) = request.outpubkey {
        let public = key.public_key();
        let bytes = if request.der {
            public.to_der()
        } else {
            public.to_pem().into_bytes()
        };
        code = write_file(Some(path), "outpubkey", &bytes, io);
    }
    let mut output = encoded;
    if request.text
        && let Some(dump) = text::private_text(&key)
    {
        output = join(&output, dump.as_bytes());
    }
    Ok(code.max(write_file(request.out, "outfile", &output, io)))
}

/// Writes one of `genpkey`'s outputs, a file readable by the owner only or
/// stdout, and returns the exit code. A file that does not open is
/// reported in two lines and does not fail the command, as the oracle
/// does; a write that fails does.
fn write_file(path: Option<&[u8]>, what: &str, bytes: &[u8], io: &mut Io<'_>) -> u8 {
    match create_output(path, Access::Private, Some("genpkey"), io) {
        Ok(mut output) => match output.write_all(bytes, io.stdout) {
            Ok(()) => 0,
            Err(error) => output.failed("genpkey", &error, io.stderr),
        },
        Err(error) => {
            say!(
                io.stderr,
                "Error writing to ",
                what,
                ": '",
                path.unwrap_or_default(),
                "'. Error: ",
                super::strerror(&error)
            );
            0
        }
    }
}

/// `first` and `second` in one buffer wiped on drop.
fn join(first: &[u8], second: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut joined = Zeroizing::new(Vec::with_capacity(first.len() + second.len()));
    joined.extend_from_slice(first);
    joined.extend_from_slice(second);
    joined
}

/// The private key as PKCS#8, PEM or DER, encrypted when a cipher was
/// named, in a buffer wiped on drop. Without `-pass`, the passphrase is
/// asked for. `None` when the settings leave no form to write it in or no
/// passphrase came.
fn encode(
    key: &PrivateKey,
    request: &GenpkeyRequest<'_>,
    cipher: Option<Pbes2Cipher>,
    pass: Option<pass::Passphrase>,
    io: &mut Io<'_>,
) -> Option<Zeroizing<Vec<u8>>> {
    let pass = match (cipher, pass) {
        (Some(_), None) => Some(pass::prompt_output("-pass", io)?),
        (_, pass) => pass,
    };
    let encoding = Encoding {
        der: request.der,
        traditional: false,
        encryption: cipher.zip(pass.as_deref().map(Vec::as_slice)),
    };
    write::encode_private(key, &encoding, &request.codecs)
}

/// Whether the oracle writes an RSA-PSS key restricted to `digest`: SHA-1
/// and SHA-2 but SHA-256/192. It makes a key restricted to any other, and
/// then fails to write it.
fn pss_writable(digest: Algorithm) -> bool {
    matches!(
        digest,
        Algorithm::Sha1
            | Algorithm::Sha224
            | Algorithm::Sha256
            | Algorithm::Sha384
            | Algorithm::Sha512
            | Algorithm::Sha512_224
            | Algorithm::Sha512_256
    )
}

/// An RSA public exponent as the oracle reads it, as a big number: an
/// optional `-`, then `0x` or `0X` and hex digits, or decimal digits, at
/// least one, and anything after them ignored. Big-endian bytes, and
/// whether it is below zero.
fn exponent_value(text: &[u8]) -> Option<(bool, Vec<u8>)> {
    let (negative, rest) = match text.strip_prefix(b"-") {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (radix, digits) = match rest
        .strip_prefix(b"0x")
        .or_else(|| rest.strip_prefix(b"0X"))
    {
        Some(digits) => (16u32, digits),
        None => (10, rest),
    };
    let digits: Vec<u32> = digits
        .iter()
        .map_while(|&byte| char::from(byte).to_digit(radix))
        .collect();
    if digits.is_empty() {
        return None;
    }
    // Schoolbook: multiply the big-endian bytes by the radix and add each
    // digit. The exponent is public.
    let mut bytes = vec![0u8];
    for digit in digits {
        let mut carry = digit;
        for byte in bytes.iter_mut().rev() {
            let value = u32::from(*byte) * radix + carry;
            *byte = (value & 0xff) as u8;
            carry = value >> 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let zero = bytes.iter().all(|&byte| byte == 0);
    Some((negative && !zero, bytes))
}

/// Applies each `-pkeyopt` in order, as the oracle sets them on the key
/// generation context.
///
/// # Errors
///
/// The first value the algorithm does not take, as typed.
pub(super) fn keygen_params<'a>(
    algorithm: KeyAlgorithm,
    pkeyopts: &[&'a [u8]],
) -> Result<KeygenParams, &'a [u8]> {
    let mut params = KeygenParams::default();
    for &opt in pkeyopts {
        let (name, value) = split_pkeyopt(opt);
        let value = value.ok_or(opt)?;
        let seeded = matches!(
            algorithm,
            KeyAlgorithm::MlKem(_) | KeyAlgorithm::MlDsa(_) | KeyAlgorithm::SlhDsa(_)
        );
        let pss = algorithm == KeyAlgorithm::RsaPss;
        let rsa = pss || algorithm == KeyAlgorithm::Rsa;
        let dh = matches!(algorithm, KeyAlgorithm::Dh | KeyAlgorithm::Dhx);
        match name {
            b"hexseed" | b"seed" if seeded => {
                let seed = text_or_hex(name == b"hexseed", value).ok_or(opt)?;
                // The oracle checks a seed against the buffer that holds it
                // when the seed is set: exactly 64 bytes for ML-KEM, at most
                // 32 for ML-DSA and 96 for SLH-DSA. ML-DSA and SLH-DSA check
                // the exact length when the key is made.
                let fits = match algorithm {
                    KeyAlgorithm::MlKem(_) => seed.len() == ml_kem::SEED_LEN,
                    KeyAlgorithm::MlDsa(_) => seed.len() <= ml_dsa::ParameterSet::SEED_LEN,
                    _ => seed.len() <= SLH_DSA_SEED_ROOM,
                };
                if !fits {
                    return Err(opt);
                }
                params.seed = Some(seed);
            }
            b"ec_paramgen_curve" | b"group" if algorithm == KeyAlgorithm::Ec => {
                params.curve = std::str::from_utf8(value)
                    .ok()
                    .and_then(ec::Curve::from_name);
            }
            b"ec_param_enc" | b"encoding" if algorithm == KeyAlgorithm::Ec => {
                params.unnamed_encoding = value != b"named_curve";
            }
            b"point-format" if algorithm == KeyAlgorithm::Ec => {
                params.unknown_point_format =
                    !matches!(value, b"uncompressed" | b"compressed" | b"hybrid");
            }
            b"rsa_keygen_bits" | b"bits" if rsa => {
                let (negative, bits) = signed_magnitude(value).ok_or(opt)?;
                // The oracle keeps the low 32 bits of the number.
                let bits = (bits & u64::from(u32::MAX)) as u32;
                if negative || bits < MIN_RSA_BITS {
                    return Err(opt);
                }
                params.bits = Some(bits);
            }
            b"rsa_keygen_primes" | b"primes" if rsa => {
                let (negative, primes) = signed_magnitude(value).ok_or(opt)?;
                if negative {
                    return Err(opt);
                }
                params.primes = Some(u32::try_from(primes).unwrap_or(u32::MAX));
            }
            b"rsa_keygen_pubexp" | b"e" if rsa => {
                let (negative, exponent) = exponent_value(value).ok_or(opt)?;
                if negative {
                    return Err(opt);
                }
                params.exponent = Some(exponent);
            }
            b"rsa_pss_keygen_md" | b"digest" if pss => {
                params.pss_digest = Some(keygen_digest(value).ok_or(opt)?);
            }
            b"rsa_pss_keygen_mgf1_md" if pss => {
                params.pss_mgf1 = Some(keygen_digest(value).ok_or(opt)?);
            }
            b"rsa_pss_keygen_saltlen" if pss => {
                params.pss_salt = Some(i64::from(int_value(value).ok_or(opt)?));
            }
            b"group" | b"dh_param" if dh => {
                let group = std::str::from_utf8(value)
                    .ok()
                    .and_then(dh::Group::from_name);
                params.group = Some(group.ok_or(opt)?);
            }
            b"dh_rfc5114" if dh => {
                params.group = Some(match int_value(value) {
                    Some(1) => dh::Group::Dh1024_160,
                    Some(2) => dh::Group::Dh2048_224,
                    Some(3) => dh::Group::Dh2048_256,
                    _ => return Err(opt),
                });
            }
            b"priv_len" if dh => params.priv_len = Some(int_value(value).ok_or(opt)?),
            _ => return Err(opt),
        }
    }
    params.unwritable = [params.pss_digest, params.pss_mgf1]
        .into_iter()
        .flatten()
        .any(|digest| !pss_writable(digest))
        || params.pss_salt.is_some_and(|salt| salt < -1);
    Ok(params)
}

/// The digest an RSA-PSS restriction names: any name `dgst` takes.
fn keygen_digest(value: &[u8]) -> Option<Algorithm> {
    std::str::from_utf8(value)
        .ok()
        .and_then(Algorithm::from_name)
}

/// The smallest RSA key the oracle makes.
const MIN_RSA_BITS: u32 = 512;

/// The size of an RSA key with no `rsa_keygen_bits`.
const DEFAULT_RSA_BITS: u32 = 2048;

/// A new RSA key of the primes asked for, and an RSA-PSS key's restrictions
/// when any was set: each one not set takes its default, SHA-1 for the
/// digests and 20 bytes for the salt, and a salt of -1 is 0.
fn new_rsa(algorithm: KeyAlgorithm, params: &KeygenParams) -> Option<PrivateKey> {
    let primes = usize::try_from(params.primes.unwrap_or(2)).ok()?;
    let bits = usize::try_from(params.bits.unwrap_or(DEFAULT_RSA_BITS)).ok()?;
    let exponent = params.exponent.as_deref().unwrap_or(&F4);
    let key = RsaPrivateKey::generate_multi_prime(bits, primes, exponent, &mut SystemRng).ok()?;
    if algorithm == KeyAlgorithm::Rsa {
        return Some(key.into());
    }
    // A restriction the oracle cannot write still lets it make the key,
    // which `generate` then refuses to write.
    let restricted = !params.unwritable
        && (params.pss_digest.is_some() || params.pss_mgf1.is_some() || params.pss_salt.is_some());
    let parameters = if restricted {
        let salt = u64::try_from(params.pss_salt.unwrap_or(20).max(0)).ok()?;
        Some(
            RsaPssParameters::new(
                params.pss_digest.unwrap_or(Algorithm::Sha1),
                params.pss_mgf1.unwrap_or(Algorithm::Sha1),
                salt,
            )
            .ok()?,
        )
    } else {
        None
    };
    Some(PrivateKey::RsaPss { key, parameters })
}

/// A new DH or DHX key in the group set, of `priv_len` bits at most when
/// that is above 0, as OpenSSL makes one. A DH key's file records the
/// length as its privateValueLength; a DHX key's has no room for it.
fn new_dh(algorithm: KeyAlgorithm, params: &KeygenParams) -> Option<PrivateKey> {
    let domain = params.group?.params();
    let bits = params.priv_len.filter(|&bits| bits > 0);
    let key = match bits {
        Some(bits) => dh::PrivateKey::generate_with_private_bits(
            &domain,
            usize::try_from(bits).ok()?,
            &mut SystemRng,
        ),
        None => dh::PrivateKey::generate(&domain, &mut SystemRng),
    }
    .ok()?;
    if algorithm == KeyAlgorithm::Dhx {
        return Some(PrivateKey::Dhx(X942::new(key).ok()?));
    }
    let key = Pkcs3::new(key).ok()?;
    Some(PrivateKey::Dh(match bits {
        Some(bits) => key
            .with_private_value_length(u32::try_from(bits).ok()?)
            .ok()?,
        None => key,
    }))
}

/// A new key of `algorithm`, from the seed when one was given. `None`
/// when the seed has the wrong length, an EC key has no known curve or an
/// encoding or point format oxi-ssl does not make, or the system's
/// generator fails.
pub(super) fn new_key(algorithm: KeyAlgorithm, params: &KeygenParams) -> Option<PrivateKey> {
    let seed = params
        .seed
        .as_ref()
        .map(|seed| &seed[..])
        .filter(|seed| !seed.is_empty());
    let mut rng = SystemRng;
    let key = match algorithm {
        KeyAlgorithm::MlKem(set) => match seed {
            Some(seed) => ml_kem::DecapsulationKey::from_seed(set, seed.try_into().ok()?),
            None => ml_kem::DecapsulationKey::generate(set, &mut rng).ok()?,
        }
        .into(),
        KeyAlgorithm::MlDsa(set) => match seed {
            Some(seed) => ml_dsa::SigningKey::from_seed(set, seed.try_into().ok()?),
            None => ml_dsa::SigningKey::generate(set, &mut rng).ok()?,
        }
        .into(),
        KeyAlgorithm::SlhDsa(set) => match seed {
            Some(seed) => {
                let n = set.n();
                if seed.len() != 3 * n {
                    return None;
                }
                let (sk_seed, rest) = seed.split_at(n);
                let (sk_prf, pk_seed) = rest.split_at(n);
                slh_dsa::SigningKey::from_seeds(set, sk_seed, sk_prf, pk_seed).ok()?
            }
            None => slh_dsa::SigningKey::generate(set, &mut rng).ok()?,
        }
        .into(),
        KeyAlgorithm::X25519 => x25519::PrivateKey::generate(&mut rng).ok()?.into(),
        KeyAlgorithm::X448 => x448::PrivateKey::generate(&mut rng).ok()?.into(),
        KeyAlgorithm::Ed25519 => ed25519::SigningKey::generate(&mut rng).ok()?.into(),
        KeyAlgorithm::Ed448 => ed448::SigningKey::generate(&mut rng).ok()?.into(),
        KeyAlgorithm::Ec if params.unnamed_encoding || params.unknown_point_format => return None,
        KeyAlgorithm::Ec => ec::PrivateKey::generate(params.curve?, &mut rng)
            .ok()?
            .into(),
        KeyAlgorithm::Rsa | KeyAlgorithm::RsaPss => return new_rsa(algorithm, params),
        KeyAlgorithm::Dh | KeyAlgorithm::Dhx => return new_dh(algorithm, params),
        _ => return None,
    };
    Some(key)
}

#[cfg(test)]
mod tests {
    use oxi_ssl::hash::Algorithm;

    use super::pss_writable;
    use crate::commands::testing::run;

    /// 4.1.1 writes an RSA-PSS key restricted to SHA-1 or SHA-2, the
    /// truncated SHA-512s included, and no other (its key is random, so the
    /// corpus records only the refusals).
    #[test]
    fn pss_restrictions_are_written_for_sha1_and_sha2_alone() {
        use Algorithm::{Md5, Ripemd160, Sha1, Sha3_256, Sha256_192, Sha512_224, Sha512_256};
        for digest in [Sha1, Algorithm::Sha256, Sha512_224, Sha512_256] {
            assert!(pss_writable(digest), "{digest:?}");
        }
        for digest in [Md5, Ripemd160, Sha3_256, Sha256_192] {
            assert!(!pss_writable(digest), "{digest:?}");
        }
    }

    const ML_DSA_44_SEED: &str =
        "hexseed:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    #[test]
    fn no_algorithm_prints_only_the_hint() {
        assert_eq!(
            run(&["genpkey", "-bogus"], b""),
            (
                1,
                String::new(),
                "genpkey: Use -help for summary.\n".to_string()
            )
        );
    }

    #[test]
    fn an_unknown_algorithm_names_itself() {
        assert_eq!(
            run(&["genpkey", "-algorithm", "FOO", "-pkeyopt", "x"], b"").2,
            "Error initializing FOO context\n"
        );
    }

    #[test]
    fn pkeyopts_fail_before_the_cipher_check() {
        let (code, _, err) = run(
            &[
                "genpkey",
                "-algorithm",
                "ML-DSA-44",
                "-bogus",
                "-pkeyopt",
                "bogus:1",
            ],
            b"",
        );
        assert_eq!(
            (code, err.as_str()),
            (1, "genpkey: Error setting bogus:1 parameter:\n")
        );
        let (code, _, err) = run(&["genpkey", "-algorithm", "ML-DSA-44", "-bogus"], b"");
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "genpkey: Unknown option or cipher: bogus\ngenpkey: Use -help for summary.\n"
            )
        );
    }

    #[test]
    fn ml_kem_checks_its_seed_when_set_and_ml_dsa_when_made() {
        let kem = run(
            &[
                "genpkey",
                "-algorithm",
                "mlkem512",
                "-pkeyopt",
                "hexseed:00",
            ],
            b"",
        );
        assert_eq!(kem.2, "genpkey: Error setting hexseed:00 parameter:\n");
        let dsa = run(
            &[
                "genpkey",
                "-algorithm",
                "ml-dsa-44",
                "-pkeyopt",
                "hexseed:00",
                "-verbose",
            ],
            b"",
        );
        assert_eq!(
            dsa.2,
            "Generating ml-dsa-44 key\ngenpkey: Error generating ml-dsa-44 key\n"
        );
    }

    #[test]
    fn a_seeded_key_is_the_same_every_time() {
        let first = run(
            &[
                "genpkey",
                "-algorithm",
                "ML-DSA-44",
                "-pkeyopt",
                ML_DSA_44_SEED,
            ],
            b"",
        );
        let second = run(
            &[
                "genpkey",
                "-algorithm",
                "ML-DSA-44",
                "-pkeyopt",
                ML_DSA_44_SEED,
            ],
            b"",
        );
        assert_eq!(first.0, 0);
        assert!(
            first
                .1
                .starts_with("-----BEGIN PRIVATE KEY-----\nMIIKPgIBADAL")
        );
        assert_eq!(first, second);
    }

    #[test]
    fn an_unwritable_key_writes_nothing() {
        let (code, out, err) = run(
            &[
                "genpkey",
                "-algorithm",
                "ML-DSA-44",
                "-encopt",
                "output_formats",
            ],
            b"",
        );
        assert_eq!(
            (code, out.as_str(), err.as_str()),
            (
                1,
                "",
                "Missing encoder option value: output_formats\nError writing key(s)\n"
            )
        );
    }
}
