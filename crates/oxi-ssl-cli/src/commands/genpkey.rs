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
//! Not here: encrypted output (`-pass` and the cipher options), parameter
//! generation (`-genparam`, `-paramfile`), and the provider and random-state
//! options other than `-provparam`.

use oxi_ssl::pkcs::{KeyAlgorithm, PrivateKey};
use oxi_ssl::pkey::ec;
use oxi_ssl::pkey::{ed448, ed25519, ml_dsa, ml_kem, slh_dsa, x448, x25519};
use oxi_ssl::rand::SystemRng;
use zeroize::Zeroizing;

use super::usage_error;
use crate::Io;
use crate::keys::codec::{EncoptError, KeyCodecs};
use crate::keys::file::{Access, create_output};
use crate::keys::table::KeyType;
use crate::keys::{split_pkeyopt, text, text_or_hex};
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
        Entry::flag("text", "Print the private key in text"),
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
    /// The one option the table does not list, which the oracle tries as a
    /// cipher name once the key's options are set.
    cipher: Option<&'a [u8]>,
}

/// The longest SLH-DSA seed the oracle takes when it is set: the three
/// 32-byte seeds of the largest sets.
const SLH_DSA_SEED_ROOM: usize = 96;

/// What the `-pkeyopt` values ask of key generation.
#[derive(Debug, Default)]
struct KeygenParams {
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
    if let Some(cipher) = request.cipher {
        return Err(fail(&ParseError::UnknownCipher(cipher.to_vec()), io));
    }
    if request.verbose {
        say!(io.stderr, "Generating ", name, " key");
    }
    let Some(key) = new_key(key_type.algorithm, &params) else {
        say!(io.stderr, "genpkey: Error generating ", name, " key");
        return Err(1);
    };
    let Some(encoded) = encode_private(&key, request.der, &request.codecs) else {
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

/// The private key as PKCS#8, PEM or DER, in a buffer wiped on drop.
/// `None` when the settings leave no form to write it in.
pub(super) fn encode_private(
    key: &PrivateKey,
    der: bool,
    codecs: &KeyCodecs,
) -> Option<Zeroizing<Vec<u8>>> {
    if codecs.encopt_error().is_some() {
        return None;
    }
    let options = codecs.encode_options(key.algorithm());
    if der {
        key.to_der_with(&options).ok()
    } else {
        // The text moves into the byte buffer, so no copy is left behind.
        key.to_pem_with(&options)
            .ok()
            .map(|mut pem| Zeroizing::new(std::mem::take(&mut *pem).into_bytes()))
    }
}

/// Applies each `-pkeyopt` in order, as the oracle sets them on the key
/// generation context.
///
/// # Errors
///
/// The first value the algorithm does not take, as typed.
fn keygen_params<'a>(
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
            _ => return Err(opt),
        }
    }
    Ok(params)
}

/// A new key of `algorithm`, from the seed when one was given. `None`
/// when the seed has the wrong length, an EC key has no known curve or an
/// encoding or point format oxi-ssl does not make, or the system's
/// generator fails.
fn new_key(algorithm: KeyAlgorithm, params: &KeygenParams) -> Option<PrivateKey> {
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
        _ => return None,
    };
    Some(key)
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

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
