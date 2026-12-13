//! `genrsa`: make an RSA key (openssl-genrsa(1)).
//!
//! As the oracle orders it: the command line is read whole and the
//! `-rand` files opened; the size is checked; the passphrase is read; the
//! output opens; and the key is made, of `numbits` bits (2,048 by default)
//! with the public exponent 65,537, or 3 with `-3`, and written as PKCS#8,
//! or with `-traditional` as PKCS#1, encrypted under a cipher option with
//! PBES2 or the traditional PEM encryption. The oracle's own refusals of
//! the command line come with or without its usage line, as here. `-primes`
//! makes a key of that many primes (RFC 8017, section 3.2) as far as the
//! size allows (`max_primes`: three from 1,024 bits, four from 4,096, five
//! from 8,192), and fails like any other generation beyond.
//!
//! oxi-ssl prints no progress characters, which the oracle draws at random
//! under `-verbose`.
//!
//! Not here: `-verbose`'s progress characters; ciphers PBES2 or the PEM
//! encryption cannot run here (`super::key_cipher`); and the provider
//! options other than `-provider default` and `base`.

use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::pkey::rsa::{F4, RsaPrivateKey};
use oxi_ssl::rand::SystemRng;

use super::key_cipher::{self, KeyCipher};
use super::params::Providers;
use super::random::{self, RandomState};
use super::usage_error;
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{Access, create_output};
use crate::keys::pass::{self, NewPassphrase, PASSWORD_FAILURE};
use crate::keys::write::{self, Encoding};
use crate::opts::{Entry, ParseError, Spec, Token, Value, integer};

pub(super) const SPEC: Spec = Spec {
    command: "genrsa",
    usage: "[options] numbits",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::Section("Input options"),
        Entry::flag("3", "(deprecated) Use 3 for the E value"),
        Entry::flag("F4", "Use the Fermat number F4 (0x10001) for the E value"),
        Entry::flag("f4", "Use the Fermat number F4 (0x10001) for the E value"),
        Entry::Section("Output options"),
        Entry::opt("out", Value::OutFile, "Output the key to specified file"),
        Entry::opt("passout", Value::Str, "Output file pass phrase source"),
        Entry::opt("primes", Value::Positive, "Specify number of primes"),
        Entry::flag("verbose", "Verbose output"),
        Entry::flag("quiet", "Terse output"),
        Entry::flag("traditional", "Use traditional format for private keys"),
        Entry::flag("", "Encrypt the output with any supported cipher"),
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
        Entry::Param("numbits", "Size of key in bits"),
    ],
};

/// The size the oracle makes without `numbits`.
const DEFAULT_BITS: usize = 2048;

/// The smallest size the oracle takes, `RSA_MIN_MODULUS_BITS`.
const MIN_BITS: usize = 512;

/// A `genrsa` command line, read before any work is done.
#[derive(Debug, Default)]
struct GenrsaRequest<'a> {
    bits: Option<usize>,
    exponent_three: bool,
    out: Option<&'a [u8]>,
    passout: Option<&'a [u8]>,
    primes: Option<i64>,
    verbose: bool,
    traditional: bool,
    cipher: Option<KeyCipher>,
    codecs: KeyCodecs,
    providers: Providers,
}

/// Runs `genrsa`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let mut random = RandomState::default();
    let code = match parse(args, &mut random, io).and_then(|request| generate(&request, io)) {
        Ok(code) | Err(code) => code,
    };
    random.finish(code, io)
}

fn fail(error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error("genrsa", &SPEC, error, io)
}

fn parse<'a>(
    args: &'a [Vec<u8>],
    random: &mut RandomState,
    io: &mut Io<'_>,
) -> Result<GenrsaRequest<'a>, u8> {
    let mut request = GenrsaRequest::default();
    let mut cipher_name = None;
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (opt, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value),
            Ok(Token::Unlisted(name)) => match cipher_name.replace(name) {
                None => continue,
                Some(first) => {
                    let error = ParseError::MultipleCiphers(first.to_vec(), name.to_vec());
                    return Err(fail(&error, io));
                }
            },
            Err(error) => return Err(fail(&error, io)),
        };
        if random.take(opt, value) {
            continue;
        }
        let value = value.unwrap_or_default();
        match opt {
            "3" => request.exponent_three = true,
            "F4" | "f4" => request.exponent_three = false,
            "out" => request.out = Some(value),
            "passout" => request.passout = Some(value),
            "primes" => request.primes = integer(value).ok(),
            "verbose" => request.verbose = true,
            "quiet" => request.verbose = false,
            "traditional" => request.traditional = true,
            "provider" => request.providers.load("genrsa", value, io)?,
            "propquery" => request.providers.query(value),
            "provparam" => {
                if let Err(line) = request.codecs.provparam(value) {
                    say!(io.stderr, "genrsa: ", line);
                    return Err(1);
                }
            }
            _ => {}
        }
    }
    let params = parser.params();
    if let [first, _, ..] = params.as_slice() {
        // The oracle names the first parameter, not the extra one.
        return Err(fail(&ParseError::Extra(first.to_vec()), io));
    }
    if let Some(&text) = params.first() {
        // Read as an `int` option, without the usage line, and refused
        // below one.
        let bits = integer(text).map_err(|error| {
            for line in error.lines() {
                say!(io.stderr, "genrsa: ", line);
            }
            1u8
        })?;
        let bits = i32::try_from(bits).map_err(|_| {
            for line in ParseError::OutOfRange(text.to_vec()).lines() {
                say!(io.stderr, "genrsa: ", line);
            }
            1u8
        })?;
        let Some(bits) = usize::try_from(bits).ok().filter(|&bits| bits > 0) else {
            say!(
                io.stderr,
                "genrsa: Invalid number of bits: ",
                bits.to_string()
            );
            return Err(1);
        };
        request.bits = Some(bits);
    }
    // The oracle reads the size, then opens the -rand files, then looks the
    // cipher up.
    random.load(io)?;
    if let Some(name) = cipher_name {
        let cipher = key_cipher::lookup(name)
            .map_err(|refusal| key_cipher::refuse("genrsa", &SPEC, name, refusal, false, io))?;
        request.cipher = Some(cipher);
    }
    Ok(request)
}

fn generate(request: &GenrsaRequest<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    let passphrases =
        pass::fetch("genrsa", None, request.passout, PASSWORD_FAILURE, io).map_err(|_| 1u8)?;
    let mut out =
        create_output(request.out, Access::Private, Some("genrsa"), io).map_err(|_| 1u8)?;
    if !request.providers.fetch() {
        say!(io.stderr, "Error initializing RSA context");
        return Err(1);
    }
    let bits = request.bits.unwrap_or(DEFAULT_BITS);
    if bits < MIN_BITS {
        say!(io.stderr, "Error setting RSA length");
        return Err(1);
    }
    let exponent: &[u8] = if request.exponent_three { &[3] } else { &F4 };
    if request.verbose {
        say!(
            io.stderr,
            "Generating RSA key with ",
            bits.to_string(),
            " bits"
        );
    }
    let primes = usize::try_from(request.primes.unwrap_or(2)).unwrap_or(0);
    let key = RsaPrivateKey::generate_multi_prime(bits, primes, exponent, &mut SystemRng).ok();
    let Some(key) = key else {
        say!(io.stderr, "genrsa: Error generating RSA key");
        return Err(1);
    };
    if request.verbose {
        let e = if request.exponent_three { 3 } else { 65537 };
        say!(
            io.stderr,
            "e is ",
            e.to_string(),
            " (0x",
            format!("{e:06X}"),
            ")"
        );
    }
    let key = PrivateKey::from(key);
    let passout = match (request.cipher, passphrases.output) {
        (Some(_), Some(passout)) => Some(passout),
        (Some(_), None) => {
            Some(pass::prompt_output(NewPassphrase::Pem, "-passout", io).ok_or(1u8)?)
        }
        (None, _) => None,
    };
    let passphrase = passout.as_deref().map(Vec::as_slice).unwrap_or_default();
    let encoded = match request.cipher {
        Some(cipher) if request.traditional => cipher
            .pem
            .and_then(|pem| write::encrypt_traditional(&key, pem, passphrase)),
        Some(cipher) => cipher.pbes2.and_then(|pbes2| {
            let encoding = Encoding {
                der: false,
                traditional: false,
                encryption: Some((pbes2, passphrase)),
            };
            write::encode_private(&key, &encoding, &request.codecs)
        }),
        None => {
            let encoding = Encoding {
                der: false,
                traditional: request.traditional,
                encryption: None,
            };
            write::encode_private(&key, &encoding, &request.codecs)
        }
    };
    let Some(encoded) = encoded else {
        return Err(1);
    };
    match out.write_all(&encoded, io.stdout) {
        Ok(()) => Ok(0),
        Err(error) => Ok(out.failed("genrsa", &error, io.stderr)),
    }
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

    #[test]
    fn refusals_follow_the_oracle_with_and_without_the_usage_line() {
        assert_eq!(
            run(&["genrsa", "-bogus"], b"").2,
            "genrsa: Unknown option or cipher: bogus\n"
        );
        assert_eq!(
            run(&["genrsa", "0"], b"").2,
            "genrsa: Invalid number of bits: 0\n"
        );
        assert_eq!(
            run(&["genrsa", "512", "1024"], b"").2,
            "genrsa: Extra option: \"512\"\ngenrsa: Use -help for summary.\n"
        );
    }

    #[test]
    fn a_key_below_512_bits_is_refused() {
        assert_eq!(
            run(&["genrsa", "511"], b""),
            (1, String::new(), "Error setting RSA length\n".to_string())
        );
    }
}
