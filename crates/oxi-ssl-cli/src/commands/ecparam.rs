//! `ecparam`: name or read EC parameters and write them again, as text,
//! after checking them, or with a new key on them (openssl-ecparam(1)).
//!
//! As the oracle orders it: the command line is read whole and the `-rand`
//! files opened; `-list_curves` lists the curves; then the parameters are
//! the curve `-name` names or are read from `-in`, or stdin, as PEM or with
//! `-inform DER` as DER; `-check` and `-check_named` say on stderr that
//! they hold; the output opens; and the text, the parameters unless
//! `-noout`, and with `-genkey` a new SEC 1 key on the curve, its point in
//! the `-conv_form` form, are written to it.
//!
//! oxi-ssl has the NIST curves P-256, P-384, and P-521 (ADR 0012), so
//! `-list_curves` lists those three, in the oracle's layout, and `-name`
//! takes their names the oracle takes: `prime256v1` and `P-256`,
//! `secp384r1` and `P-384`, `secp521r1` and `P-521`. A named curve's
//! parameters are fixed, so both checks pass for every one oxi-ssl reads.
//!
//! Not here: explicit parameters (`-param_enc explicit`, and reading them),
//! which ADR 0012 puts out, the curves beyond the three, after 1.0, and the
//! provider options other than `-provider default` and `base`.

use oxi_ssl::pkcs::{EcParameters, PointFormat, PrivateKey};
use oxi_ssl::pkey::ec::{self, Curve};
use oxi_ssl::rand::SystemRng;
use zeroize::Zeroizing;

use super::ec::{PARAM_ENCODINGS, POINT_FORMATS, param_enc, point_format, refuse_value};
use super::params::Providers;
use super::random::{self, RandomState};
use super::usage_error;
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{Access, create_output, read_input};
use crate::keys::text;
use crate::keys::write::{self, Encoding};
use crate::opts::{Entry, FileFormat, ParseError, Spec, Token, Value};

pub(super) const SPEC: Spec = Spec {
    command: "ecparam",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::flag("list_curves", "Prints a list of all curve 'short names'"),
        Entry::flag("genkey", "Generate ec key"),
        Entry::opt("in", Value::InFile, "Input file  - default stdin"),
        Entry::opt(
            "inform",
            Value::PemDer,
            "Input format - default PEM (DER or PEM)",
        ),
        Entry::opt("out", Value::OutFile, "Output file - default stdout"),
        Entry::opt("outform", Value::PemDer, "Output format - default PEM"),
        Entry::Section("Output options"),
        Entry::flag("text", "Print the ec parameters in text form"),
        Entry::flag("noout", "Do not print the ec parameter"),
        Entry::opt(
            "param_enc",
            Value::Str,
            "Selects between named_curve and explicit EC parameter encoding",
        ),
        Entry::Section("Parameter options"),
        Entry::flag("check", "Validate the ec parameters"),
        Entry::flag(
            "check_named",
            "Check that named EC curve parameters have not been modified",
        ),
        Entry::flag(
            "no_seed",
            "If 'explicit' parameters are chosen do not use the seed",
        ),
        Entry::opt(
            "name",
            Value::Str,
            "Use the ec parameters with specified 'short name'",
        ),
        Entry::opt(
            "conv_form",
            Value::Str,
            "Specifies the point conversion form ",
        ),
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

/// The curves `-list_curves` lists, as the oracle lists them.
const CURVE_LIST: &str = "  secp384r1 : NIST/SECG curve over a 384 bit prime field\n\
                          \x20 secp521r1 : NIST/SECG curve over a 521 bit prime field\n\
                          \x20 prime256v1: X9.62/SECG curve over a 256 bit prime field\n";

/// An `ecparam` command line, read before any work is done.
#[derive(Debug, Default)]
struct EcparamRequest<'a> {
    list_curves: bool,
    genkey: bool,
    input: Option<&'a [u8]>,
    der_in: bool,
    out: Option<&'a [u8]>,
    der_out: bool,
    text: bool,
    noout: bool,
    explicit: bool,
    check: bool,
    name: Option<&'a [u8]>,
    point_format: Option<PointFormat>,
    providers: Providers,
}

/// Runs `ecparam`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let mut random = RandomState::default();
    let code = match parse(args, &mut random, io).and_then(|request| {
        random.load(io)?;
        ecparam(&request, io)
    }) {
        Ok(code) | Err(code) => code,
    };
    random.finish(code, io)
}

fn fail(error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error("ecparam", &SPEC, error, io)
}

fn parse<'a>(
    args: &'a [Vec<u8>],
    random: &mut RandomState,
    io: &mut Io<'_>,
) -> Result<EcparamRequest<'a>, u8> {
    let mut request = EcparamRequest::default();
    let mut codecs = KeyCodecs::default();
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
            "list_curves" => request.list_curves = true,
            "genkey" => request.genkey = true,
            "in" => request.input = Some(value),
            "inform" => request.der_in = FileFormat::parse(value) == Ok(FileFormat::Der),
            "out" => request.out = Some(value),
            "outform" => request.der_out = FileFormat::parse(value) == Ok(FileFormat::Der),
            "text" => request.text = true,
            "noout" => request.noout = true,
            "param_enc" => match param_enc(value) {
                Some(explicit) => request.explicit = explicit,
                None => return Err(refuse_value("ecparam", &SPEC, &PARAM_ENCODINGS, io)),
            },
            "check" | "check_named" => request.check = true,
            "name" => request.name = Some(value),
            "conv_form" => match point_format(value) {
                Some(format) => request.point_format = Some(format),
                None => return Err(refuse_value("ecparam", &SPEC, &POINT_FORMATS, io)),
            },
            "provider" => request.providers.load("ecparam", value, io)?,
            "propquery" => request.providers.query(value),
            "provparam" => {
                if let Err(line) = codecs.provparam(value) {
                    say!(io.stderr, "ecparam: ", line);
                    return Err(1);
                }
            }
            _ => {}
        }
    }
    if let Some(param) = parser.params().into_iter().next() {
        return Err(fail(&ParseError::Extra(param.to_vec()), io));
    }
    Ok(request)
}

fn ecparam(request: &EcparamRequest<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    if request.list_curves {
        let _ = io.stdout.write_all(CURVE_LIST.as_bytes());
        return Ok(0);
    }
    let curve = match request.name {
        Some(name) => std::str::from_utf8(name)
            .ok()
            .and_then(Curve::from_name)
            .filter(|_| request.providers.fetch()),
        None => Some(read(request, io)?),
    };
    let Some(curve) = curve else {
        say!(io.stderr, "unable to generate key");
        return Err(1);
    };
    if request.check {
        say!(io.stderr, "checking elliptic curve parameters: ok");
    }
    let access = if request.genkey {
        Access::Private
    } else {
        Access::Public
    };
    let mut out = create_output(request.out, access, None, io).map_err(|_| 1u8)?;
    let parameters = EcParameters::new(curve);
    let mut pieces: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    if request.text {
        pieces.push(Zeroizing::new(text::ec_parameters_text(curve).into_bytes()));
    }
    if request.explicit && !request.noout {
        say!(
            io.stderr,
            "ecparam: explicit EC parameters are not supported"
        );
        return Err(1);
    }
    if !request.noout {
        pieces.push(Zeroizing::new(if request.der_out {
            parameters.to_der()
        } else {
            parameters.to_pem().into_bytes()
        }));
    }
    if request.genkey {
        let Ok(key) = ec::PrivateKey::generate(curve, &mut SystemRng) else {
            say!(io.stderr, "unable to generate key");
            return Err(1);
        };
        let mut key = PrivateKey::from(key);
        if let (PrivateKey::Ec { point_format, .. }, Some(format)) =
            (&mut key, request.point_format)
        {
            *point_format = format;
        }
        let encoding = Encoding {
            der: request.der_out,
            traditional: true,
            encryption: None,
        };
        let Some(encoded) = write::encode_private(&key, &encoding, &KeyCodecs::default()) else {
            say!(io.stderr, "unable to write EC key");
            return Err(1);
        };
        pieces.push(encoded);
    }
    for piece in &pieces {
        if let Err(error) = out.write_all(piece, io.stdout) {
            return Ok(out.failed("ecparam", &error, io.stderr));
        }
    }
    Ok(0)
}

/// The curve the parameters of `-in`, or of stdin, name, in the `-inform`
/// format, or `Err` after the oracle's message. At most 16 MiB is read,
/// where the oracle reads `/dev/zero` as PEM for as long as it lasts.
fn read(request: &EcparamRequest<'_>, io: &mut Io<'_>) -> Result<Curve, u8> {
    let read = match request.input {
        Some(path) => std::fs::File::open(crate::opts::path(path)).and_then(|file| {
            let size = file.metadata().map_or(0, |metadata| metadata.len());
            read_input(file, size)
        }),
        None => read_input(&mut io.stdin, 0),
    };
    // Under a -propquery that matches no decoder no parameters read, nor
    // under the base provider alone, which has no key manager to hold
    // them in.
    let parameters = read
        .ok()
        .filter(|_| request.providers.decode() && request.providers.has_default())
        .map(|bytes| {
            if request.der_in {
                EcParameters::from_der(&bytes)
            } else {
                EcParameters::from_pem(&bytes)
            }
        })
        .and_then(Result::ok);
    parameters
        .map(|parameters| parameters.curve())
        .ok_or_else(|| {
            say!(
                io.stderr,
                "Unable to load parameters from ",
                request.input.unwrap_or(b"(null)")
            );
            1
        })
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

    #[test]
    fn a_curve_oxi_ssl_lacks_cannot_be_named() {
        assert_eq!(
            run(&["ecparam", "-name", "p-256", "-noout"], b""),
            (1, String::new(), "unable to generate key\n".to_string())
        );
    }

    /// An endless input is read to the 16 MiB bound and refused, where the
    /// oracle reads `/dev/zero` as PEM for as long as it lasts.
    #[cfg(unix)]
    #[test]
    fn an_endless_input_is_read_to_a_bound() {
        for args in [
            &["ecparam", "-in", "/dev/zero", "-noout"][..],
            &["ecparam", "-inform", "DER", "-in", "/dev/zero", "-noout"],
        ] {
            assert_eq!(
                run(args, b""),
                (
                    1,
                    String::new(),
                    "Unable to load parameters from /dev/zero\n".to_string()
                ),
                "{args:?}"
            );
        }
    }

    #[test]
    fn parameters_name_their_curve_in_text() {
        assert_eq!(
            run(&["ecparam", "-name", "P-384", "-text", "-noout"], b""),
            (
                0,
                "EC-Parameters: (384 bit field, 192 bit security level)\n\
                 ASN1 OID: secp384r1\nNIST CURVE: P-384\n"
                    .to_string(),
                String::new()
            )
        );
    }
}
