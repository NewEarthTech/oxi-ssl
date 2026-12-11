//! `pkeyparam`: read key parameters and write them again, as text, or after
//! checking them (openssl-pkeyparam(1)).
//!
//! The command line is read whole first. Then, as the oracle orders them:
//! the input is read, stdin without `-in` or with `-in -`, and its first
//! `DH PARAMETERS`, `X9.42 DH PARAMETERS`, or `EC PARAMETERS` PEM block
//! decoded; the `-out`
//! file is opened; and `Parameters are valid` for `-check`, the PEM block
//! unless `-noout`, and the dump for `-text` are written to it. Parameters
//! that fail `-check` give `Parameters are invalid` on stderr instead, and
//! nothing else, exit 1.
//!
//! oxi-ssl refuses most parameters OpenSSL loads and calls invalid only
//! under `-check` when it reads them (docs/research/dh-oracle.md), so
//! `-check` fails only on the prime tests: a `p` that is not prime, or not
//! a safe prime when there is no `q`. EC parameters name one of oxi-ssl's
//! curves, whose parameters are fixed, so they are always valid.
//!
//! Not here: explicit EC parameters, which ADR 0012 puts out, and curves
//! beyond P-256, P-384, and P-521; DSA parameters; and the provider
//! options other than `-provider default` and `base`.

use oxi_ssl::pkcs::{DecodeOptions, DhParameters, EcParameters, KeyAlgorithm};
use oxi_ssl::rand::SystemRng;

use super::params::Providers;
use super::usage_error;
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{Access, Input, create_output, open_input, read_capped};
use crate::keys::text;
use crate::opts::{Entry, ParseError, Spec, Token, Value};

pub(super) const SPEC: Spec = Spec {
    command: "pkeyparam",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::flag("check", "Check key param consistency"),
        Entry::Section("Input options"),
        Entry::opt("in", Value::InFile, "Input file"),
        Entry::Section("Output options"),
        Entry::opt("out", Value::OutFile, "Output file"),
        Entry::flag("text", "Print parameters as text"),
        Entry::flag("noout", "Don't output encoded parameters"),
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

/// A `pkeyparam` command line, read before any work is done.
#[derive(Debug, Default)]
struct PkeyparamRequest<'a> {
    input: Option<&'a [u8]>,
    out: Option<&'a [u8]>,
    check: bool,
    text: bool,
    noout: bool,
    providers: Providers,
}

/// The parameters `pkeyparam` read, and `genpkey -paramfile`.
pub(super) enum Parameters {
    Dh(DhParameters),
    Ec(EcParameters),
}

/// The PEM labels of the parameters `pkeyparam` reads, with the algorithm
/// whose parameters each holds.
pub(super) const LABELS: [(&str, KeyAlgorithm); 2] = [
    ("DH PARAMETERS", KeyAlgorithm::Dh),
    ("X9.42 DH PARAMETERS", KeyAlgorithm::Dhx),
];

/// Runs `pkeyparam`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    match parse(args, io).and_then(|request| convert(&request, io)) {
        Ok(code) | Err(code) => code,
    }
}

fn fail(error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error("pkeyparam", &SPEC, error, io)
}

fn parse<'a>(args: &'a [Vec<u8>], io: &mut Io<'_>) -> Result<PkeyparamRequest<'a>, u8> {
    let mut request = PkeyparamRequest::default();
    let mut codecs = KeyCodecs::default();
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (opt, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value),
            Ok(Token::Unlisted(name)) => return Err(fail(&ParseError::Unknown(name.to_vec()), io)),
            Err(error) => return Err(fail(&error, io)),
        };
        let value = value.unwrap_or_default();
        match opt {
            "in" => request.input = Some(value),
            "out" => request.out = Some(value),
            "check" => request.check = true,
            "text" => request.text = true,
            "noout" => request.noout = true,
            "provider" => request.providers.load("pkeyparam", value, io)?,
            "propquery" => request.providers.query(value),
            "provparam" => {
                if let Err(line) = codecs.provparam(value) {
                    say!(io.stderr, "pkeyparam: ", line);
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

fn convert(request: &PkeyparamRequest<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    // Input past 16 MiB holds no parameters, where the oracle reads
    // `/dev/zero` for as long as it lasts.
    let read = match open_input(request.input, io).map_err(|_| 1u8)? {
        Input::File(file) => {
            let size = file.metadata().map_or(0, |meta| meta.len());
            read_capped(file, size)
        }
        Input::Stdin { .. } => read_capped(&mut io.stdin, 0),
    };
    let parameters = read.ok().and_then(|bytes| decode(&bytes));
    // Decoding needs the default provider, and decoders a -propquery
    // matches.
    let decodable = request.providers.has_default() && request.providers.decode();
    let Some(parameters) = parameters.filter(|_| decodable) else {
        say!(io.stderr, "Error reading parameters");
        return Err(1);
    };
    let mut out = create_output(request.out, Access::Public, None, io).map_err(|_| 1u8)?;
    let mut text = String::new();
    if request.check {
        // The tests are on public values only and draw their bases from
        // the system's generator.
        let valid = match &parameters {
            Parameters::Dh(parameters) => parameters.params().check(&mut SystemRng).is_ok(),
            Parameters::Ec(_) => true,
        };
        if !valid {
            say!(io.stderr, "Parameters are invalid");
            return Err(1);
        }
        text.push_str("Parameters are valid\n");
    }
    if !request.noout {
        text.push_str(&match &parameters {
            Parameters::Dh(parameters) => parameters.to_pem(),
            Parameters::Ec(parameters) => parameters.to_pem(),
        });
    }
    if request.text {
        text.push_str(&match &parameters {
            Parameters::Dh(parameters) => text::dh_parameters_text(parameters),
            Parameters::Ec(parameters) => text::ec_parameters_text(parameters.curve()),
        });
    }
    match out.write_all(text.as_bytes(), io.stdout) {
        Ok(()) => Ok(0),
        Err(error) => Ok(out.failed("pkeyparam", &error, io.stderr)),
    }
}

/// The parameters of the first PEM block in `bytes` that holds DH, DHX,
/// or EC parameters, as the oracle reads them: PEM only.
pub(super) fn decode(bytes: &[u8]) -> Option<Parameters> {
    oxi_ssl::pem::decode_all(bytes)
        .ok()?
        .iter()
        .find_map(|block| {
            if block.label() == "EC PARAMETERS" {
                return EcParameters::from_der(block.contents())
                    .ok()
                    .map(Parameters::Ec);
            }
            let (_, algorithm) = LABELS.iter().find(|(label, _)| *label == block.label())?;
            DhParameters::from_der_with(*algorithm, block.contents(), &DecodeOptions::default())
                .ok()
                .map(Parameters::Dh)
        })
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

    #[test]
    fn a_file_with_no_parameters_is_refused() {
        assert_eq!(
            run(&["pkeyparam", "-noout"], b"no parameters"),
            (1, String::new(), "Error reading parameters\n".to_string())
        );
    }

    #[test]
    fn options_are_checked_first() {
        assert_eq!(
            run(&["pkeyparam", "-bogus", "-in", "missing.pem"], b"").2,
            "pkeyparam: Unknown option: -bogus\npkeyparam: Use -help for summary.\n"
        );
        assert_eq!(
            run(&["pkeyparam", "extra"], b"").2,
            "pkeyparam: Extra option: \"extra\"\npkeyparam: Use -help for summary.\n"
        );
    }
}
