//! `pkeyparam`: read key parameters and write them again, as text, or after
//! checking them (openssl-pkeyparam(1)).
//!
//! The command line is read whole first. Then, as the oracle orders them:
//! the input is read, stdin without `-in` or with `-in -`, and its first
//! `DH PARAMETERS` or `X9.42 DH PARAMETERS` PEM block decoded; the `-out`
//! file is opened; and `Parameters are valid` for `-check`, the PEM block
//! unless `-noout`, and the dump for `-text` are written to it. Parameters
//! that fail `-check` give `Parameters are invalid` on stderr instead, and
//! nothing else, exit 1.
//!
//! oxi-ssl refuses most parameters OpenSSL loads and calls invalid only
//! under `-check` when it reads them (docs/research/dh-oracle.md), so
//! `-check` fails only on the prime tests: a `p` that is not prime, or not
//! a safe prime when there is no `q`.
//!
//! Not here: EC and DSA parameters, and the provider options other than
//! `-provparam`.

use std::io::Read;

use oxi_ssl::pkcs::{DecodeOptions, DhParameters, KeyAlgorithm};
use oxi_ssl::rand::SystemRng;

use super::usage_error;
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{Access, Input, create_output, open_input};
use crate::keys::text;
use crate::opts::{Entry, ParseError, Spec, Token, Value};

const SPEC: Spec = Spec {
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
            "provparam",
            Value::Str,
            "Set a provider key-value parameter",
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
}

/// The PEM labels of the parameters `pkeyparam` reads, with the algorithm
/// whose parameters each holds.
const LABELS: [(&str, KeyAlgorithm); 2] = [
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
    let mut bytes = Vec::new();
    let read = match open_input(request.input, io).map_err(|_| 1u8)? {
        Input::File(mut file) => file.read_to_end(&mut bytes),
        Input::Stdin { .. } => io.stdin.read_to_end(&mut bytes),
    };
    let Some(parameters) = read.ok().and_then(|_| decode(&bytes)) else {
        say!(io.stderr, "Error reading parameters");
        return Err(1);
    };
    let mut out = create_output(request.out, Access::Public, None, io).map_err(|_| 1u8)?;
    let mut text = String::new();
    if request.check {
        // The tests are on public values only and draw their bases from
        // the system's generator.
        if parameters.params().check(&mut SystemRng).is_err() {
            say!(io.stderr, "Parameters are invalid");
            return Err(1);
        }
        text.push_str("Parameters are valid\n");
    }
    if !request.noout {
        text.push_str(&parameters.to_pem());
    }
    if request.text {
        text.push_str(&text::dh_parameters_text(&parameters));
    }
    match out.write_all(text.as_bytes(), io.stdout) {
        Ok(()) => Ok(0),
        Err(error) => Ok(out.failed("pkeyparam", &error, io.stderr)),
    }
}

/// The parameters of the first PEM block in `bytes` that holds DH or DHX
/// parameters, as the oracle reads them: PEM only.
fn decode(bytes: &[u8]) -> Option<DhParameters> {
    oxi_ssl::pem::decode_all(bytes)
        .ok()?
        .iter()
        .find_map(|block| {
            let (_, algorithm) = LABELS.iter().find(|(label, _)| *label == block.label())?;
            DhParameters::from_der_with(*algorithm, block.contents(), &DecodeOptions::default())
                .ok()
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
