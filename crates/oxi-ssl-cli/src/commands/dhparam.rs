//! `dhparam`: read DH parameters and write them again, as text, or after
//! checking them, or give parameters of a size (openssl-dhparam(1)).
//!
//! As the oracle orders it: the command line is read whole and the `-rand`
//! files opened; then the parameters are made or read; the output opens;
//! `-check` says on stderr whether they are valid; and `-text`, then the
//! encoded parameters unless `-noout`, are written to it. `-in` names a
//! PEM file whose first block is `DH PARAMETERS` or `X9.42 DH PARAMETERS`, or
//! with `-inform DER` the DER of either; stdin without `-in`. The
//! parameters are written back in the form they were read in.
//!
//! Asked for a size, 512 to 10,000 bits, or for a generator with `-2`, `-3`
//! or `-5` (2048 bits), it generates a new safe prime with that generator,
//! as the oracle does, and records with it the private-key length OpenSSL
//! records (`oxi_ssl::pkey::dh::generated_private_bits`). It prints no
//! progress characters, which the oracle draws at random. RFC 7919
//! recommends its named groups over parameters made for one use: generating
//! as the oracle does is the choice here, and keys in a named group come
//! from `genpkey -algorithm DH -pkeyopt group:ffdhe2048`.
//!
//! Not here: DSA parameters (`-dsaparam`), which oxi-ssl does not have;
//! the provider options other than `-provider default`, `-provider-path`
//! and `-provparam`.

use oxi_ssl::pkcs::{DecodeOptions, DhParameters, KeyAlgorithm, Pkcs3};
use oxi_ssl::pkey::dh::{Params, generated_private_bits};
use oxi_ssl::rand::SystemRng;

use super::params::Providers;
use super::random::{self, RandomState};
use super::usage_error;
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{Access, Input, create_output, open_input, read_capped};
use crate::keys::text;
use crate::opts::{Entry, FileFormat, ParseError, Spec, Token, Value, integer};

pub(super) const SPEC: Spec = Spec {
    command: "dhparam",
    usage: "[options] [numbits]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::flag("check", "Check the DH parameters"),
        Entry::flag("dsaparam", "Read or generate DSA parameters, convert to DH"),
        Entry::Section("Input options"),
        Entry::opt("in", Value::InFile, "Input file"),
        Entry::opt("inform", Value::PemDer, "Input format, DER or PEM"),
        Entry::Section("Output options"),
        Entry::opt("out", Value::OutFile, "Output file"),
        Entry::opt("outform", Value::PemDer, "Output format, DER or PEM"),
        Entry::flag("text", "Print a text form of the DH parameters"),
        Entry::flag("noout", "Don't output any DH parameters"),
        Entry::flag("2", "Generate parameters using 2 as the generator value"),
        Entry::flag("3", "Generate parameters using 3 as the generator value"),
        Entry::flag("5", "Generate parameters using 5 as the generator value"),
        Entry::flag("verbose", "Verbose output"),
        Entry::flag("quiet", "Terse output"),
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
        Entry::Param(
            "numbits",
            "Number of bits if generating parameters (optional)",
        ),
    ],
};

/// A `dhparam` command line, read before any work is done.
#[derive(Debug, Default)]
struct DhparamRequest<'a> {
    input: Option<&'a [u8]>,
    der_in: bool,
    out: Option<&'a [u8]>,
    der_out: bool,
    check: bool,
    dsa: bool,
    text: bool,
    noout: bool,
    generator: Option<u8>,
    quiet: bool,
    numbits: Option<u32>,
    providers: Providers,
}

/// The size `dhparam` gives with a generator and no size.
const DEFAULT_BITS: u32 = 2048;

/// Runs `dhparam`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let mut random = RandomState::default();
    let code = match parse(args, &mut random, io).and_then(|request| {
        random.load(io)?;
        dhparam(&request, io)
    }) {
        Ok(code) | Err(code) => code,
    };
    random.finish(code, io)
}

fn fail(error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error("dhparam", &SPEC, error, io)
}

fn parse<'a>(
    args: &'a [Vec<u8>],
    random: &mut RandomState,
    io: &mut Io<'_>,
) -> Result<DhparamRequest<'a>, u8> {
    let mut request = DhparamRequest::default();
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
            "in" => request.input = Some(value),
            "inform" => request.der_in = FileFormat::parse(value) == Ok(FileFormat::Der),
            "out" => request.out = Some(value),
            "outform" => request.der_out = FileFormat::parse(value) == Ok(FileFormat::Der),
            "check" => request.check = true,
            "dsaparam" => request.dsa = true,
            "text" => request.text = true,
            "noout" => request.noout = true,
            "2" => request.generator = Some(2),
            "3" => request.generator = Some(3),
            "5" => request.generator = Some(5),
            "verbose" => request.quiet = false,
            "quiet" => request.quiet = true,
            "provider" => request.providers.load("dhparam", value, io)?,
            "provparam" => {
                if let Err(line) = codecs.provparam(value) {
                    say!(io.stderr, "dhparam: ", line);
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
        // Read as an `int` option: within 32 bits, and positive.
        let bits = integer(text).map_err(|error| fail(&error, io))?;
        let bits =
            i32::try_from(bits).map_err(|_| fail(&ParseError::OutOfRange(text.to_vec()), io))?;
        let bits = u32::try_from(bits).ok().filter(|&bits| bits > 0);
        request.numbits = Some(bits.ok_or_else(|| fail(&ParseError::Incomplete, io))?);
    }
    Ok(request)
}

fn dhparam(request: &DhparamRequest<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    let parameters = if request.generator.is_some() || request.numbits.is_some() {
        generate(request, io)?
    } else {
        read(request, io)?
    };
    let mut out = create_output(request.out, Access::Public, None, io).map_err(|_| 1u8)?;
    if request.check {
        // The tests are on public values only and draw their bases from
        // the system's generator.
        if parameters.params().check(&mut SystemRng).is_err() {
            say!(io.stderr, "Error, invalid parameters generated");
            return Err(1);
        }
        say!(io.stderr, "DH parameters appear to be ok.");
    }
    let mut bytes = Vec::new();
    if request.text {
        for line in text::dh_parameters_text(&parameters).lines() {
            bytes.extend_from_slice(b"    ");
            bytes.extend_from_slice(line.as_bytes());
            bytes.push(b'\n');
        }
    }
    if !request.noout {
        if request.der_out {
            bytes.extend_from_slice(&parameters.to_der());
        } else {
            bytes.extend_from_slice(parameters.to_pem().as_bytes());
        }
    }
    match out.write_all(&bytes, io.stdout) {
        Ok(()) => Ok(0),
        Err(error) => Ok(out.failed("dhparam", &error, io.stderr)),
    }
}

/// The parameters of `-in`, or of stdin, in the `-inform` format. Input
/// past 16 MiB holds none, where the oracle reads `/dev/zero` for as long
/// as it lasts.
fn read(request: &DhparamRequest<'_>, io: &mut Io<'_>) -> Result<DhParameters, u8> {
    let read = match open_input(request.input, io).map_err(|_| 1u8)? {
        Input::File(file) => {
            let size = file.metadata().map_or(0, |meta| meta.len());
            read_capped(file, size)
        }
        Input::Stdin { .. } => read_capped(&mut io.stdin, 0),
    };
    // The base provider alone has no key manager to hold parameters in.
    if !request.providers.has_default() {
        say!(io.stderr, "Error, unable to load parameters");
        return Err(1);
    }
    if request.dsa {
        say!(io.stderr, "Error, unable to load DSA parameters");
        return Err(1);
    }
    let parameters = read.ok().and_then(|bytes| {
        if request.der_in {
            from_der(&bytes)
        } else {
            from_pem(&bytes)
        }
    });
    parameters.ok_or_else(|| {
        say!(io.stderr, "Error, unable to load parameters");
        1
    })
}

/// The PEM labels of the parameters `dhparam` reads, with the algorithm
/// whose parameters each holds.
const LABELS: [(&str, KeyAlgorithm); 2] = [
    ("DH PARAMETERS", KeyAlgorithm::Dh),
    ("X9.42 DH PARAMETERS", KeyAlgorithm::Dhx),
];

/// The parameters of the first PEM block, which must hold them: the
/// oracle reads no further.
fn from_pem(bytes: &[u8]) -> Option<DhParameters> {
    let blocks = oxi_ssl::pem::decode_all(bytes).ok()?;
    let block = blocks.first()?;
    let (_, algorithm) = LABELS.iter().find(|(label, _)| *label == block.label())?;
    DhParameters::from_der_with(*algorithm, block.contents(), &DecodeOptions::default()).ok()
}

/// DER of PKCS #3 parameters, or failing that of X9.42 parameters.
fn from_der(bytes: &[u8]) -> Option<DhParameters> {
    LABELS.iter().find_map(|(_, algorithm)| {
        DhParameters::from_der_with(*algorithm, bytes, &DecodeOptions::default()).ok()
    })
}

fn generate(request: &DhparamRequest<'_>, io: &mut Io<'_>) -> Result<DhParameters, u8> {
    if let Some(input) = request.input {
        say!(io.stderr, "Warning, input file ", input, " ignored");
    }
    let bits = request.numbits.unwrap_or(DEFAULT_BITS);
    let kind = if request.dsa { "DSA" } else { "DH" };
    if !request.providers.has_default() {
        say!(
            io.stderr,
            format!("Error, {kind} param generation context allocation failed")
        );
        return Err(1);
    }
    if !request.quiet {
        let prime = if request.dsa { "prime" } else { "safe prime" };
        say!(
            io.stderr,
            format!("Generating {kind} parameters, {bits} bit long {prime}")
        );
    }
    let parameters = (!request.dsa)
        .then(|| {
            let bits = usize::try_from(bits).ok()?;
            let generator = u32::from(request.generator.unwrap_or(2));
            let params = Params::generate_safe_prime(bits, generator, &mut SystemRng).ok()?;
            Pkcs3::new(params)
                .and_then(|params| params.with_private_value_length(generated_private_bits(bits)))
                .ok()
        })
        .flatten()
        .map(DhParameters::Pkcs3);
    parameters.ok_or_else(|| {
        say!(
            io.stderr,
            format!("dhparam: Generating {kind} key parameters failed")
        );
        1
    })
}

#[cfg(test)]
mod tests {
    use oxi_ssl::pkcs::{DecodeOptions, DhParameters, KeyAlgorithm};
    use oxi_ssl::rand::SystemRng;

    use crate::commands::testing::run;

    /// The parameters a run wrote as PEM, read back.
    fn written(out: &str) -> DhParameters {
        let blocks = oxi_ssl::pem::decode_all(out.as_bytes()).expect("PEM");
        let block = blocks.first().expect("a block");
        assert_eq!(block.label(), "DH PARAMETERS");
        DhParameters::from_der_with(
            KeyAlgorithm::Dh,
            block.contents(),
            &DecodeOptions::default(),
        )
        .expect("parameters")
    }

    #[test]
    fn a_size_gives_a_new_safe_prime_with_the_private_length() {
        let (code, out, err) = run(&["dhparam", "-5", "520"], b"");
        assert_eq!(
            (code, err.as_str()),
            (0, "Generating DH parameters, 520 bit long safe prime\n")
        );
        let DhParameters::Pkcs3(params) = written(&out) else {
            panic!("PKCS #3 parameters");
        };
        assert_eq!(params.private_value_length(), Some(125));
        let params = params.get();
        assert_eq!((params.bits(), params.g()), (520, vec![5]));
        assert_eq!(params.check(&mut SystemRng), Ok(()));
        let (_, again, _) = run(&["dhparam", "-quiet", "520"], b"");
        assert_ne!(again, out, "a new prime each run");
    }

    /// Without a generator option the generator is 2, and the text form
    /// shows it and the private length.
    #[test]
    fn the_default_generator_is_2() {
        let (code, out, err) = run(&["dhparam", "-quiet", "-text", "-noout", "512"], b"");
        assert_eq!((code, err.as_str()), (0, ""));
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.first(), Some(&"    DH Parameters: (512 bit)"));
        assert!(lines.contains(&"    G:    2 (0x2)"), "{out}");
        assert!(
            lines.contains(&"    recommended-private-length: 125 bits"),
            "{out}"
        );
    }

    #[test]
    fn sizes_outside_512_to_10000_bits_are_refused() {
        for args in [
            &["dhparam", "-quiet", "511"][..],
            &["dhparam", "-quiet", "10001"],
            &["dhparam", "-quiet", "-dsaparam", "512"],
        ] {
            let kind = if args.contains(&"-dsaparam") {
                "DSA"
            } else {
                "DH"
            };
            assert_eq!(
                run(args, b""),
                (
                    1,
                    String::new(),
                    format!("dhparam: Generating {kind} key parameters failed\n")
                ),
                "{args:?}"
            );
        }
    }

    /// A generator alone asks for 2048 bits; DSA parameters fail before
    /// any are made, so the line shows the size without the wait.
    #[test]
    fn a_generator_alone_asks_for_2048_bits_and_ignores_the_input() {
        let (code, out, err) = run(
            &["dhparam", "-3", "-dsaparam", "-in", "missing.pem", "-noout"],
            b"",
        );
        assert_eq!(
            (code, out.as_str(), err.as_str()),
            (
                1,
                "",
                "Warning, input file missing.pem ignored\nGenerating DSA parameters, 2048 bit long prime\ndhparam: Generating DSA key parameters failed\n"
            )
        );
    }

    /// `dhparam` and `pkeyparam`: a parameter file past 16 MiB holds none,
    /// where the oracle reads a long file to its end, finding what this one
    /// starts with, and gives up at the first bytes of `/dev/zero`; stdin
    /// past the bound holds none too, and each read stops at the bound.
    #[test]
    fn long_inputs_hold_no_parameters() {
        use crate::keys::file::flood::{self, TAKEN};

        let failed = |line: &str| (1, String::new(), line.to_string());
        let check = |name: &str| {
            assert_eq!(
                run(&["dhparam", "-in", name, "-noout"], b""),
                failed("Error, unable to load parameters\n")
            );
            assert_eq!(
                run(&["pkeyparam", "-in", name, "-noout"], b""),
                failed("Error reading parameters\n")
            );
        };
        let text = std::fs::read("../../rust/app-cases/files/keys/DH.params.pem").expect("fixture");
        let big = flood::oversized("dhparam", &text);
        check(&big.name());
        #[cfg(unix)]
        check("/dev/zero");
        for (args, err) in [
            (
                &["dhparam", "-noout"][..],
                "Error, unable to load parameters\n",
            ),
            (&["pkeyparam", "-noout"], "Error reading parameters\n"),
        ] {
            let (code, out, said, taken) = flood::run(args);
            assert_eq!(
                (code, out.as_str(), said.as_str()),
                (1, "", err),
                "{args:?}"
            );
            assert!(taken <= TAKEN, "{taken} bytes of stdin taken");
        }
    }
}
