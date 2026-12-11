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
//! RFC 5114's groups), and `priv_len`, which a DH key's file records; they
//! take the parameter generation settings too, which a key ignores.
//!
//! `-genparam` writes parameters instead, always PEM, to a file anyone may
//! read: an EC curve's name; a DH or DHX named group; or new parameters, a
//! DH safe prime with `pbits` and its generator, or DHX parameters by FIPS
//! 186-2 or FIPS 186-4 with `pbits`, `qbits`, `digest`, `seed`, and
//! `gindex` (oxi_ssl::pkey::dh::Params::generate_fips186). `-paramfile`
//! reads DH, DHX, or EC parameters, as the oracle reads them while it reads
//! the command line, and makes a key on them.
//!
//! The provider options are read as ADR 0012 places them
//! ([`Providers::take`]): with the default provider unloaded
//! (`-provider base` alone) or a `-propquery` that names no property of
//! it, an `-algorithm` fails to start, as the oracle's does. The
//! `properties` key parameter is a query too: Ed25519, Ed448, ML-KEM,
//! ML-DSA and SLH-DSA keys are not made under one that matches no
//! algorithm, and X25519, X448, RSA-PSS and DHX keys take it and change
//! nothing.
//!
//! `-rand` checks its files and `-writerand` writes fresh random bytes as
//! the command ends ([`RandomState`]), and `-config` is read for its syntax
//! where it comes on the line ([`super::load_config`]).
//!
//! Not here: explicit EC parameters.

use oxi_ssl::hash::Algorithm;
use oxi_ssl::pkcs::{
    DecodeOptions, DhParameters, EcParameters, Error as PkcsError, KeyAlgorithm, Pkcs3, PrivateKey,
    RsaPssParameters, X942,
};
use oxi_ssl::pkey::rsa::{F4, RsaPrivateKey};
use oxi_ssl::pkey::{dh, ec};
use oxi_ssl::pkey::{ed448, ed25519, ml_dsa, ml_kem, slh_dsa, x448, x25519};
use oxi_ssl::rand::SystemRng;
use zeroize::Zeroizing;

use super::key_cipher::{self, KeyCipher};
use super::params::{self, Providers};
use super::pkeyparam::{self, Parameters};
use super::random::{self, RandomState};
use super::usage_error;
use crate::Io;
use crate::keys::codec::{EncoptError, KeyCodecs};
use crate::keys::file::{Access, create_output, read_input};
use crate::keys::pass::{self, NewPassphrase, PASSWORD_FAILURE};
use crate::keys::table::KeyType;
use crate::keys::write::{self, Encoding};
use crate::keys::{int_value, signed_magnitude, split_pkeyopt, text, text_or_hex};
use crate::opts::{Entry, FileFormat, ParseError, Spec, Token, Value};

pub(super) const SPEC: Spec = Spec {
    command: "genpkey",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::opt("paramfile", Value::InFile, "Parameters file"),
        Entry::opt("algorithm", Value::Str, "The public key algorithm"),
        Entry::flag("verbose", "Output status while generating keys"),
        Entry::flag("quiet", "Do not output status while generating keys"),
        Entry::opt(
            "pkeyopt",
            Value::Str,
            "Set the public key algorithm option as opt:value",
        ),
        Entry::opt(
            "config",
            Value::InFile,
            "Load a configuration file (this may load modules)",
        ),
        Entry::Section("Output options"),
        Entry::opt("out", Value::OutFile, "Output (private key) file"),
        Entry::opt("outpubkey", Value::OutFile, "Output public key file"),
        Entry::opt("outform", Value::PemDer, "output format (DER or PEM)"),
        Entry::opt("encopt", Value::Str, "Private key encoder parameter"),
        Entry::opt("pass", Value::Str, "Output file pass phrase source"),
        Entry::flag("genparam", "Generate parameters, not key"),
        Entry::flag("text", "Print the private key in text"),
        Entry::flag("", "Cipher to use to encrypt the key"),
        Entry::Section("Provider options"),
        params::PROVIDER_PATH,
        params::PROVIDER,
        params::PROVPARAM,
        params::PROPQUERY,
        Entry::Section("Random state options"),
        random::RAND,
        random::WRITERAND,
        Entry::Text("Order of options may be important!  See the documentation."),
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
    /// Every `-paramfile`, in order; the last read wins.
    paramfiles: Vec<&'a [u8]>,
    genparam: bool,
    providers: Providers,
    random: RandomState,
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
    /// The last `properties` set matches none of the default provider's
    /// algorithms, so the key is not made.
    unmatched_properties: bool,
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
    /// The settings of DH and DHX parameter generation, which a key made
    /// in a named group ignores.
    paramgen: Paramgen,
}

/// How DH and DHX parameters are generated (EVP_PKEY-DH(7)).
#[derive(Debug, Default)]
pub(super) struct Paramgen {
    /// `pbits` or `dh_paramgen_prime_len`, any 64-bit length, which the
    /// generation refuses past the longest it makes.
    pbits: Option<u64>,
    /// DHX: `qbits` or `dh_paramgen_subprime_len`, as `pbits`.
    qbits: Option<u64>,
    /// DH: `safeprime-generator` or `dh_paramgen_generator`.
    generator: Option<i32>,
    /// `type` or `dh_paramgen_type`.
    kind: Option<ParamgenKind>,
    /// DHX: `digest`, a name looked up when the parameters are made.
    digest: Option<Vec<u8>>,
    /// DHX: `gindex`.
    gindex: Option<i32>,
    /// DHX: `seed` or `hexseed`.
    seed: Option<Vec<u8>>,
}

/// The `type` of DH and DHX parameter generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParamgenKind {
    /// DH: a safe prime.
    Generator,
    /// DHX: FIPS 186-2's method, the default.
    Fips186_2,
    /// DHX: FIPS 186-4's.
    Fips186_4,
    /// A named group by the length asked for.
    Group,
}

/// Runs `genpkey`. `-writerand` is written as it ends, however it ends.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let mut request = GenpkeyRequest::default();
    let code = match parse(args, &mut request, io).and_then(|()| generate(&request, io)) {
        Ok(code) | Err(code) => code,
    };
    request
        .random
        .finish_from(request.providers.has_default(), code, io)
}

/// Reads the command line into `request`, loading `-config` where it
/// comes, as the oracle does, and the `-rand` files once the line is read.
fn parse<'a>(
    args: &'a [Vec<u8>],
    request: &mut GenpkeyRequest<'a>,
    io: &mut Io<'_>,
) -> Result<(), u8> {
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
        if request.random.take(opt, value) {
            continue;
        }
        let value = value.unwrap_or_default();
        match opt {
            "config" => super::load_config(SPEC.command, value, io)?,
            "algorithm" => request.algorithm = Some(value),
            // The oracle refuses a parameters file once -genparam is set.
            "paramfile" if request.genparam => return Err(fail(&ParseError::Incomplete, io)),
            "paramfile" => request.paramfiles.push(value),
            "genparam" => request.genparam = true,
            "pkeyopt" => request.pkeyopts.push(value),
            "out" => request.out = Some(value),
            "outpubkey" => request.outpubkey = Some(value),
            "outform" => request.der = FileFormat::parse(value) == Ok(FileFormat::Der),
            "encopt" => request.codecs.encopt(value),
            "pass" => request.pass = Some(value),
            "text" => request.text = true,
            "verbose" => request.verbose = true,
            "quiet" => request.verbose = false,
            "provider" | "propquery" | "provider-path" => {
                request.providers.take(SPEC.command, opt, value, io)?;
            }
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
    request
        .random
        .load_into(request.providers.has_default(), io)
}

fn fail(error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error("genpkey", &SPEC, error, io)
}

/// What the key or parameters are made from.
enum Source<'a> {
    /// `-algorithm`, as typed, and its table row.
    Algorithm(&'a [u8], KeyType),
    /// What `-paramfile` read.
    File(ParamFile),
}

/// What a `-paramfile` holds.
enum ParamFile {
    /// Parameters a key is made on.
    Usable(Parameters),
    /// DH or DHX parameters whose structure reads but whose values do not
    /// hold, which the oracle reads and refuses only when it makes the
    /// key: `p` of more than 10,000 bits or fewer than 512, an even `p`, a
    /// `g` outside the subgroup, a `q` that does not divide `p - 1`, and
    /// the checks oxi-ssl adds (docs/research/genpkey-params.md).
    Unusable(KeyAlgorithm),
}

fn generate(request: &GenpkeyRequest<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    let file = read_paramfiles(request, io)?;
    let source = match (file, request.algorithm) {
        (Some(_), Some(_)) => {
            say!(io.stderr, "Algorithm already set!");
            return Err(1);
        }
        (Some(parameters), None) => Source::File(parameters),
        (None, None) => return Err(fail(&ParseError::Incomplete, io)),
        (None, Some(name)) => {
            let key_type = std::str::from_utf8(name).ok().and_then(KeyType::find);
            // RSA keys have no parameters to generate.
            let rsa = |key_type: &KeyType| {
                matches!(key_type.algorithm, KeyAlgorithm::Rsa | KeyAlgorithm::RsaPss)
            };
            match key_type {
                Some(key_type)
                    if request.providers.fetch() && !(request.genparam && rsa(key_type)) =>
                {
                    Source::Algorithm(name, *key_type)
                }
                _ => {
                    say!(io.stderr, "Error initializing ", name, " context");
                    return Err(1);
                }
            }
        }
    };
    let algorithm = match &source {
        Source::Algorithm(_, key_type) => key_type.algorithm,
        Source::File(ParamFile::Usable(Parameters::Dh(parameters))) => parameters.algorithm(),
        Source::File(ParamFile::Usable(Parameters::Ec(_))) => KeyAlgorithm::Ec,
        Source::File(ParamFile::Unusable(algorithm)) => *algorithm,
    };
    let params = if request.genparam {
        paramgen_params(algorithm, &request.pkeyopts)
    } else {
        keygen_params(algorithm, &request.pkeyopts)
    }
    .map_err(|opt| {
        say!(io.stderr, "genpkey: Error setting ", opt, " parameter:");
        1u8
    })?;
    // An authenticated or XTS cipher is refused by its kind, and any
    // other the oracle takes fails when the key is written.
    let cipher = match request.cipher {
        Some(name) => Some(
            key_cipher::lookup(name)
                .map_err(|refusal| key_cipher::refuse("genpkey", &SPEC, name, refusal, true, io))?,
        ),
        None => None,
    };
    if request.genparam && cipher.is_some() {
        say!(io.stderr, "Cannot use cipher with -genparam option");
        return Err(fail(&ParseError::Incomplete, io));
    }
    let passphrases =
        pass::fetch("genpkey", None, request.pass, PASSWORD_FAILURE, io).map_err(|_| 1u8)?;
    let name = match source {
        Source::Algorithm(name, _) if request.genparam => {
            return write_params(request, name, algorithm, &params, io);
        }
        Source::File(_) if request.genparam => {
            say!(
                io.stderr,
                "genpkey: Generating asymmetric key parameters failed"
            );
            return Err(1);
        }
        Source::Algorithm(name, _) => name,
        Source::File(_) => b"asymmetric",
    };
    if request.verbose && matches!(source, Source::Algorithm(..)) {
        say!(io.stderr, "Generating ", name, " key");
    }
    let key = match &source {
        Source::Algorithm(..) => new_key(algorithm, &params),
        Source::File(parameters) => key_on(parameters),
    };
    let Some(key) = key else {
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
        code = write_file(Some(path), "outpubkey", &bytes, Access::Private, io);
    }
    let mut output = encoded;
    if request.text
        && let Some(dump) = text::private_text(&key)
    {
        output = join(&output, dump.as_bytes());
        // A key on X9.42 parameters with validationParms writes none, and
        // the oracle's dump of it still ends with their counter.
        if let Source::File(ParamFile::Usable(Parameters::Dh(parameters @ DhParameters::X942(_)))) =
            &source
            && let Some(counter) = text::dh_parameters_text(parameters)
                .lines()
                .find(|line| line.starts_with("pcounter: "))
        {
            output = join(&output, format!("{counter}\n").as_bytes());
        }
    }
    Ok(code.max(write_file(
        request.out,
        "outfile",
        &output,
        Access::Private,
        io,
    )))
}

/// Reads each `-paramfile` in turn, as the oracle reads them with the
/// command line, and keeps the last: `Can't open parameter file F` for a
/// file that does not open, and `Error reading parameter file F` for one
/// that holds no PEM DH, DHX, or EC parameters, a folder included. A file
/// is read up to [`MAX_INPUT`](crate::stream::MAX_INPUT) bytes, so that
/// `/dev/zero` holds no parameters; the oracle gives up on it after 8 MB.
fn read_paramfiles(request: &GenpkeyRequest<'_>, io: &mut Io<'_>) -> Result<Option<ParamFile>, u8> {
    let mut found = None;
    for &path in &request.paramfiles {
        let Ok(file) = std::fs::File::open(crate::opts::path(path)) else {
            say!(io.stderr, "Can't open parameter file ", path);
            return Err(1);
        };
        // Under a -propquery that matches no decoder no parameters read.
        let read = read_input(file, 0)
            .ok()
            .filter(|_| request.providers.decode());
        let Some(parameters) = read.and_then(|bytes| decode_paramfile(&bytes)) else {
            say!(io.stderr, "Error reading parameter file ", path);
            return Err(1);
        };
        found = Some(parameters);
    }
    Ok(found)
}

/// The parameters of a `-paramfile`: the first PEM block of usable
/// parameters, else the first DH or DHX block whose structure reads, or
/// `None`.
fn decode_paramfile(bytes: &[u8]) -> Option<ParamFile> {
    if let Some(parameters) = pkeyparam::decode(bytes) {
        return Some(ParamFile::Usable(parameters));
    }
    oxi_ssl::pem::decode_all(bytes)
        .ok()?
        .iter()
        .find_map(|block| {
            let (_, algorithm) = pkeyparam::LABELS
                .iter()
                .find(|(label, _)| *label == block.label())?;
            match DhParameters::from_der_with(
                *algorithm,
                block.contents(),
                &DecodeOptions::default(),
            ) {
                Err(PkcsError::InvalidParameters | PkcsError::Dh(_)) => {
                    Some(ParamFile::Unusable(*algorithm))
                }
                _ => None,
            }
        })
}

/// A key on the parameters `-paramfile` read. A DH key ignores the file's
/// privateValueLength, and a DHX key carries the file's `j` but not its
/// validationParms, as the oracle's do. A DHX key is made only on a named
/// group or with a `q` of 160, 224, or 256 bits, the lengths of FIPS
/// 186-4's parameter sets, as the oracle makes it.
fn key_on(parameters: &ParamFile) -> Option<PrivateKey> {
    let ParamFile::Usable(parameters) = parameters else {
        return None;
    };
    let mut rng = SystemRng;
    Some(match parameters {
        Parameters::Dh(DhParameters::Pkcs3(params)) => {
            PrivateKey::Dh(Pkcs3::new(dh::PrivateKey::generate(params.get(), &mut rng).ok()?).ok()?)
        }
        Parameters::Dh(DhParameters::X942(params)) => {
            let params_q = params.get().q().unwrap_or_default();
            let q_bits = params_q
                .first()
                .map_or(0, |&top| 8 * params_q.len() - top.leading_zeros() as usize);
            if params.get().group().is_none() && !matches!(q_bits, 160 | 224 | 256) {
                return None;
            }
            PrivateKey::Dhx(
                params
                    .key(dh::PrivateKey::generate(params.get(), &mut rng).ok()?)
                    .ok()?,
            )
        }
        Parameters::Ec(params) => ec::PrivateKey::generate(params.curve(), &mut rng)
            .ok()?
            .into(),
    })
}

/// `-genparam`: the parameters of `algorithm`, PEM whatever `-outform`
/// says, then their dump with `-text`. `-outpubkey` gets an empty file.
/// Neither file is private, and one that does not open is reported with
/// no command name and does not fail the command.
fn write_params(
    request: &GenpkeyRequest<'_>,
    name: &[u8],
    algorithm: KeyAlgorithm,
    params: &KeygenParams,
    io: &mut Io<'_>,
) -> Result<u8, u8> {
    let made = match algorithm {
        KeyAlgorithm::Ec if !params.unnamed_encoding => params.curve.map(|curve| {
            (
                EcParameters::new(curve).to_pem(),
                text::ec_parameters_text(curve),
            )
        }),
        KeyAlgorithm::Ec => None,
        KeyAlgorithm::Dh | KeyAlgorithm::Dhx => new_dh_params(algorithm, params),
        _ => {
            say!(io.stderr, "Error writing key(s)");
            return Err(1);
        }
    };
    let Some((pem, dump)) = made else {
        say!(
            io.stderr,
            "genpkey: Generating ",
            name,
            " key parameters failed"
        );
        return Err(1);
    };
    let mut code = 0;
    if let Some(path) = request.outpubkey {
        code = write_file_as(Some(path), "outpubkey", b"", Access::Public, None, io);
    }
    let mut output = pem.into_bytes();
    if request.text {
        output.extend_from_slice(dump.as_bytes());
    }
    Ok(code.max(write_file_as(
        request.out,
        "outfile",
        &output,
        Access::Public,
        None,
        io,
    )))
}

/// The PEM and dump of DH or DHX parameters: a named group's, when one is
/// set or the generation type is `group` (an ffdhe group of `pbits` bits);
/// else new parameters, a DH safe prime or DHX parameters by FIPS 186.
fn new_dh_params(algorithm: KeyAlgorithm, params: &KeygenParams) -> Option<(String, String)> {
    let paramgen = &params.paramgen;
    let pbits = usize::try_from(paramgen.pbits.unwrap_or(DEFAULT_DH_BITS)).ok()?;
    let group = match (params.group, paramgen.kind) {
        (Some(group), _) => Some(group),
        (None, Some(ParamgenKind::Group)) => Some(ffdhe_group(pbits)?),
        (None, _) => None,
    };
    let dhx = algorithm == KeyAlgorithm::Dhx;
    if let Some(group) = group {
        let parameters = if dhx {
            DhParameters::X942(X942::new(group.params()).ok()?)
        } else {
            DhParameters::Pkcs3(Pkcs3::new(group.params()).ok()?)
        };
        return Some((parameters.to_pem(), text::dh_parameters_text(&parameters)));
    }
    if !dhx {
        let generator = u32::try_from(paramgen.generator.unwrap_or(2)).ok()?;
        let generated = dh::Params::generate_safe_prime(pbits, generator, &mut SystemRng).ok()?;
        let parameters = DhParameters::Pkcs3(
            Pkcs3::new(generated)
                .ok()?
                .with_private_value_length(dh::generated_private_bits(pbits))
                .ok()?,
        );
        return Some((parameters.to_pem(), text::dh_parameters_text(&parameters)));
    }
    let digest = match &paramgen.digest {
        Some(name) => Some(
            std::str::from_utf8(name)
                .ok()
                .and_then(Algorithm::from_name)?,
        ),
        None => None,
    };
    // An index of -1 is taken as 0; the generator uses its low byte, and
    // the dump prints it whole.
    let gindex = paramgen
        .gindex
        .map(|index| if index == -1 { 0 } else { index });
    let request = dh::Fips186Request {
        method: if paramgen.kind == Some(ParamgenKind::Fips186_4) {
            dh::Fips186Method::Fips186_4
        } else {
            dh::Fips186Method::Fips186_2
        },
        pbits,
        qbits: match paramgen.qbits {
            None | Some(0) => DEFAULT_DHX_QBITS,
            Some(qbits) => usize::try_from(qbits).ok()?,
        },
        digest,
        seed: paramgen.seed.as_deref(),
        gindex: gindex.map(|index| (index & 0xff) as u8),
    };
    let generated = dh::Params::generate_fips186(&request, &mut SystemRng).ok()?;
    let parameters = DhParameters::X942(
        X942::with_validation(generated.params, &generated.seed, generated.counter).ok()?,
    );
    // The dump the oracle prints of parameters it has just made also
    // names the generator's index, when one was set, and its h.
    let mut dump = text::dh_parameters_text(&parameters);
    if let Some(index) = gindex
        && let Some(at) = dump.find("pcounter: ")
    {
        dump.insert_str(at, &format!("gindex: {index}\n"));
    }
    if let Some(h) = generated.h {
        dump.push_str(&format!("h: {h}\n"));
    }
    Some((parameters.to_pem(), dump))
}

/// The ffdhe group of `bits` bits, which a `group` generation type with no
/// group named picks.
fn ffdhe_group(bits: usize) -> Option<dh::Group> {
    Some(match bits {
        2048 => dh::Group::Ffdhe2048,
        3072 => dh::Group::Ffdhe3072,
        4096 => dh::Group::Ffdhe4096,
        6144 => dh::Group::Ffdhe6144,
        8192 => dh::Group::Ffdhe8192,
        _ => return None,
    })
}

/// The length of new DH and DHX parameters when `pbits` is unset.
const DEFAULT_DH_BITS: u64 = 2048;

/// The length of a DHX `q` when `qbits` is unset or 0.
const DEFAULT_DHX_QBITS: usize = 224;

/// Writes one of `genpkey`'s outputs, a file with `access` or stdout, and
/// returns the exit code. A file that does not open is reported in two
/// lines and does not fail the command, as the oracle does; a write that
/// fails does.
fn write_file(
    path: Option<&[u8]>,
    what: &str,
    bytes: &[u8],
    access: Access,
    io: &mut Io<'_>,
) -> u8 {
    write_file_as(path, what, bytes, access, Some("genpkey"), io)
}

/// [`write_file`], with `command` before the line that says a file does not
/// open, or none.
fn write_file_as(
    path: Option<&[u8]>,
    what: &str,
    bytes: &[u8],
    access: Access,
    command: Option<&str>,
    io: &mut Io<'_>,
) -> u8 {
    match create_output(path, access, command, io) {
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
    cipher: Option<KeyCipher>,
    pass: Option<pass::Passphrase>,
    io: &mut Io<'_>,
) -> Option<Zeroizing<Vec<u8>>> {
    let pass = match (cipher, pass) {
        (Some(_), None) => Some(pass::prompt_output(NewPassphrase::Plain, "-pass", io)?),
        (_, pass) => pass,
    };
    // PKCS#8 is encrypted with PBES2, so a cipher without it fails here.
    let pbes2 = match cipher {
        Some(cipher) => Some(cipher.pbes2?),
        None => None,
    };
    let encoding = Encoding {
        der: request.der,
        traditional: false,
        encryption: pbes2.zip(pass.as_deref().map(Vec::as_slice)),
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
    context_params(algorithm, pkeyopts, false)
}

/// Applies each `-pkeyopt` as the oracle sets them on the context `-genparam`
/// generates with, which also takes the older `dh_paramgen_` names of DH's
/// generation settings, as [`keygen_params`] applies them.
///
/// # Errors
///
/// The first value the algorithm does not take, as typed.
fn paramgen_params<'a>(
    algorithm: KeyAlgorithm,
    pkeyopts: &[&'a [u8]],
) -> Result<KeygenParams, &'a [u8]> {
    context_params(algorithm, pkeyopts, true)
}

fn context_params<'a>(
    algorithm: KeyAlgorithm,
    pkeyopts: &[&'a [u8]],
    paramgen: bool,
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
        let dhx = algorithm == KeyAlgorithm::Dhx;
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
            b"pbits" if dh => {
                params.paramgen.pbits = Some(non_negative(value).ok_or(opt)?);
            }
            b"dh_paramgen_prime_len" if dh && paramgen => {
                params.paramgen.pbits = Some(non_negative(value).ok_or(opt)?);
            }
            b"qbits" if dhx => {
                params.paramgen.qbits = Some(non_negative(value).ok_or(opt)?);
            }
            b"dh_paramgen_subprime_len" if dhx && paramgen => {
                params.paramgen.qbits = Some(non_negative(value).ok_or(opt)?);
            }
            b"safeprime-generator" if dh && !dhx => {
                params.paramgen.generator = Some(int_value(value).ok_or(opt)?);
            }
            b"dh_paramgen_generator" if dh && !dhx && paramgen => {
                params.paramgen.generator = Some(int_value(value).ok_or(opt)?);
            }
            b"type" if dh => {
                params.paramgen.kind = Some(match (value, dhx) {
                    (b"generator" | b"default", false) => ParamgenKind::Generator,
                    (b"fips186_2" | b"default", true) => ParamgenKind::Fips186_2,
                    (b"fips186_4", true) => ParamgenKind::Fips186_4,
                    (b"group", _) => ParamgenKind::Group,
                    _ => return Err(opt),
                });
            }
            b"dh_paramgen_type" if dh && paramgen => {
                params.paramgen.kind = Some(match (int_value(value).ok_or(opt)?, dhx) {
                    (0, false) => ParamgenKind::Generator,
                    (1, true) => ParamgenKind::Fips186_2,
                    (2, true) => ParamgenKind::Fips186_4,
                    (3, _) => ParamgenKind::Group,
                    _ => return Err(opt),
                });
            }
            b"digest" if dhx => params.paramgen.digest = Some(value.to_vec()),
            b"gindex" if dhx => params.paramgen.gindex = Some(int_value(value).ok_or(opt)?),
            b"seed" | b"hexseed" if dhx => {
                params.paramgen.seed =
                    Some(text_or_hex(name == b"hexseed", value).ok_or(opt)?.to_vec());
            }
            // The counter is taken and changes nothing: generation finds
            // its own.
            b"pcounter" if dhx => {
                int_value(value).ok_or(opt)?;
            }
            // These match the query against the default provider's
            // algorithms when the key is made, the last one set counting.
            b"properties"
                if seeded || matches!(algorithm, KeyAlgorithm::Ed25519 | KeyAlgorithm::Ed448) =>
            {
                params.unmatched_properties = !super::params::matches_default(value);
            }
            // These take a query and change nothing.
            b"properties"
                if dhx || matches!(algorithm, KeyAlgorithm::X25519 | KeyAlgorithm::X448) || pss => {
            }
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

/// A length that may not be negative, read as the oracle reads integers,
/// up to 2^64 - 1.
fn non_negative(value: &[u8]) -> Option<u64> {
    match signed_magnitude(value)? {
        (false, length) | (true, length @ 0) => Some(length),
        (true, _) => None,
    }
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
    if params.unmatched_properties {
        return None;
    }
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

    fn keys_fixture(name: &str) -> String {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("rust")
            .join("app-cases")
            .join("files")
            .join("keys")
            .join(name)
            .to_string_lossy()
            .into_owned()
    }

    /// A parameter file that never ends holds no parameters: it is read up
    /// to 16 MiB, where it was read until memory ran out.
    #[cfg(unix)]
    #[test]
    fn an_endless_parameter_file_holds_no_parameters() {
        for device in ["/dev/zero", "/dev/urandom"] {
            assert_eq!(
                run(&["genpkey", "-paramfile", device], b""),
                (
                    1,
                    String::new(),
                    format!("Error reading parameter file {device}\n")
                )
            );
        }
    }

    /// The oracle names no command when a file `-genparam` writes does not
    /// open, prints its error stack between its two lines (so the corpus
    /// cannot hold the case), and exits 0.
    #[test]
    fn genparam_files_that_do_not_open_name_no_command() {
        for option in ["-out", "-outpubkey"] {
            let (code, out, err) = run(
                &[
                    "genpkey",
                    "-genparam",
                    "-algorithm",
                    "EC",
                    "-pkeyopt",
                    "group:P-256",
                    option,
                    "no-such-folder/params.pem",
                ],
                b"",
            );
            let lines: Vec<&str> = err.lines().collect();
            let what = if option == "-out" {
                "outfile"
            } else {
                "outpubkey"
            };
            assert_eq!(code, 0, "{err}");
            assert_eq!(lines.len(), 2, "{err}");
            assert!(lines[0].starts_with("Can't open \"no-such-folder"), "{err}");
            assert!(
                lines[1].starts_with(&format!("Error writing to {what}: 'no-such-folder")),
                "{err}"
            );
            let printed = option == "-outpubkey";
            assert_eq!(out.starts_with("-----BEGIN EC PARAMETERS-----"), printed);
        }
    }

    /// A key on X9.42 parameters that carry validationParms writes `j`
    /// alone, and the oracle's dump of it still ends with the counter.
    #[test]
    fn a_key_on_parameters_with_a_counter_dumps_the_counter() {
        let params = keys_fixture("DHX-explicit.params.pem");
        let (code, out, err) = run(&["genpkey", "-paramfile", &params, "-text"], b"");
        assert_eq!((code, err.as_str()), (0, ""));
        assert!(out.ends_with("pcounter: 340\n"), "{out}");
        assert!(!out.contains("SEED"));
        // The key file holds no validationParms: the seed's BIT STRING, the
        // 23 bytes before the counter's 4 at the parameters' end, is
        // nowhere in it.
        let pem = std::fs::read(&params).expect("fixture");
        let blocks = oxi_ssl::pem::decode_all(&pem).expect("PEM");
        let der = blocks.first().expect("parameters").contents();
        let seed = &der[der.len() - 27..der.len() - 4];
        assert_eq!(seed[..3], [0x03, 0x15, 0x00]);
        let blocks = oxi_ssl::pem::decode_all(out.as_bytes()).expect("PEM");
        let key = blocks.first().expect("a key").contents();
        assert!(!key.windows(seed.len()).any(|window| window == seed));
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
