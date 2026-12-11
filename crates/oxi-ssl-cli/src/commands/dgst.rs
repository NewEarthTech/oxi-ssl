//! `dgst`: the digest or HMAC of each file, or of stdin (openssl-dgst(1)).
//!
//! The digest is an option the table does not list, such as `-sha256` or
//! `-2.16.840.1.101.3.4.2.1`: any name [`MessageDigest::from_name`]
//! accepts. cSHAKE and CSHAKE-KECCAK print their default length unless
//! `-xoflen` sets another, NULL prints nothing, and ML-DSA-MU, which needs
//! a key `dgst` cannot give it, fails on any input, as with the oracle.
//! The oracle takes one such option and resolves it once the whole command
//! line is read, so `-digest sha256`, which it does not accept, fails the
//! same way.
//!
//! `-sign`, `-verify`, and `-prverify` sign or verify one input with an
//! ML-DSA or SLH-DSA key instead; see [`sign`].
//!
//! `-hmac` and its kin key an HMAC over the digest, SHA-256 by default.
//! `-mac` names HMAC, CMAC, SipHash or Poly1305, keyed by its `-macopt`s
//! as the oracle keys its legacy MAC keys: `key` and `hexkey` in any case,
//! and CMAC's `cipher`, a CBC cipher. `-mac` runs over no digest unless one
//! is named, and only HMAC uses it; the others print its name after
//! theirs.
//!
//! `-passin` decrypts an encrypted signing key; without a key it is read
//! and not used, as the oracle reads it.
//!
//! The provider options are read as ADR 0012 places them
//! ([`Providers::take`]): a digest option the oracle would fetch under a
//! `-propquery` that names no property of the default provider is refused
//! as an unknown digest, as the oracle refuses it, and `-provider base`
//! changes nothing, in either.
//!
//! Not here yet: `-d` and `-debug`, which are refused as unknown digests.

use std::borrow::Cow;
use std::io::{BufWriter, Read, Write};

use oxi_ssl::hash::{
    Algorithm, Blake2b512, Blake2s256, CShake128, CShake256, Digest, Hasher, Hmac, Keccak224,
    Keccak256, Keccak384, Keccak512, KeccakKmac128, KeccakKmac256, Md5, Md5Sha1, MessageDigest,
    Ripemd160, Sha1, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha224, Sha256, Sha256_192, Sha384,
    Sha512, Sha512_224, Sha512_256, Shake128, Shake256, Xof, XofReader,
};
use zeroize::Zeroizing;

mod sign;

use super::enc::cipher::Lookup;
use super::mac::Running;
use super::params::{self, KEY_FILE_MAX, Providers};
use super::random::{self, RandomState};
use super::{hex_pair, strerror, usage_error};
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{Access, Output, create_output, read_secret_capped};
use crate::keys::pass::{self, PASSWORD_FAILURE};
use crate::opts::{self, Entry, FileFormat, ParseError, Spec, Token, Value};
use crate::{Io, Stdin};

pub(super) const SPEC: Spec = Spec {
    command: "dgst",
    usage: "[options] [file...]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::flag("list", "List digests"),
        Entry::opt("passin", Value::Str, "Input file pass phrase source"),
        Entry::Section("Output options"),
        Entry::flag("c", "Print the digest with separating colons"),
        Entry::flag("r", "Print the digest in coreutils format"),
        Entry::opt(
            "out",
            Value::OutFile,
            "Output to filename rather than stdout",
        ),
        Entry::opt("keyform", Value::Format, "Key file format (DER/PEM)"),
        Entry::flag("hex", "Print as hex dump"),
        Entry::flag("binary", "Print in binary form"),
        Entry::opt(
            "xoflen",
            Value::Positive,
            "Output length for XOF algorithms. To obtain the maximum security strength set this to 32 (or greater) for SHAKE128, and 64 (or greater) for SHAKE256",
        ),
        Entry::Section("Signing options"),
        Entry::opt("sign", Value::Str, "Sign digest using private key"),
        Entry::opt("verify", Value::Str, "Verify a signature using public key"),
        Entry::opt(
            "prverify",
            Value::Str,
            "Verify a signature using private key",
        ),
        Entry::opt("sigopt", Value::Str, "Signature parameter in n:v form"),
        Entry::opt("signature", Value::InFile, "File with signature to verify"),
        Entry::opt("hmac", Value::Str, "Create hashed MAC with key"),
        Entry::opt(
            "hmac-env",
            Value::Str,
            "Create hashed MAC with key from environment variable",
        ),
        Entry::flag("hmac-stdin", "Create hashed MAC with key from stdin"),
        Entry::opt("mac", Value::Str, "Create MAC (not necessarily HMAC)"),
        Entry::opt(
            "macopt",
            Value::Str,
            "MAC algorithm parameters in n:v form or key",
        ),
        Entry::flag("", "Any supported digest"),
        Entry::flag(
            "fips-fingerprint",
            "Compute HMAC with the key used in OpenSSL-FIPS fingerprint",
        ),
        Entry::Section("Random state options"),
        random::RAND,
        random::WRITERAND,
        Entry::Section("Provider options"),
        params::PROVIDER_PATH,
        params::PROVIDER,
        params::PROVPARAM,
        params::PROPQUERY,
        Entry::Param("file", "Files to digest (optional; default is stdin)"),
    ],
};

/// The names `dgst -list` prints: the oracle's names for the digests
/// oxi-ssl implements.
const LIST: &[&str] = &[
    "sha1",
    "sha224",
    "sha256",
    "sha3-224",
    "sha3-256",
    "sha3-384",
    "sha3-512",
    "sha384",
    "sha512",
    "sha512-224",
    "sha512-256",
    "shake128",
    "shake256",
    "ssl3-sha1",
];

/// The HMAC key of `-fips-fingerprint`, which openssl-dgst(1) gives.
const FIPS_FINGERPRINT_KEY: &[u8] = b"etaonrishdlcupfm";

/// The most bytes `-hmac-stdin` and `-macopt keystdin` read for the key,
/// its newline included.
const KEY_LINE_MAX: usize = 2046;

/// How many bytes of input are read, and of XOF output squeezed, at a time.
const CHUNK: usize = 64 * 1024;

/// How each digest prints: `-binary` or `-hex`, whichever came last, and
/// `-c` or `-r`, whichever came last.
#[derive(Clone, Copy, Debug, Default)]
struct Format {
    /// `Some(true)` for `-binary`, `Some(false)` for `-hex`, `None` for
    /// neither: a digest prints as hex, a signature as raw bytes.
    binary: Option<bool>,
    style: Style,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Style {
    /// `LABEL(name)= 0a1b`.
    #[default]
    Plain,
    /// `LABEL(name)= 0a:1b`, from `-c`.
    Colons,
    /// `0a1b *name`, from `-r`.
    Coreutils,
}

/// The command line, once read. Values borrow the arguments.
#[derive(Default)]
struct Options<'a> {
    /// The one option the table does not list, which must name a digest.
    digest: Option<&'a [u8]>,
    format: Format,
    out: Option<&'a [u8]>,
    xoflen: Option<usize>,
    /// The key of `-hmac`, `-hmac-env`, `-hmac-stdin` or `-fips-fingerprint`.
    hmac: Option<Zeroizing<Vec<u8>>>,
    mac: Option<&'a [u8]>,
    macopts: Vec<&'a [u8]>,
    /// The key file of the last `-sign`, `-verify`, or `-prverify`.
    key: Option<&'a [u8]>,
    /// `-passin`, the source of the passphrase that decrypts the key.
    passin: Option<&'a [u8]>,
    /// Whether any `-verify` came, which reads the key as a public key.
    public_key: bool,
    /// Whether any `-verify` or `-prverify` came.
    verify: bool,
    keyform: Option<FileFormat>,
    signature: Option<&'a [u8]>,
    sigopts: Vec<&'a [u8]>,
    files: Vec<&'a [u8]>,
    providers: Providers,
    /// How a signing key reads: a `-propquery` may match no decoder.
    codecs: KeyCodecs,
}

/// Runs `dgst`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    run_as("dgst", None, args, io)
}

/// Runs `dgst` under the name `command`, which prefixes its usage errors,
/// with the digest `preset` until an option names another, as `sha256`
/// runs it.
pub fn run_as(
    command: &str,
    preset: Option<MessageDigest>,
    args: &[Vec<u8>],
    io: &mut Io<'_>,
) -> u8 {
    let mut random = RandomState::default();
    let code = match digest(command, preset, args, &mut random, io) {
        Ok(code) | Err(code) => code,
    };
    random.finish(code, io)
}

/// Everything but `-writerand`. `Err` carries the exit code of a command
/// that stopped early, after saying why.
fn digest(
    command: &str,
    preset: Option<MessageDigest>,
    args: &[Vec<u8>],
    random: &mut RandomState,
    io: &mut Io<'_>,
) -> Result<u8, u8> {
    let options = parse(command, args, random, io)?;
    if options.key.is_some() && options.files.len() > 1 {
        let _ = writeln!(io.stderr, "{command}: Can only sign or verify one file.");
        return Err(1);
    }
    let passphrases =
        pass::fetch(command, options.passin, None, PASSWORD_FAILURE, io).map_err(|_| 1u8)?;
    random.load(io)?;
    let algorithm = match options.digest {
        Some(name) => match std::str::from_utf8(name)
            .ok()
            .and_then(MessageDigest::from_name)
            .filter(|_| options.providers.query_matches())
        {
            Some(algorithm) => Some(algorithm),
            None => {
                let error = ParseError::UnknownDigest(name.to_vec());
                return Err(usage_error(command, &SPEC, &error, io));
            }
        },
        None => preset,
    };
    if let Some(key) = options.key {
        let passphrase = passphrases.input.as_deref().map(Vec::as_slice);
        return sign::run(
            &sign::SignRequest::new(&options, key, algorithm, passphrase),
            io,
        );
    }
    let mut output = create_output(options.out, Access::Public, None, io).map_err(|_| 1u8)?;
    let key = mac_key(command, options.hmac, options.mac, &options.macopts, io)?;
    // A digest or `-hmac` runs over SHA-256 unless a digest is named, and
    // `-mac` over the digest named or none.
    let digest_label = match options.mac {
        Some(_) => algorithm.map(MessageDigest::name),
        None => Some(algorithm.map_or("SHA256", MessageDigest::name)),
    };
    let default = MessageDigest::Hash(Algorithm::Sha256);
    let given = algorithm.or(options.mac.is_none().then_some(default));
    let algorithm = algorithm.unwrap_or(default);
    let function = match &key {
        None => Function::Digest(algorithm),
        Some(MacKey {
            mac: KeyedMac::Hmac,
            key,
            ..
        }) => match given.and_then(hmac) {
            Some(new) => Function::Hmac(new, key.as_slice()),
            None => return Err(fail(io, "Error setting context")),
        },
        Some(MacKey { mac, key, cipher }) => Function::Mac(*mac, *cipher, key.as_slice()),
    };
    if function.start().is_none() {
        return Err(fail(io, "Error setting context"));
    }
    if options.xoflen.is_some() && matches!(function, Function::Mac(..)) && algorithm.is_xof() {
        return Err(fail(io, "Signing key cannot be specified for XOF"));
    }
    if options.xoflen.is_some() && !algorithm.is_xof() {
        return Err(fail(io, "Length can only be specified for XOF"));
    }
    let job = Job {
        function,
        mac_label: key.as_ref().map(|key| key.mac.label()),
        digest_label,
        format: options.format,
        xoflen: options.xoflen,
    };
    let Io {
        stdin,
        stdout,
        stderr,
    } = io;
    let written = match &mut output {
        Output::File(file, _) => {
            let mut out = BufWriter::new(file);
            job.run(&options.files, stdin, &mut out, &mut **stderr)
                .and_then(|code| out.flush().map(|()| code))
        }
        Output::Stdout => job
            .run(&options.files, stdin, &mut **stdout, &mut **stderr)
            .and_then(|code| stdout.flush().map(|()| code)),
    };
    Ok(written.unwrap_or_else(|error| output.failed(command, &error, &mut **stderr)))
}

/// Reads the command line, acting on the options the oracle acts on as it
/// reads them: `-list`, `-help`, `-hmac-env` and `-hmac-stdin`.
fn parse<'a>(
    command: &str,
    args: &'a [Vec<u8>],
    random: &mut RandomState,
    io: &mut Io<'_>,
) -> Result<Options<'a>, u8> {
    let mut options = Options::default();
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (name, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value),
            Ok(Token::Unlisted(name)) => {
                if let Some(first) = options.digest.take() {
                    let error = ParseError::MultipleDigests(first.to_vec(), name.to_vec());
                    return Err(usage_error(command, &SPEC, &error, io));
                }
                options.digest = Some(name);
                continue;
            }
            Err(error) => return Err(usage_error(command, &SPEC, &error, io)),
        };
        if random.take(name, value)
            || options
                .providers
                .take(command, name, value.unwrap_or_default(), io)?
        {
            if name == "propquery" {
                options.codecs.propquery(value.unwrap_or_default());
            }
            continue;
        }
        match (name, value) {
            ("list", _) => return Err(list(io)),
            ("c", _) => options.format.style = Style::Colons,
            ("r", _) => options.format.style = Style::Coreutils,
            ("hex", _) => options.format.binary = Some(false),
            ("binary", _) => options.format.binary = Some(true),
            ("out", value) => options.out = value,
            ("xoflen", Some(value)) => {
                options.xoflen = opts::integer(value)
                    .ok()
                    .and_then(|n| usize::try_from(n).ok());
            }
            ("hmac", Some(key)) => options.hmac = Some(Zeroizing::new(key.to_vec())),
            ("hmac-env", Some(var)) => {
                options.hmac = Some(env(var).map_err(|line| fail(io, line))?);
            }
            ("hmac-stdin", _) => {
                options.hmac = Some(read_key_line(&mut io.stdin).map_err(|line| fail(io, line))?);
            }
            ("mac", value) => options.mac = value,
            ("macopt", Some(value)) => options.macopts.push(value),
            ("fips-fingerprint", _) => {
                options.hmac = Some(Zeroizing::new(FIPS_FINGERPRINT_KEY.to_vec()));
            }
            ("sign", key) => options.key = key,
            ("verify", key) => {
                options.key = key;
                options.public_key = true;
                options.verify = true;
            }
            ("prverify", key) => {
                options.key = key;
                options.verify = true;
            }
            ("keyform", Some(value)) => options.keyform = FileFormat::parse(value).ok(),
            ("passin", value) => options.passin = value,
            ("signature", value) => options.signature = value,
            ("sigopt", Some(value)) => options.sigopts.push(value),
            _ => {}
        }
    }
    options.files = parser.params();
    Ok(options)
}

/// Prints `line` on stderr and returns the exit code 1.
fn fail(io: &mut Io<'_>, line: impl AsRef<[u8]>) -> u8 {
    say!(io.stderr, line);
    1
}

/// `-list`: the digest options, three to a row.
fn list(io: &mut Io<'_>) -> u8 {
    let mut out = String::from("Supported digests:\n");
    for (i, name) in LIST.iter().enumerate() {
        out.push_str(&format!("-{name:<25}"));
        out.push(if i % 3 == 2 { '\n' } else { ' ' });
    }
    if !LIST.len().is_multiple_of(3) {
        out.push('\n');
    }
    match Output::Stdout.write_all(out.as_bytes(), io.stdout) {
        Ok(()) => 0,
        Err(error) => Output::Stdout.failed("dgst", &error, io.stderr),
    }
}

/// The MACs `-mac` computes, as the oracle computes them through its
/// legacy MAC keys, by any case of their names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyedMac {
    Hmac,
    Cmac,
    SipHash,
    Poly1305,
}

impl KeyedMac {
    const ALL: [(&'static str, Self); 4] = [
        ("HMAC", Self::Hmac),
        ("CMAC", Self::Cmac),
        ("SIPHASH", Self::SipHash),
        ("POLY1305", Self::Poly1305),
    ];

    fn find(name: &[u8]) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|(known, _)| known.as_bytes().eq_ignore_ascii_case(name))
            .map(|&(_, mac)| mac)
    }

    /// The name that heads its output lines.
    fn label(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|&&(_, mac)| mac == self)
            .map_or("", |&(name, _)| name)
    }
}

/// The MAC `-mac` and its `-macopt`s set: its key, and CMAC's cipher by
/// name; or HMAC under the key of `-hmac` and its kin.
struct MacKey<'a> {
    mac: KeyedMac,
    key: Zeroizing<Vec<u8>>,
    cipher: Option<&'a [u8]>,
}

/// One `-macopt`, read for the MAC it sets.
enum MacOpt<'a> {
    Key(Zeroizing<Vec<u8>>),
    Cipher(&'a [u8]),
}

/// The MAC and its key, checked in the oracle's order: `-hmac` and `-mac`
/// together, the MAC's name, each `-macopt` in turn, and a key among them.
fn mac_key<'a>(
    command: &str,
    hmac: Option<Zeroizing<Vec<u8>>>,
    mac: Option<&[u8]>,
    macopts: &[&'a [u8]],
    io: &mut Io<'_>,
) -> Result<Option<MacKey<'a>>, u8> {
    let Some(name) = mac else {
        return Ok(hmac.map(|key| MacKey {
            mac: KeyedMac::Hmac,
            key,
            cipher: None,
        }));
    };
    if hmac.is_some() {
        return Err(fail(io, "MAC and signing key cannot both be specified"));
    }
    let Some(kind) = KeyedMac::find(name) else {
        return Err(fail(
            io,
            [b"Error initializing ", name, b" context"].concat(),
        ));
    };
    let mut key = None;
    let mut cipher = None;
    for opt in macopts {
        match macopt(kind, opt, io).map_err(|line| fail(io, line))? {
            MacOpt::Key(value) => key = Some(value),
            MacOpt::Cipher(name) => cipher = Some(name),
        }
    }
    let Some(key) = key else {
        return Err(fail(
            io,
            [command.as_bytes(), b": Error generating ", name, b" key"].concat(),
        ));
    };
    Ok(Some(MacKey {
        mac: kind,
        key,
        cipher,
    }))
}

/// What one `-macopt` sets for `mac`, or the line that says why not.
///
/// `keystdin`, `keyfile:`, `keyenv:` and `keyenvhex:` are spelled exactly;
/// the last two pass the variable on as `key:` and `hexkey:`, whose names
/// ignore case. CMAC's `cipher:` is spelled exactly and names a cipher the
/// oracle knows, whatever its mode.
fn macopt<'a>(mac: KeyedMac, opt: &'a [u8], io: &mut Io<'_>) -> Result<MacOpt<'a>, Vec<u8>> {
    if opt == b"keystdin" {
        return read_key_line(&mut io.stdin)
            .map(MacOpt::Key)
            .map_err(|line| line.as_bytes().to_vec());
    }
    if let Some(path) = opt.strip_prefix(b"keyfile:") {
        return key_file(path).map(MacOpt::Key);
    }
    if let Some(name) = opt.strip_prefix(b"keyenv:") {
        return mac_param(b"key", &env(name)?).map(MacOpt::Key);
    }
    if let Some(name) = opt.strip_prefix(b"keyenvhex:") {
        return mac_param(b"hexkey", &env(name)?).map(MacOpt::Key);
    }
    if mac == KeyedMac::Cmac
        && let Some(name) = opt.strip_prefix(b"cipher:")
        && !matches!(super::mac::unstitched(name), Lookup::Unknown)
    {
        return Ok(MacOpt::Cipher(name));
    }
    match opt.iter().position(|&byte| byte == b':') {
        Some(colon) => mac_param(&opt[..colon], &opt[colon + 1..]).map(MacOpt::Key),
        None => Err([b"MAC parameter error \"", opt, b"\""].concat()),
    }
}

/// The key the parameter `name:value` sets: `key:` takes the bytes,
/// `hexkey:` takes hex digits in pairs, either all run together or all
/// separated by colons.
fn mac_param(name: &[u8], value: &[u8]) -> Result<Zeroizing<Vec<u8>>, Vec<u8>> {
    let key = if name.eq_ignore_ascii_case(b"key") {
        Some(Zeroizing::new(value.to_vec()))
    } else if name.eq_ignore_ascii_case(b"hexkey") {
        decode_hex(value)
    } else {
        None
    };
    match key {
        Some(key) if !key.is_empty() => Ok(key),
        _ => Err([b"MAC parameter error \"", name, b":", value, b"\""].concat()),
    }
}

fn decode_hex(text: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let pairs: Vec<&[u8]> = if text.contains(&b':') {
        text.split(|&b| b == b':').collect()
    } else {
        text.chunks(2).collect()
    };
    let mut key = Zeroizing::new(Vec::with_capacity(pairs.len()));
    for pair in pairs {
        let [high, low] = pair else {
            return None;
        };
        key.push(hex_digit(*high)? << 4 | hex_digit(*low)?);
    }
    Some(key)
}

fn hex_digit(symbol: u8) -> Option<u8> {
    char::from(symbol)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

/// The value of the environment variable `name`.
fn env(name: &[u8]) -> Result<Zeroizing<Vec<u8>>, Vec<u8>> {
    match std::env::var_os(opts::os_str(name)) {
        Some(value) => Ok(Zeroizing::new(value.into_encoded_bytes())),
        None => Err([b"No environment variable ", name].concat()),
    }
}

/// `-macopt keyfile:path`: the whole file is the key, of at most
/// [`KEY_FILE_MAX`] bytes.
fn key_file(path: &[u8]) -> Result<Zeroizing<Vec<u8>>, Vec<u8>> {
    let file =
        std::fs::File::open(opts::path(path)).map_err(|_| [b"Can't open file ", path].concat())?;
    let len = file.metadata().map_or(0, |meta| meta.len());
    let key = read_secret_capped(file, len, KEY_FILE_MAX).map_err(|error| {
        if error.kind() == std::io::ErrorKind::FileTooLarge {
            [b"File ", path, b" is too long"].concat()
        } else {
            [b"Can't read file ", path].concat()
        }
    })?;
    if key.is_empty() {
        return Err([b"File ", path, b" is empty"].concat());
    }
    Ok(key)
}

/// `-hmac-stdin` and `-macopt keystdin`: one line of stdin is the key. The
/// line ends after a newline or [`KEY_LINE_MAX`] bytes, a NUL ends the key,
/// and the newline is dropped. The rest of stdin stays for the data. The
/// line is read in reads of at least 8 KiB, so the key never passes
/// through std's stdin buffer, which is never wiped ([`Stdin::read_line`]).
fn read_key_line(stdin: &mut Stdin<'_>) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut line = stdin
        .read_line(KEY_LINE_MAX)
        .ok()
        .flatten()
        .unwrap_or_default();
    if let Some(nul) = line.iter().position(|&b| b == 0) {
        line.truncate(nul);
    }
    if line.is_empty() {
        return Err("Error reading from (null)");
    }
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    if line.is_empty() {
        return Err("Empty key");
    }
    Ok(line)
}

/// How `-r` prints a file name, and what goes before the line: a name that
/// holds a newline is printed with `\n` for each newline, and its line
/// starts with a backslash, as coreutils marks an escaped name. The oracle
/// escapes nothing else, a backslash included.
fn coreutils_name(name: &[u8]) -> (&'static [u8], Cow<'_, [u8]>) {
    if !name.contains(&b'\n') {
        return (b"", Cow::Borrowed(name));
    }
    let mut escaped = Vec::with_capacity(name.len() * 2);
    for &byte in name {
        if byte == b'\n' {
            escaped.extend_from_slice(b"\\n");
        } else {
            escaped.push(byte);
        }
    }
    (b"\\", Cow::Owned(escaped))
}

/// Starts an HMAC with a key.
type NewHmac = fn(&[u8]) -> Box<dyn State>;

/// How to start an HMAC over `digest`; `None` for an XOF, which HMAC
/// cannot use, and for ML-DSA-MU, which has no key. HMAC over NULL, whose
/// every digest is empty, is empty too, as the oracle gives it.
fn hmac(digest: MessageDigest) -> Option<NewHmac> {
    fn new<D: Digest + 'static>(key: &[u8]) -> Box<dyn State> {
        let mut mac = Box::new(Hmac::<D>::default());
        mac.set_key(key);
        mac
    }
    let algorithm = match digest {
        MessageDigest::Hash(algorithm) => algorithm,
        MessageDigest::Null => return Some(|_| Box::new(Null)),
        _ => return None,
    };
    Some(match algorithm {
        Algorithm::Sha1 => new::<Sha1>,
        Algorithm::Sha224 => new::<Sha224>,
        Algorithm::Sha256 => new::<Sha256>,
        Algorithm::Sha384 => new::<Sha384>,
        Algorithm::Sha512 => new::<Sha512>,
        Algorithm::Sha512_224 => new::<Sha512_224>,
        Algorithm::Sha512_256 => new::<Sha512_256>,
        Algorithm::Sha3_224 => new::<Sha3_224>,
        Algorithm::Sha3_256 => new::<Sha3_256>,
        Algorithm::Sha3_384 => new::<Sha3_384>,
        Algorithm::Sha3_512 => new::<Sha3_512>,
        Algorithm::Md5 => new::<Md5>,
        Algorithm::Md5Sha1 => new::<Md5Sha1>,
        Algorithm::Ripemd160 => new::<Ripemd160>,
        Algorithm::Sha256_192 => new::<Sha256_192>,
        Algorithm::Blake2b512 => new::<Blake2b512>,
        Algorithm::Blake2s256 => new::<Blake2s256>,
        Algorithm::Keccak224 => new::<Keccak224>,
        Algorithm::Keccak256 => new::<Keccak256>,
        Algorithm::Keccak384 => new::<Keccak384>,
        Algorithm::Keccak512 => new::<Keccak512>,
        _ => return None,
    })
}

/// What `dgst` computes over each input.
#[derive(Clone, Copy)]
enum Function<'k> {
    Digest(MessageDigest),
    Hmac(NewHmac, &'k [u8]),
    /// CMAC over the cipher named, SipHash, or Poly1305, under its key.
    Mac(KeyedMac, Option<&'k [u8]>, &'k [u8]),
}

impl Function<'_> {
    /// A fresh state; `None` for a MAC with no cipher, or one CMAC cannot
    /// run over, or a key not of the length the MAC takes, where the
    /// oracle fails to set its context.
    fn start(self) -> Option<Box<dyn State>> {
        let running = match self {
            Self::Digest(digest) => return Some(start(digest)),
            Self::Hmac(new, key) => return Some(new(key)),
            Self::Mac(KeyedMac::Cmac, cipher, key) => super::mac::cmac(cipher?, key),
            Self::Mac(KeyedMac::SipHash, _, key) => super::mac::siphash(key),
            Self::Mac(KeyedMac::Poly1305, _, key) => super::mac::poly1305(key),
            Self::Mac(KeyedMac::Hmac, ..) => None,
        };
        Some(Box::new(Tag(running?)))
    }
}

/// CMAC, SipHash or Poly1305 under way.
struct Tag(Box<dyn Running>);

impl State for Tag {
    fn update(&mut self, data: &[u8]) -> Result<(), Refused> {
        self.0.update(data);
        Ok(())
    }

    fn finish(&mut self, _: Option<usize>) -> Option<Finished<'_>> {
        Some(Finished::Fixed(self.0.finish().to_vec()))
    }
}

/// A fresh state for `digest`.
fn start(digest: MessageDigest) -> Box<dyn State> {
    fn extendable<X: Xof + 'static>(xof: X, digest: MessageDigest) -> Box<dyn State> {
        Box::new(Extendable {
            xof,
            default_len: digest.default_output_len(),
        })
    }
    match digest {
        MessageDigest::Hash(Algorithm::Shake128) => extendable(Shake128::default(), digest),
        MessageDigest::Hash(Algorithm::Shake256) => extendable(Shake256::default(), digest),
        MessageDigest::Hash(algorithm) => Box::new(Hasher::new(algorithm)),
        MessageDigest::CShake128 => extendable(CShake128::default(), digest),
        MessageDigest::CShake256 => extendable(CShake256::default(), digest),
        MessageDigest::KeccakKmac128 => extendable(KeccakKmac128::default(), digest),
        MessageDigest::KeccakKmac256 => extendable(KeccakKmac256::default(), digest),
        MessageDigest::Null => Box::new(Null),
        // ML-DSA-MU. `MessageDigest` is non-exhaustive, so a digest added
        // later lands here too until it gets a state of its own; the
        // oracle comparison of every listed digest in `cli_dgst.rs` would
        // then fail.
        _ => Box::new(Keyless),
    }
}

/// Input a digest refuses: ML-DSA-MU's, which `dgst` has no key for.
struct Refused;

/// A digest or HMAC under way.
trait State {
    fn update(&mut self, data: &[u8]) -> Result<(), Refused>;

    /// Finishes in place and returns the output; `None` for an XOF given no
    /// length, or a digest that cannot finish.
    fn finish(&mut self, xoflen: Option<usize>) -> Option<Finished<'_>>;
}

/// A fixed-length digest; the XOFs are [`Extendable`].
impl State for Hasher {
    fn update(&mut self, data: &[u8]) -> Result<(), Refused> {
        Hasher::update(self, data);
        Ok(())
    }

    fn finish(&mut self, _: Option<usize>) -> Option<Finished<'_>> {
        let mut digest = vec![0; self.algorithm().output_len()];
        self.finalize_into(&mut digest).ok()?;
        Some(Finished::Fixed(digest))
    }
}

impl<D: Digest> State for Hmac<D> {
    fn update(&mut self, data: &[u8]) -> Result<(), Refused> {
        Hmac::update(self, data);
        Ok(())
    }

    fn finish(&mut self, _: Option<usize>) -> Option<Finished<'_>> {
        let mut tag = D::ZEROED_OUTPUT;
        self.finalize_into(&mut tag);
        Some(Finished::Fixed(tag.as_ref().to_vec()))
    }
}

/// An XOF, whose output streams out however long it is: `-xoflen` long,
/// or its default length, which SHAKE does not have.
struct Extendable<X> {
    xof: X,
    default_len: Option<usize>,
}

impl<X: Xof> State for Extendable<X> {
    fn update(&mut self, data: &[u8]) -> Result<(), Refused> {
        self.xof.update(data);
        Ok(())
    }

    fn finish(&mut self, xoflen: Option<usize>) -> Option<Finished<'_>> {
        xoflen
            .or(self.default_len)
            .map(|len| Finished::Xof(Box::new(self.xof.reader()), len))
    }
}

/// NULL, and HMAC over it: no output, whatever the input.
struct Null;

impl State for Null {
    fn update(&mut self, _: &[u8]) -> Result<(), Refused> {
        Ok(())
    }

    fn finish(&mut self, _: Option<usize>) -> Option<Finished<'_>> {
        Some(Finished::Fixed(Vec::new()))
    }
}

/// ML-DSA-MU with no key: it refuses any input and cannot finish.
struct Keyless;

impl State for Keyless {
    fn update(&mut self, _: &[u8]) -> Result<(), Refused> {
        Err(Refused)
    }

    fn finish(&mut self, _: Option<usize>) -> Option<Finished<'_>> {
        None
    }
}

/// A digest or HMAC, finished.
enum Finished<'s> {
    Fixed(Vec<u8>),
    /// A reader over the state it squeezes, and how many bytes to squeeze.
    Xof(Box<dyn XofReader + 's>, usize),
}

impl Finished<'_> {
    /// Hands the output to `f` a piece at a time.
    fn each(self, mut f: impl FnMut(&[u8]) -> std::io::Result<()>) -> std::io::Result<()> {
        match self {
            Self::Fixed(bytes) => f(&bytes),
            Self::Xof(mut reader, len) => {
                let mut buf = vec![0u8; CHUNK.min(len)];
                let mut left = len;
                while left > 0 {
                    let piece = buf.get_mut(..left.min(CHUNK)).unwrap_or_default();
                    reader.read(piece);
                    f(piece)?;
                    left -= piece.len();
                }
                Ok(())
            }
        }
    }
}

/// One run of `dgst` over its inputs.
struct Job<'k> {
    function: Function<'k>,
    /// The MAC's name, which heads the output line of a file.
    mac_label: Option<&'static str>,
    /// The digest's name, which heads every output line, after the MAC's
    /// for a file.
    digest_label: Option<&'static str>,
    format: Format,
    xoflen: Option<usize>,
}

impl Job<'_> {
    /// Digests each file in turn, or stdin when there are none, and returns
    /// the exit code: 1 when any input failed.
    ///
    /// # Errors
    ///
    /// The first error writing `out`, which stops the run.
    fn run(
        &self,
        files: &[&[u8]],
        stdin: &mut dyn Read,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> std::io::Result<u8> {
        if files.is_empty() {
            return self.one(stdin, b"stdin", false, out, err);
        }
        let mut code = 0;
        for &name in files {
            let result = match std::fs::File::open(opts::path(name)) {
                Ok(mut file) => self.one(&mut file, name, true, out, err)?,
                Err(error) if name.is_empty() => {
                    // The oracle prints the reason alone for an empty name.
                    say!(err, strerror(&error));
                    1
                }
                Err(error) => {
                    say!(err, name, ": ", strerror(&error));
                    1
                }
            };
            code = code.max(result);
        }
        Ok(code)
    }

    fn one(
        &self,
        input: &mut dyn Read,
        name: &[u8],
        is_file: bool,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> std::io::Result<u8> {
        let Some(mut state) = self.function.start() else {
            say!(err, "Error setting context");
            return Ok(1);
        };
        let mut buf = vec![0u8; CHUNK];
        loop {
            let read = match input.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => state
                    .update(buf.get(..n).unwrap_or_default())
                    .map_err(|Refused| ()),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => Ok(()),
                Err(_) => Err(()),
            };
            if read.is_err() {
                say!(err, "Read error in ", name);
                return Ok(1);
            }
        }
        // The oracle fails an XOF with no length, and ML-DSA-MU given no
        // input, without a word.
        let Some(output) = state.finish(self.xoflen) else {
            return Ok(1);
        };
        self.print(output, is_file, name, out).map(|()| 0)
    }

    /// The head of an output line: for a file, the MAC's name and the
    /// digest's, joined by `-`, or whichever there is; for stdin, the
    /// digest's alone, or nothing.
    fn label(&self, is_file: bool) -> String {
        match (self.mac_label.filter(|_| is_file), self.digest_label) {
            (Some(mac), Some(digest)) => format!("{mac}-{digest}"),
            (Some(label), None) | (None, Some(label)) => label.to_string(),
            (None, None) => String::new(),
        }
    }

    /// Prints one output line, or the raw bytes for `-binary`.
    fn print(
        &self,
        output: Finished<'_>,
        is_file: bool,
        name: &[u8],
        out: &mut dyn Write,
    ) -> std::io::Result<()> {
        if self.format.binary == Some(true) {
            return output.each(|piece| out.write_all(piece));
        }
        let style = self.format.style;
        let (escape, coreutils) = coreutils_name(name);
        if style == Style::Coreutils {
            out.write_all(escape)?;
        } else {
            write!(out, "{}(", self.label(is_file))?;
            out.write_all(name)?;
            out.write_all(b")= ")?;
        }
        let mut first = true;
        output.each(|piece| {
            let mut text = Vec::with_capacity(piece.len() * 3);
            for &byte in piece {
                if style == Style::Colons && !first {
                    text.push(b':');
                }
                first = false;
                text.extend_from_slice(&hex_pair(byte));
            }
            out.write_all(&text)
        })?;
        if style == Style::Coreutils {
            out.write_all(b" *")?;
            out.write_all(&coreutils)?;
        }
        writeln!(out)
    }
}

#[cfg(test)]
mod tests {
    use oxi_ssl::hash::{Algorithm, Hasher};

    use super::{LIST, coreutils_name, decode_hex, read_key_line};
    use crate::Stdin;
    use crate::commands::testing::{run, run_bytes};

    /// The key line `stdin` gives, and the rest of stdin.
    fn key_line(stdin: &[u8]) -> (Result<Vec<u8>, &'static str>, Vec<u8>) {
        let mut input = stdin;
        let mut stdin = Stdin::new(&mut input);
        let key = read_key_line(&mut stdin).map(|key| key.to_vec());
        let mut rest = Vec::new();
        let _ = std::io::Read::read_to_end(&mut stdin, &mut rest);
        (key, rest)
    }

    #[test]
    fn key_line_ends_after_its_newline_and_leaves_the_rest() {
        assert_eq!(
            key_line(b"key\r\nabc"),
            (Ok(b"key\r".to_vec()), b"abc".to_vec())
        );
    }

    #[test]
    fn key_line_is_at_most_2046_bytes() {
        let (key, rest) = key_line(&[b'k'; 3000]);
        assert_eq!((key.map(|key| key.len()), rest.len()), (Ok(2046), 954));
    }

    #[test]
    fn key_line_stops_at_a_nul() {
        assert_eq!(key_line(b"k\0ey\n").0, Ok(b"k".to_vec()));
    }

    #[test]
    fn key_line_errors_follow_the_oracle() {
        let empty = key_line(b"").0.err();
        let nul_first = key_line(b"\0key\n").0.err();
        let blank = key_line(b"\n").0.err();
        assert_eq!(
            [empty, nul_first, blank],
            [
                Some("Error reading from (null)"),
                Some("Error reading from (null)"),
                Some("Empty key")
            ]
        );
    }

    #[test]
    fn hex_keys_are_pairs_run_together_or_all_split_by_colons() {
        let decoded: Vec<Option<Vec<u8>>> = [
            "6b6579", "6B:65:79", "6b:6579", "6b65:79", ":6b", "6b:", "6b6", "",
        ]
        .iter()
        .map(|text| decode_hex(text.as_bytes()).map(|key| key.to_vec()))
        .collect();
        let key = Some(b"key".to_vec());
        assert_eq!(
            decoded,
            [
                key.clone(),
                key,
                None,
                None,
                None,
                None,
                None,
                Some(Vec::new())
            ]
        );
    }

    #[test]
    fn coreutils_names_escape_newlines_only() {
        let escaped: Vec<(Vec<u8>, Vec<u8>)> = [&b"a\nb"[..], b"a\\b\nc", b"a\\b", b"a\rb"]
            .into_iter()
            .map(|name| {
                let (escape, name) = coreutils_name(name);
                (escape.to_vec(), name.into_owned())
            })
            .collect();
        assert_eq!(
            escaped,
            [
                (b"\\".to_vec(), b"a\\nb".to_vec()),
                (b"\\".to_vec(), b"a\\b\\nc".to_vec()),
                (Vec::new(), b"a\\b".to_vec()),
                (Vec::new(), b"a\rb".to_vec()),
            ]
        );
    }

    #[test]
    fn list_prints_three_to_a_row_and_ends_a_short_row() {
        let (code, out, _) = run(&["dgst", "-list"], b"");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            (
                code,
                lines.len(),
                lines.get(1).copied(),
                lines.last().copied()
            ),
            (
                0,
                1 + LIST.len().div_ceil(3),
                Some(format!("{:<26} {:<26} {:<26}", "-sha1", "-sha224", "-sha256").as_str()),
                Some(format!("{:<26} {:<26} ", "-shake256", "-ssl3-sha1").as_str())
            )
        );
    }

    #[test]
    fn every_listed_name_is_a_digest() {
        let unknown: Vec<&&str> = LIST
            .iter()
            .filter(|name| Algorithm::from_name(name).is_none())
            .collect();
        assert!(unknown.is_empty(), "{unknown:?}");
    }

    #[test]
    fn long_xof_output_streams_across_chunks() {
        let len = 200_000;
        let (code, out, _) = run_bytes(
            &["dgst", "-shake256", "-xoflen", "200000", "-binary"],
            b"abc",
        );
        let mut hasher = Hasher::new(Algorithm::Shake256);
        hasher.update(b"abc");
        let mut expected = vec![0u8; len];
        let read = hasher.finalize_xof_into(&mut expected);
        assert_eq!((code, out, read), (0, expected, Ok(())));
    }

    #[test]
    fn hmac_is_labelled_on_files_only() {
        let dir = std::env::temp_dir().join(format!("oxi-ssl-cli-dgst-{}", std::process::id()));
        let file = dir.join("abc.txt");
        let written = std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&file, b"abc"));
        let path = file.to_string_lossy().into_owned();
        let (_, from_file, _) = run(&["dgst", "-sha1", "-hmac", "key", &path], b"");
        let (_, from_stdin, _) = run(&["dgst", "-sha1", "-hmac", "key"], b"abc");
        let _ = std::fs::remove_dir_all(&dir);
        let tag = "4fd0b215276ef12f2b3e4c8ecac2811498b656fc";
        assert_eq!(
            (written.is_ok(), from_file, from_stdin),
            (
                true,
                format!("HMAC-SHA1({path})= {tag}\n"),
                format!("SHA1(stdin)= {tag}\n")
            )
        );
    }

    #[test]
    fn writerand_runs_after_a_failure() {
        let dir =
            std::env::temp_dir().join(format!("oxi-ssl-cli-writerand-{}", std::process::id()));
        let seed = dir.join("seed.bin");
        let made = std::fs::create_dir_all(&dir);
        let path = seed.to_string_lossy().into_owned();
        let (code, _, err) = run(&["dgst", "-writerand", &path, "-bogus"], b"");
        let len = std::fs::metadata(&seed).map(|meta| meta.len()).ok();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            (made.is_ok(), code, err.lines().next(), len),
            (
                true,
                1,
                Some("dgst: Unknown option or message digest: bogus"),
                Some(1024)
            )
        );
    }

    /// `dgst` and `mac`: a key file of 2,048 bytes is read, and a longer
    /// one, `/dev/zero` among them, is refused as 4.1.1 refuses it, `File F
    /// is too long`.
    #[test]
    fn key_files_past_2048_bytes_are_too_long() {
        use crate::keys::file::flood;

        let longest = flood::file("keyfile-2048", &[b'k'; 2048]);
        let long = flood::file("keyfile-2049", &[b'k'; 2049]);
        let msg = "../../rust/app-cases/files/keys/msg.txt";
        let mac = |file: &str| {
            let key = format!("keyfile:{file}");
            [
                run(
                    &["dgst", "-sha256", "-mac", "HMAC", "-macopt", &key, msg],
                    b"",
                ),
                run(
                    &[
                        "mac", "-digest", "SHA256", "-macopt", &key, "-in", msg, "HMAC",
                    ],
                    b"",
                ),
            ]
        };
        for (code, out, err) in mac(&longest.name()) {
            assert_eq!((code, err.as_str()), (0, ""), "{out}");
        }
        let too_long = |file: &str| {
            for (code, out, err) in mac(file) {
                assert_eq!((code, out.as_str()), (1, ""), "{err}");
                assert_eq!(err, format!("File {file} is too long\n"));
            }
        };
        too_long(&long.name());
        #[cfg(unix)]
        too_long("/dev/zero");
    }
}
