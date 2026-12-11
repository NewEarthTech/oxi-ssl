//! `enc`: encrypt or decrypt with a symmetric cipher, and base64 encode or
//! decode (openssl-enc(1)).
//!
//! The cipher is an option the table does not list, such as `-aes-256-cbc`
//! or `-chacha20`, held while the line is read and looked up once it is;
//! a cipher name run as a command (`oxi-ssl aes-128-cbc`) presets it, and
//! `base64` presets `-a`. The steps run in the oracle's order, each failing
//! with its words: the option loop, which reads `-kfile` and `-bufsize`
//! where they stand; the parameters; the `-rand` files; the cipher and the
//! `-md` digest; `-in`; the `-pass` source; `-out`; the passphrase prompt;
//! the salt and the key derivation; the IV and the key given in hex; `-p`
//! and `-P`; then the data.
//!
//! A passphrase derives the key and IV with the legacy derivation
//! (EVP_BytesToKey(3)), after a warning, or with PBKDF2 under `-pbkdf2` or
//! `-iter`, over the `-md` digest, SHA-256 by default. Encrypting with a
//! random salt writes it first, after `Salted__`; decrypting without `-S`
//! reads it from there. `-K` and `-iv` replace what the passphrase derives.
//!
//! The passphrase, the derived key and IV, and every buffer that holds
//! plaintext live in zeroizing buffers sized before they are filled, so no
//! copy of them is left in freed memory.
//!
//! The key wraps refuse to read stdin, and a read that fills the buffer,
//! with `Unstreamable cipher mode`, as the oracle does; they and ciphertext
//! stealing read as the oracle reads, filling the buffer unless the input
//! ends, since each read is a message to them (`cipher`).
//!
//! `-null` names the `NULL` cipher, which takes no key and no IV: it runs
//! through the same steps, so it asks for a passphrase unless `-K` is
//! given, warns that any `-K` digits are too long and that an `-iv` is not
//! used, and prints only the salt under `-p` and `-P`; the legacy
//! derivation fails under it, as the oracle reads a derivation of no bytes
//! as a failure, and PBKDF2 does not.
//!
//! The provider options are read as ADR 0012 places them
//! ([`Providers::take`]): where the oracle would fetch the cipher or the
//! `-md` digest and finds no provider to fetch it from, under
//! `-provider base` alone or a `-propquery` that names no property of the
//! default provider, the name is refused as an unknown one and `-list`
//! lists nothing; without the default provider, `-rand` and `-writerand`
//! have no generator to load or draw from.
//!
//! Not here: the ciphers oxi-ssl does not implement (SM4), `-debug`, and
//! the opaque-key options (`-skeyopt`, `-skeymgmt`, `-skeyuri`,
//! `-storepass`).

pub(crate) mod base64;
pub(super) mod cipher;

use std::io::{ErrorKind, Read, Write};

use oxi_ssl::hash::{Algorithm, bytes_to_key, pbkdf2};
use oxi_ssl::rand::{Rng, SystemRng};
use subtle::{Choice, ConditionallySelectable, ConstantTimeLess};
use zeroize::Zeroizing;

use self::base64::{BLOCK, Decoder, Encoder};
use self::cipher::{Cipher, Engine, LISTED, Lookup};
use super::params::{self, Providers};
use super::random::{self, RandomState};
use super::{hex_pair, usage_error};
use crate::Io;
use crate::keys::file::{Access, Input, Output, create_output, open_input};
use crate::keys::pass::{self, PASSWORD_FAILURE, Passphrase};
use crate::opts::{self, Entry, ParseError, Spec, Token, Value};
use crate::stream::Held;

pub(super) const SPEC: Spec = Spec {
    command: "enc",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::flag("list", "List ciphers"),
        Entry::flag("ciphers", "Alias for -list"),
        Entry::flag("e", "Encrypt"),
        Entry::flag("d", "Decrypt"),
        Entry::flag("p", "Print the iv/key"),
        Entry::flag("P", "Print the iv/key and exit"),
        Entry::Section("Input options"),
        Entry::opt("in", Value::InFile, "Input file"),
        Entry::Section("Output options"),
        Entry::opt("out", Value::OutFile, "Output file"),
        Entry::flag("v", "Verbose output"),
        Entry::flag("a", "Base64 encode/decode, depending on encryption flag"),
        Entry::flag("base64", "Same as option -a"),
        Entry::flag(
            "A",
            "Used with -[base64|a] to specify base64 buffer as a single line",
        ),
        Entry::Section("Encryption options"),
        Entry::flag("nopad", "Disable standard block padding"),
        Entry::flag("salt", "Use salt in the KDF (default)"),
        Entry::flag("nosalt", "Do not use salt in the KDF"),
        Entry::opt("bufsize", Value::Str, "Buffer size"),
        Entry::opt("K", Value::Str, "Raw key, in hex"),
        Entry::opt("S", Value::Str, "Salt, in hex"),
        Entry::opt("iv", Value::Str, "IV in hex"),
        Entry::opt(
            "md",
            Value::Str,
            "Use specified digest to create a key from the passphrase",
        ),
        Entry::opt("k", Value::Str, "Passphrase (Deprecated)"),
        Entry::opt(
            "kfile",
            Value::InFile,
            "Read passphrase from file (Deprecated)",
        ),
        Entry::opt("pass", Value::Str, "Passphrase source"),
        Entry::opt(
            "iter",
            Value::Positive,
            "Specify the iteration count and force the use of PBKDF2\n                     Default: 10000",
        ),
        Entry::flag(
            "pbkdf2",
            "Use password-based key derivation function 2 (PBKDF2)\n                     Use -iter to change the iteration count from 10000",
        ),
        Entry::flag("none", "Don't encrypt"),
        Entry::opt(
            "saltlen",
            Value::Positive,
            "Specify the PBKDF2 salt length (in bytes)\n                     Default: 16",
        ),
        Entry::flag("", "Any supported cipher"),
        Entry::Section("Random state options"),
        random::RAND,
        random::WRITERAND,
        Entry::Section("Provider options"),
        params::PROVIDER_PATH,
        params::PROVIDER,
        params::PROVPARAM,
        params::PROPQUERY,
    ],
};

/// The read size without `-bufsize`.
const DEFAULT_BUFSIZE: usize = 8 * 1024;

/// The most bytes read at a time, whatever `-bufsize` asks: the output
/// does not depend on it, and a buffer of 2 GiB helps no one.
const MAX_READ: usize = 64 * 1024;

/// The smallest buffer `-a` reads with: a smaller `-bufsize` grows to it.
const BASE64_MIN_BUFSIZE: usize = 80;

/// The oracle's refusal of a key wrap on stdin, or on a read that fills
/// the buffer, since a wrap takes the whole input at once.
const UNSTREAMABLE: &str = "Unstreamable cipher mode";

/// The PBKDF2 iterations without `-iter`.
const DEFAULT_ITERATIONS: u32 = 10_000;

/// The salt of the legacy derivation, and of PBKDF2 without `-saltlen`.
const SALT_LEN: usize = 8;

/// The longest salt `-saltlen` gives.
const MAX_SALT_LEN: usize = 16;

/// The longest `-kfile` line, as the oracle reads it.
const KFILE_LINE_MAX: usize = 127;

/// The longest answer to the passphrase prompt.
const PROMPT_MAX: usize = 512;

const MAGIC: &[u8; 8] = b"Salted__";

/// What `-p` and `-P` ask for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Print {
    #[default]
    Nothing,
    /// `-p`: print the salt, key, and IV, then run.
    Keys,
    /// `-P`: print them and stop.
    KeysOnly,
}

/// The command line, once read. Values borrow the arguments.
struct Request<'a> {
    /// The one option the table does not list, which must name a cipher.
    cipher: Option<&'a [u8]>,
    encrypt: bool,
    base64: bool,
    one_line: bool,
    print: Print,
    verbose: bool,
    nopad: bool,
    salt: bool,
    salt_hex: Option<&'a [u8]>,
    key_hex: Option<&'a [u8]>,
    iv_hex: Option<&'a [u8]>,
    md: Option<&'a [u8]>,
    /// The passphrase of the last `-k` or `-kfile`.
    passphrase: Option<Passphrase>,
    pass: Option<&'a [u8]>,
    pbkdf2: bool,
    iterations: Option<u32>,
    saltlen: Option<usize>,
    bufsize: usize,
    input: Option<&'a [u8]>,
    output: Option<&'a [u8]>,
}

impl Default for Request<'_> {
    fn default() -> Self {
        Self {
            cipher: None,
            encrypt: true,
            base64: false,
            one_line: false,
            print: Print::Nothing,
            verbose: false,
            nopad: false,
            salt: true,
            salt_hex: None,
            key_hex: None,
            iv_hex: None,
            md: None,
            passphrase: None,
            pass: None,
            pbkdf2: false,
            iterations: None,
            saltlen: None,
            bufsize: DEFAULT_BUFSIZE,
            input: None,
            output: None,
        }
    }
}

/// What a command name presets: a cipher name, or base64 for `base64`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Preset<'a> {
    /// The cipher the command is named for.
    pub cipher: Option<&'a [u8]>,
    /// Whether the command is `base64`.
    pub base64: bool,
}

/// Runs `enc`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    run_as("enc", Preset::default(), args, io)
}

/// Whether `name`, a command name that is no standard command, is one
/// `enc` runs as: `base64`, or a name a cipher option takes.
pub fn is_command(name: &[u8]) -> bool {
    name == b"base64" || Lookup::find(name) != Lookup::Unknown
}

/// The cipher commands `help` lists: the oracle's, for the ciphers oxi-ssl
/// runs.
pub const COMMANDS: &[&str] = &[
    "aes-128-cbc",
    "aes-128-ecb",
    "aes-192-cbc",
    "aes-192-ecb",
    "aes-256-cbc",
    "aes-256-ecb",
    "aria-128-cbc",
    "aria-128-cfb",
    "aria-128-cfb1",
    "aria-128-cfb8",
    "aria-128-ctr",
    "aria-128-ecb",
    "aria-128-ofb",
    "aria-192-cbc",
    "aria-192-cfb",
    "aria-192-cfb1",
    "aria-192-cfb8",
    "aria-192-ctr",
    "aria-192-ecb",
    "aria-192-ofb",
    "aria-256-cbc",
    "aria-256-cfb",
    "aria-256-cfb1",
    "aria-256-cfb8",
    "aria-256-ctr",
    "aria-256-ecb",
    "aria-256-ofb",
    "base64",
    "camellia-128-cbc",
    "camellia-128-ecb",
    "camellia-192-cbc",
    "camellia-192-ecb",
    "camellia-256-cbc",
    "camellia-256-ecb",
    "des-ede",
    "des-ede-cbc",
    "des-ede-cfb",
    "des-ede-ofb",
    "des-ede3",
    "des-ede3-cbc",
    "des-ede3-cfb",
    "des-ede3-ofb",
    "des3",
];

/// Runs `enc` under the name `command`, which prefixes its usage errors,
/// with `preset` in force until an option says otherwise.
pub fn run_as(command: &str, preset: Preset<'_>, args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let mut random = RandomState::default();
    let mut providers = Providers::default();
    let code = match encipher(command, preset, args, &mut random, &mut providers, io) {
        Ok(code) | Err(code) => code,
    };
    random.finish_from(providers.has_default(), code, io)
}

/// Everything but `-writerand`. `Err` carries the exit code of a command
/// that stopped early, after saying why.
fn encipher(
    command: &str,
    preset: Preset<'_>,
    args: &[Vec<u8>],
    random: &mut RandomState,
    providers: &mut Providers,
    io: &mut Io<'_>,
) -> Result<u8, u8> {
    let mut request = parse(command, args, random, providers, io)?;
    request.base64 |= preset.base64;
    if request.base64 {
        request.bufsize = request.bufsize.max(BASE64_MIN_BUFSIZE);
    }
    random.load_into(providers.has_default(), io)?;
    let cipher = match request.cipher.or(preset.cipher) {
        None => None,
        Some(name) => Some(lookup(command, name, providers.fetch(), io)?),
    };
    let md = match request.md {
        None => Algorithm::Sha256,
        Some(name) => match std::str::from_utf8(name)
            .ok()
            .and_then(Algorithm::from_name)
            .filter(|_| providers.fetch())
        {
            Some(md) => md,
            None => {
                let line = [&b"Unknown option or message digest: "[..], name].concat();
                return Err(usage_line(command, &line, io));
            }
        },
    };
    if request.verbose {
        say!(io.stdout, format!("bufsize={}", request.bufsize));
    }
    if cipher.is_some_and(|cipher| !cipher.mode.streams())
        && request.input.is_none()
        && request.print != Print::KeysOnly
    {
        say!(io.stderr, UNSTREAMABLE);
        return Err(1);
    }
    let input = open_input(request.input, io).map_err(|_| 1u8)?;
    if request.passphrase.is_none()
        && let Some(source) = request.pass
    {
        let fetched =
            pass::fetch(command, Some(source), None, PASSWORD_FAILURE, io).map_err(|_| 1u8)?;
        request.passphrase = fetched.input;
    }
    let output = create_output(request.output, Access::Public, None, io).map_err(|_| 1u8)?;
    let mut run = Run {
        source: Source::new(input, &request),
        sink: Sink::new(output, &request),
    };
    let engine = match cipher {
        Some(cipher) => match keys(cipher, md, &mut request, &mut run, io)? {
            Some(engine) => Some(engine),
            None => return Ok(0),
        },
        None => None,
    };
    run.process(engine, &request, io)
}

/// Reads the command line, acting on the options the oracle acts on as it
/// reads them: `-list`, `-help`, `-kfile`, `-bufsize`, and the provider
/// options.
fn parse<'a>(
    command: &str,
    args: &'a [Vec<u8>],
    random: &mut RandomState,
    providers: &mut Providers,
    io: &mut Io<'_>,
) -> Result<Request<'a>, u8> {
    let mut request = Request::default();
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (name, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value),
            Ok(Token::Unlisted(name)) => {
                if let Some(first) = request.cipher.take() {
                    let error = ParseError::MultipleCiphers(first.to_vec(), name.to_vec());
                    return Err(usage_error(command, &SPEC, &error, io));
                }
                request.cipher = Some(name);
                continue;
            }
            Err(error) => return Err(usage_error(command, &SPEC, &error, io)),
        };
        if random.take(name, value)
            || providers.take(command, name, value.unwrap_or_default(), io)?
        {
            continue;
        }
        match (name, value) {
            ("list" | "ciphers", _) => return Err(list(providers.fetch(), io)),
            ("e", _) => request.encrypt = true,
            ("d", _) => request.encrypt = false,
            ("p", _) => request.print = Print::Keys,
            ("P", _) => request.print = Print::KeysOnly,
            ("in", value) => request.input = value,
            ("out", value) => request.output = value,
            ("v", _) => request.verbose = true,
            ("a" | "base64", _) => request.base64 = true,
            ("A", _) => request.one_line = true,
            ("nopad", _) => request.nopad = true,
            ("salt", _) => request.salt = true,
            ("nosalt", _) => request.salt = false,
            ("bufsize", Some(value)) => {
                request.bufsize = bufsize(value).map_err(|error| match error {
                    Some(error) => usage_error(command, &SPEC, &error, io),
                    None => usage_error(command, &SPEC, &ParseError::Incomplete, io),
                })?;
            }
            ("K", value) => request.key_hex = value,
            ("S", value) => request.salt_hex = value,
            ("iv", value) => request.iv_hex = value,
            ("md", value) => request.md = value,
            ("k", Some(value)) => request.passphrase = Some(Zeroizing::new(value.to_vec())),
            ("kfile", Some(path)) => {
                request.passphrase = Some(kfile(command, path, io)?);
            }
            ("pass", value) => request.pass = value,
            ("iter", Some(value)) => {
                request.iterations = positive(value);
                request.pbkdf2 = true;
            }
            ("pbkdf2", _) => request.pbkdf2 = true,
            ("saltlen", Some(value)) => {
                request.saltlen = positive(value).map(|n| (n as usize).min(MAX_SALT_LEN));
            }
            _ => {}
        }
    }
    if let Some(param) = parser.params().first() {
        let error = match request.cipher {
            Some(cipher) => ParseError::ExtraUnknown(cipher.to_vec(), param.to_vec()),
            None => ParseError::Extra(param.to_vec()),
        };
        return Err(usage_error(command, &SPEC, &error, io));
    }
    Ok(request)
}

/// A `Positive` option's value, which the parser has checked.
fn positive(value: &[u8]) -> Option<u32> {
    opts::integer(value)
        .ok()
        .and_then(|n| u32::try_from(n).ok())
}

/// The `-bufsize` value: an integer as an integer option reads it, with an
/// optional `k` for KiB. `Err(Some)` for one that does not parse, which
/// the oracle names; `Err(None)` for one below 0 or above 2^31 − 1, which
/// gets only the usage hint.
fn bufsize(value: &[u8]) -> Result<usize, Option<ParseError>> {
    let (digits, scale) = match value.strip_suffix(b"k") {
        Some(digits) => (digits, 1024),
        None => (value, 1),
    };
    let number = opts::integer(digits).map_err(|_| Some(bad_number(value)))?;
    let size = number.checked_mul(scale).ok_or(None)?;
    match usize::try_from(size) {
        Ok(size) if size <= i32::MAX as usize => Ok(size),
        _ => Err(None),
    }
}

/// The oracle's error for a `-bufsize` that does not parse, which names
/// the base the whole value starts with.
fn bad_number(value: &[u8]) -> ParseError {
    match opts::integer(value) {
        Err(error) => error,
        Ok(_) => ParseError::BadNumber(value.to_vec(), opts::Radix::Decimal),
    }
}

/// Prints `line` with the command's prefix, then the usage hint, and
/// returns the exit code 1.
fn usage_line(command: &str, line: &[u8], io: &mut Io<'_>) -> u8 {
    say!(io.stderr, command, ": ", line);
    usage_error(command, &SPEC, &ParseError::Incomplete, io)
}

/// The passphrase on the first line of the `-kfile` file, read as the
/// option is: at most 127 bytes, up to a newline or a NUL, with the
/// carriage returns and newlines at its end dropped, but never its first
/// byte. A passphrase shorter than two bytes after that is refused.
fn kfile(command: &str, path: &[u8], io: &mut Io<'_>) -> Result<Passphrase, u8> {
    let file = match std::fs::File::open(opts::path(path)) {
        Ok(file) => file,
        Err(error) => {
            say!(
                io.stderr,
                "Can't open \"",
                path,
                "\" for reading, ",
                super::strerror(&error)
            );
            return Err(usage_error(command, &SPEC, &ParseError::Incomplete, io));
        }
    };
    let line = match Held::new(file).read_line(KFILE_LINE_MAX) {
        Ok(Some(line)) => line,
        Ok(None) | Err(_) => {
            say!(io.stderr, command, " Can't read key from ", path);
            return Err(usage_error(command, &SPEC, &ParseError::Incomplete, io));
        }
    };
    let text = line.split(|&byte| byte == 0).next().unwrap_or_default();
    let mut last = text.len().saturating_sub(1);
    while last > 0 && matches!(text.get(last), Some(b'\r' | b'\n')) {
        last -= 1;
    }
    if last < 1 {
        return Err(usage_line(command, b"zero length password", io));
    }
    let mut passphrase = Zeroizing::new(Vec::with_capacity(last + 1));
    passphrase.extend_from_slice(text.get(..=last).unwrap_or_default());
    Ok(passphrase)
}

/// The cipher `name` names, or the oracle's refusal: every name is an
/// unknown one when the providers loaded leave nothing to `fetch`.
fn lookup(command: &str, name: &[u8], fetch: bool, io: &mut Io<'_>) -> Result<&'static Cipher, u8> {
    let found = if fetch {
        Lookup::find(name)
    } else {
        Lookup::Unknown
    };
    match found {
        Lookup::Cipher(cipher) => Ok(cipher),
        Lookup::Aead => Err(usage_line(command, b"AEAD ciphers not supported", io)),
        Lookup::Xts => {
            say!(io.stderr, command, " XTS ciphers not supported");
            Err(usage_error(command, &SPEC, &ParseError::Incomplete, io))
        }
        Lookup::Unknown => {
            let error = ParseError::UnknownCipher(name.to_vec());
            Err(usage_error(command, &SPEC, &error, io))
        }
    }
}

/// `-list`: the cipher options, three to a row, or, when the providers
/// loaded so far leave nothing to `fetch`, none, and the oracle's empty
/// row.
fn list(fetch: bool, io: &mut Io<'_>) -> u8 {
    let listed = if fetch { LISTED } else { &[] };
    let mut out = String::from("Supported ciphers:\n");
    for (i, name) in listed.iter().enumerate() {
        out.push_str(&format!("-{name:<25}"));
        out.push(if i % 3 == 2 { '\n' } else { ' ' });
    }
    if listed.is_empty() || !listed.len().is_multiple_of(3) {
        out.push('\n');
    }
    match Output::Stdout.write_all(out.as_bytes(), io.stdout) {
        Ok(()) => 0,
        Err(error) => Output::Stdout.failed("enc", &error, io.stderr),
    }
}

/// The salt, key, and IV, and the engine they key, or `None` after `-P`
/// printed them. Encrypting with a random salt writes the salt header.
fn keys(
    cipher: &'static Cipher,
    md: Algorithm,
    request: &mut Request<'_>,
    run: &mut Run<'_>,
    io: &mut Io<'_>,
) -> Result<Option<Engine>, u8> {
    if request.passphrase.is_none() && request.key_hex.is_none() {
        request.passphrase = Some(prompt(cipher, request.encrypt, io)?);
    }
    let salt_len = if request.pbkdf2 {
        request.saltlen.unwrap_or(SALT_LEN)
    } else {
        SALT_LEN
    };
    let mut salt = None;
    let mut key = Zeroizing::new(vec![0u8; cipher.key_len]);
    let mut iv = Zeroizing::new(vec![0u8; cipher.iv_len]);
    if let Some(passphrase) = request.passphrase.as_deref() {
        if request.salt {
            salt = Some(read_salt(request, salt_len, run, io)?);
        }
        let derived = derive(cipher, md, request, passphrase, salt.as_deref(), io)?;
        key.copy_from_slice(derived.get(..cipher.key_len).unwrap_or_default());
        iv.copy_from_slice(derived.get(cipher.key_len..).unwrap_or_default());
    }
    if let Some(hex) = request.iv_hex {
        if cipher.iv_len == 0 {
            say!(io.stderr, "warning: iv not used by this cipher");
        } else {
            iv = parse_hex(hex, cipher.iv_len, "iv", io)?;
        }
    } else if cipher.iv_len > 0 && request.passphrase.is_none() && cipher.default_iv().is_none() {
        say!(io.stderr, "iv undefined");
        return Err(1);
    }
    // An AES key wrap runs under `-iv` or its default, never under what a
    // passphrase derives, though `-p` prints that.
    let run_iv = match (request.iv_hex, cipher.default_iv()) {
        (None, Some(default)) => default,
        _ => &iv[..],
    };
    if let Some(hex) = request.key_hex {
        key = parse_hex(hex, cipher.key_len, "key", io)?;
    }
    if request.print != Print::Nothing {
        let salt = match (&salt, request.salt) {
            (Some(salt), _) => Some(salt.to_vec()),
            // The oracle prints whatever its unused salt buffer holds; a
            // fresh random salt has the same shape.
            (None, true) => {
                let mut unused = vec![0u8; salt_len];
                let _ = SystemRng.fill_bytes(&mut unused);
                Some(unused)
            }
            (None, false) => None,
        };
        // So with an AES key wrap's IV that nothing set: the oracle prints
        // whatever its IV buffer holds.
        let unset = (request.passphrase.is_none() && request.iv_hex.is_none()).then(|| {
            let mut unset = vec![0u8; iv.len()];
            let _ = SystemRng.fill_bytes(&mut unset);
            unset
        });
        print_keys(salt.as_deref(), &key, unset.as_deref().unwrap_or(&iv), io);
        if request.print == Print::KeysOnly {
            return Ok(None);
        }
    }
    Ok(Engine::new(
        cipher,
        &key,
        run_iv,
        request.encrypt,
        request.nopad,
    ))
}

/// Asks for the passphrase of `cipher`, twice when encrypting.
fn prompt(cipher: &Cipher, encrypt: bool, io: &mut Io<'_>) -> Result<Passphrase, u8> {
    let direction = if encrypt { "encryption" } else { "decryption" };
    let ask = format!("enter {} {direction} password:", cipher.name);
    let answer = pass::prompt_verified(ask.as_bytes(), encrypt, PROMPT_MAX, "-pass", io);
    match answer {
        Some(passphrase) if !passphrase.is_empty() => Ok(passphrase),
        Some(_) => Err(1),
        None => {
            say!(io.stderr, "bad password read");
            Err(1)
        }
    }
}

/// The salt: `-S` in hex, a random one written after `Salted__` when
/// encrypting, or the one after `Salted__` at the start of the input when
/// decrypting.
fn read_salt(
    request: &Request<'_>,
    len: usize,
    run: &mut Run<'_>,
    io: &mut Io<'_>,
) -> Result<Vec<u8>, u8> {
    if let Some(hex) = request.salt_hex {
        return parse_hex(hex, len, "salt", io).map(|salt| salt.to_vec());
    }
    if request.encrypt {
        let mut salt = vec![0u8; len];
        if SystemRng.fill_bytes(&mut salt).is_err() {
            say!(io.stderr, "RAND_bytes failed");
            return Err(1);
        }
        if request.print == Print::KeysOnly {
            return Ok(salt);
        }
        let header = [&MAGIC[..], &salt].concat();
        if run.sink.write(&header, io.stdout).is_err() {
            say!(io.stderr, "error writing output file");
            return Err(1);
        }
        return Ok(salt);
    }
    let mut magic = [0u8; MAGIC.len()];
    if run.source.read_exact(&mut magic, &mut io.stdin) != magic.len() {
        say!(io.stderr, "error reading input file");
        return Err(1);
    }
    if &magic != MAGIC {
        say!(io.stderr, "bad magic number");
        return Err(1);
    }
    let mut salt = vec![0u8; len];
    if run.source.read_exact(&mut salt, &mut io.stdin) != salt.len() {
        say!(io.stderr, "error reading input file");
        return Err(1);
    }
    Ok(salt)
}

/// The key and IV `passphrase` derives, in one zeroizing buffer.
fn derive(
    cipher: &Cipher,
    md: Algorithm,
    request: &Request<'_>,
    passphrase: &[u8],
    salt: Option<&[u8]>,
    io: &mut Io<'_>,
) -> Result<Zeroizing<Vec<u8>>, u8> {
    let mut derived = Zeroizing::new(vec![0u8; cipher.key_len + cipher.iv_len]);
    let salt = salt.unwrap_or_default();
    if request.pbkdf2 {
        let iterations = request.iterations.unwrap_or(DEFAULT_ITERATIONS);
        if pbkdf2::derive_dyn(md, passphrase, salt, iterations, &mut derived).is_err() {
            say!(io.stderr, "PKCS5_PBKDF2_HMAC failed");
            return Err(1);
        }
    } else {
        say!(io.stderr, "*** WARNING : deprecated key derivation used.");
        say!(io.stderr, "Using -iter or -pbkdf2 would be better.");
        // The oracle takes the length EVP_BytesToKey(3) returns as whether
        // it worked, so a derivation of no bytes, `NULL`'s, fails there.
        if derived.is_empty()
            || bytes_to_key::derive_dyn(md, passphrase, salt, 1, &mut derived).is_err()
        {
            say!(io.stderr, "EVP_BytesToKey failed");
            return Err(1);
        }
    }
    Ok(derived)
}

/// `text`, hex digits for a value of `len` bytes, read as the oracle reads
/// `-K`, `-iv`, and `-S`: a longer string is cut and a shorter one padded
/// with zero bytes, each with a warning, and an odd last digit is the high
/// half of its byte. The digits are decoded without branching on them;
/// only whether all were hex decides anything.
fn parse_hex(
    text: &[u8],
    len: usize,
    what: &str,
    io: &mut Io<'_>,
) -> Result<Zeroizing<Vec<u8>>, u8> {
    let digits = text.len();
    if digits > 2 * len {
        say!(io.stderr, "hex string is too long, ignoring excess");
    } else if digits < 2 * len {
        say!(
            io.stderr,
            "hex string is too short, padding with zero bytes to length"
        );
    }
    let mut value = Zeroizing::new(vec![0u8; len]);
    let mut valid = Choice::from(1);
    for (i, &digit) in text.iter().take(2 * len).enumerate() {
        let (nibble, is_hex) = hex_nibble(digit);
        valid &= is_hex;
        if let Some(byte) = value.get_mut(i / 2) {
            *byte |= if i % 2 == 0 { nibble << 4 } else { nibble };
        }
    }
    if bool::from(valid) {
        return Ok(value);
    }
    say!(io.stderr, "non-hex digit");
    say!(io.stderr, format!("invalid hex {what} value"));
    Err(1)
}

/// The value of one hex digit, 0 for anything else, and whether it was one.
fn hex_nibble(digit: u8) -> (u8, Choice) {
    let decimal = digit.wrapping_sub(b'0');
    let is_decimal = decimal.ct_lt(&10);
    let letter = (digit | 0x20).wrapping_sub(b'a');
    let is_letter = letter.ct_lt(&6);
    let value = u8::conditional_select(&0, &decimal, is_decimal);
    let value = u8::conditional_select(&value, &letter.wrapping_add(10), is_letter);
    (value, is_decimal | is_letter)
}

/// The `-p` lines, on stdout: the salt unless there is none, then the key
/// and the IV, each in uppercase hex, each only if the cipher has one.
fn print_keys(salt: Option<&[u8]>, key: &[u8], iv: &[u8], io: &mut Io<'_>) {
    let mut text = Zeroizing::new(Vec::with_capacity(
        16 + 2 * (salt.map_or(0, <[u8]>::len) + key.len() + iv.len()),
    ));
    let mut line = |label: &[u8], bytes: &[u8]| {
        text.extend_from_slice(label);
        for &byte in bytes {
            text.extend_from_slice(&hex_pair(byte).map(|digit| digit.to_ascii_uppercase()));
        }
        text.push(b'\n');
    };
    if let Some(salt) = salt {
        line(b"salt=", salt);
    }
    if !key.is_empty() {
        line(b"key=", key);
    }
    if !iv.is_empty() {
        line(b"iv =", iv);
    }
    let _ = io.stdout.write_all(&text);
}

/// Where the data comes from: the input, through the base64 decoder when
/// decrypting with `-a`. Decoded bytes wait in a zeroizing buffer. The
/// decoder is fed at most a block of the input at a time, only when the
/// bytes waiting run out, so that it decodes no block, and meets no end of
/// the base64, before the oracle would.
struct Source {
    /// The input file, or `None` for stdin.
    file: Option<std::fs::File>,
    decoder: Option<Decoder>,
    raw: Zeroizing<Vec<u8>>,
    decoded: Zeroizing<Vec<u8>>,
    /// Where the unread decoded bytes start.
    at: usize,
    /// Whether the input has ended: a read found its end, or the base64
    /// did.
    ended: bool,
    /// Bytes read from the input, for `-v`.
    read: u64,
}

impl Source {
    fn new(input: Input, request: &Request<'_>) -> Self {
        let size = request.bufsize.clamp(1, MAX_READ);
        let decoder = (request.base64 && !request.encrypt).then(|| Decoder::new(request.one_line));
        let decoding = decoder.is_some();
        Self {
            file: match input {
                Input::File(file) => Some(file),
                Input::Stdin { .. } => None,
            },
            decoder,
            raw: Zeroizing::new(vec![0u8; if decoding { BLOCK } else { 0 }]),
            decoded: Zeroizing::new(Vec::with_capacity(if decoding { size + 4096 } else { 0 })),
            at: 0,
            ended: false,
            read: 0,
        }
    }

    /// Reads up to `buf.len()` bytes; 0 at the end. A read error ends the
    /// input, as the oracle ends it there.
    fn read(&mut self, buf: &mut [u8], stdin: &mut dyn Read) -> usize {
        if self.decoder.is_none() {
            if self.ended {
                return 0;
            }
            let n = self.read_raw(buf, stdin);
            self.ended = n == 0;
            return n;
        }
        loop {
            let waiting = self.decoded.get(self.at..).unwrap_or_default();
            if !waiting.is_empty() || self.ended {
                let n = waiting.len().min(buf.len());
                buf.get_mut(..n)
                    .unwrap_or_default()
                    .copy_from_slice(waiting.get(..n).unwrap_or_default());
                self.at += n;
                return n;
            }
            self.decoded.clear();
            self.at = 0;
            let mut raw = core::mem::take(&mut self.raw);
            let n = self.read_raw(&mut raw, stdin);
            let (Some(decoder), Some(chunk)) = (self.decoder.as_mut(), raw.get(..n)) else {
                return 0;
            };
            if n == 0 {
                decoder.finish(&mut self.decoded);
                self.ended = true;
            } else {
                decoder.update(chunk, &mut self.decoded);
                self.ended = decoder.done();
            }
            self.raw = raw;
        }
    }

    /// Reads `size` bytes into `buf`, or as many as the input has left,
    /// growing `buf` as it fills; the count read. A full buffer moves to a
    /// new one twice its size, and the old one is wiped as it drops, so no
    /// copy of the data is left behind.
    fn fill(&mut self, buf: &mut Zeroizing<Vec<u8>>, size: usize, stdin: &mut dyn Read) -> usize {
        let mut filled = 0;
        while filled < size {
            if filled == buf.len() {
                let len = size.min(filled.saturating_mul(2).max(MAX_READ));
                let mut bigger = Zeroizing::new(vec![0u8; len]);
                bigger
                    .get_mut(..filled)
                    .unwrap_or_default()
                    .copy_from_slice(buf.get(..filled).unwrap_or_default());
                *buf = bigger;
            }
            let end = size.min(buf.len());
            let n = self.read_exact(buf.get_mut(filled..end).unwrap_or_default(), stdin);
            if n == 0 {
                break;
            }
            filled += n;
        }
        filled
    }

    /// Fills `buf` as far as the input goes; the count read.
    fn read_exact(&mut self, buf: &mut [u8], stdin: &mut dyn Read) -> usize {
        let mut filled = 0;
        while let Some(rest) = buf.get_mut(filled..)
            && !rest.is_empty()
        {
            let n = self.read(rest, stdin);
            if n == 0 {
                break;
            }
            filled += n;
        }
        filled
    }

    fn read_raw(&mut self, buf: &mut [u8], stdin: &mut dyn Read) -> usize {
        loop {
            let read = match &mut self.file {
                Some(file) => file.read(buf),
                None => stdin.read(buf),
            };
            match read {
                Ok(n) => {
                    self.read += n as u64;
                    return n;
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(_) => return 0,
            }
        }
    }
}

/// Where the data goes: the output, through the base64 encoder when
/// encrypting with `-a`.
struct Sink<'p> {
    output: Output<'p>,
    encoder: Option<Encoder>,
    encoded: Vec<u8>,
    /// Bytes written to the output, for `-v`.
    written: u64,
}

impl<'p> Sink<'p> {
    fn new(output: Output<'p>, request: &Request<'_>) -> Self {
        Self {
            output,
            encoder: (request.base64 && request.encrypt).then(|| Encoder::new(request.one_line)),
            encoded: Vec::new(),
            written: 0,
        }
    }

    fn write(&mut self, data: &[u8], stdout: &mut dyn Write) -> std::io::Result<()> {
        match &mut self.encoder {
            Some(encoder) => {
                self.encoded.clear();
                encoder.update(data, &mut self.encoded);
                let encoded = core::mem::take(&mut self.encoded);
                let written = self.put(&encoded, stdout);
                self.encoded = encoded;
                written
            }
            None => self.put(data, stdout),
        }
    }

    fn finish(mut self, stdout: &mut dyn Write) -> std::io::Result<u64> {
        if let Some(encoder) = self.encoder.take() {
            let mut last = Vec::new();
            encoder.finish(&mut last);
            self.put(&last, stdout)?;
        }
        Ok(self.written)
    }

    fn put(&mut self, bytes: &[u8], stdout: &mut dyn Write) -> std::io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.output.write_all(bytes, stdout)?;
        self.written += bytes.len() as u64;
        Ok(())
    }
}

/// The data's way through the command.
struct Run<'p> {
    source: Source,
    sink: Sink<'p>,
}

impl Run<'_> {
    /// Reads, runs `engine` over, and writes the data, in `-bufsize`
    /// pieces; `-bufsize 0` reads nothing.
    fn process(
        mut self,
        engine: Option<Engine>,
        request: &Request<'_>,
        io: &mut Io<'_>,
    ) -> Result<u8, u8> {
        let mut engine = engine;
        // A cipher that takes whole messages sees each read as the oracle
        // reads, filling the buffer unless the input ends; a key wrap, which
        // refuses a read that fills it while the input goes on, reads the
        // whole `-bufsize`.
        let whole = engine.as_ref().is_some_and(Engine::takes_pieces);
        let streams = engine.as_ref().is_none_or(Engine::streams);
        let size = if streams {
            request.bufsize.min(MAX_READ)
        } else {
            request.bufsize
        };
        let mut input = Zeroizing::new(vec![0u8; size.min(MAX_READ)]);
        let mut out = Zeroizing::new(Vec::new());
        let failed = |io: &mut Io<'_>| {
            say!(io.stderr, "error writing output file");
            1u8
        };
        loop {
            let n = match size {
                0 => 0,
                _ if whole => self.source.fill(&mut input, size, &mut io.stdin),
                _ => self.source.read(&mut input, &mut io.stdin),
            };
            let Some(data) = input.get(..n).filter(|data| !data.is_empty()) else {
                break;
            };
            if !streams && n == request.bufsize && !self.source.ended {
                say!(io.stderr, UNSTREAMABLE);
                return Err(1);
            }
            // Room for what the engine adds: two blocks of padding, or a
            // key wrap's 16 bytes for each piece.
            let room = n + 16 * (n / cipher::PIECE + 2);
            if out.capacity() < room {
                out = Zeroizing::new(Vec::with_capacity(room));
            }
            out.clear();
            let refused = match &mut engine {
                Some(engine) => engine.update(data, &mut out).is_err(),
                None => {
                    out.extend_from_slice(data);
                    false
                }
            };
            self.sink.write(&out, io.stdout).map_err(|_| failed(io))?;
            if refused {
                return Err(failed(io));
            }
        }
        out.clear();
        if let Some(engine) = engine
            && engine.finish(&mut out).is_err()
        {
            let direction = if request.encrypt {
                "encrypt"
            } else {
                "decrypt"
            };
            say!(io.stderr, format!("bad {direction}"));
            return Err(1);
        }
        self.sink.write(&out, io.stdout).map_err(|_| failed(io))?;
        let read = self.source.read;
        let written = self.sink.finish(io.stdout).map_err(|_| failed(io))?;
        if request.verbose {
            say!(io.stderr, format!("bytes read   : {read:8}"));
            say!(io.stderr, format!("bytes written: {written:8}"));
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::{bufsize, hex_nibble, parse_hex};
    use crate::commands::testing::{run, with_io};

    #[test]
    fn every_byte_is_a_hex_digit_or_not() {
        for byte in 0..=u8::MAX {
            let (value, is_hex) = hex_nibble(byte);
            let expected = char::from(byte).to_digit(16);
            assert_eq!(bool::from(is_hex), expected.is_some(), "{byte}");
            assert_eq!(u32::from(value), expected.unwrap_or(0), "{byte}");
        }
    }

    #[test]
    fn hex_is_cut_or_padded_with_a_warning_and_an_odd_digit_is_high() {
        let parse = |text: &str, len| {
            with_io(b"", |io| {
                parse_hex(text.as_bytes(), len, "key", io).map(|v| v.to_vec())
            })
            .0
        };
        assert_eq!(parse("1", 2), Ok(vec![0x10, 0]));
        assert_eq!(parse("0102ff", 2), Ok(vec![1, 2]));
        assert_eq!(parse("0102zz", 2), Ok(vec![1, 2]));
        assert_eq!(parse("", 1), Ok(vec![0]));
        assert_eq!(parse("0x01", 2), Err(1));
        assert_eq!(parse("AbCd", 2), Ok(vec![0xab, 0xcd]));
        let (code, _, err) = run(&["enc", "-aes-128-cbc", "-K", "0g", "-iv", "00"], b"");
        assert_eq!(code, 1);
        assert_eq!(
            err,
            "hex string is too short, padding with zero bytes to length\n\
             hex string is too short, padding with zero bytes to length\n\
             non-hex digit\ninvalid hex key value\n"
        );
    }

    #[test]
    fn bufsize_reads_like_an_integer_option_with_a_k_suffix() {
        let read = |text: &str| bufsize(text.as_bytes()).map_err(|error| error.map(|e| e.lines()));
        assert_eq!(read("0"), Ok(0));
        assert_eq!(read("1k"), Ok(1024));
        assert_eq!(read("010"), Ok(8));
        assert_eq!(read("0x10"), Ok(16));
        assert_eq!(read("2147483647"), Ok(2_147_483_647));
        assert_eq!(read("2147483648"), Err(None));
        assert_eq!(read("2097152k"), Err(None));
        assert_eq!(read("-1"), Err(None));
        assert_eq!(
            read("1K"),
            Err(Some(vec![b"Can't parse \"1K\" as a number".to_vec()]))
        );
        assert_eq!(
            read("08"),
            Err(Some(vec![
                b"Can't parse \"08\" as an octal number".to_vec()
            ]))
        );
    }
}
