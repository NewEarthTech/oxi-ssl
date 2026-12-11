//! Option tables in the style of `openssl(1)`: parsing a command's arguments
//! and printing its `-help` summary.
//!
//! The rules follow the behavior of the oracle binaries. An option starts with
//! `-` or `--` and takes its value from `-name=value` or from the next
//! argument. Option names are case-sensitive and never abbreviated. Options
//! stop at `--` or at the first argument that does not start with `-`. When an
//! option repeats, each occurrence is kept in order, so the last one wins for
//! a command that reads it as a setting.
//!
//! Arguments are the bytes the command was given, as the oracle reads them:
//! a file name that is not UTF-8 still names its file ([`path`]), and a
//! value is printed back as given.
//!
//! [`Spec::parser`] hands out the options one at a time, so a command can act
//! on each where the oracle does, before it has read the rest of the line.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::path::Path;

/// The kind of value an option takes. It also decides the hint `-help` prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value {
    /// A flag with no value.
    None,
    /// Any string, shown as `val`.
    Str,
    /// An input file, shown as `infile`.
    InFile,
    /// An output file, shown as `outfile`.
    OutFile,
    /// Any file format name the oracle knows, shown as `format`. See
    /// [`FileFormat::parse`].
    Format,
    /// `PEM` or `DER` only, shown as `PEM|DER`.
    PemDer,
    /// A positive integer that fits in 32 bits, shown as `+int`.
    Positive,
    /// An integer that fits in 32 bits, shown as `int`.
    Int,
    /// An integer from 0 that fits in 32 bits, shown as `nonneg`.
    NonNegative,
    /// An integer that fits in 64 bits, shown as `intmax`.
    IntMax,
    /// An unsigned integer that fits in 64 bits, shown as `ulong`; see
    /// [`ulong`].
    ULong,
    /// A folder that must exist when the option is read, shown as `dir`.
    Dir,
    /// A store URI, shown as `uri`.
    Uri,
    /// `SMIME`, `PEM`, or `DER`, shown as `parm`. See [`MailFormat::parse`].
    MailFormat,
    /// Any string, shown as `parm`: what `cms -help` shows for its
    /// `-cert...` line.
    Parm,
}

impl Value {
    fn hint(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Str => "val",
            Self::InFile => "infile",
            Self::OutFile => "outfile",
            Self::Format => "format",
            Self::PemDer => "PEM|DER",
            Self::Positive => "+int",
            Self::Int => "int",
            Self::NonNegative => "nonneg",
            Self::IntMax => "intmax",
            Self::ULong => "ulong",
            Self::Dir => "dir",
            Self::Uri => "uri",
            Self::MailFormat | Self::Parm => "parm",
        }
    }
}

/// One option of a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opt {
    /// The name without the leading dash. The empty name is a lone `-`,
    /// which `dgst` lists as `-*`, "Any supported digest".
    pub name: &'static str,
    /// The value it takes.
    pub value: Value,
    /// The description `-help` prints.
    pub help: &'static str,
}

/// One line of a command's option table, in the order `-help` prints it.
#[derive(Clone, Copy, Debug)]
pub enum Entry {
    /// A section heading such as "General options".
    Section(&'static str),
    /// An option.
    Opt(Opt),
    /// A positional parameter, printed under "Parameters".
    Param(&'static str, &'static str),
    /// A line of help under no option, in the description column, as
    /// `mac` points at the parameter names; an empty one is a blank line.
    Note(&'static str),
    /// A line of help at the margin, as `genpkey` ends its table.
    Text(&'static str),
}

impl Entry {
    /// An option that takes no value.
    pub const fn flag(name: &'static str, help: &'static str) -> Self {
        Self::opt(name, Value::None, help)
    }

    /// An option that takes `value`.
    pub const fn opt(name: &'static str, value: Value, help: &'static str) -> Self {
        Self::Opt(Opt { name, value, help })
    }
}

/// A command's option table.
#[derive(Clone, Copy, Debug)]
pub struct Spec {
    /// The command name, which prefixes every usage error.
    pub command: &'static str,
    /// What follows the command name on the `Usage:` line.
    pub usage: &'static str,
    /// The options, headings, and parameters.
    pub entries: &'static [Entry],
}

/// A file format a format option names, by how a key-reading command
/// reads a file in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileFormat {
    /// PEM text only.
    Pem,
    /// DER bytes only.
    Der,
    /// PKCS#12, base64, S/MIME, NSS, text, HTTP, or a name that starts with
    /// `1`: formats the oracle takes for a key and reads one from in any
    /// form, as with no format at all.
    Any,
    /// MSBLOB, any word starting with `m`: Microsoft's PUBLICKEYBLOB or
    /// PRIVATEKEYBLOB.
    Msblob,
    /// PVK: Microsoft's private key file.
    Pvk,
}

/// Why a value names no file format, which decides the oracle's message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadFormat {
    /// A first letter that names no format, or a misspelling of one with
    /// exact spellings: `Bad format "V"`, then the option's line.
    Named,
    /// A word starting with `n` other than `nss`: the first line also
    /// lists the formats the option takes.
    Listed,
    /// A word starting with `b` other than `b`, `b64`, or `base64`: only
    /// the option's line.
    Silent,
}

/// The formats a `Format` option takes, in the oracle's order.
const ANY_FORMAT: &str = "pem der b64 pkcs12 smime msblob nss text http pvk";
/// The formats a `PemDer` option takes.
const PEM_OR_DER: &str = "pem der";
/// The formats a `MailFormat` option takes.
const MAIL_FORMATS: &str = "pem der smime";

/// The format of a message `cms` and `smime` read or write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailFormat {
    /// S/MIME: a MIME message, the default.
    Smime,
    /// PEM text.
    Pem,
    /// DER, or BER as read.
    Der,
}

impl MailFormat {
    /// The format a value names, by the oracle's rules: any word starting
    /// with `s` is S/MIME, and PEM and DER are read as [`FileFormat::parse`]
    /// reads them.
    ///
    /// # Errors
    ///
    /// [`BadFormat`] says which of the oracle's messages a value that
    /// names no format, or another format, gets.
    pub fn parse(value: &[u8]) -> Result<Self, BadFormat> {
        if matches!(value.first(), Some(b's' | b'S')) {
            return Ok(Self::Smime);
        }
        match FileFormat::parse(value) {
            Ok(FileFormat::Pem) => Ok(Self::Pem),
            Ok(FileFormat::Der) => Ok(Self::Der),
            Ok(_) => Err(BadFormat::Listed),
            Err(error) => Err(error),
        }
    }
}

impl FileFormat {
    /// The format a value names, by the oracle's rules. Its first letter
    /// picks the format: any word starting with `d` is DER, and so are the
    /// words starting with `s`, `t`, `h`, `m`, and `1` for their formats.
    /// PEM (`p`, `pem`), PKCS#12 (`p12`, `pkcs12`), PVK (`pvk`), base64
    /// (`b`, `b64`, `base64`), and NSS (`nss`) are spelled exactly, all in
    /// lower or all in upper case.
    ///
    /// # Errors
    ///
    /// [`BadFormat`] says which of the oracle's messages a value that
    /// names no format gets.
    pub fn parse(value: &[u8]) -> Result<Self, BadFormat> {
        let exactly = |words: &[&[u8]]| {
            words
                .iter()
                .any(|word| value == *word || value == word.to_ascii_uppercase().as_slice())
        };
        match value.first() {
            Some(b'd' | b'D') => Ok(Self::Der),
            Some(b's' | b'S' | b't' | b'T' | b'h' | b'H' | b'1') => Ok(Self::Any),
            Some(b'm' | b'M') => Ok(Self::Msblob),
            Some(b'p' | b'P') if exactly(&[b"p", b"pem"]) => Ok(Self::Pem),
            Some(b'p' | b'P') if exactly(&[b"p12", b"pkcs12"]) => Ok(Self::Any),
            Some(b'p' | b'P') if exactly(&[b"pvk"]) => Ok(Self::Pvk),
            Some(b'b' | b'B') if exactly(&[b"b", b"b64", b"base64"]) => Ok(Self::Any),
            Some(b'b' | b'B') => Err(BadFormat::Silent),
            Some(b'n' | b'N') if exactly(&[b"nss"]) => Ok(Self::Any),
            Some(b'n' | b'N') => Err(BadFormat::Listed),
            _ => Err(BadFormat::Named),
        }
    }
}

/// A file name given on the command line as the path it names: its bytes
/// as given on Unix, and as UTF-8 elsewhere, where every argument is.
pub fn path(value: &[u8]) -> Cow<'_, Path> {
    match os_str(value) {
        Cow::Borrowed(name) => Cow::Borrowed(Path::new(name)),
        Cow::Owned(name) => Cow::Owned(name.into()),
    }
}

/// A value given on the command line as the system string it is, such as
/// the name of an environment variable.
pub fn os_str(value: &[u8]) -> Cow<'_, OsStr> {
    #[cfg(unix)]
    {
        Cow::Borrowed(std::os::unix::ffi::OsStrExt::from_bytes(value))
    }
    #[cfg(not(unix))]
    match String::from_utf8_lossy(value) {
        Cow::Borrowed(text) => Cow::Borrowed(OsStr::new(text)),
        Cow::Owned(text) => Cow::Owned(text.into()),
    }
}

/// A parsed command line. Values borrow the arguments.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Parsed<'a> {
    /// Each option given, with its value, in command-line order.
    pub opts: Vec<(&'static str, Option<&'a [u8]>)>,
    /// The positional parameters.
    pub params: Vec<&'a [u8]>,
}

impl<'a> Parsed<'a> {
    /// Whether the flag `name` was given.
    pub fn flag(&self, name: &str) -> bool {
        self.opts.iter().any(|(n, _)| *n == name)
    }

    /// The value of the last occurrence of `name`.
    pub fn value(&self, name: &str) -> Option<&'a [u8]> {
        self.opts
            .iter()
            .rev()
            .find(|(n, _)| *n == name)
            .and_then(|(_, v)| *v)
    }
}

/// Why a command line did not parse. Values are the bytes given.
#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    /// `-help` was given.
    Help,
    /// An option the table does not list.
    Unknown(Vec<u8>),
    /// `dgst` read an option it does not list as a digest name, and the name
    /// is not one.
    UnknownDigest(Vec<u8>),
    /// `dgst` met a second option it does not list. The first may name a
    /// digest; two cannot.
    MultipleDigests(Vec<u8>, Vec<u8>),
    /// `genpkey` or `pkey` read an option it does not list, which is not a
    /// cipher oxi-ssl knows either.
    UnknownCipher(Vec<u8>),
    /// `genpkey` or `pkey` met a second option it does not list.
    MultipleCiphers(Vec<u8>, Vec<u8>),
    /// A line the command prints before the usage hint, such as `pkeyutl`'s
    /// "no private key given (-inkey parameter).".
    Usage(&'static str),
    /// A parameter the command does not take.
    Extra(Vec<u8>),
    /// `genpkey` or `pkey` met a parameter after an option it does not
    /// list: the option, then the parameter.
    ExtraUnknown(Vec<u8>, Vec<u8>),
    /// The command line asks for nothing the command can do. Only the usage
    /// hint prints.
    Incomplete,
    /// An option that takes a value came last.
    NeedsValue(&'static str),
    /// A flag was given a value with `-flag=value`.
    UnexpectedValue(&'static str),
    /// A `Format` or `PemDer` option got a value it does not take.
    BadFormat {
        /// The option name.
        opt: &'static str,
        /// The value given.
        value: Vec<u8>,
        /// The first line the oracle prints, if any: `Bad format "V"`,
        /// followed by `; must be one of:  ` and this list when there is one.
        first: Option<Option<&'static str>>,
    },
    /// An integer option got something that does not parse as an integer,
    /// in the base the value's start names.
    BadNumber(Vec<u8>, Radix),
    /// An integer option got a number outside 32 bits.
    OutOfRange(Vec<u8>),
    /// A `Positive` option got zero or a negative number.
    NonPositive {
        /// The option name.
        opt: &'static str,
        /// The value given.
        value: Vec<u8>,
    },
    /// A `NonNegative` option got a negative number.
    Negative {
        /// The option name.
        opt: &'static str,
        /// The value given.
        value: Vec<u8>,
    },
    /// A `Dir` option named something that is not a folder.
    NotADirectory(Vec<u8>),
}

/// `parts` joined into one line's bytes.
fn line(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

impl ParseError {
    /// The lines the oracle prints for this error before its usage hint.
    pub fn lines(&self) -> Vec<Vec<u8>> {
        match self {
            Self::Help | Self::Incomplete => Vec::new(),
            Self::Unknown(name) => vec![line(&[b"Unknown option: -", name])],
            Self::UnknownDigest(name) => {
                vec![line(&[b"Unknown option or message digest: ", name])]
            }
            Self::MultipleDigests(first, second) => vec![line(&[
                b"Multiple digest or unknown options: -",
                first,
                b" and -",
                second,
            ])],
            Self::UnknownCipher(name) => vec![line(&[b"Unknown option or cipher: ", name])],
            Self::MultipleCiphers(first, second) => vec![line(&[
                b"Multiple cipher or unknown options: -",
                first,
                b" and -",
                second,
            ])],
            Self::Usage(text) => vec![text.as_bytes().to_vec()],
            Self::Extra(param) => vec![line(&[b"Extra option: \"", param, b"\""])],
            Self::ExtraUnknown(opt, param) => vec![line(&[
                b"Extra (unknown) options: \"",
                opt,
                b"\" \"",
                param,
                b"\"",
            ])],
            Self::NeedsValue(name) => vec![format!("Option -{name} needs a value").into_bytes()],
            Self::UnexpectedValue(name) => {
                vec![format!("Option -{name} does not take a value").into_bytes()]
            }
            Self::BadFormat { opt, value, first } => {
                let mut lines = Vec::new();
                match first {
                    Some(Some(list)) => lines.push(line(&[
                        b"Bad format \"",
                        value,
                        b"\"; must be one of:  ",
                        list.as_bytes(),
                    ])),
                    Some(None) => lines.push(line(&[b"Bad format \"", value, b"\""])),
                    None => {}
                }
                lines.push(line(&[
                    b"Invalid format \"",
                    value,
                    b"\" for option -",
                    opt.as_bytes(),
                ]));
                lines
            }
            Self::BadNumber(value, radix) => {
                let kind: &[u8] = match radix {
                    Radix::Decimal => b"a number",
                    Radix::Octal => b"an octal number",
                    Radix::Hex => b"a hexadecimal number",
                };
                vec![line(&[b"Can't parse \"", value, b"\" as ", kind])]
            }
            Self::OutOfRange(value) => {
                vec![line(&[b"Value \"", value, b"\" outside integer range"])]
            }
            Self::NonPositive { opt, value } => vec![line(&[
                b"Non-positive number \"",
                value,
                b"\" for option -",
                opt.as_bytes(),
            ])],
            Self::Negative { opt, value } => vec![line(&[
                b"Negative number \"",
                value,
                b"\" for option -",
                opt.as_bytes(),
            ])],
            Self::NotADirectory(value) => vec![line(&[b"Not a directory: ", value])],
        }
    }
}

impl Spec {
    fn find(&self, name: &[u8]) -> Option<&'static Opt> {
        self.entries.iter().find_map(|entry| match entry {
            Entry::Opt(opt) if opt.name.as_bytes() == name => Some(opt),
            _ => None,
        })
    }

    /// Parse `args`, the arguments after the command name, refusing every
    /// option the table does not list.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError`] for `-help` and for every malformed command line.
    pub fn parse<'a>(&'a self, args: &'a [Vec<u8>]) -> Result<Parsed<'a>, ParseError> {
        let mut parser = self.parser(args);
        let mut opts = Vec::new();
        for token in parser.by_ref() {
            match token? {
                Token::Opt(opt, value) => opts.push((opt.name, value)),
                Token::Unlisted(name) => return Err(ParseError::Unknown(name.to_vec())),
            }
        }
        Ok(Parsed {
            opts,
            params: parser.params(),
        })
    }

    /// Read `args`, the arguments after the command name, one option at a
    /// time. The parameters follow from [`Parser::params`] once the options
    /// run out.
    pub fn parser<'a>(&'a self, args: &'a [Vec<u8>]) -> Parser<'a> {
        Parser {
            spec: self,
            args: args.iter(),
            first_param: None,
            done: false,
        }
    }

    /// The `-help` summary, which the oracle writes to stderr.
    pub fn help(&self) -> String {
        self.help_as(self.command)
    }

    /// The `-help` summary for the table run under another name, as `sha256`
    /// runs `dgst`'s table.
    pub fn help_as(&self, command: &str) -> String {
        let label = |opt: &Opt| {
            let hint = opt.value.hint();
            if opt.name.is_empty() {
                " -*".to_string()
            } else if hint.is_empty() {
                format!(" -{}", opt.name)
            } else {
                format!(" -{} {hint}", opt.name)
            }
        };
        let width = self
            .entries
            .iter()
            .map(|entry| match entry {
                Entry::Opt(opt) => label(opt).len(),
                // The oracle sizes a parameter as if it were an option with
                // a one-letter hint: `errstr` aligns at 11 for `errnum`.
                Entry::Param(name, _) => name.len() + 3,
                Entry::Section(_) | Entry::Note(_) | Entry::Text(_) => 0,
            })
            .max()
            .unwrap_or(0)
            + 2;
        let mut out = format!("Usage: {command} {}\n", self.usage);
        let mut params_started = false;
        for entry in self.entries {
            match entry {
                Entry::Section(title) => out.push_str(&format!("\n{title}:\n")),
                Entry::Opt(opt) => {
                    out.push_str(&format!("{:<width$}{}\n", label(opt), opt.help));
                }
                Entry::Note("") => out.push('\n'),
                Entry::Note(text) => out.push_str(&format!("{:<width$}{text}\n", "")),
                Entry::Text(text) => out.push_str(&format!("{text}\n")),
                Entry::Param(name, help) => {
                    if !params_started {
                        out.push_str("\nParameters:\n");
                        params_started = true;
                    }
                    out.push_str(&format!("{:<width$}{help}\n", format!(" {name}")));
                }
            }
        }
        out
    }
}

/// One option [`Parser`] read.
#[derive(Debug, PartialEq, Eq)]
pub enum Token<'a> {
    /// An option the table lists, with its value when it takes one. The
    /// value borrows the argument, so no copy of a secret given on the
    /// command line is left behind.
    Opt(&'static Opt, Option<&'a [u8]>),
    /// An option the table does not list, as typed after its dash. A
    /// `=value` after it is dropped, as the oracle drops it for a digest name.
    Unlisted(&'a [u8]),
}

/// Reads a command line one option at a time. See [`Spec::parser`].
#[derive(Debug)]
pub struct Parser<'a> {
    spec: &'a Spec,
    args: core::slice::Iter<'a, Vec<u8>>,
    first_param: Option<&'a [u8]>,
    done: bool,
}

impl<'a> Parser<'a> {
    /// The parameters: every argument after the options.
    pub fn params(self) -> Vec<&'a [u8]> {
        self.first_param
            .into_iter()
            .chain(self.args.map(Vec::as_slice))
            .collect()
    }
}

impl<'a> Iterator for Parser<'a> {
    type Item = Result<Token<'a>, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let arg = self.args.next()?.as_slice();
        if arg == b"--" {
            self.done = true;
            return None;
        }
        let Some(body) = arg.strip_prefix(b"--").or_else(|| arg.strip_prefix(b"-")) else {
            self.first_param = Some(arg);
            self.done = true;
            return None;
        };
        let (name, inline) = match body.iter().position(|&byte| byte == b'=') {
            Some(equals) => (&body[..equals], body.get(equals + 1..)),
            None => (body, None),
        };
        if name == b"help" {
            self.done = true;
            return Some(Err(ParseError::Help));
        }
        let Some(opt) = self.spec.find(name) else {
            return Some(Ok(Token::Unlisted(name)));
        };
        let value = match (opt.value, inline) {
            (Value::None, None) => None,
            (Value::None, Some(_)) => return Some(Err(ParseError::UnexpectedValue(opt.name))),
            (_, Some(value)) => Some(value),
            (_, None) => match self.args.next() {
                Some(value) => Some(value.as_slice()),
                None => return Some(Err(ParseError::NeedsValue(opt.name))),
            },
        };
        if let Some(value) = value
            && let Err(error) = check(opt, value)
        {
            return Some(Err(error));
        }
        Some(Ok(Token::Opt(opt, value)))
    }
}

/// The base a number is read in, which the oracle names when it does not
/// parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Radix {
    /// Base 10, for a value that starts with neither `0` nor `0x`.
    Decimal,
    /// Base 8, for a value that starts with `0`.
    Octal,
    /// Base 16, for a value that starts with `0x` or `0X`.
    Hex,
}

/// An integer option's value read as the oracle reads it, as C's `strtol`
/// does in base 0: white space, an optional sign, then `0x` or `0X` and hex
/// digits, `0` and octal digits, or decimal digits, up to the end of the
/// value, within 64 bits. The error names the base the value itself starts
/// with, before any white space or sign is skipped, as the oracle does.
///
/// # Errors
///
/// [`ParseError::BadNumber`] for anything else.
pub fn integer(value: &[u8]) -> Result<i64, ParseError> {
    let named = if value.starts_with(b"0x") || value.starts_with(b"0X") {
        Radix::Hex
    } else if value.starts_with(b"0") {
        Radix::Octal
    } else {
        Radix::Decimal
    };
    let bad = || ParseError::BadNumber(value.to_vec(), named);
    let start = value
        .iter()
        .position(|byte| !b" \t\n\x0b\x0c\r".contains(byte))
        .unwrap_or(value.len());
    let rest = &value[start..];
    let (negative, rest) = match rest.strip_prefix(b"-") {
        Some(rest) => (true, rest),
        None => (false, rest.strip_prefix(b"+").unwrap_or(rest)),
    };
    let (radix, digits) = match rest
        .strip_prefix(b"0x")
        .or_else(|| rest.strip_prefix(b"0X"))
    {
        Some(digits) => (16, digits),
        None if rest.starts_with(b"0") => (8, rest),
        None => (10, rest),
    };
    let digits = std::str::from_utf8(digits).map_err(|_| bad())?;
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return Err(bad());
    }
    let magnitude = u64::from_str_radix(digits, radix).map_err(|_| bad())?;
    let signed = if negative {
        -i128::from(magnitude)
    } else {
        i128::from(magnitude)
    };
    i64::try_from(signed).map_err(|_| bad())
}

/// A `ulong` option's value as the oracle reads it with `strtoul` in base
/// 0: leading white space, a sign, then decimal, octal after `0`, or hex
/// after `0x`; a negative number wraps around 2^64, as `strtoul`'s does.
///
/// # Errors
///
/// [`ParseError::BadNumber`] for anything else and for a magnitude past
/// 64 bits.
pub fn ulong(value: &[u8]) -> Result<u64, ParseError> {
    let bad = || ParseError::BadNumber(value.to_vec(), Radix::Decimal);
    let start = value
        .iter()
        .position(|byte| !b" \t\n\x0b\x0c\r".contains(byte))
        .unwrap_or(value.len());
    let rest = &value[start..];
    let (negative, rest) = match rest.strip_prefix(b"-") {
        Some(rest) => (true, rest),
        None => (false, rest.strip_prefix(b"+").unwrap_or(rest)),
    };
    let (radix, digits) = match rest
        .strip_prefix(b"0x")
        .or_else(|| rest.strip_prefix(b"0X"))
    {
        Some(digits) => (16, digits),
        None if rest.starts_with(b"0") => (8, rest),
        None => (10, rest),
    };
    let digits = std::str::from_utf8(digits).map_err(|_| bad())?;
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return Err(bad());
    }
    let magnitude = u64::from_str_radix(digits, radix).map_err(|_| bad())?;
    Ok(if negative {
        magnitude.wrapping_neg()
    } else {
        magnitude
    })
}

fn check(opt: &Opt, value: &[u8]) -> Result<(), ParseError> {
    let bad_format = |first| {
        Err(ParseError::BadFormat {
            opt: opt.name,
            value: value.to_vec(),
            first,
        })
    };
    let list = match opt.value {
        Value::PemDer => PEM_OR_DER,
        Value::MailFormat => MAIL_FORMATS,
        _ => ANY_FORMAT,
    };
    match opt.value {
        Value::MailFormat => match MailFormat::parse(value) {
            Ok(_) => Ok(()),
            Err(BadFormat::Listed) => bad_format(Some(Some(list))),
            Err(BadFormat::Named) => bad_format(Some(None)),
            Err(BadFormat::Silent) => bad_format(None),
        },
        Value::Format | Value::PemDer => match FileFormat::parse(value) {
            Ok(FileFormat::Pem | FileFormat::Der) => Ok(()),
            Ok(_) if opt.value == Value::Format => Ok(()),
            Ok(_) | Err(BadFormat::Listed) => bad_format(Some(Some(list))),
            Err(BadFormat::Named) => bad_format(Some(None)),
            Err(BadFormat::Silent) => bad_format(None),
        },
        Value::Int | Value::Positive | Value::NonNegative => match integer(value) {
            Err(error) => Err(error),
            Ok(n) if i32::try_from(n).is_err() => Err(ParseError::OutOfRange(value.to_vec())),
            Ok(n) if opt.value == Value::Positive && n <= 0 => Err(ParseError::NonPositive {
                opt: opt.name,
                value: value.to_vec(),
            }),
            Ok(n) if opt.value == Value::NonNegative && n < 0 => Err(ParseError::Negative {
                opt: opt.name,
                value: value.to_vec(),
            }),
            Ok(_) => Ok(()),
        },
        Value::IntMax => integer(value).map(|_| ()),
        Value::ULong => ulong(value).map(|_| ()),
        Value::Dir if !path(value).is_dir() => Err(ParseError::NotADirectory(value.to_vec())),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::{BadFormat, Entry, FileFormat, Opt, ParseError, Radix, Spec, Token, Value};

    const SPEC: Spec = Spec {
        command: "demo",
        usage: "[options] num",
        entries: &[
            Entry::Section("General options"),
            Entry::Opt(Opt {
                name: "help",
                value: Value::None,
                help: "Display this summary",
            }),
            Entry::Section("Output options"),
            Entry::Opt(Opt {
                name: "out",
                value: Value::OutFile,
                help: "Output file",
            }),
            Entry::Opt(Opt {
                name: "hex",
                value: Value::None,
                help: "Hex encode output",
            }),
            Entry::Opt(Opt {
                name: "outform",
                value: Value::Format,
                help: "Output format",
            }),
            Entry::Opt(Opt {
                name: "pemder",
                value: Value::PemDer,
                help: "PEM or DER",
            }),
            Entry::Opt(Opt {
                name: "count",
                value: Value::Positive,
                help: "How many",
            }),
            Entry::Param("num", "Number of bytes"),
        ],
    };

    fn args(list: &[&str]) -> Vec<Vec<u8>> {
        list.iter().map(|s| s.as_bytes().to_vec()).collect()
    }

    fn bytes<'a>(list: &[&'a str]) -> Vec<&'a [u8]> {
        list.iter().map(|s| s.as_bytes()).collect()
    }

    fn lines(error: &ParseError) -> Vec<String> {
        error
            .lines()
            .iter()
            .map(|line| String::from_utf8_lossy(line).into_owned())
            .collect()
    }

    #[test]
    fn options_stop_at_first_parameter() {
        let args = args(&["-hex", "4", "-out", "x"]);
        assert_eq!(
            SPEC.parse(&args).map(|p| p.params),
            Ok(bytes(&["4", "-out", "x"]))
        );
    }

    #[test]
    fn double_dash_ends_options() {
        let args = args(&["-hex", "--", "-4"]);
        assert_eq!(SPEC.parse(&args).map(|p| p.params), Ok(bytes(&["-4"])));
    }

    #[test]
    fn double_dash_prefix_names_an_option() {
        let args = args(&["--hex", "4"]);
        assert_eq!(SPEC.parse(&args).map(|p| p.flag("hex")), Ok(true));
    }

    #[test]
    fn equals_sign_supplies_the_value() {
        let args = args(&["-out=file.bin", "4"]);
        assert_eq!(
            SPEC.parse(&args).map(|p| p.value("out")),
            Ok(Some(&b"file.bin"[..]))
        );
    }

    #[test]
    fn negative_number_is_an_unknown_option() {
        let args = args(&["-3"]);
        assert_eq!(SPEC.parse(&args), Err(ParseError::Unknown(b"3".to_vec())));
    }

    #[test]
    fn names_are_case_sensitive() {
        let args = args(&["-HEX", "4"]);
        assert_eq!(SPEC.parse(&args), Err(ParseError::Unknown(b"HEX".to_vec())));
    }

    #[test]
    fn names_are_not_abbreviated() {
        let args = args(&["-he", "4"]);
        assert_eq!(SPEC.parse(&args), Err(ParseError::Unknown(b"he".to_vec())));
    }

    #[test]
    fn missing_value_is_reported() {
        let args = args(&["-out"]);
        assert_eq!(SPEC.parse(&args), Err(ParseError::NeedsValue("out")));
    }

    #[test]
    fn format_errors_print_the_oracles_lines() {
        let error = |value: &str| {
            let args = args(&["-outform", value]);
            SPEC.parse(&args).err().map(|error| lines(&error))
        };
        assert_eq!(
            error("XYZ"),
            Some(vec![
                "Bad format \"XYZ\"".to_string(),
                "Invalid format \"XYZ\" for option -outform".to_string()
            ])
        );
        assert_eq!(
            error("bogus"),
            Some(vec![
                "Invalid format \"bogus\" for option -outform".to_string()
            ])
        );
        assert_eq!(
            error("n").and_then(|lines| lines.first().cloned()),
            Some(
                "Bad format \"n\"; must be one of:  pem der b64 pkcs12 smime msblob nss text http pvk"
                    .to_string()
            )
        );
        let args = args(&["-pemder", "p12"]);
        assert_eq!(
            SPEC.parse(&args)
                .err()
                .and_then(|error| lines(&error).first().cloned()),
            Some("Bad format \"p12\"; must be one of:  pem der".to_string())
        );
    }

    #[test]
    fn format_names_follow_the_oracles_spellings() {
        let read: Vec<Result<FileFormat, BadFormat>> = [
            "der", "DXYZ", "pem", "PEM", "Pem", "p", "pkcs12", "PKCS12", "Pkcs12", "P12", "pvk",
            "Pvk", "smime", "Text", "http", "1x", "msblob", "B64", "Base64", "nss", "Nss", "x", "",
        ]
        .iter()
        .map(|name| FileFormat::parse(name.as_bytes()))
        .collect();
        assert_eq!(
            read,
            [
                Ok(FileFormat::Der),
                Ok(FileFormat::Der),
                Ok(FileFormat::Pem),
                Ok(FileFormat::Pem),
                Err(BadFormat::Named),
                Ok(FileFormat::Pem),
                Ok(FileFormat::Any),
                Ok(FileFormat::Any),
                Err(BadFormat::Named),
                Ok(FileFormat::Any),
                Ok(FileFormat::Pvk),
                Err(BadFormat::Named),
                Ok(FileFormat::Any),
                Ok(FileFormat::Any),
                Ok(FileFormat::Any),
                Ok(FileFormat::Any),
                Ok(FileFormat::Msblob),
                Ok(FileFormat::Any),
                Err(BadFormat::Silent),
                Ok(FileFormat::Any),
                Err(BadFormat::Listed),
                Err(BadFormat::Named),
                Err(BadFormat::Named),
            ]
        );
    }

    #[test]
    fn lone_dash_is_an_unknown_option() {
        let args = args(&["-"]);
        assert_eq!(SPEC.parse(&args), Err(ParseError::Unknown(Vec::new())));
    }

    #[test]
    fn flag_with_value_is_refused() {
        let args = args(&["-hex=1"]);
        assert_eq!(SPEC.parse(&args), Err(ParseError::UnexpectedValue("hex")));
    }

    #[test]
    fn parser_hands_out_unlisted_options_without_their_value() {
        let args = args(&["-sha256=1", "-hex", "f", "-out"]);
        let mut parser = SPEC.parser(&args);
        let tokens: Vec<_> = parser.by_ref().collect();
        assert_eq!(
            (tokens.len(), tokens.first(), parser.params()),
            (
                2,
                Some(&Ok(Token::Unlisted(&b"sha256"[..]))),
                bytes(&["f", "-out"])
            )
        );
    }

    #[test]
    fn arguments_that_are_not_utf8_pass_through() {
        let args = vec![
            b"-out".to_vec(),
            b"o\xff".to_vec(),
            b"-\xfe".to_vec(),
            b"f\xff".to_vec(),
        ];
        let mut parser = SPEC.parser(&args);
        let tokens: Vec<_> = parser.by_ref().collect();
        assert_eq!(
            (tokens, parser.params()),
            (
                vec![
                    Ok(Token::Opt(
                        &super::Opt {
                            name: "out",
                            value: Value::OutFile,
                            help: "Output file"
                        },
                        Some(&b"o\xff"[..])
                    )),
                    Ok(Token::Unlisted(&b"\xfe"[..])),
                ],
                vec![&b"f\xff"[..]]
            )
        );
    }

    #[test]
    fn integers_read_as_strtol_in_base_zero() {
        let read: Vec<Result<i64, ParseError>> = [
            " 5", "\t+5", "010", "0x10", "-0X1f", "08", "0x", " 0x1g", "5 ", "",
        ]
        .into_iter()
        .map(|value| super::integer(value.as_bytes()))
        .collect();
        let bad = |value: &str, radix| Err(ParseError::BadNumber(value.as_bytes().to_vec(), radix));
        assert_eq!(
            read,
            [
                Ok(5),
                Ok(5),
                Ok(8),
                Ok(16),
                Ok(-31),
                bad("08", Radix::Octal),
                bad("0x", Radix::Hex),
                bad(" 0x1g", Radix::Decimal),
                bad("5 ", Radix::Decimal),
                bad("", Radix::Decimal),
            ]
        );
        assert_eq!(super::integer(b"-9223372036854775808"), Ok(i64::MIN));
        assert_eq!(
            super::integer(b"0x8000000000000000"),
            bad("0x8000000000000000", Radix::Hex)
        );
    }

    #[test]
    fn ulongs_read_as_strtoul_and_wrap_below_zero() {
        assert_eq!(super::ulong(b" 0x10"), Ok(16));
        assert_eq!(super::ulong(b"010"), Ok(8));
        assert_eq!(super::ulong(b"-1"), Ok(u64::MAX));
        assert_eq!(super::ulong(b"18446744073709551615"), Ok(u64::MAX));
        for bad in [&b"abc"[..], b"5x", b"18446744073709551616", b""] {
            assert_eq!(
                super::ulong(bad),
                Err(ParseError::BadNumber(bad.to_vec(), Radix::Decimal))
            );
        }
    }

    #[test]
    fn integers_must_fit_in_32_bits() {
        let args = args(&["-count", "2147483648"]);
        assert_eq!(
            SPEC.parse(&args),
            Err(ParseError::OutOfRange(b"2147483648".to_vec()))
        );
    }

    #[test]
    fn lone_dash_option_prints_as_star() {
        const DIGESTS: Spec = Spec {
            command: "d",
            usage: "",
            entries: &[Entry::Opt(Opt {
                name: "",
                value: Value::None,
                help: "Any supported digest",
            })],
        };
        assert_eq!(DIGESTS.help(), "Usage: d \n -*  Any supported digest\n");
    }

    #[test]
    fn the_last_value_wins_and_every_flag_counts() {
        let args = args(&["-out", "a", "-hex", "-out", "b"]);
        let parsed = SPEC.parse(&args);
        assert_eq!(
            parsed
                .as_ref()
                .map(|p| (p.value("out"), p.flag("hex"), p.flag("count"))),
            Ok((Some(&b"b"[..]), true, false))
        );
    }

    #[test]
    fn help_aligns_descriptions_two_columns_past_the_longest_label() {
        let expected = "Usage: demo [options] num\n\
            \n\
            General options:\n \
            -help            Display this summary\n\
            \n\
            Output options:\n \
            -out outfile     Output file\n \
            -hex             Hex encode output\n \
            -outform format  Output format\n \
            -pemder PEM|DER  PEM or DER\n \
            -count +int      How many\n\
            \n\
            Parameters:\n \
            num              Number of bytes\n";
        assert_eq!(SPEC.help(), expected);
    }
}
