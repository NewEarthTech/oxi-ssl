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
//! [`Spec::parser`] hands out the options one at a time, so a command can act
//! on each where the oracle does, before it has read the rest of the line.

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
    /// A file format name such as `PEM`, `DER`, or `P12`, shown as
    /// `format`. See [`FileFormat::parse`].
    Format,
    /// `PEM` or `DER` only, shown as `PEM|DER`.
    PemDer,
    /// A positive integer that fits in 32 bits, shown as `+int`.
    Positive,
    /// An integer that fits in 32 bits, shown as `int`.
    Int,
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

/// A file format an option names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileFormat {
    /// PEM text.
    Pem,
    /// DER bytes.
    Der,
    /// PKCS#12, which a key-reading command treats as "any format".
    Pkcs12,
}

impl FileFormat {
    /// The format a value names, by the oracle's rules: any word that starts
    /// with `d` is DER, and `pem`, `p12`, and `pkcs12` name the other two,
    /// in any letter case. The oracle knows more formats (SMIME, MSBLOB,
    /// NSS, ...), which oxi-ssl refuses as it refuses unknown ones.
    pub fn parse(value: &str) -> Option<Self> {
        if value.starts_with(['d', 'D']) {
            Some(Self::Der)
        } else if value.eq_ignore_ascii_case("pem") {
            Some(Self::Pem)
        } else if value.eq_ignore_ascii_case("p12") || value.eq_ignore_ascii_case("pkcs12") {
            Some(Self::Pkcs12)
        } else {
            None
        }
    }
}

/// A parsed command line.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Parsed<'a> {
    /// Each option given, with its value, in command-line order.
    pub opts: Vec<(&'static str, Option<&'a str>)>,
    /// The positional parameters.
    pub params: Vec<String>,
}

impl Parsed<'_> {
    /// Whether the flag `name` was given.
    pub fn flag(&self, name: &str) -> bool {
        self.opts.iter().any(|(n, _)| *n == name)
    }

    /// The value of the last occurrence of `name`.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.opts
            .iter()
            .rev()
            .find(|(n, _)| *n == name)
            .and_then(|(_, v)| *v)
    }

    /// Every value given for `name`, in order.
    pub fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.opts
            .iter()
            .filter(move |(n, _)| *n == name)
            .filter_map(|(_, v)| *v)
    }
}

/// Why a command line did not parse.
#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    /// `-help` was given.
    Help,
    /// An option the table does not list.
    Unknown(String),
    /// `dgst` read an option it does not list as a digest name, and the name
    /// is not one.
    UnknownDigest(String),
    /// `dgst` met a second option it does not list. The first may name a
    /// digest; two cannot.
    MultipleDigests(String, String),
    /// `genpkey` or `pkey` read an option it does not list, which is not a
    /// cipher oxi-ssl knows either.
    UnknownCipher(String),
    /// `genpkey` or `pkey` met a second option it does not list.
    MultipleCiphers(String, String),
    /// A line the command prints before the usage hint, such as `pkeyutl`'s
    /// "no private key given (-inkey parameter).".
    Usage(String),
    /// A parameter the command does not take.
    Extra(String),
    /// `genpkey` or `pkey` met a parameter after an option it does not
    /// list: the option, then the parameter.
    ExtraUnknown(String, String),
    /// The command line asks for nothing the command can do. Only the usage
    /// hint prints.
    Incomplete,
    /// An option that takes a value came last.
    NeedsValue(&'static str),
    /// A flag was given a value with `-flag=value`.
    UnexpectedValue(&'static str),
    /// A `Format` or `PemDer` option got a name it does not take.
    BadFormat {
        /// The option name.
        opt: &'static str,
        /// The value given.
        value: String,
        /// Whether the value names a format the option does not allow, as
        /// `P12` does for a `PemDer` option. The oracle then lists the ones
        /// it allows.
        known: bool,
    },
    /// An integer option got something that does not parse as an integer,
    /// in the base the value's start names.
    BadNumber(String, Radix),
    /// An integer option got a number outside 32 bits.
    OutOfRange(String),
    /// A `Positive` option got zero or a negative number.
    NonPositive {
        /// The option name.
        opt: &'static str,
        /// The value given.
        value: String,
    },
}

impl ParseError {
    /// The lines the oracle prints for this error before its usage hint.
    pub fn lines(&self) -> Vec<String> {
        match self {
            Self::Help | Self::Incomplete => Vec::new(),
            Self::Unknown(name) => vec![format!("Unknown option: -{name}")],
            Self::UnknownDigest(name) => {
                vec![format!("Unknown option or message digest: {name}")]
            }
            Self::MultipleDigests(first, second) => vec![format!(
                "Multiple digest or unknown options: -{first} and -{second}"
            )],
            Self::UnknownCipher(name) => vec![format!("Unknown option or cipher: {name}")],
            Self::MultipleCiphers(first, second) => vec![format!(
                "Multiple cipher or unknown options: -{first} and -{second}"
            )],
            Self::Usage(line) => vec![line.clone()],
            Self::Extra(param) => vec![format!("Extra option: \"{param}\"")],
            Self::ExtraUnknown(opt, param) => {
                vec![format!("Extra (unknown) options: \"{opt}\" \"{param}\"")]
            }
            Self::NeedsValue(name) => vec![format!("Option -{name} needs a value")],
            Self::UnexpectedValue(name) => vec![format!("Option -{name} does not take a value")],
            Self::BadFormat { opt, value, known } => vec![
                if *known {
                    format!("Bad format \"{value}\"; must be one of:  pem der")
                } else {
                    format!("Bad format \"{value}\"")
                },
                format!("Invalid format \"{value}\" for option -{opt}"),
            ],
            Self::BadNumber(value, radix) => {
                let kind = match radix {
                    Radix::Decimal => "a number",
                    Radix::Octal => "an octal number",
                    Radix::Hex => "a hexadecimal number",
                };
                vec![format!("Can't parse \"{value}\" as {kind}")]
            }
            Self::OutOfRange(value) => vec![format!("Value \"{value}\" outside integer range")],
            Self::NonPositive { opt, value } => {
                vec![format!("Non-positive number \"{value}\" for option -{opt}")]
            }
        }
    }
}

impl Spec {
    fn find(&self, name: &str) -> Option<&'static Opt> {
        self.entries.iter().find_map(|entry| match entry {
            Entry::Opt(opt) if opt.name == name => Some(opt),
            _ => None,
        })
    }

    /// Parse `args`, the arguments after the command name, refusing every
    /// option the table does not list.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError`] for `-help` and for every malformed command line.
    pub fn parse<'a>(&'a self, args: &'a [String]) -> Result<Parsed<'a>, ParseError> {
        let mut parser = self.parser(args);
        let mut opts = Vec::new();
        for token in parser.by_ref() {
            match token? {
                Token::Opt(opt, value) => opts.push((opt.name, value)),
                Token::Unlisted(name) => return Err(ParseError::Unknown(name)),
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
    pub fn parser<'a>(&'a self, args: &'a [String]) -> Parser<'a> {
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
                Entry::Section(_) => 0,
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
    Opt(&'static Opt, Option<&'a str>),
    /// An option the table does not list, as typed after its dash. A
    /// `=value` after it is dropped, as the oracle drops it for a digest name.
    Unlisted(String),
}

/// Reads a command line one option at a time. See [`Spec::parser`].
#[derive(Debug)]
pub struct Parser<'a> {
    spec: &'a Spec,
    args: core::slice::Iter<'a, String>,
    first_param: Option<String>,
    done: bool,
}

impl Parser<'_> {
    /// The parameters: every argument after the options.
    pub fn params(self) -> Vec<String> {
        self.first_param
            .into_iter()
            .chain(self.args.cloned())
            .collect()
    }
}

impl<'a> Iterator for Parser<'a> {
    type Item = Result<Token<'a>, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let arg = self.args.next()?;
        if arg == "--" {
            self.done = true;
            return None;
        }
        let Some(body) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
            self.first_param = Some(arg.clone());
            self.done = true;
            return None;
        };
        let (name, inline) = match body.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (body, None),
        };
        if name == "help" {
            self.done = true;
            return Some(Err(ParseError::Help));
        }
        let Some(opt) = self.spec.find(name) else {
            return Some(Ok(Token::Unlisted(name.to_string())));
        };
        let value = match (opt.value, inline) {
            (Value::None, None) => None,
            (Value::None, Some(_)) => return Some(Err(ParseError::UnexpectedValue(opt.name))),
            (_, Some(value)) => Some(value),
            (_, None) => match self.args.next() {
                Some(value) => Some(value.as_str()),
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
pub fn integer(value: &str) -> Result<i64, ParseError> {
    let named = if value.starts_with("0x") || value.starts_with("0X") {
        Radix::Hex
    } else if value.starts_with('0') {
        Radix::Octal
    } else {
        Radix::Decimal
    };
    let bad = || ParseError::BadNumber(value.to_string(), named);
    let rest = value.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    let (negative, rest) = match rest.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, rest.strip_prefix('+').unwrap_or(rest)),
    };
    let (radix, digits) = match rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        Some(digits) => (16, digits),
        None if rest.starts_with('0') => (8, rest),
        None => (10, rest),
    };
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

fn check(opt: &Opt, value: &str) -> Result<(), ParseError> {
    match opt.value {
        Value::Format if FileFormat::parse(value).is_none() => Err(ParseError::BadFormat {
            opt: opt.name,
            value: value.to_string(),
            known: false,
        }),
        Value::PemDer => match FileFormat::parse(value) {
            Some(FileFormat::Pem | FileFormat::Der) => Ok(()),
            known => Err(ParseError::BadFormat {
                opt: opt.name,
                value: value.to_string(),
                known: known.is_some(),
            }),
        },
        Value::Int | Value::Positive => match integer(value) {
            Err(error) => Err(error),
            Ok(n) if i32::try_from(n).is_err() => Err(ParseError::OutOfRange(value.to_string())),
            Ok(n) if opt.value == Value::Positive && n <= 0 => Err(ParseError::NonPositive {
                opt: opt.name,
                value: value.to_string(),
            }),
            Ok(_) => Ok(()),
        },
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::{Entry, Opt, ParseError, Parsed, Spec, Token, Value};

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
                name: "count",
                value: Value::Positive,
                help: "How many",
            }),
            Entry::Param("num", "Number of bytes"),
        ],
    };

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    /// A parsed line that owns its values, so a test can parse a
    /// temporary argument list.
    #[derive(Debug, PartialEq, Eq)]
    struct Owned {
        opts: Vec<(&'static str, Option<String>)>,
        params: Vec<String>,
    }

    impl From<Parsed<'_>> for Owned {
        fn from(parsed: Parsed<'_>) -> Self {
            Self {
                opts: parsed
                    .opts
                    .iter()
                    .map(|(name, value)| (*name, value.map(str::to_string)))
                    .collect(),
                params: parsed.params,
            }
        }
    }

    impl Owned {
        fn flag(&self, name: &str) -> bool {
            self.opts.iter().any(|(n, _)| *n == name)
        }

        fn value(&self, name: &str) -> Option<&str> {
            self.opts
                .iter()
                .rev()
                .find(|(n, _)| *n == name)
                .and_then(|(_, v)| v.as_deref())
        }
    }

    #[test]
    fn options_stop_at_first_parameter() {
        let parsed = SPEC
            .parse(&args(&["-hex", "4", "-out", "x"]))
            .map(Owned::from);
        assert_eq!(parsed.map(|p| p.params), Ok(args(&["4", "-out", "x"])));
    }

    #[test]
    fn double_dash_ends_options() {
        let parsed = SPEC.parse(&args(&["-hex", "--", "-4"])).map(Owned::from);
        assert_eq!(parsed.map(|p| p.params), Ok(args(&["-4"])));
    }

    #[test]
    fn double_dash_prefix_names_an_option() {
        let parsed = SPEC.parse(&args(&["--hex", "4"])).map(Owned::from);
        assert_eq!(parsed.map(|p| p.flag("hex")), Ok(true));
    }

    #[test]
    fn equals_sign_supplies_the_value() {
        let parsed = SPEC.parse(&args(&["-out=file.bin", "4"])).map(Owned::from);
        assert_eq!(
            parsed.map(|p| p.value("out").map(str::to_string)),
            Ok(Some("file.bin".to_string()))
        );
    }

    #[test]
    fn negative_number_is_an_unknown_option() {
        let parsed = SPEC.parse(&args(&["-3"])).map(Owned::from);
        assert_eq!(parsed, Err(ParseError::Unknown("3".to_string())));
    }

    #[test]
    fn names_are_case_sensitive() {
        let parsed = SPEC.parse(&args(&["-HEX", "4"])).map(Owned::from);
        assert_eq!(parsed, Err(ParseError::Unknown("HEX".to_string())));
    }

    #[test]
    fn names_are_not_abbreviated() {
        let parsed = SPEC.parse(&args(&["-he", "4"])).map(Owned::from);
        assert_eq!(parsed, Err(ParseError::Unknown("he".to_string())));
    }

    #[test]
    fn missing_value_is_reported() {
        let parsed = SPEC.parse(&args(&["-out"])).map(Owned::from);
        assert_eq!(parsed, Err(ParseError::NeedsValue("out")));
    }

    #[test]
    fn bad_format_is_reported_with_two_lines() {
        let lines = SPEC
            .parse(&args(&["-outform", "XYZ"]))
            .map(Owned::from)
            .err()
            .map(|e| e.lines());
        assert_eq!(
            lines,
            Some(vec![
                "Bad format \"XYZ\"".to_string(),
                "Invalid format \"XYZ\" for option -outform".to_string()
            ])
        );
    }

    #[test]
    fn lone_dash_is_an_unknown_option() {
        assert_eq!(
            SPEC.parse(&args(&["-"])).map(Owned::from),
            Err(ParseError::Unknown(String::new()))
        );
    }

    #[test]
    fn flag_with_value_is_refused() {
        assert_eq!(
            SPEC.parse(&args(&["-hex=1"])).map(Owned::from),
            Err(ParseError::UnexpectedValue("hex"))
        );
    }

    #[test]
    fn format_names_ignore_case() {
        assert!(
            SPEC.parse(&args(&["-outform", "der"]))
                .map(Owned::from)
                .is_ok()
        );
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
                Some(&Ok(Token::Unlisted("sha256".to_string()))),
                vec!["f".to_string(), "-out".to_string()]
            )
        );
    }

    #[test]
    fn integers_read_as_strtol_in_base_zero() {
        let read: Vec<Result<i64, ParseError>> = [
            " 5", "\t+5", "010", "0x10", "-0X1f", "08", "0x", " 0x1g", "5 ", "",
        ]
        .into_iter()
        .map(super::integer)
        .collect();
        let bad = |value: &str, radix| Err(ParseError::BadNumber(value.to_string(), radix));
        assert_eq!(
            read,
            [
                Ok(5),
                Ok(5),
                Ok(8),
                Ok(16),
                Ok(-31),
                bad("08", super::Radix::Octal),
                bad("0x", super::Radix::Hex),
                bad(" 0x1g", super::Radix::Decimal),
                bad("5 ", super::Radix::Decimal),
                bad("", super::Radix::Decimal),
            ]
        );
        assert_eq!(super::integer("-9223372036854775808"), Ok(i64::MIN));
        assert_eq!(
            super::integer("0x8000000000000000"),
            bad("0x8000000000000000", super::Radix::Hex)
        );
    }

    #[test]
    fn integers_must_fit_in_32_bits() {
        assert_eq!(
            SPEC.parse(&args(&["-count", "2147483648"]))
                .map(Owned::from),
            Err(ParseError::OutOfRange("2147483648".to_string()))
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
    fn last_value_wins() {
        let parsed = SPEC
            .parse(&args(&["-out", "a", "-out", "b"]))
            .map(Owned::from);
        assert_eq!(
            parsed.map(|p| p.value("out").map(str::to_string)),
            Ok(Some("b".to_string()))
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
            -count +int      How many\n\
            \n\
            Parameters:\n \
            num              Number of bytes\n";
        assert_eq!(SPEC.help(), expected);
    }
}
