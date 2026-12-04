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
    /// A file format name such as `PEM` or `DER`, shown as `format`.
    Format,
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

/// File formats a `Format` option accepts, matched without regard to case.
pub const FORMATS: &[&str] = &["PEM", "DER"];

/// A parsed command line.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    /// Each option given, with its value, in command-line order.
    pub opts: Vec<(&'static str, Option<String>)>,
    /// The positional parameters.
    pub params: Vec<String>,
}

impl Parsed {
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
            .and_then(|(_, v)| v.as_deref())
    }

    /// Every value given for `name`, in order.
    pub fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.opts
            .iter()
            .filter(move |(n, _)| *n == name)
            .filter_map(|(_, v)| v.as_deref())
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
    /// A parameter the command does not take.
    Extra(String),
    /// The command line asks for nothing the command can do. Only the usage
    /// hint prints.
    Incomplete,
    /// An option that takes a value came last.
    NeedsValue(&'static str),
    /// A flag was given a value with `-flag=value`.
    UnexpectedValue(&'static str),
    /// A `Format` option got a name outside [`FORMATS`].
    BadFormat {
        /// The option name.
        opt: &'static str,
        /// The value given.
        value: String,
    },
    /// An integer option got something that does not parse as an integer.
    BadNumber(String),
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
            Self::Extra(param) => vec![format!("Extra option: \"{param}\"")],
            Self::NeedsValue(name) => vec![format!("Option -{name} needs a value")],
            Self::UnexpectedValue(name) => vec![format!("Option -{name} does not take a value")],
            Self::BadFormat { opt, value } => vec![
                format!("Bad format \"{value}\""),
                format!("Invalid format \"{value}\" for option -{opt}"),
            ],
            Self::BadNumber(value) => vec![format!("Can't parse \"{value}\" as a number")],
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
    pub fn parse(&self, args: &[String]) -> Result<Parsed, ParseError> {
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
pub enum Token {
    /// An option the table lists, with its value when it takes one.
    Opt(&'static Opt, Option<String>),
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

impl Iterator for Parser<'_> {
    type Item = Result<Token, ParseError>;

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
            Some((name, value)) => (name, Some(value.to_string())),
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
                Some(value) => Some(value.clone()),
                None => return Some(Err(ParseError::NeedsValue(opt.name))),
            },
        };
        if let Some(value) = &value
            && let Err(error) = check(opt, value)
        {
            return Some(Err(error));
        }
        Some(Ok(Token::Opt(opt, value)))
    }
}

fn check(opt: &Opt, value: &str) -> Result<(), ParseError> {
    match opt.value {
        Value::Format if !FORMATS.iter().any(|f| f.eq_ignore_ascii_case(value)) => {
            Err(ParseError::BadFormat {
                opt: opt.name,
                value: value.to_string(),
            })
        }
        Value::Int | Value::Positive => match value.parse::<i64>() {
            Err(_) => Err(ParseError::BadNumber(value.to_string())),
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
    use super::{Entry, Opt, ParseError, Spec, Token, Value};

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

    #[test]
    fn options_stop_at_first_parameter() {
        let parsed = SPEC.parse(&args(&["-hex", "4", "-out", "x"]));
        assert_eq!(parsed.map(|p| p.params), Ok(args(&["4", "-out", "x"])));
    }

    #[test]
    fn double_dash_ends_options() {
        let parsed = SPEC.parse(&args(&["-hex", "--", "-4"]));
        assert_eq!(parsed.map(|p| p.params), Ok(args(&["-4"])));
    }

    #[test]
    fn double_dash_prefix_names_an_option() {
        let parsed = SPEC.parse(&args(&["--hex", "4"]));
        assert_eq!(parsed.map(|p| p.flag("hex")), Ok(true));
    }

    #[test]
    fn equals_sign_supplies_the_value() {
        let parsed = SPEC.parse(&args(&["-out=file.bin", "4"]));
        assert_eq!(
            parsed.map(|p| p.value("out").map(str::to_string)),
            Ok(Some("file.bin".to_string()))
        );
    }

    #[test]
    fn negative_number_is_an_unknown_option() {
        let parsed = SPEC.parse(&args(&["-3"]));
        assert_eq!(parsed, Err(ParseError::Unknown("3".to_string())));
    }

    #[test]
    fn names_are_case_sensitive() {
        let parsed = SPEC.parse(&args(&["-HEX", "4"]));
        assert_eq!(parsed, Err(ParseError::Unknown("HEX".to_string())));
    }

    #[test]
    fn names_are_not_abbreviated() {
        let parsed = SPEC.parse(&args(&["-he", "4"]));
        assert_eq!(parsed, Err(ParseError::Unknown("he".to_string())));
    }

    #[test]
    fn missing_value_is_reported() {
        let parsed = SPEC.parse(&args(&["-out"]));
        assert_eq!(parsed, Err(ParseError::NeedsValue("out")));
    }

    #[test]
    fn bad_format_is_reported_with_two_lines() {
        let lines = SPEC
            .parse(&args(&["-outform", "XYZ"]))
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
            SPEC.parse(&args(&["-"])),
            Err(ParseError::Unknown(String::new()))
        );
    }

    #[test]
    fn flag_with_value_is_refused() {
        assert_eq!(
            SPEC.parse(&args(&["-hex=1"])),
            Err(ParseError::UnexpectedValue("hex"))
        );
    }

    #[test]
    fn format_names_ignore_case() {
        assert!(SPEC.parse(&args(&["-outform", "der"])).is_ok());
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
    fn integers_must_fit_in_32_bits() {
        assert_eq!(
            SPEC.parse(&args(&["-count", "2147483648"])),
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
        let parsed = SPEC.parse(&args(&["-out", "a", "-out", "b"]));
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
