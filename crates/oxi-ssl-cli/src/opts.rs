//! Option tables in the style of `openssl(1)`: parsing a command's arguments
//! and printing its `-help` summary.
//!
//! The rules follow the behavior of the oracle binaries. An option starts with
//! `-` or `--` and takes its value from `-name=value` or from the next
//! argument. Option names are case-sensitive and never abbreviated. Options
//! stop at `--` or at the first argument that does not start with `-`. When an
//! option repeats, each occurrence is kept in order, so the last one wins for
//! a command that reads it as a setting.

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
    /// A positive integer, shown as `+int`.
    Positive,
    /// An integer, shown as `int`.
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
#[derive(Clone, Copy, Debug)]
pub struct Opt {
    /// The name without the leading dash.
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
    /// Options the table does not list but the command's fallback accepted,
    /// such as a digest name given to `dgst` as `-sha256`.
    pub extra: Vec<String>,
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
    /// An option the table does not list and the fallback refused.
    Unknown(String),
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
            Self::Help => Vec::new(),
            Self::Unknown(name) => vec![format!("Unknown option: -{name}")],
            Self::NeedsValue(name) => vec![format!("Option -{name} needs a value")],
            Self::UnexpectedValue(name) => vec![format!("Option -{name} does not take a value")],
            Self::BadFormat { opt, value } => vec![
                format!("Bad format \"{value}\""),
                format!("Invalid format \"{value}\" for option -{opt}"),
            ],
            Self::BadNumber(value) => vec![format!("Can't parse \"{value}\" as a number")],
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

    /// Parse `args`, the arguments after the command name.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError`] for `-help` and for every malformed command line.
    pub fn parse(&self, args: &[String]) -> Result<Parsed, ParseError> {
        self.parse_with(args, |_| false)
    }

    /// Parse `args`, offering each unlisted option to `fallback`. An option
    /// the fallback accepts lands in [`Parsed::extra`].
    ///
    /// # Errors
    ///
    /// Returns [`ParseError`] for `-help` and for every malformed command line.
    pub fn parse_with(
        &self,
        args: &[String],
        mut fallback: impl FnMut(&str) -> bool,
    ) -> Result<Parsed, ParseError> {
        let mut parsed = Parsed::default();
        let mut rest = args.iter();
        while let Some(arg) = rest.next() {
            if arg == "--" {
                break;
            }
            let Some(body) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
                parsed.params.push(arg.clone());
                break;
            };
            let (name, inline) = match body.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (body, None),
            };
            if name == "help" {
                return Err(ParseError::Help);
            }
            let Some(opt) = self.find(name) else {
                if inline.is_none() && fallback(name) {
                    parsed.extra.push(name.to_string());
                    continue;
                }
                return Err(ParseError::Unknown(name.to_string()));
            };
            let value = match (opt.value, inline) {
                (Value::None, None) => None,
                (Value::None, Some(_)) => return Err(ParseError::UnexpectedValue(opt.name)),
                (_, Some(value)) => Some(value),
                (_, None) => Some(rest.next().ok_or(ParseError::NeedsValue(opt.name))?.clone()),
            };
            if let Some(value) = &value {
                check(opt, value)?;
            }
            parsed.opts.push((opt.name, value));
        }
        parsed.params.extend(rest.cloned());
        Ok(parsed)
    }

    /// The `-help` summary, which the oracle writes to stderr.
    pub fn help(&self) -> String {
        let label = |opt: &Opt| {
            let hint = opt.value.hint();
            if hint.is_empty() {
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
                Entry::Param(name, _) => name.len() + 1,
                Entry::Section(_) => 0,
            })
            .max()
            .unwrap_or(0)
            + 2;
        let mut out = format!("Usage: {} {}\n", self.command, self.usage);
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
    use super::{Entry, Opt, ParseError, Spec, Value};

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
    fn fallback_accepts_unlisted_option() {
        let parsed = SPEC.parse_with(&args(&["-sha256", "f"]), |name| name == "sha256");
        assert_eq!(parsed.map(|p| p.extra), Ok(args(&["sha256"])));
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
            -outform format  Output format\n\
            \n\
            Parameters:\n \
            num              Number of bytes\n";
        assert_eq!(SPEC.help(), expected);
    }
}
