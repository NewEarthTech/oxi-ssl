//! The CLI option parser.

use oxi_ssl_cli::Io;
use oxi_ssl_cli::opts::{self, Entry, Spec, Token, Value};

use super::Outcome;

/// An option table with every kind of value the parser knows, the lone
/// `-` that `dgst` lists, and a parameter.
const SPEC: Spec = Spec {
    command: "fuzz",
    usage: "[options] [file...]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::flag("hex", "A flag"),
        Entry::opt("", Value::None, "Any supported digest"),
        Entry::Section("Values"),
        Entry::opt("name", Value::Str, "A string"),
        Entry::opt("in", Value::InFile, "An input file"),
        Entry::opt("out", Value::OutFile, "An output file"),
        Entry::opt("inform", Value::Format, "A format"),
        Entry::opt("num", Value::Positive, "A positive number"),
        Entry::opt("offset", Value::Int, "A number"),
        Entry::Param("file", "Files to read"),
    ],
};

/// The commands the target runs, only in a sandbox, which read their
/// options before they do anything else. None of them is `rand`, whose output size the arguments
/// set.
const COMMANDS: [&str; 7] = [
    "help", "list", "version", "dgst", "genpkey", "pkey", "pkeyutl",
];

/// SLH-DSA s-set identifiers: making, checking, or signing with one of
/// their keys takes seconds in a coverage build.
const SLOW_SETS: [&str; 6] = [
    "2.16.840.1.101.3.4.3.20",
    "2.16.840.1.101.3.4.3.22",
    "2.16.840.1.101.3.4.3.24",
    "2.16.840.1.101.3.4.3.26",
    "2.16.840.1.101.3.4.3.28",
    "2.16.840.1.101.3.4.3.30",
];

/// Whether an argument could name a file outside the working directory,
/// which the child keeps read-only and stocked with the target's key
/// files.
fn escapes(arg: &str) -> bool {
    arg.starts_with('/')
        || ["=/", ":/", "..", "\\", "~"]
            .iter()
            .any(|part| arg.contains(part))
}

fn slow(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    (lower.contains("slh")
        && ["128s", "192s", "256s"]
            .iter()
            .any(|set| lower.contains(set)))
        || SLOW_SETS.iter().any(|oid| lower.contains(oid))
}

/// The most output `-xoflen` may ask for: a coverage build squeezes SHAKE
/// about 25 times slower than a release build, so 92 MB of output, which a
/// release build writes in 0.4 s, would pass the deadline.
const MAX_XOFLEN: i64 = 1 << 16;

/// Whether `-xoflen` asks for more than [`MAX_XOFLEN`] bytes.
fn long_output(args: &[Vec<u8>]) -> bool {
    args.iter().enumerate().any(|(index, arg)| {
        let name = arg
            .strip_prefix(b"--")
            .or_else(|| arg.strip_prefix(b"-"))
            .unwrap_or(arg);
        let Some(after) = name.strip_prefix(b"xoflen") else {
            return false;
        };
        let value = match after.split_first() {
            Some((b'=', value)) => Some(value),
            None => args.get(index + 1).map(Vec::as_slice),
            Some(_) => None,
        };
        value.is_some_and(|value| opts::integer(value).is_ok_and(|n| n > MAX_XOFLEN))
    })
}

/// Whether the target runs `args` as a command: a command it knows, with
/// no argument that reaches outside the working directory, asks for an
/// SLH-DSA s-set key, or asks for more output than the deadline allows.
fn runs(args: &[Vec<u8>]) -> bool {
    args.first()
        .is_some_and(|command| COMMANDS.iter().any(|known| known.as_bytes() == command))
        && args.iter().all(|arg| {
            let text = String::from_utf8_lossy(arg);
            !escapes(&text) && !slow(&text)
        })
        && !long_output(args)
}

pub(crate) fn run(input: &[u8]) -> Outcome {
    let args: Vec<Vec<u8>> = input.split(|&byte| byte == 0).map(<[u8]>::to_vec).collect();
    match SPEC.parse(&args) {
        Ok(parsed) => {
            let _ = (
                parsed.flag("hex"),
                parsed.value("out"),
                parsed.value("name"),
            );
        }
        Err(error) => {
            let _ = error.lines();
        }
    }
    let mut parser = SPEC.parser(&args);
    for token in parser.by_ref() {
        if let Ok(Token::Unlisted(name)) = token
            && let Ok(name) = std::str::from_utf8(name)
        {
            let _ = oxi_ssl_hash::Algorithm::from_name(name);
        }
    }
    let _ = parser.params();
    for arg in &args {
        let _ = (opts::integer(arg), opts::FileFormat::parse(arg));
    }
    if runs(&args) && crate::sandbox::inside() {
        let _ = oxi_ssl_cli::commands::dispatch(
            &args,
            &mut Io {
                stdin: oxi_ssl_cli::Stdin::new(&mut &[][..]),
                stdout: &mut std::io::sink(),
                stderr: &mut std::io::sink(),
            },
        );
    }
    Outcome::Accepted
}

#[cfg(test)]
mod tests {
    use super::runs;

    fn args(text: &str) -> Vec<Vec<u8>> {
        text.split(' ').map(|arg| arg.as_bytes().to_vec()).collect()
    }

    #[test]
    fn key_commands_with_relative_files_run() {
        assert!(runs(&args("dgst -sign keys/ED25519.pem -hex keys/msg.txt")));
    }

    #[test]
    fn absolute_and_parent_paths_do_not_run() {
        assert!(!runs(&args("pkey -in /etc/passwd")));
        assert!(!runs(&args("pkey -out=/tmp/x")));
        assert!(!runs(&args("pkey -in ../x")));
    }

    #[test]
    fn slh_dsa_s_sets_do_not_run() {
        assert!(!runs(&args("genpkey -algorithm SLH-DSA-SHAKE-192s")));
        assert!(!runs(&args("genpkey -algorithm 2.16.840.1.101.3.4.3.24")));
    }

    #[test]
    fn long_xof_output_does_not_run() {
        assert!(!runs(&args("dgst -shake128 -xoflen 92337203")));
        assert!(!runs(&args("dgst -shake128 -xoflen=92337203")));
        assert!(runs(&args("dgst -shake128 -xoflen 64")));
    }

    #[test]
    fn rand_does_not_run() {
        assert!(!runs(&args("rand 2147483647")));
    }
}
