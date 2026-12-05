//! The CLI option parser.

use oxi_ssl_cli::Io;
use oxi_ssl_cli::opts::{Entry, Spec, Token, Value};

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

/// The commands the target runs, which read their options before they do
/// anything else. None of them is `rand`, whose output size the arguments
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

/// Whether the target runs `args` as a command: a command it knows, with
/// no argument that reaches outside the working directory or asks for an
/// SLH-DSA s-set key.
fn runs(args: &[String]) -> bool {
    args.first()
        .is_some_and(|command| COMMANDS.contains(&command.as_str()))
        && args.iter().all(|arg| !escapes(arg) && !slow(arg))
}

pub(crate) fn run(input: &[u8]) -> Outcome {
    let args: Vec<String> = input
        .split(|&byte| byte == 0)
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect();
    match SPEC.parse(&args) {
        Ok(parsed) => {
            let _ = (
                parsed.flag("hex"),
                parsed.value("out"),
                parsed.values("name").count(),
            );
        }
        Err(error) => {
            let _ = error.lines();
        }
    }
    let mut parser = SPEC.parser(&args);
    for token in parser.by_ref() {
        if let Ok(Token::Unlisted(name)) = token {
            let _ = oxi_ssl_hash::Algorithm::from_name(&name);
        }
    }
    let _ = parser.params();
    if runs(&args) {
        let _ = oxi_ssl_cli::commands::dispatch(
            &args,
            &mut Io {
                stdin: &mut &[][..],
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

    fn args(text: &str) -> Vec<String> {
        text.split(' ').map(String::from).collect()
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
    fn rand_does_not_run() {
        assert!(!runs(&args("rand 2147483647")));
    }
}
