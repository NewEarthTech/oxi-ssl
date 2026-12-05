//! The command table and the dispatcher.

mod dgst;
mod genpkey;
mod help;
mod list;
mod pkey;
mod pkeyutl;
mod rand;
mod random;
mod version;

use oxi_ssl::hash::Algorithm;

use crate::Io;
use crate::opts::{ParseError, Spec};

/// One `oxi-ssl` subcommand.
pub struct Command {
    /// The name typed after `oxi-ssl`.
    pub name: &'static str,
    /// Runs the command on the arguments after its name and returns the exit code.
    pub run: fn(&[Vec<u8>], &mut Io<'_>) -> u8,
}

/// Every standard command, in the order `help` lists them.
pub const STANDARD: &[Command] = &[
    Command {
        name: "dgst",
        run: dgst::run,
    },
    Command {
        name: "genpkey",
        run: genpkey::run,
    },
    Command {
        name: "help",
        run: help::run,
    },
    Command {
        name: "list",
        run: list::run,
    },
    Command {
        name: "pkey",
        run: pkey::run,
    },
    Command {
        name: "pkeyutl",
        run: pkeyutl::run,
    },
    Command {
        name: "rand",
        run: rand::run,
    },
    Command {
        name: "version",
        run: version::run,
    },
];

/// The digest commands `help` and `list -digest-commands` show, in the
/// oracle's order. Each runs `dgst` with its digest chosen; so does every
/// other name `Algorithm::from_name` accepts, as with the oracle.
pub const DIGEST_COMMANDS: &[&str] = &[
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
];

/// Run the command `args[0]` with the rest of `args`.
///
/// With no arguments the oracle starts an interactive prompt when stdin is a
/// terminal and otherwise prints the command list, so `oxi-ssl` prints the list.
/// A name that is not a standard command but names a digest runs `dgst` with
/// that digest, under that name. Standard command names are case-sensitive;
/// digest names are not.
pub fn dispatch(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let Some((name, rest)) = args.split_first() else {
        return help::run(&[], io);
    };
    if let Some(command) = STANDARD
        .iter()
        .find(|command| command.name.as_bytes() == name.as_slice())
    {
        return (command.run)(rest, io);
    }
    if let Ok(name) = std::str::from_utf8(name)
        && let Some(algorithm) = Algorithm::from_name(name)
    {
        return dgst::run_as(name, Some(algorithm), rest, io);
    }
    say!(
        io.stderr,
        "Invalid command '",
        name,
        "'; type \"help\" for a list."
    );
    1
}

/// Report a command-line error the way the oracle does and return the exit code.
///
/// `-help` prints the summary and exits 0. Every other error prints its lines,
/// each prefixed with `command`, the name the command ran under, then the
/// usage hint, and exits 1.
pub fn usage_error(command: &str, spec: &Spec, error: &ParseError, io: &mut Io<'_>) -> u8 {
    if *error == ParseError::Help {
        let _ = io.stderr.write_all(spec.help_as(command).as_bytes());
        return 0;
    }
    for line in error.lines() {
        say!(io.stderr, command, ": ", line);
    }
    let _ = writeln!(io.stderr, "{command}: Use -help for summary.");
    1
}

/// Names laid out as the oracle's `help` and `list` print them: four to a
/// row in columns 18 wide, then a blank line, or one to a line with
/// `one_column`.
pub fn columns<'a>(names: impl IntoIterator<Item = &'a str>, one_column: bool) -> String {
    let names: Vec<&str> = names.into_iter().collect();
    if one_column {
        return names.iter().map(|name| format!("{name}\n")).collect();
    }
    let mut out = String::new();
    for row in names.chunks(4) {
        for name in row {
            out.push_str(&format!("{name:<18}"));
        }
        out.push('\n');
    }
    out.push('\n');
    out
}

/// `byte` as two lowercase hex digits.
pub fn hex_pair(byte: u8) -> [u8; 2] {
    let digit = |nibble: u8| match nibble {
        0..=9 => b'0' + nibble,
        _ => b'a' + nibble - 10,
    };
    [digit(byte >> 4), digit(byte & 0x0f)]
}

/// The C library's text for an I/O error, as the oracle prints it: "No such
/// file or directory". On Unix that is the system's own text, without the
/// `(os error N)` that Rust adds. Windows words its errors differently
/// ("The system cannot find the file specified."), while the oracle there
/// prints the C library's text, so the common errors are named by kind.
pub fn strerror(error: &std::io::Error) -> String {
    #[cfg(not(unix))]
    {
        use std::io::ErrorKind;
        let text = match error.kind() {
            ErrorKind::NotFound => Some("No such file or directory"),
            ErrorKind::PermissionDenied => Some("Permission denied"),
            ErrorKind::AlreadyExists => Some("File exists"),
            ErrorKind::IsADirectory => Some("Is a directory"),
            ErrorKind::NotADirectory => Some("Not a directory"),
            ErrorKind::StorageFull => Some("No space left on device"),
            ErrorKind::BrokenPipe => Some("Broken pipe"),
            ErrorKind::InvalidInput => Some("Invalid argument"),
            _ => None,
        };
        if let Some(text) = text {
            return text.to_string();
        }
    }
    let text = error.to_string();
    match text.find(" (os error ") {
        Some(end) => text[..end].to_string(),
        None => text,
    }
}

/// Create the `-out` file, or say why not as the oracle does.
pub fn create(path: &[u8], io: &mut Io<'_>) -> Option<std::fs::File> {
    match std::fs::File::create(crate::opts::path(path)) {
        Ok(file) => Some(file),
        Err(error) => {
            say!(
                io.stderr,
                "Can't open \"",
                path,
                "\" for writing, ",
                strerror(&error)
            );
            None
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use crate::Io;

    /// Run `args` in process with `stdin`, returning (exit code, stdout, stderr).
    pub fn run(args: &[&str], stdin: &[u8]) -> (u8, String, String) {
        let (code, out, err) = run_bytes(args, stdin);
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }

    /// Run `args` in process with `stdin`, returning (exit code, stdout,
    /// stderr) as bytes.
    pub fn run_bytes(args: &[&str], stdin: &[u8]) -> (u8, Vec<u8>, Vec<u8>) {
        let args: Vec<Vec<u8>> = args.iter().map(|s| s.as_bytes().to_vec()).collect();
        let mut input = stdin;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = super::dispatch(
            &args,
            &mut Io {
                stdin: &mut input,
                stdout: &mut out,
                stderr: &mut err,
            },
        );
        (code, out, err)
    }
}

#[cfg(test)]
mod tests {
    use oxi_ssl::hash::Algorithm;

    use super::testing::run;
    use super::{DIGEST_COMMANDS, columns};

    #[test]
    fn unknown_command_names_it_and_fails() {
        let (code, _, err) = run(&["nosuchcmd"], b"");
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "Invalid command 'nosuchcmd'; type \"help\" for a list.\n"
            )
        );
    }

    #[test]
    fn standard_command_names_are_case_sensitive() {
        let (code, _, err) = run(&["DGST"], b"");
        assert_eq!((code, err.starts_with("Invalid command 'DGST'")), (1, true));
    }

    #[test]
    fn a_digest_name_runs_dgst_under_that_name() {
        let (code, out, _) = run(&["SHA-256"], b"abc");
        assert_eq!(
            (code, out.as_str()),
            (
                0,
                "SHA2-256(stdin)= ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n"
            )
        );
    }

    #[test]
    fn every_digest_command_names_a_digest() {
        let unknown: Vec<_> = DIGEST_COMMANDS
            .iter()
            .filter(|name| Algorithm::from_name(name).is_none())
            .collect();
        assert!(unknown.is_empty(), "{unknown:?}");
    }

    #[test]
    fn columns_pad_to_18_and_end_with_a_blank_line() {
        assert_eq!(
            columns(["a", "b", "c", "d", "e"], false),
            format!(
                "{:<18}{:<18}{:<18}{:<18}\n{:<18}\n\n",
                "a", "b", "c", "d", "e"
            )
        );
    }

    #[test]
    fn one_column_has_no_padding_and_no_blank_line() {
        assert_eq!(columns(["a", "b"], true), "a\nb\n");
    }
}
