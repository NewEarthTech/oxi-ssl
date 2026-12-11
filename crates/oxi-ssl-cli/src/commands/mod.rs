//! The command table and the dispatcher.

mod asn1parse;
mod ciphers;
mod cms;
mod crl;
mod crl2pkcs7;
mod dgst;
mod dhparam;
mod ec;
mod ecparam;
mod enc;
mod genpkey;
mod genrsa;
mod help;
mod kdf;
pub(crate) mod key_cipher;
mod list;
mod mac;
mod objects;
pub mod ocsp;
pub(crate) mod params;
mod passwd;
mod pkcs12;
mod pkcs7;
mod pkcs8;
mod pkey;
mod pkeyparam;
mod pkeyutl;
mod prime;
mod rand;
mod random;
mod rehash;
mod req;
mod rsa;
mod s_client;
mod s_server;
mod sess_id;
mod smime;
mod verify;
mod version;
mod x509;

pub(crate) use self::asn1parse::indented_dump;
pub use self::asn1parse::print_with_oids;
pub use self::rehash::read_entry;

use oxi_ssl::hash::MessageDigest;

use crate::Io;
use zeroize::Zeroizing;

use crate::opts::{ParseError, Spec};

/// One `oxi-ssl` subcommand.
pub struct Command {
    /// The name typed after `oxi-ssl`.
    pub name: &'static str,
    /// Runs the command on the arguments after its name and returns the exit code.
    pub run: fn(&[Vec<u8>], &mut Io<'_>) -> u8,
    /// The command's option table, which `-help` and `list -options` print.
    pub spec: &'static Spec,
}

/// Every standard command, in the order `help` lists them.
pub const STANDARD: &[Command] = &[
    Command {
        name: "asn1parse",
        run: asn1parse::run,
        spec: &asn1parse::SPEC,
    },
    Command {
        name: "ciphers",
        run: ciphers::run,
        spec: &ciphers::SPEC,
    },
    Command {
        name: "cms",
        run: cms::run,
        spec: &cms::CMS,
    },
    Command {
        name: "crl",
        run: crl::run,
        spec: &crl::SPEC,
    },
    Command {
        name: "crl2pkcs7",
        run: crl2pkcs7::run,
        spec: &crl2pkcs7::SPEC,
    },
    Command {
        name: "dgst",
        run: dgst::run,
        spec: &dgst::SPEC,
    },
    Command {
        name: "dhparam",
        run: dhparam::run,
        spec: &dhparam::SPEC,
    },
    Command {
        name: "ec",
        run: ec::run,
        spec: &ec::SPEC,
    },
    Command {
        name: "ecparam",
        run: ecparam::run,
        spec: &ecparam::SPEC,
    },
    Command {
        name: "enc",
        run: enc::run,
        spec: &enc::SPEC,
    },
    Command {
        name: "genpkey",
        run: genpkey::run,
        spec: &genpkey::SPEC,
    },
    Command {
        name: "genrsa",
        run: genrsa::run,
        spec: &genrsa::SPEC,
    },
    Command {
        name: "help",
        run: help::run,
        spec: &help::SPEC,
    },
    Command {
        name: "kdf",
        run: kdf::run,
        spec: &kdf::SPEC,
    },
    Command {
        name: "list",
        run: list::run,
        spec: &list::SPEC,
    },
    Command {
        name: "mac",
        run: mac::run,
        spec: &mac::SPEC,
    },
    Command {
        name: "ocsp",
        run: ocsp::run,
        spec: &ocsp::SPEC,
    },
    Command {
        name: "passwd",
        run: passwd::run,
        spec: &passwd::SPEC,
    },
    Command {
        name: "pkcs12",
        run: pkcs12::run,
        spec: &pkcs12::SPEC,
    },
    Command {
        name: "pkcs7",
        run: pkcs7::run,
        spec: &pkcs7::SPEC,
    },
    Command {
        name: "pkcs8",
        run: pkcs8::run,
        spec: &pkcs8::SPEC,
    },
    Command {
        name: "pkey",
        run: pkey::run,
        spec: &pkey::SPEC,
    },
    Command {
        name: "pkeyparam",
        run: pkeyparam::run,
        spec: &pkeyparam::SPEC,
    },
    Command {
        name: "pkeyutl",
        run: pkeyutl::run,
        spec: &pkeyutl::SPEC,
    },
    Command {
        name: "prime",
        run: prime::run,
        spec: &prime::SPEC,
    },
    Command {
        name: "rand",
        run: rand::run,
        spec: &rand::SPEC,
    },
    Command {
        name: "rehash",
        run: rehash::run,
        spec: &rehash::SPEC,
    },
    Command {
        name: "req",
        run: req::run,
        spec: &req::SPEC,
    },
    Command {
        name: "rsa",
        run: rsa::run,
        spec: &rsa::SPEC,
    },
    Command {
        name: "s_client",
        run: s_client::run,
        spec: &s_client::SPEC,
    },
    Command {
        name: "s_server",
        run: s_server::run,
        spec: &s_server::SPEC,
    },
    Command {
        name: "sess_id",
        run: sess_id::run,
        spec: &sess_id::SPEC,
    },
    Command {
        name: "smime",
        run: smime::run,
        spec: &cms::SMIME,
    },
    Command {
        name: "verify",
        run: verify::run,
        spec: &verify::SPEC,
    },
    Command {
        name: "version",
        run: version::run,
        spec: &version::SPEC,
    },
    Command {
        name: "x509",
        run: x509::run,
        spec: &x509::SPEC,
    },
];

/// The cipher commands `help` shows, in the oracle's order.
pub const CIPHER_COMMANDS: &[&str] = enc::COMMANDS;

/// The digest commands `help` and `list -digest-commands` show: the
/// oracle's, in its order, for the digests oxi-ssl has. Left out are MD4
/// and MDC2, the legacy provider's (tier 4), and SM3 (tier 4). Each runs
/// `dgst` with its digest chosen; so does every other name
/// `MessageDigest::from_name` accepts, as with the oracle.
pub const DIGEST_COMMANDS: &[&str] = &[
    "blake2b512",
    "blake2s256",
    "md5",
    "rmd160",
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
/// `-h`, `-help`, `-v`, and `-version`, with one dash or two, run `help`
/// and `version`.
/// A name that is not a standard command but names a digest runs `dgst` with
/// that digest, under that name; one that names a cipher runs `enc` with
/// that cipher, and `base64` runs `enc -a`. Standard command names are
/// case-sensitive; digest and cipher names are not.
pub fn dispatch(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let Some((name, rest)) = args.split_first() else {
        return help::run(&[], io);
    };
    // The oracle takes -h and -v, with one dash or two, before a command
    // name, and ignores what follows them.
    let flag = name.strip_prefix(b"--").or_else(|| name.strip_prefix(b"-"));
    match flag {
        Some(b"h" | b"help") => return help::run(&[], io),
        Some(b"v" | b"version") => return version::run(&[], io),
        _ => {}
    }
    if let Some(command) = STANDARD
        .iter()
        .find(|command| command.name.as_bytes() == name.as_slice())
    {
        return (command.run)(rest, io);
    }
    if let Ok(name) = std::str::from_utf8(name)
        && let Some(digest) = MessageDigest::from_name(name)
    {
        return dgst::run_as(name, Some(digest), rest, io);
    }
    if enc::is_command(name)
        && let Ok(command) = std::str::from_utf8(name)
    {
        let preset = enc::Preset {
            cipher: (name.as_slice() != b"base64").then_some(name.as_slice()),
            base64: name.as_slice() == b"base64",
        };
        return enc::run_as(command, preset, rest, io);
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

/// `-config FILE` of `cms`, `smime`, `genpkey` and `pkeyutl`: says which
/// file it reads, then reads it, as the oracle does, for the syntax alone.
/// A folder reads as empty. oxi-ssl loads no modules, the providers the
/// oracle's file may name among them (ADR 0012).
///
/// # Errors
///
/// The exit code 1, once the oracle's line for a file that does not open
/// or a line it refuses is said.
pub fn load_config(command: &str, file: &[u8], io: &mut Io<'_>) -> Result<(), u8> {
    say!(io.stderr, "Using configuration from ", file);
    match crate::config::Config::load(&crate::opts::path(file)) {
        Ok(_) => Ok(()),
        Err(crate::config::ConfigError::Open(error)) => {
            say!(
                io.stderr,
                "Can't open \"",
                file,
                "\" for reading, ",
                strerror(&error)
            );
            Err(1)
        }
        Err(crate::config::ConfigError::Syntax { line, .. }) => {
            say!(
                io.stderr,
                command,
                ": Error on line ",
                line.to_string(),
                " of config file \"",
                file,
                "\""
            );
            Err(1)
        }
    }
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

/// `bytes` as the oracle's `pkeyutl -hexdump` and `sess_id -text` print
/// them, each line after `indent` spaces: sixteen to a line after a
/// four-digit hex offset, a `-` between the eighth and ninth, and the
/// printable ASCII characters 57 columns in, `.` for the rest. The text of
/// a derived secret is a secret too, so it is built in one wiped buffer of
/// the size it needs, digit by digit.
pub fn hexdump(bytes: &[u8], indent: usize) -> Zeroizing<String> {
    let offset = |row: usize| format!("{:04x} - ", row * 16);
    let size = bytes
        .chunks(16)
        .enumerate()
        .map(|(row, line)| indent + offset(row).len() + 16 * 3 + 2 + line.len() + 1)
        .sum();
    let mut out = Zeroizing::new(String::with_capacity(size));
    for (row, line) in bytes.chunks(16).enumerate() {
        out.extend(std::iter::repeat_n(' ', indent));
        out.push_str(&offset(row));
        for column in 0..16 {
            match line.get(column) {
                Some(&byte) => {
                    for digit in hex_pair(byte) {
                        out.push(char::from(digit));
                    }
                    out.push(if column == 7 { '-' } else { ' ' });
                }
                None => out.push_str("   "),
            }
        }
        out.push_str("  ");
        for &byte in line {
            out.push(if (0x20..0x7f).contains(&byte) {
                char::from(byte)
            } else {
                '.'
            });
        }
        out.push('\n');
    }
    out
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

    /// Runs `f` with an `Io` over `stdin`, returning what `f` returned and
    /// what it left of stdin.
    pub fn with_io<T>(stdin: &[u8], f: impl FnOnce(&mut Io<'_>) -> T) -> (T, Vec<u8>) {
        let mut input = stdin;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut io = Io {
            stdin: crate::Stdin::new(&mut input),
            stdout: &mut out,
            stderr: &mut err,
        };
        let value = f(&mut io);
        let mut rest = Vec::new();
        let _ = std::io::Read::read_to_end(&mut io.stdin, &mut rest);
        (value, rest)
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
                stdin: crate::Stdin::new(&mut input),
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
