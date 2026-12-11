//! `help`: list the commands, or show one command's summary.

use super::{CIPHER_COMMANDS, DIGEST_COMMANDS, STANDARD, columns};
use crate::Io;
use crate::opts::{Entry, Spec};

pub(super) const SPEC: Spec = Spec {
    command: "help",
    usage: "[options] [command]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::Param("command", "Name of command to display help (optional)"),
    ],
};

/// Runs the command.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let parsed = match SPEC.parse(args) {
        Ok(parsed) => parsed,
        Err(error) => return super::usage_error(SPEC.command, &SPEC, &error, io),
    };
    match parsed.params.as_slice() {
        [] => {
            let _ = io.stderr.write_all(listing().as_bytes());
            0
        }
        [name] => {
            let forwarded = [name.to_vec(), b"-help".to_vec()];
            super::dispatch(&forwarded, io)
        }
        // The oracle prints a short usage line here, not the usual hint.
        [first, ..] => {
            say!(
                io.stderr,
                "help: Extra option: \"",
                first,
                "\"\nUsage: help"
            );
            1
        }
    }
}

fn listing() -> String {
    let mut out = String::from("help:\n\nStandard commands\n");
    out.push_str(&columns(STANDARD.iter().map(|c| c.name), false));
    out.push_str("Message Digest commands (see the `dgst' command for more details)\n");
    out.push_str(&columns(DIGEST_COMMANDS.iter().copied(), false));
    out.push_str("Cipher commands (see the `enc' command for more details)\n");
    out.push_str(&columns(CIPHER_COMMANDS.iter().copied(), false));
    out
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

    #[test]
    fn help_lists_commands_on_stderr() {
        let (code, out, err) = run(&["help"], b"");
        let names = [
            "asn1parse",
            "ciphers",
            "cms",
            "crl",
            "crl2pkcs7",
            "dgst",
            "dhparam",
            "ec",
            "ecparam",
            "enc",
            "genpkey",
            "genrsa",
            "help",
            "kdf",
            "list",
            "mac",
            "ocsp",
            "passwd",
            "pkcs12",
            "pkcs7",
            "pkcs8",
            "pkey",
            "pkeyparam",
            "pkeyutl",
            "prime",
            "rand",
            "rehash",
            "req",
            "rsa",
            "s_client",
            "s_server",
            "sess_id",
            "smime",
            "verify",
            "version",
            "x509",
        ];
        let rows: String = names
            .chunks(4)
            .map(|row| {
                let mut line: String = row.iter().map(|name| format!("{name:<18}")).collect();
                line.push('\n');
                line
            })
            .collect();
        let expected = format!(
            "help:\n\nStandard commands\n{rows}\n\
             Message Digest commands (see the `dgst' command for more details)\n"
        );
        assert_eq!(
            (code, out.as_str(), err.starts_with(&expected)),
            (0, "", true),
            "{err}"
        );
    }

    #[test]
    fn help_with_command_shows_its_summary() {
        let (code, _, err) = run(&["help", "version"], b"");
        assert_eq!((code, err.starts_with("Usage: version")), (0, true));
    }

    #[test]
    fn a_digest_command_shows_dgst_under_its_name() {
        let (code, _, err) = run(&["help", "sha256"], b"");
        assert_eq!(
            (code, err.starts_with("Usage: sha256 [options] [file...]\n")),
            (0, true)
        );
    }

    #[test]
    fn two_commands_are_one_too_many() {
        let (code, _, err) = run(&["help", "dgst", "rand"], b"");
        assert_eq!(
            (code, err.as_str()),
            (1, "help: Extra option: \"dgst\"\nUsage: help\n")
        );
    }
}
