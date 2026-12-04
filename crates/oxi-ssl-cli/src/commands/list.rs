//! `list`: the commands and digests oxi-ssl provides (openssl-list(1)).
//!
//! Only the listings of what is built so far: the standard commands, the
//! digest commands, and the digest algorithms. The oracle lists what its
//! default provider holds, so its listings name algorithms oxi-ssl does not
//! implement; these name only the ones it does, in the oracle's layout.

use super::{DIGEST_COMMANDS, STANDARD, columns, usage_error};
use crate::Io;
use crate::opts::{Entry, ParseError, Spec, Value};
use oxi_ssl::hash::Algorithm;

const SPEC: Spec = Spec {
    command: "list",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::Section("Output options"),
        Entry::flag("1", "List in one column"),
        Entry::opt("select", Value::Str, "Select a single algorithm"),
        Entry::flag("commands", "List of standard commands"),
        Entry::flag("standard-commands", "List of standard commands"),
        Entry::flag(
            "digest-commands",
            "List of message digest commands (deprecated)",
        ),
        Entry::flag("digest-algorithms", "List of message digest algorithms"),
    ],
};

/// The `-digest-algorithms` entries, in the order the oracle prints them:
/// each digest's object identifier, then its names in ASCII order.
const PROVIDED: &[(Algorithm, &str)] = &[
    (Algorithm::Sha3_512, "2.16.840.1.101.3.4.2.10, SHA3-512"),
    (
        Algorithm::Sha512_256,
        "2.16.840.1.101.3.4.2.6, SHA-512/256, SHA2-512/256, SHA512-256",
    ),
    (
        Algorithm::Sha224,
        "2.16.840.1.101.3.4.2.4, SHA-224, SHA2-224, SHA224",
    ),
    (Algorithm::Sha1, "1.3.14.3.2.26, SHA-1, SHA1, SSL3-SHA1"),
    (Algorithm::Sha3_224, "2.16.840.1.101.3.4.2.7, SHA3-224"),
    (Algorithm::Sha3_384, "2.16.840.1.101.3.4.2.9, SHA3-384"),
    (
        Algorithm::Sha512,
        "2.16.840.1.101.3.4.2.3, SHA-512, SHA2-512, SHA512",
    ),
    (
        Algorithm::Sha512_224,
        "2.16.840.1.101.3.4.2.5, SHA-512/224, SHA2-512/224, SHA512-224",
    ),
    (
        Algorithm::Shake256,
        "2.16.840.1.101.3.4.2.12, SHAKE-256, SHAKE256",
    ),
    (
        Algorithm::Sha384,
        "2.16.840.1.101.3.4.2.2, SHA-384, SHA2-384, SHA384",
    ),
    (Algorithm::Sha3_256, "2.16.840.1.101.3.4.2.8, SHA3-256"),
    (
        Algorithm::Sha256,
        "2.16.840.1.101.3.4.2.1, SHA-256, SHA2-256, SHA256",
    ),
    (
        Algorithm::Shake128,
        "2.16.840.1.101.3.4.2.11, SHAKE-128, SHAKE128",
    ),
];

/// Runs `list`.
pub fn run(args: &[String], io: &mut Io<'_>) -> u8 {
    let parsed = match SPEC.parse(args) {
        Ok(parsed) => parsed,
        Err(error) => return usage_error(SPEC.command, &SPEC, &error, io),
    };
    if let Some(extra) = parsed.params.first() {
        let error = ParseError::Extra(extra.clone());
        return usage_error(SPEC.command, &SPEC, &error, io);
    }
    if parsed.opts.is_empty() {
        return usage_error(SPEC.command, &SPEC, &ParseError::Incomplete, io);
    }
    let one_column = parsed.flag("1");
    let mut out = String::new();
    if parsed.flag("commands") || parsed.flag("standard-commands") {
        out.push_str(&columns(STANDARD.iter().map(|c| c.name), one_column));
    }
    if parsed.flag("digest-commands") {
        out.push_str(&columns(DIGEST_COMMANDS.iter().copied(), one_column));
    }
    if parsed.flag("digest-algorithms") {
        out.push_str(&digest_algorithms(parsed.value("select")));
    }
    match io.stdout.write_all(out.as_bytes()) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

/// The `Provided:` section, holding only the digest `select` names when it
/// is given. Names and object identifiers match without regard to case.
fn digest_algorithms(select: Option<&str>) -> String {
    let selected = select.map(Algorithm::from_name);
    let mut out = String::from("Provided:\n");
    for (algorithm, names) in PROVIDED {
        if selected.is_none_or(|selected| selected == Some(*algorithm)) {
            out.push_str(&format!("  {{ {names} }} @ default\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use oxi_ssl::hash::Algorithm;

    use super::PROVIDED;
    use crate::commands::testing::run;

    #[test]
    fn every_name_in_the_table_names_its_digest() {
        let wrong: Vec<&str> = PROVIDED
            .iter()
            .flat_map(|(algorithm, names)| {
                names
                    .split(", ")
                    .filter(move |name| Algorithm::from_name(name) != Some(*algorithm))
            })
            .collect();
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    #[test]
    fn the_table_holds_every_digest_once() {
        let mut listed: Vec<&str> = PROVIDED.iter().map(|(a, _)| a.name()).collect();
        listed.sort_unstable();
        let mut all: Vec<&str> = Algorithm::ALL.iter().map(|a| a.name()).collect();
        all.sort_unstable();
        assert_eq!(listed, all);
    }

    #[test]
    fn select_keeps_one_digest_by_any_of_its_names() {
        let (code, out, _) = run(&["list", "-digest-algorithms", "-select", "sha256"], b"");
        let by_oid = run(
            &[
                "list",
                "-select",
                "2.16.840.1.101.3.4.2.1",
                "-digest-algorithms",
            ],
            b"",
        );
        assert_eq!(
            (code, out.as_str(), by_oid.1.as_str()),
            (
                0,
                "Provided:\n  { 2.16.840.1.101.3.4.2.1, SHA-256, SHA2-256, SHA256 } @ default\n",
                out.as_str()
            )
        );
    }

    #[test]
    fn commands_come_before_digest_commands_whatever_the_order() {
        let (_, out, _) = run(&["list", "-1", "-digest-commands", "-commands"], b"");
        assert!(
            out.starts_with("dgst\ngenpkey\nhelp\nlist\npkey\npkeyutl\nrand\nversion\nsha1\n"),
            "{out}"
        );
    }

    #[test]
    fn no_option_prints_only_the_hint() {
        let (code, _, err) = run(&["list", "--"], b"");
        assert_eq!((code, err.as_str()), (1, "list: Use -help for summary.\n"));
    }

    #[test]
    fn a_parameter_is_extra_even_with_no_option() {
        let (code, _, err) = run(&["list", "--", "x"], b"");
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "list: Extra option: \"x\"\nlist: Use -help for summary.\n"
            )
        );
    }
}
