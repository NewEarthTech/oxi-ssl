//! `list`: the commands and digests oxi-ssl provides (openssl-list(1)).
//!
//! Only the listings of what is built so far: the standard commands, the
//! digest commands, the digest algorithms, and the key, signature, and KEM
//! algorithms the key commands take. The oracle lists what its default
//! provider holds, so its listings name algorithms oxi-ssl does not
//! implement; these name only the ones it does, in the oracle's layout.

use super::{DIGEST_COMMANDS, STANDARD, columns, usage_error};
use crate::Io;
use crate::keys::file::Output;
use crate::keys::table::{KEY_TYPES, KeyType, Operation};
use crate::opts::{Entry, ParseError, Spec, Value};
use oxi_ssl::hash::Algorithm;
use oxi_ssl::pkcs::KeyAlgorithm;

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
        Entry::flag("public-key-algorithms", "List of public key algorithms"),
        Entry::flag("signature-algorithms", "List of signature algorithms"),
        Entry::flag(
            "kem-algorithms",
            "List of key encapsulation mechanism algorithms",
        ),
    ],
};

/// The `-digest-algorithms` entries, in the order the oracle prints them:
/// each digest's object identifier, then its names in ASCII order. The
/// oracle braces a list of several names and prints a lone name bare.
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
        Algorithm::Ripemd160,
        "1.3.36.3.2.1, RIPEMD, RIPEMD-160, RIPEMD160, RMD160",
    ),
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
    (Algorithm::Md5, "1.2.840.113549.2.5, MD5, SSL3-MD5"),
    (
        Algorithm::Blake2s256,
        "1.3.6.1.4.1.1722.12.2.2.8, BLAKE2S-256, BLAKE2s256",
    ),
    (
        Algorithm::Sha256,
        "2.16.840.1.101.3.4.2.1, SHA-256, SHA2-256, SHA256",
    ),
    (
        Algorithm::Blake2b512,
        "1.3.6.1.4.1.1722.12.2.1.16, BLAKE2B-512, BLAKE2b512",
    ),
    (Algorithm::Md5Sha1, "MD5-SHA1"),
    (
        Algorithm::Shake128,
        "2.16.840.1.101.3.4.2.11, SHAKE-128, SHAKE128",
    ),
    (
        Algorithm::Sha256_192,
        "SHA-256/192, SHA2-256/192, SHA256-192",
    ),
    (Algorithm::Keccak224, "KECCAK-224"),
    (Algorithm::Keccak256, "KECCAK-256"),
    (Algorithm::Keccak384, "KECCAK-384"),
    (Algorithm::Keccak512, "KECCAK-512"),
];

/// Runs `list`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let parsed = match SPEC.parse(args) {
        Ok(parsed) => parsed,
        Err(error) => return usage_error(SPEC.command, &SPEC, &error, io),
    };
    if let Some(extra) = parsed.params.first() {
        let error = ParseError::Extra(extra.to_vec());
        return usage_error(SPEC.command, &SPEC, &error, io);
    }
    if parsed.opts.is_empty() {
        return usage_error(SPEC.command, &SPEC, &ParseError::Incomplete, io);
    }
    let one_column = parsed.flag("1");
    let mut sections = Vec::new();
    if parsed.flag("commands") || parsed.flag("standard-commands") {
        sections.push(columns(STANDARD.iter().map(|c| c.name), one_column));
    }
    if parsed.flag("digest-commands") {
        sections.push(columns(DIGEST_COMMANDS.iter().copied(), one_column));
    }
    // A name that is not UTF-8 names no algorithm, so it selects nothing.
    let select = parsed.value("select").map(String::from_utf8_lossy);
    let select = select.as_deref();
    if parsed.flag("digest-algorithms") {
        sections.push(digest_algorithms(select));
    }
    if parsed.flag("signature-algorithms") {
        sections.push(or_none(signature_algorithms(select)));
    }
    if parsed.flag("kem-algorithms") {
        sections.push(or_none(key_lines(Operation::Kem, select)));
    }
    if parsed.flag("public-key-algorithms") {
        sections.push(key_managers(select));
    }
    // The oracle puts a blank line between sections.
    let out = sections.join("\n");
    match Output::Stdout.write_all(out.as_bytes(), io.stdout) {
        Ok(()) => 0,
        Err(error) => Output::Stdout.failed("list", &error, io.stderr),
    }
}

/// The `Provided:` section, holding only the digest `select` names when it
/// is given. Names and object identifiers match without regard to case.
fn digest_algorithms(select: Option<&str>) -> String {
    let selected = select.map(Algorithm::from_name);
    let mut out = String::from("Provided:\n");
    for (algorithm, names) in PROVIDED {
        if selected.is_none_or(|selected| selected == Some(*algorithm)) {
            if names.contains(", ") {
                out.push_str(&format!("  {{ {names} }} @ default\n"));
            } else {
                out.push_str(&format!("  {names} @ default\n"));
            }
        }
    }
    out
}

/// Whether `row` is the algorithm `select` names, or there is no `select`.
fn selected(row: &KeyType, select: Option<&str>) -> bool {
    select.is_none_or(|name| {
        KeyType::find(name).is_some_and(|found| found.algorithm == row.algorithm)
    })
}

/// The lines of a list, or ` -` for a list with none, as the oracle
/// prints a selection that matches nothing.
fn or_none(lines: String) -> String {
    if lines.is_empty() {
        " -\n".to_string()
    } else {
        lines
    }
}

/// One `  { ids } @ default` line for each key type that takes part in
/// `operation`, in the table's order.
fn key_lines(operation: Operation, select: Option<&str>) -> String {
    KEY_TYPES
        .iter()
        .filter(|row| row.can(operation) && selected(row, select))
        .map(|row| format!("  {{ {} }} @ default\n", row.ids))
        .collect()
}

/// The signature algorithms, in the oracle's order: RSA first, then EdDSA,
/// then ECDSA, which the oracle lists by its bare name, then the rest.
/// RSA-PSS keys sign, but the oracle lists no RSA-PSS signature algorithm.
fn signature_algorithms(select: Option<&str>) -> String {
    let rank = |row: &&KeyType| match row.algorithm {
        KeyAlgorithm::Rsa => 0,
        KeyAlgorithm::Ed25519 | KeyAlgorithm::Ed448 => 1,
        KeyAlgorithm::Ec => 2,
        _ => 3,
    };
    let mut rows: Vec<&KeyType> = KEY_TYPES
        .iter()
        .filter(|row| row.can(Operation::Sign) && row.algorithm != KeyAlgorithm::RsaPss)
        .collect();
    rows.sort_by_key(rank);
    rows.into_iter()
        .filter_map(|row| match row.algorithm {
            KeyAlgorithm::Ec => select
                .is_none_or(|name| name.eq_ignore_ascii_case("ECDSA"))
                .then(|| "  ECDSA @ default\n".to_string()),
            _ => selected(row, select).then(|| format!("  {{ {} }} @ default\n", row.ids)),
        })
        .collect()
}

/// The `Key Managers` section: one entry for each key type.
fn key_managers(select: Option<&str>) -> String {
    let mut out = String::from("Provided:\n Key Managers:\n");
    for row in KEY_TYPES.iter().filter(|row| selected(row, select)) {
        out.push_str(&format!(
            "  Name: OpenSSL {} implementation\n    Type: Provider Algorithm\n    IDs: {{ {} }} @ default\n",
            row.name(),
            row.ids
        ));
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
            out.starts_with(
                "dgst\nenc\ngenpkey\nhelp\nlist\npkey\npkeyutl\nrand\ns_client\ns_server\nverify\nversion\n\nsha1\n"
            ),
            "{out}"
        );
    }

    #[test]
    fn kem_algorithms_list_ml_kem() {
        let (code, out, _) = run(&["list", "-kem-algorithms"], b"");
        assert_eq!(
            (code, out.lines().next()),
            (
                0,
                Some(
                    "  { 2.16.840.1.101.3.4.4.1, id-alg-ml-kem-512, ML-KEM-512, MLKEM512 } @ default"
                )
            )
        );
    }

    #[test]
    fn key_managers_select_by_any_name() {
        let (_, out, _) = run(
            &["list", "-public-key-algorithms", "-select", "mlkem768"],
            b"",
        );
        assert_eq!(
            out,
            "Provided:\n Key Managers:\n  Name: OpenSSL ML-KEM-768 implementation\n    \
             Type: Provider Algorithm\n    \
             IDs: { 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default\n"
        );
    }

    #[test]
    fn a_selection_that_matches_nothing_prints_a_dash() {
        let (_, out, _) = run(&["list", "-kem-algorithms", "-select", "ML-DSA-44"], b"");
        assert_eq!(out, " -\n");
    }

    #[test]
    fn a_blank_line_separates_sections() {
        let (_, out, _) = run(
            &[
                "list",
                "-kem-algorithms",
                "-signature-algorithms",
                "-select",
                "ML-KEM-512",
            ],
            b"",
        );
        assert_eq!(
            out,
            " -\n\n  { 2.16.840.1.101.3.4.4.1, id-alg-ml-kem-512, ML-KEM-512, MLKEM512 } @ default\n"
        );
    }

    #[test]
    fn signature_algorithms_start_with_rsa_then_eddsa_then_ecdsa() {
        let (_, out, _) = run(&["list", "-signature-algorithms"], b"");
        let first: Vec<&str> = out.lines().take(4).collect();
        assert_eq!(
            first,
            [
                "  { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default",
                "  { 1.3.101.112, ED25519 } @ default",
                "  { 1.3.101.113, ED448 } @ default",
                "  ECDSA @ default"
            ]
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
