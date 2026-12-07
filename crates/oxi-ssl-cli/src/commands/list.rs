//! `list`: the commands and digests oxi-ssl provides (openssl-list(1)).
//!
//! Only the listings of what is built so far: the standard commands, the
//! digest commands, the digest and cipher algorithms, and the key,
//! signature, and KEM algorithms the key commands take. The oracle lists
//! what its default provider holds, so its listings name algorithms oxi-ssl
//! does not implement; these name only the ones it does, in the oracle's
//! layout.

use super::{DIGEST_COMMANDS, STANDARD, columns, usage_error};
use crate::Io;
use crate::keys::file::Output;
use crate::keys::table::{KEY_TYPES, KeyType, Operation};
use crate::opts::{Entry, ParseError, Spec, Value};
use oxi_ssl::hash::{Algorithm, MessageDigest};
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
        Entry::flag("cipher-algorithms", "List of symmetric cipher algorithms"),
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
const PROVIDED: &[(MessageDigest, &str)] = &[
    (
        MessageDigest::Hash(Algorithm::Sha3_512),
        "2.16.840.1.101.3.4.2.10, SHA3-512",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha512_256),
        "2.16.840.1.101.3.4.2.6, SHA-512/256, SHA2-512/256, SHA512-256",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha224),
        "2.16.840.1.101.3.4.2.4, SHA-224, SHA2-224, SHA224",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha1),
        "1.3.14.3.2.26, SHA-1, SHA1, SSL3-SHA1",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha3_224),
        "2.16.840.1.101.3.4.2.7, SHA3-224",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha3_384),
        "2.16.840.1.101.3.4.2.9, SHA3-384",
    ),
    (
        MessageDigest::Hash(Algorithm::Ripemd160),
        "1.3.36.3.2.1, RIPEMD, RIPEMD-160, RIPEMD160, RMD160",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha512),
        "2.16.840.1.101.3.4.2.3, SHA-512, SHA2-512, SHA512",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha512_224),
        "2.16.840.1.101.3.4.2.5, SHA-512/224, SHA2-512/224, SHA512-224",
    ),
    (
        MessageDigest::Hash(Algorithm::Shake256),
        "2.16.840.1.101.3.4.2.12, SHAKE-256, SHAKE256",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha384),
        "2.16.840.1.101.3.4.2.2, SHA-384, SHA2-384, SHA384",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha3_256),
        "2.16.840.1.101.3.4.2.8, SHA3-256",
    ),
    (
        MessageDigest::Hash(Algorithm::Md5),
        "1.2.840.113549.2.5, MD5, SSL3-MD5",
    ),
    (
        MessageDigest::Hash(Algorithm::Blake2s256),
        "1.3.6.1.4.1.1722.12.2.2.8, BLAKE2S-256, BLAKE2s256",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha256),
        "2.16.840.1.101.3.4.2.1, SHA-256, SHA2-256, SHA256",
    ),
    (
        MessageDigest::Hash(Algorithm::Blake2b512),
        "1.3.6.1.4.1.1722.12.2.1.16, BLAKE2B-512, BLAKE2b512",
    ),
    (MessageDigest::Hash(Algorithm::Md5Sha1), "MD5-SHA1"),
    (
        MessageDigest::Hash(Algorithm::Shake128),
        "2.16.840.1.101.3.4.2.11, SHAKE-128, SHAKE128",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha256_192),
        "SHA-256/192, SHA2-256/192, SHA256-192",
    ),
    (MessageDigest::Hash(Algorithm::Keccak224), "KECCAK-224"),
    (MessageDigest::Hash(Algorithm::Keccak256), "KECCAK-256"),
    (MessageDigest::Hash(Algorithm::Keccak384), "KECCAK-384"),
    (MessageDigest::Hash(Algorithm::Keccak512), "KECCAK-512"),
    (
        MessageDigest::KeccakKmac128,
        "CSHAKE-KECCAK-128, KECCAK-KMAC-128, KECCAK-KMAC128",
    ),
    (
        MessageDigest::KeccakKmac256,
        "CSHAKE-KECCAK-256, KECCAK-KMAC-256, KECCAK-KMAC256",
    ),
    (MessageDigest::CShake128, "CSHAKE-128, CSHAKE128"),
    (MessageDigest::CShake256, "CSHAKE-256, CSHAKE256"),
    (MessageDigest::Null, "NULL"),
    (MessageDigest::MlDsaMu, "ML-DSA-MU"),
];

/// The `-cipher-algorithms` legacy entries for the ciphers `enc` runs, in
/// the oracle's order: each cipher's name, and each alias as
/// `alias => NAME`.
const LEGACY_CIPHERS: &[&str] = &[
    "AES-128-CBC",
    "AES-128-CTR",
    "AES-128-ECB",
    "AES-192-CBC",
    "AES-192-CTR",
    "AES-192-ECB",
    "AES-256-CBC",
    "AES-256-CTR",
    "AES-256-ECB",
    "aes128 => AES-128-CBC",
    "aes192 => AES-192-CBC",
    "aes256 => AES-256-CBC",
    "ARIA-128-CBC",
    "ARIA-128-CFB",
    "ARIA-128-CFB1",
    "ARIA-128-CFB8",
    "ARIA-128-CTR",
    "ARIA-128-ECB",
    "ARIA-128-OFB",
    "ARIA-192-CBC",
    "ARIA-192-CFB",
    "ARIA-192-CFB1",
    "ARIA-192-CFB8",
    "ARIA-192-CTR",
    "ARIA-192-ECB",
    "ARIA-192-OFB",
    "ARIA-256-CBC",
    "ARIA-256-CFB",
    "ARIA-256-CFB1",
    "ARIA-256-CFB8",
    "ARIA-256-CTR",
    "ARIA-256-ECB",
    "ARIA-256-OFB",
    "aria128 => ARIA-128-CBC",
    "aria192 => ARIA-192-CBC",
    "aria256 => ARIA-256-CBC",
    "CAMELLIA-128-CBC",
    "CAMELLIA-128-CFB",
    "CAMELLIA-128-CFB1",
    "CAMELLIA-128-CFB8",
    "CAMELLIA-128-CTR",
    "CAMELLIA-128-ECB",
    "CAMELLIA-128-OFB",
    "CAMELLIA-192-CBC",
    "CAMELLIA-192-CFB",
    "CAMELLIA-192-CFB1",
    "CAMELLIA-192-CFB8",
    "CAMELLIA-192-CTR",
    "CAMELLIA-192-ECB",
    "CAMELLIA-192-OFB",
    "CAMELLIA-256-CBC",
    "CAMELLIA-256-CFB",
    "CAMELLIA-256-CFB1",
    "CAMELLIA-256-CFB8",
    "CAMELLIA-256-CTR",
    "CAMELLIA-256-ECB",
    "CAMELLIA-256-OFB",
    "camellia128 => CAMELLIA-128-CBC",
    "camellia192 => CAMELLIA-192-CBC",
    "camellia256 => CAMELLIA-256-CBC",
    "ChaCha20",
    "DES-EDE",
    "DES-EDE-CBC",
    "DES-EDE-CFB",
    "des-ede-ecb => DES-EDE",
    "DES-EDE-OFB",
    "DES-EDE3",
    "DES-EDE3-CBC",
    "DES-EDE3-CFB",
    "DES-EDE3-CFB1",
    "DES-EDE3-CFB8",
    "des-ede3-ecb => DES-EDE3",
    "DES-EDE3-OFB",
    "des3 => DES-EDE3-CBC",
];

/// The `-cipher-algorithms` provided entries for the ciphers `enc` runs, in
/// the oracle's order: each cipher's object identifier, if it has one, then
/// its names, as the oracle prints them.
const PROVIDED_CIPHERS: &[&str] = &[
    "1.2.410.200046.1.1.12, ARIA-256-CBC, ARIA256",
    "2.16.840.1.101.3.4.1.22, AES-192-CBC, AES192",
    "1.2.410.200046.1.1.1, ARIA-128-ECB",
    "DES-EDE3-CFB",
    "2.16.840.1.101.3.4.1.2, AES-128-CBC, AES128",
    "1.2.392.200011.61.1.1.1.2, CAMELLIA-128-CBC, CAMELLIA128",
    "1.2.392.200011.61.1.1.1.4, CAMELLIA-256-CBC, CAMELLIA256",
    "2.16.840.1.101.3.4.1.42, AES-256-CBC, AES256",
    "2.16.840.1.101.3.4.1.41, AES-256-ECB",
    "0.3.4401.5.3.1.9.49, CAMELLIA-256-CTR",
    "1.2.410.200046.1.1.2, ARIA-128-CBC, ARIA128",
    "0.3.4401.5.3.1.9.41, CAMELLIA-256-ECB",
    "0.3.4401.5.3.1.9.4, CAMELLIA-128-CFB",
    "1.2.410.200046.1.1.14, ARIA-256-OFB",
    "0.3.4401.5.3.1.9.9, CAMELLIA-128-CTR",
    "1.2.410.200046.1.1.7, ARIA-192-CBC, ARIA192",
    "1.2.410.200046.1.1.15, ARIA-256-CTR",
    "1.2.410.200046.1.1.3, ARIA-128-CFB",
    "1.2.410.200046.1.1.6, ARIA-192-ECB",
    "0.3.4401.5.3.1.9.29, CAMELLIA-192-CTR",
    "0.3.4401.5.3.1.9.43, CAMELLIA-256-OFB",
    "1.3.14.3.2.17, DES-EDE, DES-EDE-ECB",
    "1.2.410.200046.1.1.11, ARIA-256-ECB",
    "0.3.4401.5.3.1.9.3, CAMELLIA-128-OFB",
    "0.3.4401.5.3.1.9.1, CAMELLIA-128-ECB",
    "1.2.840.113549.3.7, DES-EDE3-CBC, DES3",
    "0.3.4401.5.3.1.9.44, CAMELLIA-256-CFB",
    "1.2.410.200046.1.1.10, ARIA-192-CTR",
    "0.3.4401.5.3.1.9.23, CAMELLIA-192-OFB",
    "0.3.4401.5.3.1.9.24, CAMELLIA-192-CFB",
    "1.2.410.200046.1.1.9, ARIA-192-OFB",
    "1.2.410.200046.1.1.13, ARIA-256-CFB",
    "2.16.840.1.101.3.4.1.1, AES-128-ECB",
    "1.2.410.200046.1.1.8, ARIA-192-CFB",
    "1.2.410.200046.1.1.4, ARIA-128-OFB",
    "1.2.392.200011.61.1.1.1.3, CAMELLIA-192-CBC, CAMELLIA192",
    "0.3.4401.5.3.1.9.21, CAMELLIA-192-ECB",
    "1.2.410.200046.1.1.5, ARIA-128-CTR",
    "2.16.840.1.101.3.4.1.21, AES-192-ECB",
    "AES-256-CTR",
    "AES-192-CTR",
    "AES-128-CTR",
    "ARIA-256-CFB1",
    "ARIA-192-CFB1",
    "ARIA-128-CFB1",
    "ARIA-256-CFB8",
    "ARIA-192-CFB8",
    "ARIA-128-CFB8",
    "CAMELLIA-256-CFB1",
    "CAMELLIA-192-CFB1",
    "CAMELLIA-128-CFB1",
    "CAMELLIA-256-CFB8",
    "CAMELLIA-192-CFB8",
    "CAMELLIA-128-CFB8",
    "DES-EDE3, DES-EDE3-ECB",
    "DES-EDE3-OFB",
    "DES-EDE3-CFB8",
    "DES-EDE3-CFB1",
    "DES-EDE-CBC",
    "DES-EDE-OFB",
    "DES-EDE-CFB",
    "ChaCha20",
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
    if parsed.flag("cipher-algorithms") {
        sections.push(cipher_algorithms(select));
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
    let selected = select.map(MessageDigest::from_name);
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

/// The `Legacy:` and `Provided:` sections of the ciphers `enc` runs. A
/// selection keeps a legacy entry it names by the entry's own name, never
/// an alias, and a provided entry it names by any of its names or its
/// identifier, without regard to case.
fn cipher_algorithms(select: Option<&str>) -> String {
    let mut out = String::from("Legacy:\n");
    for entry in LEGACY_CIPHERS {
        if select.is_none_or(|name| name.eq_ignore_ascii_case(entry)) {
            out.push_str(&format!("  {entry}\n"));
        }
    }
    out.push_str("Provided:\n");
    for ids in PROVIDED_CIPHERS {
        if select.is_none_or(|name| ids.split(", ").any(|id| id.eq_ignore_ascii_case(name))) {
            if ids.contains(", ") {
                out.push_str(&format!("  {{ {ids} }} @ default\n"));
            } else {
                out.push_str(&format!("  {ids} @ default\n"));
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
            row.manager(),
            row.ids
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use oxi_ssl::hash::MessageDigest;

    use super::{LEGACY_CIPHERS, PROVIDED, PROVIDED_CIPHERS};
    use crate::commands::testing::run;

    #[test]
    fn every_name_in_the_table_names_its_digest() {
        let wrong: Vec<&str> = PROVIDED
            .iter()
            .flat_map(|(algorithm, names)| {
                names
                    .split(", ")
                    .filter(move |name| MessageDigest::from_name(name) != Some(*algorithm))
            })
            .collect();
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    #[test]
    fn the_table_holds_every_digest_once() {
        let mut listed: Vec<&str> = PROVIDED.iter().map(|(a, _)| a.name()).collect();
        listed.sort_unstable();
        let mut all: Vec<&str> = MessageDigest::all().map(MessageDigest::name).collect();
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
                "ciphers\ncms\ncrl\ncrl2pkcs7\ndgst\ndhparam\nenc\ngenpkey\nhelp\nkdf\nlist\nmac\nocsp\npkcs12\npkcs7\npkey\npkeyparam\npkeyutl\nrand\nreq\ns_client\ns_server\nsess_id\nsmime\nverify\nversion\nx509\n\nsha1\n"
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

    /// Each cipher `enc` runs has one provided entry, which names it, and
    /// each name in the legacy entries finds a cipher `enc` runs.
    #[test]
    fn cipher_entries_name_the_ciphers_enc_runs() {
        use crate::commands::enc::cipher::{CIPHERS, Lookup};
        for cipher in CIPHERS {
            let entries = PROVIDED_CIPHERS
                .iter()
                .filter(|ids| ids.split(", ").any(|id| cipher.names.contains(&id)))
                .count();
            assert_eq!(entries, 1, "{}", cipher.name);
        }
        assert_eq!(PROVIDED_CIPHERS.len(), CIPHERS.len());
        for name in PROVIDED_CIPHERS
            .iter()
            .flat_map(|ids| ids.split(", "))
            .chain(LEGACY_CIPHERS.iter().flat_map(|entry| entry.split(" => ")))
        {
            assert!(
                matches!(Lookup::find(name.as_bytes()), Lookup::Cipher(_)),
                "{name}"
            );
        }
    }

    #[test]
    fn cipher_selection_keeps_legacy_names_but_not_aliases() {
        let section = |select: &str| run(&["list", "-cipher-algorithms", "-select", select], b"").1;
        assert_eq!(
            section("des-ede3"),
            "Legacy:\n  DES-EDE3\nProvided:\n  { DES-EDE3, DES-EDE3-ECB } @ default\n"
        );
        assert_eq!(
            section("des3"),
            "Legacy:\nProvided:\n  { 1.2.840.113549.3.7, DES-EDE3-CBC, DES3 } @ default\n"
        );
        assert_eq!(section("bogus"), "Legacy:\nProvided:\n");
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
