//! How lenient PEM decoding is, case by case, for `oxi_ssl::pem::decode` and
//! for each oracle's `openssl asn1parse -in` and `openssl pkey -in`.
//!
//! Every case states what the oracles do and what `decode` returns.
//! `decode` is checked on every run. The oracle columns are checked when an
//! oracle is installed, and `--nocapture` prints the table that
//! `docs/research/pem-leniency.md` records.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Stdio;

use oxi_ssl::pem::{self, Error};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{Oracle, oracles};

/// Which DER a block carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Der {
    /// `ec-p256.pkcs8.der`: 138 bytes, so its base64 has no padding.
    Key,
    /// `ec-p256.spki.der`: 91 bytes, so its base64 ends in `==`.
    Public,
    /// `ed25519.spki.der`: 44 bytes, so its base64 ends in one `=`.
    OnePad,
    Empty,
}

/// What `openssl asn1parse -in` does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asn1parse {
    Reads(Der),
    ReadsOtherBytes,
    Fails,
}

/// What `openssl pkey -in` does, with `-pubin` for a public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pkey {
    Reads,
    Fails,
}

struct Case {
    name: &'static str,
    input: Der,
    text: Vec<u8>,
    asn1parse: Asn1parse,
    pkey: Pkey,
    decode: Result<(&'static str, Der), Error>,
}

struct Fixture {
    key: Vec<u8>,
    public: Vec<u8>,
    one_pad: Vec<u8>,
}

impl Fixture {
    fn load() -> Self {
        let dir = vectors_dir().join("oracle-der");
        let read = |name: &str| {
            std::fs::read(dir.join(name)).unwrap_or_else(|err| panic!("{name}: {err}"))
        };
        Self {
            key: read("ec-p256.pkcs8.der"),
            public: read("ec-p256.spki.der"),
            one_pad: read("ed25519.spki.der"),
        }
    }

    fn der(&self, which: Der) -> &[u8] {
        match which {
            Der::Key => &self.key,
            Der::Public => &self.public,
            Der::OnePad => &self.one_pad,
            Der::Empty => &[],
        }
    }
}

fn base64_lines(der: &[u8], width: usize) -> Vec<String> {
    let symbols = pem::base64::encode(der);
    symbols
        .as_bytes()
        .chunks(width)
        .map(|line| String::from_utf8_lossy(line).into_owned())
        .collect()
}

fn armor(begin: &str, lines: &[String], end: &str) -> String {
    let mut text = format!("{begin}\n");
    for line in lines {
        text.push_str(line);
        text.push('\n');
    }
    text.push_str(end);
    text.push('\n');
    text
}

const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const END: &str = "-----END PRIVATE KEY-----";

fn cases(fixture: &Fixture) -> Vec<Case> {
    use Asn1parse::{Fails as ParseFails, Reads as Parses, ReadsOtherBytes};
    use Der::{Empty, Key, OnePad, Public};
    use Pkey::{Fails as PkeyFails, Reads as PkeyReads};

    let key = &fixture.key;
    let lines = base64_lines(key, 64);
    let symbols = pem::base64::encode(key);
    let canonical = armor(BEGIN, &lines, END);
    let public = pem::encode("PUBLIC KEY", &fixture.public)
        .as_str()
        .to_owned();
    let public_symbols = pem::base64::encode(&fixture.public);
    let one_pad = pem::encode("PUBLIC KEY", &fixture.one_pad)
        .as_str()
        .to_owned();
    let with_lines = |body: Vec<String>| armor(BEGIN, &body, END);
    let edited = |at: usize, insert: &str| {
        let mut body = symbols.clone();
        body.insert_str(at, insert);
        with_lines(vec![body])
    };
    let mut first_line_prefixed = lines.clone();
    first_line_prefixed.insert(0, String::new());
    let after_blank_line = |body: &[String]| {
        let mut body = body.to_vec();
        body.insert(0, String::new());
        with_lines(body)
    };

    let private = |name, text: String, asn1parse, pkey, decode| Case {
        name,
        input: Key,
        text: text.into_bytes(),
        asn1parse,
        pkey,
        decode,
    };
    let public_case = |name, text: String, asn1parse, pkey, decode| Case {
        name,
        input: Public,
        text: text.into_bytes(),
        asn1parse,
        pkey,
        decode,
    };
    let one_pad_case = |name, text: String, asn1parse, pkey, decode| Case {
        name,
        input: OnePad,
        text: text.into_bytes(),
        asn1parse,
        pkey,
        decode,
    };
    let key_ok = Ok(("PRIVATE KEY", Key));
    let public_ok = Ok(("PUBLIC KEY", Public));
    let insert_lines = |at: usize, extra: &[&str]| {
        let mut body = lines.clone();
        for (offset, line) in extra.iter().enumerate() {
            body.insert(at + offset, (*line).to_owned());
        }
        with_lines(body)
    };

    vec![
        private(
            "canonical",
            canonical.clone(),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "text before the block",
            format!("Explanatory text\nmore: here\n{canonical}"),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "text after the block",
            format!("{canonical}trailing text\n"),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "NUL byte in the text before",
            format!("a\0b\n{canonical}"),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "CRLF line endings",
            canonical.replace('\n', "\r\n"),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "LF and CRLF mixed",
            format!(
                "{BEGIN}\r\n{}\n{}\r\n{}\n{END}\r\n",
                lines[0], lines[1], lines[2]
            ),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "CR line endings only",
            canonical.replace('\n', "\r"),
            ParseFails,
            PkeyFails,
            Err(Error::NoBlock),
        ),
        private(
            "base64 on one line",
            with_lines(vec![symbols.clone()]),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "lines of 76",
            with_lines(base64_lines(key, 76)),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "lines of 16",
            with_lines(base64_lines(key, 16)),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "lines of uneven length",
            with_lines(vec![
                symbols[..10].to_owned(),
                symbols[10..100].to_owned(),
                symbols[100..].to_owned(),
            ]),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "space inside the base64",
            edited(20, " "),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "tab inside the base64",
            edited(20, "\t"),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "vertical tab inside the base64",
            edited(20, "\u{b}"),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        private(
            "spaces before each line",
            with_lines(lines.iter().map(|line| format!("  {line}")).collect()),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "spaces after each line",
            with_lines(lines.iter().map(|line| format!("{line}  ")).collect()),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "blank line after BEGIN",
            with_lines(first_line_prefixed.clone()),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "whitespace-only line after BEGIN",
            insert_lines(0, &["   "]),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "two blank lines after BEGIN",
            insert_lines(0, &["", ""]),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        private(
            "blank line after BEGIN, base64 on one line",
            after_blank_line(std::slice::from_ref(&symbols)),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        private(
            "blank line after BEGIN, lines of 76",
            after_blank_line(&base64_lines(key, 76)),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        private(
            "blank line after BEGIN, lines of 16",
            after_blank_line(&base64_lines(key, 16)),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        private(
            "blank line after BEGIN, a short line then a full one",
            after_blank_line(&[lines[2].clone(), lines[0].clone(), lines[1].clone()]),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        private(
            "blank line after BEGIN, space inside a full line",
            after_blank_line(&[
                format!("{} {}", &lines[0][..10], &lines[0][10..]),
                lines[1].clone(),
                lines[2].clone(),
            ]),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        private(
            "blank line after BEGIN, spaces before the last line",
            after_blank_line(&[
                lines[0].clone(),
                lines[1].clone(),
                format!("        {}", lines[2]),
            ]),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "blank line after BEGIN, last line past 64 with spaces",
            after_blank_line(&[
                lines[0].clone(),
                lines[1].clone(),
                format!("         {}", lines[2]),
            ]),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        private(
            "blank line after BEGIN, spaces after each line",
            after_blank_line(
                &lines
                    .iter()
                    .map(|line| format!("{line} \t"))
                    .collect::<Vec<_>>(),
            ),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "blank line after BEGIN, vertical tab after a full line",
            after_blank_line(&[
                format!("{}\u{b}", lines[0]),
                lines[1].clone(),
                lines[2].clone(),
            ]),
            Parses(Key),
            PkeyReads,
            Err(Error::InvalidBase64),
        ),
        private(
            "blank line after BEGIN, CRLF line endings",
            with_lines(first_line_prefixed.clone()).replace('\n', "\r\n"),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "blank line after BEGIN, then END",
            format!("{BEGIN}\n\n{END}\n"),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        private(
            "blank line inside the base64",
            insert_lines(1, &[""]),
            ReadsOtherBytes,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        private(
            "whitespace-only line inside the base64",
            insert_lines(1, &["   "]),
            ReadsOtherBytes,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        private(
            "CRLF blank line inside the base64",
            insert_lines(1, &[""]).replace('\n', "\r\n"),
            ReadsOtherBytes,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        private(
            "blank line before END",
            insert_lines(lines.len(), &[""]),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        private(
            "no final newline",
            canonical.trim_end_matches('\n').to_owned(),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "whitespace after BEGIN and END",
            armor(&format!("{BEGIN} \t"), &lines, &format!("{END}  ")),
            Parses(Key),
            PkeyReads,
            key_ok,
        ),
        private(
            "space before BEGIN",
            format!("  {canonical}"),
            ParseFails,
            PkeyFails,
            Err(Error::NoBlock),
        ),
        private(
            "text before BEGIN on its line",
            format!("junk{canonical}"),
            ParseFails,
            PkeyFails,
            Err(Error::NoBlock),
        ),
        private(
            "text after BEGIN on its line",
            armor(&format!("{BEGIN}junk"), &lines, END),
            ParseFails,
            PkeyFails,
            Err(Error::NoBlock),
        ),
        private(
            "six hyphens around BEGIN and END",
            armor(
                "------BEGIN PRIVATE KEY------",
                &lines,
                "------END PRIVATE KEY------",
            ),
            ParseFails,
            PkeyFails,
            Err(Error::NoBlock),
        ),
        private(
            "no space after BEGIN",
            armor(
                "-----BEGINPRIVATE KEY-----",
                &lines,
                "-----ENDPRIVATE KEY-----",
            ),
            ParseFails,
            PkeyFails,
            Err(Error::NoBlock),
        ),
        private(
            "space before END",
            armor(BEGIN, &lines, &format!("  {END}")),
            ParseFails,
            PkeyFails,
            Err(Error::MissingEnd),
        ),
        private(
            "text after END on its line",
            armor(BEGIN, &lines, &format!("{END}junk")),
            ParseFails,
            PkeyFails,
            Err(Error::MissingEnd),
        ),
        private(
            "four hyphens after END",
            armor(BEGIN, &lines, "-----END PRIVATE KEY----"),
            ParseFails,
            PkeyFails,
            Err(Error::MissingEnd),
        ),
        private(
            "END on the last base64 line",
            format!("{BEGIN}\n{}\n{}\n{}{END}\n", lines[0], lines[1], lines[2]),
            ParseFails,
            PkeyFails,
            Err(Error::MissingEnd),
        ),
        private(
            "no END line",
            format!("{BEGIN}\n{}\n", lines.join("\n")),
            ParseFails,
            PkeyFails,
            Err(Error::MissingEnd),
        ),
        private(
            "second BEGIN inside the block",
            insert_lines(0, &[BEGIN]),
            ParseFails,
            PkeyFails,
            Err(Error::MissingEnd),
        ),
        private(
            "END label differs",
            armor(BEGIN, &lines, "-----END RSA PRIVATE KEY-----"),
            ParseFails,
            PkeyFails,
            Err(Error::LabelMismatch),
        ),
        private(
            "END label longer than BEGIN",
            armor(BEGIN, &lines, "-----END PRIVATE KEYS-----"),
            ParseFails,
            PkeyFails,
            Err(Error::LabelMismatch),
        ),
        private(
            "END label shorter than BEGIN",
            armor(BEGIN, &lines, "-----END PRIVATE-----"),
            ParseFails,
            PkeyFails,
            Err(Error::LabelMismatch),
        ),
        private(
            "END label in lowercase",
            armor(BEGIN, &lines, "-----END private key-----"),
            ParseFails,
            PkeyFails,
            Err(Error::LabelMismatch),
        ),
        private(
            "both labels in lowercase",
            armor(
                "-----BEGIN private key-----",
                &lines,
                "-----END private key-----",
            ),
            Parses(Key),
            PkeyFails,
            Ok(("private key", Key)),
        ),
        private(
            "empty label",
            armor("-----BEGIN -----", &lines, "-----END -----"),
            Parses(Key),
            PkeyFails,
            Ok(("", Key)),
        ),
        private(
            "two spaces inside the label",
            armor(
                "-----BEGIN PRIVATE  KEY-----",
                &lines,
                "-----END PRIVATE  KEY-----",
            ),
            Parses(Key),
            PkeyFails,
            Ok(("PRIVATE  KEY", Key)),
        ),
        private(
            "tab inside the label",
            armor(
                "-----BEGIN PRIVATE\tKEY-----",
                &lines,
                "-----END PRIVATE\tKEY-----",
            ),
            Parses(Key),
            PkeyFails,
            Err(Error::NoBlock),
        ),
        private(
            "BEGIN line with a tab in the label, then the block",
            format!("-----BEGIN PRIVATE\tKEY-----\n{canonical}"),
            ParseFails,
            PkeyFails,
            key_ok,
        ),
        private(
            "Proc-Type and DEK-Info headers",
            insert_lines(
                0,
                &[
                    "Proc-Type: 4,ENCRYPTED",
                    "DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF",
                    "",
                ],
            ),
            Parses(Key),
            PkeyFails,
            Err(Error::Headers),
        ),
        private(
            "Comment header",
            insert_lines(0, &["Comment: fixture", ""]),
            Parses(Key),
            PkeyFails,
            Err(Error::Headers),
        ),
        private(
            "header with a continuation line",
            insert_lines(
                0,
                &[
                    "Proc-Type: 4,ENCRYPTED",
                    "DEK-Info: AES-128-CBC,",
                    " 00112233445566778899AABBCCDDEEFF",
                    "",
                ],
            ),
            Parses(Key),
            PkeyFails,
            Err(Error::Headers),
        ),
        private(
            "header without the blank line after it",
            insert_lines(0, &["Comment: fixture"]),
            ParseFails,
            PkeyFails,
            Err(Error::Headers),
        ),
        private(
            "colon inside the first base64 line",
            edited(10, ":"),
            ParseFails,
            PkeyFails,
            Err(Error::Headers),
        ),
        private(
            "character outside the alphabet",
            edited(30, "*"),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        private(
            "empty body",
            format!("{BEGIN}\n{END}\n"),
            ParseFails,
            PkeyFails,
            Ok(("PRIVATE KEY", Empty)),
        ),
        private(
            "first block has another label",
            format!("{public}{canonical}"),
            Parses(Public),
            PkeyReads,
            public_ok,
        ),
        public_case(
            "padding as written",
            public.clone(),
            Parses(Public),
            PkeyReads,
            public_ok,
        ),
        public_case(
            "padding missing",
            public.replace("==\n", "\n"),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        public_case(
            "one of two padding symbols",
            public.replace("==\n", "=\n"),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        public_case(
            "three padding symbols",
            public.replace("==\n", "===\n"),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        public_case(
            "base64 after the padding",
            public.replace("==\n", "==\nAAAA\n"),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        one_pad_case(
            "one padding symbol as written",
            one_pad.clone(),
            Parses(OnePad),
            PkeyReads,
            Ok(("PUBLIC KEY", OnePad)),
        ),
        one_pad_case(
            "one padding symbol missing",
            one_pad.replace("=\n", "\n"),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        one_pad_case(
            "two padding symbols after three",
            one_pad.replace("=\n", "==\n"),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
        public_case(
            "space before the padding",
            public.replace("==\n", " ==\n"),
            Parses(Public),
            PkeyReads,
            public_ok,
        ),
        public_case(
            "padding bits set",
            set_padding_bits(&public, &public_symbols),
            Parses(Public),
            PkeyReads,
            public_ok,
        ),
        public_case(
            "padded group inside the body",
            format!(
                "-----BEGIN PUBLIC KEY-----\n{public_symbols}\n{public_symbols}\n-----END PUBLIC KEY-----\n"
            ),
            ParseFails,
            PkeyFails,
            Err(Error::InvalidBase64),
        ),
    ]
}

/// `public` with the last symbol before `==` changed so that the four bits
/// the padding discards are not zero.
fn set_padding_bits(public: &str, symbols: &str) -> String {
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let data = symbols
        .strip_suffix("==")
        .unwrap_or_else(|| panic!("{symbols} does not end in =="));
    let last = &data[data.len() - 1..];
    let value = ALPHABET
        .find(last)
        .unwrap_or_else(|| panic!("{last} is not a base64 symbol"));
    assert_eq!(value & 0b1111, 0, "padding bits of {last} already set");
    let changed = &ALPHABET[value | 1..=value | 1];
    let edited = public.replacen(&format!("{last}==\n"), &format!("{changed}==\n"), 1);
    assert_ne!(edited, public, "no padded group to edit");
    edited
}

fn observed_decode(fixture: &Fixture, text: &[u8]) -> Result<(String, Option<Der>), Error> {
    pem::decode(text).map(|block| {
        let der = [Der::Key, Der::Public, Der::OnePad, Der::Empty]
            .into_iter()
            .find(|&which| fixture.der(which) == block.contents());
        (block.label().to_owned(), der)
    })
}

fn scratch_dir() -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("pem-leniency");
    std::fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

fn run_asn1parse(oracle: &Oracle, fixture: &Fixture, input: &Path, out: &Path) -> Asn1parse {
    if out.exists() {
        std::fs::remove_file(out).unwrap_or_else(|err| panic!("{}: {err}", out.display()));
    }
    let status = oracle
        .command()
        .args(["asn1parse", "-noout", "-in"])
        .arg(input)
        .arg("-out")
        .arg(out)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status_in_time();
    if !status.is_ok_and(|status| status.success()) {
        return Asn1parse::Fails;
    }
    let der = std::fs::read(out).unwrap_or_default();
    [Der::Key, Der::Public, Der::OnePad]
        .into_iter()
        .find(|&which| fixture.der(which) == der.as_slice())
        .map_or(Asn1parse::ReadsOtherBytes, Asn1parse::Reads)
}

fn run_pkey(oracle: &Oracle, input: &Path, public: bool) -> Pkey {
    let mut command = oracle.command();
    command
        .args(["pkey", "-noout", "-passin", "pass:", "-in"])
        .arg(input);
    if public {
        command.arg("-pubin");
    }
    let status = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status_in_time();
    if status.is_ok_and(|status| status.success()) {
        Pkey::Reads
    } else {
        Pkey::Fails
    }
}

fn describe_decode(decode: &Result<(&str, Der), Error>) -> String {
    match decode {
        Ok((label, der)) => format!("`{label}`, {der:?}"),
        Err(err) => format!("`{err:?}`"),
    }
}

#[test]
fn decode_follows_the_leniency_table() {
    let fixture = Fixture::load();
    let mismatches: Vec<String> = cases(&fixture)
        .iter()
        .filter_map(|case| {
            let expected = case
                .decode
                .map(|(label, der)| (label.to_owned(), Some(der)));
            let observed = observed_decode(&fixture, &case.text);
            (observed != expected).then(|| format!("{}: {observed:?}", case.name))
        })
        .collect();
    assert_eq!(mismatches, Vec::<String>::new());
}

#[test]
fn oracles_follow_the_leniency_table() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    let fixture = Fixture::load();
    let cases = cases(&fixture);
    let dir = scratch_dir();
    let mut mismatches = Vec::new();
    let mut rows = vec![String::new(); cases.len()];
    let mut header = String::from("| Case |");
    for (index, oracle) in oracles.iter().enumerate() {
        let release = format!(
            "{}.{}.{}",
            oracle.release.0, oracle.release.1, oracle.release.2
        );
        header.push_str(&format!(" {release} asn1parse | {release} pkey |"));
        for (number, case) in cases.iter().enumerate() {
            let input = dir.join(format!("{index}-{number}.pem"));
            let out = dir.join(format!("{index}-{number}.der"));
            std::fs::write(&input, &case.text)
                .unwrap_or_else(|err| panic!("{}: {err}", input.display()));
            let asn1parse = run_asn1parse(oracle, &fixture, &input, &out);
            let pkey = run_pkey(oracle, &input, case.input != Der::Key);
            if (asn1parse, pkey) != (case.asn1parse, case.pkey) {
                mismatches.push(format!(
                    "{release} {}: asn1parse {asn1parse:?}, pkey {pkey:?}",
                    case.name
                ));
            }
            rows[number].push_str(&format!(" {asn1parse:?} | {pkey:?} |"));
        }
    }
    println!("\n{header} oxi-ssl-pem `decode` |");
    for (case, row) in cases.iter().zip(&rows) {
        println!("| {} |{row} {} |", case.name, describe_decode(&case.decode));
    }
    assert_eq!(mismatches, Vec::<String>::new());
}
