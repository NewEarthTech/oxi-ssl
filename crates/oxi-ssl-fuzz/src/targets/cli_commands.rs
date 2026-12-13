//! The CLI commands no other target runs, with their standard input from
//! the input: `ciphers` and its cipher strings, `kdf` and `-kdfopt`, `mac`
//! and `-macopt`, `enc` and its base64 and salt headers, `rand`, `req`,
//! `x509`, `crl`, `crl2pkcs7`, `pkcs7`, `cms` and `smime` with their option
//! values, `dhparam` and `pkeyparam`, `sess_id`, and `pkey` and `pkeyutl`
//! reading keys and data from standard input.
//!
//! The input is a command line, its arguments separated by NUL bytes, then
//! optionally four NUL bytes and the bytes standard input holds. Commands
//! run only in a sandbox stocked with [`FILES`], and only on command lines
//! whose cost the input does not set beyond a fuzzing deadline: no key
//! generation, no file a password protects (whose iteration count the file
//! sets), and no number above [`MAX_NUMBER`] where a command takes one as
//! a cost or a length.

use oxi_ssl_cli::Io;

use super::Outcome;
use super::cli::{escapes, slow};

/// What separates the command line from standard input.
const STDIN: &[u8] = b"\0\0\0\0";

/// The commands the target runs.
const COMMANDS: [&str; 17] = [
    "ciphers",
    "cms",
    "crl",
    "crl2pkcs7",
    "dhparam",
    "enc",
    "kdf",
    "mac",
    "pkcs7",
    "pkey",
    "pkeyparam",
    "pkeyutl",
    "rand",
    "req",
    "sess_id",
    "smime",
    "x509",
];

/// Options whose value is a cost or a length.
const COST_OPTIONS: [&str; 5] = ["-keylen", "-iter", "-kdflen", "-bufsize", "-xoflen"];

/// The largest cost or length an option or `rand`'s count may give.
const MAX_NUMBER: u64 = 1 << 16;

/// `n:v` parameter names whose values are costs or lengths, and the most
/// each may be: PBKDF2's iterations, Argon2's memory, lanes and threads,
/// scrypt's N, r and p, and output sizes.
const COST_NAMES: [(&str, u64); 9] = [
    ("iter", MAX_NUMBER),
    ("memcost", 1024),
    ("lanes", 4),
    ("threads", 4),
    ("n", 1 << 14),
    ("r", 16),
    ("p", 4),
    ("size", MAX_NUMBER),
    ("kdf-outlen", MAX_NUMBER),
];

/// The passes Argon2 may make: its `iter`, which PBKDF2 reads as
/// iterations.
const ARGON2_PASSES: u64 = 4;

/// The fixture folders the sandbox holds, each under its last component:
/// keys of the fast algorithms with a password only at 2,048 iterations,
/// the x509 fixtures, session files, enc's inputs and ciphertexts, and the
/// CMS messages and certificates.
pub(crate) const FILES: [(&str, &str); 29] = [
    ("rust/app-cases/files/keys", "ED25519.pem"),
    ("rust/app-cases/files/keys", "ED25519.der"),
    ("rust/app-cases/files/keys", "ED25519.pub*"),
    ("rust/app-cases/files/keys", "ED25519.sig"),
    ("rust/app-cases/files/keys", "ED448.pem"),
    ("rust/app-cases/files/keys", "P-256*"),
    ("rust/app-cases/files/keys", "RSA.*"),
    ("rust/app-cases/files/keys", "RSA-PSS.*"),
    ("rust/app-cases/files/keys", "ML-KEM-768*"),
    ("rust/app-cases/files/keys", "ML-DSA-44*"),
    ("rust/app-cases/files/keys", "X25519*"),
    ("rust/app-cases/files/keys", "DH.*"),
    ("rust/app-cases/files/keys", "DHX.*"),
    ("rust/app-cases/files/keys", "DH-peer.*"),
    ("rust/app-cases/files/keys", "msg.*"),
    ("rust/app-cases/files/keys", "pass.txt"),
    ("rust/app-cases/files/keys", "garbage.pem"),
    ("rust/app-cases/files/keys", "truncated.pem"),
    ("rust/app-cases/files/x509", "*"),
    ("rust/app-cases/files/sessions", "*"),
    ("rust/app-cases/files/enc", "aes-128-cbc*"),
    ("rust/app-cases/files/enc", "aes-256-c*"),
    ("rust/app-cases/files/enc", "text.txt"),
    ("rust/app-cases/files/enc", "1*.bin"),
    ("rust/app-cases/files/enc", "empty.bin"),
    ("rust/app-cases/files/enc", "nomagic.bin"),
    ("rust/app-cases/files/cms", "*"),
    ("rust/app-cases/files/cms/certs", "*"),
    ("rust/app-cases/files/keys", "ED25519.enc.pem"),
];

/// Options whose value is text a command never opens as a file, such as
/// a `-subj` name, which starts with `/`.
const NOT_FILES: [&str; 8] = [
    "-subj",
    "-set_subject",
    "-set_issuer",
    "-addext",
    "-nameopt",
    "-certopt",
    "-reqopt",
    "-section",
];

/// Bytes that mark a file a password protects: PEM's encrypted labels and
/// headers, and the PKCS #5 and PKCS #12 password-based identifiers'
/// leading bytes, whose parameters carry the iteration count.
const PASSWORD_MARKS: [&[u8]; 4] = [
    b"ENCRYPTED",
    b"Proc-Type",
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05],
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c],
];

/// The command line and standard input an input holds.
fn split(input: &[u8]) -> (Vec<Vec<u8>>, &[u8]) {
    let (line, stdin) = input
        .windows(STDIN.len())
        .position(|window| window == STDIN)
        .map_or((input, &[][..]), |at| {
            (&input[..at], &input[at + STDIN.len()..])
        });
    let args = line.split(|&byte| byte == 0).map(<[u8]>::to_vec).collect();
    (args, stdin)
}

/// The largest number a command could read from `text`, so that one bound
/// holds every reader the commands use: white space and signs skipped,
/// then hex digits after `0x` or decimal digits, with anything after them
/// ignored, or hex digits alone when `hex` is set, as a parameter named
/// with a `hex` prefix is read. An option's octal value reads larger as
/// decimal, and a number too large for 64 bits counts as the largest.
fn number(text: &str, hex: bool) -> Option<u64> {
    let text = text.trim_start().trim_start_matches(['+', '-']);
    let (digits, radix) = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(rest) if !hex => (rest, 16),
        _ if hex => (text, 16),
        _ => (text, 10),
    };
    let run = digits
        .bytes()
        .take_while(|&byte| char::from(byte).is_digit(radix))
        .count();
    (run > 0).then(|| u64::from_str_radix(&digits[..run], radix).unwrap_or(u64::MAX))
}

/// A count as `rand` reads one: a number and an optional K, M, G, or T
/// for 2^10, 2^20, 2^30, or 2^40.
fn count(text: &str) -> Option<u64> {
    let (digits, shift) = match text.strip_suffix(['K', 'M', 'G', 'T']) {
        Some(digits) => (digits, 10 * (1 + "KMGT".find(text.chars().last()?)?)),
        None => (text, 0),
    };
    number(digits, false).map(|n| n.saturating_mul(1 << shift))
}

/// Whether the command line sets a cost beyond the deadline: key or
/// parameter generation, a cost option above [`MAX_NUMBER`], or a cost
/// parameter above its bound. An option counts in both of the forms the
/// commands read, `-option value` and `-option=value`, and each number as
/// the most a command could read from it.
fn costly(command: &str, args: &[String]) -> bool {
    let has = |flag: &str| {
        args.iter().any(|arg| {
            arg == flag
                || arg
                    .strip_prefix(flag)
                    .is_some_and(|rest| rest.starts_with('='))
        })
    };
    let generates = match command {
        "dhparam" => args.iter().any(|arg| number(arg, false).is_some()),
        "req" => has("-newkey") || ((has("-new") || has("-x509")) && !has("-key")),
        "rand" => args
            .iter()
            .any(|arg| arg == "max" || count(arg).is_some_and(|n| n > MAX_NUMBER)),
        _ => false,
    };
    let argon2 = args
        .iter()
        .any(|arg| arg.to_ascii_uppercase().contains("ARGON"));
    let options = args.windows(2).any(|pair| {
        COST_OPTIONS.contains(&pair[0].as_str())
            && number(&pair[1], false).is_some_and(|n| n > MAX_NUMBER)
    }) || args.iter().any(|arg| {
        arg.split_once('=').is_some_and(|(option, value)| {
            COST_OPTIONS.contains(&option) && number(value, false).is_some_and(|n| n > MAX_NUMBER)
        })
    });
    let parameters = args.iter().any(|arg| {
        let Some((name, value)) = arg.split_once(':').or_else(|| arg.split_once('=')) else {
            return false;
        };
        let (hex, name) = match name.strip_prefix("hex") {
            Some(rest) => (true, rest),
            None => (false, name),
        };
        let Some(n) = number(value, hex) else {
            return false;
        };
        COST_NAMES
            .iter()
            .any(|&(cost, most)| name.eq_ignore_ascii_case(cost) && n > most)
            || (argon2 && name.eq_ignore_ascii_case("iter") && n > ARGON2_PASSES)
    });
    generates || options || parameters
}

/// Whether the target runs the command line on this standard input.
fn runs(args: &[Vec<u8>], stdin: &[u8]) -> bool {
    let text: Vec<String> = args
        .iter()
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect();
    let Some(command) = text.first() else {
        return false;
    };
    let names_no_file = |at: usize| {
        at > 0 && NOT_FILES.contains(&text[at - 1].as_str()) && !text[at].contains("file:")
    };
    COMMANDS.contains(&command.as_str())
        && text.iter().enumerate().all(|(at, arg)| {
            (names_no_file(at) || !escapes(arg))
                && !slow(arg)
                && arg != "-pwri_password"
                && (!arg.contains("fd:") || arg.ends_with("fd:0"))
        })
        && !costly(command, &text[1..])
        && !PASSWORD_MARKS
            .iter()
            .any(|mark| stdin.windows(mark.len()).any(|window| window == *mark))
}

pub(crate) fn run(input: &[u8]) -> Outcome {
    let (args, mut stdin) = split(input);
    if !runs(&args, stdin) {
        return Outcome::Rejected;
    }
    if crate::sandbox::inside() {
        let _ = oxi_ssl_cli::commands::dispatch(
            &args,
            &mut Io {
                stdin: oxi_ssl_cli::Stdin::new(&mut stdin),
                stdout: &mut std::io::sink(),
                stderr: &mut std::io::sink(),
            },
        );
    }
    Outcome::Accepted
}

/// Each recorded case in `rust/app-cases/cases.jsonl`: its arguments and
/// its standard input.
pub(crate) fn recorded_cases() -> Vec<(Vec<String>, Vec<u8>)> {
    let root = crate::repository_root();
    let Ok(cases) = std::fs::read_to_string(root.join("rust/app-cases/cases.jsonl")) else {
        return Vec::new();
    };
    cases
        .lines()
        .filter_map(|line| {
            let args = json_strings(line, "args")?;
            let stdin = json_strings(line, "stdin")
                .and_then(|mut text| text.pop())
                .unwrap_or_default();
            Some((args, stdin.into_bytes()))
        })
        .collect()
}

/// The recorded cases of [`COMMANDS`], their files named where the sandbox
/// holds them, as they run; and, for each that reads `-in` a fixture, the
/// same command with that file's bytes on standard input instead.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let files = crate::repository_root().join("rust/app-cases/files");
    let mut seeds = Vec::new();
    for (args, stdin) in recorded_cases() {
        let args: Vec<String> = args
            .into_iter()
            .map(|arg| {
                arg.replacen("cms/certs/", "certs/", 1)
                    .replacen("cms/keys/", "keys/", 1)
            })
            .collect();
        seeds.push(seed(&args, &stdin));
        // Only a fixture is piped: a path outside the fixtures, such as
        // /dev/zero, may never end.
        if let Some(at) = args.iter().position(|arg| arg == "-in")
            && let Some(path) = args.get(at + 1)
            && !escapes(path)
            && let Ok(bytes) = std::fs::read(files.join(path))
        {
            let mut piped = args.clone();
            piped.remove(at);
            piped.remove(at);
            seeds.push(seed(&piped, &bytes));
        }
    }
    seeds.retain(|seed| {
        let (args, stdin) = split(seed);
        runs(&args, stdin)
    });
    seeds
}

/// An input of a command line and standard input.
fn seed(args: &[String], stdin: &[u8]) -> Vec<u8> {
    let mut seed = args.join("\0").into_bytes();
    if !stdin.is_empty() {
        seed.extend_from_slice(STDIN);
        seed.extend_from_slice(stdin);
    }
    seed
}

/// The strings of the JSON field `key` in one line of `cases.jsonl`: an
/// array of strings, or one string.
fn json_strings(line: &str, key: &str) -> Option<Vec<String>> {
    let start = line.find(&format!("\"{key}\":"))? + key.len() + 3;
    let mut chars = line[start..].chars().peekable();
    while chars.next_if(|c| c.is_whitespace()).is_some() {}
    let array = chars.next_if_eq(&'[').is_some();
    let mut strings = Vec::new();
    loop {
        while chars.next_if(|c| c.is_whitespace() || *c == ',').is_some() {}
        match chars.next()? {
            ']' if array => return Some(strings),
            '"' => strings.push(json_string(&mut chars)?),
            _ => return None,
        }
        if !array {
            return Some(strings);
        }
    }
}

/// The rest of a JSON string after its opening quote, decoded.
fn json_string(chars: &mut impl Iterator<Item = char>) -> Option<String> {
    let mut text = String::new();
    loop {
        match chars.next()? {
            '"' => return Some(text),
            '\\' => text.push(match chars.next()? {
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                'b' => '\u{8}',
                'f' => '\u{c}',
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    char::from_u32(u32::from_str_radix(&hex, 16).ok()?).unwrap_or('\u{fffd}')
                }
                other => other,
            }),
            c => text.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{FILES, json_strings, runs, seeds, split};

    fn line(text: &str) -> Vec<Vec<u8>> {
        text.split(' ').map(|arg| arg.as_bytes().to_vec()).collect()
    }

    #[test]
    fn the_recorded_cases_make_seeds_of_every_command() {
        let seeds = seeds();
        assert!(seeds.len() > 2000, "{} seeds", seeds.len());
        for command in super::COMMANDS {
            assert!(
                seeds
                    .iter()
                    .any(|seed| seed.starts_with(command.as_bytes())),
                "no seed runs {command}"
            );
        }
        assert!(
            seeds
                .iter()
                .any(|seed| split(seed).1.starts_with(b"-----BEGIN CERTIFICATE")),
            "no seed pipes a certificate"
        );
    }

    #[test]
    fn every_file_a_seed_names_is_one_the_sandbox_holds() {
        let root = crate::repository_root();
        let held: Vec<std::path::PathBuf> = FILES.iter().map(|(dir, _)| root.join(dir)).collect();
        let mut named = 0;
        for seed in seeds() {
            let (args, _) = split(&seed);
            for arg in args {
                let arg = String::from_utf8_lossy(&arg).into_owned();
                let Some((folder, file)) = arg.split_once('/') else {
                    continue;
                };
                let held = held
                    .iter()
                    .any(|dir| dir.ends_with(folder) && dir.join(file).is_file());
                named += usize::from(held);
            }
        }
        assert!(named > 1000, "{named} files named");
    }

    #[test]
    fn json_strings_decode_escapes() {
        let line = r#"{"name": "x", "args": ["a\"b", "c\\d", "é"], "stdin": "l1\nl2"}"#;
        assert_eq!(
            json_strings(line, "args"),
            Some(vec!["a\"b".into(), "c\\d".into(), "\u{e9}".into()])
        );
        assert_eq!(json_strings(line, "stdin"), Some(vec!["l1\nl2".into()]));
        assert_eq!(json_strings(line, "files"), None);
    }

    #[test]
    fn costs_the_input_sets_do_not_run() {
        let none: &[u8] = &[];
        assert!(runs(
            &line("kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt key:k HKDF"),
            none
        ));
        assert!(!runs(
            &line("kdf -keylen 32 -kdfopt iter:100000000 PBKDF2"),
            none
        ));
        assert!(!runs(
            &line("kdf -keylen 32 -kdfopt memcost:65536 ARGON2ID"),
            none
        ));
        assert!(!runs(&line("kdf -keylen 32 -kdfopt iter:9 ARGON2D"), none));
        assert!(!runs(
            &line("kdf -keylen 32 -kdfopt n:1048576 SCRYPT"),
            none
        ));
        assert!(!runs(&line("rand -hex 1000000"), none));
        assert!(!runs(&line("rand -hex 2T"), none));
        assert!(!runs(&line("rand -base64 max"), none));
        assert!(runs(&line("rand -hex 64K"), none));
        assert!(!runs(&line("rand -hex 65K"), none));
        assert!(!runs(&line("enc -d -pbkdf2 -iter 0x7fffffff -k x"), none));
        assert!(!runs(&line("dhparam 2048"), none));
        assert!(!runs(&line("req -newkey rsa:2048 -subj /CN=a"), none));
        assert!(!runs(&line("req -newkey=6708"), none));
        assert!(!runs(&line("enc -d -pbkdf2 -iter=0x7fffffff -k x"), none));
        assert!(!runs(
            &line("pkeyutl -derive -pkeyopt kdf-type:X942KDF-ASN1 -pkeyopt kdf-outlen:1073741821"),
            none
        ));
        assert!(runs(
            &line("pkeyutl -derive -pkeyopt kdf-type:X942KDF-ASN1 -pkeyopt kdf-outlen:32"),
            none
        ));
        assert!(!runs(
            &line(
                "pkeyutl -derive -pkeyopt kdf-type:X942KDF-ASN1 -pkeyopt kdf-outlen:1073741821=-"
            ),
            none
        ));
        assert!(runs(
            &line("pkeyutl -derive -pkeyopt kdf-type:X942KDF-ASN1 -pkeyopt kdf-outlen:32=-"),
            none
        ));
        assert!(!runs(&line("enc -d -pbkdf2 -iter +2000000000 -k x"), none));
        assert!(!runs(
            &line("kdf -keylen 32 -kdfopt hexiter:ffffff PBKDF2"),
            none
        ));
        assert!(!runs(&line("dhparam +2048"), none));
        assert!(!runs(&line("req -new -subj /CN=a"), none));
        assert!(runs(
            &line("req -new -key keys/ED25519.pem -subj /CN=a"),
            none
        ));
        assert!(!runs(&line("x509 -in /etc/passwd -subj /CN=a"), none));
        assert!(runs(&line("x509 -set_serial 123456789012"), none));
        assert!(runs(
            &line("enc -d -K 00112233445566778899 -iv 0011 -aes-128-cbc"),
            none
        ));
    }

    #[test]
    fn password_files_and_other_descriptors_do_not_run() {
        assert!(!runs(
            &line("pkey -passin pass:x"),
            b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
        ));
        assert!(!runs(&line("pkey -passin fd:3"), b""));
        assert!(runs(&line("pkey -passin fd:0"), b""));
        assert!(!runs(&line("cms -decrypt -pwri_password x"), b""));
        assert!(!runs(&line("genpkey -algorithm ED25519"), b""));
    }
}
