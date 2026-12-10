//! Round trips of `genrsa`, `rsa`, `ec`, `ecparam -genkey`, and `pkcs8
//! -topk8` with the `openssl` oracles: what they write with fresh
//! randomness (keys, salts, IVs) cannot match the oracle byte for byte, so
//! each side writes and the other reads, in both directions, under every
//! cipher of the traditional PEM encryption, every PBES2 cipher and PRF,
//! the `-v1` schemes, scrypt, and the iteration and salt options. The
//! recorded corpus in rust/app-cases/ checks the rest byte for byte.
//!
//! Each test counts the round trips it made and asserts the count.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

use oxi_ssl::asn1::{Reader, Tag};
use oxi_ssl::pkcs::PemCipher;
use oxi_ssl_conformance::{CommandDeadline, Oracle, oracles};

/// The `oxi-ssl` binary, built on first use, as cli_keys.rs builds it.
fn oxi_ssl() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .parent()
            .unwrap_or_else(|| panic!("{}: no target folder", env!("CARGO_TARGET_TMPDIR")));
        let exe = std::env::current_exe().unwrap_or_else(|err| panic!("current_exe: {err}"));
        let dir = exe
            .ancestors()
            .find(|dir| dir.parent() == Some(target))
            .unwrap_or_else(|| panic!("{} is not under {}", exe.display(), target.display()));
        let profile = match dir.file_name().and_then(OsStr::to_str) {
            Some("debug") | None => "test",
            Some(other) => other,
        };
        let status = Command::new(env!("CARGO"))
            .args(["build", "--quiet", "--profile", profile])
            .args(["-p", "oxi-ssl-cli", "--bin", "oxi-ssl"])
            .status_within(oxi_ssl_conformance::BUILD_DEADLINE)
            .unwrap_or_else(|err| panic!("cargo build: {err}"));
        assert!(status.success(), "cargo build -p oxi-ssl-cli failed");
        let binary = dir.join(format!("oxi-ssl{}", std::env::consts::EXE_SUFFIX));
        assert!(binary.is_file(), "{} was not built", binary.display());
        binary
    })
}

/// oxi-ssl or an oracle.
#[derive(Clone, Copy)]
enum Side<'a> {
    Oxi,
    Oracle(&'a Oracle),
}

impl Side<'_> {
    fn name(self) -> String {
        match self {
            Self::Oxi => "oxi-ssl".to_string(),
            Self::Oracle(oracle) => oracle.version.clone(),
        }
    }

    fn run(self, dir: &Path, args: &[&str]) -> Output {
        let program = match self {
            Self::Oxi => oxi_ssl().to_path_buf(),
            Self::Oracle(oracle) => oracle.path.clone(),
        };
        Command::new(&program)
            .args(args)
            .current_dir(dir)
            .env("OPENSSL_CONF", "/dev/null")
            .output_in_time()
            .unwrap_or_else(|err| panic!("{}: {err}", program.display()))
    }

    /// Runs the command and returns its stdout, panicking unless it
    /// succeeds.
    fn stdout(self, dir: &Path, args: &[&str]) -> Vec<u8> {
        let output = self.run(dir, args);
        assert!(
            output.status.success(),
            "{} {args:?}: {}",
            self.name(),
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }
}

/// Each side writing and the other reading: oxi-ssl first.
fn both_ways(oracle: &Oracle) -> [(Side<'_>, Side<'_>); 2] {
    [
        (Side::Oxi, Side::Oracle(oracle)),
        (Side::Oracle(oracle), Side::Oxi),
    ]
}

/// A folder for one test and one oracle, with the process id in its name
/// so overlapping runs never share one, removed when dropped.
struct Bench {
    dir: PathBuf,
}

impl Bench {
    fn new(test: &str, oracle: &Oracle) -> Self {
        let (major, minor, patch) = oracle.release;
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join("cli_keys2")
            .join(test)
            .join(format!("{major}.{minor}.{patch}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
        let oracle = Side::Oracle(oracle);
        oracle.stdout(
            &dir,
            &[
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:1024",
                "-out",
                "rsa.pem",
            ],
        );
        oracle.stdout(
            &dir,
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-384",
                "-out",
                "ec.pem",
            ],
        );
        Self { dir }
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The cipher options of the traditional PEM encryption that both sides
/// read back, by the name the oracle's own option takes.
fn pem_ciphers() -> Vec<String> {
    PemCipher::all()
        .filter(|cipher| cipher.is_readable())
        .map(|cipher| format!("-{}", cipher.name().to_lowercase()))
        .collect()
}

/// The PBES2 cipher options.
const PBES2_CIPHERS: &[&str] = &[
    "-aes128",
    "-aes-192-cbc",
    "-aes256",
    "-des3",
    "-camellia-128-cbc",
    "-camellia-192-cbc",
    "-camellia256",
    "-aria-128-cbc",
    "-aria192",
    "-aria-256-cbc",
    "-aes-128-ecb",
    "-camellia-192-ecb",
    "-aria-256-ecb",
    "-des-ede",
];

#[test]
fn rsa_and_ec_keys_pass_both_ways_under_every_cipher() {
    for oracle in oracles() {
        let bench = Bench::new("ciphers", &oracle);
        let dir = &bench.dir;
        let mut trips = 0;
        for (writer, reader) in both_ways(&oracle) {
            for (command, key, traditional) in [
                ("rsa", "rsa.pem", true),
                ("rsa", "rsa.pem", false),
                ("ec", "ec.pem", true),
            ] {
                let expected = Side::Oracle(&oracle).stdout(dir, &["pkey", "-in", key, "-pubout"]);
                let ciphers: Vec<String> = if traditional {
                    pem_ciphers()
                } else {
                    PBES2_CIPHERS.iter().map(ToString::to_string).collect()
                };
                for cipher in &ciphers {
                    let mut args = vec![
                        command,
                        "-in",
                        key,
                        cipher,
                        "-passout",
                        "pass:secret",
                        "-out",
                        "k.pem",
                    ];
                    if traditional && command == "rsa" {
                        args.push("-traditional");
                    }
                    writer.stdout(dir, &args);
                    let written = fs::read_to_string(dir.join("k.pem")).expect("k.pem");
                    let header = if traditional {
                        "Proc-Type: 4,ENCRYPTED"
                    } else {
                        "BEGIN ENCRYPTED PRIVATE KEY"
                    };
                    assert!(
                        written.contains(header),
                        "{} {cipher}: {written}",
                        writer.name()
                    );
                    let read = reader.stdout(
                        dir,
                        &[command, "-in", "k.pem", "-passin", "pass:secret", "-pubout"],
                    );
                    assert_eq!(
                        read,
                        expected,
                        "{} wrote, {} read, {cipher}",
                        writer.name(),
                        reader.name()
                    );
                    trips += 1;
                }
            }
        }
        let expected = 2 * (2 * pem_ciphers().len() + PBES2_CIPHERS.len());
        assert_eq!(trips, expected, "{}", oracle.version);
        eprintln!("{}: {trips} rsa and ec keys both ways", oracle.version);
    }
}

#[test]
fn ec_point_forms_and_public_keys_pass_both_ways() {
    for oracle in oracles() {
        let bench = Bench::new("ec", &oracle);
        let dir = &bench.dir;
        let mut trips = 0;
        for (writer, reader) in both_ways(&oracle) {
            for options in [
                &["-conv_form", "compressed"][..],
                &["-conv_form", "hybrid"],
                &["-no_public"],
                &["-no_public", "-aes128", "-passout", "pass:secret"],
                &["-outform", "DER"],
            ] {
                let mut args = vec!["ec", "-in", "ec.pem", "-out", "k.pem"];
                args.extend_from_slice(options);
                writer.stdout(dir, &args);
                let read = reader.stdout(
                    dir,
                    &[
                        "ec",
                        "-in",
                        "k.pem",
                        "-passin",
                        "pass:secret",
                        "-text",
                        "-noout",
                    ],
                );
                // What the reader prints for the source key in that point
                // form: the file holds the form, and its public key even when
                // the file leaves it out.
                let mut expected_args = vec!["ec", "-in", "ec.pem", "-text", "-noout"];
                if options[0] == "-conv_form" {
                    expected_args.extend_from_slice(&options[..2]);
                }
                let expected = reader.stdout(dir, &expected_args);
                assert_eq!(
                    read,
                    expected,
                    "{} wrote, {} read, {options:?}",
                    writer.name(),
                    reader.name()
                );
                trips += 1;
            }
        }
        assert_eq!(trips, 10, "{}", oracle.version);
        eprintln!("{}: {trips} ec forms both ways", oracle.version);
    }
}

#[test]
fn generated_keys_pass_both_ways() {
    for oracle in oracles() {
        let bench = Bench::new("generated", &oracle);
        let dir = &bench.dir;
        let mut trips = 0;
        for (writer, reader) in both_ways(&oracle) {
            let runs: [&[&str]; 8] = [
                &["genrsa", "-out", "k.pem", "1024"],
                &["genrsa", "-3", "-traditional", "-out", "k.pem", "768"],
                &[
                    "genrsa",
                    "-aes256",
                    "-passout",
                    "pass:secret",
                    "-out",
                    "k.pem",
                    "1024",
                ],
                &[
                    "genrsa",
                    "-traditional",
                    "-camellia-128-ofb",
                    "-passout",
                    "pass:secret",
                    "-out",
                    "k.pem",
                    "1024",
                ],
                &[
                    "ecparam", "-name", "P-256", "-genkey", "-noout", "-out", "k.pem",
                ],
                &[
                    "ecparam",
                    "-name",
                    "P-521",
                    "-genkey",
                    "-noout",
                    "-conv_form",
                    "compressed",
                    "-out",
                    "k.pem",
                ],
                &[
                    "ecparam",
                    "-name",
                    "prime256v1",
                    "-genkey",
                    "-outform",
                    "DER",
                    "-noout",
                    "-out",
                    "k.pem",
                ],
                &["ecparam", "-name", "secp384r1", "-genkey", "-out", "k.pem"],
            ];
            for args in runs {
                writer.stdout(dir, args);
                if args[0] == "genrsa" {
                    let text = reader.stdout(
                        dir,
                        &[
                            "rsa",
                            "-in",
                            "k.pem",
                            "-passin",
                            "pass:secret",
                            "-check",
                            "-text",
                            "-noout",
                        ],
                    );
                    let text = String::from_utf8(text).expect("text");
                    let (bits, exponent) = if args.contains(&"-3") {
                        ("768", "publicExponent: 3 (0x3)")
                    } else {
                        ("1024", "publicExponent: 65537 (0x10001)")
                    };
                    assert!(
                        text.starts_with(&format!("Private-Key: ({bits} bit, 2 primes)"))
                            && text.contains(exponent)
                            && text.ends_with("RSA key ok\n"),
                        "{} wrote {args:?}: {text}",
                        writer.name()
                    );
                } else {
                    reader.stdout(dir, &["ec", "-in", "k.pem", "-check", "-noout"]);
                }
                let pub_args = ["pkey", "-in", "k.pem", "-passin", "pass:secret", "-pubout"];
                assert_eq!(
                    reader.stdout(dir, &pub_args),
                    writer.stdout(dir, &pub_args),
                    "{} wrote, {} read, {args:?}",
                    writer.name(),
                    reader.name()
                );
                trips += 1;
            }
        }
        assert_eq!(trips, 16, "{}", oracle.version);
        eprintln!("{}: {trips} generated keys both ways", oracle.version);
    }
}

/// The shape of the DER `der`: every element's tag and length, and every
/// primitive's contents but an OCTET STRING's, so the structure, the
/// identifiers and the integers, without the bytes a fresh salt or IV
/// changes. It is read from the DER, not from `asn1parse`'s lines, which
/// print an OCTET STRING whose bytes happen to be printable as text, a
/// newline in a salt included, and so break a line where no element ends.
fn shape(der: &[u8]) -> Vec<String> {
    let mut lines = Vec::new();
    walk(der, 0, &mut lines);
    lines
}

fn walk(der: &[u8], depth: usize, lines: &mut Vec<String>) {
    let mut reader = Reader::new(der);
    while !reader.is_empty() {
        let Ok(element) = reader.read_element() else {
            lines.push(format!("{depth}: not DER"));
            return;
        };
        let (tag, contents) = (element.tag(), element.contents());
        if tag.is_constructed() {
            lines.push(format!("{depth}: {tag:?}, {} bytes", contents.len()));
            walk(contents, depth + 1, lines);
        } else if tag == Tag::OCTET_STRING {
            lines.push(format!("{depth}: OCTET STRING, {} bytes", contents.len()));
        } else {
            lines.push(format!("{depth}: {tag:?} {contents:02x?}"));
        }
    }
}

/// A salt or IV that holds a newline, or bytes asn1parse would print as
/// text, leaves the shape as it is.
#[test]
fn a_shape_does_not_see_the_octets_of_a_salt() {
    let salted = |salt: &[u8]| {
        let mut der = vec![0x30, u8::try_from(salt.len() + 5).expect("short")];
        der.extend_from_slice(&[0x04, u8::try_from(salt.len()).expect("short")]);
        der.extend_from_slice(salt);
        der.extend_from_slice(&[0x02, 0x01, 0x07]);
        der
    };
    let shape_of = |salt: &[u8]| shape(&salted(salt));
    assert_eq!(shape_of(b"ab\ncd\n\n"), shape_of(&[0x9c; 7]));
    assert_eq!(shape_of(b"printable"), shape_of(&[0; 9]));
    assert_ne!(shape_of(b"short"), shape_of(b"longer"));
    assert_eq!(shape_of(b"x").len(), 3);
}

#[test]
fn pkcs8_schemes_pass_both_ways() {
    for oracle in oracles() {
        let bench = Bench::new("pkcs8", &oracle);
        let dir = &bench.dir;
        let expected =
            Side::Oracle(&oracle).stdout(dir, &["pkcs8", "-topk8", "-in", "ec.pem", "-nocrypt"]);
        let mut runs: Vec<Vec<&str>> = vec![
            vec![],
            vec!["-v1", "PBE-SHA1-3DES"],
            vec!["-v1", "PBE-SHA1-2DES", "-saltlen", "12", "-iter", "100"],
            vec!["-v1", "pbeWithSHA1And3-KeyTripleDES-CBC", "-noiter"],
            vec!["-scrypt", "-scrypt_N", "1024"],
            vec![
                "-scrypt_N",
                "2048",
                "-scrypt_r",
                "4",
                "-scrypt_p",
                "2",
                "-v2",
                "camellia128",
            ],
            vec!["-iter", "1000", "-saltlen", "4"],
            vec!["-v1", "PBE-SHA1-3DES", "-v2prf", "hmacWithSHA1"],
        ];
        for prf in [
            "hmacWithMD5",
            "hmacWithSHA1",
            "hmacWithSHA224",
            "hmacWithSHA256",
            "hmacWithSHA384",
            "hmacWithSHA512",
            "hmacWithSHA512-224",
            "hmacWithSHA512-256",
        ] {
            runs.push(vec!["-v2prf", prf]);
        }
        for cipher in PBES2_CIPHERS {
            runs.push(vec!["-v2", &cipher[1..]]);
        }
        let mut trips = 0;
        for (writer, reader) in both_ways(&oracle) {
            for options in &runs {
                for outform in ["PEM", "DER"] {
                    let mut args = vec![
                        "pkcs8",
                        "-topk8",
                        "-in",
                        "ec.pem",
                        "-passout",
                        "pass:secret",
                        "-outform",
                        outform,
                        "-out",
                        "k.p8",
                    ];
                    args.extend_from_slice(options);
                    writer.stdout(dir, &args);
                    let read = reader.stdout(
                        dir,
                        &[
                            "pkcs8",
                            "-in",
                            "k.p8",
                            "-inform",
                            outform,
                            "-passin",
                            "pass:secret",
                        ],
                    );
                    assert_eq!(
                        read,
                        expected,
                        "{} wrote, {} read, {options:?} {outform}",
                        writer.name(),
                        reader.name()
                    );
                    // Both sides write the same scheme: the same structure,
                    // identifiers, counts, and lengths, all but the salt's
                    // and IV's bytes.
                    let mut shapes = Vec::new();
                    for side in [writer, reader] {
                        side.stdout(dir, &args);
                        Side::Oracle(&oracle).stdout(
                            dir,
                            &[
                                "asn1parse",
                                "-in",
                                "k.p8",
                                "-inform",
                                outform,
                                "-noout",
                                "-out",
                                "k.der",
                            ],
                        );
                        let der = fs::read(dir.join("k.der")).expect("k.der");
                        shapes.push(shape(&der));
                    }
                    assert_eq!(shapes[0], shapes[1], "{options:?} {outform}");
                    trips += 1;
                }
            }
        }
        assert_eq!(trips, 2 * 2 * runs.len(), "{}", oracle.version);
        eprintln!(
            "{}: {trips} encrypted PKCS#8 files both ways",
            oracle.version
        );
    }
}
