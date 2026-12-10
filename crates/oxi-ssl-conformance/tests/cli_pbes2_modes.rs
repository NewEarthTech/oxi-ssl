//! PBES2 under OFB, CFB, CTR, and AES's key wraps in every key command
//! that writes or reads it, with the `openssl` oracles: `pkcs8 -topk8 -v2`,
//! `pkey`, `genpkey`, `rsa`, and `genrsa` under each cipher option, and
//! `pkcs12` under `-keypbe` and `-certpbe` and its output cipher. The salt
//! and IV are random, so each side writes and the other reads, in both
//! directions, and the key read back must be the key written. The bytes
//! themselves are checked against files the oracles wrote
//! (`keys_encrypted.rs`, `keys_under_the_other_modes_write_back`).
//!
//! Each test counts the round trips it made and asserts the count.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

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
/// so overlapping runs never share one, removed when dropped. It holds an
/// Ed25519 key, whose PKCS#8 is 48 bytes, whole semiblocks for KW, a P-256
/// key with its self-signed certificate, and a 1024-bit RSA key, each from
/// the oracle.
struct Bench {
    dir: PathBuf,
}

impl Bench {
    fn new(test: &str, oracle: &Oracle) -> Self {
        let (major, minor, patch) = oracle.release;
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join("cli_pbes2_modes")
            .join(test)
            .join(format!("{major}.{minor}.{patch}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
        let oracle = Side::Oracle(oracle);
        oracle.stdout(
            &dir,
            &["genpkey", "-algorithm", "ED25519", "-out", "ed.pem"],
        );
        let ec = ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"];
        oracle.stdout(&dir, &[&["genpkey"][..], &ec, &["-out", "ec.pem"]].concat());
        oracle.stdout(
            &dir,
            &[
                "req",
                "-x509",
                "-new",
                "-key",
                "ec.pem",
                "-subj",
                "/CN=modes",
                "-days",
                "1",
                "-out",
                "ec.crt",
            ],
        );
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
        Self { dir }
    }

    /// `key`'s public key, as the oracle prints it.
    fn public(&self, oracle: &Oracle, key: &str) -> Vec<u8> {
        Side::Oracle(oracle).stdout(&self.dir, &["pkey", "-in", key, "-pubout"])
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Every name for one of the new PBES2 ciphers that `pkcs8 -v2` takes, as
/// the oracle writes it: AES in OFB and CFB, AES's CFB8 and CFB1, which it
/// writes as CFB, Camellia and ARIA in OFB, CFB, and CTR, and AES's key
/// wraps by each kind of name.
const V2_CIPHERS: &[&str] = &[
    "aes-128-ofb",
    "aes-192-ofb",
    "aes-256-ofb",
    "aes-128-cfb",
    "aes-192-cfb",
    "AES-256-CFB",
    "aes-128-cfb8",
    "aes-192-cfb1",
    "camellia-128-ofb",
    "camellia-192-cfb",
    "camellia-256-ctr",
    "camellia-128-ctr",
    "aria-128-ofb",
    "aria-192-ctr",
    "aria-256-cfb",
    "aria-256-ofb",
    "2.16.840.1.101.3.4.1.43",
    "id-aes128-wrap",
    "aes192-wrap",
    "AES-256-WRAP",
    "id-aes128-wrap-pad",
    "aes-192-wrap-pad",
    "2.16.840.1.101.3.4.1.48",
];

/// The cipher options of `pkey`, `genpkey`, `rsa`, and `genrsa`: a cipher
/// of each mode, the key wraps but KW only where the key is whole
/// semiblocks, which an RSA key's PKCS#8 need not be.
const OPTIONS: &[&str] = &[
    "-aes-192-ofb",
    "-aes-256-cfb8",
    "-camellia-128-ctr",
    "-aria-256-cfb",
    "-aes128-wrap-pad",
];

/// The key `pkey -pubout` reads from `file` under `pass:secret`, by
/// `reader`.
fn read_back(reader: Side<'_>, dir: &Path, file: &str) -> Vec<u8> {
    reader.stdout(
        dir,
        &["pkey", "-in", file, "-passin", "pass:secret", "-pubout"],
    )
}

#[test]
fn pkcs8_v2_writes_and_reads_every_new_cipher_both_ways() {
    for oracle in oracles() {
        let bench = Bench::new("pkcs8", &oracle);
        let dir = &bench.dir;
        let mut trips = 0;
        for (key, ciphers) in [("ed.pem", V2_CIPHERS), ("ec.pem", &V2_CIPHERS[..16])] {
            let expected = bench.public(&oracle, key);
            for (writer, reader) in both_ways(&oracle) {
                for cipher in ciphers {
                    writer.stdout(
                        dir,
                        &[
                            "pkcs8",
                            "-topk8",
                            "-in",
                            key,
                            "-v2",
                            cipher,
                            "-passout",
                            "pass:secret",
                            "-out",
                            "k.pem",
                        ],
                    );
                    assert_eq!(
                        read_back(reader, dir, "k.pem"),
                        expected,
                        "{} wrote, {} read, {key} {cipher}",
                        writer.name(),
                        reader.name()
                    );
                    trips += 1;
                }
            }
        }
        assert_eq!(trips, 2 * (V2_CIPHERS.len() + 16), "{}", oracle.version);
        eprintln!("{}: {trips} pkcs8 -v2 keys both ways", oracle.version);
    }
}

/// KW takes whole semiblocks only: neither side writes a P-256 key's 138
/// bytes of PKCS#8 under it, with PBKDF2 or with scrypt, and both say so
/// as `pkcs8` does.
#[test]
fn kw_refuses_a_key_that_is_not_whole_semiblocks() {
    for oracle in oracles() {
        let bench = Bench::new("kw-refused", &oracle);
        for side in [Side::Oxi, Side::Oracle(&oracle)] {
            for kdf in [&[][..], &["-scrypt"]] {
                let args = [
                    &[
                        "pkcs8",
                        "-topk8",
                        "-in",
                        "ec.pem",
                        "-v2",
                        "aes-128-wrap",
                        "-passout",
                        "pass:secret",
                    ][..],
                    kdf,
                ]
                .concat();
                let output = side.run(&bench.dir, &args);
                assert_eq!(output.status.code(), Some(1), "{} {kdf:?}", side.name());
                assert!(output.stdout.is_empty(), "{} {kdf:?}", side.name());
                assert!(
                    output.stderr.starts_with(b"Error encrypting key\n"),
                    "{} {kdf:?}: {}",
                    side.name(),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
}

/// When `pkcs8 -topk8` has read the key, it opens `-out` before it sets the
/// scheme up and encrypts, so a scheme it cannot set up and a key it cannot
/// encrypt leave the file empty, as the oracle leaves it; a failure before
/// then, a key that does not read or a passphrase that cannot be had,
/// leaves the file as it was. Each failure says what the oracle says.
#[test]
fn a_failed_topk8_leaves_out_as_the_oracle_leaves_it() {
    const FAILURES: [&[&str]; 8] = [
        &["-v2", "camellia-128-cfb8", "-passout", "pass:secret"],
        &["-v2", "aes-128-ctr", "-passout", "pass:secret"],
        &["-scrypt", "-scrypt_N", "3", "-passout", "pass:secret"],
        &["-v2", "aes-128-wrap", "-passout", "pass:secret"],
        &["-v2", "aes-128-wrap", "-scrypt", "-passout", "pass:secret"],
        &[
            "-v1",
            "PBE-SHA1-3DES",
            "-v2",
            "aes-128-cbc",
            "-passout",
            "pass:secret",
        ],
        &["-passout", "file:missing"],
        &["-in", "missing.pem", "-passout", "pass:secret"],
    ];
    for oracle in oracles() {
        let bench = Bench::new("topk8-out", &oracle);
        let dir = &bench.dir;
        let mut emptied = 0;
        for failure in FAILURES {
            let args = [
                &["pkcs8", "-topk8", "-in", "ec.pem", "-out", "k.pem"][..],
                failure,
            ]
            .concat();
            let run = |side: Side<'_>| {
                fs::write(dir.join("k.pem"), b"old\n").unwrap_or_else(|err| panic!("k.pem: {err}"));
                let output = side.run(dir, &args);
                let first = output
                    .stderr
                    .split(|&b| b == b'\n')
                    .next()
                    .unwrap_or_default()
                    .to_vec();
                let left = fs::read(dir.join("k.pem")).unwrap_or_else(|err| panic!("k.pem: {err}"));
                (
                    output.status.code(),
                    String::from_utf8_lossy(&first).into_owned(),
                    left,
                )
            };
            let theirs = run(Side::Oracle(&oracle));
            assert_eq!(run(Side::Oxi), theirs, "{} {failure:?}", oracle.version);
            assert_eq!(theirs.0, Some(1), "{} {failure:?}", oracle.version);
            if theirs.2.is_empty() {
                emptied += 1;
            }
        }
        assert_eq!(emptied, 6, "{}", oracle.version);
    }
}

/// `der`, an EncryptedPrivateKeyInfo under PBES2, with the bytes after its
/// encryptionScheme's identifier replaced by `raw`, whatever they hold.
fn with_scheme_bytes(der: &[u8], raw: &[u8]) -> Vec<u8> {
    use oxi_ssl::asn1::{ObjectIdentifier, Reader, Tag, Writer};

    let mut reader = Reader::new(der);
    let mut info = reader.read_sequence().expect("EncryptedPrivateKeyInfo");
    let mut algorithm = info.read_sequence().expect("AlgorithmIdentifier");
    let data = info.read_element().expect("encryptedData");
    let pbes2 = algorithm.read::<ObjectIdentifier>().expect("PBES2");
    let mut fields = algorithm.read_sequence().expect("PBES2-params");
    let kdf = fields.read_element().expect("keyDerivationFunc");
    let mut scheme = fields.read_sequence().expect("encryptionScheme");
    let mut contents = Writer::new();
    contents.write(&scheme.read::<ObjectIdentifier>().expect("cipher"));
    let mut contents = contents.into_vec();
    contents.extend_from_slice(raw);
    let mut writer = Writer::new();
    writer.sequence(|w| {
        w.sequence(|w| {
            w.write(&pbes2);
            w.sequence(|w| {
                w.element(kdf.tag(), kdf.contents());
                w.element(Tag::SEQUENCE, &contents);
            });
        });
        w.element(data.tag(), data.contents());
    });
    writer.into_vec()
}

/// A key wrap's parameters, replaced by each of 17 forms in a key the
/// oracle wrote under KW: `pkcs8` and `pkey` read the forms the oracle
/// reads, printing the same key, and refuse the forms it refuses, but two
/// that OpenSSL alone reads, high tag numbers with a leading zero group,
/// which no BER reader takes and nothing writes.
#[test]
fn a_key_wraps_parameters_read_as_the_oracle_reads_them() {
    const OPENSSL_ONLY: [&[u8]; 2] = [&[0x1f, 0x80, 0x00, 0x00], &[0x3f, 0x80, 0x80, 0x00, 0x00]];
    const FORMS: [&[u8]; 17] = [
        &[0x3f, 0x80, 0x00, 0x00],
        &[],
        &[0x05, 0x00],
        &[0x04, 0x08, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6],
        &[0x04, 0x00],
        &[0x30, 0x00],
        &[0x3f, 0x81, 0x00, 0x00],
        &[0x30, 0x80, 0x00, 0x00],
        &[0x05, 0x00, 0x05, 0x00],
        &[0xff],
        &[0x04, 0x05, 0x00],
        &[0x3f, 0x00, 0x00, 0x00],
        &[0x3f, 0x80, 0x01, 0x00],
        &[0x3f, 0x80, 0x00, 0x00, 0x05, 0x00],
        &[0x05, 0x00, 0x3f, 0x80, 0x00, 0x00],
        &[0x1f, 0x80, 0x00, 0x00],
        &[0x3f, 0x80, 0x80, 0x00, 0x00],
    ];
    for oracle in oracles() {
        let bench = Bench::new("wrap-parameters", &oracle);
        let dir = &bench.dir;
        Side::Oracle(&oracle).stdout(
            dir,
            &[
                "pkcs8",
                "-topk8",
                "-in",
                "ed.pem",
                "-v2",
                "aes-128-wrap",
                "-passout",
                "pass:secret",
                "-outform",
                "DER",
                "-out",
                "kw.der",
            ],
        );
        let der = fs::read(dir.join("kw.der")).unwrap_or_else(|err| panic!("kw.der: {err}"));
        let (mut read, mut refused) = (0, 0);
        for form in FORMS {
            fs::write(dir.join("v.der"), with_scheme_bytes(&der, form))
                .unwrap_or_else(|err| panic!("v.der: {err}"));
            for command in ["pkcs8", "pkey"] {
                let args = [
                    command,
                    "-inform",
                    "DER",
                    "-in",
                    "v.der",
                    "-passin",
                    "pass:secret",
                ];
                let theirs = Side::Oracle(&oracle).run(dir, &args);
                let ours = Side::Oxi.run(dir, &args);
                if OPENSSL_ONLY.contains(&form) {
                    assert!(
                        theirs.status.success(),
                        "{} {command} {form:02x?}",
                        oracle.version
                    );
                    assert!(!ours.status.success(), "oxi-ssl {command} {form:02x?}");
                    continue;
                }
                assert_eq!(
                    (ours.status.success(), &ours.stdout),
                    (theirs.status.success(), &theirs.stdout),
                    "{} {command} {form:02x?}: {}",
                    oracle.version,
                    String::from_utf8_lossy(&ours.stderr)
                );
                if theirs.status.success() {
                    read += 1;
                } else {
                    refused += 1;
                }
            }
        }
        assert_eq!((read, refused), (16, 14), "{}", oracle.version);
        eprintln!(
            "{}: {read} wrap parameter forms read and {refused} refused alike",
            oracle.version
        );
    }
}

#[test]
fn the_key_commands_write_and_read_the_new_ciphers_both_ways() {
    for oracle in oracles() {
        let bench = Bench::new("commands", &oracle);
        let dir = &bench.dir;
        let mut trips = 0;
        let ed = bench.public(&oracle, "ed.pem");
        let rsa = bench.public(&oracle, "rsa.pem");
        for (writer, reader) in both_ways(&oracle) {
            for option in OPTIONS.iter().chain(&["-aes-256-wrap"]) {
                let write = |args: &[&str]| {
                    let _ = fs::remove_file(dir.join("k.pem"));
                    writer.stdout(dir, args);
                };
                write(&[
                    "pkey",
                    "-in",
                    "ed.pem",
                    option,
                    "-passout",
                    "pass:secret",
                    "-out",
                    "k.pem",
                ]);
                assert_eq!(read_back(reader, dir, "k.pem"), ed, "pkey {option}");
                write(&[
                    "genpkey",
                    "-algorithm",
                    "ED25519",
                    option,
                    "-pass",
                    "pass:secret",
                    "-out",
                    "k.pem",
                ]);
                assert!(
                    !read_back(reader, dir, "k.pem").is_empty(),
                    "genpkey {option}"
                );
                trips += 2;
                if *option == "-aes-256-wrap" {
                    continue;
                }
                write(&[
                    "rsa",
                    "-in",
                    "rsa.pem",
                    option,
                    "-passout",
                    "pass:secret",
                    "-out",
                    "k.pem",
                ]);
                assert_eq!(read_back(reader, dir, "k.pem"), rsa, "rsa {option}");
                let read = reader.stdout(
                    dir,
                    &["rsa", "-in", "k.pem", "-passin", "pass:secret", "-pubout"],
                );
                assert_eq!(read, rsa, "rsa reads rsa {option}");
                write(&[
                    "genrsa",
                    option,
                    "-passout",
                    "pass:secret",
                    "-out",
                    "k.pem",
                    "1024",
                ]);
                assert!(
                    !read_back(reader, dir, "k.pem").is_empty(),
                    "genrsa {option}"
                );
                trips += 3;
            }
        }
        let expected = 2 * (2 * (OPTIONS.len() + 1) + 3 * OPTIONS.len());
        assert_eq!(trips, expected, "{}", oracle.version);
        eprintln!(
            "{}: {trips} keys of the key commands both ways",
            oracle.version
        );
    }
}

#[test]
fn pkcs12_writes_and_reads_the_new_ciphers_both_ways() {
    for oracle in oracles() {
        let bench = Bench::new("pkcs12", &oracle);
        let dir = &bench.dir;
        let mut trips = 0;
        let expected = bench.public(&oracle, "ec.pem");
        let certificate = Side::Oracle(&oracle).stdout(dir, &["x509", "-in", "ec.crt"]);
        for (writer, reader) in both_ways(&oracle) {
            for pbe in [
                "AES-128-OFB",
                "aes-256-cfb",
                "CAMELLIA-192-CTR",
                "aria-128-ofb",
                "id-aes256-wrap-pad",
            ] {
                writer.stdout(
                    dir,
                    &[
                        "pkcs12",
                        "-export",
                        "-in",
                        "ec.crt",
                        "-inkey",
                        "ec.pem",
                        "-keypbe",
                        pbe,
                        "-certpbe",
                        pbe,
                        "-passout",
                        "pass:secret",
                        "-out",
                        "k.p12",
                    ],
                );
                let info = reader.run(
                    dir,
                    &[
                        "pkcs12",
                        "-in",
                        "k.p12",
                        "-passin",
                        "pass:secret",
                        "-info",
                        "-noout",
                    ],
                );
                let info = String::from_utf8_lossy(&info.stderr);
                assert!(
                    info.contains("Shrouded Keybag: PBES2, PBKDF2, "),
                    "{pbe}: {info}"
                );
                reader.stdout(
                    dir,
                    &[
                        "pkcs12",
                        "-in",
                        "k.p12",
                        "-passin",
                        "pass:secret",
                        "-nodes",
                        "-nocerts",
                        "-out",
                        "key.pem",
                    ],
                );
                let read = reader.stdout(dir, &["pkey", "-in", "key.pem", "-pubout"]);
                assert_eq!(
                    read,
                    expected,
                    "{} wrote, {} read, {pbe}",
                    writer.name(),
                    reader.name()
                );
                let certs = reader.stdout(
                    dir,
                    &[
                        "pkcs12",
                        "-in",
                        "k.p12",
                        "-passin",
                        "pass:secret",
                        "-nokeys",
                        "-clcerts",
                    ],
                );
                let pem = String::from_utf8_lossy(&certs);
                let pem = &pem[pem.find("-----BEGIN").unwrap_or(0)..];
                assert_eq!(pem.as_bytes(), certificate, "{pbe}: certificates");
                trips += 1;
            }
            for option in OPTIONS {
                writer.stdout(
                    dir,
                    &[
                        "pkcs12",
                        "-export",
                        "-in",
                        "ec.crt",
                        "-inkey",
                        "ec.pem",
                        "-passout",
                        "pass:secret",
                        "-out",
                        "k.p12",
                    ],
                );
                writer.stdout(
                    dir,
                    &[
                        "pkcs12",
                        "-in",
                        "k.p12",
                        "-passin",
                        "pass:secret",
                        "-nocerts",
                        option,
                        "-passout",
                        "pass:secret",
                        "-out",
                        "k.pem",
                    ],
                );
                assert_eq!(read_back(reader, dir, "k.pem"), expected, "pkcs12 {option}");
                trips += 1;
            }
        }
        assert_eq!(trips, 2 * (5 + OPTIONS.len()), "{}", oracle.version);
        eprintln!(
            "{}: {trips} PKCS #12 files and keys both ways",
            oracle.version
        );
    }
}
