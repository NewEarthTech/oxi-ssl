//! RSA keys of more than two primes (RFC 8017, section 3.2) against the
//! `openssl` oracles.
//!
//! The multi-prime key files both oracles wrote (`scripts/key-fixtures.sh
//! multiprime`, and the three-prime key of `rsa`) read and write back byte
//! for byte, as PKCS#8, PKCS#1, and encrypted PKCS#8, RSA-PSS among them.
//! The oracles' `pkey -traditional` writes the triplets of a key's third and
//! later primes in reverse order (docs/research/rsa-multi-prime.md), so its
//! PKCS#1 files of four and five primes hold coefficients that invert the
//! wrong products: they read with that problem and still sign as the
//! oracles sign. With every oracle and every key file,
//! PKCS#1 v1.5 signatures are equal byte for byte, PSS signatures verify
//! both ways, and each side decrypts what the other encrypts under OAEP and
//! PKCS#1 v1.5. Keys made here pass both oracles' `rsa -check` and `pkey
//! -check`, and the oracles' verdicts on broken keys, of two primes and
//! more, are this crate's. An OCSP response `oxi-ssl ocsp` signs with a
//! three-prime responder key verifies in both oracles. Every test skips,
//! saying so on stderr, when no oracle is installed.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use oxi_ssl::bignum::{Uint, prime};
use oxi_ssl::hash::{Algorithm, Digest, Sha256};
use oxi_ssl::pkcs::{KeyAlgorithm, PrivateKey};
use oxi_ssl::pkey::rsa::{F4, KeyProblem, OaepParams, PssParams, RsaPrivateKey};
use oxi_ssl::rand::{self, Rng};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{BUILD_DEADLINE, Oracle, oracles};

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

/// The passphrase of the encrypted fixture (`scripts/key-fixtures.sh`).
const PASSPHRASE: &[u8] = b"oxi-ssl fixture passphrase";

/// SplitMix64, for reproducible keys and blinding. Not a secure generator.
struct TestRng(u64);

impl Rng for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        for chunk in dest.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_be_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

fn oracles_or_skip(test: &str) -> Vec<Oracle> {
    let found = oracles();
    if found.is_empty() {
        eprintln!("SKIP {test}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
    }
    found
}

/// A fresh path under the test target's scratch folder, holding `bytes`.
fn scratch(name: &str, bytes: &[u8]) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rsa-mp-{}-{id}-{name}", std::process::id()));
    std::fs::write(&path, bytes).expect("write scratch file");
    path
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 scratch path")
}

/// Runs the oracle and returns its exit status, stdout, and stderr.
fn run(oracle: &Oracle, args: &[&str]) -> (bool, Vec<u8>, String) {
    let out = oracle
        .command()
        .args(args)
        .output_in_time()
        .expect("oracle runs");
    (
        out.status.success(),
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The oracle's stdout, failing the test when it fails.
fn stdout(oracle: &Oracle, args: &[&str]) -> Vec<u8> {
    let (ok, out, err) = run(oracle, args);
    assert!(ok, "{} {args:?}: {err}", oracle.version);
    out
}

fn fixture(version: &str, relative: &str) -> PathBuf {
    vectors_dir()
        .join("oracle")
        .join(version)
        .join("keys")
        .join(relative)
}

fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// A multi-prime fixture: its PKCS#8 file, its PKCS#1 file from `pkey
/// -traditional` when it has one, and its number of primes.
struct Fixture {
    pkcs8: &'static str,
    pkcs1: Option<&'static str>,
    primes: usize,
}

impl Fixture {
    /// Every key file of the fixture.
    fn files(&self) -> impl Iterator<Item = &'static str> {
        [self.pkcs8].into_iter().chain(self.pkcs1)
    }
}

/// Every multi-prime fixture.
const FIXTURES: [Fixture; 6] = [
    Fixture {
        pkcs8: "RSA-2048/priv-3prime.pem",
        pkcs1: Some("RSA-2048/priv-3prime-pkcs1.pem"),
        primes: 3,
    },
    Fixture {
        pkcs8: "RSA-MULTIPRIME/priv-2048-3.pem",
        pkcs1: Some("RSA-MULTIPRIME/priv-2048-3-pkcs1.pem"),
        primes: 3,
    },
    Fixture {
        pkcs8: "RSA-MULTIPRIME/priv-3072-3.pem",
        pkcs1: Some("RSA-MULTIPRIME/priv-3072-3-pkcs1.pem"),
        primes: 3,
    },
    Fixture {
        pkcs8: "RSA-MULTIPRIME/priv-4096-4.pem",
        pkcs1: Some("RSA-MULTIPRIME/priv-4096-4-pkcs1.pem"),
        primes: 4,
    },
    Fixture {
        pkcs8: "RSA-MULTIPRIME/priv-8192-5.pem",
        pkcs1: Some("RSA-MULTIPRIME/priv-8192-5-pkcs1.pem"),
        primes: 5,
    },
    Fixture {
        pkcs8: "RSA-MULTIPRIME/priv-pss-2048-3.pem",
        pkcs1: None,
        primes: 3,
    },
];

fn rsa(key: &PrivateKey) -> &RsaPrivateKey {
    match key {
        PrivateKey::Rsa(key) | PrivateKey::RsaPss { key, .. } => key,
        _ => panic!("not an RSA key"),
    }
}

#[test]
fn oracle_key_files_read_and_write_back() {
    for version in VERSIONS {
        for fixture in &FIXTURES {
            let path = self::fixture(version, fixture.pkcs8);
            let bytes = read(&path);
            let key = PrivateKey::from_pem(&bytes)
                .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            assert!(
                key.to_pem().as_bytes() == bytes,
                "{} writes back",
                path.display()
            );
            let inner = rsa(&key);
            assert_eq!(inner.prime_count(), fixture.primes, "{}", path.display());
            assert_eq!(inner.problem(), None, "{}", path.display());
            let Some(pkcs1) = fixture.pkcs1 else {
                assert_eq!(key.algorithm(), KeyAlgorithm::RsaPss);
                continue;
            };
            let path = self::fixture(version, pkcs1);
            let bytes = read(&path);
            let traditional = PrivateKey::from_pkcs1_pem(&bytes)
                .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            let written = traditional.to_pkcs1_pem().expect("writes PKCS#1");
            assert!(
                written.as_bytes() == bytes,
                "{} writes back",
                path.display()
            );
            let mut others = inner.other_primes();
            if fixture.primes > 3 {
                others.reverse();
            }
            let reversed = rsa(&traditional);
            assert!(reversed.other_primes() == others, "{}", path.display());
            let problem = (fixture.primes > 3).then_some(KeyProblem::CoefficientNotInverse);
            assert_eq!(reversed.problem(), problem, "{}", path.display());
        }
        let encrypted = read(&fixture(version, "RSA-MULTIPRIME/priv-2048-3-aes256.pem"));
        let key = PrivateKey::from_encrypted_pem(&encrypted, PASSPHRASE).expect("decrypts");
        let plain =
            PrivateKey::from_pem(&read(&fixture(version, "RSA-MULTIPRIME/priv-2048-3.pem")))
                .expect("reads");
        assert_eq!(key.to_der(), plain.to_der(), "{version}");
        eprintln!(
            "{version}: {} multi-prime key files read and write back",
            2 * FIXTURES.len()
        );
    }
}

#[test]
fn signatures_match_the_oracles() {
    let message = b"multi-prime RSA";
    let digest = Sha256::digest(message);
    let mut rng = TestRng(1);
    for oracle in oracles_or_skip("signatures_match_the_oracles") {
        let digest_file = scratch("digest.bin", &digest);
        for version in VERSIONS {
            for (fixture, file) in FIXTURES
                .iter()
                .flat_map(|f| f.files().map(move |file| (f, file)))
            {
                let path = self::fixture(version, file);
                let bytes = read(&path);
                let file = PrivateKey::from_pem(&bytes)
                    .or_else(|_| PrivateKey::from_pkcs1_pem(&bytes))
                    .expect("reads");
                let key = rsa(&file);
                let label = format!("{} with {}", path.display(), oracle.version);
                let public = scratch("pub.pem", file.public_key().to_pem().as_bytes());
                let ours = key
                    .sign_pss(&PssParams::new(Algorithm::Sha256), &digest, &mut rng)
                    .expect("signs PSS");
                let sig = scratch("pss.sig", &ours);
                let pss = [
                    "-pkeyopt",
                    "rsa_padding_mode:pss",
                    "-pkeyopt",
                    "rsa_pss_saltlen:digest",
                ];
                let mut verify = vec!["pkeyutl", "-verify", "-pubin", "-inkey", path_str(&public)];
                verify.extend(["-in", path_str(&digest_file), "-sigfile", path_str(&sig)]);
                verify.extend(["-pkeyopt", "digest:sha256"]);
                verify.extend(pss);
                assert!(run(&oracle, &verify).0, "{label}: our PSS signature");
                let mut sign = vec!["pkeyutl", "-sign", "-inkey", path_str(&path)];
                sign.extend(["-in", path_str(&digest_file), "-pkeyopt", "digest:sha256"]);
                sign.extend(pss);
                let theirs = stdout(&oracle, &sign);
                key.public_key()
                    .verify_pss(&PssParams::new(Algorithm::Sha256), &digest, &theirs)
                    .unwrap_or_else(|err| panic!("{label}: the oracle's PSS signature: {err}"));
                if fixture.pkcs1.is_none() {
                    continue;
                }
                let ours = key
                    .sign_pkcs1v15(Algorithm::Sha256, &digest, &mut rng)
                    .expect("signs");
                let theirs = stdout(
                    &oracle,
                    &[
                        "dgst",
                        "-sha256",
                        "-sign",
                        path_str(&path),
                        path_str(&scratch("msg.txt", message)),
                    ],
                );
                assert!(ours == theirs, "{label}: PKCS#1 v1.5 signatures differ");
            }
        }
        eprintln!("{}: multi-prime signatures agree", oracle.version);
    }
}

#[test]
fn each_side_decrypts_what_the_other_encrypts() {
    let message = b"a secret for three primes";
    let mut rng = TestRng(2);
    let oaep = OaepParams::new(Algorithm::Sha256);
    let oaep_options = [
        "-pkeyopt",
        "rsa_padding_mode:oaep",
        "-pkeyopt",
        "rsa_oaep_md:sha256",
    ];
    for oracle in oracles_or_skip("each_side_decrypts_what_the_other_encrypts") {
        for name in [
            "RSA-MULTIPRIME/priv-2048-3.pem",
            "RSA-MULTIPRIME/priv-3072-3.pem",
            "RSA-MULTIPRIME/priv-4096-4.pem",
        ] {
            let path = fixture("4.1.1", name);
            let file = PrivateKey::from_pem(&read(&path)).expect("reads");
            let key = rsa(&file);
            let public = scratch("pub.pem", file.public_key().to_pem().as_bytes());
            let input = scratch("msg.bin", message);
            let label = format!("{name} with {}", oracle.version);
            for options in [
                &oaep_options[..],
                &["-pkeyopt", "rsa_padding_mode:pkcs1"][..],
            ] {
                let mut encrypt = vec![
                    "pkeyutl",
                    "-encrypt",
                    "-pubin",
                    "-inkey",
                    path_str(&public),
                    "-in",
                    path_str(&input),
                ];
                encrypt.extend(options);
                let ciphertext = stdout(&oracle, &encrypt);
                let plain = if options.len() > 2 {
                    key.decrypt_oaep(&oaep, &ciphertext, &mut rng)
                        .expect("decrypts OAEP")
                } else {
                    key.decrypt_pkcs1v15(&ciphertext, &mut rng)
                        .expect("decrypts PKCS#1 v1.5")
                };
                assert_eq!(plain.as_slice(), message, "{label} {options:?}");
                let ours = if options.len() > 2 {
                    key.public_key()
                        .encrypt_oaep(&oaep, message, &mut rng)
                        .expect("encrypts")
                } else {
                    key.public_key()
                        .encrypt_pkcs1v15(message, &mut rng)
                        .expect("encrypts")
                };
                let ciphertext = scratch("ct.bin", &ours);
                let mut decrypt = vec![
                    "pkeyutl",
                    "-decrypt",
                    "-inkey",
                    path_str(&path),
                    "-in",
                    path_str(&ciphertext),
                ];
                decrypt.extend(options);
                assert_eq!(stdout(&oracle, &decrypt), message, "{label} {options:?}");
            }
        }
        eprintln!(
            "{}: multi-prime decryption agrees both ways",
            oracle.version
        );
    }
}

#[test]
fn keys_made_here_pass_the_oracles_checks() {
    let oracles = oracles_or_skip("keys_made_here_pass_the_oracles_checks");
    if oracles.is_empty() {
        return;
    }
    let digest = Sha256::digest(b"made here");
    for (bits, primes, seed) in [(1024, 3, 3), (1025, 3, 4), (2048, 3, 5), (4096, 4, 6)] {
        let key = RsaPrivateKey::generate_multi_prime(bits, primes, &F4, &mut TestRng(seed))
            .expect("generates");
        assert_eq!((key.public_key().bits(), key.prime_count()), (bits, primes));
        let signature = key
            .sign_pkcs1v15(Algorithm::Sha256, &digest, &mut TestRng(9))
            .expect("signs");
        let file = scratch("made.pem", PrivateKey::Rsa(key).to_pem().as_bytes());
        let digest_file = scratch("digest.bin", &digest);
        for oracle in &oracles {
            let label = format!("{bits} bits of {primes} primes, {}", oracle.version);
            let (ok, out, err) = run(oracle, &["rsa", "-in", path_str(&file), "-check", "-noout"]);
            assert!(ok && out == b"RSA key ok\n", "{label}: {err}");
            let (ok, out, _) = run(
                oracle,
                &["pkey", "-in", path_str(&file), "-check", "-noout"],
            );
            assert!(ok && out == b"Key is valid\n", "{label}");
            let theirs = stdout(
                oracle,
                &[
                    "pkeyutl",
                    "-sign",
                    "-inkey",
                    path_str(&file),
                    "-in",
                    path_str(&digest_file),
                    "-pkeyopt",
                    "digest:sha256",
                ],
            );
            assert!(theirs == signature, "{label}: signatures differ");
        }
    }
}

/// A key's parts, changed one at a time and written back as PKCS#1.
struct Parts {
    n: Vec<u8>,
    e: Vec<u8>,
    d: Vec<u8>,
    quintuple: [Vec<u8>; 5],
    others: Vec<[Vec<u8>; 3]>,
}

impl Parts {
    fn of(key: &RsaPrivateKey) -> Self {
        Self {
            n: key.public_key().n(),
            e: key.public_key().e(),
            d: key.d().to_vec(),
            quintuple: [key.p(), key.q(), key.dp(), key.dq(), key.qinv()].map(|v| v.to_vec()),
            others: key
                .other_primes()
                .into_iter()
                .map(|triplet| triplet.map(|v| v.to_vec()))
                .collect(),
        }
    }

    fn read(&self) -> RsaPrivateKey {
        let quintuple = self.quintuple.each_ref().map(Vec::as_slice);
        let others: Vec<[&[u8]; 3]> = self
            .others
            .iter()
            .map(|triplet| triplet.each_ref().map(Vec::as_slice))
            .collect();
        RsaPrivateKey::read_components(&self.n, &self.e, &self.d, quintuple, &others)
            .expect("reads leniently")
    }
}

fn number(bytes: &[u8]) -> Uint {
    Uint::from_be_bytes(bytes)
}

fn bytes(value: &Uint) -> Vec<u8> {
    value
        .to_be_bytes(value.bits_vartime().div_ceil(8).max(1))
        .expect("fits")
}

fn plus(value: &[u8], k: u64) -> Vec<u8> {
    let mut sum = number(value)
        .resize(value.len().div_ceil(8) + 1)
        .expect("fits");
    sum.add_assign(&Uint::from_u64(k, 1));
    bytes(&sum)
}

fn inverse(value: &Uint, modulus: &Uint) -> Vec<u8> {
    Option::<Uint>::from(value.inv_mod(modulus)).map_or_else(|| vec![0], |inverse| bytes(&inverse))
}

fn minus_one(value: &[u8]) -> Uint {
    let mut out = number(value);
    out.sub_assign(&Uint::one(1));
    out
}

/// The three-prime key on primes `p`, `p`, and `q`, with every CRT value
/// derived as far as one exists, and `qInv = 0`, since `p` has no inverse
/// modulo itself.
fn repeated_prime(p: &[u8], q: &[u8]) -> Parts {
    let n = number(p).mul(&number(p)).mul(&number(q));
    let phi = minus_one(p).mul(&minus_one(p)).mul(&minus_one(q));
    let d = Option::<Uint>::from(number(&F4).inv_mod(&phi)).expect("e inverts");
    let modulo = |m: &[u8]| bytes(&d.rem(&minus_one(m)));
    Parts {
        n: bytes(&n),
        e: F4.to_vec(),
        d: bytes(&d),
        quintuple: [p.to_vec(), p.to_vec(), modulo(p), modulo(p), vec![0]],
        others: vec![[
            q.to_vec(),
            modulo(q),
            inverse(&number(p).mul(&number(p)), &number(q)),
        ]],
    }
}

/// A three-prime key of 1,024 bits whose third prime is the product of
/// primes of 170 and 171 bits, with `d` and every CRT value derived from
/// the primes as listed, as if that product were prime: only a primality
/// test finds it. `p` and `q` are drawn again until `n` has 1,024 bits,
/// since three primes of 1,023 are too many.
fn composite_third_prime() -> Parts {
    let e = number(&F4);
    let mut rng = TestRng(7);
    let mut draw =
        |bits| prime::generate_rsa_prime(bits, &e, None, &mut rng).expect("draws a prime");
    let r = draw(170).mul(&draw(171));
    let (p, q, n) = loop {
        let (p, q) = (draw(342), draw(341));
        let n = p.mul(&q).mul(&r);
        if n.bits_vartime() == 1024 {
            break (p, q, n);
        }
    };
    let [p, q, r] = [p, q, r].map(|value| bytes(&value));
    let phi = minus_one(&p).mul(&minus_one(&q)).mul(&minus_one(&r));
    let d = Option::<Uint>::from(e.inv_mod(&phi)).expect("e inverts");
    let key = RsaPrivateKey::from_components(&bytes(&n), &F4, &bytes(&d), &[&p, &q, &r], None)
        .expect("from_components leaves primality to check");
    Parts::of(&key)
}

#[test]
fn checks_judge_broken_keys_as_the_oracles_do() {
    let oracles = oracles_or_skip("checks_judge_broken_keys_as_the_oracles_do");
    if oracles.is_empty() {
        return;
    }
    let three = PrivateKey::from_pem(&read(&fixture("4.1.1", "RSA-MULTIPRIME/priv-2048-3.pem")))
        .expect("reads");
    let two = PrivateKey::from_pem(&read(&fixture("4.1.1", "RSA-2048/priv.pem"))).expect("reads");
    let (three, two) = (Parts::of(rsa(&three)), Parts::of(rsa(&two)));
    let changed = |base: &Parts, change: &dyn Fn(&mut Parts)| {
        let mut parts = Parts {
            n: base.n.clone(),
            e: base.e.clone(),
            d: base.d.clone(),
            quintuple: base.quintuple.clone(),
            others: base.others.clone(),
        };
        change(&mut parts);
        parts
    };
    // 61 * 53 * 59, too short a key for three primes; d = 17^-1 modulo
    // 60 * 52 * 58 = 74,513.
    let tiny = Parts {
        n: vec![0x02, 0xe9, 0x1b],
        e: vec![17],
        d: vec![0x01, 0x23, 0x11],
        quintuple: [vec![61], vec![53], vec![53], vec![49], vec![38]],
        others: vec![[vec![59], vec![41], vec![54]]],
    };
    let cases: Vec<(&str, Parts, Option<KeyProblem>)> = vec![
        ("three primes", changed(&three, &|_| {}), None),
        (
            "t_3 + 1",
            changed(&three, &|p| p.others[0][2] = plus(&p.others[0][2], 1)),
            Some(KeyProblem::CoefficientNotInverse),
        ),
        (
            "d_3 + 2",
            changed(&three, &|p| p.others[0][1] = plus(&p.others[0][1], 2)),
            Some(KeyProblem::ExponentNotD),
        ),
        (
            "r_3 + 2",
            changed(&three, &|p| p.others[0][0] = plus(&p.others[0][0], 2)),
            Some(KeyProblem::NNotProduct),
        ),
        (
            "qInv + 1",
            changed(&three, &|p| p.quintuple[4] = plus(&p.quintuple[4], 1)),
            Some(KeyProblem::QinvNotInverse),
        ),
        (
            "d + 2",
            changed(&three, &|p| p.d = plus(&p.d, 2)),
            Some(KeyProblem::DeNotOne),
        ),
        // d_3 follows d, so only d e = 1 modulo r_3 - 1 fails.
        (
            "d + lcm(p - 1, q - 1)",
            changed(&three, &|p| {
                let lcm = minus_one(&p.quintuple[0]).lcm(&minus_one(&p.quintuple[1]));
                let mut d = number(&p.d);
                d.add_assign(&lcm);
                p.others[0][1] = bytes(&d.rem(&minus_one(&p.others[0][0])));
                p.d = bytes(&d);
            }),
            Some(KeyProblem::DeNotOne),
        ),
        ("r_3 composite", composite_third_prime(), None),
        (
            "p, p, q",
            repeated_prime(&three.quintuple[0], &three.quintuple[1]),
            Some(KeyProblem::QinvNotInverse),
        ),
        (
            "three primes of 18 bits",
            tiny,
            Some(KeyProblem::InvalidMultiPrime),
        ),
        (
            "two primes, d + 2",
            changed(&two, &|p| p.d = plus(&p.d, 2)),
            Some(KeyProblem::DeNotOne),
        ),
        (
            "two primes, qInv + 1",
            changed(&two, &|p| p.quintuple[4] = plus(&p.quintuple[4], 1)),
            Some(KeyProblem::QinvNotInverse),
        ),
    ];
    for (what, parts, problem) in cases {
        let key = parts.read();
        assert_eq!(key.problem(), problem, "{what}");
        let valid = key.check(&mut TestRng(3)).is_ok();
        let file = scratch(
            "broken.pem",
            PrivateKey::Rsa(key)
                .to_pkcs1_pem()
                .expect("writes")
                .as_bytes(),
        );
        for oracle in &oracles {
            let (ok, out, err) = run(oracle, &["rsa", "-in", path_str(&file), "-check", "-noout"]);
            assert!(ok, "{what}, {}: {err}", oracle.version);
            let theirs = out == b"RSA key ok\n";
            assert!(
                theirs || err.starts_with("RSA key not ok\n"),
                "{what}, {}: {err}",
                oracle.version
            );
            assert_eq!(valid, theirs, "{what}, {}", oracle.version);
        }
    }
}

/// The `oxi-ssl` binary, built on first use as cli_ocsp.rs builds it.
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
            .status_within(BUILD_DEADLINE)
            .unwrap_or_else(|err| panic!("cargo build: {err}"));
        assert!(status.success(), "cargo build -p oxi-ssl-cli failed");
        let binary = dir.join(format!("oxi-ssl{}", std::env::consts::EXE_SUFFIX));
        assert!(binary.is_file(), "{} was not built", binary.display());
        binary
    })
}

#[test]
fn ocsp_responses_signed_with_three_primes_verify_in_the_oracles() {
    let oracles = oracles_or_skip("ocsp_responses_signed_with_three_primes_verify_in_the_oracles");
    let Some(first) = oracles.first() else {
        return;
    };
    let ocsp = vectors_dir().join("oracle/4.1.1/ocsp");
    let file = |relative: &str| {
        ocsp.join(relative)
            .to_str()
            .expect("utf-8 path")
            .to_string()
    };
    let key = fixture("4.1.1", "RSA-MULTIPRIME/priv-2048-3.pem");
    let extensions = scratch(
        "ocsp.cnf",
        b"[ocsp]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=OCSPSigning\n",
    );
    let responder = scratch("resp-3p.pem", b"");
    let ca = file("certs/ca.pem");
    let ca_key = file("keys/ca.pem");
    stdout(
        first,
        &[
            "x509",
            "-new",
            "-force_pubkey",
            path_str(&key),
            "-set_subject",
            "/CN=resp-3P",
            "-set_serial",
            "300",
            "-not_before",
            "20260101000000Z",
            "-not_after",
            "20360101000000Z",
            "-CA",
            &ca,
            "-CAkey",
            &ca_key,
            "-extfile",
            path_str(&extensions),
            "-extensions",
            "ocsp",
            "-out",
            path_str(&responder),
        ],
    );
    let response = scratch("response.der", b"");
    let index = file("inputs/index.txt");
    let signed = Command::new(oxi_ssl())
        .args([
            "ocsp",
            "-index",
            &index,
            "-CA",
            &ca,
            "-rsigner",
            path_str(&responder),
            "-rkey",
        ])
        .args([
            path_str(&key),
            "-issuer",
            &ca,
            "-serial",
            "16",
            "-no_nonce",
            "-respout",
            path_str(&response),
        ])
        .env("OPENSSL_CONF", "/dev/null")
        .output_in_time()
        .expect("oxi-ssl runs");
    assert!(
        signed.status.success(),
        "{}",
        String::from_utf8_lossy(&signed.stderr)
    );
    for oracle in &oracles {
        let (ok, out, err) = run(
            oracle,
            &[
                "ocsp",
                "-respin",
                path_str(&response),
                "-CAfile",
                &ca,
                "-issuer",
                &ca,
                "-serial",
                "16",
                "-no_nonce",
            ],
        );
        assert!(ok, "{}: {err}", oracle.version);
        assert!(
            err.contains("Response verify OK"),
            "{}: {err}",
            oracle.version
        );
        assert!(
            String::from_utf8_lossy(&out).contains(": good"),
            "{}",
            oracle.version
        );
    }
}
