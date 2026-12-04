//! Differential tests for RSA against the `openssl` oracles: keys the oracle
//! generates rebuilt from their primes, keys this crate generates checked by
//! `openssl rsa -check` and `openssl prime`, PKCS#1 v1.5 signatures compared
//! byte for byte, PSS signatures verified both ways under every salt-length
//! setting, and malformed signatures, public keys, and private keys accepted
//! and rejected alike. Every test skips, saying so on stderr, when no oracle
//! is installed.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};

use oxi_ssl::hash::{Algorithm, Hasher};
use oxi_ssl::pkey::rsa::{Error, F4, PssParams, RsaPrivateKey, RsaPublicKey, SaltLength};
use oxi_ssl::rand::{self, Rng};
use oxi_ssl_conformance::{Oracle, oracles};

/// rsaEncryption, 1.2.840.113549.1.1.1.
const RSA_ENCRYPTION: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// Every fixed-length hash in oxi-ssl-hash, all of which OpenSSL signs with.
const HASHES: [Algorithm; 11] = [
    Algorithm::Sha1,
    Algorithm::Sha224,
    Algorithm::Sha256,
    Algorithm::Sha384,
    Algorithm::Sha512,
    Algorithm::Sha512_224,
    Algorithm::Sha512_256,
    Algorithm::Sha3_224,
    Algorithm::Sha3_256,
    Algorithm::Sha3_384,
    Algorithm::Sha3_512,
];

/// Every `rsa_pss_saltlen` setting OpenSSL accepts, as it spells them.
const SALT_SETTINGS: [&str; 11] = [
    "digest",
    "max",
    "auto",
    "auto-digestmax",
    "-1",
    "-2",
    "-3",
    "-4",
    "0",
    "20",
    "32",
];

fn oracles_or_skip(test: &str) -> Vec<Oracle> {
    let found = oracles();
    if found.is_empty() {
        eprintln!("SKIP {test}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
    }
    found
}

/// Runs the oracle and returns its stdout, or its stderr on a non-zero exit.
fn output(oracle: &Oracle, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = oracle
        .command()
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("oracle runs");
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

/// Runs the oracle and returns its stdout, failing the test on a non-zero
/// exit.
fn run(oracle: &Oracle, args: &[&str]) -> Vec<u8> {
    output(oracle, args).unwrap_or_else(|err| panic!("{} {args:?}: {err}", oracle.version))
}

/// A fresh path under the test target's scratch folder.
fn scratch(name: &str, bytes: &[u8]) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rsa-{}-{id}-{name}", std::process::id()));
    std::fs::write(&path, bytes).expect("write scratch file");
    path
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 scratch path")
}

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

fn digest(algorithm: Algorithm, message: &[u8]) -> Vec<u8> {
    let mut hasher = Hasher::new(algorithm);
    hasher.update(message);
    let mut out = vec![0u8; algorithm.output_len()];
    let finished = if algorithm.is_xof() {
        hasher.finalize_xof_into(&mut out)
    } else {
        hasher.finalize_into(&mut out)
    };
    finished.unwrap_or_else(|err| panic!("{}: {err}", algorithm.name()));
    out
}

fn hex(bytes: &[u8]) -> String {
    oxi_ssl_conformance::to_hex(bytes)
}

// Test-only DER.

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let len = contents.len();
    let mut out = vec![tag];
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
    out.extend_from_slice(contents);
    out
}

/// An unsigned big-endian value as a DER INTEGER.
fn der_int(value: &[u8]) -> Vec<u8> {
    let start = value.iter().position(|&b| b != 0).unwrap_or(value.len());
    let mut contents = value[start..].to_vec();
    if contents.first().is_none_or(|&b| b & 0x80 != 0) {
        contents.insert(0, 0);
    }
    tlv(0x02, &contents)
}

fn read_tlv(input: &[u8]) -> (u8, &[u8], &[u8]) {
    let (&tag, rest) = input.split_first().expect("tag");
    let (&first, rest) = rest.split_first().expect("length");
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let (bytes, rest) = rest.split_at(usize::from(first & 0x7f));
        (
            bytes.iter().fold(0, |acc, &b| (acc << 8) | usize::from(b)),
            rest,
        )
    };
    let (contents, rest) = rest.split_at(len);
    (tag, contents, rest)
}

/// SubjectPublicKeyInfo for `(n, e)`.
fn spki(n: &[u8], e: &[u8]) -> Vec<u8> {
    let algorithm = tlv(
        0x30,
        &[tlv(0x06, &RSA_ENCRYPTION), vec![0x05, 0x00]].concat(),
    );
    let key = tlv(0x30, &[der_int(n), der_int(e)].concat());
    let bits = tlv(0x03, &[&[0u8][..], &key].concat());
    tlv(0x30, &[algorithm, bits].concat())
}

/// The parts of a two-prime key: n, e, d, p, q, dP, dQ, qInv.
type Parts = [Vec<u8>; 8];

/// PKCS#1 RSAPrivateKey (version 0) for `parts`.
fn rsa_private_key(parts: &Parts) -> Vec<u8> {
    let fields: Vec<u8> = parts.iter().flat_map(|part| der_int(part)).collect();
    tlv(0x30, &[der_int(&[0]), fields].concat())
}

/// The parts of the DER private key `openssl genpkey -outform DER` writes:
/// PKCS#8 from OpenSSL 4, and a bare PKCS#1 RSAPrivateKey from OpenSSL 3.5.
fn parse_private_key(der: &[u8]) -> Parts {
    let (_, outer, _) = read_tlv(der);
    let (_, _version, rest) = read_tlv(outer);
    let mut fields = match read_tlv(rest) {
        (0x30, _algorithm, rest) => {
            let (_, octets, _) = read_tlv(rest);
            let (_, key, _) = read_tlv(octets);
            let (_, _version, fields) = read_tlv(key);
            fields
        }
        _ => rest,
    };
    std::array::from_fn(|_| {
        let (_, value, rest) = read_tlv(fields);
        fields = rest;
        value.to_vec()
    })
}

fn parts_of(key: &RsaPrivateKey) -> Parts {
    let public = key.public_key();
    [
        public.n(),
        public.e(),
        key.d().to_vec(),
        key.p().to_vec(),
        key.q().to_vec(),
        key.dp().to_vec(),
        key.dq().to_vec(),
        key.qinv().to_vec(),
    ]
}

fn from_parts(parts: &Parts) -> Result<RsaPrivateKey, Error> {
    let [n, e, d, p, q, dp, dq, qinv] = parts;
    RsaPrivateKey::from_components(n, e, d, &[p, q], Some([dp, dq, qinv]))
}

/// The value without leading zero bytes.
fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

/// A key from the oracle's generator, as PKCS#8 DER, or its error text.
fn oracle_generate(oracle: &Oracle, bits: usize, e: &[u8]) -> Result<Vec<u8>, String> {
    let bits = format!("rsa_keygen_bits:{bits}");
    let e = format!("rsa_keygen_pubexp:0x{}", hex(e));
    output(
        oracle,
        &[
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            &bits,
            "-pkeyopt",
            &e,
            "-outform",
            "DER",
        ],
    )
}

/// `pkeyutl` options for a signature over `hash`, with PSS when `pss` names
/// a salt-length setting and an MGF1 hash.
fn sign_options(hash: Algorithm, pss: Option<(&str, Algorithm)>) -> Vec<String> {
    let mut options = vec!["-pkeyopt".to_string(), format!("digest:{}", hash.name())];
    if let Some((salt, mgf1)) = pss {
        for option in [
            "rsa_padding_mode:pss".to_string(),
            format!("rsa_pss_saltlen:{salt}"),
            format!("rsa_mgf1_md:{}", mgf1.name()),
        ] {
            options.extend(["-pkeyopt".to_string(), option]);
        }
    }
    options
}

/// The oracle's signature over `digest` with a DER private key, or its error.
fn oracle_sign(
    oracle: &Oracle,
    key: &Path,
    digest: &[u8],
    options: &[String],
) -> Result<Vec<u8>, String> {
    let input = scratch("digest", digest);
    let mut args = vec![
        "pkeyutl",
        "-sign",
        "-inkey",
        path_str(key),
        "-keyform",
        "DER",
        "-in",
        path_str(&input),
    ];
    args.extend(options.iter().map(String::as_str));
    output(oracle, &args)
}

/// Whether the oracle accepts `signature` over `digest` under the public key
/// `spki`.
fn oracle_verifies(
    oracle: &Oracle,
    spki: &[u8],
    digest: &[u8],
    signature: &[u8],
    options: &[String],
) -> bool {
    let key = scratch("spki.der", spki);
    let input = scratch("digest", digest);
    let sig = scratch("sig", signature);
    let mut args = vec![
        "pkeyutl",
        "-verify",
        "-pubin",
        "-inkey",
        path_str(&key),
        "-keyform",
        "DER",
        "-in",
        path_str(&input),
        "-sigfile",
        path_str(&sig),
    ];
    args.extend(options.iter().map(String::as_str));
    output(oracle, &args).is_ok()
}

fn oracle_spki(key: &RsaPublicKey) -> Vec<u8> {
    spki(&key.n(), &key.e())
}

#[test]
fn oracle_keys_rebuild_from_their_primes() {
    // (requested bits, e): the FIPS 186-5 path (lambda, an odd size rounded
    // down) and the legacy path (phi) on both sides of 2048 bits and 65537.
    let cases: [(usize, &[u8]); 7] = [
        (1024, &F4),
        (2047, &F4),
        (2048, &F4),
        (2048, &[3]),
        (2049, &F4),
        (2049, &[3]),
        (3072, &[0x01, 0x00, 0x00, 0x00, 0x01]),
    ];
    let mut rng = TestRng(10);
    for oracle in oracles_or_skip("oracle_keys_rebuild_from_their_primes") {
        for (bits, e) in cases {
            let parts = parse_private_key(&run_generate(&oracle, bits, e));
            let [n, e, _, p, q, ..] = &parts;
            let key = RsaPrivateKey::from_primes(p, q, e)
                .unwrap_or_else(|err| panic!("{} {bits}: from_primes: {err}", oracle.version));
            let derived = parts_of(&key);
            for (name, (want, got)) in ["n", "e", "d", "p", "q", "dP", "dQ", "qInv"]
                .iter()
                .zip(parts.iter().zip(&derived))
            {
                assert_eq!(
                    trim(got),
                    trim(want),
                    "{} {bits}-bit key: {name}",
                    oracle.version
                );
            }
            let rebuilt = from_parts(&parts);
            assert!(rebuilt.is_ok(), "{} {bits}: {rebuilt:?}", oracle.version);
            assert_eq!(key.check(&mut rng), Ok(()));
            let ours = RsaPrivateKey::generate(bits, e, &mut rng).expect("generate");
            assert_eq!(
                ours.public_key().bits(),
                RsaPublicKey::new(n, e).expect("oracle key").bits(),
                "{} {bits}-bit request: modulus size",
                oracle.version
            );
        }
    }
}

fn run_generate(oracle: &Oracle, bits: usize, e: &[u8]) -> Vec<u8> {
    oracle_generate(oracle, bits, e)
        .unwrap_or_else(|err| panic!("{} genpkey {bits}: {err}", oracle.version))
}

#[test]
fn generated_keys_pass_the_oracle_checks() {
    let cases: [(usize, &[u8]); 5] = [
        (512, &F4),
        (1024, &[3]),
        (2048, &F4),
        (2049, &[3]),
        (3072, &F4),
    ];
    let mut rng = TestRng(11);
    let keys: Vec<RsaPrivateKey> = cases
        .iter()
        .map(|&(bits, e)| RsaPrivateKey::generate(bits, e, &mut rng).expect("generate"))
        .collect();
    for oracle in oracles_or_skip("generated_keys_pass_the_oracle_checks") {
        for key in &keys {
            let der = scratch("ours.der", &rsa_private_key(&parts_of(key)));
            let check = run(
                &oracle,
                &[
                    "rsa",
                    "-check",
                    "-noout",
                    "-inform",
                    "DER",
                    "-in",
                    path_str(&der),
                ],
            );
            let check = String::from_utf8_lossy(&check);
            assert!(check.contains("RSA key ok"), "{}: {check}", oracle.version);
            let digest = digest(Algorithm::Sha256, b"our key");
            let theirs = oracle_sign(
                &oracle,
                &der,
                &digest,
                &sign_options(Algorithm::Sha256, None),
            );
            let ours = key.sign_pkcs1v15(Algorithm::Sha256, &digest, &mut rng);
            assert_eq!(
                ours.ok(),
                theirs.ok(),
                "{}: PKCS#1 v1.5 with our key",
                oracle.version
            );
            for prime in [key.p(), key.q()] {
                let text = run(&oracle, &["prime", "-hex", &hex(trim(&prime))]);
                assert!(
                    String::from_utf8_lossy(&text)
                        .trim_end()
                        .ends_with(") is prime"),
                    "{}: {}",
                    oracle.version,
                    String::from_utf8_lossy(&text)
                );
            }
        }
    }
}

#[test]
fn generation_refusals_match_the_oracle() {
    let cases: [(usize, &[u8], Error); 4] = [
        (511, &F4, Error::KeySizeTooSmall),
        (1024, &[1], Error::ExponentOutOfRange),
        (1024, &[2], Error::ExponentOutOfRange),
        (1024, &[0x01, 0x00, 0x00], Error::ExponentOutOfRange),
    ];
    let mut rng = TestRng(12);
    for oracle in oracles_or_skip("generation_refusals_match_the_oracle") {
        for (bits, e, error) in cases {
            assert!(
                oracle_generate(&oracle, bits, e).is_err(),
                "{} generated a {bits}-bit key with e = {}",
                oracle.version,
                hex(e)
            );
            assert_eq!(
                RsaPrivateKey::generate(bits, e, &mut rng).err(),
                Some(error)
            );
        }
        for (bits, e) in [
            (512, &[5][..]),
            (513, &F4),
            (1024, &[0x01, 0, 0, 0, 0, 0, 0, 0, 0x01]),
        ] {
            assert!(oracle_generate(&oracle, bits, e).is_ok());
            assert!(RsaPrivateKey::generate(bits, e, &mut rng).is_ok());
        }
    }
}

#[test]
fn pkcs1v15_signatures_match_byte_for_byte() {
    let mut rng = TestRng(13);
    for oracle in oracles_or_skip("pkcs1v15_signatures_match_byte_for_byte") {
        let der = run_generate(&oracle, 2048, &F4);
        let parts = parse_private_key(&der);
        let key = from_parts(&parts).expect("oracle key");
        let path = scratch("oracle.der", &der);
        for hash in HASHES {
            let digest = digest(hash, b"pkcs1 v1.5 parity");
            let options = sign_options(hash, None);
            let theirs = oracle_sign(&oracle, &path, &digest, &options)
                .unwrap_or_else(|err| panic!("{} {}: {err}", oracle.version, hash.name()));
            let ours = key.sign_pkcs1v15(hash, &digest, &mut rng).expect("sign");
            assert_eq!(
                hex(&ours),
                hex(&theirs),
                "{} {}",
                oracle.version,
                hash.name()
            );
            assert_eq!(
                key.public_key().verify_pkcs1v15(hash, &digest, &theirs),
                Ok(())
            );
        }
        for hash in [Algorithm::Shake128, Algorithm::Shake256] {
            let digest = vec![0x61; hash.output_len()];
            let options = sign_options(hash, None);
            assert!(oracle_sign(&oracle, &path, &digest, &options).is_err());
            assert_eq!(
                key.sign_pkcs1v15(hash, &digest, &mut rng),
                Err(Error::UnsupportedDigest(hash))
            );
        }
    }
}

/// Signs with salt lengths 0, hLen, and the maximum on both sides, then
/// verifies every signature under every setting on both sides.
fn pss_parity(oracle: &Oracle, der: &[u8], hash: Algorithm, mgf1: Algorithm, rng: &mut TestRng) {
    let key = from_parts(&parse_private_key(der)).expect("oracle key");
    let public = key.public_key();
    let spki = oracle_spki(public);
    let path = scratch("oracle.der", der);
    let digest = digest(hash, b"pss parity");
    let h_len = hash.output_len();
    let max = (public.bits() - 1).div_ceil(8) - h_len - 2;
    let label = format!(
        "{} {}-bit {}/{}",
        oracle.version,
        public.bits(),
        hash.name(),
        mgf1.name()
    );
    for salt in [0, h_len, max].into_iter().filter(|&salt| salt <= max) {
        let setting = salt.to_string();
        let params = PssParams::new(hash)
            .with_mgf1_digest(mgf1)
            .with_salt_length(SaltLength::Exact(salt));
        let ours = key.sign_pss(&params, &digest, rng).expect("sign");
        let theirs = oracle_sign(
            oracle,
            &path,
            &digest,
            &sign_options(hash, Some((&setting, mgf1))),
        )
        .unwrap_or_else(|err| panic!("{label} salt {salt}: {err}"));
        for verify in SALT_SETTINGS.iter().copied().chain([setting.as_str()]) {
            let options = sign_options(hash, Some((verify, mgf1)));
            let params = params.with_salt_length(SaltLength::from_name(verify).expect("setting"));
            for (who, signature) in [("ours", &ours), ("theirs", &theirs)] {
                let oracle_says = oracle_verifies(oracle, &spki, &digest, signature, &options);
                let we_say = public.verify_pss(&params, &digest, signature).is_ok();
                assert_eq!(
                    we_say, oracle_says,
                    "{label}: {who} salt {salt} verified with {verify}"
                );
            }
        }
    }
    for setting in SALT_SETTINGS.iter().copied().chain(["0", "1000"]) {
        let params = PssParams::new(hash)
            .with_mgf1_digest(mgf1)
            .with_salt_length(SaltLength::from_name(setting).expect("setting"));
        let ours = key.sign_pss(&params, &digest, rng);
        let theirs = oracle_sign(
            oracle,
            &path,
            &digest,
            &sign_options(hash, Some((setting, mgf1))),
        );
        assert_eq!(ours.is_ok(), theirs.is_ok(), "{label}: sign with {setting}");
        if let (Ok(ours), Ok(theirs)) = (ours, theirs) {
            let options = sign_options(hash, Some((setting, mgf1)));
            assert!(
                oracle_verifies(oracle, &spki, &digest, &ours, &options),
                "{label}: {setting}"
            );
            assert_eq!(
                public.verify_pss(&params, &digest, &theirs),
                Ok(()),
                "{label}: {setting}"
            );
        }
    }
}

#[test]
fn pss_cross_verifies_under_every_salt_setting() {
    let mut rng = TestRng(14);
    for oracle in oracles_or_skip("pss_cross_verifies_under_every_salt_setting") {
        // 2048 bits, and 1025 bits, where the encoded message is one byte
        // shorter than the modulus. 512 bits is too short for a SHA-256
        // salt, so "digest" fails there on both sides.
        let k2048 = run_generate(&oracle, 2048, &F4);
        let k1025 = run_generate(&oracle, 1025, &F4);
        let k512 = run_generate(&oracle, 512, &F4);
        pss_parity(
            &oracle,
            &k2048,
            Algorithm::Sha256,
            Algorithm::Sha256,
            &mut rng,
        );
        pss_parity(
            &oracle,
            &k2048,
            Algorithm::Sha384,
            Algorithm::Sha1,
            &mut rng,
        );
        pss_parity(
            &oracle,
            &k2048,
            Algorithm::Sha3_256,
            Algorithm::Sha512_224,
            &mut rng,
        );
        pss_parity(
            &oracle,
            &k1025,
            Algorithm::Sha512,
            Algorithm::Sha256,
            &mut rng,
        );
        pss_parity(
            &oracle,
            &k512,
            Algorithm::Sha256,
            Algorithm::Sha256,
            &mut rng,
        );
    }
}

/// `00 01 FF.. 00 DigestInfo` variants, each signed with the raw private
/// operation, and whether the oracle accepts it must match.
#[test]
fn malformed_pkcs1v15_encodings_match_the_oracle() {
    let mut rng = TestRng(15);
    let key = RsaPrivateKey::generate(2048, &F4, &mut rng).expect("generate");
    let public = key.public_key();
    let k = public.size();
    let hash = Algorithm::Sha256;
    let digest = digest(hash, b"abc");
    let oid = [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    ];
    let sequence = |contents: &[u8]| tlv(0x30, contents);
    let info = |algorithm: &[u8], octets: &[u8]| {
        sequence(&[sequence(algorithm), octets.to_vec()].concat())
    };
    let null = [&oid[..], &[0x05, 0x00]].concat();
    let octets = tlv(0x04, &digest);
    let good = info(&null, &octets);
    let em = |t: &[u8], block: u8, fill: u8, separator: u8, lead: u8| {
        let mut out = vec![lead, block];
        out.resize(k - t.len() - 1, fill);
        out.push(separator);
        out.extend_from_slice(t);
        out
    };
    let mut short_padding = vec![0u8; k - good.len() - 10];
    short_padding.extend_from_slice(&[0x00, 0x01]);
    short_padding.extend_from_slice(&[0xff; 7]);
    short_padding.push(0x00);
    short_padding.extend_from_slice(&good);
    let mut ps_not_ff = em(&good, 1, 0xff, 0, 0);
    ps_not_ff[12] = 0xfe;
    let long_outer = [&[0x30, 0x81, good[1]][..], &good[2..]].concat();
    let long_octets = info(&null, &[&[0x04, 0x81, 0x20][..], &digest].concat());
    let other_oid = [&oid[..10], &[0x06, 0x05, 0x00]].concat();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("well formed", em(&good, 1, 0xff, 0, 0)),
        (
            "DigestInfo without NULL",
            em(&info(&oid, &octets), 1, 0xff, 0, 0),
        ),
        ("long-form outer length", em(&long_outer, 1, 0xff, 0, 0)),
        ("long-form digest length", em(&long_octets, 1, 0xff, 0, 0)),
        ("block type 2", em(&good, 2, 0xff, 0, 0)),
        ("block type 0", em(&good, 0, 0x00, 0, 0)),
        ("padding byte FE", ps_not_ff),
        ("leading byte 1", em(&good, 1, 0xff, 0, 1)),
        ("separator FF", em(&good, 1, 0xff, 0xff, 0)),
        ("7 bytes of padding", short_padding),
        (
            "SHA-512/256 OID",
            em(&info(&other_oid, &octets), 1, 0xff, 0, 0),
        ),
        (
            "NULL with content",
            em(
                &info(&[&oid[..], &[0x05, 0x01, 0x00]].concat(), &octets),
                1,
                0xff,
                0,
                0,
            ),
        ),
        (
            "byte after the digest",
            em(
                &info(&null, &[&octets[..], &[0]].concat())[..],
                1,
                0xff,
                0,
                0,
            ),
        ),
    ];
    let spki = oracle_spki(public);
    let options = sign_options(hash, None);
    for oracle in oracles_or_skip("malformed_pkcs1v15_encodings_match_the_oracle") {
        for (name, encoded) in &cases {
            let signature = key.sign_raw(encoded, &mut rng).expect("raw signature");
            let oracle_says = oracle_verifies(&oracle, &spki, &digest, &signature, &options);
            let we_say = public.verify_pkcs1v15(hash, &digest, &signature).is_ok();
            assert_eq!(we_say, oracle_says, "{}: {name}", oracle.version);
            assert_eq!(
                oracle_says,
                *name == "well formed",
                "{}: {name}",
                oracle.version
            );
        }
        // Signatures that are not k bytes below n.
        let good = key.sign_pkcs1v15(hash, &digest, &mut rng).expect("sign");
        let n = public.n();
        let mut n_minus_one = n.clone();
        *n_minus_one.last_mut().expect("n") -= 1;
        let bad: [(&str, Vec<u8>); 6] = [
            ("one byte short", good[1..].to_vec()),
            ("leading zero added", [&[0][..], &good].concat()),
            ("equal to n", n.clone()),
            ("n - 1", n_minus_one),
            ("zero", vec![0; k]),
            ("all ones", vec![0xff; k]),
        ];
        for (name, signature) in &bad {
            let oracle_says = oracle_verifies(&oracle, &spki, &digest, signature, &options);
            let we_say = public.verify_pkcs1v15(hash, &digest, signature);
            assert_eq!(
                we_say.is_ok(),
                oracle_says,
                "{}: {name}: {we_say:?}",
                oracle.version
            );
        }
    }
}

/// A public key test: its name, `n`, `e`, and a signature.
type KeyCase = (String, Vec<u8>, Vec<u8>, Vec<u8>);

/// Public keys at the edges of what OpenSSL accepts, each with a signature
/// valid for it when one can be made.
#[test]
fn public_key_checks_match_the_oracle() {
    let mut rng = TestRng(16);
    let hash = Algorithm::Sha256;
    let digest = digest(hash, b"public key parity");
    let options = sign_options(hash, None);
    // With e = 1 the encoded message is its own signature, for any odd n.
    let identity = |bits: usize| {
        let mut n = vec![0xff; bits.div_ceil(8)];
        n[0] = 0xff >> (8 * n.len() - bits);
        let k = n.len();
        let prefix = [
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        let mut em = vec![0x00, 0x01];
        em.resize(k - prefix.len() - digest.len() - 1, 0xff);
        em.push(0x00);
        em.extend_from_slice(&prefix);
        em.extend_from_slice(&digest);
        (n, vec![1u8], em)
    };
    let mut cases: Vec<KeyCase> = Vec::new();
    for bits in [2048, 16384, 16385] {
        let (n, e, em) = identity(bits);
        cases.push((format!("{bits}-bit n, e = 1"), n, e, em));
    }
    let (mut n, e, em) = identity(2048);
    *n.last_mut().expect("n") ^= 1;
    cases.push(("even n".into(), n, e, em));
    // Real keys whose e is at the limits: above 3072 bits, at most 64 bits.
    let e64 = [0x80, 0, 0, 0, 0, 0, 0, 0x01];
    let e65 = [0x01, 0, 0, 0, 0, 0, 0, 0, 0x01];
    let e301 = {
        let mut e = vec![0u8; 38];
        e[0] = 0x10;
        e[37] = 0x01;
        e
    };
    for (bits, e) in [
        (3074, &e64[..]),
        (3074, &e65[..]),
        (3072, &e65[..]),
        (2048, &e301[..]),
    ] {
        let key = RsaPrivateKey::generate(bits, e, &mut rng).expect("generate");
        let signature = key.sign_pkcs1v15(hash, &digest, &mut rng).expect("sign");
        let public = key.public_key();
        cases.push((
            format!(
                "{bits}-bit key, {}-bit e",
                e.len() * 8 - e[0].leading_zeros() as usize
            ),
            public.n(),
            public.e(),
            signature,
        ));
    }
    // e = n + 2 and e = n - 2 on one pair of primes (stepping by 2 until e
    // is invertible).
    let base = RsaPrivateKey::generate(1024, &F4, &mut rng).expect("generate");
    let n = base.public_key().n();
    for (name, step) in [("e = n + 2k", 2i64), ("e = n - 2k", -2)] {
        let key = (1..64)
            .find_map(|k| {
                RsaPrivateKey::from_primes(&base.p(), &base.q(), &num_add(&n, k * step)).ok()
            })
            .expect("an invertible e near n");
        let signature = key.sign_pkcs1v15(hash, &digest, &mut rng).expect("sign");
        cases.push((
            name.into(),
            key.public_key().n(),
            key.public_key().e(),
            signature,
        ));
    }
    for oracle in oracles_or_skip("public_key_checks_match_the_oracle") {
        for (name, n, e, signature) in &cases {
            let oracle_says = oracle_verifies(&oracle, &spki(n, e), &digest, signature, &options);
            let we_say = RsaPublicKey::new(n, e)
                .and_then(|key| key.verify_pkcs1v15(hash, &digest, signature));
            assert_eq!(
                we_say.is_ok(),
                oracle_says,
                "{}: {name}: {we_say:?}",
                oracle.version
            );
        }
    }
}

/// `value + delta` for a big-endian value, at least as long as `value`.
fn num_add(value: &[u8], delta: i64) -> Vec<u8> {
    let mut out = [&[0u8][..], value].concat();
    let mut carry = delta;
    for byte in out.iter_mut().rev() {
        let sum = i64::from(*byte) + carry;
        *byte = sum.rem_euclid(256) as u8;
        carry = sum.div_euclid(256);
        if carry == 0 {
            break;
        }
    }
    trim(&out).to_vec()
}

/// Private keys with one part changed: `openssl rsa -check` and
/// `from_components` plus `check` must agree on whether the key is good,
/// and the problem this crate names must be one the oracle lists.
#[test]
fn private_key_checks_match_rsa_check() {
    let mut rng = TestRng(17);
    let key = RsaPrivateKey::generate(1024, &F4, &mut rng).expect("generate");
    let other = RsaPrivateKey::generate(1024, &F4, &mut rng).expect("generate");
    let good = parts_of(&key);
    let [n, e, d, p, q, dp, dq, qinv] = good.clone();
    let composite = trim(&other.public_key().n()).to_vec();
    // A composite p with every other part derived from it consistently, so
    // only the primality test can tell: the product of a 512-bit key's
    // primes, tried until e is invertible.
    let fake_p = (0..16)
        .find_map(|_| {
            let small = RsaPrivateKey::generate(512, &F4, &mut rng).expect("generate");
            RsaPrivateKey::from_primes(&small.public_key().n(), &q, &F4).ok()
        })
        .map(|fake| parts_of(&fake))
        .expect("a composite p with e invertible");
    let with = |index: usize, value: Vec<u8>| {
        let mut parts = good.clone();
        parts[index] = value;
        parts
    };
    let cases: Vec<(&str, Parts)> = vec![
        ("good", good.clone()),
        (
            "p and q swapped",
            [
                n.clone(),
                e.clone(),
                d.clone(),
                q.clone(),
                p.clone(),
                dq.clone(),
                dp.clone(),
                inverse_of(&p, &q),
            ],
        ),
        ("n + 2", with(0, num_add(&n, 2))),
        ("d + 2", with(2, num_add(&d, 2))),
        ("dP + p - 1", with(5, num_add(&add(&dp, &p), -1))),
        ("dQ + 2", with(6, num_add(&dq, 2))),
        ("qInv + p", with(7, add(&qinv, &p))),
        ("qInv = 0", with(7, vec![0])),
        ("e = 65536", with(1, vec![0x01, 0x00, 0x00])),
        ("e = 1", with(1, vec![1])),
        ("q composite", with(4, composite)),
        ("p composite, parts consistent", fake_p),
    ];
    for oracle in oracles_or_skip("private_key_checks_match_rsa_check") {
        for (name, parts) in &cases {
            let der = scratch("check.der", &rsa_private_key(parts));
            let report = oracle
                .command()
                .args([
                    "rsa",
                    "-check",
                    "-noout",
                    "-inform",
                    "DER",
                    "-in",
                    path_str(&der),
                ])
                .stdin(Stdio::null())
                .output()
                .expect("oracle runs");
            let report = format!(
                "{}{}",
                String::from_utf8_lossy(&report.stdout),
                String::from_utf8_lossy(&report.stderr)
            );
            let oracle_ok = report.contains("RSA key ok");
            let ours = from_parts(parts).and_then(|key| key.check(&mut rng));
            match ours {
                Ok(()) => assert!(
                    oracle_ok,
                    "{}: {name}: oracle says {report}",
                    oracle.version
                ),
                Err(Error::InvalidPrivateKey(problem)) => {
                    assert!(!oracle_ok, "{}: {name}: we say {problem}", oracle.version);
                    assert!(
                        report.contains(&problem.to_string()),
                        "{}: {name}: we say {problem}, oracle says {report}",
                        oracle.version
                    );
                }
                Err(err) => panic!("{}: {name}: {err}", oracle.version),
            }
        }
    }
}

/// `p^-1 mod q`, the qInv of the key with its primes in the other order,
/// which `from_primes(q, p)` derives.
fn inverse_of(p: &[u8], q: &[u8]) -> Vec<u8> {
    RsaPrivateKey::from_primes(q, p, &F4)
        .map(|key| trim(&key.qinv()).to_vec())
        .expect("swapped primes")
}

/// `a + b` for big-endian values.
fn add(a: &[u8], b: &[u8]) -> Vec<u8> {
    let len = a.len().max(b.len()) + 1;
    let pad = |x: &[u8]| [vec![0u8; len - x.len()], x.to_vec()].concat();
    let (a, b) = (pad(a), pad(b));
    let mut out = vec![0u8; len];
    let mut carry = 0u16;
    for i in (0..len).rev() {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    trim(&out).to_vec()
}
