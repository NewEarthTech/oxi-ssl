//! Differential tests for RSA against the `openssl` oracles: keys the oracle
//! generates rebuilt from their primes, keys this crate generates checked by
//! `openssl rsa -check` and `openssl prime`, PKCS#1 v1.5 signatures compared
//! byte for byte, PSS signatures verified both ways under every salt-length
//! setting, ANSI X9.31 signatures compared byte for byte, the hashes each
//! padding takes or refuses, and malformed signatures, public keys, and
//! private keys accepted and rejected alike. Every test skips, saying so on stderr, when no oracle
//! is installed.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};

use oxi_ssl::hash::{Algorithm, Hasher};
use oxi_ssl::pkey::rsa::{
    Error, F4, KeyProblem, PssParams, RsaPrivateKey, RsaPublicKey, SaltLength,
};
use oxi_ssl::rand::{self, Rng};
use oxi_ssl_conformance::CommandDeadline;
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

/// The legacy hashes OpenSSL signs with under PKCS#1 v1.5 and PSS: MD5 and
/// RIPEMD-160 with their DigestInfo, and MD5-SHA1 bare.
const LEGACY_HASHES: [Algorithm; 3] = [Algorithm::Md5, Algorithm::Ripemd160, Algorithm::Md5Sha1];

/// The hashes OpenSSL signs RSA with under no padding, nor takes for PSS's
/// MGF1, though OAEP takes the last seven.
const REFUSED_FOR_SIGNING: [Algorithm; 9] = [
    Algorithm::Shake128,
    Algorithm::Shake256,
    Algorithm::Sha256_192,
    Algorithm::Blake2b512,
    Algorithm::Blake2s256,
    Algorithm::Keccak224,
    Algorithm::Keccak256,
    Algorithm::Keccak384,
    Algorithm::Keccak512,
];

/// The hashes OpenSSL signs X9.31 with.
const X931_HASHES: [Algorithm; 4] = [
    Algorithm::Sha1,
    Algorithm::Sha256,
    Algorithm::Sha384,
    Algorithm::Sha512,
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

/// Two primes of a key, hex, the larger first.
struct CommittedKey {
    bits: usize,
    p: &'static str,
    q: &'static str,
}

/// Prime pairs the 4.1.1 oracle drew with `openssl prime -generate -bits`,
/// each pair redrawn until `n` had the size named and 65537 was invertible:
/// modulus sizes of 8k + 1 bits, where the signature has one byte more than
/// PSS's encoded message; the two sizes around the shortest key that holds
/// a PKCS#1 v1.5 SHA-256 signature (61 and 62 bytes), and around those for
/// MD5 (45), RIPEMD-160 (46), and MD5-SHA1 (47); and for X9.31, the sizes
/// with no byte, one, two, and three for the header, over SHA-1 (22 to 25
/// bytes) and over SHA-512 (66 to 68).
const COMMITTED_KEYS: [CommittedKey; 15] = [
    CommittedKey {
        bits: 1025,
        p: concat!(
            "0190f0d20e7625544ceb1167b5e9e61066de6039e886788953bc55725e04e63f",
            "8332d4845599642f545bd99144bdd153308bb31f1ee8966ee38249877f05cacf",
            "91",
        ),
        q: concat!(
            "ccfa6be4350e2fd36102be4b2c077bff36b993389ef1e44961885bb5a019634a",
            "ae83611120cd72f9c349e76a8dae5602d56ab15398df123cf0dec404fcef0959",
        ),
    },
    CommittedKey {
        bits: 2049,
        p: concat!(
            "01dd5fa966352a0092a9137ef88d29bbf9801352f091ae476de91e69a7c46132",
            "8aa60c45efeea35bc92ea80d99f93d67439dfda61dd806d60c6bc382396b3337",
            "f5041f7e3d83514d1f40f9608214d1980c4937a95cbf9d21813ae8999c61c042",
            "547c309b19cf2a8897956b24e6b9755f8003690f3d875004a4c944b7960008a7",
            "43",
        ),
        q: concat!(
            "c0f78f7e53fff4b9c429d52ac09cc82776fc95c4c24ae8e48ade166e15e62a9e",
            "d3573a0629770fd5310d284f26fa6537dab691a99e88a32379e9dbae39b4e900",
            "bacb980d5322ebad33e3ae38c2a2f1cf879b84901c4f985a9561ed5438ecb891",
            "4c67db6bf45952e86ad82d479fdadd170b7f9bc8186ab49e9c5c6b3fec444a09",
        ),
    },
    CommittedKey {
        bits: 488,
        p: "0f5e96c4d44f8ac624adc0e335e718e41dca5f35114496bb6fa8a6d36c00b7",
        q: "0cd5f670273c14ea90169e3045b61b4a6eba194b5f6ce6c04834719e4cfb79",
    },
    CommittedKey {
        bits: 496,
        p: "d329192e336604a4f04690e3df70d51eee97e522e5457e54d0113894924f89",
        q: "c527dcad7e0084524af9a1263d29498b810db1b80617ce9f6de9fc3d7ff8b3",
    },
    CommittedKey {
        bits: 352,
        p: "c3e6f5bf7ee9184145504c87a015925ad8c09c922369",
        q: "c36023aab0ec1700d558ddeccd275ef5f3302a2ef741",
    },
    CommittedKey {
        bits: 360,
        p: "ec081c59fac59581584ae31d7337aae2785e02ba9d283",
        q: "de2cb9b4d137485b2251caa495f5a8fd8c8637027c523",
    },
    CommittedKey {
        bits: 368,
        p: "e1565fa5529c59455a8ee0cc8d637067e89f40232498fb",
        q: "ddc6c9951d223ef772b7b3982681fc755071ed172b5271",
    },
    CommittedKey {
        bits: 376,
        p: "f63baad169e0ec6a9125a79b7dac65b5d0f91fba240a2db",
        q: "e31feaac2108d7a845957e202134092857277ba19f9d6e9",
    },
    CommittedKey {
        bits: 176,
        p: "faed5828ba86196a6c7ca1",
        q: "d6c565de143ede77c71849",
    },
    CommittedKey {
        bits: 184,
        p: "cb7e2ee125fdfb0e18811e5",
        q: "c07f0f13e1c514e63cd9db1",
    },
    CommittedKey {
        bits: 192,
        p: "d5fcaab463b15f7dc72ea979",
        q: "c226228f55c2840da715a98f",
    },
    CommittedKey {
        bits: 200,
        p: "ef2d93c48dc4cfca4514630b5",
        q: "e1687b0b54fb91ef3175e6311",
    },
    CommittedKey {
        bits: 528,
        p: concat!(
            "fd7754c885bf9102b50cd2b4846a11ca641a0833b5b82e33153f0424fe7aa040",
            "2b",
        ),
        q: concat!(
            "d0b2efdae5182dcb2a94fea6f6b7e7ef788fd876fa87ae65bd0b585c0b7e78e2",
            "83",
        ),
    },
    CommittedKey {
        bits: 536,
        p: concat!(
            "f5b3286d7e3ab3aea86b29b4b3060048ac64c703d630945873a49a183479cad5",
            "51f",
        ),
        q: concat!(
            "dc791e5976b234f78bf653401f3090a55e0fd8c4d5995373b7b7bf8cabbebd7d",
            "c25",
        ),
    },
    CommittedKey {
        bits: 544,
        p: concat!(
            "ed3de1063475fe724e625e109100ed92b3a3c048674000e73612375f863ea4d7",
            "d799",
        ),
        q: concat!(
            "e0e7a25312579cf0374e75d0159df9fa26ad58410b35a20897cd9fad39376ddf",
            "bb8f",
        ),
    },
];

/// The committed key of `bits` bits, with `e = 65537`.
fn committed_key(bits: usize) -> RsaPrivateKey {
    let key = COMMITTED_KEYS
        .iter()
        .find(|key| key.bits == bits)
        .expect("committed size");
    let (p, q) = (unhex(key.p), unhex(key.q));
    let key = RsaPrivateKey::from_primes(&p, &q, &F4).expect("committed primes");
    assert_eq!(key.public_key().bits(), bits);
    key
}

fn unhex(text: &str) -> Vec<u8> {
    let text = if text.len() % 2 == 1 {
        format!("0{text}")
    } else {
        text.to_string()
    };
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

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
        .output_in_time()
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
        let spki = oracle_spki(key.public_key());
        for hash in HASHES.into_iter().chain(LEGACY_HASHES) {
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
            assert!(
                oracle_verifies(&oracle, &spki, &digest, &ours, &options),
                "{} {}",
                oracle.version,
                hash.name()
            );
        }
        let signature = key
            .sign_pkcs1v15(Algorithm::Sha256, &[0x61; 32], &mut rng)
            .expect("sign");
        for hash in REFUSED_FOR_SIGNING {
            let digest = vec![0x61; hash.output_len()];
            let options = sign_options(hash, None);
            let label = format!("{} {}", oracle.version, hash.name());
            assert!(
                oracle_sign(&oracle, &path, &digest, &options).is_err(),
                "{label}"
            );
            assert!(
                !oracle_verifies(&oracle, &spki, &digest, &signature, &options),
                "{label}"
            );
            assert_eq!(
                key.sign_pkcs1v15(hash, &digest, &mut rng),
                Err(Error::UnsupportedDigest(hash)),
                "{label}"
            );
            assert_eq!(
                key.public_key().verify_pkcs1v15(hash, &digest, &signature),
                Err(Error::UnsupportedDigest(hash)),
                "{label}"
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

/// PSS at 1025 and 2049 bits, where the signature is one byte longer than
/// the encoded message: signatures cross-verify under every salt setting,
/// and one whose extra byte is 01 is refused on both sides.
#[test]
fn pss_at_8k_plus_1_bits_matches_the_oracle() {
    let mut rng = TestRng(18);
    let hash = Algorithm::Sha256;
    let digest = digest(hash, b"8k + 1");
    let params = PssParams::new(hash);
    let keys = [committed_key(1025), committed_key(2049)];
    let forged: Vec<Vec<u8>> = keys
        .iter()
        .map(|key| {
            let public = key.public_key();
            let signature = (0..64)
                .find_map(|_| {
                    let signature = key.sign_pss(&params, &digest, &mut rng).expect("sign");
                    let mut em = public.verify_raw(&signature).expect("raw");
                    assert_eq!(em[0], 0);
                    em[0] = 1;
                    key.sign_raw(&em, &mut rng).ok()
                })
                .expect("01 || EM below n");
            assert_eq!(
                public.verify_pss(&params, &digest, &signature),
                Err(Error::InvalidSignature)
            );
            signature
        })
        .collect();
    for oracle in oracles_or_skip("pss_at_8k_plus_1_bits_matches_the_oracle") {
        for (key, forged) in keys.iter().zip(&forged) {
            let der = rsa_private_key(&parts_of(key));
            pss_parity(&oracle, &der, hash, hash, &mut rng);
            let spki = oracle_spki(key.public_key());
            let options = sign_options(hash, Some(("auto", hash)));
            assert!(
                !oracle_verifies(&oracle, &spki, &digest, forged, &options),
                "{} {}-bit: 01 || EM",
                oracle.version,
                key.public_key().bits()
            );
        }
    }
}

/// With no salt setting, both sides sign PSS with the digest's length, or
/// the most the key holds when that is less, and each side verifies the
/// other's default signature.
#[test]
fn default_pss_salts_match_the_oracle() {
    let mut rng = TestRng(19);
    // At 1025 bits a SHA-512 salt can be 128 - 64 - 2 = 62 bytes at most.
    let cases = [
        (committed_key(2049), Algorithm::Sha256, 32),
        (committed_key(1025), Algorithm::Sha256, 32),
        (committed_key(1025), Algorithm::Sha512, 62),
    ];
    let signed: Vec<Vec<u8>> = cases
        .iter()
        .map(|(key, hash, salt)| {
            let digest = digest(*hash, b"default salt");
            let params = PssParams::new(*hash);
            let ours = key.sign_pss(&params, &digest, &mut rng).expect("sign");
            let exact = params.with_salt_length(SaltLength::Exact(*salt));
            assert_eq!(key.public_key().verify_pss(&exact, &digest, &ours), Ok(()));
            ours
        })
        .collect();
    for oracle in oracles_or_skip("default_pss_salts_match_the_oracle") {
        for ((key, hash, salt), ours) in cases.iter().zip(&signed) {
            let label = format!(
                "{} {}-bit {}",
                oracle.version,
                key.public_key().bits(),
                hash.name()
            );
            let digest = digest(*hash, b"default salt");
            let mut defaults = sign_options(*hash, None);
            defaults.extend(["-pkeyopt".to_string(), "rsa_padding_mode:pss".to_string()]);
            let path = scratch("default.der", &rsa_private_key(&parts_of(key)));
            let theirs = oracle_sign(&oracle, &path, &digest, &defaults)
                .unwrap_or_else(|err| panic!("{label}: {err}"));
            let exact = PssParams::new(*hash).with_salt_length(SaltLength::Exact(*salt));
            let public = key.public_key();
            assert_eq!(
                public.verify_pss(&exact, &digest, &theirs),
                Ok(()),
                "{label}"
            );
            assert_eq!(
                public.verify_pss(&PssParams::new(*hash), &digest, &theirs),
                Ok(()),
                "{label}"
            );
            let spki = oracle_spki(public);
            let setting = salt.to_string();
            for options in [
                defaults.clone(),
                sign_options(*hash, Some((&setting, *hash))),
            ] {
                assert!(
                    oracle_verifies(&oracle, &spki, &digest, ours, &options),
                    "{label}: {options:?}"
                );
            }
        }
    }
}

/// A SHA-256 DigestInfo is 51 bytes, so with 3 bytes of framing and the 8
/// bytes of padding RFC 8017 requires, a 61-byte key is refused on both
/// sides and a 62-byte key signs the same bytes on both.
#[test]
fn pkcs1v15_minimum_padding_matches_the_oracle() {
    let mut rng = TestRng(20);
    let hash = Algorithm::Sha256;
    let digest = digest(hash, b"minimum padding");
    let (k61, k62) = (committed_key(488), committed_key(496));
    assert_eq!((k61.public_key().size(), k62.public_key().size()), (61, 62));
    assert_eq!(
        k61.sign_pkcs1v15(hash, &digest, &mut rng),
        Err(Error::DigestTooBigForKey)
    );
    let ours = k62.sign_pkcs1v15(hash, &digest, &mut rng).expect("sign");
    let options = sign_options(hash, None);
    for oracle in oracles_or_skip("pkcs1v15_minimum_padding_matches_the_oracle") {
        let path = scratch("k61.der", &rsa_private_key(&parts_of(&k61)));
        assert!(
            oracle_sign(&oracle, &path, &digest, &options).is_err(),
            "{}: 61 bytes",
            oracle.version
        );
        let path = scratch("k62.der", &rsa_private_key(&parts_of(&k62)));
        let theirs = oracle_sign(&oracle, &path, &digest, &options)
            .unwrap_or_else(|err| panic!("{}: 62 bytes: {err}", oracle.version));
        assert_eq!(hex(&ours), hex(&theirs), "{}: 62 bytes", oracle.version);
    }
}

/// A signature whose first byte is 00 is still the modulus length: without
/// that byte, or with a second one, both sides refuse it.
#[test]
fn signatures_keep_their_leading_zero_bytes() {
    let mut rng = TestRng(21);
    let hash = Algorithm::Sha256;
    let options = sign_options(hash, None);
    let cases: Vec<(RsaPrivateKey, Vec<u8>, Vec<u8>)> = [496, 2049]
        .into_iter()
        .map(|bits| {
            let key = committed_key(bits);
            let (digest, signature) = (0..4096u32)
                .find_map(|i| {
                    let digest = digest(hash, &i.to_be_bytes());
                    let signature = key.sign_pkcs1v15(hash, &digest, &mut rng).expect("sign");
                    (signature[0] == 0).then_some((digest, signature))
                })
                .expect("a signature with a leading zero byte");
            (key, digest, signature)
        })
        .collect();
    for (key, digest, signature) in &cases {
        let public = key.public_key();
        assert_eq!(public.verify_pkcs1v15(hash, digest, signature), Ok(()));
        for wrong in [signature[1..].to_vec(), [&[0][..], signature].concat()] {
            assert_eq!(
                public.verify_pkcs1v15(hash, digest, &wrong),
                Err(Error::SignatureLength)
            );
            assert_eq!(public.verify_raw(&wrong), Err(Error::SignatureLength));
        }
    }
    for oracle in oracles_or_skip("signatures_keep_their_leading_zero_bytes") {
        for (key, digest, signature) in &cases {
            let spki = oracle_spki(key.public_key());
            let label = format!("{} {}-bit", oracle.version, key.public_key().bits());
            assert!(
                oracle_verifies(&oracle, &spki, digest, signature, &options),
                "{label}: as signed"
            );
            for (name, wrong) in [
                ("leading zero dropped", signature[1..].to_vec()),
                ("zero byte added", [&[0][..], signature].concat()),
            ] {
                assert!(
                    !oracle_verifies(&oracle, &spki, digest, &wrong, &options),
                    "{label}: {name}"
                );
            }
        }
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
            let report = rsa_check(&oracle, parts);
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

/// A private exponent at least `n`, every other part consistent with it.
/// OpenSSL accepts one with no more bits than `n` and does not load one with
/// more; this crate refuses both, so that `RsaPrivateKey::d` has the
/// modulus length. The first is a recorded difference.
#[test]
fn private_exponents_at_least_n_match_the_recorded_difference() {
    let key = committed_key(1025);
    let parts = parts_of(&key);
    let [n, _, d, p, q, ..] = &parts;
    // Below 2048 bits d is reduced modulo phi, so adding phi keeps every
    // congruence.
    let phi = sub(&num_add(n, 1), &add(p, q));
    let same_length = add(d, &phi);
    let longer = add(&same_length, &phi);
    let bits = |x: &[u8]| {
        let x = trim(x);
        8 * x.len() - x[0].leading_zeros() as usize
    };
    assert_eq!((bits(&same_length), bits(&longer)), (bits(n), bits(n) + 1));
    // Of equal bit lengths, so the bytes compare as the values do.
    assert!(trim(&same_length) >= trim(n), "d + phi >= n");
    let cases = [
        ("same length as n", same_length, true),
        ("longer than n", longer, false),
    ];
    for (name, d, _) in &cases {
        let mut changed = parts.clone();
        changed[2].clone_from(d);
        assert_eq!(
            from_parts(&changed).err(),
            Some(Error::InvalidPrivateKey(KeyProblem::DNotBelowN)),
            "{name}"
        );
    }
    for oracle in oracles_or_skip("private_exponents_at_least_n_match_the_recorded_difference") {
        for (name, d, loads) in &cases {
            let mut changed = parts.clone();
            changed[2].clone_from(d);
            let report = rsa_check(&oracle, &changed);
            assert_eq!(
                report.contains("RSA key ok"),
                *loads,
                "{} {name}: {report}",
                oracle.version
            );
            assert_eq!(
                report.contains("Could not"),
                !loads,
                "{} {name}: {report}",
                oracle.version
            );
        }
    }
}

/// What `openssl rsa -check` prints for the key with `parts`.
fn rsa_check(oracle: &Oracle, parts: &Parts) -> String {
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
        .output_in_time()
        .expect("oracle runs");
    format!(
        "{}{}",
        String::from_utf8_lossy(&report.stdout),
        String::from_utf8_lossy(&report.stderr)
    )
}

/// `a - b` for big-endian values with `a >= b`.
fn sub(a: &[u8], b: &[u8]) -> Vec<u8> {
    let pad = |x: &[u8]| [vec![0u8; a.len().max(b.len()) - x.len()], x.to_vec()].concat();
    let (a, b) = (pad(a), pad(b));
    let mut out = vec![0u8; a.len()];
    let mut borrow = 0i16;
    for i in (0..a.len()).rev() {
        let diff = i16::from(a[i]) - i16::from(b[i]) - borrow;
        out[i] = diff.rem_euclid(256) as u8;
        borrow = i16::from(diff < 0);
    }
    trim(&out).to_vec()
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

/// `n - s` at `n`'s length, for a signature `s` below `n`.
fn complement(n: &[u8], s: &[u8]) -> Vec<u8> {
    let difference = sub(n, s);
    [vec![0u8; n.len() - difference.len()], difference].concat()
}

/// MGF1 (RFC 8017 B.2.1) over `seed`, `len` bytes, by its definition.
fn mgf1(hash: Algorithm, seed: &[u8], len: usize) -> Vec<u8> {
    let mut mask = Vec::new();
    for counter in 0u32.. {
        if mask.len() >= len {
            break;
        }
        mask.extend(digest(hash, &[seed, &counter.to_be_bytes()].concat()));
    }
    mask.truncate(len);
    mask
}

/// EMSA-PSS-ENCODE (RFC 8017 §9.1.1) with an empty salt, built here so that
/// a signature can be made over hashes the library refuses for PSS.
fn pss_encode(hash: Algorithm, mgf1_hash: Algorithm, digest_bytes: &[u8], bits: usize) -> Vec<u8> {
    let em_bits = bits - 1;
    let em_len = em_bits.div_ceil(8);
    let h = digest(hash, &[&[0u8; 8][..], digest_bytes].concat());
    let mut db = vec![0u8; em_len - h.len() - 1];
    let last = db.len() - 1;
    db[last] = 1;
    for (byte, mask) in db.iter_mut().zip(mgf1(mgf1_hash, &h, em_len - h.len() - 1)) {
        *byte ^= mask;
    }
    db[0] &= 0xff >> (8 * em_len - em_bits);
    [db, h, vec![0xbc]].concat()
}

/// PSS over MD5, RIPEMD-160, and MD5-SHA1, as the hash, as MGF1's, or both,
/// signs the same bytes on both sides with an empty salt and verifies both
/// ways. The hashes OpenSSL refuses for PSS are refused on both sides, as
/// the hash and in MGF1, signing, and verifying a signature that would be
/// valid under them.
#[test]
fn pss_hashes_match_the_oracle() {
    let mut rng = TestRng(22);
    let key = RsaPrivateKey::generate(2048, &F4, &mut rng).expect("generate");
    let public = key.public_key();
    let spki = oracle_spki(public);
    let der = rsa_private_key(&parts_of(&key));
    let sha256 = Algorithm::Sha256;
    for oracle in oracles_or_skip("pss_hashes_match_the_oracle") {
        let path = scratch("pss-hashes.der", &der);
        for legacy in LEGACY_HASHES {
            for (hash, mgf1_hash) in [(legacy, legacy), (sha256, legacy), (legacy, sha256)] {
                let label = format!("{} {}/{}", oracle.version, hash.name(), mgf1_hash.name());
                let digest = digest(hash, b"pss hashes");
                let params = PssParams::new(hash)
                    .with_mgf1_digest(mgf1_hash)
                    .with_salt_length(SaltLength::Exact(0));
                let options = sign_options(hash, Some(("0", mgf1_hash)));
                let ours = key.sign_pss(&params, &digest, &mut rng).expect("sign");
                let theirs = oracle_sign(&oracle, &path, &digest, &options)
                    .unwrap_or_else(|err| panic!("{label}: {err}"));
                assert_eq!(hex(&ours), hex(&theirs), "{label}");
                assert!(
                    oracle_verifies(&oracle, &spki, &digest, &ours, &options),
                    "{label}"
                );
                assert_eq!(public.verify_pss(&params, &digest, &theirs), Ok(()));
            }
        }
        for refused in REFUSED_FOR_SIGNING {
            for (hash, mgf1_hash) in [(refused, sha256), (sha256, refused)] {
                let label = format!("{} {}/{}", oracle.version, hash.name(), mgf1_hash.name());
                let digest = vec![0x61; hash.output_len()];
                let signature = if refused.is_xof() {
                    vec![0x01; public.size()]
                } else {
                    let em = pss_encode(hash, mgf1_hash, &digest, public.bits());
                    key.sign_raw(&em, &mut rng).expect("raw signature")
                };
                let options = sign_options(hash, Some(("0", mgf1_hash)));
                assert!(
                    oracle_sign(&oracle, &path, &digest, &options).is_err(),
                    "{label}"
                );
                assert!(
                    !oracle_verifies(&oracle, &spki, &digest, &signature, &options),
                    "{label}"
                );
                let params = PssParams::new(hash)
                    .with_mgf1_digest(mgf1_hash)
                    .with_salt_length(SaltLength::Exact(0));
                let error = Err(Error::UnsupportedDigest(refused));
                assert_eq!(
                    key.sign_pss(&params, &digest, &mut rng).map(|_| ()),
                    error,
                    "{label}"
                );
                assert_eq!(
                    public.verify_pss(&params, &digest, &signature),
                    error,
                    "{label}"
                );
            }
        }
    }
}

/// The two sizes around the shortest key that holds each legacy hash's
/// PKCS#1 v1.5 signature: `T` plus 11 bytes, where `T` is MD5's 34-byte
/// DigestInfo, RIPEMD-160's 35-byte one, or MD5-SHA1's bare 36 bytes. The
/// shorter is refused on both sides and the longer signs the same bytes.
#[test]
fn legacy_hash_minimum_padding_matches_the_oracle() {
    let mut rng = TestRng(24);
    let cases = [
        (Algorithm::Md5, 352, 360),
        (Algorithm::Ripemd160, 360, 368),
        (Algorithm::Md5Sha1, 368, 376),
    ];
    let signed: Vec<_> = cases
        .iter()
        .map(|&(hash, short, long)| {
            let digest = digest(hash, b"minimum padding");
            let (short, long) = (committed_key(short), committed_key(long));
            assert_eq!(
                short.sign_pkcs1v15(hash, &digest, &mut rng),
                Err(Error::DigestTooBigForKey),
                "{}",
                hash.name()
            );
            let ours = long.sign_pkcs1v15(hash, &digest, &mut rng).expect("sign");
            (hash, digest, short, long, ours)
        })
        .collect();
    for oracle in oracles_or_skip("legacy_hash_minimum_padding_matches_the_oracle") {
        for (hash, digest, short, long, ours) in &signed {
            let label = format!("{} {}", oracle.version, hash.name());
            let options = sign_options(*hash, None);
            let path = scratch("short.der", &rsa_private_key(&parts_of(short)));
            assert!(
                oracle_sign(&oracle, &path, digest, &options).is_err(),
                "{label}: {} bytes",
                short.public_key().size()
            );
            let path = scratch("long.der", &rsa_private_key(&parts_of(long)));
            let theirs = oracle_sign(&oracle, &path, digest, &options)
                .unwrap_or_else(|err| panic!("{label}: {err}"));
            assert_eq!(hex(ours), hex(&theirs), "{label}");
        }
    }
}

/// `pkeyutl` options for an X9.31 signature over `hash`: the digest first,
/// which OpenSSL needs before it takes the padding.
fn x931_options(hash: Algorithm) -> Vec<String> {
    let mut options = sign_options(hash, None);
    options.extend(["-pkeyopt".to_string(), "rsa_padding_mode:x931".to_string()]);
    options
}

/// X9.31 signatures over SHA-1 and SHA-2 compare byte for byte, so both
/// sides send the smaller of `s` and `n - s`; each side verifies the
/// other's, and `n - s`. Every other hash is refused on both sides, signing
/// and verifying.
#[test]
fn x931_signatures_match_byte_for_byte() {
    let mut rng = TestRng(25);
    for oracle in oracles_or_skip("x931_signatures_match_byte_for_byte") {
        let der = run_generate(&oracle, 2048, &F4);
        let key = from_parts(&parse_private_key(&der)).expect("oracle key");
        let public = key.public_key();
        let n = public.n();
        let spki = oracle_spki(public);
        let path = scratch("x931.der", &der);
        let mut sent = [false; 2];
        for hash in X931_HASHES {
            for message in [&b"x931 parity"[..], b"again", b"and again", b"once more"] {
                let label = format!("{} {}", oracle.version, hash.name());
                let digest = digest(hash, message);
                let options = x931_options(hash);
                let theirs = oracle_sign(&oracle, &path, &digest, &options)
                    .unwrap_or_else(|err| panic!("{label}: {err}"));
                let ours = key.sign_x931(hash, &digest, &mut rng).expect("sign");
                assert_eq!(hex(&ours), hex(&theirs), "{label}");
                let raw = public.verify_raw(&ours).expect("raw");
                sent[usize::from(raw.last().is_some_and(|b| b & 0x0f != 0x0c))] = true;
                for signature in [ours.clone(), complement(&n, &ours)] {
                    assert!(
                        oracle_verifies(&oracle, &spki, &digest, &signature, &options),
                        "{label}"
                    );
                    assert_eq!(public.verify_x931(hash, &digest, &signature), Ok(()));
                }
            }
        }
        assert_eq!(sent, [true, true], "both s and n - s were sent");
        let digest = digest(Algorithm::Sha256, b"refused");
        let signature = key
            .sign_x931(Algorithm::Sha256, &digest, &mut rng)
            .expect("sign");
        for &hash in Algorithm::ALL.iter().filter(|h| !X931_HASHES.contains(h)) {
            let label = format!("{} {}", oracle.version, hash.name());
            let digest = vec![0x61; hash.output_len()];
            let options = x931_options(hash);
            assert!(
                oracle_sign(&oracle, &path, &digest, &options).is_err(),
                "{label}"
            );
            assert!(
                !oracle_verifies(&oracle, &spki, &digest, &signature, &options),
                "{label}"
            );
            assert_eq!(
                key.sign_x931(hash, &digest, &mut rng),
                Err(Error::UnsupportedDigest(hash)),
                "{label}"
            );
            assert_eq!(
                public.verify_x931(hash, &digest, &signature),
                Err(Error::UnsupportedDigest(hash)),
                "{label}"
            );
        }
    }
}

/// X9.31 on keys with no byte for the header, one (`6A`), two (`6B BA`),
/// and three (`6B BB BA`), over SHA-1 and SHA-512: both sides refuse alike
/// or sign the same bytes, and verify alike, both refusing the `6B BA`
/// block they sign.
#[test]
fn x931_short_keys_match_the_oracle() {
    let mut rng = TestRng(26);
    let sha1 = Algorithm::Sha1;
    let sha512 = Algorithm::Sha512;
    let cases = [
        (176, sha1, None),
        (184, sha1, Some(true)),
        (192, sha1, Some(false)),
        (200, sha1, Some(true)),
        (528, sha512, None),
        (536, sha512, Some(true)),
        (544, sha512, Some(false)),
    ];
    let signed: Vec<_> = cases
        .iter()
        .map(|&(bits, hash, verifies)| {
            let key = committed_key(bits);
            let digest = digest(hash, b"short header");
            let ours = key.sign_x931(hash, &digest, &mut rng);
            match verifies {
                None => assert_eq!(ours, Err(Error::DigestTooBigForKey), "{bits}"),
                Some(verifies) => {
                    let signature = ours.as_ref().expect("sign");
                    let result = key.public_key().verify_x931(hash, &digest, signature);
                    assert_eq!(result.is_ok(), verifies, "{bits}");
                }
            }
            (key, hash, digest, ours)
        })
        .collect();
    for oracle in oracles_or_skip("x931_short_keys_match_the_oracle") {
        for (key, hash, digest, ours) in &signed {
            let public = key.public_key();
            let label = format!("{} {}-bit {}", oracle.version, public.bits(), hash.name());
            let options = x931_options(*hash);
            let path = scratch("x931-short.der", &rsa_private_key(&parts_of(key)));
            let theirs = oracle_sign(&oracle, &path, digest, &options);
            assert_eq!(theirs.is_ok(), ours.is_ok(), "{label}: {theirs:?}");
            if let (Ok(ours), Ok(theirs)) = (ours, theirs) {
                assert_eq!(hex(ours), hex(&theirs), "{label}");
                let spki = oracle_spki(public);
                assert_eq!(
                    oracle_verifies(&oracle, &spki, digest, ours, &options),
                    public.verify_x931(*hash, digest, ours).is_ok(),
                    "{label}"
                );
            }
        }
    }
}

/// X9.31 blocks that break one rule each, signed with the raw private
/// operation and sent as `s` and as `n - s`, and signatures of other
/// lengths and values: whether the oracle accepts each must match. A
/// signature shorter than the modulus is read as its number, unlike PKCS#1
/// v1.5's.
#[test]
fn malformed_x931_blocks_match_the_oracle() {
    let mut rng = TestRng(27);
    let key = RsaPrivateKey::generate(2048, &F4, &mut rng).expect("generate");
    let public = key.public_key();
    let n = public.n();
    let k = public.size();
    let hash = Algorithm::Sha256;
    let crafted = digest(hash, b"crafted");
    let header = |len: usize| {
        let mut header = vec![0x6b];
        header.resize(len - 1, 0xbb);
        header.push(0xba);
        header
    };
    let block = |header: &[u8], trailer: [u8; 2]| [header, &crafted, &trailer].concat();
    let good = header(k - 34);
    let edit = |index: usize, value: u8| {
        let mut out = block(&good, [0x34, 0xcc]);
        out[index] = value;
        out
    };
    let mut moved = good[..good.len() - 2].to_vec();
    moved.push(0xba);
    moved.extend_from_slice(&crafted);
    moved.extend_from_slice(&[0xbb, 0x34, 0xcc]);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("well formed", block(&good, [0x34, 0xcc])),
        ("first byte 6A before a long header", edit(0, 0x6a)),
        ("first byte 6C", edit(0, 0x6c)),
        ("first byte 4B", edit(0, 0x4b)),
        ("no BA", edit(k - 35, 0xbb)),
        ("BA first, then BB", {
            let mut out = edit(1, 0xba);
            out[k - 35] = 0xbb;
            out
        }),
        ("00 among the BB", edit(5, 0x00)),
        ("SHA-1's trailer", block(&good, [0x33, 0xcc])),
        ("trailer 34 DC", block(&good, [0x34, 0xdc])),
        ("digest moved left a byte", moved),
    ];
    let spki = oracle_spki(public);
    let options = x931_options(hash);
    let signatures: Vec<(&str, Vec<u8>)> = cases
        .iter()
        .flat_map(|(name, block)| {
            assert_eq!(block.len(), k, "{name}");
            let s = key.sign_raw(block, &mut rng).expect("raw signature");
            let other = complement(&n, &s);
            [(*name, s), (*name, other)]
        })
        .collect();
    let (short_digest, short) = (0..4096u32)
        .find_map(|i| {
            let digest = digest(hash, &i.to_be_bytes());
            let signature = key.sign_x931(hash, &digest, &mut rng).ok()?;
            (signature[0] == 0).then_some((digest, signature))
        })
        .expect("a signature with a leading zero byte");
    let lengths: [(&str, Vec<u8>); 6] = [
        ("leading zero kept", short.clone()),
        ("leading zero dropped", short[1..].to_vec()),
        ("zero byte added", [&[0][..], &short].concat()),
        ("equal to n", n.clone()),
        ("zero", vec![0; k]),
        ("empty", Vec::new()),
    ];
    for oracle in oracles_or_skip("malformed_x931_blocks_match_the_oracle") {
        for (name, signature) in &signatures {
            let oracle_says = oracle_verifies(&oracle, &spki, &crafted, signature, &options);
            let we_say = public.verify_x931(hash, &crafted, signature).is_ok();
            assert_eq!(we_say, oracle_says, "{}: {name}", oracle.version);
            assert_eq!(
                oracle_says,
                *name == "well formed",
                "{}: {name}",
                oracle.version
            );
        }
        for (name, signature) in &lengths {
            let oracle_says = oracle_verifies(&oracle, &spki, &short_digest, signature, &options);
            let we_say = public.verify_x931(hash, &short_digest, signature);
            assert_eq!(
                we_say.is_ok(),
                oracle_says,
                "{}: {name}: {we_say:?}",
                oracle.version
            );
        }
    }
}
