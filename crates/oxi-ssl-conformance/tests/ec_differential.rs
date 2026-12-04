//! Differential tests for P-256, P-384, and P-521 against the `openssl`
//! oracles: curve names and OIDs, key import, and ECDH in both directions.
//! Every test skips, saying so on stderr, when no oracle is installed.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};

use oxi_ssl::pkey::ec::{Curve, PrivateKey, PublicKey};
use oxi_ssl::rand::{self, Rng};
use oxi_ssl_conformance::{Oracle, oracles};

const CURVES: [Curve; 3] = [Curve::P256, Curve::P384, Curve::P521];
const ROUNDS: u64 = 3;
const ID_EC_PUBLIC_KEY: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

fn oracles_or_skip(test: &str) -> Vec<Oracle> {
    let found = oracles();
    if found.is_empty() {
        eprintln!("SKIP {test}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
    }
    found
}

/// Runs the oracle and returns its stdout, failing the test on a non-zero
/// exit.
fn run(oracle: &Oracle, args: &[&str]) -> Vec<u8> {
    let out = oracle
        .command()
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("oracle runs");
    assert!(
        out.status.success(),
        "{} {args:?}: {}",
        oracle.version,
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn succeeds(oracle: &Oracle, args: &[&str]) -> bool {
    oracle
        .command()
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// A fresh path under the test target's scratch folder.
fn scratch(name: &str, bytes: &[u8]) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("ec-{}-{id}-{name}", std::process::id()));
    std::fs::write(&path, bytes).expect("write scratch file");
    path
}

fn path_str(path: &std::path::Path) -> &str {
    path.to_str().expect("utf-8 scratch path")
}

/// SplitMix64, for reproducible test keys. Not a secure generator.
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

/// Test-only DER: one tag-length-value, returning (tag, contents, rest).
fn read_tlv(input: &[u8]) -> (u8, &[u8], &[u8]) {
    let (&tag, rest) = input.split_first().expect("tag");
    let (&first, rest) = rest.split_first().expect("length");
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        let (bytes, rest) = rest.split_at(count);
        (
            bytes.iter().fold(0, |acc, &b| (acc << 8) | usize::from(b)),
            rest,
        )
    };
    let (contents, rest) = rest.split_at(len);
    (tag, contents, rest)
}

fn write_tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = contents.len();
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

fn algorithm(curve: Curve) -> Vec<u8> {
    let oids = [
        write_tlv(0x06, &ID_EC_PUBLIC_KEY),
        write_tlv(0x06, curve.oid()),
    ]
    .concat();
    write_tlv(0x30, &oids)
}

/// SubjectPublicKeyInfo (RFC 5480) for an uncompressed point.
fn spki(key: &PublicKey) -> Vec<u8> {
    let point = [&[0u8][..], &key.to_sec1(false)].concat();
    let body = [algorithm(key.curve()), write_tlv(0x03, &point)].concat();
    write_tlv(0x30, &body)
}

/// PKCS#8 PrivateKeyInfo (RFC 5208) holding an ECPrivateKey (RFC 5915).
fn pkcs8(key: &PrivateKey) -> Vec<u8> {
    let point = [&[0u8][..], &key.public_key().to_sec1(false)].concat();
    let ec_private_key = write_tlv(
        0x30,
        &[
            write_tlv(0x02, &[1]),
            write_tlv(0x04, key.to_bytes().as_bytes()),
            write_tlv(0xa1, &write_tlv(0x03, &point)),
        ]
        .concat(),
    );
    let body = [
        write_tlv(0x02, &[0]),
        algorithm(key.curve()),
        write_tlv(0x04, &ec_private_key),
    ]
    .concat();
    write_tlv(0x30, &body)
}

/// The private scalar and the public point of an EC private key in DER:
/// PKCS#8, which OpenSSL 4 writes, or a bare ECPrivateKey, which OpenSSL 3.5
/// writes for `genpkey -outform DER`.
fn parse_private_der(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (_, outer, _) = read_tlv(der);
    let (_, version, rest) = read_tlv(outer);
    let ec_private_key = if version == [0] {
        let (_, _algorithm, rest) = read_tlv(rest);
        let (_, octets, _) = read_tlv(rest);
        read_tlv(octets).1
    } else {
        outer
    };
    let (_, _version, mut rest) = read_tlv(ec_private_key);
    let (mut scalar, mut point) = (Vec::new(), Vec::new());
    while !rest.is_empty() {
        let (tag, contents, next) = read_tlv(rest);
        match tag {
            0x04 => scalar = contents.to_vec(),
            0xa1 => {
                let (_, bits, _) = read_tlv(contents);
                point = bits[1..].to_vec();
            }
            _ => {}
        }
        rest = next;
    }
    (scalar, point)
}

fn oracle_key(oracle: &Oracle, curve: Curve) -> (PrivateKey, Vec<u8>) {
    let option = format!("ec_paramgen_curve:{}", curve.nist_name());
    let der = run(
        oracle,
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            &option,
            "-outform",
            "DER",
        ],
    );
    let (scalar, _) = parse_private_der(&der);
    let key = PrivateKey::from_bytes(curve, &scalar).expect("oracle private key");
    (key, der)
}

fn oracle_derive(oracle: &Oracle, private_pkcs8: &[u8], peer_spki: &[u8]) -> Vec<u8> {
    let key = scratch("key.der", private_pkcs8);
    let peer = scratch("peer.der", peer_spki);
    let shared = run(
        oracle,
        &[
            "pkeyutl",
            "-derive",
            "-inkey",
            path_str(&key),
            "-keyform",
            "DER",
            "-peerkey",
            path_str(&peer),
            "-peerform",
            "DER",
        ],
    );
    let _ = std::fs::remove_file(key);
    let _ = std::fs::remove_file(peer);
    shared
}

#[test]
fn oracle_accepts_exactly_the_curve_names_from_name_accepts() {
    let accepted = [
        "prime256v1",
        "PRIME256V1",
        "secp384r1",
        "SECP521R1",
        "P-256",
        "P-384",
        "P-521",
    ];
    let rejected = ["p-256", "secp256r1", "P256", "nistp384", "prime256v2"];
    for oracle in oracles_or_skip("curve names") {
        for name in accepted {
            assert!(Curve::from_name(name).is_some(), "{name}");
            let option = format!("ec_paramgen_curve:{name}");
            let args = [
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                &option,
                "-out",
                "/dev/null",
            ];
            assert!(succeeds(&oracle, &args), "{}: {name}", oracle.version);
        }
        for name in rejected {
            assert!(Curve::from_name(name).is_none(), "{name}");
            let option = format!("ec_paramgen_curve:{name}");
            let args = [
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                &option,
                "-out",
                "/dev/null",
            ];
            assert!(!succeeds(&oracle, &args), "{}: {name}", oracle.version);
        }
    }
}

#[test]
fn oracle_lists_every_curve_name() {
    for oracle in oracles_or_skip("curve list") {
        let list = String::from_utf8(run(&oracle, &["ecparam", "-list_curves"])).expect("utf-8");
        for curve in CURVES {
            let listed = list
                .lines()
                .any(|line| line.trim_start().starts_with(curve.name()));
            assert!(listed, "{}: {}", oracle.version, curve.name());
        }
    }
}

#[test]
fn oracle_encodes_the_same_curve_oids() {
    for oracle in oracles_or_skip("curve OIDs") {
        for curve in CURVES {
            let der = run(
                &oracle,
                &["ecparam", "-name", curve.nist_name(), "-outform", "DER"],
            );
            assert_eq!(
                der,
                write_tlv(0x06, curve.oid()),
                "{}: {curve:?}",
                oracle.version
            );
        }
    }
}

#[test]
fn oracle_keys_have_the_public_key_we_derive() {
    for oracle in oracles_or_skip("key import") {
        for curve in CURVES {
            for _ in 0..ROUNDS {
                let (key, der) = oracle_key(&oracle, curve);
                let (_, point) = parse_private_der(&der);
                assert_eq!(
                    key.public_key().to_sec1(false),
                    point,
                    "{}: {curve:?}",
                    oracle.version
                );
            }
        }
    }
}

#[test]
fn ecdh_agrees_with_oracle_in_both_directions() {
    for oracle in oracles_or_skip("ECDH") {
        for curve in CURVES {
            for round in 0..ROUNDS {
                let context = format!("{}: {curve:?} round {round}", oracle.version);
                let (theirs, their_der) = oracle_key(&oracle, curve);
                let mut rng = TestRng(round + 0x5eed * curve.field_len() as u64);
                let ours = PrivateKey::generate(curve, &mut rng).expect("our key");

                let ours_shared = ours.diffie_hellman(theirs.public_key()).expect(&context);
                let oracle_shared = oracle_derive(&oracle, &their_der, &spki(ours.public_key()));
                assert_eq!(
                    ours_shared.as_bytes(),
                    oracle_shared,
                    "{context}: oracle key derives"
                );

                let oracle_with_ours =
                    oracle_derive(&oracle, &pkcs8(&ours), &spki(theirs.public_key()));
                assert_eq!(
                    ours_shared.as_bytes(),
                    oracle_with_ours,
                    "{context}: our key derives"
                );
            }
        }
    }
}

#[test]
fn oracle_reads_our_compressed_public_keys() {
    for oracle in oracles_or_skip("compressed points") {
        for curve in CURVES {
            let (theirs, their_der) = oracle_key(&oracle, curve);
            let ours = PrivateKey::generate(curve, &mut TestRng(7)).expect("our key");
            let compressed = ours.public_key().to_sec1(true);
            let point = [&[0u8][..], &compressed].concat();
            let body = [algorithm(curve), write_tlv(0x03, &point)].concat();
            let shared = oracle_derive(&oracle, &their_der, &write_tlv(0x30, &body));
            let expected = theirs
                .diffie_hellman(&PublicKey::from_sec1(curve, &compressed).expect("decodes"))
                .expect("shared");
            assert_eq!(shared, expected.as_bytes(), "{}: {curve:?}", oracle.version);
        }
    }
}
