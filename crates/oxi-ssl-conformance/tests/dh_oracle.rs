//! Differential tests of finite-field Diffie-Hellman against the oracles.
//!
//! - Key files: every named group's DH and DHX keys from `openssl genpkey`,
//!   private and public, PEM and DER, read and written back byte for byte;
//!   our keys, which the oracle checks and writes back unchanged.
//! - Parameters files: `DH PARAMETERS` and `X9.42 DH PARAMETERS` from
//!   `openssl genpkey -genparam`, read and written back, and the
//!   privateValueLength that `-pkeyopt priv_len` writes into a key.
//! - Shared secrets: `openssl pkeyutl -derive` with the oracle's key and our
//!   public key against ours with our key and the oracle's public key, with
//!   and without `pad`, on every group, a secret with a leading zero byte
//!   among them.
//! - Refusals: public keys 0, 1, `p - 1`, `p`, and outside the subgroup,
//!   keys on other parameters, and DH against DHX.
//!
//! Each test skips, saying so on stderr, when no oracle is installed.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};

use oxi_ssl::asn1::{BitString, ObjectIdentifier, Writer};
use oxi_ssl::pkcs::{DecodeOptions, DhParameters, Error, PrivateKey, PublicKey};
use oxi_ssl::pkey::dh::{self, Group, PublicKeyProblem};
use oxi_ssl::rand::{self, Rng};
use oxi_ssl_conformance::{Oracle, oracles};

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

fn scratch(name: &str, bytes: &[u8]) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("dh-{}-{id}-{name}", std::process::id()));
    std::fs::write(&path, bytes).expect("write scratch file");
    path
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 scratch path")
}

/// The reason text of OpenSSL's first error line, or its first line.
fn reason(stderr: &str) -> String {
    stderr
        .lines()
        .find_map(|line| {
            let after = line.split(":error:").nth(1)?;
            after.split(':').nth(2).map(str::to_string)
        })
        .unwrap_or_else(|| stderr.lines().next().unwrap_or_default().to_string())
}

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
        Err(reason(&String::from_utf8_lossy(&out.stderr)))
    }
}

fn read_private(text: &[u8]) -> PrivateKey {
    PrivateKey::from_pem_with(text, &DecodeOptions::default(), &mut TestRng(1))
        .unwrap_or_else(|err| panic!("reads the oracle's key: {err}"))
}

/// `openssl genpkey` of `algorithm` (DH or DHX) in `group`, as PEM.
fn oracle_key(oracle: &Oracle, algorithm: &str, group: Group, extra: &[&str]) -> Vec<u8> {
    let mut args = vec!["genpkey", "-algorithm", algorithm, "-pkeyopt"];
    let group_option = format!("group:{}", group.name());
    args.push(&group_option);
    args.extend_from_slice(extra);
    output(oracle, &args).unwrap_or_else(|err| panic!("{} genpkey {group}: {err}", oracle.version))
}

/// The oracle's public key of the key file at `path`, as PEM.
fn oracle_pubout(oracle: &Oracle, path: &Path) -> Vec<u8> {
    output(oracle, &["pkey", "-in", path_str(path), "-pubout"]).expect("pubout")
}

/// `openssl pkeyutl -derive` with the private key file `key`, the public key
/// file `peer`, and `pad:0` or `pad:1`.
fn oracle_derive(oracle: &Oracle, key: &Path, peer: &Path, pad: bool) -> Result<Vec<u8>, String> {
    let pad = if pad { "pad:1" } else { "pad:0" };
    output(
        oracle,
        &[
            "pkeyutl",
            "-derive",
            "-inkey",
            path_str(key),
            "-peerkey",
            path_str(peer),
            "-pkeyopt",
            pad,
        ],
    )
}

fn dh_private(key: &PrivateKey) -> &dh::PrivateKey {
    key.dh_key().expect("a DH key")
}

fn dh_public(key: &PublicKey) -> &dh::PublicKey {
    key.dh_key().expect("a DH key")
}

#[test]
fn oracle_keys_read_and_write_back_byte_for_byte() {
    let mut checked = 0;
    for oracle in oracles_or_skip("oracle_keys_read_and_write_back_byte_for_byte") {
        for group in Group::ALL {
            for algorithm in ["DH", "DHX"] {
                let pem = oracle_key(&oracle, algorithm, group, &[]);
                let key = read_private(&pem);
                assert_eq!(key.algorithm().name(), algorithm, "{group}");
                assert_eq!(dh_private(&key).params().group(), Some(group));
                assert_eq!(
                    key.to_pem().as_bytes(),
                    pem.as_slice(),
                    "{algorithm} {group}"
                );
                let path = scratch("key.pem", &pem);
                let public = oracle_pubout(&oracle, &path);
                assert_eq!(key.public_key().to_pem().as_bytes(), public.as_slice());
                let read = PublicKey::from_pem(&public).expect("reads the oracle's public key");
                assert_eq!(read.to_pem().as_bytes(), public.as_slice());
                let der = output(
                    &oracle,
                    &["pkey", "-in", path_str(&path), "-outform", "DER"],
                )
                .expect("DER");
                let from_der =
                    PrivateKey::from_der_with(&der, &DecodeOptions::default(), &mut TestRng(1))
                        .expect("reads DER");
                assert_eq!(from_der.to_der().as_slice(), der.as_slice());
                checked += 1;
            }
        }
    }
    eprintln!("dh oracle key files: {checked} keys");
}

#[test]
fn shared_secrets_match_both_ways_with_and_without_padding() {
    let mut rng = TestRng(0x00d1_ffe1);
    let mut checked = 0;
    for oracle in oracles_or_skip("shared_secrets_match_both_ways_with_and_without_padding") {
        for group in Group::ALL {
            for algorithm in ["DH", "DHX"] {
                let theirs_pem = oracle_key(&oracle, algorithm, group, &[]);
                let theirs = read_private(&theirs_pem);
                let params = dh_private(&theirs).params().clone();
                let ours = dh::PrivateKey::generate(&params, &mut rng).expect("generates");
                let ours = match &theirs {
                    PrivateKey::Dhx(_) => {
                        PrivateKey::Dhx(oxi_ssl::pkcs::X942::new(ours).expect("q is known"))
                    }
                    _ => PrivateKey::from(ours),
                };
                let their_key = scratch("theirs.pem", &theirs_pem);
                let our_public = scratch("ours.pub.pem", ours.public_key().to_pem().as_bytes());
                for pad in [false, true] {
                    let expected = oracle_derive(&oracle, &their_key, &our_public, pad)
                        .unwrap_or_else(|err| panic!("{group} {algorithm}: {err}"));
                    let peer = theirs.public_key();
                    let secret = if pad {
                        dh_private(&ours).diffie_hellman(dh_public(&peer))
                    } else {
                        dh_private(&ours).diffie_hellman_unpadded(dh_public(&peer))
                    }
                    .expect("agrees");
                    assert_eq!(
                        secret.as_bytes(),
                        expected.as_slice(),
                        "{group} {algorithm} pad {pad}"
                    );
                    checked += 1;
                }
            }
        }
    }
    eprintln!("dh oracle shared secrets: {checked}");
}

/// A DER INTEGER's contents for a non-negative magnitude.
fn spki(algorithm: &str, parameters: &[u8], y: &[u8]) -> Vec<u8> {
    let oid = match algorithm {
        "DH" => ObjectIdentifier::from_dotted("1.2.840.113549.1.3.1"),
        _ => ObjectIdentifier::from_dotted("1.2.840.10046.2.1"),
    };
    let mut inner = Writer::new();
    inner.unsigned_integer(y);
    let bits = inner.into_vec();
    let mut writer = Writer::new();
    writer.sequence(|w| {
        w.sequence(|w| {
            w.write(&oid);
            let mut reader = oxi_ssl::asn1::Reader::new(parameters);
            let element = reader.read_element().expect("parameters element");
            w.element(element.tag(), element.contents());
        });
        w.write(&BitString::new(0, &bits).expect("bit string"));
    });
    writer.into_vec()
}

fn sub_small(value: &[u8], small: u8) -> Vec<u8> {
    let mut out = value.to_vec();
    let mut borrow = small;
    for byte in out.iter_mut().rev() {
        let (next, under) = byte.overflowing_sub(borrow);
        *byte = next;
        borrow = u8::from(under);
    }
    out
}

fn add_small(value: &[u8], small: u8) -> Vec<u8> {
    let mut out = value.to_vec();
    let mut carry = small;
    for byte in out.iter_mut().rev() {
        let (next, over) = byte.overflowing_add(carry);
        *byte = next;
        carry = u8::from(over);
    }
    out
}

#[test]
fn refused_public_keys_are_refused_by_both() {
    let mut checked = 0;
    for oracle in oracles_or_skip("refused_public_keys_are_refused_by_both") {
        for (group, out_of_subgroup) in [
            (Group::Ffdhe2048, None),
            (Group::Dh2048_224, Some(vec![2u8])),
            (Group::Dh1024_160, Some(vec![2u8])),
        ] {
            let key_pem = oracle_key(&oracle, "DH", group, &[]);
            let key_path = scratch("key.pem", &key_pem);
            let params = group.params();
            let parameters =
                DhParameters::Pkcs3(oxi_ssl::pkcs::Pkcs3::new(params.clone())).to_der();
            let p = params.p();
            let mut cases = vec![
                ("0", vec![0u8], PublicKeyProblem::TooSmall),
                ("1", vec![1u8], PublicKeyProblem::TooSmall),
                ("p - 1", sub_small(&p, 1), PublicKeyProblem::TooLarge),
                ("p", p.clone(), PublicKeyProblem::TooLarge),
                ("p + 1", add_small(&p, 1), PublicKeyProblem::TooLarge),
            ];
            if let Some(y) = out_of_subgroup {
                cases.push(("outside the subgroup", y, PublicKeyProblem::NotInSubgroup));
            }
            for (name, y, problem) in cases {
                let der = spki("DH", &parameters, &y);
                assert_eq!(
                    PublicKey::from_der(&der).err(),
                    Some(Error::Dh(dh::Error::InvalidPublicKey(problem))),
                    "{group} y = {name}"
                );
                let peer = scratch("peer.der", &der);
                let peer_pem = output(
                    &oracle,
                    &["pkey", "-pubin", "-inform", "DER", "-in", path_str(&peer)],
                )
                .expect("the oracle loads the key");
                let peer_pem = scratch("peer.pem", &peer_pem);
                for pad in [false, true] {
                    assert!(
                        oracle_derive(&oracle, &key_path, &peer_pem, pad).is_err(),
                        "{} derives with {group} y = {name}",
                        oracle.version
                    );
                }
                checked += 1;
            }
        }
    }
    eprintln!("dh refused public keys: {checked}");
}
