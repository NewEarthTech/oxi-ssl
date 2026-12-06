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
use oxi_ssl::bignum::{Uint, prime};
use oxi_ssl::pkcs::{
    DecodeOptions, DhParameters, Error, KeyAlgorithm, Pkcs3, PrivateKey, PublicKey, X942,
};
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

/// A generator that hands out the same bytes for every draw, so that key
/// generation draws a chosen candidate.
struct Fixed(Vec<u8>);

impl Rng for Fixed {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        assert_eq!(dest.len(), self.0.len(), "a draw of the candidate's length");
        dest.copy_from_slice(&self.0);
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
            after.split(':').nth(3).map(str::to_string)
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

/// `a + b` for big-endian values of one length, one byte longer.
fn add_big(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; a.len() + 1];
    let mut carry = 0u16;
    for i in (0..a.len()).rev() {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i + 1] = sum as u8;
        carry = sum >> 8;
    }
    out[0] = carry as u8;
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
                DhParameters::Pkcs3(Pkcs3::new(params.clone()).expect("no q to drop")).to_der();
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

/// `openssl genpkey -genparam` of `algorithm` in `group`, as PEM.
fn oracle_parameters(oracle: &Oracle, algorithm: &str, group: Group) -> Vec<u8> {
    let group_option = format!("group:{}", group.name());
    output(
        oracle,
        &[
            "genpkey",
            "-genparam",
            "-algorithm",
            algorithm,
            "-pkeyopt",
            &group_option,
        ],
    )
    .unwrap_or_else(|err| panic!("{} genparam {group}: {err}", oracle.version))
}

#[test]
fn oracle_parameters_read_and_write_back_byte_for_byte() {
    let mut checked = 0;
    for oracle in oracles_or_skip("oracle_parameters_read_and_write_back_byte_for_byte") {
        for group in Group::ALL {
            for algorithm in ["DH", "DHX"] {
                let pem = oracle_parameters(&oracle, algorithm, group);
                let parameters = DhParameters::from_pem(&pem).expect("reads the parameters");
                assert_eq!(parameters.algorithm().name(), algorithm);
                assert_eq!(parameters.params().group(), Some(group));
                assert_eq!(
                    parameters.to_pem().as_bytes(),
                    pem.as_slice(),
                    "{algorithm} {group}"
                );
                checked += 1;
            }
        }
    }
    eprintln!("dh oracle parameters files: {checked}");
}

/// Wraps a DH key in the form of `algorithm`.
fn in_form(algorithm: &str, key: dh::PrivateKey) -> PrivateKey {
    match algorithm {
        "DHX" => PrivateKey::Dhx(X942::new(key).expect("q is known")),
        _ => PrivateKey::from(key),
    }
}

/// The bit length of big-endian `bytes`.
fn bit_length(bytes: &[u8]) -> usize {
    let bytes = &bytes[bytes.iter().take_while(|&&b| b == 0).count()..];
    bytes
        .first()
        .map_or(0, |&top| 8 * bytes.len() - top.leading_zeros() as usize)
}

#[test]
fn our_keys_pass_the_oracle_check_and_come_back_unchanged() {
    let mut rng = TestRng(0x0dd5_eed5);
    let mut checked = 0;
    for oracle in oracles_or_skip("our_keys_pass_the_oracle_check_and_come_back_unchanged") {
        for group in Group::ALL {
            for algorithm in ["DH", "DHX"] {
                let key = dh::PrivateKey::generate(&group.params(), &mut rng).expect("generates");
                assert!(bit_length(key.to_bytes().as_bytes()) <= group.default_private_bits());
                let key = in_form(algorithm, key);
                let pem = key.to_pem();
                let path = scratch("ours.pem", pem.as_bytes());
                output(
                    &oracle,
                    &["pkey", "-in", path_str(&path), "-check", "-noout"],
                )
                .unwrap_or_else(|err| {
                    panic!("{} checks {algorithm} {group}: {err}", oracle.version)
                });
                let rewritten = output(&oracle, &["pkey", "-in", path_str(&path)]).expect("pkey");
                assert_eq!(rewritten.as_slice(), pem.as_bytes(), "{algorithm} {group}");
                assert_eq!(
                    oracle_pubout(&oracle, &path),
                    key.public_key().to_pem().into_bytes()
                );
                checked += 1;
            }
        }
    }
    eprintln!("dh keys the oracle checks: {checked}");
}

/// The parameters a private value is drawn for in each case below: every
/// named group at its default length, and the FB parameters with q, which
/// draw below q whatever the length.
fn draw_cases() -> Vec<(String, dh::Params, usize)> {
    let (p, g, q) = fb_parameters();
    let mut cases: Vec<_> = Group::ALL
        .into_iter()
        .map(|group| {
            (
                group.name().to_string(),
                group.params(),
                group.default_private_bits(),
            )
        })
        .collect();
    let fb = dh::Params::new(&p, &g, Some(&q)).expect("FB parameters");
    cases.push(("FB".into(), fb, bit_length(&q)));
    cases
}

/// `M = min(2^bits, q)`, below which SP 800-56A Rev. 3, section 5.6.1.1.4,
/// draws a private value of `bits` bits.
fn draw_bound(params: &dh::Params, bits: usize) -> Uint {
    let q = Uint::from_be_bytes(&params.q().expect("q"));
    if bits >= q.bits_vartime() {
        return q;
    }
    let mut bytes = vec![0u8; bits / 8 + 1];
    bytes[0] = 1 << (bits % 8);
    Uint::from_be_bytes(&bytes)
}

/// `value` big-endian at `len` bytes.
fn be(value: &Uint, len: usize) -> Vec<u8> {
    value.to_be_bytes(len).expect("fits")
}

/// The largest candidate the draw keeps, `M - 2`, gives the largest private
/// value, `M - 1`, and the next, `M - 1`, is never kept: in every named
/// group that value has exactly the default length, and with the FB
/// parameters it is q - 1.
#[test]
fn the_largest_candidate_gives_the_largest_private_value() {
    for (name, params, bits) in draw_cases() {
        let bound = draw_bound(&params, bits);
        let candidate = |less: u64| {
            let mut c = bound.clone();
            c.sub_assign(&Uint::from_u64(less, 1));
            Fixed(be(&c, bits.div_ceil(8)))
        };
        let key = dh::PrivateKey::generate(&params, &mut candidate(2)).expect("kept");
        let mut largest = bound.clone();
        largest.sub_assign(&Uint::one(1));
        assert_eq!(
            key.to_bytes().as_bytes(),
            be(&largest, params.size()),
            "{name}"
        );
        assert_eq!(
            dh::PrivateKey::generate(&params, &mut candidate(1)).err(),
            Some(dh::Error::RandomnessRejected),
            "{name}"
        );
    }
}

/// Of our private values, the share whose length is that of `M - 1` is
/// close to what a uniform draw from `[1, M - 1]` gives, `(M - 2^(L - 1)) /
/// (M - 1)` for that length `L`: about a half in every named group but
/// `dh_2048_224`, whose q lies just above 2^223, and about a fifth with the
/// FB parameters. A draw one bit short never reaches that length.
#[test]
fn private_value_lengths_follow_the_draw() {
    let mut rng = TestRng(0x1e57_17e5);
    for (name, params, bits) in draw_cases() {
        let draws = if name == "FB" { 256 } else { 64 };
        let bound = draw_bound(&params, bits);
        let mut largest = bound.clone();
        largest.sub_assign(&Uint::one(1));
        let top = largest.bits_vartime();
        let fraction = top_fraction(&bound, top);
        let mut at_top = 0usize;
        for _ in 0..draws {
            let key = dh::PrivateKey::generate(&params, &mut rng).expect("generates");
            let length = bit_length(key.to_bytes().as_bytes());
            assert!(length <= top, "{name}: {length}");
            at_top += usize::from(length == top);
        }
        let mean = draws as f64 * fraction;
        let spread = 4.0 * (mean * (1.0 - fraction)).sqrt() + 1.0;
        assert!(
            (at_top as f64 - mean).abs() <= spread,
            "{name}: {at_top} of {draws} at {top} bits, {mean:.1} expected"
        );
    }
}

/// `(M - 2^(top - 1)) / (M - 1)`, the share of `[1, M - 1]` whose length
/// is `top`, the length of `M - 1`, to within a double's precision.
fn top_fraction(bound: &Uint, top: usize) -> f64 {
    let bytes = be(bound, (top + 1).div_ceil(8) + 1);
    let scaled = bytes
        .iter()
        .fold(0f64, |acc, &byte| acc * 256.0 + f64::from(byte))
        / 2f64.powi(top as i32);
    (scaled - 0.5) / scaled
}

#[test]
fn generated_lengths_match_the_oracle() {
    for oracle in oracles_or_skip("generated_lengths_match_the_oracle") {
        for group in [Group::Ffdhe2048, Group::Modp1536, Group::Dh2048_256] {
            let mut longest = 0;
            for _ in 0..24 {
                let key = read_private(&oracle_key(&oracle, "DH", group, &[]));
                longest = longest.max(bit_length(dh_private(&key).to_bytes().as_bytes()));
            }
            assert_eq!(
                longest,
                group.default_private_bits(),
                "{} {group}",
                oracle.version
            );
        }
    }
}

#[test]
fn private_lengths_are_bounded_and_written_as_the_oracle_writes_them() {
    let mut rng = TestRng(0x00b1_75b1);
    for oracle in
        oracles_or_skip("private_lengths_are_bounded_and_written_as_the_oracle_writes_them")
    {
        for (group, bits, allowed) in [
            (Group::Ffdhe2048, 223, false),
            (Group::Ffdhe2048, 224, true),
            (Group::Ffdhe2048, 300, true),
            (Group::Ffdhe2048, 2047, true),
            (Group::Ffdhe2048, 2048, false),
            (Group::Modp1536, 191, false),
            (Group::Modp1536, 192, true),
            (Group::Dh1024_160, 159, false),
            (Group::Dh1024_160, 160, true),
            (Group::Dh1024_160, 161, false),
            (Group::Dh2048_256, 224, true),
            (Group::Dh2048_256, 256, true),
            (Group::Ffdhe8192, 399, false),
            (Group::Ffdhe8192, 400, true),
        ] {
            let option = format!("priv_len:{bits}");
            let theirs = output(
                &oracle,
                &[
                    "genpkey",
                    "-algorithm",
                    "DH",
                    "-pkeyopt",
                    &format!("group:{}", group.name()),
                    "-pkeyopt",
                    &option,
                ],
            );
            let ours = dh::PrivateKey::generate_with_private_bits(&group.params(), bits, &mut rng);
            assert_eq!(theirs.is_ok(), allowed, "{} {group} {bits}", oracle.version);
            assert_eq!(ours.is_ok(), allowed, "{group} {bits}");
            let (theirs, ours) = match (theirs, ours) {
                (Ok(theirs), Ok(ours)) => (theirs, ours),
                (_, ours) => {
                    assert_eq!(ours.err(), Some(dh::Error::InvalidPrivateLength));
                    continue;
                }
            };
            let read = read_private(&theirs);
            let PrivateKey::Dh(form) = &read else {
                panic!("a DH key");
            };
            assert_eq!(form.private_value_length(), Some(bits as u32));
            assert_eq!(read.to_pem().as_bytes(), theirs.as_slice());
            assert!(bit_length(ours.to_bytes().as_bytes()) <= bits);
            let ours = PrivateKey::Dh(
                Pkcs3::new(ours)
                    .and_then(|form| form.with_private_value_length(bits as u32))
                    .expect("fits"),
            );
            let path = scratch("ours.pem", ours.to_pem().as_bytes());
            output(
                &oracle,
                &["pkey", "-in", path_str(&path), "-check", "-noout"],
            )
            .expect("checks");
            let rewritten = output(&oracle, &["pkey", "-in", path_str(&path)]).expect("pkey");
            assert_eq!(rewritten.as_slice(), ours.to_pem().as_bytes());
            assert_eq!(
                oracle_pubout(&oracle, &path),
                ours.public_key().to_pem().into_bytes()
            );
        }
    }
}

/// The FB parameters of the ACVP KAS-FFC vectors (a 2048-bit p with a
/// 224-bit q), which are no named group.
fn fb_parameters() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let records = oxi_ssl_conformance::kat::load("acvp/kas-ffc-ssc.kat").expect("vectors");
    let record = records
        .iter()
        .find(|record| record.get("domainParameterGenerationMode") == Some("FB"))
        .expect("an FB group");
    let field = |name: &str| record.bytes(name).expect("hex");
    (field("p"), field("g"), field("q"))
}

#[test]
fn explicit_parameters_work_both_ways() {
    let (p, g, q) = fb_parameters();
    let mut rng = TestRng(0x0e7b_11c1);
    for oracle in oracles_or_skip("explicit_parameters_work_both_ways") {
        for (algorithm, params) in [
            (
                "DHX",
                dh::Params::new(&p, &g, Some(&q)).expect("FB parameters"),
            ),
            (
                "DH",
                dh::Params::new(&p, &g, None).expect("FB parameters without q"),
            ),
        ] {
            assert_eq!(params.group(), None);
            let parameters = match algorithm {
                "DHX" => DhParameters::X942(X942::new(params.clone()).expect("has q")),
                _ => DhParameters::Pkcs3(Pkcs3::new(params.clone()).expect("no q")),
            };
            let path = scratch("params.pem", parameters.to_pem().as_bytes());
            let rewritten = output(&oracle, &["pkeyparam", "-in", path_str(&path)]).expect("reads");
            assert_eq!(rewritten, parameters.to_pem().into_bytes());
            let theirs_pem =
                output(&oracle, &["genpkey", "-paramfile", path_str(&path)]).expect("generates");
            let theirs = read_private(&theirs_pem);
            assert_eq!(theirs.to_pem().as_bytes(), theirs_pem.as_slice());
            let ours = in_form(
                algorithm,
                dh::PrivateKey::generate(&params, &mut rng).expect("generates"),
            );
            // Without q, OpenSSL's private values have exactly two bits less
            // than p, and ours do too; with q they are below q.
            let lengths =
                [&theirs, &ours].map(|key| bit_length(dh_private(key).to_bytes().as_bytes()));
            match algorithm {
                "DH" => assert_eq!(lengths, [2046, 2046]),
                _ => assert!(lengths.iter().all(|&bits| bits <= 224)),
            }
            let their_key = scratch("theirs.pem", &theirs_pem);
            let our_public = scratch("ours.pub.pem", ours.public_key().to_pem().as_bytes());
            for pad in [false, true] {
                let expected =
                    oracle_derive(&oracle, &their_key, &our_public, pad).expect("derives");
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
                    "{algorithm} pad {pad}"
                );
            }
        }
    }
}

#[test]
fn a_secret_with_a_leading_zero_byte_is_padded_as_the_oracle_pads_it() {
    let mut rng = TestRng(0x2e70_2e70);
    for oracle in
        oracles_or_skip("a_secret_with_a_leading_zero_byte_is_padded_as_the_oracle_pads_it")
    {
        let theirs_pem = oracle_key(&oracle, "DH", Group::Ffdhe2048, &[]);
        let theirs = read_private(&theirs_pem);
        let peer = theirs.public_key();
        let ours = (0..4096)
            .map(|_| {
                dh::PrivateKey::generate(&Group::Ffdhe2048.params(), &mut rng).expect("generates")
            })
            .find(|key| {
                key.diffie_hellman(dh_public(&peer))
                    .expect("agrees")
                    .as_bytes()[0]
                    == 0
            })
            .expect("one secret in 256 starts with a zero byte");
        let their_key = scratch("theirs.pem", &theirs_pem);
        let ours = PrivateKey::from(ours);
        let our_public = scratch("ours.pub.pem", ours.public_key().to_pem().as_bytes());
        let padded = oracle_derive(&oracle, &their_key, &our_public, true).expect("derives");
        let unpadded = oracle_derive(&oracle, &their_key, &our_public, false).expect("derives");
        assert_eq!(padded.len(), 256);
        assert!(unpadded.len() < 256);
        let key = dh_private(&ours);
        assert_eq!(
            key.diffie_hellman(dh_public(&peer))
                .expect("agrees")
                .as_bytes(),
            padded
        );
        assert_eq!(
            key.diffie_hellman_unpadded(dh_public(&peer))
                .expect("agrees")
                .as_bytes(),
            unpadded
        );
    }
}

#[test]
fn keys_on_other_parameters_are_refused_by_both() {
    let mut rng = TestRng(0x0001_d1ff);
    for oracle in oracles_or_skip("keys_on_other_parameters_are_refused_by_both") {
        let key_pem = oracle_key(&oracle, "DH", Group::Ffdhe2048, &[]);
        let key = read_private(&key_pem);
        let key_path = scratch("key.pem", &key_pem);
        let other_group = PrivateKey::from(
            dh::PrivateKey::generate(&Group::Ffdhe3072.params(), &mut rng).expect("generates"),
        );
        let other_generator = {
            let p = Group::Ffdhe2048.params().p();
            let params = dh::Params::new(&p, &[4], None).expect("g = 4");
            PrivateKey::from(dh::PrivateKey::generate(&params, &mut rng).expect("generates"))
        };
        for (name, peer) in [("ffdhe3072", other_group), ("g = 4", other_generator)] {
            let public = peer.public_key();
            assert_eq!(
                dh_private(&key).diffie_hellman(dh_public(&public)).err(),
                Some(dh::Error::ParameterMismatch),
                "{name}"
            );
            let path = scratch("peer.pem", public.to_pem().as_bytes());
            let refused = oracle_derive(&oracle, &key_path, &path, false).expect_err(name);
            assert!(
                refused.contains("mismatching domain parameters"),
                "{name}: {refused}"
            );
        }
        // A DH key against a DHX key of the same group: the oracle refuses the
        // key types; the DH module, which has no key types, sees the same
        // parameters, so a caller that reads key files must compare the
        // algorithms, as OpenSSL does.
        let dhx = PrivateKey::Dhx(
            X942::new(
                dh::PrivateKey::generate(&Group::Ffdhe2048.params(), &mut rng).expect("generates"),
            )
            .expect("q is known"),
        );
        let path = scratch("dhx.pem", dhx.public_key().to_pem().as_bytes());
        let refused = oracle_derive(&oracle, &key_path, &path, false).expect_err("DH against DHX");
        assert!(refused.contains("does not match type"), "{refused}");
        assert_ne!(key.algorithm(), dhx.algorithm());
    }
}

/// A DER DHParameter or DomainParameters from big-endian magnitudes, the
/// optional fields as two's-complement INTEGER contents.
fn parameters_der(fields: &[&[u8]], signed: &[&[u8]]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.sequence(|w| {
        for field in fields {
            w.unsigned_integer(field);
        }
        for field in signed {
            w.integer(field);
        }
    });
    writer.into_vec()
}

#[test]
fn parameters_are_checked_on_load_where_the_oracle_checks_them_later() {
    let ffdhe = Group::Ffdhe2048.params();
    let p = ffdhe.p();
    let (fb_p, fb_g, fb_q) = fb_parameters();
    let mut odd_10001 = vec![0u8; 1251];
    odd_10001[0] = 1;
    odd_10001[1250] = 1;
    let small_prime = [0x7f; 16];
    let fb_q_plus_2 = add_small(&fb_q, 2);
    // A named group's p and g with a q that is not its own are no named
    // group, and that q does not divide p - 1.
    let dh224 = Group::Dh2048_224.params();
    let (dh224_p, dh224_g) = (dh224.p(), dh224.g());
    let dh224_q_plus_2 = add_small(&dh224.q().expect("q"), 2);
    let ffdhe_q_plus_2 = add_small(&ffdhe.q().expect("q"), 2);
    // 2 q is even, divides p - 1, and g^(2 q) = 1: only its parity is wrong.
    let fb_2q = add_big(&fb_q, &fb_q);
    let p_minus_1 = sub_small(&p, 1);
    let p_plus_1 = add_small(&p, 1);
    use dh::Error as D;
    let cases: Vec<(&str, &str, Vec<u8>, Error)> = vec![
        (
            "p even",
            "DH",
            parameters_der(&[&p_plus_1, &[2]], &[]),
            Error::Dh(D::InvalidModulus),
        ),
        (
            "p 127 bits",
            "DH",
            parameters_der(&[&small_prime, &[3]], &[]),
            Error::Dh(D::ModulusTooSmall),
        ),
        (
            "p 10001 bits",
            "DH",
            parameters_der(&[&odd_10001, &[2]], &[]),
            Error::Dh(D::ModulusTooLarge),
        ),
        (
            "g = 0",
            "DH",
            parameters_der(&[&p, &[0]], &[]),
            Error::Dh(D::InvalidGenerator),
        ),
        (
            "g = 1",
            "DH",
            parameters_der(&[&p, &[1]], &[]),
            Error::Dh(D::InvalidGenerator),
        ),
        (
            "g = p - 1",
            "DH",
            parameters_der(&[&p, &p_minus_1], &[]),
            Error::Dh(D::InvalidGenerator),
        ),
        (
            "g = p",
            "DH",
            parameters_der(&[&p, &p], &[]),
            Error::Dh(D::InvalidGenerator),
        ),
        (
            "g negative",
            "DH",
            parameters_der(&[&p], &[&[0xfe]]),
            Error::InvalidParameters,
        ),
        (
            "privateValueLength 2^31",
            "DH",
            parameters_der(&[&p, &[2], &[0x80, 0, 0, 0]], &[]),
            Error::InvalidParameters,
        ),
        (
            "privateValueLength -1",
            "DH",
            parameters_der(&[&p, &[2]], &[&[0xff]]),
            Error::InvalidParameters,
        ),
        (
            "q not dividing p - 1",
            "DHX",
            parameters_der(&[&fb_p, &fb_g, &fb_q_plus_2], &[]),
            Error::Dh(D::InvalidSubgroupOrder),
        ),
        (
            "ffdhe2048 with q + 2",
            "DHX",
            parameters_der(&[&p, &[2], &ffdhe_q_plus_2], &[]),
            Error::Dh(D::InvalidSubgroupOrder),
        ),
        (
            "dh_2048_224 with q + 2",
            "DHX",
            parameters_der(&[&dh224_p, &dh224_g, &dh224_q_plus_2], &[]),
            Error::Dh(D::InvalidSubgroupOrder),
        ),
        (
            "q even (2 q)",
            "DHX",
            parameters_der(&[&fb_p, &fb_g, &fb_2q], &[]),
            Error::Dh(D::InvalidSubgroupOrder),
        ),
        (
            "q = 1",
            "DHX",
            parameters_der(&[&fb_p, &fb_g, &[1]], &[]),
            Error::Dh(D::InvalidSubgroupOrder),
        ),
        (
            "q above p",
            "DHX",
            parameters_der(&[&fb_p, &fb_g, &add_small(&fb_p, 2)], &[]),
            Error::Dh(D::InvalidSubgroupOrder),
        ),
        (
            "g of another order",
            "DHX",
            parameters_der(&[&fb_p, &[2], &fb_q], &[]),
            Error::Dh(D::InvalidGenerator),
        ),
        (
            "j not (p - 1) / q",
            "DHX",
            parameters_der(&[&fb_p, &fb_g, &fb_q, &[5]], &[]),
            Error::InvalidParameters,
        ),
    ];
    let mut checked = 0;
    let oracles =
        oracles_or_skip("parameters_are_checked_on_load_where_the_oracle_checks_them_later");
    for (name, algorithm, der, error) in cases {
        let read = match algorithm {
            "DH" => DhParameters::from_pkcs3_der(&der),
            _ => DhParameters::from_x942_der(&der),
        };
        assert_eq!(read.err(), Some(error), "{name}");
        for oracle in &oracles {
            // The oracle loads every one of these but the privateValueLength
            // beyond 31 bits, and refuses them at key generation or under
            // -check.
            let label = match algorithm {
                "DH" => "DH PARAMETERS",
                _ => "X9.42 DH PARAMETERS",
            };
            let path = scratch("params.pem", oxi_ssl::pem::encode(label, &der).as_bytes());
            let loaded = output(oracle, &["pkeyparam", "-in", path_str(&path), "-noout"]);
            // 4.1 refuses a negative g on load; 3.5 loads it.
            let refused_on_load = match name {
                "privateValueLength 2^31" => true,
                "g negative" => oracle.at_least(4, 0),
                _ => false,
            };
            assert_eq!(
                loaded.is_err(),
                refused_on_load,
                "{} {name}",
                oracle.version
            );
            if !refused_on_load {
                let check = output(
                    oracle,
                    &["pkeyparam", "-in", path_str(&path), "-check", "-noout"],
                );
                let keygen = output(
                    oracle,
                    &[
                        "genpkey",
                        "-paramfile",
                        path_str(&path),
                        "-out",
                        "/dev/null",
                    ],
                );
                eprintln!(
                    "{} {name}: -check {}, genpkey {}",
                    oracle.version,
                    check.map_or_else(|err| err, |_| "ok".into()),
                    keygen.map_or_else(|err| err, |_| "ok".into())
                );
            }
        }
        checked += 1;
    }
    eprintln!("dh parameters refused on load: {checked}");
}

#[test]
fn x942_extras_come_back_as_read() {
    let (fb_p, fb_g, fb_q) = fb_parameters();
    let ffdhe = Group::Ffdhe2048.params();
    let (p2, g2, q2) = (ffdhe.p(), ffdhe.g(), ffdhe.q().expect("q"));
    // FB parameters with validationParms; ffdhe2048 with j = (p - 1) / q = 2
    // and validationParms.
    let cases = [
        (fb_p.as_slice(), fb_g.as_slice(), fb_q.as_slice(), None),
        (p2.as_slice(), g2.as_slice(), q2.as_slice(), Some(2u64)),
    ];
    for oracle in oracles_or_skip("x942_extras_come_back_as_read") {
        for (p, g, q, j) in cases {
            let seed = [0x5eu8; 28];
            let mut writer = Writer::new();
            writer.sequence(|w| {
                w.unsigned_integer(p);
                w.unsigned_integer(g);
                w.unsigned_integer(q);
                if let Some(j) = j {
                    w.write(&j);
                }
                w.sequence(|w| {
                    w.write(&BitString::new(0, &seed).expect("seed"));
                    w.write(&7u64);
                });
            });
            let der = writer.into_vec();
            let parameters =
                DhParameters::from_x942_der(&der).expect("reads j and validationParms");
            assert_eq!(parameters.to_der(), der);
            let ours = oxi_ssl::pem::encode("X9.42 DH PARAMETERS", &der);
            let path = scratch("params.pem", ours.as_bytes());
            let pem = output(&oracle, &["pkeyparam", "-in", path_str(&path)])
                .expect("the oracle reads it");
            assert_eq!(parameters.to_pem().into_bytes(), pem);
            let path = scratch("params.pem", &pem);
            let key_pem =
                output(&oracle, &["genpkey", "-paramfile", path_str(&path)]).expect("keygen");
            let key = read_private(&key_pem);
            assert_eq!(key.to_pem().as_bytes(), key_pem.as_slice());
            let key_path = scratch("key.pem", &key_pem);
            assert_eq!(
                oracle_pubout(&oracle, &key_path),
                key.public_key().to_pem().into_bytes()
            );
        }
    }
}

/// `2^((p - 1) / 61) mod p` for the FB parameters' `p`: an element of order
/// 61, which divides `(p - 1) / q`, so that a private value of 61 gives a
/// shared secret of 1 (computed with Python's `pow`).
const ORDER_61: &str = concat!(
    "900e9309a0f314d87d01e9733eefbb150e5ca7bb315ff123ce021b2b92d9d54b",
    "124cd3a85ade7823602fec682aaeb09d40f9bb54a835be144c4cf86c914b8ddb",
    "086f18bb4b4ebdcdb2d8b975fcc2caaa4a506ea84647e5d1ed9dbc27712396c8",
    "747aa9d94a309d8dc6d2c127c672bf171d280e12e5ebc1780bd0040da263ee78",
    "2d74cbfa872e36b7446ab0882b4f7ad067693755d221a1d27357422c6852fb51",
    "ad46f54dc039f801168caffb265e13ce9bafcc1c4c3dbec4abffae778b9a178d",
    "b0655756d9f4f155b13fe5d3af8713778f1ecf1f2d3ff4f27344e4f3a8b7199d",
    "c1e1d3247183ee9d64612e635aeb59efd312b251958902cf58e2f9396e6674ce",
);

/// SP 800-56A Rev. 3, section 5.7.1.1, step 2 refuses `Z <= 1` and `Z =
/// p - 1`. Parameters without q check a peer's key for its range only, so
/// with a private value of 61 the element of order 61 gives `Z = 1`, and its
/// negation, of order 122, gives `Z = (-1)^61 = p - 1`.
#[test]
fn degenerate_shared_secrets_are_refused_by_both() {
    let (p, g, _) = fb_parameters();
    let params = dh::Params::new(&p, &g, None).expect("FB parameters without q");
    let order_61 = oxi_ssl_conformance::hex(ORDER_61).expect("hex");
    let mut order_122 = Uint::from_be_bytes(&p);
    order_122.sub_assign(&Uint::from_be_bytes(&order_61));
    let oracles = oracles_or_skip("degenerate_shared_secrets_are_refused_by_both");
    for (name, y) in [("Z = 1", order_61), ("Z = p - 1", be(&order_122, p.len()))] {
        let peer = dh::PublicKey::new(&params, &y).expect("in range, and no q to test it against");
        let key = dh::PrivateKey::from_bytes(&params, &[61]).expect("in range");
        assert_eq!(
            key.diffie_hellman(&peer).err(),
            Some(dh::Error::InvalidSharedSecret),
            "{name}"
        );
        assert_eq!(
            key.diffie_hellman_unpadded(&peer).err(),
            Some(dh::Error::InvalidSharedSecret),
            "{name}"
        );
        let key_path = scratch("x61.pem", PrivateKey::from(key).to_pem().as_bytes());
        let peer_path = scratch("peer.pem", PublicKey::from(peer).to_pem().as_bytes());
        for oracle in &oracles {
            for pad in [false, true] {
                let refused = oracle_derive(oracle, &key_path, &peer_path, pad).expect_err(name);
                assert!(refused.contains("invalid secret"), "{name}: {refused}");
            }
        }
    }
}

/// Private values for parameters without q have 160 bits at least, twice
/// `dh_1024_160`'s 80-bit strength; OpenSSL allows down to 1 bit
/// (docs/research/dh-oracle.md).
#[test]
fn private_values_without_q_have_160_bits_at_least() {
    let (p, g, _) = fb_parameters();
    let params = dh::Params::new(&p, &g, None).expect("FB parameters without q");
    let mut rng = TestRng(0x0160_0160);
    assert_eq!(
        dh::PrivateKey::generate_with_private_bits(&params, 159, &mut rng).err(),
        Some(dh::Error::InvalidPrivateLength)
    );
    let key = dh::PrivateKey::generate_with_private_bits(&params, 160, &mut rng).expect("160");
    assert_eq!(bit_length(key.to_bytes().as_bytes()), 160);
}

/// Two 300-bit primes `r` and `s` whose product `p` is 3 mod 4 with
/// `(p - 1) / 2` divisible by 3, a `g` of order 3 (a cube root of 1 mod `r`,
/// 1 mod `s`), and a `y` that is a quadratic non-residue mod each, so that
/// the Jacobi symbol `(y / p)` is 1 while `y^((p - 1) / 2)` is not 1. Made
/// with Python's `random.seed(20261205)`, `pow`, and the Chinese remainder
/// theorem.
const COMPOSITE_R: &str = concat!(
    "0b1bb9054543dd8b1cc983fe6e8f9dda73bff68f8995c0f75bcab34b0accda89",
    "0898532a47d5",
);
const COMPOSITE_S: &str = concat!(
    "0a13030f98662df2f1109d8356c55daccd7dc47169931fff5a9058fc960346d7",
    "a6782579608b",
);
const COMPOSITE_G: &str = concat!(
    "543a2162f49d8ed56b488c4251371dfbbc40995d1774357dd907ced8bd84b1f2",
    "ac9dfbd329b2baaf7623462f51917e6f74bf15557a676e1f5b641bddcc42318d",
    "17d85281ad96eee76f8f6c",
);
const COMPOSITE_Y: &str = concat!(
    "40d31f2a01aee285737502c077ba82678f486f8c721da478186c8177122f2f03",
    "37224708e184742afca4bb8fc59e15fc5fb97d19216b8027dbf698d665f64cce",
    "7dbccb837d44738aa88f8e",
);

/// The composite case's `(p, g, q, y)`, with `p = r s` and `q = (p - 1) /
/// 2`, after checking that `r` and `s` are prime.
fn composite_parameters() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let factor = |hex| Uint::from_be_bytes(&oxi_ssl_conformance::hex(hex).expect("hex"));
    let (r, s) = (factor(COMPOSITE_R), factor(COMPOSITE_S));
    for value in [&r, &s] {
        let probable = prime::is_probable_prime(value, &mut TestRng(3)).expect("rng");
        assert!(bool::from(probable));
    }
    let product = r.mul(&s);
    let p = be(&product, product.bits_vartime().div_ceil(8));
    let mut halved = vec![0u8; p.len()];
    let mut carry = 0;
    for (out, byte) in halved.iter_mut().zip(&p) {
        *out = (byte >> 1) | carry;
        carry = byte << 7;
    }
    let hex = |hex| oxi_ssl_conformance::hex(hex).expect("hex");
    (p, hex(COMPOSITE_G), halved, hex(COMPOSITE_Y))
}

/// X9.42 parameters whose `p = 2 q + 1` is composite pass every check that
/// loading makes, which leaves out primality, so a key's subgroup test must
/// not lean on Euler's criterion there: `(y / p) = 1` while `y^q` is not 1.
/// Both oracles refuse the key at agreement, and the DH module refuses it,
/// computing `y^q`.
#[test]
fn a_key_on_a_composite_p_of_safe_prime_shape_is_refused_by_both() {
    let (p, g, q, y) = composite_parameters();
    let p_value = Uint::from_be_bytes(&p);
    assert_eq!(Uint::from_be_bytes(&y).jacobi_vartime(&p_value), Some(1));
    let params = dh::Params::new(&p, &g, Some(&q)).expect("loads without a primality test");
    assert_eq!(params.group(), None);
    let not_in_subgroup = dh::Error::InvalidPublicKey(PublicKeyProblem::NotInSubgroup);
    assert_eq!(dh::PublicKey::new(&params, &y).err(), Some(not_in_subgroup));
    let parameters = DhParameters::X942(X942::new(params.clone()).expect("q")).to_der();
    let peer = spki("DHX", &parameters, &y);
    assert_eq!(
        PublicKey::from_der(&peer).err(),
        Some(Error::Dh(not_in_subgroup))
    );
    let key = PrivateKey::Dhx(
        X942::new(dh::PrivateKey::from_bytes(&params, &[1]).expect("x = 1")).expect("q"),
    );
    let key_path = scratch("composite.pem", key.to_pem().as_bytes());
    let peer_path = scratch(
        "composite-peer.pem",
        oxi_ssl::pem::encode("PUBLIC KEY", &peer).as_bytes(),
    );
    for oracle in oracles_or_skip("a_key_on_a_composite_p_of_safe_prime_shape_is_refused_by_both") {
        for pad in [false, true] {
            let refused =
                oracle_derive(&oracle, &key_path, &peer_path, pad).expect_err("y outside");
            eprintln!("{} pad {pad}: {refused}", oracle.version);
            assert!(refused.contains("invalid"), "{}: {refused}", oracle.version);
        }
    }
}

/// [`dh::Params::check`] against `openssl pkeyparam -check`: the FB
/// parameters pass; with `q' = 61 q`, which divides `p - 1` with `g^q' =
/// 1` but is composite, and without q, when `p` is not a safe prime, they
/// fail; so does the composite `p` of safe-prime shape.
#[test]
fn parameter_checks_agree_with_the_oracle() {
    let (fb_p, fb_g, fb_q) = fb_parameters();
    let times_61 = Uint::from_be_bytes(&fb_q).mul(&Uint::from_u64(61, 1));
    let fb_q61 = be(&times_61, times_61.bits_vartime().div_ceil(8));
    let (comp_p, comp_g, comp_q, _) = composite_parameters();
    use dh::Error as D;
    let cases = [
        ("FB", Some(&fb_q), &fb_p, &fb_g, Ok(())),
        (
            "FB, q' = 61 q",
            Some(&fb_q61),
            &fb_p,
            &fb_g,
            Err(D::InvalidSubgroupOrder),
        ),
        ("FB without q", None, &fb_p, &fb_g, Err(D::InvalidModulus)),
        (
            "composite p",
            Some(&comp_q),
            &comp_p,
            &comp_g,
            Err(D::InvalidModulus),
        ),
    ];
    let oracles = oracles_or_skip("parameter_checks_agree_with_the_oracle");
    let mut rng = TestRng(0xc4ec_c4ec);
    for (name, q, p, g, expected) in cases {
        let params = dh::Params::new(p, g, q.map(Vec::as_slice)).expect("loads");
        assert_eq!(params.check(&mut rng), expected, "{name}");
        let parameters = match q {
            Some(_) => DhParameters::X942(X942::new(params).expect("q")),
            None => DhParameters::Pkcs3(Pkcs3::new(params).expect("no q")),
        };
        let path = scratch("check.pem", parameters.to_pem().as_bytes());
        for oracle in &oracles {
            let verdict = output(
                oracle,
                &["pkeyparam", "-in", path_str(&path), "-check", "-noout"],
            );
            eprintln!(
                "{} {name}: {}",
                oracle.version,
                verdict.as_ref().map_or_else(Clone::clone, |_| "ok".into())
            );
            assert_eq!(verdict.is_ok(), expected.is_ok(), "{}", oracle.version);
        }
    }
}

/// A key on parameters whose q is no named group's keeps q through a key
/// file: the conversion picks DHX, and PKCS #3 refuses the parameters.
/// Dropping q would let a peer's key of order 61 through, and its shared
/// secret would show the private value mod 61 (Lim and Lee, 1997). A named
/// group's key stays DH, since a reader finds q from `p` and `g`.
#[test]
fn keys_on_parameters_with_an_unnamed_q_keep_it_in_their_files() {
    let (p, g, q) = fb_parameters();
    let params = dh::Params::new(&p, &g, Some(&q)).expect("FB parameters");
    let order_61 = oxi_ssl_conformance::hex(ORDER_61).expect("hex");
    let not_in_subgroup = Some(dh::Error::InvalidPublicKey(PublicKeyProblem::NotInSubgroup));
    assert_eq!(
        dh::PublicKey::new(&params, &order_61).err(),
        not_in_subgroup
    );
    assert_eq!(
        Pkcs3::new(params.clone()).err(),
        Some(Error::InvalidParameters)
    );
    let mut rng = TestRng(0x0d5c_0d5c);
    let key = dh::PrivateKey::generate(&params, &mut rng).expect("generates");
    let public = PublicKey::from(key.public_key().clone());
    let file = PrivateKey::from(key);
    assert_eq!(
        (file.algorithm(), public.algorithm()),
        (KeyAlgorithm::Dhx, KeyAlgorithm::Dhx)
    );
    let read = PrivateKey::from_der_with(&file.to_der(), &DecodeOptions::default(), &mut rng)
        .expect("reads");
    let read_public = PublicKey::from_der(&public.to_der()).expect("reads");
    for read_params in [dh_private(&read).params(), dh_public(&read_public).params()] {
        assert_eq!(read_params, &params);
        assert_eq!(
            dh::PublicKey::new(read_params, &order_61).err(),
            not_in_subgroup
        );
    }
    let named = PrivateKey::from(
        dh::PrivateKey::generate(&Group::Dh2048_224.params(), &mut rng).expect("generates"),
    );
    assert_eq!(named.algorithm(), KeyAlgorithm::Dh);
    let path = scratch("fb-dhx.pem", file.to_pem().as_bytes());
    for oracle in oracles_or_skip("keys_on_parameters_with_an_unnamed_q_keep_it_in_their_files") {
        output(
            &oracle,
            &["pkey", "-in", path_str(&path), "-check", "-noout"],
        )
        .unwrap_or_else(|err| panic!("{} checks the key: {err}", oracle.version));
        let rewritten = output(&oracle, &["pkey", "-in", path_str(&path)]).expect("pkey");
        assert_eq!(rewritten, file.to_pem().as_bytes(), "{}", oracle.version);
    }
}

#[test]
fn a_private_value_length_of_zero_is_dropped_as_the_oracle_drops_it() {
    let p = Group::Ffdhe2048.params().p();
    let with_zero = parameters_der(&[&p, &[2], &[]], &[]);
    let without = parameters_der(&[&p, &[2]], &[]);
    let read = DhParameters::from_pkcs3_der(&with_zero).expect("reads");
    assert_eq!(read.to_der(), without);
    for oracle in
        oracles_or_skip("a_private_value_length_of_zero_is_dropped_as_the_oracle_drops_it")
    {
        let path = scratch(
            "plen0.pem",
            oxi_ssl::pem::encode("DH PARAMETERS", &with_zero).as_bytes(),
        );
        let rewritten = output(&oracle, &["pkeyparam", "-in", path_str(&path)]).expect("reads");
        assert_eq!(rewritten, read.to_pem().into_bytes());
    }
}

/// A DER PKCS#8 DH key with private value `x` in `group`, as PKCS #3.
fn pkcs8_with_x(group: Group, x: &[u8]) -> Vec<u8> {
    let parameters =
        DhParameters::Pkcs3(Pkcs3::new(group.params()).expect("a named group")).to_der();
    let mut inner = Writer::new();
    inner.unsigned_integer(x);
    let x = inner.into_vec();
    let mut writer = Writer::new();
    writer.sequence(|w| {
        w.write(&0u64);
        w.sequence(|w| {
            w.write(&ObjectIdentifier::from_dotted("1.2.840.113549.1.3.1"));
            let mut reader = oxi_ssl::asn1::Reader::new(&parameters);
            let element = reader.read_element().expect("parameters element");
            w.element(element.tag(), element.contents());
        });
        w.element(oxi_ssl::asn1::Tag::OCTET_STRING, &x);
    });
    writer.into_vec()
}

#[test]
fn private_values_out_of_range_are_refused_here_and_loaded_by_the_oracle() {
    let params = Group::Ffdhe2048.params();
    let q = params.q().expect("q");
    let p = params.p();
    let cases = [
        ("0", vec![0u8]),
        ("q", q.clone()),
        ("p - 1", sub_small(&p, 1)),
        ("p", p.clone()),
    ];
    let oracles =
        oracles_or_skip("private_values_out_of_range_are_refused_here_and_loaded_by_the_oracle");
    for (name, x) in cases {
        let der = pkcs8_with_x(Group::Ffdhe2048, &x);
        assert_eq!(
            PrivateKey::from_der_with(&der, &DecodeOptions::default(), &mut TestRng(1)).err(),
            Some(Error::InvalidPrivateKey),
            "x = {name}"
        );
        for oracle in &oracles {
            let path = scratch(
                "x.pem",
                oxi_ssl::pem::encode("PRIVATE KEY", &der).as_bytes(),
            );
            assert!(
                output(oracle, &["pkey", "-in", path_str(&path), "-noout"]).is_ok(),
                "{} loads x = {name}",
                oracle.version
            );
            assert!(
                output(
                    oracle,
                    &["pkey", "-in", path_str(&path), "-check", "-noout"]
                )
                .is_err(),
                "{} checks x = {name}",
                oracle.version
            );
        }
    }
}

/// The recorded difference: in a named safe-prime group OpenSSL checks only
/// the range of a peer's key and derives with one outside the subgroup of
/// order q; oxi-ssl refuses it.
#[test]
fn keys_outside_the_subgroup_of_a_safe_prime_group_are_refused_here_only() {
    for oracle in
        oracles_or_skip("keys_outside_the_subgroup_of_a_safe_prime_group_are_refused_here_only")
    {
        for group in [Group::Ffdhe2048, Group::Modp2048] {
            let params = group.params();
            let parameters =
                DhParameters::Pkcs3(Pkcs3::new(params.clone()).expect("no q to drop")).to_der();
            let y = sub_small(&params.p(), 2);
            let der = spki("DH", &parameters, &y);
            assert_eq!(
                PublicKey::from_der(&der).err(),
                Some(Error::Dh(dh::Error::InvalidPublicKey(
                    PublicKeyProblem::NotInSubgroup
                ))),
                "{group}"
            );
            let key_path = scratch("key.pem", &oracle_key(&oracle, "DH", group, &[]));
            let peer = scratch(
                "peer.pem",
                oxi_ssl::pem::encode("PUBLIC KEY", &der).as_bytes(),
            );
            assert!(
                oracle_derive(&oracle, &key_path, &peer, true).is_ok(),
                "{} {group}",
                oracle.version
            );
        }
    }
}
