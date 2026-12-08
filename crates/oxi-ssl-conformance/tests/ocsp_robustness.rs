//! Hostile input: every truncation of every OCSP fixture's head and random
//! changes to each, read, printed, verified, and checked for a status
//! without a panic, and whatever reads writes back to its own bytes; each
//! of [`Limits`]' caps refusing the input one step past it; and the time
//! the largest input inside each cap takes.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use oxi_ssl::asn1::{DateTime, ObjectIdentifier, Tag, Writer};
use oxi_ssl::hash::Algorithm as Digest;
use oxi_ssl::ocsp::{
    BasicResponseBuilder, CertId, CertStatus, Error, Limits, OcspRequest, OcspResponse,
    ResponderId, SingleResponse, StatusCheck, VerifyOptions, default_signature_algorithm,
    print_request, print_response,
};
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::x509::{Certificate, Extension, SerialNumber, TrustStore};
use oxi_ssl_conformance::kat::vectors_dir;

fn ocsp_dir() -> PathBuf {
    vectors_dir().join("oracle").join("4.1.1").join("ocsp")
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn der_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        for entry in fs::read_dir(&next).expect("fixture folder") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "der") {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

/// xorshift64*, for changes that repeat run to run.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound.max(1)).unwrap_or(1)).unwrap_or(0)
    }
}

struct World {
    store: TrustStore,
    ids: Vec<CertId>,
    time: DateTime,
}

fn world() -> World {
    let dir = ocsp_dir();
    let ca = Certificate::from_pem(&read(&dir.join("certs").join("ca.pem"))).expect("ca");
    let mut store = TrustStore::new();
    store.add(ca.clone());
    let ids = [16u64, 17, 18]
        .into_iter()
        .map(|serial| CertId::new(Digest::Sha1, &ca, &SerialNumber::from(serial)).expect("id"))
        .collect();
    World {
        store,
        ids,
        time: DateTime::new(2026, 6, 1, 0, 0, 0).expect("time"),
    }
}

/// Everything a reader offers, on one input: no panic, and what reads
/// writes back.
fn exercise(input: &[u8], world: &World, verify: bool) {
    if let Ok(request) = OcspRequest::from_der(input) {
        assert_eq!(request.to_der(), input);
        let _ = print_request(&request);
        let _ = request.nonce();
        if let Some(signature) = request.signature()
            && let Some(first) = signature.certificates().first()
            && let Ok(key) = first.public_key()
        {
            let _ = request.verify_signature(&key);
        }
    }
    if let Ok(response) = OcspResponse::from_der(input) {
        assert_eq!(response.to_der(), input);
        let _ = print_response(&response);
        if let Ok(basic) = response.basic() {
            let check = StatusCheck::new(world.time);
            for id in &world.ids {
                if let Some(single) = basic.find(id) {
                    let _ = single.check_validity(&check);
                }
            }
            if verify {
                let options = VerifyOptions::new(world.time);
                if let Ok(verified) = basic.verify(&world.store, &options) {
                    for id in &world.ids {
                        let _ = verified.status(id, &check);
                    }
                }
            }
        }
    }
}

#[test]
fn truncations_and_random_changes_never_panic() {
    let world = world();
    let dir = ocsp_dir();
    let files: Vec<PathBuf> = ["requests", "responses", "crafted"]
        .iter()
        .flat_map(|sub| der_files(&dir.join(sub)))
        .collect();
    let mut draw = Draw(0x6f63_7370_2d66_757a);
    let mut inputs = 0usize;
    for path in &files {
        let bytes = read(path);
        // Every truncation of the first 600 bytes, then every 97th.
        let mut cut = 0;
        while cut < bytes.len() {
            exercise(&bytes[..cut], &world, false);
            inputs += 1;
            cut += if cut < 600 { 1 } else { 97 };
        }
        let small = bytes.len() < 4096;
        for round in 0..150 {
            let mut changed = bytes.clone();
            for _ in 0..=draw.below(3) {
                let at = draw.below(changed.len());
                match draw.below(8) {
                    0 => {
                        changed.remove(at);
                    }
                    1 => changed.insert(at, u8::try_from(draw.below(256)).unwrap_or(0)),
                    _ => changed[at] ^= u8::try_from(draw.below(255) + 1).unwrap_or(1),
                }
            }
            exercise(&changed, &world, small && round % 5 == 0);
            inputs += 1;
        }
    }
    eprintln!("{} fixtures, {inputs} inputs", files.len());
}

fn fastest(mut run: impl FnMut()) -> Duration {
    (0..3)
        .map(|_| {
            let start = Instant::now();
            run();
            start.elapsed()
        })
        .min()
        .unwrap_or_default()
}

/// A response with `singles` SingleResponses, `certificates` copies of
/// the CA's certificate, `extensions` response extensions, and one
/// extension of `padding` bytes, signed by the fixtures' Ed25519 CA.
fn response(singles: usize, certificates: usize, extensions: usize, padding: usize) -> Vec<u8> {
    let dir = ocsp_dir();
    let ca = Certificate::from_pem(&read(&dir.join("certs").join("ca.pem"))).expect("ca");
    let key = PrivateKey::from_pem(&read(&dir.join("keys").join("ca.pem"))).expect("key");
    let time = DateTime::new(2026, 6, 1, 0, 0, 0).expect("time");
    let mut builder = BasicResponseBuilder::new(ResponderId::of(&ca, false).expect("id"), time);
    let id = CertId::new(Digest::Sha1, &ca, &SerialNumber::from(16)).expect("id");
    for _ in 0..singles {
        builder = builder.response(SingleResponse::new(id.clone(), CertStatus::Good, time));
    }
    for index in 0..extensions {
        let oid: ObjectIdentifier = format!("1.2.3.{index}").parse().expect("oid");
        builder = builder.extension(Extension::new(oid, false, vec![0x05, 0x00]).expect("ext"));
    }
    if padding > 0 {
        let mut writer = Writer::new();
        writer.element(Tag::OCTET_STRING, &vec![0x55; padding]);
        let value = writer.into_vec();
        builder = builder.extension(
            Extension::new("1.2.3.999".parse().expect("oid"), false, value).expect("padding"),
        );
    }
    for _ in 0..certificates {
        builder = builder.certificate(ca.clone());
    }
    let algorithm = default_signature_algorithm(&key, None).expect("algorithm");
    let basic = builder.sign_deterministic(&key, &algorithm).expect("sign");
    OcspResponse::successful(basic).into_der()
}

#[test]
fn each_limit_refuses_one_past_it_and_the_largest_inside_is_timed() {
    let limits = Limits::default();
    // A limit on the response bytes holds when the basic response is read,
    // which is when both oracles read it.
    let report = |what: &str, input: &[u8], expect: Result<(), Error>| {
        let result =
            OcspResponse::from_der(input).and_then(|response| response.basic().map(|_| ()));
        assert_eq!(result, expect, "{what}");
        let time = fastest(|| {
            let _ = OcspResponse::from_der(input);
        });
        eprintln!("{what}: {} bytes, {time:?}", input.len());
    };
    report(
        "max_responses",
        &response(limits.max_responses, 0, 0, 0),
        Ok(()),
    );
    report(
        "max_responses + 1",
        &response(limits.max_responses + 1, 0, 0, 0),
        Err(Error::TooManyResponses),
    );
    report(
        "max_certificates",
        &response(1, limits.max_certificates, 0, 0),
        Ok(()),
    );
    report(
        "max_certificates + 1",
        &response(1, limits.max_certificates + 1, 0, 0),
        Err(Error::TooManyCertificates),
    );
    report(
        "max_extensions",
        &response(1, 0, limits.max_extensions - 1, 1),
        Ok(()),
    );
    report(
        "max_extensions + 1",
        &response(1, 0, limits.max_extensions + 1, 0),
        Err(Error::TooManyExtensions),
    );
    let big = response(1, 0, 0, limits.max_len - 400);
    assert!(big.len() <= limits.max_len && big.len() > limits.max_len - 400);
    report("max_len", &big, Ok(()));
    report(
        "max_len + 1",
        &vec![0u8; limits.max_len + 1],
        Err(Error::TooLarge),
    );

    // BER: the same response with every outer length indefinite and the
    // response OCTET STRING in one-byte segments, as large as max_len
    // allows.
    let inner = response(1, 0, 0, limits.max_len / 3 - 600);
    let parsed = OcspResponse::from_der(&inner).expect("inner");
    let basic = parsed.basic().expect("basic").to_der();
    let mut ber = vec![0x30, 0x80, 0x0a, 0x01, 0x00, 0xa0, 0x80, 0x30, 0x80];
    ber.extend_from_slice(&[
        0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01,
    ]);
    ber.extend_from_slice(&[0x24, 0x80]);
    for byte in basic {
        ber.extend_from_slice(&[0x04, 0x01, *byte]);
    }
    ber.extend_from_slice(&[0; 8]);
    assert!(ber.len() <= limits.max_len, "{}", ber.len());
    report("BER segments", &ber, Ok(()));

    // 1 MiB of one-byte elements under 30 nested indefinite lengths: an
    // indefinite length is found by walking what it holds.
    let mut deep = Vec::new();
    for _ in 0..30 {
        deep.extend_from_slice(&[0x30, 0x80]);
    }
    while deep.len() + 64 < limits.max_len {
        deep.extend_from_slice(&[0x05, 0x00]);
    }
    deep.extend(std::iter::repeat_n(0u8, 60));
    let time = fastest(|| {
        let _ = OcspResponse::from_der(&deep);
        let _ = OcspRequest::from_der(&deep);
    });
    eprintln!("{} bytes under 30 indefinite lengths: {time:?}", deep.len());

    // Nesting past the walker's depth is refused before it costs.
    let nested: Vec<u8> = std::iter::repeat_n([0x30u8, 0x80], 200_000)
        .flatten()
        .collect();
    let time = fastest(|| assert!(OcspResponse::from_der(&nested).is_err()));
    eprintln!("200,000 nested indefinite lengths: refused in {time:?}");
    let time = fastest(|| assert!(OcspRequest::from_der(&nested).is_err()));
    eprintln!("the same as a request: refused in {time:?}");
}
