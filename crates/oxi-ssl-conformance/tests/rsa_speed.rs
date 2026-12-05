//! Single-core RSA timings at 2048, 3072, and 4096 bits, for comparison
//! with `openssl speed -elapsed -seconds 3 rsa2048 rsa3072 rsa4096`.
//!
//! Run with `cargo test --release -p oxi-ssl-conformance --test rsa_speed --
//! --ignored --nocapture`, pinned to one core with `taskset -c <core>`.
//! Prints microseconds and operations per second, the median of five
//! one-second runs, for signing with PKCS#1 v1.5 and with PSS (SHA-256, a
//! digest-length salt, OpenSSL's default), verifying, reading the committed
//! 4.1.1 key file (`PrivateKey::from_pem`) and importing its parts alone
//! (`RsaPrivateKey::from_components`), and the median of twenty key
//! generations from the system RNG.

#![forbid(unsafe_code)]

use std::fs;
use std::hint::black_box;
use std::time::{Duration, Instant};

use oxi_ssl::hash::{Algorithm, Hasher};
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::pkey::rsa::{F4, PssParams, RsaPrivateKey};
use oxi_ssl::rand::SystemRng;
use oxi_ssl_conformance::kat::vectors_dir;

const RUNS: usize = 5;
const RUN_TIME: Duration = Duration::from_secs(1);
const KEYGENS: usize = 20;

/// Calls `operation` until [`RUN_TIME`] passes; returns operations per second.
fn run(mut operation: impl FnMut()) -> f64 {
    let start = Instant::now();
    let mut calls = 0u64;
    while start.elapsed() < RUN_TIME {
        operation();
        calls += 1;
    }
    calls as f64 / start.elapsed().as_secs_f64()
}

fn report(bits: usize, label: &str, mut rates: Vec<f64>) {
    rates.sort_by(f64::total_cmp);
    let median = rates[rates.len() / 2];
    let (low, high) = (rates[0], rates[rates.len() - 1]);
    println!(
        "RSA-{bits} {label}: median {:.1} us ({median:.0}/s), range {low:.0} to {high:.0}/s, {} runs",
        1e6 / median,
        rates.len(),
    );
}

#[test]
#[ignore = "timing loop; run in release with --ignored"]
fn rsa_speed() {
    let mut rng = SystemRng;
    let mut hasher = Hasher::new(Algorithm::Sha256);
    hasher.update(b"rsa speed");
    let mut digest = vec![0u8; 32];
    hasher.finalize_into(&mut digest).expect("digest");
    let params = PssParams::new(Algorithm::Sha256);
    for bits in [2048, 3072, 4096] {
        let path = vectors_dir()
            .join("oracle/4.1.1/keys")
            .join(format!("RSA-{bits}/priv.pem"));
        let pem = fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let PrivateKey::Rsa(key) = PrivateKey::from_pem(&pem).expect("reads") else {
            panic!("{}: not RSA", path.display());
        };
        let public = key.public_key().clone();
        let (n, e, d, p, q) = (public.n(), public.e(), key.d(), key.p(), key.q());
        let (dp, dq, qinv) = (key.dp(), key.dq(), key.qinv());
        let signature = key
            .sign_pkcs1v15(Algorithm::Sha256, &digest, &mut rng)
            .expect("signs");

        let (mut pkcs1, mut pss, mut verify, mut read, mut import) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for _ in 0..RUNS {
            pkcs1.push(run(|| {
                black_box(
                    key.sign_pkcs1v15(Algorithm::Sha256, black_box(&digest), &mut rng)
                        .expect("signs"),
                );
            }));
            pss.push(run(|| {
                black_box(
                    key.sign_pss(&params, black_box(&digest), &mut rng)
                        .expect("signs"),
                );
            }));
            verify.push(run(|| {
                public
                    .verify_pkcs1v15(Algorithm::Sha256, black_box(&digest), black_box(&signature))
                    .expect("verifies");
            }));
            read.push(run(|| {
                black_box(PrivateKey::from_pem(black_box(&pem)).expect("reads"));
            }));
            import.push(run(|| {
                black_box(
                    RsaPrivateKey::from_components(&n, &e, &d, &[&p, &q], Some([&dp, &dq, &qinv]))
                        .expect("imports"),
                );
            }));
        }
        report(bits, "sign PKCS#1 v1.5", pkcs1);
        report(bits, "sign PSS", pss);
        report(bits, "verify", verify);
        report(bits, "read priv.pem", read);
        report(bits, "from_components", import);

        let mut keygen: Vec<f64> = (0..KEYGENS)
            .map(|_| {
                let start = Instant::now();
                black_box(RsaPrivateKey::generate(bits, &F4, &mut rng).expect("generates"));
                start.elapsed().as_secs_f64() * 1e3
            })
            .collect();
        keygen.sort_by(f64::total_cmp);
        println!(
            "RSA-{bits} keygen: median {:.1} ms, range {:.1} to {:.1} ms, {KEYGENS} keys",
            keygen[KEYGENS / 2],
            keygen[0],
            keygen[KEYGENS - 1],
        );
    }
}
