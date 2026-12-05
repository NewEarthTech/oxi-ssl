//! Single-core timings of P-256, P-384, and P-521: key generation, ECDSA
//! signing with a random nonce, verification, and ECDH, for comparison with
//! `openssl speed -elapsed -seconds 3 ecdsap256 ecdhp256` (and the P-384 and
//! P-521 forms).
//!
//! Run with `cargo test --release -p oxi-ssl-conformance --test ec_speed --
//! --ignored --nocapture`, pinned to one core with `taskset -c <core>`. Each
//! line is the median of five one-second runs. Signing and key generation
//! draw from the system RNG, as `openssl speed` draws from its DRBG; ECDH
//! agrees with one peer key, as `openssl speed` does.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use oxi_ssl::pkey::ec::{Curve, PrivateKey};
use oxi_ssl::rand::SystemRng;

const RUNS: usize = 5;
const RUN_TIME: Duration = Duration::from_secs(1);

/// Calls `operation` until [`RUN_TIME`] passes; returns operations per second.
fn run(mut operation: impl FnMut()) -> f64 {
    let start = Instant::now();
    let mut calls = 0u64;
    while start.elapsed() < RUN_TIME {
        for _ in 0..8 {
            operation();
        }
        calls += 8;
    }
    calls as f64 / start.elapsed().as_secs_f64()
}

fn report(label: &str, mut operation: impl FnMut()) {
    let mut runs: Vec<f64> = (0..RUNS).map(|_| run(&mut operation)).collect();
    runs.sort_by(f64::total_cmp);
    let median = runs[RUNS / 2];
    println!(
        "{label}: median {:.1} us ({median:.0}/s), range {:.0} to {:.0}/s",
        1e6 / median,
        runs[0],
        runs[RUNS - 1]
    );
}

#[test]
#[ignore = "timing loop; run in release with --ignored"]
fn ec_speed() {
    let mut rng = SystemRng;
    for curve in [Curve::P256, Curve::P384, Curve::P521] {
        let name = curve.nist_name();
        let key = PrivateKey::generate(curve, &mut rng).unwrap_or_else(|err| panic!("{err}"));
        let peer = PrivateKey::generate(curve, &mut rng).unwrap_or_else(|err| panic!("{err}"));
        let digest = vec![0x5a; curve.order_len()];
        let signature = key
            .sign_digest(&digest, &mut rng)
            .unwrap_or_else(|err| panic!("{err}"));
        report(&format!("{name} keygen"), || {
            black_box(PrivateKey::generate(curve, &mut rng).unwrap_or_else(|err| panic!("{err}")));
        });
        report(&format!("{name} sign"), || {
            black_box(
                key.sign_digest(black_box(&digest), &mut rng)
                    .unwrap_or_else(|err| panic!("{err}")),
            );
        });
        report(&format!("{name} verify"), || {
            key.public_key()
                .verify_digest(black_box(&digest), black_box(&signature))
                .unwrap_or_else(|err| panic!("{err}"));
        });
        report(&format!("{name} ecdh"), || {
            black_box(
                key.diffie_hellman(black_box(peer.public_key()))
                    .unwrap_or_else(|err| panic!("{err}")),
            );
        });
    }
}
