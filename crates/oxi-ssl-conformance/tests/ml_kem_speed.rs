//! Single-core ML-KEM-768 timings, for comparison with
//! `openssl speed -elapsed -seconds 1 -kem-algorithms ML-KEM-768`.
//!
//! Run with `cargo test --release -p oxi-ssl-conformance --test ml_kem_speed
//! -- --ignored --nocapture`, pinned to one core with `taskset -c <core>`.
//! Prints microseconds and operations per second for five one-second runs of
//! key generation (from the system RNG, as `openssl speed` draws from its
//! DRBG), encapsulation, and decapsulation. Encapsulation reuses one key,
//! which keeps the matrix Â (FIPS 203 section 3.3); `parse+encaps` reads the
//! key from its bytes for each encapsulation, the cost to a TLS server that
//! encapsulates once to each peer's key.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use oxi_ssl::pkey::ml_kem::{DecapsulationKey, EncapsulationKey, ParameterSet};
use oxi_ssl::rand::SystemRng;

const RUNS: usize = 5;
const RUN_TIME: Duration = Duration::from_secs(1);
const SET: ParameterSet = ParameterSet::MlKem768;

/// Calls `operation` until [`RUN_TIME`] passes; returns operations per second.
fn run(mut operation: impl FnMut()) -> f64 {
    let start = Instant::now();
    let mut calls = 0u64;
    while start.elapsed() < RUN_TIME {
        for _ in 0..16 {
            operation();
        }
        calls += 16;
    }
    calls as f64 / start.elapsed().as_secs_f64()
}

fn report(label: &str, mut runs: Vec<f64>) {
    runs.sort_by(f64::total_cmp);
    let median = runs[runs.len() / 2];
    let (low, high) = (runs[0], runs[runs.len() - 1]);
    println!(
        "{} {label}: median {:.1} us ({median:.0}/s), range {low:.0} to {high:.0}/s, {RUNS} runs",
        SET.name(),
        1e6 / median,
    );
}

#[test]
#[ignore = "timing loop; run in release with --ignored"]
fn ml_kem_768_speed() {
    let mut rng = SystemRng;
    let dk = DecapsulationKey::generate(SET, &mut rng).unwrap_or_else(|err| panic!("{err}"));
    let ek = dk.encapsulation_key();
    let (c, _) = ek
        .encapsulate(&mut rng)
        .unwrap_or_else(|err| panic!("{err}"));

    let ek_bytes = ek.as_bytes().to_vec();

    let (mut key_gen, mut encapsulate, mut decapsulate) = (Vec::new(), Vec::new(), Vec::new());
    let mut parse_encapsulate = Vec::new();
    for _ in 0..RUNS {
        key_gen.push(run(|| {
            let dk =
                DecapsulationKey::generate(SET, &mut rng).unwrap_or_else(|err| panic!("{err}"));
            black_box(dk);
        }));
        encapsulate.push(run(|| {
            black_box(
                black_box(ek)
                    .encapsulate(&mut rng)
                    .unwrap_or_else(|err| panic!("{err}")),
            );
        }));
        parse_encapsulate.push(run(|| {
            let ek = EncapsulationKey::from_bytes(SET, black_box(&ek_bytes))
                .unwrap_or_else(|err| panic!("{err}"));
            black_box(
                ek.encapsulate(&mut rng)
                    .unwrap_or_else(|err| panic!("{err}")),
            );
        }));
        decapsulate.push(run(|| {
            black_box(
                black_box(&dk)
                    .decapsulate(black_box(&c))
                    .unwrap_or_else(|err| panic!("{err}")),
            );
        }));
    }
    report("keygen", key_gen);
    report("encaps", encapsulate);
    report("parse+encaps", parse_encapsulate);
    report("decaps", decapsulate);
}
