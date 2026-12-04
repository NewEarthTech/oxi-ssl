//! Single-core timings of reading and writing PKCS#8 key files, for
//! comparison with the key-generation rates of `openssl speed -elapsed
//! -seconds 1 -kem-algorithms ML-KEM-768` and `-signature-algorithms
//! ML-DSA-65` (and SLH-DSA-SHA2-128s), since reading a seed means
//! generating the key.
//!
//! Run with `cargo test --release -p oxi-ssl-conformance --test keys_speed
//! -- --ignored --nocapture`, pinned to one core with `taskset -c <core>`.
//! Each line is the median of five one-second runs, on the 4.1.1 fixtures:
//! reading `priv.der` (`seed-priv`, which regenerates the key from its seed
//! and compares the expanded key), reading `priv-priv-only.der` (which loads
//! the expanded key; ML-KEM then runs its pairwise test), and writing the
//! default form.

#![forbid(unsafe_code)]

use std::fs;
use std::hint::black_box;
use std::time::{Duration, Instant};

use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl_conformance::kat::vectors_dir;

const RUNS: usize = 5;
const RUN_TIME: Duration = Duration::from_secs(1);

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

fn fixture(set: &str, file: &str) -> Vec<u8> {
    let path = vectors_dir().join("oracle/4.1.1/keys").join(set).join(file);
    fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

#[test]
#[ignore = "timing loop; run in release with --ignored"]
fn key_file_speed() {
    for set in ["ML-KEM-768", "ML-DSA-65", "SLH-DSA-SHA2-128s"] {
        let seeded = fixture(set, "priv.der");
        report(&format!("{set} read priv.der"), || {
            black_box(PrivateKey::from_der(black_box(&seeded)).is_ok());
        });
        if !set.starts_with("SLH") {
            let expanded = fixture(set, "priv-priv-only.der");
            report(&format!("{set} read priv-only"), || {
                black_box(PrivateKey::from_der(black_box(&expanded)).is_ok());
            });
        }
        let key = PrivateKey::from_der(&seeded).unwrap_or_else(|err| panic!("{err}"));
        report(&format!("{set} write priv.der"), || {
            black_box(key.to_der());
        });
    }
}
