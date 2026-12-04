//! Timings of ML-DSA-65 key generation, hedged signing, and verification on
//! one core, to set beside `openssl speed -seconds 3 ML-DSA-65`. Ignored by
//! default; run with
//! `cargo test --release -p oxi-ssl-conformance --test ml_dsa_timing -- --ignored --nocapture`.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use oxi_ssl::pkey::ml_dsa::{ParameterSet, SigningKey};
use oxi_ssl::rand::SystemRng;

/// How long each operation runs.
const SPAN: Duration = Duration::from_secs(3);

/// Runs `op` for [`SPAN`]; returns the mean time per call in microseconds.
fn time(mut op: impl FnMut(u64)) -> f64 {
    let start = Instant::now();
    let mut calls = 0;
    while start.elapsed() < SPAN {
        op(calls);
        calls += 1;
    }
    start.elapsed().as_secs_f64() * 1e6 / calls as f64
}

#[test]
#[ignore = "a benchmark; run it in release with --ignored"]
fn ml_dsa_65_timings() {
    let set = ParameterSet::MlDsa65;
    let message = b"The quick brown fox jumps over the lazy dog";
    let keygen = time(|i| {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&i.to_le_bytes());
        black_box(SigningKey::from_seed(set, &seed));
    });
    let key = SigningKey::from_seed(set, &[7; 32]);
    let sign = time(|_| {
        black_box(key.sign(message, b"", &mut SystemRng).expect("signs"));
    });
    let public = key.verifying_key();
    let signature = key.sign(message, b"", &mut SystemRng).expect("signs");
    let verify = time(|_| {
        black_box(public.verify(message, b"", &signature)).expect("verifies");
    });
    eprintln!("ML-DSA-65 keygen {keygen:.1} us, sign {sign:.1} us, verify {verify:.1} us");
}
