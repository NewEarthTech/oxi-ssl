//! Single-core finite-field Diffie-Hellman timings for the ffdhe groups, for
//! comparison with `openssl speed -elapsed -seconds 3 ffdh2048 ffdh4096`
//! (which times one derivation, a shared secret from a key pair and a
//! peer's public key) and `openssl speed -evp ffdhe2048` style key
//! generation.
//!
//! Run with `cargo test --release -p oxi-ssl-conformance --test dh_speed --
//! --ignored --nocapture`, pinned to one core with `taskset -c <core>`.
//! Prints microseconds and operations per second, the median of five
//! one-second runs, for key generation at OpenSSL's default length, the
//! peer's public-key validation (`PublicKey::new`, its subgroup test a
//! Jacobi symbol), agreement on a validated key, and the two together.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use oxi_ssl::pkey::dh::{Group, PrivateKey, PublicKey};
use oxi_ssl::rand::SystemRng;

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

fn report(group: Group, label: &str, mut rates: Vec<f64>) {
    rates.sort_by(f64::total_cmp);
    let median = rates[rates.len() / 2];
    let (low, high) = (rates[0], rates[rates.len() - 1]);
    println!(
        "{group} {label}: median {:.1} us ({median:.0}/s), range {low:.0} to {high:.0}/s, {} runs",
        1e6 / median,
        rates.len(),
    );
}

#[test]
#[ignore = "timing loop; run in release with --ignored"]
fn dh_speed() {
    let mut rng = SystemRng;
    for group in [
        Group::Ffdhe2048,
        Group::Ffdhe3072,
        Group::Ffdhe4096,
        Group::Ffdhe6144,
        Group::Ffdhe8192,
    ] {
        let params = group.params();
        let ours = PrivateKey::generate(&params, &mut rng).expect("generates");
        let peer = PrivateKey::generate(&params, &mut rng).expect("generates");
        let peer_bytes = peer.public_key().to_bytes();
        let generate = (0..RUNS)
            .map(|_| run(|| drop(black_box(PrivateKey::generate(&params, &mut rng)))))
            .collect();
        report(group, "key generation", generate);
        let validate = (0..RUNS)
            .map(|_| run(|| drop(black_box(PublicKey::new(&params, black_box(&peer_bytes))))))
            .collect();
        report(group, "public-key validation", validate);
        let agree = (0..RUNS)
            .map(|_| run(|| drop(black_box(ours.diffie_hellman(peer.public_key())))))
            .collect();
        report(group, "agreement", agree);
        let derive = (0..RUNS)
            .map(|_| {
                run(|| {
                    let key = PublicKey::new(&params, black_box(&peer_bytes)).expect("valid");
                    drop(black_box(ours.diffie_hellman(&key)));
                })
            })
            .collect();
        report(group, "validation and agreement", derive);
    }
}
