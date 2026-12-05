//! Single-core ML-DSA timings for all three parameter sets, for comparison
//! with `openssl speed -elapsed -seconds 3 ML-DSA-44 ML-DSA-65 ML-DSA-87`.
//!
//! Run with `cargo test --release -p oxi-ssl-conformance --test ml_dsa_speed
//! -- --ignored --nocapture`, pinned to one core with `taskset -c <core>`,
//! and state the machine's load next to the numbers. `ML_DSA_SPEED_SETS`
//! picks sets by number (such as `65` or `44,87`).
//!
//! Each line is the median and range of five one-second runs of: key
//! generation from a seed (`openssl speed` draws one from its DRBG, a
//! negligible cost), loading an expanded private key, deterministic and
//! hedged signing, and verification. Signing and verification cycle through
//! 64 messages, so the rejection loop runs its average number of attempts
//! (FIPS 204 Table 1 expects 4.25, 5.1, and 3.85) rather than one message's.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use oxi_ssl::pkey::ml_dsa::{ParameterSet, SigningKey};
use oxi_ssl::rand::SystemRng;

const RUNS: usize = 5;
const RUN_TIME: Duration = Duration::from_secs(1);
const MESSAGES: usize = 64;

/// Calls `operation` with a counter until [`RUN_TIME`] passes; returns calls
/// per second.
fn run(mut operation: impl FnMut(usize)) -> f64 {
    let start = Instant::now();
    let mut calls = 0;
    while start.elapsed() < RUN_TIME {
        operation(calls);
        calls += 1;
    }
    calls as f64 / start.elapsed().as_secs_f64()
}

fn report(set: ParameterSet, label: &str, mut runs: Vec<f64>) {
    runs.sort_by(f64::total_cmp);
    let median = runs[RUNS / 2];
    println!(
        "{} {label}: median {:.1} us ({median:.0}/s), range {:.0} to {:.0}/s, {RUNS} runs",
        set.name(),
        1e6 / median,
        runs[0],
        runs[RUNS - 1]
    );
}

fn selected(set: ParameterSet) -> bool {
    std::env::var("ML_DSA_SPEED_SETS").map_or(true, |sets| {
        sets.split(',')
            .any(|number| set.name().ends_with(number.trim()))
    })
}

#[test]
#[ignore = "timing loop; run in release with --ignored"]
fn ml_dsa_speed() {
    for &set in ParameterSet::ALL.iter().filter(|&&set| selected(set)) {
        let key = SigningKey::from_seed(set, &[7; 32]);
        let public = key.verifying_key();
        let expanded = key.to_expanded();
        let messages: Vec<Vec<u8>> = (0..MESSAGES)
            .map(|i| format!("speed message {i}").into_bytes())
            .collect();
        let signatures: Vec<Vec<u8>> = messages
            .iter()
            .map(|m| key.sign(m, b"", &mut SystemRng).expect("signs"))
            .collect();
        let mut columns: [Vec<f64>; 5] = Default::default();
        for _ in 0..RUNS {
            columns[0].push(run(|i| {
                let mut seed = [0u8; 32];
                seed[..8].copy_from_slice(&i.to_le_bytes());
                black_box(SigningKey::from_seed(set, black_box(&seed)));
            }));
            columns[1].push(run(|_| {
                black_box(SigningKey::from_expanded(set, black_box(&expanded)).expect("loads"));
            }));
            columns[2].push(run(|i| {
                let message = black_box(&messages[i % MESSAGES]);
                black_box(key.sign_deterministic(message, b"").expect("signs"));
            }));
            columns[3].push(run(|i| {
                let message = black_box(&messages[i % MESSAGES]);
                black_box(key.sign(message, b"", &mut SystemRng).expect("signs"));
            }));
            columns[4].push(run(|i| {
                let (message, signature) = (&messages[i % MESSAGES], &signatures[i % MESSAGES]);
                public
                    .verify(black_box(message), b"", black_box(signature))
                    .expect("verifies");
            }));
        }
        let labels = [
            "keygen",
            "load",
            "sign (deterministic)",
            "sign (hedged)",
            "verify",
        ];
        for (label, runs) in labels.into_iter().zip(columns) {
            report(set, label, runs);
        }
    }
}
