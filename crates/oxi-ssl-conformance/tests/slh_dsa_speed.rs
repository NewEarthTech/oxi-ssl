//! SLH-DSA timings next to `openssl speed`, for SLH-DSA-SHA2-128f and
//! SLH-DSA-SHAKE-128s by default.
//!
//! The loop is ignored by default because it takes about half a minute and
//! only means something in a release build:
//!
//! ```text
//! cargo test --release -p oxi-ssl-conformance --test slh_dsa_speed -- --ignored --nocapture
//! ```
//!
//! It times key generation, hedged pure signing and verification on one
//! thread, for at least `SECONDS` seconds each, then runs `openssl speed
//! -seconds SECONDS` on the first oracle for the same set, so both see the
//! same machine load. `OXI_SSL_SLH_DSA_SETS` (comma-separated names) picks
//! other sets.

#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use oxi_ssl::pkey::slh_dsa::{ParameterSet, SigningKey};
use oxi_ssl::rand::SystemRng;
use oxi_ssl_conformance::CommandDeadline;

const SECONDS: u64 = 3;

/// Runs `op` until `SECONDS` have passed, at least twice, and returns the
/// mean time per call and the number of calls.
fn time(mut op: impl FnMut()) -> (Duration, u32) {
    let budget = Duration::from_secs(SECONDS);
    let start = Instant::now();
    let mut calls = 0u32;
    while calls < 2 || start.elapsed() < budget {
        op();
        calls += 1;
    }
    (start.elapsed() / calls, calls)
}

fn report(set: ParameterSet, op: &str, (mean, calls): (Duration, u32)) {
    let seconds = mean.as_secs_f64();
    println!(
        "oxi-ssl  {:<20} {op:<7} {:>12.6}s {:>10.1}/s ({calls} calls)",
        set.name(),
        seconds,
        1.0 / seconds
    );
}

fn sets() -> Vec<ParameterSet> {
    let names = std::env::var("OXI_SSL_SLH_DSA_SETS")
        .unwrap_or_else(|_| String::from("SLH-DSA-SHA2-128f,SLH-DSA-SHAKE-128s"));
    names
        .split(',')
        .map(|name| ParameterSet::from_name(name).unwrap_or_else(|| panic!("unknown set {name}")))
        .collect()
}

#[test]
#[ignore = "timing loop; run in release with --ignored --nocapture"]
fn slh_dsa_speed_next_to_openssl_speed() {
    let oracle = oxi_ssl_conformance::oracle();
    for set in sets() {
        let n = set.n();
        let seeds: Vec<u8> = (0u8..).take(3 * n).collect();
        let (sk_seed, rest) = seeds.split_at(n);
        let (sk_prf, pk_seed) = rest.split_at(n);
        let keygen = || {
            SigningKey::from_seeds(set, sk_seed, sk_prf, pk_seed)
                .unwrap_or_else(|err| panic!("{err}"))
        };
        report(set, "keygen", time(|| drop(keygen())));
        let key = keygen();
        let message = b"The quick brown fox jumps over the lazy dog";
        let sign = || {
            key.sign(message, b"", &mut SystemRng)
                .unwrap_or_else(|err| panic!("{err}"))
        };
        report(set, "sign", time(|| drop(sign())));
        let signature = sign();
        let verifying_key = key.verifying_key();
        report(
            set,
            "verify",
            time(|| {
                verifying_key
                    .verify(message, b"", &signature)
                    .unwrap_or_else(|err| panic!("{err}"));
            }),
        );
        let Some(oracle) = &oracle else {
            eprintln!("SKIP: openssl speed: no `openssl` oracle");
            continue;
        };
        let out = oracle
            .command()
            .env("OPENSSL_CONF", "/dev/null")
            .args(["speed", "-seconds", &SECONDS.to_string(), set.name()])
            .output_in_time()
            .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()));
        let stdout = String::from_utf8_lossy(&out.stdout);
        let line = stdout
            .lines()
            .find(|line| line.trim_start().starts_with(set.name()))
            .unwrap_or_default();
        println!(
            "openssl  {}  keygen signs verify keygens/s sign/s verify/s",
            oracle.version
        );
        println!("openssl {line}");
    }
}
