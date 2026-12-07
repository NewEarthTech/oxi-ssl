//! X25519 and Ed25519 timings next to `openssl speed -elapsed -seconds 3
//! ecdhx25519 ed25519`, and SHA-256 throughput at 64 bytes and 16 KiB.
//!
//! The loop is ignored by default because it takes about half a minute and
//! only means something in a release build, pinned to one core:
//!
//! ```text
//! taskset -c 5 cargo test --release -p oxi-ssl-conformance --test curve25519_speed -- --ignored --nocapture
//! ```
//!
//! Each operation runs on one thread for at least `SECONDS` seconds: X25519
//! key generation (the public key of a fixed private key) and agreement with
//! one peer key, as `openssl speed` agrees with one; Ed25519 key generation
//! from a seed, and signing and verifying a 64-byte message (`openssl speed`
//! does not document the length it signs); and SHA-256 of 64-byte and
//! 16 KiB messages. Then it runs `openssl speed` on the first oracle, so
//! both see the same machine load.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use oxi_ssl::hash::{Digest, Sha256};
use oxi_ssl::pkey::{ed25519, x25519};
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

fn report(name: &str, (mean, calls): (Duration, u32)) {
    let seconds = mean.as_secs_f64();
    println!(
        "oxi-ssl  {name:<16} {:>9.2} us {:>10.1}/s ({calls} calls)",
        seconds * 1e6,
        1.0 / seconds
    );
}

fn report_throughput(name: &str, bytes: usize, (mean, calls): (Duration, u32)) {
    let seconds = mean.as_secs_f64();
    println!(
        "oxi-ssl  {name:<16} {:>9.1} MB/s ({calls} calls)",
        bytes as f64 / seconds / 1e6
    );
}

#[test]
#[ignore = "timing loop; run in release with --ignored --nocapture"]
fn curve25519_speed_next_to_openssl_speed() {
    let alice = x25519::PrivateKey::from_bytes(&[0x11; 32]);
    let bob = x25519::PrivateKey::from_bytes(&[0x22; 32]).public_key();
    report(
        "x25519 keygen",
        time(|| {
            black_box(black_box(&alice).public_key());
        }),
    );
    report(
        "x25519 derive",
        time(|| {
            black_box(
                alice
                    .diffie_hellman(black_box(&bob))
                    .unwrap_or_else(|err| panic!("{err}")),
            );
        }),
    );

    let message = [0x5a; 64];
    report(
        "ed25519 keygen",
        time(|| {
            drop(black_box(ed25519::SigningKey::from_seed(black_box(
                &[0x42; 32],
            ))))
        }),
    );
    let key = ed25519::SigningKey::from_seed(&[0x42; 32]);
    report(
        "ed25519 sign",
        time(|| {
            black_box(key.sign(black_box(&message)));
        }),
    );
    let signature = key.sign(&message);
    let verifying_key = key.verifying_key();
    report(
        "ed25519 verify",
        time(|| {
            verifying_key
                .verify(black_box(&message), black_box(&signature))
                .unwrap_or_else(|err| panic!("{err}"));
        }),
    );

    for len in [64, 16384] {
        let data = vec![0xa5; len];
        report_throughput(
            &format!("sha256 {len} B"),
            len,
            time(|| {
                black_box(Sha256::digest(black_box(&data)));
            }),
        );
    }

    let Some(oracle) = oxi_ssl_conformance::oracle() else {
        eprintln!("SKIP: openssl speed: no `openssl` oracle");
        return;
    };
    let out = oracle
        .command()
        .env("OPENSSL_CONF", "/dev/null")
        .args(["speed", "-elapsed", "-seconds", &SECONDS.to_string()])
        .args(["ecdhx25519", "ed25519"])
        .stdin(std::process::Stdio::null())
        .output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()));
    let stdout = String::from_utf8_lossy(&out.stdout);
    println!("openssl  {}", oracle.version);
    for line in stdout
        .lines()
        .filter(|line| line.contains("X25519") || line.contains("Ed25519") || line.contains("op/s"))
    {
        println!("openssl {line}");
    }
}
