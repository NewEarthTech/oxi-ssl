//! Single-core record protection throughput at 16 KiB records, for
//! comparison with `openssl speed -elapsed -seconds 3 -evp aes-128-gcm`,
//! `-evp aes-256-gcm`, and `-evp chacha20-poly1305` (their 16384-byte
//! column, with `-decrypt` for opening).
//!
//! Run with `cargo run --release -p oxi-ssl-tls --example record_throughput`.
//! Prints MB/s (10^6 bytes of record content per second) over [`RUNS`]
//! one-second runs of sealing and of opening full 2^14-byte records under
//! each suite. Opening decrypts in place, so each open first copies a
//! sealed record into place; that copy alone is timed too, so its share
//! shows. The paths take turns, so load from other processes reaches each
//! one alike.

use std::hint::black_box;
use std::time::{Duration, Instant};

use oxi_ssl_tls::{
    CipherSuite, ContentType, HEADER_LEN, MAX_PLAINTEXT_LEN, Opener, Record, Sealer, TrafficKeys,
    TrafficSecret,
};

const RUNS: usize = 7;
const RUN_TIME: Duration = Duration::from_secs(1);
const LEN: usize = MAX_PLAINTEXT_LEN;
/// Sealed records an opener works through before it starts over at
/// sequence number 0.
const BATCH: usize = 64;

/// Call `work` on one record until [`RUN_TIME`] passes; return MB/s.
fn run(mut work: impl FnMut()) -> f64 {
    let start = Instant::now();
    let mut calls = 0u64;
    while start.elapsed() < RUN_TIME {
        for _ in 0..16 {
            work();
        }
        calls += 16;
    }
    calls as f64 * LEN as f64 / start.elapsed().as_secs_f64() / 1e6
}

fn report(label: &str, runs: &mut [f64]) {
    runs.sort_by(f64::total_cmp);
    let median = runs[runs.len() / 2];
    let (low, high) = (runs[0], runs[runs.len() - 1]);
    println!("{label:<44} median {median:7.1} MB/s, range {low:.1} to {high:.1}, {RUNS} runs");
}

fn keys(suite: CipherSuite) -> TrafficKeys {
    TrafficSecret::from_bytes(suite, &vec![0x2b; suite.hash_len()])
        .expect("hash length")
        .traffic_keys()
        .expect("keys derive")
}

/// `BATCH` full records sealed in order from sequence number 0.
fn sealed_batch(keys: TrafficKeys, content: &[u8]) -> Vec<Vec<u8>> {
    let mut sealer = Sealer::new(keys);
    (0..BATCH)
        .map(|_| {
            let mut wire = Vec::new();
            let _ = sealer
                .seal(ContentType::ApplicationData, content, 0, &mut wire)
                .expect("seals");
            wire
        })
        .collect()
}

fn main() {
    let content = vec![0x61u8; LEN];
    // Fold every result into one value that is printed, so no work is
    // optimized away.
    let mut checksum = 0u8;
    let mut paths: Vec<(String, Vec<f64>)> = Vec::new();
    for &suite in CipherSuite::ALL {
        paths.push((format!("{} seal", suite.name()), Vec::new()));
        paths.push((format!("{} open", suite.name()), Vec::new()));
    }
    paths.push(("  copy of a sealed record".into(), Vec::new()));

    let suites: Vec<(CipherSuite, Vec<Vec<u8>>)> = CipherSuite::ALL
        .iter()
        .map(|&suite| (suite, sealed_batch(keys(suite), &content)))
        .collect();
    let mut out = Vec::with_capacity(suites[0].1[0].len());
    let copy = paths.len() - 1;

    for _ in 0..RUNS {
        for (index, (suite, batch)) in suites.iter().enumerate() {
            let mut sealer = Sealer::new(keys(*suite));
            paths[2 * index].1.push(run(|| {
                out.clear();
                let _ = sealer
                    .seal(
                        ContentType::ApplicationData,
                        black_box(&content),
                        0,
                        &mut out,
                    )
                    .expect("seals");
                checksum ^= out[out.len() - 1];
            }));

            // Records under an 8-byte tag (AES-128-CCM-8) are shorter.
            let mut work = vec![0u8; batch[0].len()];
            let mut opener = Opener::new(keys(*suite));
            let mut next = 0;
            paths[2 * index + 1].1.push(run(|| {
                if next == BATCH {
                    opener = Opener::new(keys(*suite));
                    next = 0;
                }
                work.copy_from_slice(&batch[next]);
                let (header, fragment) = work.split_at_mut(HEADER_LEN);
                let record = Record {
                    content_type: ContentType::ApplicationData,
                    header: header.try_into().expect("five bytes"),
                    fragment: black_box(fragment),
                };
                let plaintext = opener.open(record).expect("opens");
                checksum ^= plaintext.content[0];
                next += 1;
            }));
        }
        let source = &suites[0].1[0];
        let mut work = vec![0u8; source.len()];
        paths[copy].1.push(run(|| {
            work.copy_from_slice(black_box(source));
            checksum ^= work[7];
        }));
    }
    for (label, runs) in &mut paths {
        report(label, runs);
    }
    println!("checksum {checksum:02x}");
}
