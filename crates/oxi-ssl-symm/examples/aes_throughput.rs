//! Single-core AES-128 encryption throughput, for comparison with
//! `openssl speed -elapsed -seconds 3 -evp aes-128-ecb`.
//!
//! Run with `cargo run --release -p oxi-ssl-symm --example aes_throughput`.
//! Prints MB/s (10^6 bytes per second) for five one-second runs of each path:
//! the multi-block path on 16 KiB per call, and the one-block path.

use std::hint::black_box;
use std::time::{Duration, Instant};

use oxi_ssl_symm::{Aes128, BLOCK_SIZE};

const RUNS: usize = 5;
const RUN_TIME: Duration = Duration::from_secs(1);

/// Call `encrypt` until [`RUN_TIME`] passes; return MB/s.
fn run(bytes_per_call: usize, mut encrypt: impl FnMut()) -> f64 {
    let start = Instant::now();
    let mut calls = 0u64;
    while start.elapsed() < RUN_TIME {
        for _ in 0..64 {
            encrypt();
        }
        calls += 64;
    }
    let bytes = calls as f64 * bytes_per_call as f64;
    bytes / start.elapsed().as_secs_f64() / 1e6
}

fn report(label: &str, mut runs: Vec<f64>) {
    runs.sort_by(f64::total_cmp);
    let median = runs[runs.len() / 2];
    let (low, high) = (runs[0], runs[runs.len() - 1]);
    println!("{label}: median {median:.1} MB/s, range {low:.1} to {high:.1}, {RUNS} runs");
}

fn main() {
    let cipher = Aes128::new(&[0x2b; 16]);
    let mut buffer = vec![[0u8; BLOCK_SIZE]; 1024];
    let mut block = [0u8; BLOCK_SIZE];

    let mut many = Vec::new();
    let mut one = Vec::new();
    for _ in 0..RUNS {
        many.push(run(buffer.len() * BLOCK_SIZE, || {
            cipher.encrypt_blocks(black_box(&mut buffer));
        }));
        one.push(run(BLOCK_SIZE, || {
            cipher.encrypt_block(black_box(&mut block))
        }));
    }
    report("AES-128 encrypt_blocks, 16 KiB per call", many);
    report("AES-128 encrypt_block, 16 B per call", one);
    println!("checksum {:02x}{:02x}", buffer[0][0], block[0]);
}
