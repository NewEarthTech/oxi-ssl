//! Single-core AEAD throughput at 16 KiB per call, for comparison with
//! `openssl speed -elapsed -seconds 3 -bytes 16384 -evp aes-128-gcm` and
//! `-evp chacha20-poly1305`.
//!
//! Run with `cargo run --release -p oxi-ssl-symm --example aead_throughput`.
//! Prints MB/s (10^6 bytes per second) over [`RUNS`] one-second runs of each
//! AEAD's seal, and of the parts each one is made of, so the slower part
//! shows. The paths take turns, so load from other processes reaches each
//! one alike.

use std::hint::black_box;
use std::time::{Duration, Instant};

use oxi_ssl_symm::{
    Aead, Aes128, Aes128Gcm, BLOCK_SIZE, ChaCha20, ChaCha20Poly1305, Ghash, Poly1305,
};

const RUNS: usize = 7;
const RUN_TIME: Duration = Duration::from_secs(1);
const LEN: usize = 16 * 1024;

/// Call `work` on `LEN` bytes until [`RUN_TIME`] passes; return MB/s.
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
    println!("{label:<40} median {median:7.1} MB/s, range {low:.1} to {high:.1}, {RUNS} runs");
}

fn main() {
    let gcm = Aes128Gcm::new(&[0x2b; 16]);
    let chacha = ChaCha20Poly1305::new(&[0x2b; 32]);
    let aes = Aes128::new(&[0x2b; 16]);
    let nonce = [7u8; 12];
    let mut buffer = vec![0u8; LEN];
    let mut blocks = vec![[0u8; BLOCK_SIZE]; LEN / BLOCK_SIZE];
    // Fold every result into one value that is printed, so no work is
    // optimized away.
    let mut checksum = 0u8;

    let mut paths: [(&str, Vec<f64>); 6] = [
        ("AES-128-GCM seal", Vec::new()),
        ("  AES-128 encrypt_blocks", Vec::new()),
        ("  GHASH", Vec::new()),
        ("ChaCha20-Poly1305 seal", Vec::new()),
        ("  ChaCha20 keystream", Vec::new()),
        ("  Poly1305", Vec::new()),
    ];
    for _ in 0..RUNS {
        paths[0].1.push(run(|| {
            let tag = gcm
                .seal_in_place_detached(&nonce, &[], black_box(&mut buffer))
                .expect("16 KiB is within the GCM limit");
            checksum ^= tag.as_bytes()[0];
        }));
        paths[1].1.push(run(|| {
            aes.encrypt_blocks(black_box(&mut blocks));
            checksum ^= blocks[0][0];
        }));
        paths[2].1.push(run(|| {
            let mut ghash = Ghash::new(&[0x42; 16]);
            ghash.update_padded(black_box(&buffer));
            let mut y = [0u8; 16];
            ghash.finalize_into(&mut y);
            checksum ^= y[0];
        }));
        paths[3].1.push(run(|| {
            let tag = chacha
                .seal_in_place_detached(&nonce, &[], black_box(&mut buffer))
                .expect("16 KiB is within the ChaCha20-Poly1305 limit");
            checksum ^= tag.as_bytes()[0];
        }));
        paths[4].1.push(run(|| {
            ChaCha20::new(&[0x2b; 32], &nonce, 1)
                .apply_keystream(black_box(&mut buffer))
                .expect("16 KiB is within the ChaCha20 counter");
            checksum ^= buffer[0];
        }));
        paths[5].1.push(run(|| {
            let mut mac = Poly1305::new(&[0x42; 32]);
            mac.update(black_box(&buffer));
            checksum ^= mac.finalize()[0];
        }));
    }
    for (label, runs) in &mut paths {
        report(label, runs);
    }
    println!("checksum {checksum:02x}");
}
