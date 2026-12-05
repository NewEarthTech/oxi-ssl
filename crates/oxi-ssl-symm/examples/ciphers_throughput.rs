//! Single-core throughput of Camellia, ARIA, and Triple DES on 16 KiB per
//! call, for comparison with `openssl speed -elapsed -seconds 3 -bytes 16384
//! -evp <cipher>`.
//!
//! `cargo run --release -p oxi-ssl-symm --example ciphers_throughput [MODE]`
//! prints MB/s (10^6 bytes per second) for five one-second runs of each
//! mode, or of MODE alone. With `--calls N MODE` it makes exactly N calls
//! and prints nothing else, for counting instructions under callgrind.

use std::hint::black_box;
use std::time::{Duration, Instant};

use oxi_ssl_symm::{
    Aead, Aria128, Aria128Gcm, Camellia128, CbcDecryptor, CbcEncryptor, Ctr, DesEde3, Ofb, Padding,
};

const LEN: usize = 16 * 1024;
const RUNS: usize = 5;
const RUN_TIME: Duration = Duration::from_secs(1);

/// The modes by the name `openssl speed -evp` gives them; `-decrypt` runs
/// the other direction, which `openssl speed -decrypt` measures.
const MODES: [&str; 11] = [
    "camellia-128-cbc",
    "camellia-128-cbc-decrypt",
    "camellia-128-ctr",
    "aria-128-cbc",
    "aria-128-cbc-decrypt",
    "aria-128-ctr",
    "aria-128-gcm",
    "des-ede3-cbc",
    "des-ede3-cbc-decrypt",
    "des-ede3-ofb",
    "des-ede3-ecb",
];

/// One call of a mode on the data.
type Operation = Box<dyn FnMut(&mut [u8])>;

fn operation(mode: &str) -> Operation {
    let key = [0x2b; 24];
    let iv = [0x5a; 16];
    let iv8 = [0x5a; 8];
    let mut out = Vec::with_capacity(LEN + 16);
    match mode {
        "camellia-128-cbc" => {
            let mut cbc = CbcEncryptor::new(Camellia128::new(&[0x2b; 16]), &iv, Padding::None);
            Box::new(move |data| {
                out.clear();
                cbc.update(data, &mut out);
            })
        }
        "camellia-128-cbc-decrypt" => {
            let mut cbc = CbcDecryptor::new(Camellia128::new(&[0x2b; 16]), &iv, Padding::None);
            Box::new(move |data| {
                out.clear();
                cbc.update(data, &mut out);
            })
        }
        "camellia-128-ctr" => {
            let mut ctr = Ctr::new(Camellia128::new(&[0x2b; 16]), &iv);
            Box::new(move |data| ctr.apply_keystream(data))
        }
        "aria-128-cbc" => {
            let mut cbc = CbcEncryptor::new(Aria128::new(&[0x2b; 16]), &iv, Padding::None);
            Box::new(move |data| {
                out.clear();
                cbc.update(data, &mut out);
            })
        }
        "aria-128-cbc-decrypt" => {
            let mut cbc = CbcDecryptor::new(Aria128::new(&[0x2b; 16]), &iv, Padding::None);
            Box::new(move |data| {
                out.clear();
                cbc.update(data, &mut out);
            })
        }
        "aria-128-ctr" => {
            let mut ctr = Ctr::new(Aria128::new(&[0x2b; 16]), &iv);
            Box::new(move |data| ctr.apply_keystream(data))
        }
        "aria-128-gcm" => {
            let gcm = Aria128Gcm::new(&[0x2b; 16]);
            Box::new(move |data| {
                black_box(
                    gcm.seal_in_place_detached(&[7; 12], b"", data)
                        .expect("seal"),
                );
            })
        }
        "des-ede3-cbc" => {
            let mut cbc = CbcEncryptor::new(DesEde3::new(&key), &iv8, Padding::None);
            Box::new(move |data| {
                out.clear();
                cbc.update(data, &mut out);
            })
        }
        "des-ede3-cbc-decrypt" => {
            let mut cbc = CbcDecryptor::new(DesEde3::new(&key), &iv8, Padding::None);
            Box::new(move |data| {
                out.clear();
                cbc.update(data, &mut out);
            })
        }
        "des-ede3-ofb" => {
            let mut ofb = Ofb::new(DesEde3::new(&key), &iv8);
            Box::new(move |data| ofb.apply_keystream(data))
        }
        "des-ede3-ecb" => {
            let des = DesEde3::new(&key);
            Box::new(move |data| des.encrypt_blocks(data.as_chunks_mut::<8>().0))
        }
        other => panic!("unknown mode {other}; one of {MODES:?}"),
    }
}

/// Call `op` until [`RUN_TIME`] passes; return MB/s.
fn run(op: &mut dyn FnMut(&mut [u8]), data: &mut [u8]) -> f64 {
    let start = Instant::now();
    let mut calls = 0u64;
    while start.elapsed() < RUN_TIME {
        op(black_box(&mut *data));
        calls += 1;
    }
    calls as f64 * data.len() as f64 / start.elapsed().as_secs_f64() / 1e6
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut data = vec![0x42u8; LEN];
    if let [flag, calls, mode] = args.as_slice()
        && flag == "--calls"
    {
        let mut op = operation(mode);
        for _ in 0..calls.parse::<u64>().expect("a call count") {
            op(black_box(&mut data));
        }
        return;
    }
    let chosen: Vec<&str> = match args.first() {
        Some(mode) => vec![mode.as_str()],
        None => MODES.to_vec(),
    };
    for mode in chosen {
        let mut op = operation(mode);
        let mut runs: Vec<f64> = (0..RUNS).map(|_| run(&mut *op, &mut data)).collect();
        runs.sort_by(f64::total_cmp);
        println!(
            "{mode}: median {:.1} MB/s, range {:.1} to {:.1}, {RUNS} runs of 16 KiB calls",
            runs[RUNS / 2],
            runs[0],
            runs[RUNS - 1]
        );
    }
}
