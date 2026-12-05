//! Single-core throughput of the AES modes on 16 KiB per call, for
//! comparison with `openssl speed -elapsed -seconds 3 -bytes 16384 -evp
//! aes-128-<mode>` (and `-cmac aes-128-cbc` for CMAC).
//!
//! `cargo run --release -p oxi-ssl-symm --example modes_throughput [MODE]`
//! prints MB/s (10^6 bytes per second) for five one-second runs of each
//! mode, or of MODE alone. With `--calls N MODE` it makes exactly N calls
//! and prints nothing else, for counting instructions under callgrind.

use std::hint::black_box;
use std::time::{Duration, Instant};

use oxi_ssl_symm::{
    Aead, Aes128, Aes128Ccm, Aes128GcmSiv, Aes128Ocb, Aes128Siv, Aes128Xts, AesKw, AesKwp, Cfb1,
    Cfb8, Cfb128, Cmac, CtsMode, Ofb, cbc_cts_encrypt,
};

const LEN: usize = 16 * 1024;
const RUNS: usize = 5;
const RUN_TIME: Duration = Duration::from_secs(1);

/// The modes by the name `openssl speed -evp` gives them.
const MODES: [&str; 14] = [
    "aes-128-cfb",
    "aes-128-cfb-decrypt",
    "aes-128-cfb8",
    "aes-128-cfb1",
    "aes-128-ofb",
    "aes-128-cbc-cts",
    "aes-128-ccm",
    "aes-128-ocb",
    "aes-128-xts",
    "aes-128-siv",
    "aes-128-gcm-siv",
    "aes-128-wrap",
    "aes-128-wrap-pad",
    "cmac-aes-128",
];

/// One call of a mode on the data.
type Operation = Box<dyn FnMut(&mut [u8])>;

fn operation(mode: &str) -> Operation {
    let key = [0x2b; 16];
    let iv = [0x5a; 16];
    match mode {
        "aes-128-cfb" => {
            let mut cfb = Cfb128::new(Aes128::new(&key), &iv);
            Box::new(move |data| cfb.encrypt(data))
        }
        "aes-128-cfb-decrypt" => {
            let mut cfb = Cfb128::new(Aes128::new(&key), &iv);
            Box::new(move |data| cfb.decrypt(data))
        }
        "aes-128-cfb8" => {
            let mut cfb = Cfb8::new(Aes128::new(&key), &iv);
            Box::new(move |data| cfb.encrypt(data))
        }
        "aes-128-cfb1" => {
            let mut cfb = Cfb1::new(Aes128::new(&key), &iv);
            Box::new(move |data| cfb.encrypt(data))
        }
        "aes-128-ofb" => {
            let mut ofb = Ofb::new(Aes128::new(&key), &iv);
            Box::new(move |data| ofb.apply_keystream(data))
        }
        "aes-128-cbc-cts" => {
            let aes = Aes128::new(&key);
            Box::new(move |data| {
                cbc_cts_encrypt(&aes, &iv, data, CtsMode::Cs1).expect("at least a block");
            })
        }
        "aes-128-ccm" => {
            let ccm = Aes128Ccm::new(&key);
            Box::new(move |data| {
                black_box(
                    ccm.seal_in_place_detached(&[1; 12], b"", data)
                        .expect("seal"),
                );
            })
        }
        "aes-128-ocb" => {
            let ocb = Aes128Ocb::new(&key);
            Box::new(move |data| {
                black_box(
                    ocb.seal_in_place_detached(&[1; 12], b"", data)
                        .expect("seal"),
                );
            })
        }
        "aes-128-xts" => {
            let mut xts_key = [0x2b; 32];
            xts_key[16..].fill(0x7e);
            let xts = Aes128Xts::new(&xts_key).expect("halves differ");
            Box::new(move |data| xts.encrypt(&iv, data).expect("a data unit"))
        }
        "aes-128-siv" => {
            let siv = Aes128Siv::new(&[0x2b; 32]);
            Box::new(move |data| {
                black_box(siv.encrypt_in_place_detached(&[], data).expect("encrypt"));
            })
        }
        "aes-128-gcm-siv" => {
            let siv = Aes128GcmSiv::new(&key);
            Box::new(move |data| {
                black_box(
                    siv.seal_in_place_detached(&[1; 12], b"", data)
                        .expect("seal"),
                );
            })
        }
        "aes-128-wrap" => {
            let kw = AesKw::new(Aes128::new(&key));
            Box::new(move |data| {
                black_box(kw.wrap(data).expect("whole semiblocks"));
            })
        }
        "aes-128-wrap-pad" => {
            let kwp = AesKwp::new(Aes128::new(&key));
            Box::new(move |data| {
                black_box(kwp.wrap(data).expect("a key"));
            })
        }
        "cmac-aes-128" => {
            let mut cmac = Cmac::new(Aes128::new(&key));
            Box::new(move |data| {
                cmac.update(data);
                let mut tag = [0; 16];
                cmac.finalize_into(&mut tag);
                black_box(tag);
            })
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
