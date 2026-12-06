//! The engine against the self-test target, which fails on purpose in
//! every way a parser can.

#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::time::Duration;

use oxi_ssl_fuzz::engine::{self, Options};
use oxi_ssl_fuzz::targets::SELFTEST;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oxi-ssl-fuzz-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("out/corpus")).expect("scratch directory");
    dir
}

#[test]
fn every_failure_kind_is_caught_saved_and_minimized() {
    let dir = scratch("kinds");
    let inputs: [&[u8]; 6] = [
        b"panic!!!",
        b"abort...",
        b"hang",
        b"alloc",
        b"stack",
        b"mismatch",
    ];
    for input in inputs {
        std::fs::write(
            dir.join("out/corpus")
                .join(String::from_utf8_lossy(&input[..4]).as_ref()),
            input,
        )
        .expect("seed file");
    }
    let options = Options {
        target: &SELFTEST,
        cpu_budget: Duration::from_secs(10),
        seed: 1,
        root: dir.clone(),
        out: dir.join("out"),
        crashes: dir.join("crashes"),
        timeout: Duration::from_millis(1000),
        memory: 64 << 20,
        log_every: Duration::from_secs(60),
        batch: None,
        blind: false,
    };
    let summary = engine::run_with(
        &options,
        PathBuf::from(env!("CARGO_BIN_EXE_oxi-ssl-fuzz")),
        None,
    )
    .expect("engine run");
    let kinds: Vec<&str> = summary
        .crashes
        .values()
        .map(|crash| crash.kind.as_str())
        .collect();
    for kind in ["panic", "abort", "timeout", "stack-overflow", "mismatch"] {
        assert!(kinds.contains(&kind), "{kind} not in {kinds:?}");
    }
    assert!(
        kinds.contains(&"alloc-failure") || kinds.contains(&"out-of-memory"),
        "no memory failure in {kinds:?}"
    );
    let panic = summary
        .crashes
        .values()
        .find(|crash| crash.kind == "panic")
        .expect("panic crash");
    assert_eq!(std::fs::read(&panic.path).expect("saved input"), b"panic");
    let note = std::fs::read_to_string(panic.path.with_extension("txt")).expect("note");
    assert!(
        note.contains("replay: RUST_BACKTRACE=1 cargo run"),
        "{note}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
