//! A target that fails on purpose, for the engine's own tests.

use super::Outcome;

pub(crate) fn run(input: &[u8]) -> Outcome {
    if input.starts_with(b"panic") {
        panic!("selftest panic");
    }
    if input.starts_with(b"abort") {
        std::process::abort();
    }
    if input.starts_with(b"hang") {
        loop {
            std::hint::spin_loop();
        }
    }
    if input.starts_with(b"alloc") {
        let mut held = Vec::new();
        loop {
            held.push(vec![1u8; 16 << 20]);
            std::hint::black_box(&held);
        }
    }
    if input.starts_with(b"stack") {
        return recurse(input.len());
    }
    if input.starts_with(b"mismatch") {
        return Outcome::Mismatch("selftest mismatch".into());
    }
    Outcome::Accepted
}

fn recurse(depth: usize) -> Outcome {
    if depth == usize::MAX {
        return Outcome::Accepted;
    }
    let frame = std::hint::black_box([depth as u8; 512]);
    match recurse(depth + 1) {
        Outcome::Rejected => Outcome::Rejected,
        _ if frame[0] == 0 => Outcome::Accepted,
        other => other,
    }
}
