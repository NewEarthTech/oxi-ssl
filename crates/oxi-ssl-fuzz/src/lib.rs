//! A coverage-guided fuzzer for oxi-ssl's parsers, in safe Rust.
//!
//! The parent runs batches of mutated inputs in children of the same
//! binary built with `-C instrument-coverage`, reads the counters each
//! child's raw profile holds when it exits, and keeps every input that
//! reaches a counter no earlier input reached. A child catches panics
//! itself; the parent catches aborts, stack overflows, hangs, and runaway
//! memory from outside. `docs/adr/0010-fuzzing-in-safe-rust.md` explains
//! the design and the numbers behind it, and `scripts/fuzz.sh` builds
//! and runs it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod child;
pub mod cmin;
pub mod cpu;
mod der_tree;
mod dictionary;
pub mod engine;
pub mod mutate;
pub mod profile;
pub mod rng;
pub mod runner;
pub mod sandbox;
pub mod seeds;
pub mod targets;

use std::path::PathBuf;

/// The repository this crate was built from, which seed patterns are
/// relative to.
pub fn repository_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
