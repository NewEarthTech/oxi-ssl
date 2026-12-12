# Contributing

## Clean room

Never read OpenSSL's source code to write oxi-ssl code, and that includes its headers (ADR 0001). Work from specifications (RFCs, FIPS publications, the NIST SP 800 series, ITU-T X.680 and X.690), from OpenSSL's man pages and release notes, and from the behavior of the `openssl` binary. When you find a behavior that no document describes, write it down in `docs/research/` with the command that shows it.

## No unsafe code

`unsafe` appears nowhere in this tree: not in library crates, tests, benches, examples, scripts, or tools. There is no exception for speed or for verification. CPU instructions such as SHA-NI and AES-NI need an `unsafe` call, so oxi-ssl goes without them. A test that scans freed memory for leftover secrets from inside the process needs `unsafe` too, so wiping is made structural by rule 2 instead, and residue is checked from outside: a parent process reads a stopped child's memory through `/proc/<pid>/mem` with `std::fs`. The rule holds outside the tree as well: no probe, harness, scratch crate, or measurement written for oxi-ssl uses `unsafe`, `asm!` included, and no claim rests on one. Every crate root has `#![forbid(unsafe_code)]`, every crate inherits the workspace lint that forbids it, and `scripts/policy-gates.sh` refuses the keyword in any Rust file.

## Rules for cryptographic code

1. Secret data never decides a branch, a loop bound, a memory index, or a division. Use `subtle` to compare and select. Use Barrett or Montgomery reduction instead of `/` and `%` on secret values. An arithmetic mask made from a secret bit or sign (such as `0u32.wrapping_sub(bit)` or `x >> 31`) is a select too: the compiler can turn it back into a branch, as Clang did to ML-KEM's message decoding in 2024. Make such masks through `subtle` (`Choice`, `ConditionallySelectable`), which puts an optimization barrier on the bit, or keep values in a range that needs no select at all.
2. Secret keys, seeds, and intermediate secrets live in types that zeroize on drop. A type that holds a secret is not `Copy`, functions take secrets by reference, and secret values are built in place in their zeroizing home, so no move, by-value call, or returned array leaves an unwiped copy behind (the AES round keys, built in one zeroed heap allocation, are the pattern).
3. Library code never panics on input. Parse input at the boundary into typed values and return `Err` for bad input. An `unwrap`, `expect`, `panic!`, or slice index that input can make fail is a bug.
4. Each algorithm exposes its specification's deterministic internal functions, such as `ML-KEM.KeyGen_internal(d, z)`, and a wrapper that draws randomness from `oxi_ssl_rand::Rng`. Known-answer tests drive the deterministic functions.
5. Each crate defines its own error enum that implements `core::fmt::Display` and `core::error::Error`. Do not add `thiserror` or any other runtime dependency without an ADR (ADR 0003).
6. Core crates build with `no_std` and `alloc`. Only `oxi-ssl-tls`, `oxi-ssl-cli`, and the `std` features use `std`.
7. Fix every compiler warning and lint finding in the code. Do not add `allow` or `expect` attributes, and do not lower a lint in configuration.
8. Code must build on the MSRV in `Cargo.toml` (`cargo +1.98 test --workspace`).

## Tests

- Put known-answer tests and differential tests in `crates/oxi-ssl-conformance/tests/<topic>.rs`. Shared helpers are in `crates/oxi-ssl-conformance/tests/common/mod.rs`.
- Put test vectors in `crates/oxi-ssl-conformance/vectors/<source>/`. Name the source URL, the commit or date, and the license in `crates/oxi-ssl-conformance/vectors/README.md`. A script in `scripts/` must regenerate each vector file.
- Put unit tests for internal helpers next to the code they test.
- Differential tests call `oxi_ssl_conformance::oracles()`. They skip, and say so on stderr, when no oracle is installed.

## Fuzzing

Every parser has a fuzz target in `crates/oxi-ssl-fuzz`, a coverage-guided fuzzer written in safe Rust (ADR 0010). `scripts/fuzz.sh list` names the targets, `scripts/fuzz.sh <target> <seconds>` runs one for that many seconds of CPU time, and `scripts/fuzz.sh all <seconds>` runs each in turn, or with `K/N` after it only the K-th of N shards of the targets in list order. The CPU time is the fuzzer's and its children's together, counted between batches, so a run ends at the first batch boundary past the budget and its summary prints the CPU and wall seconds it took. The script builds the fuzzer with `-C instrument-coverage`, overflow checks, and debug assertions into `target/fuzz/`, and runs on Linux only, since it caps memory with `prlimit` and `/proc`. Pull requests run every target for 60 CPU seconds, in three shards that run side by side; a scheduled workflow runs each for a CPU hour.

A target is a row in the `TARGETS` table in `crates/oxi-ssl-fuzz/src/targets/mod.rs`: a name, the function that runs one input, the seed files and any seeds the target makes itself, the input format that picks the mutators, the files its children may read, a memory cap, a deadline, and what it checks. Each child runs in a fresh read-only directory under `target/fuzz/` that holds only those files, so a target that runs CLI commands never writes into a checkout. Every target checks that the parser never panics, hangs, or exhausts memory. A target whose parser can write also checks that whatever it accepts writes back to the same bytes. A parser behind a signature or record protection gets a target that holds the keys and signs or seals the fuzzed input itself, so mutations reach past the check: `revocation` signs fuzzed CRLs with its fixture chain's keys, and the TLS targets seal fuzzed records under the keys their peers log. A new parser gets a row in the same change, and its seeds are the conformance vectors it reads, plus small hand-made inputs under `crates/oxi-ssl-fuzz/corpus/<target>/`.

The fuzzer saves each distinct crash, minimized, under `crates/oxi-ssl-fuzz/corpus/<target>/crashes/`, with a `.txt` note that holds the panic site or exit kind and a one-line replay command, `RUST_BACKTRACE=1 cargo run --release -q -p oxi-ssl-fuzz -- replay <target> <file>`, which runs the input in one process and prints a backtrace. Fix the bug in the crate that owns the parser and move the input into the target's corpus directory, so every later run starts from it and `cargo test -p oxi-ssl-fuzz` replays it.
