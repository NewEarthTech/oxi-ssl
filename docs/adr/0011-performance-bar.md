# 0011: Performance: nothing gets noticeably slower, and acceleration in safe code only

Status: accepted (2026-12-06)

## Context

The goal is a memory-safe, Rust-performant, open-source, post-quantum replacement for OpenSSL. The definition of done in `docs/ROADMAP.md` had a check for memory safety, stability, currency, OpenSSL parity, and post-quantum coverage, but none for speed. The speed figures so far sat in the reports of single units, each taken its own way at its own load: RSA about 2 to 3 times OpenSSL's time, P-256 1.4 to 1.8 times after its speed unit, finite-field DH 2 to 3 times, AES-GCM 20 to 40 times, and ML-DSA signing faster than OpenSSL. `docs/PERFORMANCE.md` now measures the whole library one way on one machine.

The owner set the bar on 2026-12-06: "openssl is never cited as particularly performant or slow, so let's not fret over fractions of seconds, let's just not allow anything to get noticeably slower". So the bar is not to beat OpenSSL. It is that no change makes oxi-ssl noticeably slower, and that nothing a person or a service feels is noticeably slower than OpenSSL.

Two facts shape how speed can be won.

- `unsafe` is banned everywhere (CONTRIBUTING.md). A CPU intrinsic is safe to call inside a `#[target_feature(enable = ...)]` function, but calling that function from an unannotated one needs an `unsafe` block (E0133), even when `-C target-feature=+aes,...` or `-C target-cpu=native` enables the feature for the whole build. This was checked on rustc 1.98.1 and 1.100.1. So AES-NI, CLMUL, SHA-NI, and hand-scheduled mulx, adx, or AVX-512 IFMA code are out of reach, and the gaps they make are permanent unless the language changes.
- The development machine runs other jobs at load averages of 20 to 40 on 16 threads, so wall-clock timings move by a factor of two from one minute to the next. An instruction count from callgrind does not depend on load, and it repeats exactly from run to run.

## Decision

1. **A regression gate on instruction counts.** Every benchmarked operation in `crates/oxi-ssl-bench` has a committed baseline in `crates/oxi-ssl-bench/baseline.tsv`: the instructions one call takes, counted by callgrind over the operation and nothing else. `python3 -I scripts/perf.py gate` counts them again and fails when any operation takes more than 10% more instructions than its baseline. A change that must make an operation slower, such as a security fix, records the new count with `scripts/perf.py record --note "<why>"`, which refuses a rise of more than 10% without a note, so the reason sits beside the number in the baseline's history. The integrator runs the gate for every batch. It counts 227 operations in about two minutes on four cores, so CI runs it too, on the toolchain the baseline names. `scripts/perf.py selftest` plants a 15% slowdown in X25519 agreement and checks that the gate fails on it.
2. **Nothing users feel is noticeably slower than OpenSSL 4.1.1 on the same machine.** That covers TLS 1.3 and 1.2 handshakes in both roles, post-quantum and classical; bulk transfer at common record sizes; key generation, signing, and verification; and the command lines people script. A gap is noticeable when a person or a service would see it in a rate or a wall time:
   - a rate a service plans capacity by (handshakes per CPU second in one role, bytes per CPU second, signatures per second) that OpenSSL beats by more than 1.5 times; or
   - a command line that takes more than 1.5 times OpenSSL's wall time and at least 0.1 s longer.
   A single call that costs a fraction of a millisecond more counts only through those figures. `docs/PERFORMANCE.md` holds the measurements, says which gaps are noticeable, and names what limits each.
3. **A gap only an instruction `unsafe` code could reach is documented, not closed with `unsafe`.** `docs/PERFORMANCE.md` gives the portable path's cost and any safe way around the gap, weighed against wire parity. For example, a TLS server can prefer ChaCha20-Poly1305 when the client offers it, where AES-GCM would be slow without AES-NI, at the cost of picking a different suite than OpenSSL would.
4. **Acceleration comes from safe code only:** portable code that LLVM vectorizes, more so in an x86-64-v3 or native build; the mulx that LLVM emits by itself from `u128` arithmetic in such builds; better algorithms, such as fixed-base tables, windowing, Karatsuba, and wider bitslicing; and less copying and allocation. A CI job builds and tests the whole workspace with `-C target-cpu=x86-64-v3`, so that build stays correct.

## Consequences

- The definition of done gains a "Performant" row whose check is the gate passing on `main` and the table in `docs/PERFORMANCE.md` showing no noticeable gap that safe code can close.
- Instruction counts are a proxy for time. Vector code does more work per instruction, so the gate can miss a change that makes code no longer vectorize while its count stays flat, and it can flag a change that adds cheap instructions. The wall-clock comparison in `scripts/perf.py compare` is the check for those cases.
- Counts move with the compiler and with glibc's `memcpy`. The baseline names the toolchain it was recorded with, and the gate warns when the toolchain differs. A toolchain update re-records the baseline with a note.
- The 10% threshold leaves room for small trade-offs, such as a stack wipe that costs 2%, without a note. Several such changes in a row add up against the same baseline until one of them crosses the line and has to say why.
- Gaps that need `unsafe`, such as AES-GCM without AES-NI and SHA-256 without SHA-NI, stay open. They are listed with their cost so a user can choose, for example, ChaCha20-Poly1305 or SHA-512 where they control the choice.
