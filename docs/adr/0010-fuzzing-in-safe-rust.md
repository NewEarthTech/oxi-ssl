# 0010: Fuzzing in safe Rust, with coverage read from raw profiles

Status: accepted (2026-12-04)

## Context

The roadmap calls oxi-ssl stable only when every parser has a fuzz target that runs for one CPU hour with no panic, hang, or out-of-memory. No Rust file in the tree may use `unsafe`, and no crate may have a build script (CONTRIBUTING.md). The usual tools break both rules:

- cargo-fuzz drives libFuzzer through `libfuzzer-sys`, whose build script compiles libFuzzer's C++ runtime. Its `fuzz_target!` macro exports an `extern "C"` entry point with `#[no_mangle]`, which edition 2024 spells `#[unsafe(no_mangle)]`.
- afl.rs and honggfuzz-rs also build a C runtime and link compiler plugins or callbacks into the target.
- Coverage feedback inside the process needs a pointer to the counters: SanitizerCoverage calls `extern "C"` hooks, and the `__llvm_prf_cnts` section is only reachable through a raw pointer.

So the feedback has to come from outside the process.

## Decision

`crates/oxi-ssl-fuzz` is the fuzzer, in safe Rust with no new dependency. `scripts/fuzz.sh` builds it with `-C instrument-coverage`, overflow checks, and debug assertions.

- **Coverage.** The parent sends a batch of inputs to a child, which is the same binary run as `oxi-ssl-fuzz child <target>`. When the child exits, the profiler runtime that rustc links in writes a raw profile. The parent reads the header and the counters from that file, 76 KB with every target in one binary, and checks the sizes against the binary's ELF section headers. A batch that reaches a counter no earlier batch reached is split in halves, and each half runs in a fresh child, until each input that reaches a new counter on its own is found and kept. A batch starts at 64 inputs, doubles after each batch that finds nothing new and runs under half a second, up to 4,096, and drops back to 64 after a find.
- **Crashes.** The child runs each input under `catch_unwind` with a panic hook that records the site, and writes a line for each panic or round-trip mismatch, and a progress line at least every 64 inputs and every 10 ms. An abort, a stack overflow, or an allocation failure ends the child. The parent then runs each input after the last progress line alone in a fresh child to find the one that kills it. The parent kills a child, by the PID it spawned, when no progress line arrives within the target's deadline. It also kills a child whose resident memory in `/proc/<pid>/status` passes the target's cap, and spawns every child under `prlimit --as` with the same cap. Each child runs in a fresh read-only directory that holds only the files its target names, and a variable names that directory. The CLI target runs commands only in a process inside one, and `replay` starts such a child, so a target that runs CLI commands reads its key fixtures and writes nothing, whatever directory the fuzzer starts in. A crash is keyed by its panic site, or by how the child ended, and saved once, minimized, with a one-line replay command.
- **Budget.** A run lasts a budget of CPU time: the parent's user and system time, every thread included, plus that of each child it has reaped, which `/proc/self/stat` reports as `utime`, `stime`, `cutime`, and `cstime` in ticks of 1/100 s. A child's time joins the count only once the parent has reaped it. Every child exits, or is killed and reaped, at the end of its batch, so the parent checks the budget between batches, when no child is running. The batch that crosses the budget runs to the end, with any bisection or minimizing it starts, and the summary prints the CPU and wall seconds the run took. A wall-time budget would undercount on a shared machine: at a load average of 40 on 16 threads, an hour of wall time can give the target well under half a CPU hour.
- **Targets and mutators.** A target is a row in one table: a name, the function that runs one input, seed file patterns, the input format, the files its children may read, a memory cap, a deadline, and its checks. Every target checks for no panic, hang, or runaway memory, and targets whose parser writes also check that what they accept writes back to the same bytes. Byte mutators run for every format. DER mutators edit a parsed tag-length-value tree: tags, length forms and values, nesting, and element order. PEM mutators edit labels, line lengths, padding, and headers, and mutate a block's DER. Argument mutators edit NUL-separated argument lists. The dictionary holds the key registries' object identifiers, the RFC 7468 labels, and the options the CLI's own `-help` lists. A seeded xoshiro256** generator drives every choice, so a run replays from its seed.

## Measurements

All numbers come from a prototype on the DER reader, walked generically, with the 17 DER files in `crates/oxi-ssl-conformance/vectors/oracle-der/` as seeds and the same byte mutators for every mode. The machine has 16 threads and was shared with other jobs, so each comparison ran its modes at the same time on separate cores, and each number carries the load average when it was taken.

Four modes were measured:

- **profile**: this ADR's design, at fixed batch sizes;
- **adaptive**: the same, with the batch sizes above;
- **memory read**: a long-lived child that reads its own `__llvm_prf_cnts` section through `/proc/self/mem` after every input and reports newly hit counters, which needs no bisection;
- **blind**: batches with no feedback, so the corpus stays the seeds.

A fifth design, where the parent reads the child's counters through `/proc/<pid>/mem` after every input, ran at 11,000 inputs per second at load 38, a fifth of the memory read's rate in the same minute, because every input waits for two context switches. It went no further.

Reading a raw profile costs a fraction of a batch. A whole-binary raw profile was 211 KB. Reading it with this fuzzer's parser took 78 to 213 µs over three runs of 50 reads each at load 36 to 38. `llvm-profdata show --all-functions --counts` took 23 to 27 ms on the same file, and `llvm-profdata merge -sparse` took 25 to 31 ms, about 200 times as long. The fuzzer now reads only the 152-byte header and the counters.

Inputs per second on one core by batch size, the median of three rounds that ran the three modes at the same time, with the range, at load 23 to 36:

| Batch | Profile | Blind | Memory read |
|---|---|---|---|
| 1 | 224 (147 to 349) | 224 (151 to 350) | 19,065 (13,770 to 22,987) |
| 4 | 1,050 (902 to 1,181) | 1,063 (925 to 1,181) | 21,795 (21,383 to 30,851) |
| 16 | 4,101 (3,280 to 4,126) | 4,259 (3,473 to 4,329) | 24,039 (23,310 to 36,292) |
| 64 | 13,428 (11,263 to 17,166) | 14,545 (12,250 to 18,124) | 25,234 (22,680 to 37,092) |
| 256 | 51,395 (38,255 to 53,721) | 57,917 (45,392 to 60,576) | 25,581 (24,236 to 38,648) |
| 1,024 | 106,958 (101,745 to 118,567) | 131,885 (126,181 to 137,727) | 24,748 (24,724 to 39,607) |
| 4,096 | 174,584 (114,375 to 176,426) | 228,590 (152,102 to 239,753) | 25,041 (19,527 to 25,587) |

Up to 256 inputs a batch, the profile modes run at about the batch size divided by 4.5 ms, the cost of starting a child, letting it exit, and reading its profile. The memory read does not depend on the batch: its child spent 11 to 25 µs of each input reading 27 KB of counters, more than the parse itself. At 4,096 the profile mode runs at three quarters of blind, the rest going to bisection and to mutating a larger corpus.

Coverage over ten minutes, as counters hit, all four modes at once, at load 27 to 35:

| Mode | Inputs per second | 1 s | 5 s | 10 s | 60 s | 600 s |
|---|---|---|---|---|---|---|
| profile, batch 4,096 | 164,146 | 154 at 2 s | 171 | 175 | 178 | 179 |
| adaptive | 167,724 | 144 | 170 | 176 | 178 | 178 |
| memory read, batch 4,096 | 34,862 | 164 | 171 | 171 | 176 | 179 |
| blind, batch 4,096 | 194,313 | 169 | 174 | 174 | 176 | 176 |

The rates are over the ten minutes. The first four columns come from a second, one-minute run at load 28 that logged every second. The seeds alone reach 90 counters.

The memory read reached 164 counters in its first second, since it keeps each input that hits a new counter at once, while the batch modes spent that second on bisection. By ten seconds the batch modes had caught up. The memory read then ran at a fifth of their rate, because reading 27 KB of counters through `/proc/self/mem` took 11 to 25 µs per input, longer than parsing the input. Blind ran fastest and stopped at 176 counters.

The adaptive profile design wins: it matches the best coverage and runs near the blind rate once new coverage gets rare, which is most of an hour. It reads a file the toolchain writes rather than its own memory, so it also leaves `/proc/self/mem`, which can write to the process, out of the tree.

## Planted bugs

Five bugs went into a scratch copy of the DER reader outside the repository: a panic, an abort, a hang, a runaway allocation, and a dropped element that breaks the round trip. Each fires only when a constructed element's first two children have one exact pair of lengths, and no seed holds an element of either length. The fuzzer and a blind run of the same binary ran side by side on the `der` target for 15 minutes, three times with generator seeds 1, 2, and 3, at load 30 to 37. Seconds to the first find, per seed, with a dash for none in 900 s:

| Bug | Guided | Blind |
|---|---|---|
| hang | 24, 13, 224 | 127, 759, 899 |
| panic | 74, 177, 76 | 280, 220, - |
| abort | 104, 338, 89 | 861, 620, - |
| round-trip mismatch | 190, 126, - | -, -, - |
| runaway allocation | -, 577, 812 | -, -, - |

The fuzzer found 13 of the 15 and the blind run 7, each later than the fuzzer on the same seed. A first set of plants keyed on an element's length and its first child's, at lengths near those in the seeds. Over two seeds the blind run found 9 of those 10 within 15 minutes and 2 of them before the fuzzer, because one mutation that resizes the child changes both lengths together.

## Consequences

- Runs are Linux only. The raw profile works on macOS too, but macOS does not enforce `RLIMIT_AS` and has no `/proc`, so its memory cap would rest on polling `ps`. Windows has neither `prlimit` nor `/proc`, and a job object's memory limit needs `unsafe` calls. Both are unsupported until someone needs them. The crate builds and its tests pass everywhere, and the tests that spawn children run on Linux only.
- LLVM promises no stability for the raw profile. The reader knows versions 10 (Rust 1.96 to 1.98) and 11 (Rust 1.99 and later) and refuses any other by name, and the CI jobs pin Rust 1.100.
- A coverage build runs targets several times slower than a release build: the PEM target's seeds take 4.3 s instrumented and 0.62 s in release, because constant-time base64 decoding has a counter in every small region. An SLH-DSA s-set private key takes seconds to check, so the private-key target allows 30 s per input and leaves those keys out of its seeds.
- Pull requests run every target for 60 CPU seconds (`ci.yml`), and a scheduled workflow runs each for a CPU hour (`fuzz.yml`), so `scripts/check.sh` stays fast.
