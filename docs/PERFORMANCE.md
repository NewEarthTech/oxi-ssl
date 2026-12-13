# Performance

oxi-ssl aims to be a memory-safe, Rust-performant, post-quantum replacement for OpenSSL. ADR 0011 sets the bar: no change makes an operation noticeably slower, and nothing a person or a service feels is noticeably slower than OpenSSL 4.1.1 on the same machine, except where only `unsafe` code could close the gap. This file is the measurement behind that bar: what users feel today, what limits each gap, and the ranked work that closes the gaps safe code can close.

A gap is noticeable (ADR 0011) when OpenSSL is more than 1.5 times as fast at something a person or a service feels: a handshake in one role, bulk protection at 1 KiB or 16 KiB, a key generation, signature, verification, or agreement, a digest or MAC over 16 KiB, or a password KDF; or when a command line takes 1.5 times OpenSSL's wall time and at least 0.1 s longer. A short digest or a single HKDF call counts only through the handshake it is part of.

## The answer in brief

These figures were taken at 585eea39 on 2026-12-11 with no other build or test running, at load averages of 1.8 to 2.9 on the 16 threads (How the numbers were taken). The quiet machine made both sides faster than in the earlier, loaded sweeps, ours by 1.01 to 6.7 times (the TLS receive rows most, after the scan work) and OpenSSL's by 1.00 to 5.0, often by more than ours where it runs vector or AES-NI code, so some ratios rose. None of our figures got slower, and no instruction count rose by more than 0.71% since the baseline but the TLS 1.2 ECDSA server's 2.40% (Handshakes).

- **Handshakes.** oxi-ssl spends less CPU per handshake than OpenSSL's `s_server` and `s_time` in 10 of the 12 role and configuration rows (0.49 to 0.75 times), post-quantum and classical, TLS 1.3 and 1.2. A server with an RSA-2048 certificate took 1.27 and 1.35 times OpenSSL's CPU per handshake (TLS 1.3 and 1.2), under the line, before `pqc-slice-perf-bignum3`, which took 10% off its instructions (13.07 to 11.77 million for TLS 1.3) and RSA-2048 signing from 1.72 to 1.46 times OpenSSL's time; the handshake rows were not timed again. RSA-2048 signing is 89% of that server's instructions, and what limits it is the bignum row below.
- **Bulk transfer.** This is the gap users feel most. Without AES-NI, which needs `unsafe`, AES-GCM records take 20 to 44 times OpenSSL's time. ChaCha20-Poly1305, which our client offers first since 265fca8, seals a 16 KiB record in 2.6 times OpenSSL's time in the default build and 1.6 in the x86-64-v3 build, and receives one in 3.2 and 2.2 times, where the receive rows read 17 times before the content-type scan of work item 2 landed. OpenSSL limited to SSE2, as our default build is, seals 1.7 times slower than we do. Over TCP, our `s_client` spends 2.87 CPU seconds per GiB downloading from `openssl s_server` with ChaCha20-Poly1305 (2.43 in the x86-64-v3 build), where `openssl s_client` spends 1.17 with that suite and 0.99 with AES-256-GCM, its own first choice. About 1.1 of our 2.87 is the records; most of the rest is the command line's I/O (work item 13). Work items 12 and 13 have since landed (`pqc-slice-perf-tls12`, below): at load 8 to 9, the same download took our client 3.04 s per GiB at 3ba3fd57 and 1.98 after them, against 1.25 for `openssl s_client`.
- **Keys and signatures.** ML-KEM, ML-DSA, Ed25519, Ed448, X448, P-384, P-521, and scrypt are faster than OpenSSL. RSA and finite-field DH run in safe code at 1.43 to 1.48 times OpenSSL's time for RSA's private-key operations, 1.10 to 1.47 for its public ones, and 1.13 to 1.48 for ffdhe2048 to 8192 agreement (load 4.0 to 25.6), where they were 1.65 to 1.75, 1.25 to 1.51, and 1.33 to 1.54: since `pqc-slice-perf-bignum3`, every exponentiation modulo 1024 to 3072 bits runs in digits of 61 bits, and runs a product every 2.05 cycles, near the 1.9 cycles the multiplier takes, and at 6144 bits a product takes one step of Karatsuba's method over halves in those digits (the bignum row). SLH-DSA's SHA2 sets (1.53 to 2.20, from SHA-NI) are noticeably slower; P-256 (1.11 to 1.39) and X25519 agreement (1.22) are not.
- **Command lines.** Short commands take 0.49 to 0.70 of OpenSSL's time, and `dhparam 2048` a third of it on average (5.7 s of CPU against 16.9 s). Three are noticeably slower: `enc -aes-256-cbc` of 64 MiB (1.67 s against 0.082 s, from AES-NI), `dgst -sha256` of 64 MiB (0.160 s against 0.046 s, from SHA-NI), and signing with SLH-DSA-SHA2-128s (0.253 s against 0.112 s, from SHA-NI). `enc -chacha20` of 64 MiB takes 1.58 times OpenSSL's time but only 0.024 s longer, so it is under the line.
- **The x86-64-v3 build** is faster almost everywhere, by up to 2.1 times (ChaCha20 by 2.1, ChaCha20-Poly1305 records by 1.3 to 1.6, ML-KEM by 1.3 to 1.4, ML-DSA verification by 1.35 to 1.42, SLH-DSA's SHA2 sets by 1.27 to 1.36, the SHA-512 family by 1.3, SHA-256 by 1.24), and passes every test.
- **Digests and MACs.** RIPEMD-160 runs faster than OpenSSL (0.67 of its time), and SHA-3, SHAKE, KMAC, the Keccak digests, and HMAC-SHA3-256 within 1.09 times of it. SHA-256 and SHA-1 stay noticeably slower (4.98 and 2.41 times), all of it the SHA extensions and OpenSSL's run-time choice of AVX2: with only SSE2, OpenSSL takes 0.94 and 0.92 of our default build's time. Since work item 15 the SHA-512 family takes 1.36 to 1.40 times OpenSSL's time at 16 KiB in the default build (1.68 to 1.71 before) and 1.30 to 1.31 in the x86-64-v3 build, and MD5 1.04.
- **Gaps that are not `unsafe`'s alone.** One kind of row is over the line by more than an instruction set accounts for. Triple DES in CBC encryption runs at 24 MB/s against OpenSSL's 37 (1.57 times; 13.8 before work item 14 ran each chained block alone instead of in a 64-block bitsliced pass, 2.30 after its first round), and what is left is the ALU work of a constant-time round: each S-box output bit is a 64-bit table rotated by the S-box's input, a rotation, an AND, and an OR a bit, 103 ALU operations a round where OpenSSL's round is eight table lookups indexed by secret bits. Work item 15 took the other two, the SHA-512 family's default-build rows and MD5-SHA1, under the line in safe code. Safe code has since cut the receive path past the cipher (work item 12) and the command line's bulk I/O (work item 13), though neither brought its rows under the line.

## Handshakes

CPU time per handshake in one role, over loopback TCP, minimum of three runs of 3 seconds. Ours is `oxi-ssl-bench tls-server` or `tls-client`; OpenSSL is `s_server -quiet` or `s_time -new`.

| Configuration | Role | Default | x86-64-v3 | OpenSSL 4.1.1 | Ours / OpenSSL | Noticeable | Load |
|---|---|---|---|---|---|---|---|
| tls13-X25519MLKEM768-ML-DSA-65 | server | 360 µs | 315 µs | 587 µs | 0.61 | no | 2.4–2.5 |
| tls13-X25519MLKEM768-ML-DSA-65 | client | 408 µs | 376 µs | 544 µs | 0.75 | no | 2.4–2.5 |
| tls13-X25519MLKEM768-P-256 | server | 190 µs | 181 µs | 348 µs | 0.55 | no | 2.4–2.6 |
| tls13-X25519MLKEM768-P-256 | client | 302 µs | 287 µs | 521 µs | 0.58 | no | 2.4–2.6 |
| tls13-X25519-P-256 | server | 149 µs | 147 µs | 293 µs | 0.51 | no | 2.4–2.7 |
| tls13-X25519-P-256 | client | 231 µs | 227 µs | 474 µs | 0.49 | no | 2.4–2.7 |
| tls13-X25519-RSA-2048 | server | 970 µs | 925 µs | 766 µs | 1.27 | no | 2.4–2.7 |
| tls13-X25519-RSA-2048 | client | 226 µs | 223 µs | 436 µs | 0.52 | no | 2.4–2.7 |
| tls12-ECDHE-ECDSA-AES128-GCM-SHA256 | server | 143 µs | 141 µs | 242 µs | 0.59 | no | 2.3–2.6 |
| tls12-ECDHE-ECDSA-AES128-GCM-SHA256 | client | 228 µs | 227 µs | 363 µs | 0.63 | no | 2.3–2.6 |
| tls12-ECDHE-RSA-AES128-GCM-SHA256 | server | 965 µs | 924 µs | 713 µs | 1.35 | no | 2.4–2.4 |
| tls12-ECDHE-RSA-AES128-GCM-SHA256 | client | 228 µs | 222 µs | 328 µs | 0.70 | no | 2.4–2.4 |

On this quiet machine one run's CPU per handshake differed from another's by at most 5.4% for the same side (the spread columns of `target/perf/tls.tsv`), where at load 33 to 41 it differed by up to 2.4 times. Against the loaded sweep before, our rows took 1.35 to 3.3 times less CPU and OpenSSL's 1.8 to 3.2 times less, and the two RSA server rows moved from 1.34 and 1.42 to 1.27 and 1.35.

What limits ours, from callgrind over the same handshakes in memory (the gate's `tls/*` rows, with the peer's work excluded); between our own client and server the suite is now ChaCha20-Poly1305 with SHA-256 (265fca8). An X25519 and P-256 server spends 34% in X25519, 19% in the ECDSA signature, and 22% in SHA-256 for the transcript and HKDF; the client spends 39% verifying the ECDSA signature and 25% in X25519. With X25519MLKEM768 and an ML-DSA-65 certificate, the server spends 36% signing and 15% in X25519; the client spent 44% decoding the server's ML-DSA public key twice, once to check its signature and once in the chain check for the security level (ExpandA alone was 37%; the third decode a profile showed is the server configuration's, outside the measured handshake). Since `pqc-slice-perf-tls12` it decodes the key once, and the client takes 21% fewer instructions (below). With an RSA-2048 certificate the server spends 90% in the RSA-PSS signature. OpenSSL's figure includes its per-connection costs, which is why it trails on every row but RSA.

The TLS 1.2 server rows count 2.40% (ECDSA certificate) and 0.25% (RSA) more instructions than their baseline, 1,375,270 to 1,408,326 and 12,974,593 to 13,007,510, under the gate's 10%. Callgrind over one handshake at the baseline's commit (e9753a19) and at 585eea39 puts 32,869 of the ECDSA row's 32,713 more instructions in glibc's `memset`, called from `calloc`. The server now builds seven sets of the client's codes per handshake (`CodeSet` in `crates/oxi-ssl-tls/src/codec.rs`, a zeroed 8 KiB bitmap) where it built three: two in `signing_for` and one in `config::in_order` since 9f3869e3, and one in `full_handshake` since f09504aa, the TLS polish. glibc zeroes 8 KiB with `rep stosb`, which callgrind counts as one instruction per byte; X25519's key generation and ladder take 3,700 fewer and the TLS code itself about 3,500 more. In time it does not show: `perf.py ab` puts the baseline commit's harness and this one at 1.00 by minimum and by median for both TLS 1.2 server rows (91.6 µs against 91.2 µs for ECDSA, 904.6 µs against 902.8 µs for RSA), nine alternating runs at load 1.9 to 2.1.

## Bulk transfer

Record protection in memory, the `tls-record/*` rows: one record sealed (`send`) or opened and read (`receive`) by a TLS 1.3 connection, against `openssl speed -aead` for the same cipher and size, by time on a CPU.

| Operation | Default | x86-64-v3 | OpenSSL 4.1.1 | Ours / OpenSSL | Load |
|---|---|---|---|---|---|
| AES-256-GCM send, 16 KiB | 119 MB/s | 117 MB/s | 5,126 MB/s | 43.2 | 2.2–2.3 |
| AES-256-GCM receive, 16 KiB | 115 MB/s | 115 MB/s | 5,092 MB/s | 44.1 | 2.2–2.4 |
| ChaCha20-Poly1305 send, 16 KiB | 1,168 MB/s | 1,879 MB/s | 3,048 MB/s | 2.6 | 2.2–2.3 |
| ChaCha20-Poly1305 receive, 16 KiB | 929 MB/s | 1,355 MB/s | 3,008 MB/s | 3.2 | 2.2–2.4 |
| AES-128-GCM send, 1 KiB | 130 MB/s | 127 MB/s | 2,843 MB/s | 21.9 | 2.2–2.3 |
| ChaCha20-Poly1305 send, 1 KiB | 831 MB/s | 1,165 MB/s | 2,902 MB/s | 3.5 | 2.2–2.3 |
| ChaCha20-Poly1305 receive, 1 KiB | 629 MB/s | 820 MB/s | 2,849 MB/s | 4.5 | 2.2–2.4 |

Receiving still costs more than sending, but no longer five times as much. The content-type scan of work item 2 landed in ed5f7fe9, 64 bytes at a time, and a 16 KiB ChaCha20-Poly1305 record received now takes 282,092 instructions, against 204,910 to open it (967,682 before the scan). In time it takes 17.5 µs where opening takes 13.8, and the 3.7 µs between is the receive path: the scan (17,000 instructions), three copies of the record, and the wipe of the plaintext that `Connection::read` hands out. That wipe calls `zeroize` on the `Vec<u8>`, which the crate does one volatile byte store at a time (22,600 instructions a 16 KiB record), where `zeroize` on the slice is a `memset` behind an optimization barrier. With the slice form, in a copy of the tree outside the repository, receiving a 16 KiB ChaCha20-Poly1305 record took 15.5 µs instead of 17.5 (1.13 times as fast, 1.17 in the x86-64-v3 build) and a 1 KiB one 1.09 times as fast, by minimum and by median of nine alternating runs at load 2.1 to 2.3; AES-GCM did not move. That is work item 12, landed on `pqc-slice-perf-tls12` with the same gain (below).

End to end, over loopback TCP with a P-256 certificate and TLS 1.3, in CPU seconds per GiB of a 64 MiB file fetched with `s_client` from `s_server -WWW`, minimum of five alternating runs at load 1.8 to 2.1, servers on core 13 and clients on core 3:

| Transfer | Suite | oxi-ssl | oxi-ssl, x86-64-v3 | OpenSSL 4.1.1 |
|---|---|---|---|---|
| Download: each `s_client` from `openssl s_server`, client's CPU | each client's first choice | 2.85 (ChaCha20-Poly1305) | 2.42 | 0.99 (AES-256-GCM) |
| Download | ChaCha20-Poly1305 | 2.87 | 2.43 | 1.17 |
| Download | AES-256-GCM | 11.34 | 11.37 | 0.98 |
| Upload: each `s_server` to `openssl s_client`, server's CPU | the client's first choice, AES-256-GCM | 9.60 | 9.60 | 0.48 |
| Upload | ChaCha20-Poly1305 | 1.44 | 0.80 | 0.80 |

The upload rows read the server's CPU time from `/proc` in ticks of 10 ms, so each figure there is good to about 0.16 s per GiB. Our `s_server`, like `openssl s_server`, answered `openssl s_client` with AES-256-GCM, the client's first choice. Of the 2.87 s our client spends per GiB with ChaCha20-Poly1305, 1.8 to 1.95 are user time and 0.9 to 1.1 system time, against 0.54 to 0.70 and 0.53 to 0.62 for `openssl s_client` (six runs each in two sessions, writing into a pipe). The records take about 1.1 s (the receive row above); most of the rest is the command line's I/O. It hands the stream between threads in small pieces and writes it out 8 KiB at a time: 8,741 `futex` calls and 8,182 writes for 64 MiB, against no `futex` calls and 4,116 writes for `openssl s_client` (`strace -c`). That is work item 13, landed on `pqc-slice-perf-tls12` (below): 7 `futex` calls and 4,096 writes for all threads.

These figures replace the ones from the prototype branches' `oxi-ssl-bench tls-get` and `tls-send`, which the harness no longer has; the prototypes below keep theirs as they were measured.

## Keys, signatures, and agreement

Time on a CPU per operation, minimum of three runs, against `openssl speed` without `-elapsed`.

| Operation | Default | x86-64-v3 | OpenSSL 4.1.1 | Ours / OpenSSL | Load |
|---|---|---|---|---|---|
| RSA-2048 sign | 720.4 µs | 718.9 µs | 492.6 µs | 1.46 | 4.0–19.7 |
| RSA-2048 verify | 16.7 µs | 16.3 µs | 14.1 µs | 1.18 | 4.0–19.7 |
| RSA-2048 decrypt | 739.6 µs | 746.8 µs | 501.0 µs | 1.48 | 4.0–19.7 |
| ECDSA P-256 sign | 19.4 µs | 19.3 µs | 15.8 µs | 1.22 | 2.2–2.5 |
| ECDSA P-256 verify | 54.7 µs | 52.2 µs | 49.1 µs | 1.11 | 2.2–2.5 |
| ECDH P-256 | 52.4 µs | 50.3 µs | 37.8 µs | 1.39 | 2.2–2.4 |
| X25519 agreement | 32.5 µs | 33.0 µs | 26.7 µs | 1.22 | 2.2–2.3 |
| Ed25519 sign | 13.5 µs | 13.3 µs | 31.5 µs | 0.43 | 2.2–2.4 |
| Ed25519 verify | 33.7 µs | 33.5 µs | 85.5 µs | 0.39 | 2.2–2.4 |
| Ed448 sign | 145 µs | 144 µs | 175 µs | 0.83 | 2.2–2.4 |
| X448 agreement | 150 µs | 151 µs | 180 µs | 0.83 | 2.2–2.4 |
| ffdhe2048 agreement | 260.9 µs | 264.3 µs | 231.6 µs | 1.13 | 4.6–10.1 |
| ML-KEM-768 encapsulate | 17.4 µs | 12.6 µs | 26.3 µs | 0.66 | 2.3–2.4 |
| ML-KEM-768 decapsulate | 28.2 µs | 21.8 µs | 39.9 µs | 0.71 | 2.3–2.4 |
| X25519MLKEM768 encapsulate | 62.4 µs | 58.0 µs | 86.3 µs | 0.72 | 2.4–2.5 |
| ML-DSA-65 sign | 154 µs | 123 µs | 213 µs | 0.72 | 2.3–2.5 |
| ML-DSA-65 verify | 15.1 µs | 11.2 µs | 61.7 µs | 0.24 | 2.3–2.5 |
| SLH-DSA-SHA2-128f sign | 10.6 ms | 7.87 ms | 5.24 ms | 2.01 | 2.2–2.5 |
| SLH-DSA-SHAKE-128f sign | 27.5 ms | 26.3 ms | 26.8 ms | 1.02 | 2.4–2.6 |

RSA key generation runs from a seeded generator, so a one-second run of those rows makes the same few keys, and a 4096-bit row can be one unlucky key: the per-operation table at the end reads 4.04 times OpenSSL for RSA-4096 and 1.11 for RSA-3072 that way. Over many keys, by CPU time per key at load 5.2 to 5.7 on core 13: the harness's first 484 seeded 2048-bit keys took 41.3 ms each and its first 114 4096-bit keys 529 ms; OpenSSL's `genpkey`, less its start-up (5.5 ms), took 35.8 ms over 200 fresh 2048-bit keys and 386 ms over 60 4096-bit ones, and 51.4 and 581 ms with AVX2, BMI1, BMI2, and ADX masked. That is 1.15 times OpenSSL at 2048 bits and 1.37 at 4096, and 0.80 and 0.91 times its path without those instructions. Before `pqc-slice-perf-bignum3`, at load 2.0 to 2.2, the same measure read 1.18 and 1.50 to 1.57, and at load 13 1.44 to 1.53 and 1.39 to 1.48. Miller-Rabin's exponentiations, the private-key operations' kernel, were about 85% of it then; trial division 8%.

ML-DSA's instruction counts used to rise and fall with how oxi-ssl-pkey's codegen units fell. SampleInBall drew its challenge bytes from the XOF one call at a time, so an ML-DSA-65 verification spent 219 instructions in the sponge's squeeze while the two shared a unit and 4,720 once the multi-prime RSA change moved squeeze to another. Since `pqc-slice-mldsa-inline` it squeezes a block at a time, ExpandA's first squeeze takes four blocks in one call, and bit packing stays out of line (inlined into verification's loop over the rows of w, it cost 1,900 instructions there). With 16 units, as built, verification counts 0.35 to 0.42% under its count before the RSA change (e1974ae5), signing 0.18 to 0.22%, and key generation 0.04 to 0.08%. With 4 or 64 units, verification and key generation count within 160 instructions of those figures, and signing the same or up to 0.27% less.

## Command lines

Wall time, minimum of ten alternating runs, at load 2.2 to 2.4. A short command's slowest run took up to twice its fastest, and a key generation's random prime search up to 21 times, so only the minimum is read here.

| Command | Default | x86-64-v3 | OpenSSL 4.1.1 | Ours / OpenSSL | Noticeable |
|---|---|---|---|---|---|
| `rand -hex 32` | 2.1 ms | 1.8 ms | 3.3 ms | 0.64 | no |
| `dgst -sha256`, 64 bytes | 2.1 ms | 1.8 ms | 3.0 ms | 0.68 | no |
| `dgst -sha256`, 64 MiB | 0.160 s | 0.131 s | 0.046 s | 3.46 | yes |
| `dgst -sha3-256`, 64 MiB | 0.128 s | 0.126 s | 0.130 s | 0.98 | no |
| `enc -aes-256-cbc -pbkdf2`, 64 MiB | 1.67 s | 1.65 s | 0.082 s | 20.4 | yes |
| `enc -chacha20 -pbkdf2`, 64 MiB | 0.065 s | 0.044 s | 0.041 s | 1.58 | no, 0.024 s longer |
| `genpkey` Ed25519, P-256, ML-DSA-65, ML-KEM-768, SLH-DSA-SHA2-128f | 1.9 to 2.5 ms | 1.9 to 2.2 ms | 3.8 to 4.2 ms | 0.49 to 0.61 | no |
| `genpkey` RSA-2048 | 13.7 ms | 12.7 ms | 27.3 ms | 0.50 | no |
| `pkey -pubout` ML-DSA-65 | 2.8 ms | 2.6 ms | 4.2 ms | 0.66 | no |
| `pkeyutl -sign` Ed25519, ML-DSA-65, P-256 | 1.9 to 2.5 ms | 1.8 to 2.5 ms | 3.6 to 4.2 ms | 0.53 to 0.59 | no |
| `pkeyutl -sign` SLH-DSA-SHA2-128s | 0.253 s | 0.185 s | 0.112 s | 2.25 | yes |
| `dgst -sha256 -sign` RSA-2048 | 3.6 ms | 3.3 ms | 5.1 ms | 0.70 | no |

The RSA-2048 key generation row is the luckiest of ten prime searches on each side, so it says only that neither side is slow; the per-key figures under Keys are the steadier ones. Before work items 7 and 10, `dgst -sha256` of 64 MiB took 6.40 times OpenSSL's time, at load 26 to 30.

`oxi-ssl dgst -sha256 -sign` with a P-256 key failed ("Error setting context") when the row was set up, so the P-256 row uses `pkeyutl -sign -rawin -digest sha256`. The command signs now: at a385772e it exits 0, and OpenSSL 4.1.1's `dgst -sha256 -verify` takes its signature.

### DH parameter generation

`dhparam -quiet -G 2048`: wall time per run, nine rounds for each generator, oxi-ssl and both oracles in a fresh random order each round. A safe-prime search ends at a random candidate, so one command's runs spread by a factor of up to 200, and a median of nine moved by a factor of two or more between two sessions of the same binary; the pooled rows over 27 runs are the steadier figures. Before is `pqc-slice` at 6a3dff6a, at load 18 to 26, when two sessions put 4.1.1's pooled median at 14.3 and 14.7 s and its mean CPU at 21.5 and 23.5 s. After and the oracles are one session at 585eea39, at load 1.6 to 2.5.

| Generator | Before | After | OpenSSL 4.1.1 | OpenSSL 3.5.10 | After / 4.1.1 | Noticeable |
|---|---|---|---|---|---|---|
| `-2` | 38.6 s (0.9–137) | 2.2 s (0.5–11.5) | 8.3 s (0.9–36.7) | 14.5 s (0.3–41.2) | 0.27 | no |
| `-3` | 14.0 s (1.8–63) | 8.1 s (0.5–14.2) | 11.2 s (3.6–83.2) | 14.8 s (1.9–45.2) | 0.72 | no |
| `-5` | 17.4 s (4.9–135) | 6.5 s (2.1–17.3) | 14.1 s (0.6–62.7) | 5.7 s (1.0–24.2) | 0.46 | no |
| All 27, median | 19.9 s | 3.2 s | 11.2 s | 7.3 s | 0.29 | no |
| All 27, mean CPU | 35.1 s | 5.7 s | 16.9 s | 13.9 s | 0.34 | no |

Before, the mean was 1.63 times 4.1.1's, over the line. What limited it, from callgrind over one 2048-bit search from a fixed seed, which finds the same prime both ways: Fermat tests to base 2 were 94% of its 118.6 billion instructions, and 38 of those points went to multiplying by the base 2; the sieve, to 2^15, was 3% and left 2,310 candidates to test; the last 64 Miller-Rabin rounds on `q` were 2%. Now the tests square and double (`Modulus::pow2_vartime`), and the sieve strikes out a window at a time, which lets it run to 2^22 and leave 1,052 candidates: 34.9 billion instructions, 3.4 times fewer, of which Montgomery squaring is 93%, the last Miller-Rabin rounds 7%, and the sieve 1.6%. What is left is the bignum limit below: a 32-word square takes 14,150 instructions.

### Reading PEM

Every command and library call that reads PEM decodes its base64, and `s_client` loads the system trust store, `/etc/ssl/certs/ca-certificates.crt` here (112 certificates, 167,431 bytes, 161,383 of them base64), before it connects. Before `pqc-slice-perf-pem` the decoder took 448 instructions a byte, and loading the store was three quarters of `s_client`'s time. Wall times are the minimum of 20 alternating runs at load 5.6, against a local `openssl s_server` with the P-256 test certificate; a second set at load 24 to 28 gave the same ratios to OpenSSL within 0.06. Instructions are callgrind's; a decode's count is the difference between 1 and 11 decodes in a harness outside the repository, and its time the minimum of seven alternating rounds on one core at load 19.5.

| Measure | Before (e492891c) | After | OpenSSL 4.1.1 | After / 4.1.1 | Noticeable |
|---|---|---|---|---|---|
| `s_client -connect`, nothing sent: the fixed cost | 28.9 ms | 9.0 ms | 11.2 ms | 0.80 | no |
| The same with no trust store (`SSL_CERT_FILE=/dev/null`, `SSL_CERT_DIR` empty) | 6.5 ms | 5.9 ms | | | |
| `crl2pkcs7 -nocrl -certfile` the system bundle | 11.7 ms | 5.2 ms | 8.0 ms (`storeutl -noout`: 7.6) | 0.65 | no |
| `s_client`'s instructions, and base64's share | 250.6M, 217.2M | 41.8M, 8.5M | | | |
| Base64 decoding, instructions per byte | 448 | 17.5 | | | |
| The bundle's base64, in process | 72.3M instructions, 6.46 ms | 2.82M, 0.145 ms | | | |
| A 16 KiB PEM private key's base64 (16,640 bytes, 12 KiB decoded) | 7.45M instructions, 664 µs | 0.296M, 14.4 µs | | | |

- What limited it: base64 was 217.2 of the 250.6 million instructions of one `s_client` run, nearly all of it the per-symbol constant-time tests. Each symbol went through eight range and equality tests and five selects from `subtle`, four whitespace tests, and one for `=`, each `Choice` made through a volatile read (`subtle::black_box`, 51.7M instructions alone), so nothing vectorized. The store is decoded three times a run, which tripled it (below).
- Now the decoder reads eight symbols at a time as the bytes of a `u64`. Adding `0x80 - bound` to each byte's low seven bits sets its bit 7 exactly when the byte is at least `bound`, carrying nothing into the next byte, so six additions class all eight bytes as digits and letters, and one more finds `+` and `/`; a symbol's value is its byte plus 19 less one subtraction per class boundary it is past; and three rounds of shifts pack the eight values into six bytes, written as one word. Where whitespace and the final `=` stand is found eight bytes at a time in two out-of-line functions whose results are the text's layout, and whether every symbol was in the alphabet is released once, at the end. Nothing is a table lookup or a branch on a symbol.
- Constant time: a new scan, `scripts/ct-scans/pem.scan`, roots the decoder with the text secret and names those three functions `declassify`: 0 findings on riscv64 and x86_64. Its three plants (`PEM1` to `PEM3` in `scripts/ct-plants.tsv`: a branch on a symbol byte, on a tail's decoded value, and on the bits being written) are each caught on both targets by `scripts/ct-coverage.sh pem`. The old decoder had no scan.
- Same output: new tests check the decoder against a model of the old one on all 346,201 texts of up to four bytes drawn from 24 kinds of byte (symbols of each class, whitespace, `=`, the bytes next to each class, controls, and bytes with bit 7 set), 614,400 texts that put every byte value at every position of three encodings broken into lines of 1 to 20 symbols, and 70,000 random texts, besides the PEM tests, `pem_leniency`, the corpus, and both oracles.
- A table-driven decoder with the same rules, not constant-time, written for comparison outside the repository, takes 19.8 instructions a byte, 0.165 ms for the bundle, and 17.4 µs for the key, so the constant-time decoder is faster than it and no label gets a table path.
- Guarded since `pqc-slice-pem-guards`: the gate counts three PEM rows, `pem/decode/RSA-4096-key` (a 3,272-byte PKCS #8 RSA-4096 key, 99,736 instructions), `pem/decode_all/115-certificates` (the 115 certificates of the fixture `x509-path/hostile/deep-rsa/untrusted.pem`, 225,492 bytes, a bundle the size of a system trust store: 6.74M), and `pem/encode/RSA-4096-key` (the same key written back as PEM, 54,451). In a scratch copy with the decoder slowed, both decode rows failed the gate at 1.126 and 1.127 times their counts, and passed at 1.034.
- The encoder, which writes private keys out, is in the same scan since then, rooted as `base64::encode` and as `oxi_ssl_pem::encode` with the data secret. It had 10 findings on each target, all in `String::push`, which branches on how many bytes of UTF-8 a `char` takes and stores at an address that depends on it: every symbol is ASCII, so the branch always went one way, but the compiler could not bound a symbol made by `subtle`'s selects, and neither could the scan. Now the encoder spreads six bytes into eight values by shifts, maps all eight to symbols with the decoder's per-byte additions, and masks each to seven bits before pushing it, so the branch compiles away: 0 findings on riscv64 and x86_64, and plants `PEM4` (a branch on a data byte) and `PEM5` (a table indexed by a symbol) are each caught on both. The output is the same byte for byte: tests compare it with a table-driven model on every byte value at every position of inputs up to 13 bytes and on random inputs of every length to 400. The RSA-4096 key encodes in 54,451 instructions instead of 397,241, and 3.7 µs instead of 25.4 (the minimum of seven alternating runs on one core at load 6; the decode rows, unchanged, read 0.99 to 1.00).
- What is left: `s_client` decodes the store three times, once as `-CAfile` (`Certificate::from_pem_all_trusted`), once more to look for CRLs in it (`CertificateRevocationList::from_pem_all`, 4.8M instructions, every certificate decoded to find none), and once from the 113 certificate files `/etc/ssl/certs` holds (9.6M with the first). Then it hashes every held certificate with SHA-224 (9.3M), and the PEM line checks around the base64 take 5.8M.

## What limits each gap

Each label in the table's Limit column names what was measured. Instruction counts are callgrind's, per byte or per call. Unless a row says otherwise, the OpenSSL figures with features masked come from `OPENSSL_ia32cap` (documented in `OPENSSL_ia32cap(3)`), timed by CPU time in five rounds that run our two builds, OpenSSL, and OpenSSL masked back to back on core 13, at load 1.9 to 2.9 (the minimum of each column). A gap is one only `unsafe` could close when the features `unsafe` would be needed to use make OpenSSL more than 1.5 times as fast as its own path without them, so that code as fast as that path would still leave the row over the line.

| Limit | What was measured | Reachable without `unsafe` |
|---|---|---|
| SHA-NI | Since work items 7 and 10, one 64-byte SHA-256 block takes 2,200 instructions in the default build, which computes the schedules of four blocks at once in SSE2, and 1,750 in the x86-64-v3 build, eight at once in AVX2; OpenSSL's code without the SHA extensions takes 2,798 with only SSE2 and 1,788 with AVX2, counted by callgrind over its block function. A 16 KiB SHA-256 takes our default build 37.3 µs and the x86-64-v3 build 30.2; OpenSSL takes 7.5 with the SHA extensions, 24.9 with them masked (its AVX2 code), and 35.0 with only SSE2. SHA-1 takes 1,408 and 1,278 instructions a block against OpenSSL's 1,173 and 764, and 16.8 and 15.9 µs at 16 KiB against 7.0, 11.1, and 15.6. SLH-DSA-SHA2-128f signing takes 10.5 ms (7.8 in the x86-64-v3 build) against 5.2, and 13.0 with the SHA extensions masked. Since work item 15, MD5-SHA1 takes 34.6 µs at 16 KiB against 23.8, 28.0 with the SHA extensions masked, and 32.2 with only SSE2, and MD5 alone 17.5 against 16.8, and the same with only SSE2 (38.0 and 21.1 before; nine rounds on core 3 at load 2.1 to 3.7). | The SHA extensions are not: they and the run-time choice of AVX2 make OpenSSL 4.67 times as fast as its own SSE2 code at SHA-256, 2.22 at SHA-1, and 2.51 at SLH-DSA-SHA2 signing, and our default build takes 1.07 and 1.08 of that SSE2 code's time, and 0.81 of OpenSSL's time at SLH-DSA signing with only the SHA extensions masked. Without them OpenSSL's AVX2 code takes 1.21 times less than our x86-64-v3 build for SHA-256 and 1.43 times less for SHA-1, whose schedules that build could compute eight blocks at once as SHA-256's are (1.27 times faster in a prototype). MD5-SHA1 is under the line since work item 15, at 1.46 (1.61 before): with only SSE2 OpenSSL is 1.36 times as fast as with every feature, and the rest is our MD5 at 1.04 times OpenSSL's, whose MD5 runs as fast with every feature masked, and our SHA-1 at 1.08. |
| SHA-512 | Since work item 15, one 128-byte block takes 3,963 instructions in the default build when the block is one of a run, 28% of them SSE2, which computes the schedule two words at a time, and 3,931 when it is alone, as in HMAC of a short message (3,849 before); the x86-64-v3 build computes the schedules of four blocks at once in AVX2, 2,400 a block. OpenSSL's code takes 3,553 with only SSE2 and 2,404 with AVX2 and BMI2. 16 KiB of SHA-512 takes our default build 21.9 µs (26.7 before) and OpenSSL 16.0, 22.6 with AVX2 and BMI2 masked, and 22.4 with only SSE2; SHA-384 takes 21.9 against 16.0 and 22.5, and HMAC-SHA2-512 22.2 against 16.1 and 22.8 (nine rounds on core 3 at load 2.1 to 3.7). In the x86-64-v3 build they take 20.6 to 21.0 µs, 1.29 to 1.30 times OpenSSL. | Yes, to under the line. OpenSSL's AVX2 and BMI2 code, which Rust can pick at run time only with `unsafe`, is 1.40 to 1.41 times as fast as its own scalar code, and our default build now takes 0.97 to 0.98 of that scalar code's time (work item 15), so the rows sit at 1.37 to 1.38 here and 1.36 to 1.40 in the table. Where the two-lane loop lands in memory matters: with its first instruction 32 bytes into a 64-byte line, 16 KiB took 1.06 to 1.09 times as long as with it at 0, 16, or 48, and stable Rust cannot align a function or a loop. |
| AES-NI | The bitsliced AES computes four blocks per pass: 70 of AES-128-GCM's 119 instructions per byte, and 298 per byte in CBC encryption, which chains one block at a time. GHASH, from integer multiplications, is the other 42. A 16 KiB AES-128-GCM seal takes us 116 µs and OpenSSL 3.0, 19.8 with AES-NI and VAES masked, 41.1 with PCLMULQDQ masked too, and 95.8 with every feature past SSE2 masked; CBC encryption takes us 306 µs against 9.9, and 36.3 without AES-NI; CTR 75.8 against 1.4, 17.8 without AES-NI, and 81.4 with only SSE2. | AES-NI and PCLMULQDQ are not: without them OpenSSL takes 3.7 (CBC encryption) to 58 (CTR) times as long. Its paths without AES-NI, 5.9 (GCM) and 4.3 (CTR) times as fast as ours, slow to 95.8 and 81.4 µs when SSSE3 is masked too, so they rest on its byte shuffle (`pshufb`), which safe Rust cannot ask for either (inferred from the masks). With every feature past SSE2 masked, OpenSSL's GCM is 1.21 times as fast as ours and its CTR 1.07 times slower. Its CBC encryption without AES-NI is 8.4 times as fast as ours, a chained mode where our cipher does four blocks' work for one. Wider bitslicing (8 or 16 blocks a pass, which LLVM can vectorize) and an aggregated GHASH are reachable (work item 5). |
| ChaCha20 | ChaCha20 alone (`cipher/ChaCha20/16384`) takes 8.7 instructions per byte in the default build, which holds four blocks in each SSE2 register and rotates by 16 and 8 with two shifts, an OR, and a copy, and 3.75 in the x86-64-v3 build, which holds eight in each AVX2 register and rotates by 16 and 8 with `vpshufb`; there a batch of eight blocks takes 1,918 instructions, about 140 of them stores to and loads from the stack. Callgrind over `openssl enc -chacha20` of 4 MiB counts 3.13 instructions per byte for OpenSSL with AVX2 (eight blocks a pass), 6.91 with AVX2 masked (four, with SSSE3's `pshufb`), and 17.7 with only SSE2, where its code is scalar. 16 KiB of ChaCha20 takes our default build 9.60 µs and the x86-64-v3 build 4.57, against OpenSSL's 3.63, 7.07 with AVX2 masked, and 19.5 with only SSE2; a 16 KiB ChaCha20-Poly1305 seal takes 13.6 and 8.33 µs against 5.38, 9.53, and 23.2. Poly1305 is 2.7 instructions per byte, and 0.85 of OpenSSL's time. | The default build's gap is OpenSSL picking AVX2, or SSSE3's byte shuffle, at run time, which in Rust takes `unsafe` (E0133): it makes OpenSSL 5.4 times as fast as its own SSE2 code at ChaCha20 and 4.3 times at the AEAD, and with only SSE2 OpenSSL takes twice our default build's time. The safe way around is the x86-64-v3 build: ChaCha20 at 1.26 times OpenSSL's time and 16 KiB AEAD records at 1.55 to 1.62, where Poly1305 and the spills are what is left. |
| bignum | Since `pqc-slice-perf-bignum3` (below), every exponentiation modulo a 1024-, 1536-, 2048-, or 3072-bit modulus runs in digits of 61 bits, 17, 26, 34, and 51 of them, whose column sums need no third word: RSA's private operations, RSA-2048 and 3072's public ones, ffdhe2048 and 3072, and RSA key generation's Miller-Rabin tests. A 17-digit square takes 442 products and 3,017 instructions, where the 16-word kernel took 392 and 3,521, and a 1024-bit exponentiation runs a product every 2.05 cycles; a 64-bit multiplication with a 128-bit result issues once every 1.9 cycles here, `mul` and BMI2's `mulx` alike, so the kernels run within 8% of the multiplier. Of an RSA-2048 signature (10.48 million instructions) the squares and products in digits are 79%, the half-width blinding inverse 7.8%, the window table's reads 3.5%, and the products at `n`'s width for the blinding power and fault check 4.4%. Modulo 4096- and 8192-bit moduli (RSA-4096's public operations, ffdhe4096 and 8192) the 64-bit column loops remain, about 2.5 cycles and 9.8 instructions a product. Modulo 6144 bits a product takes one step of Karatsuba's method over its halves, multiplied in 51 digits written out, then the reduction alone in the loops: a square's 9,216 products of words there beside 3,978 of digits. With AVX2, BMI1, BMI2, and ADX masked (`OPENSSL_ia32cap=:~0x80128`), OpenSSL takes 1.33 to 1.47 times as long on these rows as with them, and ours takes 0.80 to 1.11 times that path's time: RSA-2048 signing 1.06, RSA-3072 three-prime signing 1.07, RSA-3072 signing 1.03, RSA-4096 signing 0.98, RSA-3072 verification 0.83, ffdhe3072 agreement 0.90, ffdhe6144 agreement 1.01 (load 3.02 to 17.28). | Yes, and closed for the rows from 1024 to 3072 bits in safe code: the kernels in digits run within 8% of the multiplier's rate. What is left beside OpenSSL's ADX and BMI2 path there is the digits' count, 17 where its 64-bit words are 16, (17/16)^2 = 1.13 times the products: a 64-bit column sum takes a third word, which LLVM fills through `setb` and `movzx` in every safe form this and the earlier rounds tried (the 16-word kernel ran 3.1 cycles a product, the digits 2.05), and the work beside the kernel, the blinding inverse first. At 4096 and 8192 bits the 64-bit column loops remain (2.5 cycles a product): digits written out would take 0.5 to 1.1 MB of code at 69 to 103 digits, and in loops they ran 1.05 times slower at 6144 bits. At 6144 bits Karatsuba's step leaves the reduction, 70% of a square's products, in the loops: written out in digits or in pinned loops of digits it ran 1.14 to 1.18 times slower. |
| P-256 | Since the curve work below, Jacobian doubling is 62% of an ECDH agreement (776,000 instructions, about 1,870 a doubling) and Jacobian additions 25%; the comb's mixed additions are 40% of signing (287,000), the nonce's divsteps 21%, and the field inverse 13%. A field product takes about 180 instructions, held to `mul`'s fixed registers, and LLVM spills around them. OpenSSL agrees 19,489 times a second, 18,791 with only SSE2 and 17,658 with BMI2 and ADX masked (interleaved, load 16 to 27). | Mostly: masking costs OpenSSL 4 to 10% here, and ours runs 1.11 to 1.39 times its time at load 2.2 to 2.5. |
| X25519 | The Montgomery ladder is 93% of an agreement (513,000 instructions) and the inversion the rest. The count used to depend on how the crate's 16 codegen units fell: an agreement took 511,000 instructions when the field module and the ladder sat in different units, so local ThinLTO inlined the field operations late, and 535,000 when an unrelated RSA change put them in one unit, so they inlined early and LLVM, proving the column sums small, kept 21 of a step's carries 128 bits wide. Since `pqc-slice-x25519-inline` each carry is built from 64-bit halves and the ladder's field operations are `#[inline]`: 513,000 with 4, 16, or 64 units (520,000 with one, where the ladder inlines into its caller and no ThinLTO pass runs). A field product takes 192 instructions and a square 122: LLVM schedules all 25 limb products first and keeps half of them on the stack, and the five other forms measured were slower or no faster. OpenSSL agrees 29,422 times a second, 22,326 with only SSE2 and 23,567 with BMI2 and ADX masked. | Partly: `mulx` and `adcx`, worth 1.25 to 1.3 times to OpenSSL, need `unsafe`. Ours runs 1.22 times OpenSSL's time at load 2.2 to 2.3; at load 12 to 20 it read 1.21 to 1.53, rising with load. |
| curve448 | Field products and squares, about 90% of Ed448 and X448, take about 400 instructions each by Karatsuba since the curve work (870 before): 2.27 million instructions an Ed448 signature, 2.11 million an X448 agreement. OpenSSL's Ed448 and X448 run as fast with only SSE2 as with every feature, so its code there is portable. | Yes, and closed: ours runs 0.83 to 0.95 times OpenSSL's time. |
| Keccak | Since work item 10, Keccak-f takes 5,305 instructions a permutation in the default build and 4,718 in the x86-64-v3 build (6,365 and 4,526 before); OpenSSL's takes 4,736, with every feature or none masked. At 16 KiB, SHA3-256 and HMAC-SHA3-256 run at 1.04 times OpenSSL's time and SHA3-512 at 1.09 (load 2.2 to 2.6). HMAC sets its keyed states once per key, so at 16 KiB it costs what the digest costs. | Yes. What is left is register pressure: 25 lanes in 15 registers spill where OpenSSL's hand-allocated code keeps more of them. |
| Triple DES | Our Triple DES is bitsliced, 64 blocks a pass (Biham, FSE 1997), so no S-box is a memory lookup. CBC decryption fills the pass: 1,079 instructions a block and 166 MB/s, 4.4 times OpenSSL's rate. Since work item 14, fewer than six blocks run one at a time, and so does every chained block of CBC encryption, CFB, OFB, and CMAC. Each output bit of each S-box is there a 64-bit table, bit `x` its value for input `x`, with the round's key folded in and turned so that, rotated right by the S-box's six input bits, it brings the value to the bit P sends it to; a constant mask keeps that bit. A rotation by a secret amount is no branch, index, or division, and takes the same time whatever the amount on x86-64, aarch64, and riscv64 (on i686, two double shifts and a conditional move). Each half is kept as three values, so the next round's first two S-boxes start before this round's last two finish. That is 7,371 instructions a block (15,096,214 per 16 KiB) and 24 MB/s, where the multiplexer tree of the first round took 7,453 and ran 16. OpenSSL's CBC encryption takes 2,168 instructions a block (callgrind over `openssl enc -des-ede3-cbc` of 1 MiB) and 37 MB/s, the same with only SSE2. A round of ours takes 7.0 ns in the row against OpenSSL's 4.5, about 31 cycles at 4.4 GHz, and what bounds it is ALU work: 32 rotations, 32 ANDs, 32 ORs and XORs, and 7 shifts, 103 operations for Zen 3's four ALUs, 26 cycles at the least; llvm-mca's Zen 3 model runs the loop at 28 cycles a round. A rotation moves all 64 bits of a table, so each output bit needs its own AND, and one word cannot hold two output bits' 64 values under one rotation. The x86-64-v3 build runs 20 MB/s: LLVM's SLP vectorizer turns some rotations into pairs of 256-bit shifts. Measured on 2026-12-12 at load averages of 2.4 to 4.3. | Not by any instruction set: x86 has no DES instruction, and OpenSSL's speed does not depend on one. Not by constant-time code as far as work item 14 took it: OpenSSL's round is eight table lookups indexed by secret bits, which CONTRIBUTING's first rule forbids. |
| receive | Receiving a 16 KiB TLS 1.3 record takes 3.7 µs more than opening it (17.5 µs against 13.8 for ChaCha20-Poly1305): the content-type scan, 64 bytes at a time since ed5f7fe9 (17,000 instructions where a select per byte took 704,000), three copies of the record, and the wipe of the plaintext `Connection::read` hands out, one volatile byte store at a time (22,600 instructions). | Yes, in part: wiping the slice rather than the `Vec` takes about 2 µs off it (work item 12, done). The cipher's own limit, AES-NI or ChaCha20, is the rest of each receive row's gap. |

## Gaps that need `unsafe`, and the safe way around each

- **AES without AES-NI.** AES-GCM stays 19 to 44 times slower than OpenSSL from 1 KiB to 16 KiB, CBC encryption 29 to 31 times, and CBC decryption and CTR, which OpenSSL runs through VAES, 54 to 70 times. Safe ways around: ChaCha20-Poly1305 for TLS, which our client offers first since 265fca8 (work item 3), and `enc -chacha20` in scripts. A server choosing ChaCha20-Poly1305 where OpenSSL would choose AES-256-GCM changes the suite a connection negotiates, which is visible on the wire and in `s_client`'s output, so it is a parity decision, recorded in work item 3; our `s_server`, like `openssl s_server`, answered `openssl s_client` with AES-256-GCM, the client's first choice. AES-NI is not all of the gap: against OpenSSL limited to SSE2, AES-128-CBC decryption of 16 KiB takes 2.2 times its time and encryption 8.2 times (measured 2026-12-12, decision row 433), because OpenSSL's portable AES looks up tables indexed by secret bytes, which CONTRIBUTING's first rule forbids. Safe code works on that share in [#1](https://github.com/NewEarthTech/oxi-ssl/issues/1), the parallel modes (work item 5), and [#2](https://github.com/NewEarthTech/oxi-ssl/issues/2), the chained ones (work item 6).
- **SHA-256 and SHA-1 without SHA-NI.** `dgst -sha256` of 64 MiB takes 0.160 s where OpenSSL takes 0.046 s, and SLH-DSA's SHA2 sets take 1.53 to 2.20 times OpenSSL's time. Without the SHA extensions OpenSSL's SSE2 code runs at our default build's speed (the SHA-NI row of the limits). Safe ways around: the x86-64-v3 build (0.131 s, and 1.21 to 1.67 for SLH-DSA's SHA2 sets), SHA-512/256 or SHA3-256 where the caller chooses the digest (`dgst -sha3-256` already beats OpenSSL), and the SHAKE sets of SLH-DSA, within 1.04 of OpenSSL.
- **ChaCha20 without AVX2 at run time.** ChaCha20-Poly1305 records take 2.5 to 4.5 times OpenSSL's time in the default build and ChaCha20 alone 2.6, because OpenSSL picks AVX2 code at run time, 5.4 times as fast as its own SSE2 code, which takes twice our time. Safe way around: the x86-64-v3 build, 1.26 for ChaCha20 and 1.55 to 1.62 for 16 KiB records.
- **GHASH without PCLMULQDQ, and AES rounds without `pshufb`.** Reachable only as far as wider bitslicing and an aggregated GHASH take them (work item 5).
- **RSA and finite-field DH, closed in safe code.** Since `pqc-slice-perf-bignum3`, RSA's private operations take 1.43 to 1.48 times OpenSSL's time, its public ones 1.10 to 1.47, and ffdhe2048 to 8192 agreement 1.13 to 1.48 (load 4.0 to 25.6), where they took 1.65 to 1.75, 1.25 to 1.51, and 1.33 to 1.54; an earlier version of this list exempted them on the evidence of a kernel written in `asm!`, which is withdrawn. Except for three-prime RSA-2048, which OpenSSL runs alike with and without them, OpenSSL's ADX and BMI2 path is 1.33 to 1.47 times as fast as its path without them, and ours takes 0.80 to 1.11 of that path's time (load 3.02 to 17.28; the bignum row).

One gap over the line is not `unsafe`'s, and its rows are not exempt as they stand:

- **Triple DES in CBC encryption,** 1.57 times OpenSSL's time since work item 14 (13.8 before), from the ALU work of a constant-time round; no instruction set closes it, and OpenSSL's table lookups would break CONTRIBUTING's first rule. Safe ways around: decryption, at 0.23 of OpenSSL's time, and AES or ChaCha20 for anything new.

1.0 ships with these gaps, and each is an issue for later work (decision row 433): [#1](https://github.com/NewEarthTech/oxi-ssl/issues/1), AES's parallel modes; [#2](https://github.com/NewEarthTech/oxi-ssl/issues/2), AES's chained modes; [#3](https://github.com/NewEarthTech/oxi-ssl/issues/3), AES-NI, SHA-NI, and AVX2 without `unsafe`; and [#4](https://github.com/NewEarthTech/oxi-ssl/issues/4), Triple DES CBC encryption.

## Ranked work

Every gap users would notice that safe code can close, ranked by what users feel: handshakes, then bulk transfer, then the rest. "Speed only" means outputs stay byte for byte the same.

| Rank | Change | Expected gain, and how it was estimated | Crate | Outputs |
|---|---|---|---|---|
| 1 | RSA and finite-field DH. Done on `pqc-slice-perf-rsa`, `pqc-slice-perf-bignum`, and `pqc-slice-perf-bignum3` (see below): product scanning, unrolled at 16, 24, and 32 words and in loops from 48 words up; the window table read as fixed-size arrays; the binary GCD's approximations in one pass; DH's exponent read over the length it was drawn below; the blinding inverse found modulo p and q; a sieve without a division per small prime; every exponentiation modulo 1024 to 3072 bits in digits of 61 bits, written out product by product, whose columns need no third word; and at 6144 bits one step of Karatsuba's method over halves in those digits. What is left: the digits' count, 17 where the words are 16, (17/16)^2 = 1.13 times the products; the blinding inverse, 7.8% of an RSA-2048 signature; and at 4096 and 8192 bits the 64-bit column loops. RSA's private operations and ffdhe6144 sit at 1.43 to 1.48, close enough to the line that a run at another load can read over it. | Measured: RSA's private operations from 1.65–1.75 to 1.43–1.48 times OpenSSL's time, public ones from 1.25–1.51 to 1.10–1.47, ffdhe2048 to 8192 agreement from 1.33–1.54 to 1.13–1.48 (load 4.0 to 25.6); instructions, RSA-2048 signing 11.79M to 10.48M, RSA-3072 35.82M to 31.54M, RSA-4096 81.00M to 72.25M, ffdhe3072 agreement 14.74M to 10.11M, ffdhe6144 69.31M to 66.91M. | oxi-ssl-bignum, oxi-ssl-pkey | speed only |
| 2 | Done in ed5f7fe9: TLS 1.3 records find the inner content type 64 bytes at a time, still in constant time. The byte-at-a-time scan with a `subtle` select per byte was half of receiving a ChaCha20-Poly1305 record. | Measured: the scan of a 16 KiB record from 704,000 instructions to about 18,000; the receive rows from 17.1 to 17.2 times OpenSSL's time to 3.2 and 4.5 with ChaCha20-Poly1305 (Bulk transfer). The prototype, eight bytes at a time, took 45% off a ChaCha20-Poly1305 record and 20% off an AES-GCM one. | oxi-ssl-tls | speed only |
| 3 | Done in 265fca8: ChaCha20-Poly1305 first in TLS 1.3 and 1.2, in a client's offer and in the library server's choice. Without AES-NI it protects records 6 to 10 times as fast as AES-GCM here. | Prototype, with rank 2: a 64 MiB download from `openssl s_server` takes 3.9 times less CPU (20.7 to 5.4 s per GiB) and an upload to `openssl s_client` 3.5 times less (15.0 to 4.3). | oxi-ssl-tls | changes the negotiated suite: a server picks ChaCha20-Poly1305 where OpenSSL 4.1.1 would pick AES-256-GCM, and `s_client` prints another cipher. Interoperability is unchanged, since every TLS 1.3 peer has both. The decision is the owner's; the prototype makes it the default. |
| 4 | Done on `pqc-slice-perf-chacha` (results below): ChaCha20 vectorized across four blocks, or eight where the build has AVX2; Poly1305 in radix 2^64; ChaCha20-Poly1305 in one pass. | Measured: sealing a 16 KiB record takes 2.5 to 2.8 times less CPU in the default build and 4.0 to 5.0 times less in the x86-64-v3 build. | oxi-ssl-symm | speed only |
| 5 | AES-GCM: bitslice eight blocks a pass in 128-bit lanes (sixteen with AVX2), which LLVM vectorizes, and aggregate GHASH's reductions over four blocks ([#1](https://github.com/NewEarthTech/oxi-ssl/issues/1)). | OpenSSL without AES-NI and PCLMULQDQ seals a 16 KiB AES-128-GCM record in 41.1 µs (399 MB/s), 2.8 times as fast as ours; the AES half (60% of the instructions) could halve. Estimate: 1.5 to 2 times. | oxi-ssl-symm | speed only |
| 6 | AES-CBC encryption and other one-block chains (CFB, OFB, CMAC): a one-block path that does not pay for four lanes ([#2](https://github.com/NewEarthTech/oxi-ssl/issues/2)). `enc -aes-256-cbc` of 64 MiB takes 1.67 s where OpenSSL takes 0.082 s. | 298 instructions per byte today, 75 in the four-lane modes; a one-block bitsliced round is about a quarter of a four-block one. Estimate: up to 3 times. AES-NI's share stays. | oxi-ssl-symm | speed only |
| 7 | Done on `pqc-slice-perf-hash` (see below): SHA-256's rounds written out, the schedule in place for one block and computed four blocks at once in SSE2 (eight in AVX2) for longer messages. What is left is SHA-NI's share. | Measured: a 16 KiB SHA-256 takes 37% fewer instructions (40% in the x86-64-v3 build) and runs 1.32 times as fast, paired against the base; our default build now runs at 0.93 of OpenSSL's SHA-256 with only SSE2, where it ran at 0.71. | oxi-ssl-hash | speed only |
| 8 | P-256: done on `pqc-slice-perf-ec` (see below): field residues kept below 2^256 with carries folded back in, Jacobian coordinates for ECDH, verification, and the comb (on `min(k, n - k)`), and the nonce inverted by divsteps. What is left is the field product's cost in safe code (the P-256 limit row). | Measured: ECDH 1.17M to 776k instructions, signing 494k to 288k, verification 1.30M to 822k; 1.5 to 2.1 times less CPU in process. | oxi-ssl-pkey | speed only |
| 9 | Curve448: done on `pqc-slice-perf-ec`: products and squares by Karatsuba over the golden-ratio split. | Measured: every X448 and Ed448 operation takes half the instructions and 2.1 to 2.5 times less CPU; they now run at 0.80 to 0.97 times OpenSSL's time. | oxi-ssl-pkey | speed only |
| 10 | Done on `pqc-slice-perf-hash` (see below): SHA-512 as SHA-256, scheduling four blocks at once only with AVX2; RIPEMD-160 and SHA-1 written out; Keccak-f with six lanes held complemented. What is left: SHA-512 in the default build, from OpenSSL's AVX2 code (the gaps that need `unsafe`) and from our scalar rounds (work item 15). | Measured: SHA-512 16% fewer instructions (34% in the x86-64-v3 build), RIPEMD-160 64%, SHA-1 50%, MD5-SHA1 40%, SHA-3 17%; RIPEMD-160 now runs 1.21 times as fast as OpenSSL, and HMAC-SHA3-256 at 1.05 times its time. | oxi-ssl-hash | speed only |
| 11 | X25519 agreement: tried on `pqc-slice-perf-ec`, not closed. Five forms of the ladder's field code were measured (below) and none beat the radix-2^51 product; the ratio, 1.22 on a quiet machine and 1.21 to 1.53 under load, moves with load (the X25519 limit row). | Measured: 535k to 511k instructions, from code layout alone; 513k in every codegen-unit partition since `pqc-slice-x25519-inline` (the X25519 limit row). | oxi-ssl-pkey | speed only |
| 12 | Done on `pqc-slice-perf-tls12` (see below): every `Vec<u8>` wipe in the TLS crate, the plaintext `Connection::read` hands out and the deframer's included, zeroes the whole allocation as one slice, a `memset` behind the crate's optimization barrier, not as a `Vec`, whose `zeroize` writes one volatile byte at a time. | Measured, nine alternating runs: receiving a 16 KiB ChaCha20-Poly1305 record 1.12 times as fast, a 1 KiB one 1.08; AES-GCM unchanged. | oxi-ssl-tls | speed only |
| 13 | Done on `pqc-slice-perf-tls12` (see below): `s_client` and `s_server` read the socket on their own thread, 64 KiB a read, while they wait on it alone, start the reader thread only to wait on stdin as well, and write each record's data in one write. | Measured: a 64 MiB download takes our `s_client` 1.43 times less CPU (2.84 to 1.98 s per GiB), its system time 0.92 to 0.35 s against `openssl s_client`'s 0.45. Its fixed cost, a connection that sends nothing, is 9.0 ms against `openssl s_client`'s 11.2 since PEM's base64 decodes eight symbols at a time (28.9 ms before; see Reading PEM), 3.0 ms of it the trust store. | oxi-ssl-cli | speed only |
| 14 | Done in 9dbf83e0: Triple DES runs fewer than six blocks one at a time, so a chained block no longer pays for a 64-lane pass. Done again on `pqc-slice-perf-des14c`: each S-box output bit by rotating a 64-bit table by the S-box's input, in place of the multiplexer tree, with the key schedule's masks made through `subtle` and each round's tables built by the S-box circuits. | Measured: CBC encryption from 67,680 instructions a block to 7,450, and from 6.13 ms to 1.04 ms per 16 KiB (5.9 times faster, the minimum of nine alternating runs); then from 1.02 ms to 686 µs (1.49 to 1.50 times faster, seven alternating runs) and 7,371 instructions a block. 1.57 times OpenSSL's time, still over the line (the limits table says why), and open after 1.0 as [#4](https://github.com/NewEarthTech/oxi-ssl/issues/4). CBC decryption, CMS decryption, and PKCS #12 unchanged in time in both builds (A/B 0.99 to 1.02, the AES-only CMS row moving as much); CMS decryption 1.9% fewer instructions, from the cheaper key schedule. | oxi-ssl-symm | speed only |
| 15 | Done on `pqc-slice-perf-hash15` (see below): MD5's constants added before its round functions; SHA-512's rounds as a loop of sixteen-round bodies, with the schedule two words at a time in SSE2 for runs of blocks. What is left: OpenSSL's AVX2 and BMI2 code, which only `unsafe` can pick at run time (the limits table). | Measured: SHA-512 and its truncations 1.24 times as fast at 16 KiB and 1.16 to 1.17 at 64 bytes, HMAC-SHA2-384 and 512 1.23 to 1.24 and 1.11 to 1.14, MD5 1.15 to 1.21, MD5-SHA1 1.10 to 1.11; the rows now sit at 1.36 to 1.40 times OpenSSL at 16 KiB, 1.30 to 1.33 for HMAC of 64 bytes, and 1.45 for MD5-SHA1. | oxi-ssl-hash | speed only |

Two cheap wins that close no noticeable gap today: a TLS client decoded the server's public key twice, once to check its signature and once in the chain check, 44% of an ML-DSA-65 client's handshake instructions, which `pqc-slice-perf-tls12` cut to once (21% fewer instructions, below); and HKDF-Expand-Label keys a fresh HMAC for every label, so HMAC key setup with SHA-256 is 10% of a classical server's handshake.


## Prototypes

Ranks 1, 2, 3, 4, 7, 8, 9, 10, 12, 13, 14, and 15 have landed (rank 2 in ed5f7fe9, 64 bytes at a time rather than the prototype's eight, and rank 3 in 265fca8), and rank 11 was tried with them. The rank 2 and 3 prototypes below are kept as they were measured, with their branches' harness commands.

**Rank 1, RSA, landed (`pqc-slice-perf-rsa`).** Started from the prototype (`pqc-slice-perf-proto-rsa`, cca60c5), which took RSA-2048 signing from 15.44 to 13.45 million instructions. Every change keeps outputs byte for byte; the counts are the gate's, for RSA-2048 signing.

- Kept: product scanning at 16 words, each column summed in three words with 128-bit additions and the columns dispatched through a trait so they inline: 12.98M (the prototype's `carrying_mul` and `carrying_add` form let LLVM's vectorizer turn the carries into byte shuffles: 13.45M). The same at 24 and 32 words: RSA-3072 and 4096 signing 12% and 9% fewer instructions, ffdhe2048 10%, and 0.07M off RSA-2048's 32-word blinding and fault check. The window table read as arrays of fixed-size entries, each entry's mask made from one `subtle` mask per digit bit, and the accumulator swapped between two buffers instead of copied: −0.41M. The binary GCD's approximations in one pass instead of three: −0.17M. Total 12.32M (−20.2%).
- Dropped, measured: product scanning at 48 and 64 words (4 to 8% fewer instructions for RSA-3072 and 4096 public operations and ffdhe3072 and 4096, for 134 KB more code); a 5-bit window at 1024 bits (+0.2%, even with the cheaper table read); the GCD's updates through one unsigned multiply per term (no change, LLVM already emitted that) and its inner loop on masks instead of `subtle`'s selects (−0.1%); three other squares (each cross product added twice, the carry halved before the cross sum, and the cross sum doubled outside the column), all more instructions than doubling each column's cross sum; and a column loop with run-time bounds, 8,000 instructions a product against 4,413 unrolled.
- CPU time, in process (`scripts/perf.py ab`, nine alternating runs, core 13, load 43 to 48, base against this branch): RSA-2048 signing 1.27 times faster by minimum and 1.34 by median, the TLS 1.3 RSA server handshake 1.30 and 1.29, the TLS 1.2 one 1.44 and 1.38; the control, a TLS 1.3 P-256 server handshake, 1.02 and 0.96.
- CPU time over TCP against `s_server` and `s_time` (`scripts/perf.py tls`, two rounds of two runs per tree, alternating, load 34 to 48): the RSA server handshake took 1.29 and 1.34 times OpenSSL's CPU in TLS 1.3 and 1.38 and 1.42 in TLS 1.2, against 2.09 and 1.62, and 1.37 and 1.79, for the base in the same session; the P-256 control rows read 0.48 to 0.63 on both trees. OpenSSL's own figure moved from 1,157 to 1,661 µs between runs at this load, so the in-process ratios carry the claim: they take the table's 1.52 and 1.98 to about 1.2 and 1.4.
- What limits it now: the bignum row of the limits table.

**RSA and DH in safe code, landed (`pqc-slice-perf-bignum`).** Every change keeps outputs byte for byte: the KATs, the oracle tests, and the corpus pass, and the same seed generates the same RSA primes before and after (ten primes from 512 to 2,048 bits). The counts are callgrind's, base `e8a937d7` against the branch; the times are nine runs at load 9 to 28, each run timing the base, the branch, OpenSSL, and OpenSSL with AVX2, BMI1, BMI2, and ADX masked (`OPENSSL_ia32cap=:~0x80128`) back to back on core 13, read as the median of each run's ratio.

- DH exponentiates its private value over the length it was drawn below (`Modulus::pow_bounded`). The groups draw 225, 275, 325, 375, and 400 bits but exponentiated 256, 320, 384, 384, and 448: agreement and key generation take 10.6, 1.5, 4.7, and 7.1% fewer instructions at ffdhe2048, 3072, 4096, and 8192 with the change below included, and ffdhe6144 2.1% more.
- Widths without unrolled columns, every modulus from 3072 bits up, scan columns in loops (`kernel::columns`): a column's products run in unrolled blocks of eight while its three words stay in registers, where the operand scanning rows stored and reloaded a row per product. That runs more instructions, up to 14.2% more for RSA-3072 verification, but less time: the base takes 1.20 and 1.21 times the branch's time for RSA-3072 verification and encryption, 1.31 for RSA-4096's, and 1.42 to 1.66 for ffdhe3072 to 8192 agreement. The widths of 3072- to 8192-bit moduli get copies of the loops with constant lengths, 2.2 to 4.3% fewer instructions for 31 KiB of code.
- The blinding value's inverse is found modulo `p` and `q` and joined by Garner's formula: 0.89 million instructions, where one inversion modulo `n` took 1.42 million. RSA-2048, 3072, and 4096 private operations take 4.3, 2.5, and 2.0% fewer instructions, and the TLS RSA server handshakes 3.8 and 3.9%.
- RSA key generation's trial division no longer divides to find each small prime's Barrett multiplier or makes three `subtle` values a prime: 6.1% fewer instructions per RSA-2048 key.
- Dropped, measured, all but the first in a lab copy of the 16-word kernel by paired runs: a fresh sum per column (0.89 times as fast, in the crate); the carry chain as `u128` sums, as `carrying_mul` and `carrying_add`, and as separate sums of low and high words (the same or up to 66% more instructions, no less time); the square in two passes (0.96); its cross products against a doubled operand (0.99); a compiler fence after each column (1.00) and each column out of line (0.81 to 0.87); the two CRT squares interleaved column by column (1.01); and the column loops at 16 to 32 words (0.61 to 0.93 of the unrolled columns' speed).
- What limits it now: the bignum row of the limits table.

**RSA and DH in digits, landed (`pqc-slice-perf-bignum3`).** This round closed the private-key rows in safe code by changing what a Montgomery product sums, not how its instructions are ordered. Every change keeps outputs byte for byte: the KATs, Wycheproof, the oracle tests, and the corpus pass, and the same seeds give the same primes, keys, and signatures as the base `2a30a1c5` (ten prime pairs from 512 to 2,048 bits, and RSA-2048 and 3072 keys with a signature each). Times are the minimum of interleaved runs, base against branch on one core; the lab figures time a 1024-bit fixed-window exponentiation (1,027 squares, 262 products, and a table read a window) in a crate outside the repository that compiles the kernels.

- What limited the base: a 64-bit multiplication with a 128-bit result, `mul` or BMI2's `mulx` alike, issues once every 1.9 cycles on this machine (measured in safe Rust: 0.41 to 0.44 ns each, against 0.23 for the 64-bit `imul`), and the 16-word kernel ran a product every 3.1 cycles, because its column sum takes three words and LLVM carries into the third through `setb` and `movzx`. Its products also came out ahead of the additions that take them: with the crate's 16 codegen units, the ThinLTO pass reoptimizes each kernel after unrolling and reassociates a column's additions, so every product of a column is computed first and spilled. With one codegen unit the same IR keeps them interleaved, which is why turning off LLVM's schedulers never changed the code.
- Kept: digits below 2^64, 61 bits for 1024-, 1536-, 2048-, and 3072-bit moduli (17, 26, 34, and 51 digits). A column of products of two such digits fits in one `u128` with no third word, or for 34 and 51 digits in two, the operands' products and the modulus's summed apart, and a product costs a `mul`, an `add`, and an `adc`. Each column's sum is ORed every four products with a zero the optimizer cannot see (`core::hint::black_box`), which keeps the additions in order. The kernels are written out product by product by `scripts/bignum-kernels.py` (LLVM left the 26- and 35-digit columns partly rolled). `R` exceeds `4 n`, so values stay below `2 n` through an exponentiation and are reduced once at the end; every exponentiation modulo those widths runs in digits and converts in and out once, Miller-Rabin's included. A modulus keeps `R^2 mod n` in digits, and an exponentiation finds `R mod n` and the factor that converts a residue with a product each; keeping all four constants cost a TLS 1.3 client with an RSA-2048 server 8% more instructions, when it decoded the server's key three times. `R^2` came first from `2 d` doublings of the 64-bit `R^2 mod n` (`R = 2^d` times the 64-bit `R`), and the RSA clients, which since `pqc-slice-perf-tls12` decode the server's key once and verify with it once, took 0.5% more instructions than before the digits (1,766,162 to 1,775,216 for TLS 1.3, 1,661,061 to 1,669,718 for TLS 1.2): the verification took 29k fewer, and the decode 38k more. Building `R^2` on first use would save nothing there, since every key decoded is used once. Instead the doublings that start the 64-bit chain run one or two words further (`ceil(2 d / 64)`), and both `R^2` values come from its result by one step of Montgomery's reduction over at most 64 bits each (`div_pow2_mod`, 2.1k instructions at 2048 bits): an RSA-2048 public key's decode takes 161k instructions where it took 158k before the digits, and a square and a product in digits in place of the doublings took 184k; the clients take 1,742,457 and 1,636,339, 1.3% and 1.5% under the base. the RSA server's handshake takes 10% fewer. Each column is its own function where debug assertions are on, as the 64-bit kernels' columns are, since an unoptimized build gives every temporary its own stack slot. The kernels keep `-n^-1 mod 2^B` with the column sums, apart from the factors' pointers, and a modulus hands it out by reference: `scripts/ct-taint.py` counts a stack slot that holds a secret value as secret throughout, so held beside the pointers it made every access through them read as at a secret address (599 findings in the scan until moved, no change in instructions beyond 0.4 to 0.9%). The stack wipes after RSA's and DH's private operations are sized from a static bound over the compiled call graph (frames from pushes and stack adjustments along the deepest chain of direct calls), one and a half times it: DH's grew from 348 to 1136 words optimized (590 for the 51-digit product's 1608-byte frame, then the Karatsuba step below, whose three frames take 4368 bytes) and from 1464 to 2264 unoptimized, and RSA's from 756 to 1608 optimized (856, then the Karatsuba step, for 6144-bit keys). In the lab the 1024-bit exponentiation went from 360 µs to 288 µs (1.25 times, load 9), about 2.05 cycles a product, within 8% of the multiplier.
- Kept: at 6144 bits, products and squares by one step of Karatsuba's method over their 48-word halves (`kernel::karatsuba`), each half's product in 51 digits written out without a reduction (`digits::plain_mul` and `plain_sqr`), then the Montgomery reduction alone in the 64-bit column loops. A square takes 3,978 products of digits and 9,216 of words where the loops took 13,872 of words, and in the lab a 96-word square took 1.05 to 1.09 times less time (load under 10). In the crate, ffdhe6144 agreement went from 68.6M to 66.9M instructions (−2.5%), and timed in turn with OpenSSL, six rounds at load 17 to 19, it took 1.45 to 1.53 times OpenSSL's time where it had taken 1.51 to 1.59 (1.03 to 1.07 times as fast). Dropped beside it, in the lab against the kept square's 7.6 to 8.8 µs: the halves' products in the 64-bit loops, 1.10 times slower; the reduction in digits, written out at 101 digits of 61 bits (1.14 to 1.15 times slower) or in pinned loops at 103 digits of 60 bits (1.18), each against the 64-bit loops' 5.0 µs; the reduction two rows at a time with a carry chain each, 1.31 times slower; and the loops' runs padded with zero products to whole blocks, 1.13.
- Kept: windows of 5 bits for exponents of 300 bits and more modulo 4096 bits and up, Diffie-Hellman's private values, where a product costs more beside the table's read: ffdhe4096 and 6144 agreement 1.0 and 0.8% fewer instructions, 1.01 to 1.02 times as fast (load 9 to 15).
- Measured at the branch's end, base `2a30a1c5` against it, ten interleaved runs on core 15 at load 18 to 30, by minimum: RSA-2048 signing 1.19 times as fast, RSA-3072 1.16, RSA-4096 1.15, three-prime RSA-3072 1.18, RSA-2048 verification 1.15, RSA-3072 verification 1.25, ffdhe2048 agreement 1.15, ffdhe3072 1.17, ffdhe6144 1.05. Instructions are in the table below; the counts are steadier than these times, which moved by 5 to 10% from run to run at that load.
- Dropped, measured in the lab, each against the kept kernel's 288 to 300 µs: the `u128` column without pins, 318 to 329 µs, its products spilled; pins after every product (358 µs), every three (334 to 345), or every six (333 to 346), against every two, four, or eight (289 to 306); `carrying_add` with a `bool` carry, 328 to 341; a compiler fence after each product, which changed no instruction; a second use of each partial sum (a XOR into a checksum), 359; and 16 words of 64 bits written out with the column's low and high words summed apart in two `u128`, 345, which still carried through `setb`. Measured in the crate: 35 digits of 60 bits for 2048-bit moduli, 1.04 to 1.05 times slower than 34 split; 5-bit windows for RSA's 1024-bit CRT exponents, 1.2% more instructions and no faster; and for 4096 bits and up, where written-out digits would take 0.5 to 1.1 MB of code, digits in loops (103 at 6144 bits, 10% more instructions and 1.05 times slower), Karatsuba with its products of halves in the 64-bit loops (18 to 36% more instructions), a pinned third word in the 64-bit column loops (5.6% more), their low and high words summed apart (8% more), and blocks of 4 or 16 products (12 and 17% more). Earlier rounds measured Karatsuba at 16 to 32 words (0.76 to 0.99 times the kernel's speed), a redundant radix of 28-bit digits that vectorizes (0.50 to 0.85 in SSE2; in AVX2 1.22 to 1.24 times the x86-64-v3 kernel's speed for products, at parity for squares), and `carrying_mul_add` rows (0.54 to 0.75).
- What limits it now: the bignum row of the limits table.

**Ranks 8, 9, and 11, the curves (`pqc-slice-perf-ec`), landed.** Every change keeps outputs byte for byte: RFC 7748, RFC 8032, Wycheproof, the ECDSA and ECDH vectors, and the oracle round trips pass, and each new formula is tested against the complete one it replaces on the scalars at the edges. Instruction counts are the gate's.

- Curve448's field multiplies by Karatsuba over Hamburg's golden-ratio split (three products of four-limb halves, each column summed in 128 bits from 64-bit operands). The old schoolbook multiplied 128-bit by 128-bit values in a loop over a stack array: about 870 instructions a product or square, now about 400. X448 4.31M to 2.11M instructions, Ed448 signing 4.65M to 2.27M, verification 5.69M to 2.82M.
- P-256's field keeps residues below 2^256 rather than below p and folds a carry back in as 2^256 mod p, a few shifted additions, so no field operation calls `subtle`; each reduction round moves its multiple of p by shifts. A product went from 257 instructions to about 180, a sum from 78 to about 40: ECDH 1.17M to 930k, verification 1.30M to 1.04M, signing 494k to 419k.
- ECDH multiplies in Jacobian coordinates over a Jacobian table and adds its last digit by the complete formulas, the one step where the accumulator can equal the entry; verification adds in Jacobian coordinates and branches around the public cases the formulas miss. Before, every window went to Jacobian coordinates and back and added by the complete formulas: ECDH to 801k, verification to 825k.
- The comb runs on `min(k, n - k)` and adds every entry by the mixed Jacobian addition, 8 products and 3 squares where the complete mixed addition took 13 products; the accumulator can then never equal plus or minus the entry (`ec/point.rs` gives the argument, and the tests take `n - 15 2^240`, which would hit that case on `k` itself). Table rows are read under masks `subtle` makes from the digit's five bits, and P-256's field inverse uses an addition chain: signing to 315k, key generation 397k to 226k.
- A P-256 nonce is inverted by Bernstein and Yang's constant-time divsteps, 744 steps, 62 at a time on one word: 61k instructions where Fermat's little theorem took 87k to 94k. Signing to 287k. Verification tests public points for zero without `subtle`: 803k.
- The scan found the carry of a fold, shifted 32 bits into place, turned into a select by LLVM, which riscv64 compiles to a branch. The carry now passes `core::hint::black_box`, which hides that it is one bit, and the scan reports nothing: ECDH 776k, verification 822k, signing 288k (2.5% more).
- P-384 and P-521 share the field interface, the Jacobian paths, and the comb: 11 to 24% fewer instructions, already faster than OpenSSL.
- Dropped, measured: a P-256 order reduction by shifts (306 instructions a square against LLVM's 257 for the generic one) and an addition chain for the order inverse (87k against sliding windows' 94k, then replaced by the divsteps); product scanning for P-256 (186 against 179 a product); for curve448, schoolbook with 64-bit operands (533 against 456) and accumulators chained product by product (476); for X25519, the ladder's temporaries in locals (1.7% fewer), one mask to swap both points (no change), and two other product layouts (239 and 259 against 192).
- CPU time in process (`scripts/perf.py ab`, seven alternating runs, core 13, base 25a03e54 against this branch, by minimum and median): P-256 after the barrier above, at load 16 to 19, ECDH 1.52 and 1.68 times faster, signing 1.78 and 1.76, verification 1.55 and 1.77, key generation 1.33 and 1.75 (1.90, 2.13, 2.07, and 2.36 by minimum before it, at load 15 to 21); at load 15 to 21, X448 2.15 and 2.05; Ed448 signing 2.54 and 1.86, verification 2.48 and 2.10; X25519 agreement 1.14 and 1.11; P-384 and P-521 1.06 to 1.56; the TLS 1.3 X25519 and P-256 handshake, after the barrier, 1.59 and 1.36 as a client, 1.70 and 1.17 as a server; Ed25519, the control, 0.99 to 1.10.
- Against OpenSSL: the table's P-256 (after the barrier), X25519, Ed448, and X448 rows were then the minimum of nine runs at load 12 to 19. A run's figure moved by 50 to 86% at that load, and three runs at load 14 to 20 in the same hour read 1.82 for ECDH, 1.77 for signing, 1.18 for verification, and 1.53 for X25519, so three runs do not reach these rows' minimum; the in-process speedups above are the steadier figure.
- What limits each now: the P-256, X25519, and curve448 rows of the limits table.

**Rank 2, the content-type scan (`pqc-slice-perf-proto-ctype`, 87008a5), measured with rank 3, ChaCha20-Poly1305 first (`pqc-slice-perf-proto-chacha`, 77f30d4; both together on `pqc-slice-perf-proto-ctype-chacha`, 520e3a0).** The scan keeps the last eight-byte word that holds a nonzero byte, with two `subtle` selects per word, then finds the byte within that word; a new test checks it against a backward search at every length to 40 and every padding position, and the record tests pass. The suite change puts `TLS_CHACHA20_POLY1305_SHA256` first in the default list, which a client offers in that order and a server chooses by.

- Instructions per 16 KiB record received: ChaCha20-Poly1305 1,375,870 to 749,708 (−45.5%), AES-256-GCM 3,161,362 to 2,535,200 (−19.8%), AES-128-GCM 2,727,297 to 2,101,135 (−23.0%).
- Over TCP, CPU seconds per GiB of the oxi-ssl process, minimum of five alternating runs, at load 24 to 31:

| Change | Download: our client, `openssl s_server -WWW` | Upload: our server, `openssl s_client` |
|---|---|---|
| Base, AES-256-GCM | 20.7 to 21.1 | 14.9 to 15.0 |
| Scan alone, AES-256-GCM | 15.5 to 15.8 (1.33 times) | 14.3 to 15.2 (unchanged, as expected) |
| ChaCha20-Poly1305 first alone | 10.6 (1.95 times) | 4.5 (3.3 times) |
| Both | 5.4 (3.9 times) | 4.3 (3.5 times) |

OpenSSL's `s_client` spends 2.2 s per GiB on the same download, so after both changes our client spends about 2.4 times OpenSSL's CPU, down from 9.3.

**Rank 4, ChaCha20 and Poly1305 (`pqc-slice-perf-chacha`), done.** Outputs are byte for byte the base's: RFC 8439 and Wycheproof pass, and 18,000 random messages from 0 to 2 MiB seal, open, MAC, and stream to the base's bytes in both builds.

- ChaCha20: the block function loops over the blocks of a batch, each turn one block's state as sixteen scalars with all twenty rounds written out, and LLVM's loop vectorizer turns that loop into SSE2 code for four blocks, or AVX2 code for eight in the x86-64-v3 build. The old rows of lanes stayed scalar because the SLP vectorizer gives up on the rounds' long dependency chains, and writing the rotations as folded 64-bit shifts does not help in the library, since LLVM turns them back into rotations. 16 KiB of keystream takes 143,569 instructions in the default build and 61,762 in the x86-64-v3 build, about 490,000 before.
- Poly1305: h in three 64-bit words and r in two, four 64 × 64-bit products a block where 44-bit limbs took nine; 16 KiB takes 44,579 instructions, 94,822 before, and 4.8 µs instead of 12.0. Two variants were dropped: four blocks a step with precomputed powers of r in the old limbs, 21% fewer instructions and little faster, and a loop-vectorized radix-2^26 kernel, 40 instructions a block in AVX2, no fewer than the scalar one, and scalar again in SSE2.
- ChaCha20-Poly1305 derives the Poly1305 key from one block and then seals or opens each 4 KiB chunk while it is in cache, so opening reads the ciphertext once; a forgery's plaintext is zeroed before the buffer returns, as GCM's is. Sealing 16 KiB takes 188,324 instructions (598,777 before) in the default build and 101,153 (575,867) in the x86-64-v3 build.
- CPU time, base against this branch, seven alternating runs, medians, control SHA-256 at 1.03 and 1.00: a 16 KiB seal 65.9 to 23.5 µs (2.8 times) in the default build and 65.1 to 13.0 µs (5.0 times) in the x86-64-v3 build; 1 KiB 2.7 and 4.3 times; 64 bytes 2.3 and 2.2 times. A second run at load 18 to 20 gave 2.5 and 4.0 times for the 16 KiB seal, with the x86-64-v3 control at 0.89, so that figure is rough.
- Against OpenSSL at load 15 to 17 (`perf.py compare`, three runs): a 16 KiB seal 995 MB/s in the default build and 1,733 in the x86-64-v3 build against 2,633 (2.65 and 1.52 times), ChaCha20 alone 1,376 and 2,976 against 3,920 (2.85 and 1.32), and the AES-128-GCM control at 36 times, as before. The table's rows then came from a run at load 46 to 50, where every ratio was larger; this run's are in Bulk transfer.
- Over TCP, 64 MiB with `TLS_CHACHA20_POLY1305_SHA256` forced on OpenSSL's side (the measured base still preferred AES-256-GCM; pqc-slice prefers ChaCha20-Poly1305 since 265fca8), CPU seconds per GiB, minimum of five alternating runs at load 50 to 54: upload, our server to `openssl s_client`, 4.51 to 1.84, and 4.64 to 1.26 in the x86-64-v3 build, against `openssl s_server`'s 1.48; download, our client from `openssl s_server -WWW`, 11.2 to 8.8 (8.3), against `s_client`'s 2.2, where the content-type scan of work item 2 is most of what is left.
- Dropped as not reaching the gap: the one-block AES path of work item 6. In CBC encryption the bitsliced rounds are 85% of the instructions (SubBytes 44%, ShiftRows 24%), and a circuit costs the same whether its words carry one block or four, so one block a pass would save only the 11% spent packing and unpacking.

**Ranks 7 and 10, the hash functions (`pqc-slice-perf-hash`), done.** Every digest is byte for byte the base's: the FIPS 180-4, FIPS 202, and RIPEMD-160 vectors, ACVP, and both oracles pass, and new tests check each fast path against the path it replaced: four- and eight-lane schedules against one block at a time, on every build, and Keccak-f and one complemented round against FIPS 202's step mappings.

- What limited the base, from callgrind: the compression function was 96 to 99.9% of every digest. RIPEMD-160 and SHA-1 ran their rounds as loops over the round number, so each rotation took a register count and each round function a branch: 4,946 and 2,844 instructions a block, where OpenSSL's code takes 1,620 and 1,173 (counted over its block functions, with only SSE2). SHA-256 took 3,492 a block against OpenSSL's 2,798 with only SSE2 and 1,788 with AVX2, and SHA-512 4,582 against 3,553 and 2,404. Keccak-f took 6,365 a permutation against 4,736, 600 of them NOTs, one for each of chi's 25 lanes in each round, which x86-64 without ANDN cannot fold into the AND.
- RIPEMD-160 and SHA-1: the 80 rounds written out, so every rotation, word index, constant, and round function is a constant, and SHA-1's schedule in place in 16 words. 1,781 and 1,408 instructions a block (−64% and −50%).
- SHA-256 and SHA-512: one rounds function each, written out, that reads W_t + K_t from a closure. For one block the closure computes the schedule in place, in the round that reads it; for several blocks of one message the schedules of four (SSE2) or eight (AVX2) SHA-256 blocks, or four SHA-512 blocks with AVX2, are computed first, a block per vector lane, which LLVM's loop vectorizer turns into vector code, and the rounds read them. Sigma is computed with nested rotations and Maj with one AND, which saves two register copies a Sigma without BMI2's `rorx`. SHA-256 takes 2,200 instructions a block (−37%) in the default build and 1,750 in the x86-64-v3 build (−40%); SHA-512 3,849 (−16%) and 2,400 (−34%). Where the build has BMI2, the rounds that read schedules computed ahead rotate Sigma's three ways side by side through `rorx`, two steps shorter on the round's critical path at the same count, which made the x86-64-v3 build 1.15 to 1.17 times faster at 16 KiB; one block's rounds keep the nested form, which took 6% fewer instructions there. The lanes are taken on x86-64 only, where they were measured, so thumbv7em's static stack bounds in oxi-ssl-pkey keep their shape.
- Keccak-f: six lanes held complemented through the rounds, the lane complementing transform of Bertoni, Daemen, Peeters, and Van Assche's implementation overview (the pattern checked to survive a round by a search over the transform's rules), so chi takes five NOTs a round instead of 25; rho and pi written out lane by lane, two rounds a loop turn. 5,305 instructions a permutation (−17%) in the default build and 4,718 (+4%) in the x86-64-v3 build, at the same speed there.
- A buffer hands a compression every whole block of an update in one call, and SHA-1 and RIPEMD-160 now run under a stack wipe, as MD5 and SHA-2 do, since the written-out rounds keep message words in their frames. Each wipe is one and a half times the deepest stack the release, test, and x86-64-v3 builds reach below it, as the safe stack-depth check measures it (docs/research/residue.md, "Stack depth"): SHA-256's eight-lane path in the x86-64-v3 build reaches 4,640 bytes and SHA-512's four-lane path 5,600, where a static walk of the call graph had put them at 4,476 and 4,568; Keccak-f's frame shrank from 488 to 264 bytes.
- CPU time, each side paired with OpenSSL in seven rounds at load 11 to 21, the base's ratio to OpenSSL against this branch's: SHA-512 and its truncations 1.17 to 1.19 times as fast, HMAC-SHA2-512 1.23, SHA-256 1.35, SHA-224 1.46, HMAC-SHA2-256 1.62, SHA-1 2.32, RIPEMD-160 3.07, SHA3-256 1.11, HMAC-SHA3-256 1.12. PBKDF2-SHA2-256 and HKDF-SHA2-256, paired with the base in nine rounds at load 7 to 15, 1.04 to 1.05 and 1.07 times as fast in the default build, and 1.08 and 1.07 in the x86-64-v3 build. The handshakes' instructions fell 0.4% (TLS 1.3 with an RSA server certificate) to 11% (the post-quantum client, from ML-KEM's and ML-DSA's Keccak); `perf.py ab` gave them 1.00 to 1.28 times as fast by minimum, within its run-to-run spread at load 12 to 16.
- Dropped, measured: the next group's schedule interleaved with the current rounds by hand (LLVM moved the vector code back together, and it ran no faster); a one-block schedule two words at a time (the SLP vectorizer takes it only with the rotations written as shifts, and it ran no faster); plain rotations in the default build's rounds (SHA-256 1.15 times slower); Keccak-f with four or six rounds a loop turn (1.08 to 1.10 times slower than two); SHA-1's schedule eight blocks at once in the x86-64-v3 build, 1.27 times faster in a prototype but not taken, since SHA-1's gap is the SHA extensions.

**Ranks 12 and 13, and the client's key decode (`pqc-slice-perf-tls12`), done.** Outputs and wire bytes are the base's: the TLS and X.509 tests, `cli_s_client_server` against both oracles four times, and the corpus pass. Counts are the gate's. Times in memory are `perf.py ab`, nine alternating runs on core 13 against 3ba3fd57; times over TCP are seven alternating runs, as under Bulk transfer. Two other units were measuring on the machine (load 2 to 9), so the counts and the ratios hold better than the absolute times.

- Rank 12: every `Vec<u8>` wipe in oxi-ssl-tls zeroes the whole allocation, spare capacity included, as one slice behind `zeroize`'s optimization barrier, and a test reads the allocation back after the wipe. Receiving a 16 KiB ChaCha20-Poly1305 record took 17.8 µs and now takes 15.9 (1.12 times as fast), a 1 KiB one 1.08 times as fast; AES-256-GCM 1.01, and sending did not move. The count fell only 282,044 to 275,839, as callgrind counts glibc's `rep stosb` one instruction per byte.
- The key decode: each handshake hands its verifier the peer's key, which it decodes first to check the peer's signature (`CertificateVerifier::verify_with_key`, which calls `verify` by default), and `PathVerifier` passes it to `oxi_ssl_x509::verify_with_target_key`, which uses it where it would decode the key, at the same point and cost to the work budget, when it encodes to the certificate's subjectPublicKeyInfo. An ML-DSA-65 client handshake takes 5,348,349 instructions to 4,208,863 (−21.3%) and 303 µs to 252 (1.20 times as fast); the RSA-2048 clients 8.3% and 8.7% fewer and 1.09 times as fast; the P-256 clients 0.1% fewer.
- Rank 13: a link reads its socket on the command's thread, 64 KiB a read, while the command waits on the socket alone, through the handshake and once stdin has ended, and starts the reader thread only when it must wait on stdin as well; the reader thread also reads 64 KiB a read. Records go to the connection from the link's buffer without a copy each, and each record's data goes to stdout in one vectored write: std's line-buffered stdout sends `write_all`'s bytes up to the last newline and the rest in a second write, where a vectored write of one slice goes out whole on Unix (on Windows as before). For a 64 MiB download with ChaCha20-Poly1305, all threads made 7,431 `futex` calls, 8,182 writes and 3,985 reads, and now 7, 4,096 and 1,047. Our client's CPU per GiB, at load 8.7 to 9.1:

| `s_client` | CPU s per GiB | user | system |
|---|---|---|---|
| 3ba3fd57 | 3.04 | 1.81 | 1.01 |
| Rank 12 and the key decode | 2.84 | 1.58 | 0.92 |
| Rank 13 too | 1.98 | 1.32 | 0.35 |
| `openssl s_client` | 1.25 | 0.54 | 0.45 |

- Upload, our `s_server -WWW` to `openssl s_client`, already wrote one record per send (4,099 for 64 MiB) and did not change.
- What is left of our client's 1.98: the records, about 1.0; a fixed cost per run of 25 ms against OpenSSL's 9 ms (an empty file, seven runs), 0.4 s per GiB at 64 MiB, most of it loading the default trust store, which in callgrind takes 245 million instructions, 217 million of them base64 decoding in oxi-ssl-pem; and the copies into and out of the connection.

**Rank 15, SHA-512's and MD5's rounds (`pqc-slice-perf-hash15`), done.** Every digest is byte for byte the base's: the FIPS 180-4 and RFC 1321 vectors, ACVP, both oracles, and the recorded corpus pass; a test checks the two-lane schedule against the scalar one block by block, and another checks the schedule's sigmas written as shifts against FIPS 180-4's rotations on all 64 one-bit words, which proves them equal, since both are linear over GF(2). Instruction counts are the gate's. Times are `perf.py ab`, nine alternating runs on core 3 at load 1.2 to 2.8, by minimum; the variants below were chosen in a copy of the round code outside the repository and in the harness, in short alternating runs by minimum, while other units built and tested on the machine.

- What limited the base. MD5 is one chain: each operation waits on the one before it through b, and LLVM added T, a constant, last, after the round function, one more step on that chain in each of the 64 operations. SHA-512's 80 rounds, written out, were 3,849 instructions in 13.6 KB of code, which a Zen 3 core ran at 4.1 a cycle, and each scheduled round spent 36 operations on the four integer units, 12 of them shifts and rotations, which only two of the four take.
- MD5: T read through `black_box`, so each step adds a + X[k] + T[i] before the round function, and the round functions written for the shortest path from b (F as ((c ^ d) & b) ^ d, G as (c & !d) + (b & d) with the first term early). 730 to 727 instructions a block, 1.21 times as fast at 16 KiB.
- SHA-512, a block alone (HMAC of a short message, the last block of every digest): the first sixteen rounds written out and the other 64 as a loop of four sixteen-round bodies, 5.1 KB, which runs about as many instructions at 4.8 a cycle, Sigma nested. 3,931 instructions a block, under the old wipe of 84 words.
- SHA-512, runs of blocks (every longer message in the default build; two or three blocks and a group's remainder in the x86-64-v3 build, whose four-lane path is untouched): the same loop with the schedule two words at a time. W_t and W_{t+1} read only words before W_{t-1}, so with sigma written as shifts, which SSE2 has and LLVM does not fold back into the rotations SSE2 lacks, and the ten words a step reads past position 15 kept twice so each pair lies side by side, LLVM's SLP vectorizer puts the schedule in SSE2 registers and leaves the integer units to the rounds: 24.6 integer operations a round instead of 36.7, Sigma side by side (1.05 times as fast as nested without BMI2, 1.07 with it). 3,963 instructions a block. On a block alone it ran 1.05 to 1.10 times slower than the scalar loop under the same wipe, and on a run 1.11 times faster, so `compress512` takes each where it wins.
- The two-lane buffer starts on a 64-byte line: its pair loads at odd positions straddle two lines, and from one, two, three, five, or seven words past a line a block took 1.01 to 1.12 times as long. Aligning it realigns the frame, so runs of blocks wipe 111 words (592 bytes at most, both builds) and a block alone keeps 84 (368 bytes, 336 in the x86-64-v3 build); at 90 words the wipe compiled to a loop of 183 instructions where 84 compile to 87 single stores, and HMAC of a short message wipes twice.
- Where the two-lane loop lands in the binary matters too: 16 KiB took 21.7 to 22.2 µs in builds with the loop's first instruction 0, 16, or 48 bytes into a 64-byte line and 23.4 to 24.0 in builds with it at 32. Stable Rust cannot align a function or a loop; the first sixteen rounds of the two-lane path take Sigma nested, which moved the loop to the start of a line in this build. Merges elsewhere in the binary can move it back.
- Counts, base to now: SHA-512 and its truncations at 16 KiB 496,580 to 512,536 (+3.2%), at 64 bytes 4,178 to 4,248 (+1.7%); HMAC-SHA2-512 of 64 bytes 8,888 to 9,028 (+1.6%); MD5 at 16 KiB 189,500 to 188,729; Ed25519 signing 221,876 to 214,560. The gate passes. Times, base to now: SHA-512 and its truncations 1.24 times as fast at 16 KiB and 1.16 to 1.17 at 64 bytes, HMAC-SHA2-384 and 512 1.23 to 1.24 and 1.11 to 1.14, MD5 1.21 and 1.16, MD5-SHA1 1.11 and 1.10, SLH-DSA's SHA2-192 and 256 sets 1.01 to 1.03, Ed25519 1.00; in the x86-64-v3 build 1.06 to 1.10 at 64 bytes, 1.00 at 16 KiB, and MD5 1.13 to 1.18.
- Dropped, measured in cycles a block against the loop's 814 to 825: K, or W_t + K_t, made to come first in the round's sum (a barrier on the constants, 859; loading them at the top of the body, 837; using h + W_t + K_t + Ch twice, which LLVM merged back, 825 to 831); the schedule kept in memory (relaxed atomics, which LLVM treats as plain memory on a local, the same code; a buffer the caller owns, 855 to 860; a barrier each body or each round, 817 to 834); the schedule as a separate pass of sixteen words (933); a 32-round body (895); Maj without the carried b ^ c (838 to 844); two or four blocks' schedules at once in SSE2 (1,041 to 1,098); the two-word schedule with rotations or from words in registers, which LLVM left scalar (944 to 973), and one body ahead with W_t + K_t through memory (1,430, scalar again); for MD5-SHA1, MD5 and SHA-1 interleaved operation by operation (1.01 to 1.02 times as fast) and SHA-1's constants through a barrier (0.97).
- What limits it now: OpenSSL's AVX2 and BMI2 code, which Rust picks at run time only with `unsafe`, 1.40 to 1.41 times as fast as its own scalar code, which our default build now beats (0.97 to 0.98 of its time).

## How the numbers were taken

- **Machine.** AMD Ryzen 7 6800H (Zen 3+, 8 cores and 16 threads, with AVX2, BMI2, ADX, AES-NI, VAES, PCLMULQDQ, VPCLMULQDQ, and SHA-NI, and no AVX-512), Linux 7.0, glibc 2.43. The tables were taken at 585eea39 on 2026-12-11 with no build or test running, at load averages of 1.8 to 2.9 on the 16 threads. Two processes ran throughout and were left alone: a desktop file indexer (`localsearch-3`, about 80% of one core, at the scheduler's idle priority) and RustDesk (about 15%); the measured processes make up the rest. Timing ran on core 13, whose other thread, core 12, was 0.4% busy on average and at most 6.9% (`mpstat` every 30 s), and TLS clients on core 3, whose other thread, core 2, was 2.7% busy on average. On this machine a run's figure moved by at most a few percent and the wall clock agreed with time on a CPU to 0.4% (X25519 agreement 32.47 µs by the wall clock and 32.47 on the CPU), where at load 20 to 40 the same row read 141.8 µs and 70.9. Figures this run did not repeat keep the load they were taken at.
- **oxi-ssl.** Rust 1.100.1, release profile, in two builds: the default x86-64 target (SSE2) and `-C target-cpu=x86-64-v3` (AVX2, BMI2, FMA). No `unsafe` anywhere, so no intrinsics: what a build gains is what LLVM does with portable code.
- **OpenSSL.** 4.1.1 from Homebrew (`gcc -O3`), which picks its own assembly at run time from the CPU's features. Masked figures set `OPENSSL_ia32cap` (`OPENSSL_ia32cap(3)`): `:~0x20000000` masks the SHA extensions, `:~0x20` AVX2, `:~0x120` AVX2 and BMI2, `:~0x80128` AVX2, BMI1, BMI2, and ADX, `~0x0200000000000000:~0x60000000000` AES-NI and VAES, and `~0x18000A0000000000:0`, "only SSE2", masks SSSE3, XOP, AVX, and OSXSAVE and clears every leaf-7 feature (adding `0x0200000200000000` to it masks AES-NI and PCLMULQDQ too). An empty value zeroes the first vector, SSE2 included. The limits table's masked figures time our two builds, OpenSSL, and OpenSSL under each mask back to back on core 13, five rounds, minimum of each. OpenSSL's instructions are counted by callgrind over `openssl dgst` of 4 MiB, `openssl enc` of 4 MiB (ChaCha20) or 1 MiB (Triple DES), per call of its block function or per byte.
- **Primitives** (`python3 -I scripts/perf.py compare`). Each operation in `crates/oxi-ssl-bench` runs for one second in the default build, then one second in the x86-64-v3 build, then `openssl speed -mr -seconds 1` for the same work (with `-evp`, `-aead`, `-hmac`, or `-cmac` where it applies), all pinned to core 13; the three alternate per operation, three times over, and each column keeps its minimum. The table gives time on a CPU for both sides: the harness reads the thread's time from the scheduler (`/proc/thread-self/schedstat`) and `openssl speed` without `-elapsed` divides by its user CPU time. The same sweep times both sides by the wall clock too (`target/perf/compare-wall.tsv`, with `openssl speed -elapsed`). MACs and KDFs that `openssl speed` lacks are timed through `openssl mac` and `openssl kdf` on large inputs, less the same command on a tiny one.
- **Handshakes** (`python3 -I scripts/perf.py tls --client-core 3`). One server pinned to core 13 and one client pinned to core 3, over loopback TCP, each process's CPU time divided by the handshakes completed in 3 seconds. Server role: `openssl s_time -new` drives `oxi-ssl-bench tls-server` and `openssl s_server -quiet` in turn. Client role: `oxi-ssl-bench tls-client` and `openssl s_time -new -CAfile -verify 1` connect in turn to `openssl s_server`. Both sides send two session tickets, validate the self-signed certificate, and pay the same kernel cost for TCP. Minimum of three runs.
- **Bulk transfer over TCP.** `s_client -quiet` of each tool fetches a 64 MiB file from `s_server -WWW`, TLS 1.3 with a P-256 certificate, server on core 13 and client on core 3, five alternating runs; every run's output is counted and a short one counts nothing. A client's CPU time comes from `getrusage`, a server's from `/proc` (10 ms ticks).
- **Command lines** (`python3 -I scripts/perf.py cli`). Wall time of each command line from `oxi-ssl` (both builds) and `openssl`, pinned to core 13, alternating, minimum of ten runs. Startup is part of a command line's cost, so these are wall times.
- **Instruction counts** (`python3 -I scripts/perf.py gate`). Callgrind counts the instructions of each operation's calls and nothing else (`--toggle-collect` on the harness's `bench_measured`, with the peer's half of a handshake excluded through `bench_excluded`), with a seeded generator, so a count repeats: after the harness's own timing code changed, 188 of 227 counts came back identical and the other 39 moved by at most 0.003%, which we take to be memory layout reaching glibc's copies (inferred). glibc copies and zeroes large buffers with `rep movsb` and `rep stosb`, which callgrind counts as one instruction per byte, so a count overstates their time. At 585eea39 the gate passes: 240 operations, none more than 10% over its baseline.

To rerun everything: `python3 -I scripts/perf.py compare && python3 -I scripts/perf.py tls --client-core 3 && python3 -I scripts/perf.py cli && python3 -I scripts/perf.py table`. Results land in `target/perf/`.

## Every operation

Generated by `python3 -I scripts/perf.py table` from the runs above, at 585eea39: time on a CPU, minimum of three runs, except command lines (wall time, minimum of ten). "part" marks a row users feel only through the handshake or command it is part of. Limit is set where OpenSSL is more than 1.1 times as fast; "What limits each gap" says what each label measured. A "-" under OpenSSL means `openssl speed` has no such figure. Spreads (each column's slowest run over its fastest, less one) and the wall-clock figures are in `target/perf/*.tsv` after a run. In this run 243 of the 255 rows that are not command lines spread by 5% or less and the rest by up to 15%, but for key generation's random searches (up to 71%, RSA-4096); the rows over 1.5 times spread by at most 10.8%, but for RSA-4096 key generation. The rows of the SHA-512 family, MD5, and MD5-SHA1 are from a later run, after work item 15, at 46c56096, five runs on core 3 at load 3.6 to 8.6.

| Operation | Default | x86-64-v3 | OpenSSL 4.1.1 | Ours / OpenSSL | Noticeable | Limit | Load |
|---|---|---|---|---|---|---|---|
| digest/SHA1/64 | 356 MB/s | 336 MB/s | 517 MB/s | 1.46 | part | SHA-NI | 2.3–2.5 |
| digest/SHA1/16384 | 966 MB/s | 1,022 MB/s | 2,325 MB/s | 2.41 | yes | SHA-NI | 2.2–2.5 |
| digest/SHA2-224/64 | 168 MB/s | 180 MB/s | 494 MB/s | 2.93 | part | SHA-NI | 2.4–2.7 |
| digest/SHA2-224/16384 | 437 MB/s | 541 MB/s | 2,175 MB/s | 4.98 | yes | SHA-NI | 2.3–2.7 |
| digest/SHA2-256/64 | 170 MB/s | 177 MB/s | 494 MB/s | 2.90 | part | SHA-NI | 2.3–2.6 |
| digest/SHA2-256/16384 | 437 MB/s | 541 MB/s | 2,176 MB/s | 4.98 | yes | SHA-NI | 2.3–2.6 |
| digest/SHA2-384/64 | 276 MB/s | 274 MB/s | 291 MB/s | 1.05 | part |  | 4.1–6.8 |
| digest/SHA2-384/16384 | 734 MB/s | 779 MB/s | 1,011 MB/s | 1.38 | no | SHA-512 | 4.1–6.9 |
| digest/SHA2-512/64 | 277 MB/s | 267 MB/s | 289 MB/s | 1.05 | part |  | 4.1–7.1 |
| digest/SHA2-512/16384 | 731 MB/s | 777 MB/s | 1,021 MB/s | 1.40 | no | SHA-512 | 4.1–7.2 |
| digest/SHA2-512-224/64 | 282 MB/s | 278 MB/s | 292 MB/s | 1.03 | part |  | 3.9–7.4 |
| digest/SHA2-512-224/16384 | 745 MB/s | 791 MB/s | 1,024 MB/s | 1.37 | no | SHA-512 | 3.6–7.5 |
| digest/SHA2-512-256/64 | 282 MB/s | 275 MB/s | 294 MB/s | 1.05 | part |  | 4.0–7.5 |
| digest/SHA2-512-256/16384 | 745 MB/s | 775 MB/s | 1,010 MB/s | 1.36 | no | SHA-512 | 4.0–7.7 |
| digest/SHA3-224/64 | 227 MB/s | 230 MB/s | 195 MB/s | 0.86 | part |  | 2.3–2.7 |
| digest/SHA3-224/16384 | 591 MB/s | 599 MB/s | 642 MB/s | 1.09 | no |  | 2.2–2.6 |
| digest/SHA3-256/64 | 229 MB/s | 232 MB/s | 197 MB/s | 0.86 | part |  | 2.3–2.6 |
| digest/SHA3-256/16384 | 558 MB/s | 566 MB/s | 579 MB/s | 1.04 | no |  | 2.3–2.6 |
| digest/SHA3-384/64 | 228 MB/s | 231 MB/s | 196 MB/s | 0.86 | part |  | 2.3–2.5 |
| digest/SHA3-384/16384 | 427 MB/s | 434 MB/s | 466 MB/s | 1.09 | no |  | 2.3–2.5 |
| digest/SHA3-512/64 | 227 MB/s | 229 MB/s | 194 MB/s | 0.85 | part |  | 2.3–2.5 |
| digest/SHA3-512/16384 | 297 MB/s | 302 MB/s | 324 MB/s | 1.09 | no |  | 2.3–2.5 |
| digest/SHAKE-128/64 | 224 MB/s | 232 MB/s | 235 MB/s | 1.05 | part |  | 2.3–2.5 |
| digest/SHAKE-128/16384 | 686 MB/s | 696 MB/s | 737 MB/s | 1.07 | no |  | 2.2–2.4 |
| digest/SHAKE-256/64 | 227 MB/s | 232 MB/s | 235 MB/s | 1.04 | part |  | 2.2–2.4 |
| digest/SHAKE-256/16384 | 555 MB/s | 564 MB/s | 579 MB/s | 1.04 | no |  | 2.2–2.4 |
| digest/MD5/64 | 323 MB/s | 322 MB/s | 317 MB/s | 0.98 | part |  | 4.0–7.8 |
| digest/MD5/16384 | 914 MB/s | 906 MB/s | 954 MB/s | 1.04 | no |  | 4.1–8.0 |
| digest/MD5-SHA1/64 | 173 MB/s | 177 MB/s | 229 MB/s | 1.33 | part | SHA-NI | 4.1–8.1 |
| digest/MD5-SHA1/16384 | 464 MB/s | 464 MB/s | 671 MB/s | 1.45 | no | SHA-NI | 4.1–8.2 |
| digest/RIPEMD-160/64 | 225 MB/s | 251 MB/s | 152 MB/s | 0.67 | part |  | 2.3–2.5 |
| digest/RIPEMD-160/16384 | 554 MB/s | 598 MB/s | 374 MB/s | 0.67 | no |  | 2.3–2.4 |
| digest/SHA2-256-192/64 | 169 MB/s | 180 MB/s | 497 MB/s | 2.94 | part | SHA-NI | 2.3–2.5 |
| digest/SHA2-256-192/16384 | 435 MB/s | 540 MB/s | 2,154 MB/s | 4.95 | yes | SHA-NI | 2.2–2.4 |
| digest/BLAKE2B-512/64 | 238 MB/s | 253 MB/s | 270 MB/s | 1.14 | part |  | 2.2–2.5 |
| digest/BLAKE2B-512/16384 | 904 MB/s | 948 MB/s | 1,141 MB/s | 1.26 | no |  | 2.2–2.5 |
| digest/BLAKE2S-256/64 | 269 MB/s | 289 MB/s | 321 MB/s | 1.19 | part |  | 2.2–2.4 |
| digest/BLAKE2S-256/16384 | 573 MB/s | 613 MB/s | 675 MB/s | 1.18 | no |  | 2.2–2.6 |
| digest/KECCAK-224/64 | 227 MB/s | 231 MB/s | 196 MB/s | 0.86 | part |  | 2.2–2.5 |
| digest/KECCAK-224/16384 | 590 MB/s | 601 MB/s | 642 MB/s | 1.09 | no |  | 2.2–2.5 |
| digest/KECCAK-256/64 | 228 MB/s | 231 MB/s | 197 MB/s | 0.87 | part |  | 2.1–2.5 |
| digest/KECCAK-256/16384 | 558 MB/s | 566 MB/s | 579 MB/s | 1.04 | no |  | 2.1–2.5 |
| digest/KECCAK-384/64 | 225 MB/s | 232 MB/s | 198 MB/s | 0.88 | part |  | 2.1–2.5 |
| digest/KECCAK-384/16384 | 428 MB/s | 435 MB/s | 467 MB/s | 1.09 | no |  | 2.2–2.5 |
| digest/KECCAK-512/64 | 226 MB/s | 229 MB/s | 196 MB/s | 0.87 | part |  | 2.2–2.5 |
| digest/KECCAK-512/16384 | 298 MB/s | 303 MB/s | 326 MB/s | 1.09 | no |  | 2.2–2.4 |
| mac/HMAC-SHA1/64 | 199 MB/s | 202 MB/s | 407 MB/s | 2.04 | part | SHA-NI | 2.2–2.4 |
| mac/HMAC-SHA1/16384 | 951 MB/s | 1,009 MB/s | 2,303 MB/s | 2.42 | yes | SHA-NI | 2.3–2.4 |
| mac/HMAC-SHA2-256/64 | 102 MB/s | 106 MB/s | 381 MB/s | 3.75 | part | SHA-NI | 2.3–2.4 |
| mac/HMAC-SHA2-256/16384 | 433 MB/s | 536 MB/s | 2,165 MB/s | 5.00 | yes | SHA-NI | 2.2–2.3 |
| mac/HMAC-SHA2-384/64 | 128 MB/s | 128 MB/s | 166 MB/s | 1.30 | part | SHA-512 | 4.1–8.2 |
| mac/HMAC-SHA2-384/16384 | 725 MB/s | 766 MB/s | 992 MB/s | 1.37 | no | SHA-512 | 4.1–8.5 |
| mac/HMAC-SHA2-512/64 | 123 MB/s | 128 MB/s | 164 MB/s | 1.33 | part | SHA-512 | 4.1–8.5 |
| mac/HMAC-SHA2-512/16384 | 724 MB/s | 765 MB/s | 996 MB/s | 1.38 | no | SHA-512 | 4.1–8.6 |
| mac/HMAC-SHA3-256/64 | 109 MB/s | 110 MB/s | 116 MB/s | 1.07 | part |  | 2.2–2.2 |
| mac/HMAC-SHA3-256/16384 | 553 MB/s | 559 MB/s | 575 MB/s | 1.04 | no |  | 2.2–2.2 |
| mac/KMAC128/64 | 189 MB/s | 195 MB/s | - | - | - | Keccak | 2.2–2.2 |
| mac/KMAC128/16384 | 685 MB/s | 696 MB/s | 658 MB/s | 0.96 | no |  | 2.2–2.2 |
| mac/KMAC256/64 | 189 MB/s | 194 MB/s | - | - | - | Keccak | 2.2–2.2 |
| mac/KMAC256/16384 | 559 MB/s | 566 MB/s | 531 MB/s | 0.95 | no |  | 2.2–2.2 |
| mac/BLAKE2BMAC/64 | 152 MB/s | 162 MB/s | - | - | - |  | 2.2–2.2 |
| mac/BLAKE2BMAC/16384 | 899 MB/s | 942 MB/s | 962 MB/s | 1.07 | no |  | 2.2–2.2 |
| mac/BLAKE2SMAC/64 | 190 MB/s | 192 MB/s | - | - | - |  | 2.2–2.2 |
| mac/BLAKE2SMAC/16384 | 569 MB/s | 610 MB/s | 607 MB/s | 1.07 | no |  | 2.2–2.3 |
| mac/SIPHASH/64 | 766 MB/s | 765 MB/s | - | - | - |  | 2.2–2.3 |
| mac/SIPHASH/16384 | 3,105 MB/s | 3,157 MB/s | 2,367 MB/s | 0.76 | no |  | 2.2–2.4 |
| mac/CMAC-AES-128/64 | 50 MB/s | 49 MB/s | 581 MB/s | 11.63 | part | AES-NI | 2.2–2.3 |
| mac/CMAC-AES-128/16384 | 53 MB/s | 52 MB/s | 1,643 MB/s | 30.82 | yes | AES-NI | 2.1–2.3 |
| mac/POLY1305/64 | 734 MB/s | 735 MB/s | - | - | - | ChaCha20 | 2.2–2.3 |
| mac/POLY1305/16384 | 4,331 MB/s | 4,346 MB/s | 3,667 MB/s | 0.85 | no |  | 2.2–2.4 |
| kdf/HKDF-SHA2-256 | 1.8 µs | 1.7 µs | - | - | - | SHA-NI | 2.2–2.4 |
| kdf/PBKDF2-SHA2-256/10000 | 3.66 ms | 3.45 ms | 1.29 ms | 2.84 | yes | SHA-NI | 2.2–2.3 |
| kdf/SCRYPT/N16384-r8-p1 | 23.88 ms | 25.79 ms | 38.43 ms | 0.62 | no |  | 2.2–2.3 |
| kdf/ARGON2ID/m65536-t3-p4 | 160.13 ms | 157.57 ms | 141.50 ms | 1.13 | no |  | 2.3–2.3 |
| kdf/ARGON2ID/m4096-t3-p4 | 5.77 ms | 5.49 ms | - | - | - |  | 2.2–2.3 |
| kdf/SSKDF-SHA2-256 | 274 ns | 257 ns | - | - | - | SHA-NI | 2.2–2.4 |
| kdf/X963KDF-SHA2-256 | 275 ns | 256 ns | - | - | - | SHA-NI | 2.2–2.4 |
| kdf/X942KDF-ASN1-SHA2-256 | 581 ns | 528 ns | - | - | - | SHA-NI | 2.2–2.4 |
| kdf/TLS1-PRF-SHA2-256 | 2.9 µs | 2.9 µs | - | - | - | SHA-NI | 2.2–2.3 |
| kdf/KBKDF-HMAC-SHA2-256 | 967 ns | 910 ns | - | - | - | SHA-NI | 2.2–2.3 |
| kdf/SSHKDF-SHA2-256 | 488 ns | 447 ns | - | - | - | SHA-NI | 2.2–2.4 |
| aead/AES-128-GCM/seal/64 | 67 MB/s | 66 MB/s | 342 MB/s | 5.11 | part | AES-NI | 2.2–2.4 |
| aead/AES-128-GCM/open/64 | 65 MB/s | 65 MB/s | 255 MB/s | 3.92 | part | AES-NI | 2.2–2.4 |
| aead/AES-128-GCM/seal/1024 | 132 MB/s | 129 MB/s | 2,843 MB/s | 21.56 | yes | AES-NI | 2.2–2.3 |
| aead/AES-128-GCM/open/1024 | 131 MB/s | 129 MB/s | 2,463 MB/s | 18.77 | yes | AES-NI | 2.2–2.3 |
| aead/AES-128-GCM/seal/16384 | 141 MB/s | 137 MB/s | 5,538 MB/s | 39.31 | yes | AES-NI | 2.2–2.3 |
| aead/AES-128-GCM/open/16384 | 141 MB/s | 137 MB/s | 5,412 MB/s | 38.50 | yes | AES-NI | 2.2–2.3 |
| aead/AES-256-GCM/seal/64 | 57 MB/s | 57 MB/s | 322 MB/s | 5.67 | part | AES-NI | 2.2–2.3 |
| aead/AES-256-GCM/open/64 | 56 MB/s | 56 MB/s | 253 MB/s | 4.56 | part | AES-NI | 2.2–2.4 |
| aead/AES-256-GCM/seal/1024 | 112 MB/s | 110 MB/s | 2,698 MB/s | 24.18 | yes | AES-NI | 2.2–2.4 |
| aead/AES-256-GCM/open/1024 | 111 MB/s | 110 MB/s | 2,364 MB/s | 21.30 | yes | AES-NI | 2.2–2.4 |
| aead/AES-256-GCM/seal/16384 | 119 MB/s | 117 MB/s | 5,126 MB/s | 43.04 | yes | AES-NI | 2.2–2.3 |
| aead/AES-256-GCM/open/16384 | 119 MB/s | 117 MB/s | 5,092 MB/s | 42.94 | yes | AES-NI | 2.2–2.4 |
| aead/ChaCha20-Poly1305/seal/64 | 204 MB/s | 214 MB/s | 659 MB/s | 3.23 | part | ChaCha20 | 2.2–2.4 |
| aead/ChaCha20-Poly1305/open/64 | 188 MB/s | 200 MB/s | 683 MB/s | 3.64 | part | ChaCha20 | 2.2–2.4 |
| aead/ChaCha20-Poly1305/seal/1024 | 970 MB/s | 1,421 MB/s | 2,902 MB/s | 2.99 | yes | ChaCha20 | 2.2–2.3 |
| aead/ChaCha20-Poly1305/open/1024 | 934 MB/s | 1,358 MB/s | 2,849 MB/s | 3.05 | yes | ChaCha20 | 2.2–2.4 |
| aead/ChaCha20-Poly1305/seal/16384 | 1,205 MB/s | 1,960 MB/s | 3,048 MB/s | 2.53 | yes | ChaCha20 | 2.2–2.3 |
| aead/ChaCha20-Poly1305/open/16384 | 1,189 MB/s | 1,921 MB/s | 3,008 MB/s | 2.53 | yes | ChaCha20 | 2.2–2.4 |
| cipher/AES-128-CBC/encrypt/16384 | 54 MB/s | 52 MB/s | 1,666 MB/s | 31.11 | yes | AES-NI | 2.2–2.4 |
| cipher/AES-128-CBC/decrypt/16384 | 199 MB/s | 201 MB/s | 13,844 MB/s | 69.72 | yes | AES-NI | 2.2–2.3 |
| cipher/AES-128-CTR/16384 | 216 MB/s | 213 MB/s | 11,577 MB/s | 53.60 | yes | AES-NI | 2.2–2.3 |
| cipher/AES-256-CBC/encrypt/16384 | 42 MB/s | 42 MB/s | 1,197 MB/s | 28.70 | yes | AES-NI | 2.2–2.3 |
| cipher/AES-256-CBC/decrypt/16384 | 146 MB/s | 147 MB/s | 9,533 MB/s | 65.11 | yes | AES-NI | 2.2–2.3 |
| cipher/AES-256-CTR/16384 | 169 MB/s | 169 MB/s | 9,739 MB/s | 57.77 | yes | AES-NI | 2.2–2.3 |
| cipher/ChaCha20/16384 | 1,706 MB/s | 3,552 MB/s | 4,493 MB/s | 2.63 | yes | ChaCha20 | 2.2–2.3 |
| cipher/DES-EDE3-CBC/encrypt/16384 | 24 MB/s | 20 MB/s | 37 MB/s | 1.57 | yes | Triple DES | 2.4–4.3 |
| cipher/DES-EDE3-CBC/decrypt/16384 | 166 MB/s | 189 MB/s | 38 MB/s | 0.23 | no |  | 2.4–4.1 |
| cms/decrypt/AES-256-CBC/16384 | 129 MB/s | 129 MB/s | - | - | - |  | 2.2–2.3 |
| cms/decrypt/DES-EDE3-CBC/16384 | 139 MB/s | 157 MB/s | - | - | - |  | 2.4–4.1 |
| pkcs8/decrypt/AES-256-CBC/4098 | 131 MB/s | 131 MB/s | - | - | - |  | 2.2–2.3 |
| pkcs8/decrypt/oracle-default | 773.4 µs | 736.4 µs | - | - | - |  | 2.2–2.3 |
| pkcs12/decrypt_all/default | 1.90 ms | 1.78 ms | - | - | - |  | 2.2–2.3 |
| pkcs12/decrypt_all/3des-2des | 1.25 ms | 1.23 ms | - | - | - |  | 5.3–6.0 |
| pkey/X25519/keygen | 12.5 µs | 12.6 µs | 31.5 µs | 0.40 | no |  | 2.2–2.3 |
| pkey/X25519/derive | 32.5 µs | 33.0 µs | 26.7 µs | 1.22 | no | X25519 | 2.2–2.3 |
| pkey/X448/keygen | 149.5 µs | 151.8 µs | 172.9 µs | 0.87 | no |  | 2.2–2.4 |
| pkey/X448/derive | 149.9 µs | 151.3 µs | 180.4 µs | 0.83 | no |  | 2.2–2.4 |
| sig/Ed25519/keygen | 12.8 µs | 12.9 µs | - | - | - |  | 2.2–2.4 |
| sig/Ed25519/sign | 13.5 µs | 13.3 µs | 31.5 µs | 0.43 | no |  | 2.2–2.4 |
| sig/Ed25519/verify | 33.7 µs | 33.5 µs | 85.5 µs | 0.39 | no |  | 2.2–2.4 |
| sig/Ed448/keygen | 144.3 µs | 142.1 µs | - | - | - | curve448 | 2.2–2.4 |
| sig/Ed448/sign | 145.3 µs | 143.6 µs | 175.3 µs | 0.83 | no |  | 2.2–2.4 |
| sig/Ed448/verify | 180.1 µs | 178.6 µs | 189.0 µs | 0.95 | no |  | 2.2–2.4 |
| pkey/ECDH-P-256/keygen | 15.2 µs | 15.0 µs | - | - | - | P-256 | 2.2–2.4 |
| pkey/ECDH-P-256/derive | 52.4 µs | 50.3 µs | 37.8 µs | 1.39 | no | P-256 | 2.2–2.4 |
| sig/ECDSA-P-256/sign | 19.4 µs | 19.3 µs | 15.8 µs | 1.22 | no | P-256 | 2.2–2.5 |
| sig/ECDSA-P-256/verify | 54.7 µs | 52.2 µs | 49.1 µs | 1.11 | no | P-256 | 2.2–2.5 |
| pkey/ECDH-P-384/keygen | 72.8 µs | 69.8 µs | - | - | - |  | 2.2–2.5 |
| pkey/ECDH-P-384/derive | 249.6 µs | 254.4 µs | 616.1 µs | 0.41 | no |  | 2.2–2.4 |
| sig/ECDSA-P-384/sign | 91.0 µs | 88.0 µs | 649.8 µs | 0.14 | no |  | 2.2–2.4 |
| sig/ECDSA-P-384/verify | 261.1 µs | 260.6 µs | 530.2 µs | 0.49 | no |  | 2.2–2.4 |
| pkey/ECDH-P-521/keygen | 120.8 µs | 119.8 µs | - | - | - |  | 2.2–2.4 |
| pkey/ECDH-P-521/derive | 417.5 µs | 424.9 µs | 1.47 ms | 0.28 | no |  | 2.2–2.3 |
| sig/ECDSA-P-521/sign | 172.7 µs | 169.8 µs | 1.57 ms | 0.11 | no |  | 2.2–2.6 |
| sig/ECDSA-P-521/verify | 444.4 µs | 445.4 µs | 1.20 ms | 0.37 | no |  | 2.2–2.6 |
| sig/RSA-2048-3P/sign | 677.7 µs | 693.5 µs | 470.4 µs | 1.44 | no | bignum | 4.0–25.6 |
| pkey/RSA-2048-3P/decrypt | 694.4 µs | 711.9 µs | 475.3 µs | 1.46 | no | bignum | 4.0–25.6 |
| sig/RSA-3072-3P/sign | 1.11 ms | 1.14 ms | 759.3 µs | 1.46 | no | bignum | 4.1–24.5 |
| pkey/RSA-3072-3P/decrypt | 1.14 ms | 1.16 ms | 770.4 µs | 1.48 | no | bignum | 4.1–24.5 |
| pkey/RSA-2048/keygen | 46.41 ms | 43.78 ms | 38.46 ms | 1.21 | no | bignum | 4.0–19.7 |
| sig/RSA-2048/sign | 720.4 µs | 718.9 µs | 492.6 µs | 1.46 | no | bignum | 4.0–19.7 |
| sig/RSA-2048/sign-pss | 728.5 µs | 733.1 µs | - | - | - | bignum | 4.0–18.9 |
| sig/RSA-2048/verify | 16.7 µs | 16.3 µs | 14.1 µs | 1.18 | no | bignum | 4.0–19.7 |
| pkey/RSA-2048/encrypt | 16.8 µs | 16.3 µs | 15.3 µs | 1.10 | no |  | 4.0–19.7 |
| pkey/RSA-2048/decrypt | 739.6 µs | 746.8 µs | 501.0 µs | 1.48 | no | bignum | 4.0–19.7 |
| pkey/RSA-2048/encrypt-oaep | 19.7 µs | 19.1 µs | - | - | - | bignum | 4.0–18.9 |
| pkey/RSA-2048/decrypt-oaep | 734.7 µs | 740.7 µs | - | - | - | bignum | 4.0–18.9 |
| pkey/RSA-3072/keygen | 132.62 ms | 129.12 ms | 119.00 ms | 1.11 | no | bignum | 4.2–15.2 |
| sig/RSA-3072/sign | 2.23 ms | 2.19 ms | 1.51 ms | 1.47 | no | bignum | 4.2–15.2 |
| sig/RSA-3072/sign-pss | 2.16 ms | 2.28 ms | - | - | - | bignum | 4.2–15.2 |
| sig/RSA-3072/verify | 37.7 µs | 39.6 µs | 29.7 µs | 1.27 | no | bignum | 4.2–15.2 |
| pkey/RSA-3072/encrypt | 37.8 µs | 39.8 µs | 31.8 µs | 1.19 | no | bignum | 4.2–15.2 |
| pkey/RSA-3072/decrypt | 2.20 ms | 2.21 ms | 1.53 ms | 1.43 | no | bignum | 4.2–15.2 |
| pkey/RSA-3072/encrypt-oaep | 40.0 µs | 43.3 µs | - | - | - | bignum | 4.1–14.4 |
| pkey/RSA-3072/decrypt-oaep | 2.22 ms | 2.26 ms | - | - | - | bignum | 4.1–14.4 |
| pkey/RSA-4096/keygen | 1.02 s | 587.97 ms | 252.00 ms | 4.04 | yes | bignum | 5.1–11.7 |
| sig/RSA-4096/sign | 4.95 ms | 4.88 ms | 3.46 ms | 1.43 | no | bignum | 5.1–11.7 |
| sig/RSA-4096/sign-pss | 4.74 ms | 4.78 ms | - | - | - | bignum | 4.9–11.1 |
| sig/RSA-4096/verify | 76.4 µs | 77.6 µs | 52.1 µs | 1.47 | no | bignum | 5.1–11.7 |
| pkey/RSA-4096/encrypt | 75.8 µs | 77.7 µs | 53.2 µs | 1.43 | no | bignum | 5.1–11.7 |
| pkey/RSA-4096/decrypt | 4.84 ms | 5.13 ms | 3.38 ms | 1.43 | no | bignum | 5.1–11.7 |
| pkey/RSA-4096/encrypt-oaep | 78.7 µs | 79.3 µs | - | - | - | bignum | 4.9–11.1 |
| pkey/RSA-4096/decrypt-oaep | 4.74 ms | 4.79 ms | - | - | - | bignum | 4.7–10.6 |
| pkey/DH-ffdhe2048/keygen | 261.1 µs | 266.0 µs | - | - | - | bignum | 4.7–10.6 |
| pkey/DH-ffdhe2048/derive | 260.9 µs | 264.3 µs | 231.6 µs | 1.13 | no | bignum | 4.6–10.1 |
| pkey/DH-ffdhe3072/keygen | 749.6 µs | 795.5 µs | - | - | - | bignum | 4.6–9.6 |
| pkey/DH-ffdhe3072/derive | 748.5 µs | 798.1 µs | 593.5 µs | 1.26 | no | bignum | 4.3–9.6 |
| pkey/DH-ffdhe4096/keygen | 1.71 ms | 1.74 ms | - | - | - | bignum | 4.2–9.2 |
| pkey/DH-ffdhe4096/derive | 1.71 ms | 1.76 ms | 1.23 ms | 1.40 | no | bignum | 4.2–8.8 |
| pkey/DH-ffdhe6144/keygen | 3.98 ms | 4.07 ms | - | - | - | bignum | 4.1–8.8 |
| pkey/DH-ffdhe6144/derive | 4.01 ms | 4.06 ms | 2.71 ms | 1.48 | no | bignum | 4.0–8.4 |
| pkey/DH-ffdhe8192/keygen | 7.58 ms | 7.78 ms | - | - | - | bignum | 4.0–8.4 |
| pkey/DH-ffdhe8192/derive | 7.56 ms | 7.77 ms | 5.56 ms | 1.36 | no | bignum | 4.2–8.1 |
| kem/ML-KEM-512/keygen | 17.7 µs | 15.2 µs | 21.9 µs | 0.81 | no |  | 2.2–2.4 |
| kem/ML-KEM-512/encaps | 12.9 µs | 9.6 µs | 18.4 µs | 0.70 | no |  | 2.2–2.4 |
| kem/ML-KEM-512/decaps | 20.9 µs | 16.1 µs | 27.9 µs | 0.75 | no |  | 2.2–2.4 |
| kem/ML-KEM-768/keygen | 29.0 µs | 25.0 µs | 35.0 µs | 0.83 | no |  | 2.3–2.4 |
| kem/ML-KEM-768/encaps | 17.4 µs | 12.6 µs | 26.3 µs | 0.66 | no |  | 2.3–2.4 |
| kem/ML-KEM-768/decaps | 28.2 µs | 21.8 µs | 39.9 µs | 0.71 | no |  | 2.3–2.4 |
| kem/ML-KEM-1024/keygen | 44.6 µs | 38.9 µs | 52.6 µs | 0.85 | no |  | 2.3–2.6 |
| kem/ML-KEM-1024/encaps | 22.6 µs | 16.2 µs | 35.6 µs | 0.63 | no |  | 2.3–2.6 |
| kem/ML-KEM-1024/decaps | 36.7 µs | 27.9 µs | 53.2 µs | 0.69 | no |  | 2.3–2.6 |
| kem/X25519MLKEM768/keygen | 41.6 µs | 37.5 µs | 67.7 µs | 0.61 | no |  | 2.4–2.5 |
| kem/X25519MLKEM768/encaps | 62.4 µs | 58.0 µs | 86.3 µs | 0.72 | no |  | 2.4–2.5 |
| kem/X25519MLKEM768/decaps | 60.9 µs | 54.8 µs | 68.1 µs | 0.89 | no |  | 2.4–2.5 |
| sig/ML-DSA-44/keygen | 48.0 µs | 44.1 µs | 44.8 µs | 1.07 | no |  | 2.3–2.5 |
| sig/ML-DSA-44/sign | 102.4 µs | 82.1 µs | 130.8 µs | 0.78 | no |  | 2.3–2.5 |
| sig/ML-DSA-44/verify | 12.8 µs | 9.0 µs | 36.7 µs | 0.35 | no |  | 2.3–2.5 |
| sig/ML-DSA-65/keygen | 93.2 µs | 86.9 µs | 87.0 µs | 1.07 | no |  | 2.3–2.5 |
| sig/ML-DSA-65/sign | 154.4 µs | 123.0 µs | 213.4 µs | 0.72 | no |  | 2.3–2.5 |
| sig/ML-DSA-65/verify | 15.1 µs | 11.2 µs | 61.7 µs | 0.24 | no |  | 2.3–2.5 |
| sig/ML-DSA-87/keygen | 131.3 µs | 121.4 µs | 120.9 µs | 1.09 | no |  | 2.3–2.5 |
| sig/ML-DSA-87/sign | 171.8 µs | 136.8 µs | 264.6 µs | 0.65 | no |  | 2.3–2.5 |
| sig/ML-DSA-87/verify | 21.0 µs | 15.3 µs | 105.5 µs | 0.20 | no |  | 2.3–2.5 |
| sig/SLH-DSA-SHA2-128s/keygen | 27.57 ms | 20.30 ms | 14.08 ms | 1.96 | yes | SHA-NI | 2.3–2.5 |
| sig/SLH-DSA-SHA2-128s/sign | 217.79 ms | 161.58 ms | 109.00 ms | 2.00 | yes | SHA-NI | 2.3–2.5 |
| sig/SLH-DSA-SHA2-128s/verify | 240.7 µs | 183.3 µs | 110.0 µs | 2.19 | yes | SHA-NI | 2.3–2.5 |
| sig/SLH-DSA-SHA2-128f/keygen | 429.4 µs | 317.9 µs | 222.6 µs | 1.93 | yes | SHA-NI | 2.2–2.5 |
| sig/SLH-DSA-SHA2-128f/sign | 10.55 ms | 7.87 ms | 5.24 ms | 2.01 | yes | SHA-NI | 2.2–2.5 |
| sig/SLH-DSA-SHA2-128f/verify | 646.4 µs | 485.4 µs | 294.2 µs | 2.20 | yes | SHA-NI | 2.2–2.5 |
| sig/SLH-DSA-SHA2-192s/keygen | 40.84 ms | 30.42 ms | 20.41 ms | 2.00 | yes | SHA-NI | 2.2–2.5 |
| sig/SLH-DSA-SHA2-192s/sign | 430.66 ms | 335.00 ms | 265.00 ms | 1.63 | yes | SHA-NI | 2.2–2.5 |
| sig/SLH-DSA-SHA2-192s/verify | 370.4 µs | 292.7 µs | 239.2 µs | 1.55 | yes | SHA-NI | 2.2–2.5 |
| sig/SLH-DSA-SHA2-192f/keygen | 638.1 µs | 475.9 µs | 327.9 µs | 1.95 | yes | SHA-NI | 2.2–2.5 |
| sig/SLH-DSA-SHA2-192f/sign | 18.49 ms | 14.25 ms | 10.74 ms | 1.72 | yes | SHA-NI | 2.2–2.5 |
| sig/SLH-DSA-SHA2-192f/verify | 968.1 µs | 743.5 µs | 545.9 µs | 1.77 | yes | SHA-NI | 2.2–2.5 |
| sig/SLH-DSA-SHA2-256s/keygen | 27.76 ms | 20.36 ms | 14.23 ms | 1.95 | yes | SHA-NI | 2.3–2.6 |
| sig/SLH-DSA-SHA2-256s/sign | 406.65 ms | 319.48 ms | 265.00 ms | 1.53 | yes | SHA-NI | 2.3–2.6 |
| sig/SLH-DSA-SHA2-256s/verify | 549.4 µs | 426.1 µs | 329.9 µs | 1.67 | yes | SHA-NI | 2.3–2.6 |
| sig/SLH-DSA-SHA2-256f/keygen | 1.73 ms | 1.28 ms | 874.1 µs | 1.98 | yes | SHA-NI | 2.2–2.5 |
| sig/SLH-DSA-SHA2-256f/sign | 38.69 ms | 29.53 ms | 22.44 ms | 1.72 | yes | SHA-NI | 2.2–2.5 |
| sig/SLH-DSA-SHA2-256f/verify | 1.04 ms | 789.4 µs | 598.1 µs | 1.74 | yes | SHA-NI | 2.2–2.5 |
| sig/SLH-DSA-SHAKE-128s/keygen | 75.85 ms | 72.00 ms | 73.57 ms | 1.03 | no |  | 2.2–2.6 |
| sig/SLH-DSA-SHAKE-128s/sign | 574.97 ms | 547.47 ms | 560.00 ms | 1.03 | no |  | 2.2–2.6 |
| sig/SLH-DSA-SHAKE-128s/verify | 529.1 µs | 523.0 µs | 547.0 µs | 0.97 | no |  | 2.2–2.6 |
| sig/SLH-DSA-SHAKE-128f/keygen | 1.18 ms | 1.12 ms | 1.14 ms | 1.04 | no |  | 2.4–2.6 |
| sig/SLH-DSA-SHAKE-128f/sign | 27.51 ms | 26.34 ms | 26.84 ms | 1.02 | no |  | 2.4–2.6 |
| sig/SLH-DSA-SHAKE-128f/verify | 1.55 ms | 1.54 ms | 1.58 ms | 0.98 | no |  | 2.4–2.6 |
| sig/SLH-DSA-SHAKE-192s/keygen | 107.59 ms | 107.69 ms | 108.00 ms | 1.00 | no |  | 2.3–2.5 |
| sig/SLH-DSA-SHAKE-192s/sign | 973.95 ms | 965.47 ms | 965.00 ms | 1.01 | no |  | 2.3–2.5 |
| sig/SLH-DSA-SHAKE-192s/verify | 770.0 µs | 753.2 µs | 757.6 µs | 1.02 | no |  | 2.3–2.5 |
| sig/SLH-DSA-SHAKE-192f/keygen | 1.69 ms | 1.67 ms | 1.69 ms | 1.00 | no |  | 2.2–2.6 |
| sig/SLH-DSA-SHAKE-192f/sign | 43.56 ms | 43.17 ms | 42.92 ms | 1.02 | no |  | 2.2–2.6 |
| sig/SLH-DSA-SHAKE-192f/verify | 2.35 ms | 2.30 ms | 2.27 ms | 1.03 | no |  | 2.2–2.6 |
| sig/SLH-DSA-SHAKE-256s/keygen | 71.57 ms | 70.00 ms | 69.33 ms | 1.03 | no |  | 2.3–2.5 |
| sig/SLH-DSA-SHAKE-256s/sign | 859.99 ms | 842.98 ms | 835.00 ms | 1.03 | no |  | 2.3–2.5 |
| sig/SLH-DSA-SHAKE-256s/verify | 1.18 ms | 1.21 ms | 1.14 ms | 1.04 | no |  | 2.3–2.5 |
| sig/SLH-DSA-SHAKE-256f/keygen | 4.50 ms | 4.37 ms | 4.33 ms | 1.04 | no |  | 2.3–2.5 |
| sig/SLH-DSA-SHAKE-256f/sign | 90.41 ms | 88.33 ms | 88.33 ms | 1.02 | no |  | 2.3–2.5 |
| sig/SLH-DSA-SHAKE-256f/verify | 2.39 ms | 2.47 ms | 2.33 ms | 1.03 | no |  | 2.3–2.5 |
| tls-record/AES-128-GCM/send/1024 | 130 MB/s | 127 MB/s | 2,843 MB/s | 21.89 | yes | AES-NI | 2.2–2.3 |
| tls-record/AES-128-GCM/receive/1024 | 123 MB/s | 121 MB/s | 2,463 MB/s | 19.98 | yes | AES-NI, receive | 2.2–2.3 |
| tls-record/AES-128-GCM/send/16384 | 140 MB/s | 137 MB/s | 5,538 MB/s | 39.50 | yes | AES-NI | 2.2–2.3 |
| tls-record/AES-128-GCM/receive/16384 | 136 MB/s | 133 MB/s | 5,412 MB/s | 39.74 | yes | AES-NI, receive | 2.2–2.3 |
| tls-record/AES-256-GCM/send/1024 | 110 MB/s | 109 MB/s | 2,698 MB/s | 24.47 | yes | AES-NI | 2.2–2.4 |
| tls-record/AES-256-GCM/receive/1024 | 105 MB/s | 105 MB/s | 2,364 MB/s | 22.42 | yes | AES-NI, receive | 2.2–2.4 |
| tls-record/AES-256-GCM/send/16384 | 119 MB/s | 117 MB/s | 5,126 MB/s | 43.24 | yes | AES-NI | 2.2–2.3 |
| tls-record/AES-256-GCM/receive/16384 | 115 MB/s | 115 MB/s | 5,092 MB/s | 44.12 | yes | AES-NI, receive | 2.2–2.4 |
| tls-record/ChaCha20-Poly1305/send/1024 | 831 MB/s | 1,165 MB/s | 2,902 MB/s | 3.49 | yes | ChaCha20 | 2.2–2.3 |
| tls-record/ChaCha20-Poly1305/receive/1024 | 629 MB/s | 820 MB/s | 2,849 MB/s | 4.53 | yes | ChaCha20, receive | 2.2–2.4 |
| tls-record/ChaCha20-Poly1305/send/16384 | 1,168 MB/s | 1,879 MB/s | 3,048 MB/s | 2.61 | yes | ChaCha20 | 2.2–2.3 |
| tls-record/ChaCha20-Poly1305/receive/16384 | 929 MB/s | 1,355 MB/s | 3,008 MB/s | 3.24 | yes | ChaCha20, receive | 2.2–2.4 |
| tls/tls13-X25519MLKEM768-ML-DSA-65/server | 359.5 µs | 314.7 µs | 586.8 µs | 0.61 | no |  | 2.4–2.5 |
| tls/tls13-X25519MLKEM768-ML-DSA-65/client | 408.0 µs | 376.2 µs | 544.1 µs | 0.75 | no |  | 2.4–2.5 |
| tls/tls13-X25519MLKEM768-P-256/server | 189.9 µs | 181.4 µs | 348.4 µs | 0.55 | no |  | 2.4–2.6 |
| tls/tls13-X25519MLKEM768-P-256/client | 302.4 µs | 286.6 µs | 520.9 µs | 0.58 | no |  | 2.4–2.6 |
| tls/tls13-X25519-P-256/server | 148.7 µs | 146.8 µs | 292.6 µs | 0.51 | no |  | 2.4–2.7 |
| tls/tls13-X25519-P-256/client | 231.5 µs | 226.7 µs | 473.5 µs | 0.49 | no |  | 2.4–2.7 |
| tls/tls13-X25519-RSA-2048/server | 970.3 µs | 924.5 µs | 766.1 µs | 1.27 | no | bignum | 2.4–2.7 |
| tls/tls13-X25519-RSA-2048/client | 225.7 µs | 223.4 µs | 435.5 µs | 0.52 | no |  | 2.4–2.7 |
| tls/tls12-ECDHE-ECDSA-AES128-GCM-SHA256/server | 143.4 µs | 141.0 µs | 242.5 µs | 0.59 | no |  | 2.3–2.6 |
| tls/tls12-ECDHE-ECDSA-AES128-GCM-SHA256/client | 228.5 µs | 226.6 µs | 362.8 µs | 0.63 | no |  | 2.3–2.6 |
| tls/tls12-ECDHE-RSA-AES128-GCM-SHA256/server | 965.3 µs | 924.5 µs | 712.5 µs | 1.35 | no | bignum | 2.4–2.4 |
| tls/tls12-ECDHE-RSA-AES128-GCM-SHA256/client | 228.5 µs | 222.3 µs | 328.3 µs | 0.70 | no |  | 2.4–2.4 |
| cli/rand -hex 32 | 2.13 ms | 1.82 ms | 3.34 ms | 0.64 | no |  | 2.2–2.4 |
| cli/dgst -sha256, 64 bytes | 2.06 ms | 1.81 ms | 3.05 ms | 0.68 | no |  | 2.2–2.4 |
| cli/dgst -sha256, 64 MiB | 159.96 ms | 131.14 ms | 46.17 ms | 3.46 | yes | SHA-NI | 2.2–2.4 |
| cli/dgst -sha3-256, 64 MiB | 127.80 ms | 126.23 ms | 130.36 ms | 0.98 | no |  | 2.2–2.4 |
| cli/enc -aes-256-cbc -pbkdf2, 64 MiB | 1.67 s | 1.65 s | 82.02 ms | 20.40 | yes | AES-NI | 2.2–2.4 |
| cli/enc -chacha20 -pbkdf2, 64 MiB | 64.77 ms | 43.52 ms | 41.01 ms | 1.58 | no | ChaCha20 | 2.2–2.4 |
| cli/genpkey Ed25519 | 2.49 ms | 1.98 ms | 4.08 ms | 0.61 | no |  | 2.2–2.4 |
| cli/genpkey EC P-256 | 1.90 ms | 1.95 ms | 3.87 ms | 0.49 | no |  | 2.2–2.4 |
| cli/genpkey ML-DSA-65 | 2.07 ms | 2.02 ms | 3.98 ms | 0.52 | no |  | 2.2–2.4 |
| cli/genpkey ML-KEM-768 | 1.89 ms | 2.00 ms | 3.78 ms | 0.50 | no |  | 2.2–2.4 |
| cli/genpkey SLH-DSA-SHA2-128f | 2.44 ms | 2.15 ms | 4.16 ms | 0.59 | no |  | 2.2–2.4 |
| cli/genpkey RSA-2048 | 13.68 ms | 12.73 ms | 27.31 ms | 0.50 | no |  | 2.2–2.4 |
| cli/genpkey RSA-3072 | 24.19 ms | 56.60 ms | 43.31 ms | 0.56 | no |  | 2.2–2.4 |
| cli/pkey -pubout ML-DSA-65 | 2.81 ms | 2.55 ms | 4.23 ms | 0.66 | no |  | 2.2–2.4 |
| cli/pkeyutl -sign Ed25519 | 1.90 ms | 1.84 ms | 3.60 ms | 0.53 | no |  | 2.2–2.4 |
| cli/pkeyutl -sign ML-DSA-65 | 2.45 ms | 2.51 ms | 4.18 ms | 0.59 | no |  | 2.2–2.4 |
| cli/pkeyutl -sign SLH-DSA-SHA2-128s | 252.83 ms | 184.50 ms | 112.19 ms | 2.25 | yes | SHA-NI | 2.2–2.4 |
| cli/dgst -sha256 -sign RSA-2048 | 3.58 ms | 3.33 ms | 5.10 ms | 0.70 | no |  | 2.2–2.4 |
| cli/pkeyutl -sign P-256 | 2.29 ms | 2.00 ms | 4.22 ms | 0.54 | no |  | 2.2–2.4 |
