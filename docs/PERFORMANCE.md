# Performance

oxi-ssl aims to be a memory-safe, Rust-performant, post-quantum replacement for OpenSSL. ADR 0011 sets the bar: no change makes an operation noticeably slower, and nothing a person or a service feels is noticeably slower than OpenSSL 4.1.1 on the same machine, except where only `unsafe` code could close the gap. This file is the measurement behind that bar: what users feel today, what limits each gap, and the ranked work that closes the gaps safe code can close.

A gap is noticeable (ADR 0011) when OpenSSL is more than 1.5 times as fast at something a person or a service feels: a handshake in one role, bulk protection at 1 KiB or 16 KiB, a key generation, signature, verification, or agreement, a digest or MAC over 16 KiB, or a password KDF; or when a command line takes 1.5 times OpenSSL's wall time and at least 0.1 s longer. A short digest or a single HKDF call counts only through the handshake it is part of.

## The answer in brief

- **Handshakes.** oxi-ssl spends less CPU per handshake than OpenSSL's `s_server` and `s_time` in 9 of the 12 role and configuration rows, post-quantum and classical, TLS 1.3 and 1.2, and the same (1.03 times) as a client with X25519MLKEM768 and an ML-DSA-65 certificate. A server with an RSA-2048 certificate, the one noticeable gap, took 1.52 and 1.98 times OpenSSL's CPU per handshake (TLS 1.3 and 1.2); after the RSA kernel work (rank 1, landed) it takes 1.34 and 1.42 over TCP at load 41 to 48, about 1.2 and 1.4 by the in-process speedup, so no handshake row is noticeably slower now. RSA-2048 signing is still 88 to 90% of that server's instructions, and TLS 1.2's figure sits close to the line.
- **Bulk transfer.** This is the gap users feel most. Without AES-NI, which needs `unsafe`, AES-GCM records go 18 to 49 times slower than OpenSSL's; a 64 MiB download over TLS 1.3 with AES-256-GCM costs our client 20.7 CPU seconds per GiB where `openssl s_client` spends 2.2. ChaCha20-Poly1305, whose gap safe code can close, ran 8 to 23 times slower; since work item 4 it seals a 16 KiB record 2.7 to 3.5 times slower than OpenSSL in the default build and 1.5 to 1.8 times in the x86-64-v3 build (load 15 to 50), and sending 64 MiB over TLS costs our server 1.84 CPU seconds per GiB (1.26 in the x86-64-v3 build) against `openssl s_server`'s 1.48. The default build is limited to SSE2, and OpenSSL limited to SSE2 seals slower than it does (487 MB/s against 684). The two bulk prototypes below cut the download's CPU 3.9 times.
- **Keys and signatures.** ML-KEM, ML-DSA, Ed25519, Ed448, X448, P-384, P-521, and scrypt are faster than OpenSSL. RSA's private-key operations (1.6 to 1.9 times), RSA-3072 and 4096 verification (1.4 to 1.7), ffdhe3072 agreement (1.5 to 1.6), and SLH-DSA's SHA2 sets (1.6 to 2.7, from SHA-NI) are noticeably slower. P-256 (1.01 to 1.35) and X25519 agreement (1.21), noticeably slower before the curve work (2.4 to 2.7 and 1.6), are not by the minimum of nine runs at load 12 to 18, but they sit closer to the line at higher load: three runs at load 14 to 20 read 1.82 for P-256 agreement and 1.53 for X25519. RSA's other public-key operations and ffdhe2048, 4096, and 8192 agreement no longer are, and ffdhe6144 agreement and RSA key generation over many keys sit at the line (1.4 to 1.6 across sessions). The RSA and DH rows still over are within 1.06 to 1.25 of OpenSSL with AVX2, BMI2, and ADX masked, and those instructions make OpenSSL 1.24 to 1.58 times faster than that (the bignum row).
- **Command lines.** Short commands run faster, because our startup costs half of OpenSSL's. `dhparam 2048` now takes half of OpenSSL's time on average (10.5 s of CPU against 23.5 s), where it took 1.6 times. Three are noticeably slower: `enc -aes-256-cbc` of 64 MiB (2.9 s against 0.11 s), `dgst -sha256` of 64 MiB (0.72 s against 0.11 s), and signing with SLH-DSA-SHA2-128s (0.58 s against 0.26 s). `enc -chacha20` of 64 MiB was a fourth (0.26 s against 0.06 s) until work item 4 took it to 0.11 s.
- **The x86-64-v3 build** is faster almost everywhere, by up to 1.5 times (SLH-DSA's SHA2 sets by 1.4 to 1.5, ML-KEM encapsulation by 1.4, SHA-256 by 1.2), and passes every test.

## Handshakes

CPU time per handshake in one role, over loopback TCP, minimum of three runs of 3 seconds. Ours is `oxi-ssl-bench tls-server` or `tls-client`; OpenSSL is `s_server -quiet` or `s_time -new`.

| Configuration | Role | Default | x86-64-v3 | OpenSSL 4.1.1 | Ours / OpenSSL | Noticeable | Load |
|---|---|---|---|---|---|---|---|
| tls13-X25519MLKEM768-ML-DSA-65 | server | 893 µs | 742 µs | 1,250 µs | 0.71 | no | 20.5–35.9 |
| tls13-X25519MLKEM768-ML-DSA-65 | client | 1,088 µs | 1,044 µs | 1,059 µs | 1.03 | no | 20.5–35.9 |
| tls13-X25519MLKEM768-P-256 | server | 256 µs | 265 µs | 614 µs | 0.42 | no | 20.0–42.2 |
| tls13-X25519MLKEM768-P-256 | client | 719 µs | 709 µs | 1,152 µs | 0.62 | no | 20.0–42.2 |
| tls13-X25519-P-256 | server | 426 µs | 402 µs | 751 µs | 0.57 | no | 21.4–40.3 |
| tls13-X25519-P-256 | client | 757 µs | 694 µs | 1,217 µs | 0.62 | no | 21.4–40.3 |
| tls13-X25519-RSA-2048 | server | 2,000 µs | 1,715 µs | 1,495 µs | 1.34 | no | 41.4–47.5 |
| tls13-X25519-RSA-2048 | client | 710 µs | 629 µs | 1,186 µs | 0.60 | no | 41.4–47.5 |
| tls12-ECDHE-ECDSA-AES128-GCM-SHA256 | server | 459 µs | 381 µs | 604 µs | 0.76 | no | 25.9–37.4 |
| tls12-ECDHE-ECDSA-AES128-GCM-SHA256 | client | 690 µs | 671 µs | 928 µs | 0.74 | no | 25.9–37.4 |
| tls12-ECDHE-RSA-AES128-GCM-SHA256 | server | 2,011 µs | 1,797 µs | 1,418 µs | 1.42 | no | 43.5–47.0 |
| tls12-ECDHE-RSA-AES128-GCM-SHA256 | client | 673 µs | 652 µs | 1,049 µs | 0.64 | no | 43.5–47.0 |

An earlier sweep at load 33 to 41 gave the same picture: the two RSA server rows at 1.64 and 1.69, and every other row between 0.50 and 1.00. One run's CPU per handshake differed from another's by up to 2.4 times for the same server at this load (the spread is in `target/perf/tls.tsv`), so the minimum is the figure to read.

What limits ours, from callgrind over the same handshakes in memory (the gate's `tls/*` rows, with the peer's work excluded): an X25519 and P-256 server spends 26% in X25519, 24% in the ECDSA signature, and 23% in SHA-384 for the transcript and HKDF; the client spends 44% verifying the ECDSA signature and 18% in X25519. With X25519MLKEM768 and an ML-DSA-65 certificate, the server spends 46% signing and 19% sealing 9 KB of handshake with AES-256-GCM; the client spends 36% decoding the server's ML-DSA public key, twice (once in the TLS client and once in path validation), and 17% opening the AES-256-GCM records. With an RSA-2048 certificate the server spends 90% in the RSA signature. OpenSSL's figure includes its per-connection costs, which is why it trails on every row but RSA.

## Bulk transfer

Record protection in memory, the `tls-record/*` rows: one record sealed (`send`) or opened and read (`receive`) by a TLS 1.3 connection, against `openssl speed -aead` for the same cipher and size, by time on a CPU.

| Operation | Default | x86-64-v3 | OpenSSL 4.1.1 | Ours / OpenSSL | Load |
|---|---|---|---|---|---|
| AES-256-GCM send, 16 KiB | 78 MB/s | 81 MB/s | 2,829 MB/s | 36.4 | 19.5–26.3 |
| AES-256-GCM receive, 16 KiB | 54 MB/s | 54 MB/s | 2,650 MB/s | 48.8 | 19.6–28.2 |
| ChaCha20-Poly1305 send, 16 KiB | 696 MB/s | 1,255 MB/s | 2,416 MB/s | 3.5 | 46.1–48.9 |
| ChaCha20-Poly1305 receive, 16 KiB | 138 MB/s | 152 MB/s | 2,367 MB/s | 17.2 | 45.5–49.8 |
| AES-128-GCM send, 1 KiB | 83 MB/s | 87 MB/s | 1,526 MB/s | 18.5 | 20.7–28.3 |
| ChaCha20-Poly1305 send, 1 KiB | 453 MB/s | 698 MB/s | 2,119 MB/s | 4.7 | 47.5–48.4 |

Receiving costs more than sending because the scan for a record's content type reads every byte with a constant-time select per byte: 704,000 instructions for a 16 KiB record, more than ChaCha20-Poly1305 itself. Work item 2 removes most of that. Since work item 4 (below), the scan is 73% of a 16 KiB ChaCha20-Poly1305 record received (967,682 instructions), and opening it is 205,000. The ChaCha20-Poly1305 rows were taken later than the AES-GCM rows, at load 46 to 50, where a pinned core shares its other thread with another busy process for more of the time.

End to end, over loopback TCP with a P-256 certificate, in CPU seconds per GiB of the oxi-ssl process (`oxi-ssl-bench tls-get` downloading from `openssl s_server -WWW`, and `tls-send` uploading to `openssl s_client`), minimum of five alternating runs at load 24 to 31: a download costs our client 20.7 s per GiB and an upload costs our server 15.0, both with AES-256-GCM, which both sides list first. `openssl s_client` downloading the same file spends 2.2 s per GiB with either suite, writing it to a pipe included.

## Keys, signatures, and agreement

Time on a CPU per operation, minimum of three runs, against `openssl speed` without `-elapsed`.

| Operation | Default | x86-64-v3 | OpenSSL 4.1.1 | Ours / OpenSSL | Load |
|---|---|---|---|---|---|
| RSA-2048 sign | 956 µs | 851 µs | 597 µs | 1.60 | 12.6–14.2 |
| RSA-2048 verify | 20.5 µs | 19.3 µs | 17.0 µs | 1.20 | 12.6–14.2 |
| RSA-2048 decrypt | 950 µs | 969 µs | 584 µs | 1.63 | 12.6–14.2 |
| ECDSA P-256 sign | 22.4 µs | 21.5 µs | 18.4 µs | 1.22 | 12.9–17.6 |
| ECDSA P-256 verify | 62.1 µs | 63.0 µs | 61.3 µs | 1.01 | 12.9–17.6 |
| ECDH P-256 | 60.8 µs | 55.4 µs | 45.1 µs | 1.35 | 13.0–16.5 |
| X25519 agreement | 34.9 µs | 34.4 µs | 28.8 µs | 1.21 | 11.9–18.1 |
| Ed25519 sign | 16.1 µs | 15.2 µs | 38.0 µs | 0.42 | 15.4–17.4 |
| Ed25519 verify | 38.3 µs | 39.3 µs | 94.3 µs | 0.41 | 15.4–17.4 |
| Ed448 sign | 163 µs | 153 µs | 194 µs | 0.84 | 12.5–19.0 |
| X448 agreement | 183 µs | 175 µs | 228 µs | 0.80 | 11.8–18.4 |
| ffdhe2048 agreement | 351 µs | 321 µs | 272 µs | 1.29 | 10.5–16.4 |
| ML-KEM-768 encapsulate | 26.5 µs | 19.4 µs | 44.7 µs | 0.59 | 26.0–33.0 |
| ML-KEM-768 decapsulate | 43.6 µs | 33.7 µs | 66.3 µs | 0.66 | 26.0–33.0 |
| X25519MLKEM768 encapsulate | 114 µs | 101 µs | 156 µs | 0.73 | 25.9–31.7 |
| ML-DSA-65 sign | 270 µs | 237 µs | 417 µs | 0.65 | 24.6–31.5 |
| ML-DSA-65 verify | 25.1 µs | 19.3 µs | 116 µs | 0.22 | 24.6–31.5 |
| SLH-DSA-SHA2-128f sign | 17.4 ms | 12.0 ms | 7.75 ms | 2.25 | 24.8–30.8 |
| SLH-DSA-SHAKE-128f sign | 68.8 ms | 50.6 ms | 50.0 ms | 1.38 | 23.8–27.0 |

RSA key generation runs from a seeded generator, so a one-second run of those rows makes the same few keys, and a 4096-bit row can be one unlucky key. Over many keys, by CPU time per key at load 13 on core 5: the harness's first 330 seeded 2048-bit keys took 59.7 ms each (63.8 ms on the base) and its first 85 4096-bit keys 677 ms (730 ms); OpenSSL's `genpkey`, less its start-up, took 38.9 and 41.6 ms in two sessions over 200 fresh 2048-bit keys each and 486 and 456 ms over 60 4096-bit ones, and 55.0 and 618 ms with AVX2, BMI2, and ADX masked. That is 1.44 to 1.53 times OpenSSL at 2048 bits and 1.39 to 1.48 at 4096, and 1.09 and 1.10 times its path without those instructions. Miller-Rabin's exponentiations, the private-key operations' kernel, are about 85% of it; trial division is 8%.

## Command lines

Wall time, minimum of seven alternating runs, at load 26 to 30. A command's slowest run reached several times its fastest at this load, so only the minimum is read here.

| Command | Default | x86-64-v3 | OpenSSL 4.1.1 | Ours / OpenSSL | Noticeable |
|---|---|---|---|---|---|
| `rand -hex 32` | 7.2 ms | 6.7 ms | 15.0 ms | 0.48 | no |
| `dgst -sha256`, 64 bytes | 6.8 ms | 11.0 ms | 26.0 ms | 0.26 | no |
| `dgst -sha256`, 64 MiB | 0.72 s | 0.48 s | 0.11 s | 6.40 | yes |
| `dgst -sha3-256`, 64 MiB | 0.29 s | 0.28 s | 0.34 s | 0.83 | no |
| `enc -aes-256-cbc -pbkdf2`, 64 MiB | 2.94 s | 2.61 s | 0.11 s | 27.0 | yes |
| `enc -chacha20 -pbkdf2`, 64 MiB | 0.11 s | 0.10 s | 0.07 s | 1.65 | no, 0.04 s longer |
| `genpkey` Ed25519, P-256, ML-DSA-65, ML-KEM-768, SLH-DSA-SHA2-128f | 3.1 to 4.0 ms | 2.8 to 3.4 ms | 7.1 to 8.2 ms | 0.41 to 0.49 | no |
| `genpkey` RSA-2048 | 153 ms | 124 ms | 93 ms | 1.65 | no, 0.06 s longer |
| `pkey -pubout` ML-DSA-65 | 10.3 ms | 4.1 ms | 18.8 ms | 0.55 | no |
| `pkeyutl -sign` Ed25519, ML-DSA-65, P-256 | 7.6 to 10.8 ms | 9.1 to 11.0 ms | 16.1 to 20.9 ms | 0.48 to 0.52 | no |
| `pkeyutl -sign` SLH-DSA-SHA2-128s | 0.58 s | 0.38 s | 0.26 s | 2.26 | yes |
| `dgst -sha256 -sign` RSA-2048 | 6.1 ms | 6.1 ms | 15.9 ms | 0.38 | no |

`oxi-ssl dgst -sha256 -sign` with a P-256 key fails ("Error setting context") where OpenSSL signs, so that row uses `pkeyutl -sign -rawin -digest sha256`. That is a CLI bug, not a speed gap.

### DH parameter generation

`dhparam -quiet -G 2048`: wall time per run, nine rounds for each generator, oxi-ssl and both oracles in a fresh random order each round, at load 18 to 26. A safe-prime search ends at a random candidate, so one command's runs spread by a factor of up to 200, and a median of nine moved by a factor of two or more between two sessions of the same binary; the pooled rows over 27 runs are the steadier figures. Before is `pqc-slice` at 6a3dff6a. The before and after sessions each timed the oracles beside them, and the oracle columns give the first session's figure, then the second's.

| Generator | Before | After | OpenSSL 4.1.1 | OpenSSL 3.5.10 | After / 4.1.1 | Noticeable |
|---|---|---|---|---|---|---|
| `-2` | 38.6 s (0.9–137) | 7.7 s (0.8–27) | 13.3 s, then 23.2 s | 15.2 s, then 15.9 s | 0.33 | no |
| `-3` | 14.0 s (1.8–63) | 7.0 s (1.3–34) | 17.2 s, then 12.8 s | 24.8 s, then 23.2 s | 0.55 | no |
| `-5` | 17.4 s (4.9–135) | 6.5 s (1.3–60) | 27.2 s, then 19.1 s | 10.4 s, then 46.2 s | 0.34 | no |
| All 27, median | 19.9 s | 7.0 s | 14.3 s, then 14.7 s | 16.6 s, then 33.1 s | 0.48 | no |
| All 27, mean CPU | 35.1 s | 10.5 s | 21.5 s, then 23.5 s | 20.0 s, then 31.9 s | 0.45 | no |

Before, the mean was 1.63 times 4.1.1's, over the line. What limited it, from callgrind over one 2048-bit search from a fixed seed, which finds the same prime both ways: Fermat tests to base 2 were 94% of its 118.6 billion instructions, and 38 of those points went to multiplying by the base 2; the sieve, to 2^15, was 3% and left 2,310 candidates to test; the last 64 Miller-Rabin rounds on `q` were 2%. Now the tests square and double (`Modulus::pow2_vartime`), and the sieve strikes out a window at a time, which lets it run to 2^22 and leave 1,052 candidates: 34.9 billion instructions, 3.4 times fewer, of which Montgomery squaring is 93%, the last Miller-Rabin rounds 7%, and the sieve 1.6%. What is left is the bignum limit below: a 32-word square takes 14,150 instructions.

## What limits each gap

Each label in the table's Limit column names what was measured. Instruction counts are callgrind's, per byte or per call; the OpenSSL figures with features masked come from `OPENSSL_ia32cap` (documented in `OPENSSL_ia32cap(3)`), at load 20 to 31, user CPU time, best of three.

| Limit | What was measured | Reachable without `unsafe` |
|---|---|---|
| SHA-NI | SHA-256 compression is 96% of a SHA-256 digest at 54.8 instructions per byte, and 92% of SLH-DSA-SHA2-128f signing. OpenSSL hashes 16 KiB with SHA-256 at 1,874 MB/s, at 566 MB/s with the SHA extensions masked, and at 527 MB/s with only SSE2. | The SHA extensions are not. OpenSSL's path without them still runs three times our 186 MB/s, so a message schedule that LLVM vectorizes has room to gain; the x86-64-v3 build already gains 1.2 times on a 16 KiB digest and 1.5 times on `dgst -sha256` of 64 MiB, from `rorx` and `andn`. |
| SHA-512 | `rounds512` is 97% of a SHA-512 digest, at 36 instructions per byte. OpenSSL runs 693 MB/s, 508 with AVX2, BMI2, and ADX masked, and 474 with only SSE2. | Partly, through the same schedule vectorization. |
| AES-NI | The bitsliced AES computes four blocks per pass: 70 of AES-128-GCM's 119 instructions per byte, and 298 per byte in CBC encryption, which chains one block at a time. GHASH, from integer multiplications, is the other 42. OpenSSL's AES-128-GCM runs 3,048 MB/s, 577 with AES-NI and VAES masked, 280 with PCLMULQDQ masked too, and 264 with only SSE2; its CBC encryption runs 1,400 MB/s, and 376 without AES-NI. | AES-NI and PCLMULQDQ are not. The 280 MB/s path uses byte shuffles (SSSE3 `pshufb`), which safe Rust cannot ask for either. Wider bitslicing (8 or 16 blocks a pass, which LLVM can vectorize) and an aggregated GHASH are reachable. |
| ChaCha20 | Since work item 4, ChaCha20 is three quarters of sealing a 16 KiB record, at 8.8 instructions per byte in the default build, where four blocks share each SSE2 register and every rotation costs a copy, two shifts, and an OR, and 61% at 3.8 in the x86-64-v3 build, where eight blocks share each AVX2 register and `vpshufb` rotates by 16 and 8. Poly1305 is nearly all the rest, at 2.7 instructions per byte. OpenSSL's ChaCha20-Poly1305 runs 2,339 MB/s, 1,149 with AVX2 masked, and 487 with SSSE3, SSE4.1, and AVX masked too, the SSE2 our default build has (load 36 to 38); our default build seals at 684 MB/s. | The default build's gap is OpenSSL picking AVX2 code at run time, which in Rust takes `unsafe`; the safe way around is the x86-64-v3 build (1.5 to 1.8 times OpenSSL on a 16 KiB record and 1.3 to 1.5 on ChaCha20 alone, at load 15 to 50). |
| bignum | The Montgomery square and product are 81% of an RSA-2048 signature (11.8 million instructions) and 88% of an RSA-4096 one (81.0 million); the half-width blinding inverse is 7.7% and 3.6%, the 32- or 64-word blinding power and fault check 6% and 3%, the window table's reads 3% and 4%. A 16-word Montgomery square takes 3,521 instructions, as many as OpenSSL's own code takes for a 1024-bit one with AVX2, BMI2, and ADX masked (3,540, callgrind over `openssl speed rsa2048`), but runs them 1.29 times more slowly: LLVM moves products ahead of the additions that take them and spills 166 of a square's 392 to the stack, copies each out of `rdx:rax`, and carries into each column's third word through `setb` and `movzx`. From 48 words up, product scanning in loops is 98% of an RSA-3072 or 4096 verification and of ffdhe3072 to 8192 agreement. With AVX2, BMI2, and ADX masked, OpenSSL is 1.24 to 1.58 times slower on these rows than with them, and ours is within 0.87 to 1.25 of it (minimum of nine runs). | Partly. On every row still over the line, ours is within 1.06 to 1.25 of OpenSSL's path without ADX and BMI2, which those instructions make 1.24 to 1.58 times faster; LLVM gives safe code `mulx` only in the x86-64-v3 build (up to 1.23 times faster on these rows) and never `adcx` or `adox`. The 1.06 to 1.25 is the kernel's schedule: seven formulations of the 16-word kernel (carry chains, accumulators, fences, columns out of line, two squares interleaved) took no time off it. |
| P-256 | Since the curve work below, Jacobian doubling is 62% of an ECDH agreement (776,000 instructions, about 1,870 a doubling) and Jacobian additions 25%; the comb's mixed additions are 40% of signing (287,000), the nonce's divsteps 21%, and the field inverse 13%. A field product takes about 180 instructions, held to `mul`'s fixed registers, and LLVM spills around them. OpenSSL agrees 19,489 times a second, 18,791 with only SSE2 and 17,658 with BMI2 and ADX masked (interleaved, load 16 to 27). | Mostly: masking costs OpenSSL 4 to 10% here, and ours runs 1.01 to 1.35 times its time at load 13 to 18. |
| X25519 | The Montgomery ladder is 93% of an agreement (511,000 instructions) and the inversion the rest. A field product takes 192 instructions and a square 122: LLVM schedules all 25 limb products first and keeps half of them on the stack, and the five other forms measured were slower or no faster. OpenSSL agrees 29,422 times a second, 22,326 with only SSE2 and 23,567 with BMI2 and ADX masked. | Partly: `mulx` and `adcx`, worth 1.25 to 1.3 times to OpenSSL, need `unsafe`. Ours runs 1.21 times OpenSSL's time at load 12 to 18 and 1.53 at load 14 to 20; the ratio rises with load. |
| curve448 | Field products and squares, about 90% of Ed448 and X448, take about 400 instructions each by Karatsuba since the curve work (870 before): 2.27 million instructions an Ed448 signature, 2.11 million an X448 agreement. OpenSSL's Ed448 and X448 run as fast with only SSE2 as with every feature, so its code there is portable. | Yes, and closed: ours runs 0.80 to 0.97 times OpenSSL's time. |
| RIPEMD-160 | The compression is 99.9% of a digest, at 77.6 instructions per byte. | Yes: neither side has an instruction for it. |
| Keccak | SHA-3, SHAKE, and Keccak take 1.1 to 1.5 times OpenSSL's time at 16 KiB, and 0.9 to 1.15 in the x86-64-v3 build. OpenSSL's SHA3-256 runs as fast with only SSE2 (310 MB/s against 295), so its Keccak is portable too. | Yes; the gap is small and below the line except HMAC-SHA3-256 (1.57), whose key setup costs at 16 KiB. |
| scan | Receiving a 16 KiB TLS 1.3 record scans it for the content type with one constant-time select per byte: 704,000 instructions, 43 a byte, more than ChaCha20-Poly1305's own 37. | Yes: work item 2 takes 45% off a ChaCha20-Poly1305 record. |

## Gaps that need `unsafe`, and the safe way around each

- **AES without AES-NI.** AES-GCM stays 18 to 37 times slower than OpenSSL from 1 KiB to 16 KiB, CBC encryption 37 to 41 times, and CBC decryption and CTR, which OpenSSL runs through VAES, 61 to 85 times. Safe ways around: ChaCha20-Poly1305 for TLS (work item 3), and `enc -chacha20` in scripts. Preferring ChaCha20-Poly1305 changes the suite a connection negotiates, which is visible on the wire and in `s_client`'s output, so it is a parity decision, recorded in work item 3.
- **SHA-256 and SHA-1 without SHA-NI.** `dgst -sha256` of 64 MiB takes 0.72 s where OpenSSL takes 0.11 s, and SLH-DSA's SHA2 sets sign 1.7 to 2.4 times slower. Safe ways around: the x86-64-v3 build (0.48 s), SHA-512/256 or SHA3-256 where the caller chooses the digest (`dgst -sha3-256` already beats OpenSSL), and the SHAKE sets of SLH-DSA.
- **GHASH without PCLMULQDQ, and AES rounds without `pshufb`.** Reachable only as far as wider bitslicing and an aggregated GHASH take them (work item 5).

## Ranked work

Every gap users would notice that safe code can close, ranked by what users feel: handshakes, then bulk transfer, then the rest. "Speed only" means outputs stay byte for byte the same.

| Rank | Change | Expected gain, and how it was estimated | Crate | Outputs |
|---|---|---|---|---|
| 1 | RSA and finite-field DH. Done on `pqc-slice-perf-rsa` and `pqc-slice-perf-bignum` (see below): product scanning, unrolled at 16, 24, and 32 words and in loops from 48 words up; the window table read as fixed-size arrays; the binary GCD's approximations in one pass; DH's exponent read over the length it was drawn below; the blinding inverse found modulo p and q; and a sieve without a division per small prime. What is left: the 32-word blinding power and fault check (6% of RSA-2048 signing), which stay at n's width because the blinding hides the input before its reduction modulo p and q and the check covers the joined result; and the kernel's instruction schedule, which no formulation tried improved (the bignum row). | Measured: RSA-2048 signing 15.44M to 11.79M instructions (−23.6%) over both branches. On this branch, by the median of nine paired runs, RSA-3072 and 4096 public operations 1.20 to 1.31 times faster and ffdhe2048 to 8192 agreement 1.10 to 1.66 times; RSA private operations 2.0 to 4.3% fewer instructions. | oxi-ssl-bignum, oxi-ssl-pkey | speed only |
| 2 | TLS 1.3 records: find the inner content type eight bytes at a time, still in constant time. The byte-at-a-time scan with a `subtle` select per byte was half of receiving a ChaCha20-Poly1305 record. | Prototype: receiving a 16 KiB record takes 45% fewer instructions with ChaCha20-Poly1305 and 20% fewer with AES-GCM; a 64 MiB download over TCP takes 1.33 times less CPU. | oxi-ssl-tls | speed only |
| 3 | Prefer ChaCha20-Poly1305 in TLS 1.3, first in a client's offer and first in a server's choice. Without AES-NI it protects records three times as fast as AES-GCM here. | Prototype, with rank 2: a 64 MiB download from `openssl s_server` takes 3.9 times less CPU (20.7 to 5.4 s per GiB) and an upload to `openssl s_client` 3.5 times less (15.0 to 4.3). | oxi-ssl-tls | changes the negotiated suite: a server picks ChaCha20-Poly1305 where OpenSSL 4.1.1 would pick AES-256-GCM, and `s_client` prints another cipher. Interoperability is unchanged, since every TLS 1.3 peer has both. The decision is the owner's; the prototype makes it the default. |
| 4 | Done on `pqc-slice-perf-chacha` (results below): ChaCha20 vectorized across four blocks, or eight where the build has AVX2; Poly1305 in radix 2^64; ChaCha20-Poly1305 in one pass. | Measured: sealing a 16 KiB record takes 2.5 to 2.8 times less CPU in the default build and 4.0 to 5.0 times less in the x86-64-v3 build. | oxi-ssl-symm | speed only |
| 5 | AES-GCM: bitslice eight blocks a pass in 128-bit lanes (sixteen with AVX2), which LLVM vectorizes, and aggregate GHASH's reductions over four blocks. | OpenSSL without AES-NI and PCLMULQDQ runs AES-128-GCM at 280 MB/s, about three times ours; the AES half (60% of the instructions) could halve. Estimate: 1.5 to 2 times. | oxi-ssl-symm | speed only |
| 6 | AES-CBC encryption and other one-block chains (CFB, OFB, CMAC): a one-block path that does not pay for four lanes. `enc -aes-256-cbc` of 64 MiB takes 2.9 s where OpenSSL takes 0.11 s. | 298 instructions per byte today, 75 in the four-lane modes; a one-block bitsliced round is about a quarter of a four-block one. Estimate: up to 3 times. AES-NI's share stays. | oxi-ssl-symm | speed only |
| 7 | SHA-256: a message schedule LLVM vectorizes. Felt in `dgst -sha256` of large files and SLH-DSA's SHA2 sets. | OpenSSL with SHA-NI masked runs 566 MB/s, three times our 186; the x86-64-v3 build already gains 1.2 times. Estimate: 1.5 to 2 times. SHA-NI's share stays. | oxi-ssl-hash | speed only |
| 8 | P-256: done on `pqc-slice-perf-ec` (see below): field residues kept below 2^256 with carries folded back in, Jacobian coordinates for ECDH, verification, and the comb (on `min(k, n - k)`), and the nonce inverted by divsteps. What is left is the field product's cost in safe code (the P-256 limit row). | Measured: ECDH 1.17M to 776k instructions, signing 494k to 288k, verification 1.30M to 822k; 1.5 to 2.1 times less CPU in process. | oxi-ssl-pkey | speed only |
| 9 | Curve448: done on `pqc-slice-perf-ec`: products and squares by Karatsuba over the golden-ratio split. | Measured: every X448 and Ed448 operation takes half the instructions and 2.1 to 2.5 times less CPU; they now run at 0.80 to 0.97 times OpenSSL's time. | oxi-ssl-pkey | speed only |
| 10 | SHA-512 and SHA-384 (2.1 to 2.2 times, and 1.7 to 1.9 in the x86-64-v3 build), RIPEMD-160 (2.2), and MD5-SHA1 (3.4, its SHA-1 half from SHA-NI): message schedules LLVM vectorizes, and the compression functions' instruction counts. | OpenSSL's SHA-512 with only SSE2 runs 474 MB/s against our 286. Estimate: up to 1.6 times. | oxi-ssl-hash | speed only |
| 11 | X25519 agreement: tried on `pqc-slice-perf-ec`, not closed. Five forms of the ladder's field code were measured (below) and none beat the radix-2^51 product; the ratio, 1.21 to 1.53, moves with load (the X25519 limit row). | Measured: 535k to 511k instructions, from code layout alone. | oxi-ssl-pkey | speed only |

Two cheap wins that close no noticeable gap today: a TLS client decodes the server's public key twice, once itself and once in path validation, which for an ML-DSA-65 certificate is 18% of the client's handshake instructions (ExpandA runs twice); and HKDF-Expand-Label keys a fresh HMAC for every label, so SHA-384 key setup is 11% of a classical server's handshake.


## Prototypes

Ranks 1, 8, and 9 have landed, and rank 11 was tried with them. Ranks 2 and 3 are prototyped on branches beside this one, not merged, with the harness commands they were measured with.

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
- Against OpenSSL: the table's P-256 (after the barrier), X25519, Ed448, and X448 rows are the minimum of nine runs at load 12 to 19. A run's figure moved by 50 to 86% at that load, and three runs at load 14 to 20 in the same hour read 1.82 for ECDH, 1.77 for signing, 1.18 for verification, and 1.53 for X25519, so three runs do not reach these rows' minimum; the in-process speedups above are the steadier figure.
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
- Against OpenSSL at load 15 to 17 (`perf.py compare`, three runs): a 16 KiB seal 995 MB/s in the default build and 1,733 in the x86-64-v3 build against 2,633 (2.65 and 1.52 times), ChaCha20 alone 1,376 and 2,976 against 3,920 (2.85 and 1.32), and the AES-128-GCM control at 36 times, as before. The table's rows are from the run at load 46 to 50, where every ratio is larger.
- Over TCP, 64 MiB with `TLS_CHACHA20_POLY1305_SHA256` forced on OpenSSL's side (the measured base still preferred AES-256-GCM; pqc-slice prefers ChaCha20-Poly1305 since 265fca8), CPU seconds per GiB, minimum of five alternating runs at load 50 to 54: upload, our server to `openssl s_client`, 4.51 to 1.84, and 4.64 to 1.26 in the x86-64-v3 build, against `openssl s_server`'s 1.48; download, our client from `openssl s_server -WWW`, 11.2 to 8.8 (8.3), against `s_client`'s 2.2, where the content-type scan of work item 2 is most of what is left.
- Dropped as not reaching the gap: the one-block AES path of work item 6. In CBC encryption the bitsliced rounds are 85% of the instructions (SubBytes 44%, ShiftRows 24%), and a circuit costs the same whether its words carry one block or four, so one block a pass would save only the 11% spent packing and unpacking.

## How the numbers were taken

- **Machine.** AMD Ryzen 7 6800H (Zen 3+, 8 cores and 16 threads, with AVX2, BMI2, ADX, AES-NI, VAES, PCLMULQDQ, VPCLMULQDQ, and SHA-NI, and no AVX-512), Linux 7.0, glibc 2.43. Other agents' builds ran throughout, at load averages of 20 to 40 on the 16 threads; every row carries the load seen while it ran.
- **oxi-ssl.** Rust 1.100.1, release profile, in two builds: the default x86-64 target (SSE2) and `-C target-cpu=x86-64-v3` (AVX2, BMI2, FMA). No `unsafe` anywhere, so no intrinsics: what a build gains is what LLVM does with portable code.
- **OpenSSL.** 4.1.1 from Homebrew (`gcc -O3`), which picks its own assembly at run time from the CPU's features.
- **Primitives** (`python3 -I scripts/perf.py compare`). Each operation in `crates/oxi-ssl-bench` runs for one second in the default build, then one second in the x86-64-v3 build, then `openssl speed -mr -seconds 1` for the same work (with `-evp`, `-aead`, `-hmac`, or `-cmac` where it applies), all pinned to core 13; the three alternate per operation, three times over, and each column keeps its minimum. The table gives time on a CPU for both sides: the harness reads the thread's time from the scheduler (`/proc/thread-self/schedstat`) and `openssl speed` without `-elapsed` divides by its user CPU time. At this load a pinned process waits for its core about half the time, which wall-clock figures count: X25519 agreement measured 141.8 µs by the wall clock and 70.9 µs on the CPU in the same run. The same sweep times both sides by the wall clock too (`target/perf/compare-wall.tsv`, with `openssl speed -elapsed`). MACs and KDFs that `openssl speed` lacks are timed through `openssl mac` and `openssl kdf` on large inputs, less the same command on a tiny one.
- **Handshakes** (`scripts/perf.py tls`). One server pinned to core 13 and one client pinned to core 11, over loopback TCP, each process's CPU time divided by the handshakes completed in 3 seconds. Server role: `openssl s_time -new` drives `oxi-ssl-bench tls-server` and `openssl s_server -quiet` in turn. Client role: `oxi-ssl-bench tls-client` and `openssl s_time -new -CAfile -verify 1` connect in turn to `openssl s_server`. Both sides send two session tickets, validate the self-signed certificate, and pay the same kernel cost for TCP. Minimum of three runs.
- **Command lines** (`scripts/perf.py cli`). Wall time of each command line from `oxi-ssl` (both builds) and `openssl`, pinned to core 13, alternating, minimum of seven runs. Startup is part of a command line's cost, so these are wall times.
- **Instruction counts** (`scripts/perf.py gate`). Callgrind counts the instructions of each operation's calls and nothing else (`--toggle-collect` on the harness's `bench_measured`, with the peer's half of a handshake excluded through `bench_excluded`), with a seeded generator, so a count repeats: after the harness's own timing code changed, 188 of 227 counts came back identical and the other 39 moved by at most 0.003%, which we take to be memory layout reaching glibc's copies (inferred).

To rerun everything: `python3 -I scripts/perf.py compare && python3 -I scripts/perf.py tls && python3 -I scripts/perf.py cli && python3 -I scripts/perf.py table`. Results land in `target/perf/`.


## Every operation

Generated by `python3 -I scripts/perf.py table` from the runs above: time on a CPU, minimum of three runs, except command lines (wall time, minimum of seven). "part" marks a row users feel only through the handshake or command it is part of. Limit is set where OpenSSL is more than 1.1 times as fast; "What limits each gap" says what each label measured. A "-" under OpenSSL means `openssl speed` has no such figure. Spreads and the wall-clock figures are in `target/perf/*.tsv` after a run.

| Operation | Default | x86-64-v3 | OpenSSL 4.1.1 | Ours / OpenSSL | Noticeable | Limit | Load |
|---|---|---|---|---|---|---|---|
| digest/SHA1/64 | 109 MB/s | 123 MB/s | 318 MB/s | 2.92 | part | SHA-NI | 26.1–34.5 |
| digest/SHA1/16384 | 240 MB/s | 260 MB/s | 2,008 MB/s | 8.35 | yes | SHA-NI | 25.5–34.5 |
| digest/SHA2-224/64 | 88 MB/s | 96 MB/s | 297 MB/s | 3.40 | part | SHA-NI | 25.1–34.9 |
| digest/SHA2-224/16384 | 200 MB/s | 223 MB/s | 1,857 MB/s | 9.26 | yes | SHA-NI | 24.9–35.5 |
| digest/SHA2-256/64 | 97 MB/s | 105 MB/s | 307 MB/s | 3.16 | part | SHA-NI | 24.6–36.0 |
| digest/SHA2-256/16384 | 186 MB/s | 220 MB/s | 1,858 MB/s | 9.97 | yes | SHA-NI | 24.6–36.0 |
| digest/SHA2-384/64 | 138 MB/s | 156 MB/s | 160 MB/s | 1.16 | part | SHA-512 | 25.2–35.6 |
| digest/SHA2-384/16384 | 294 MB/s | 356 MB/s | 609 MB/s | 2.07 | yes | SHA-512 | 25.4–35.2 |
| digest/SHA2-512/64 | 135 MB/s | 161 MB/s | 164 MB/s | 1.22 | part | SHA-512 | 25.4–34.5 |
| digest/SHA2-512/16384 | 286 MB/s | 357 MB/s | 636 MB/s | 2.22 | yes | SHA-512 | 25.0–34.0 |
| digest/SHA2-512-224/64 | 134 MB/s | 146 MB/s | 166 MB/s | 1.23 | part | SHA-512 | 24.6–33.6 |
| digest/SHA2-512-224/16384 | 293 MB/s | 362 MB/s | 640 MB/s | 2.19 | yes | SHA-512 | 24.2–33.3 |
| digest/SHA2-512-256/64 | 127 MB/s | 138 MB/s | 168 MB/s | 1.32 | part | SHA-512 | 24.2–33.3 |
| digest/SHA2-512-256/16384 | 292 MB/s | 340 MB/s | 646 MB/s | 2.21 | yes | SHA-512 | 23.7–34.0 |
| digest/SHA3-224/64 | 103 MB/s | 126 MB/s | 108 MB/s | 1.05 | part |  | 23.7–34.1 |
| digest/SHA3-224/16384 | 286 MB/s | 330 MB/s | 374 MB/s | 1.31 | no | Keccak | 23.2–33.9 |
| digest/SHA3-256/64 | 119 MB/s | 127 MB/s | 103 MB/s | 0.86 | part |  | 23.3–33.8 |
| digest/SHA3-256/16384 | 252 MB/s | 293 MB/s | 334 MB/s | 1.33 | no | Keccak | 23.4–33.8 |
| digest/SHA3-384/64 | 112 MB/s | 119 MB/s | 101 MB/s | 0.90 | part |  | 23.9–34.8 |
| digest/SHA3-384/16384 | 193 MB/s | 229 MB/s | 260 MB/s | 1.34 | no | Keccak | 23.8–34.8 |
| digest/SHA3-512/64 | 112 MB/s | 127 MB/s | 108 MB/s | 0.96 | part |  | 23.6–34.8 |
| digest/SHA3-512/16384 | 130 MB/s | 194 MB/s | 167 MB/s | 1.28 | no | Keccak | 23.8–33.9 |
| digest/SHAKE-128/64 | 105 MB/s | 127 MB/s | 126 MB/s | 1.20 | part | Keccak | 24.2–33.1 |
| digest/SHAKE-128/16384 | 336 MB/s | 366 MB/s | 388 MB/s | 1.16 | no | Keccak | 24.2–32.4 |
| digest/SHAKE-256/64 | 114 MB/s | 128 MB/s | 130 MB/s | 1.14 | part | Keccak | 23.9–31.7 |
| digest/SHAKE-256/16384 | 265 MB/s | 301 MB/s | 331 MB/s | 1.25 | no | Keccak | 23.5–31.6 |
| digest/MD5/64 | 210 MB/s | 212 MB/s | 216 MB/s | 1.03 | part |  | 22.9–31.6 |
| digest/MD5/16384 | 625 MB/s | 636 MB/s | 824 MB/s | 1.32 | no |  | 22.1–31.2 |
| digest/MD5-SHA1/64 | 78 MB/s | 106 MB/s | 165 MB/s | 2.11 | part | SHA-NI | 21.5–30.9 |
| digest/MD5-SHA1/16384 | 176 MB/s | 193 MB/s | 601 MB/s | 3.42 | yes | SHA-NI | 21.5–30.8 |
| digest/RIPEMD-160/64 | 69 MB/s | 69 MB/s | 113 MB/s | 1.63 | part | RIPEMD-160 | 23.1–31.1 |
| digest/RIPEMD-160/16384 | 143 MB/s | 149 MB/s | 311 MB/s | 2.18 | yes | RIPEMD-160 | 25.3–31.6 |
| digest/SHA2-256-192/64 | 84 MB/s | 103 MB/s | 312 MB/s | 3.71 | part | SHA-NI | 26.0–31.9 |
| digest/SHA2-256-192/16384 | 204 MB/s | 254 MB/s | 1,866 MB/s | 9.14 | yes | SHA-NI | 26.0–31.9 |
| digest/BLAKE2B-512/64 | 151 MB/s | 155 MB/s | 155 MB/s | 1.02 | part |  | 25.6–32.0 |
| digest/BLAKE2B-512/16384 | 590 MB/s | 590 MB/s | 692 MB/s | 1.17 | no |  | 24.9–32.5 |
| digest/BLAKE2S-256/64 | 167 MB/s | 162 MB/s | 174 MB/s | 1.04 | part |  | 25.7–31.6 |
| digest/BLAKE2S-256/16384 | 370 MB/s | 380 MB/s | 432 MB/s | 1.17 | no |  | 25.1–31.1 |
| digest/KECCAK-224/64 | 102 MB/s | 118 MB/s | 97 MB/s | 0.95 | part |  | 24.6–31.2 |
| digest/KECCAK-224/16384 | 287 MB/s | 329 MB/s | 357 MB/s | 1.24 | no | Keccak | 25.2–31.1 |
| digest/KECCAK-256/64 | 121 MB/s | 150 MB/s | 142 MB/s | 1.17 | part | Keccak | 25.2–31.1 |
| digest/KECCAK-256/16384 | 340 MB/s | 398 MB/s | 401 MB/s | 1.18 | no | Keccak | 24.3–30.8 |
| digest/KECCAK-384/64 | 146 MB/s | 175 MB/s | 146 MB/s | 1.01 | part |  | 23.4–30.7 |
| digest/KECCAK-384/16384 | 263 MB/s | 249 MB/s | 281 MB/s | 1.07 | no |  | 22.8–31.6 |
| digest/KECCAK-512/64 | 132 MB/s | 131 MB/s | 113 MB/s | 0.85 | part |  | 21.8–31.6 |
| digest/KECCAK-512/16384 | 168 MB/s | 216 MB/s | 249 MB/s | 1.48 | no | Keccak | 21.6–31.2 |
| mac/HMAC-SHA1/64 | 63 MB/s | 69 MB/s | 226 MB/s | 3.58 | part | SHA-NI | 21.6–30.5 |
| mac/HMAC-SHA1/16384 | 229 MB/s | 260 MB/s | 1,962 MB/s | 8.56 | yes | SHA-NI | 21.9–29.8 |
| mac/HMAC-SHA2-256/64 | 55 MB/s | 58 MB/s | 211 MB/s | 3.84 | part | SHA-NI | 21.9–29.0 |
| mac/HMAC-SHA2-256/16384 | 206 MB/s | 245 MB/s | 1,849 MB/s | 9.00 | yes | SHA-NI | 22.0–28.2 |
| mac/HMAC-SHA2-384/64 | 66 MB/s | 71 MB/s | 95 MB/s | 1.44 | part | SHA-512 | 21.7–28.9 |
| mac/HMAC-SHA2-384/16384 | 422 MB/s | 518 MB/s | 631 MB/s | 1.49 | no | SHA-512 | 21.4–28.8 |
| mac/HMAC-SHA2-512/64 | 58 MB/s | 84 MB/s | 121 MB/s | 2.09 | part | SHA-512 | 20.8–28.8 |
| mac/HMAC-SHA2-512/16384 | 294 MB/s | 367 MB/s | 618 MB/s | 2.10 | yes | SHA-512 | 20.8–28.8 |
| mac/HMAC-SHA3-256/64 | 54 MB/s | 58 MB/s | 68 MB/s | 1.26 | part | Keccak | 20.5–28.9 |
| mac/HMAC-SHA3-256/16384 | 256 MB/s | 358 MB/s | 402 MB/s | 1.57 | yes | Keccak | 20.1–28.3 |
| mac/KMAC128/64 | 91 MB/s | 126 MB/s | - | - | - | Keccak | 19.5–27.9 |
| mac/KMAC128/16384 | 337 MB/s | 388 MB/s | 334 MB/s | 0.99 | no |  | 19.5–27.9 |
| mac/KMAC256/64 | 95 MB/s | 107 MB/s | - | - | - | Keccak | 19.5–27.3 |
| mac/KMAC256/16384 | 320 MB/s | 308 MB/s | 194 MB/s | 0.61 | no |  | 19.6–27.3 |
| mac/BLAKE2BMAC/64 | 87 MB/s | 94 MB/s | - | - | - |  | 19.6–27.0 |
| mac/BLAKE2BMAC/16384 | 630 MB/s | 671 MB/s | 384 MB/s | 0.61 | no |  | 19.6–27.0 |
| mac/BLAKE2SMAC/64 | 106 MB/s | 113 MB/s | - | - | - |  | 19.6–27.0 |
| mac/BLAKE2SMAC/16384 | 352 MB/s | 386 MB/s | 325 MB/s | 0.92 | no |  | 19.6–26.8 |
| mac/SIPHASH/64 | 435 MB/s | 422 MB/s | - | - | - |  | 19.6–26.8 |
| mac/SIPHASH/16384 | 2,141 MB/s | 1,983 MB/s | 822 MB/s | 0.38 | no |  | 19.7–26.1 |
| mac/CMAC-AES-128/64 | 32 MB/s | 34 MB/s | 304 MB/s | 9.62 | part | AES-NI | 20.6–25.6 |
| mac/CMAC-AES-128/16384 | 37 MB/s | 38 MB/s | 1,376 MB/s | 36.95 | yes | AES-NI | 21.2–25.1 |
| mac/POLY1305/64 | 448 MB/s | 451 MB/s | - | - | - | ChaCha20 | 47.3–50.5 |
| mac/POLY1305/16384 | 3,538 MB/s | 3,504 MB/s | 1,119 MB/s | 0.32 | no |  | 48.0–50.5 |
| kdf/HKDF-SHA2-256 | 3.7 µs | 3.2 µs | - | - | - | SHA-NI | 21.9–25.0 |
| kdf/PBKDF2-SHA2-256/10000 | 6.87 ms | 6.79 ms | 2.90 ms | 2.37 | yes | SHA-NI | 21.9–25.2 |
| kdf/SCRYPT/N16384-r8-p1 | 45.08 ms | 40.99 ms | 94.91 ms | 0.47 | no |  | 21.8–25.2 |
| kdf/ARGON2ID/m65536-t3-p4 | 268.49 ms | 247.32 ms | 223.83 ms | 1.20 | no |  | 21.5–24.8 |
| kdf/ARGON2ID/m4096-t3-p4 | 12.84 ms | 12.26 ms | - | - | - |  | 21.5–24.8 |
| kdf/SSKDF-SHA2-256 | 504 ns | 453 ns | - | - | - | SHA-NI | 21.5–25.2 |
| kdf/X963KDF-SHA2-256 | 515 ns | 474 ns | - | - | - | SHA-NI | 21.3–25.2 |
| kdf/X942KDF-ASN1-SHA2-256 | 1.1 µs | 861 ns | - | - | - | SHA-NI | 21.3–25.6 |
| kdf/TLS1-PRF-SHA2-256 | 5.4 µs | 5.0 µs | - | - | - | SHA-NI | 20.7–25.6 |
| kdf/KBKDF-HMAC-SHA2-256 | 1.7 µs | 1.6 µs | - | - | - | SHA-NI | 20.7–26.4 |
| kdf/SSHKDF-SHA2-256 | 852 ns | 791 ns | - | - | - | SHA-NI | 20.3–26.4 |
| aead/AES-128-GCM/seal/64 | 42 MB/s | 46 MB/s | 178 MB/s | 4.22 | part | AES-NI | 20.8–26.5 |
| aead/AES-128-GCM/open/64 | 36 MB/s | 41 MB/s | 131 MB/s | 3.60 | part | AES-NI | 20.8–27.3 |
| aead/AES-128-GCM/seal/1024 | 84 MB/s | 90 MB/s | 1,526 MB/s | 18.10 | yes | AES-NI | 20.7–28.3 |
| aead/AES-128-GCM/open/1024 | 79 MB/s | 91 MB/s | 1,372 MB/s | 17.38 | yes | AES-NI | 20.5–28.1 |
| aead/AES-128-GCM/seal/16384 | 95 MB/s | 98 MB/s | 3,371 MB/s | 35.34 | yes | AES-NI | 20.2–27.6 |
| aead/AES-128-GCM/open/16384 | 92 MB/s | 99 MB/s | 3,256 MB/s | 35.29 | yes | AES-NI | 20.2–27.5 |
| aead/AES-256-GCM/seal/64 | 36 MB/s | 38 MB/s | 179 MB/s | 4.94 | part | AES-NI | 20.2–26.9 |
| aead/AES-256-GCM/open/64 | 36 MB/s | 37 MB/s | 136 MB/s | 3.78 | part | AES-NI | 20.4–27.0 |
| aead/AES-256-GCM/seal/1024 | 68 MB/s | 79 MB/s | 1,522 MB/s | 22.31 | yes | AES-NI | 19.9–26.3 |
| aead/AES-256-GCM/open/1024 | 72 MB/s | 77 MB/s | 1,258 MB/s | 17.44 | yes | AES-NI | 19.6–26.4 |
| aead/AES-256-GCM/seal/16384 | 76 MB/s | 83 MB/s | 2,829 MB/s | 37.05 | yes | AES-NI | 19.5–26.3 |
| aead/AES-256-GCM/open/16384 | 72 MB/s | 80 MB/s | 2,650 MB/s | 36.57 | yes | AES-NI | 19.6–28.2 |
| aead/ChaCha20-Poly1305/seal/64 | 118 MB/s | 118 MB/s | 480 MB/s | 4.05 | part | ChaCha20 | 48.5–49.7 |
| aead/ChaCha20-Poly1305/open/64 | 104 MB/s | 100 MB/s | 463 MB/s | 4.43 | part | ChaCha20 | 47.8–49.2 |
| aead/ChaCha20-Poly1305/seal/1024 | 525 MB/s | 913 MB/s | 2,119 MB/s | 4.04 | yes | ChaCha20 | 47.5–48.4 |
| aead/ChaCha20-Poly1305/open/1024 | 524 MB/s | 800 MB/s | 2,069 MB/s | 3.95 | yes | ChaCha20 | 46.9–47.7 |
| aead/ChaCha20-Poly1305/seal/16384 | 684 MB/s | 1,313 MB/s | 2,416 MB/s | 3.53 | yes | ChaCha20 | 46.1–48.9 |
| aead/ChaCha20-Poly1305/open/16384 | 653 MB/s | 1,315 MB/s | 2,367 MB/s | 3.63 | yes | ChaCha20 | 45.5–49.8 |
| cipher/AES-128-CBC/encrypt/16384 | 34 MB/s | 36 MB/s | 1,400 MB/s | 40.88 | yes | AES-NI | 20.3–29.5 |
| cipher/AES-128-CBC/decrypt/16384 | 119 MB/s | 134 MB/s | 10,158 MB/s | 85.46 | yes | AES-NI | 20.6–28.9 |
| cipher/AES-128-CTR/16384 | 143 MB/s | 152 MB/s | 8,778 MB/s | 61.49 | yes | AES-NI | 20.1–28.9 |
| cipher/AES-256-CBC/encrypt/16384 | 28 MB/s | 28 MB/s | 1,029 MB/s | 36.64 | yes | AES-NI | 20.8–28.8 |
| cipher/AES-256-CBC/decrypt/16384 | 101 MB/s | 104 MB/s | 8,077 MB/s | 79.95 | yes | AES-NI | 21.6–28.8 |
| cipher/AES-256-CTR/16384 | 116 MB/s | 125 MB/s | 7,874 MB/s | 67.80 | yes | AES-NI | 21.6–28.4 |
| cipher/ChaCha20/16384 | 921 MB/s | 2,325 MB/s | 3,559 MB/s | 3.86 | yes |  | 45.6–50.2 |
| pkey/X25519/keygen | 17.9 µs | 18.6 µs | 49.3 µs | 0.36 | no |  | 14.3–19.4 |
| pkey/X25519/derive | 34.9 µs | 34.4 µs | 28.8 µs | 1.21 | no | X25519 | 11.9–18.1 |
| pkey/X448/keygen | 163.9 µs | 163.1 µs | 183.2 µs | 0.89 | no |  | 11.8–18.1 |
| pkey/X448/derive | 182.5 µs | 175.3 µs | 227.5 µs | 0.80 | no |  | 11.8–18.4 |
| sig/Ed25519/keygen | 22.8 µs | 14.9 µs | - | - | - |  | 15.1–17.6 |
| sig/Ed25519/sign | 16.1 µs | 15.2 µs | 38.0 µs | 0.42 | no |  | 15.4–17.4 |
| sig/Ed25519/verify | 38.3 µs | 39.3 µs | 94.3 µs | 0.41 | no |  | 15.4–17.4 |
| sig/Ed448/keygen | 157.7 µs | 157.5 µs | - | - | - | curve448 | 11.8–18.4 |
| sig/Ed448/sign | 162.8 µs | 152.9 µs | 193.7 µs | 0.84 | no |  | 12.5–19.0 |
| sig/Ed448/verify | 203.5 µs | 191.0 µs | 209.7 µs | 0.97 | no |  | 12.5–19.0 |
| pkey/ECDH-P-256/keygen | 18.0 µs | 18.0 µs | - | - | - | P-256 | 12.7–16.4 |
| pkey/ECDH-P-256/derive | 60.8 µs | 55.4 µs | 45.1 µs | 1.35 | no | P-256 | 13.0–16.5 |
| sig/ECDSA-P-256/sign | 22.4 µs | 21.5 µs | 18.4 µs | 1.22 | no | P-256 | 12.9–17.6 |
| sig/ECDSA-P-256/verify | 62.1 µs | 63.0 µs | 61.3 µs | 1.01 | no |  | 12.9–17.6 |
| pkey/ECDH-P-384/keygen | 124.6 µs | 92.3 µs | - | - | - |  | 14.7–19.2 |
| pkey/ECDH-P-384/derive | 286.8 µs | 287.8 µs | 1.06 ms | 0.27 | no |  | 14.3–19.9 |
| sig/ECDSA-P-384/sign | 101.4 µs | 122.0 µs | 1.04 ms | 0.10 | no |  | 14.7–20.0 |
| sig/ECDSA-P-384/verify | 375.6 µs | 329.4 µs | 880.4 µs | 0.43 | no |  | 14.7–20.0 |
| pkey/ECDH-P-521/keygen | 161.8 µs | 182.5 µs | - | - | - |  | 15.6–20.0 |
| pkey/ECDH-P-521/derive | 706.7 µs | 703.5 µs | 2.22 ms | 0.32 | no |  | 16.4–19.7 |
| sig/ECDSA-P-521/sign | 308.6 µs | 284.0 µs | 2.49 ms | 0.12 | no |  | 16.6–21.9 |
| sig/ECDSA-P-521/verify | 803.3 µs | 777.5 µs | 1.91 ms | 0.42 | no |  | 16.6–21.9 |
| pkey/RSA-2048/keygen | 52.95 ms | 51.30 ms | 43.91 ms | 1.21 | no | bignum | 12.6–14.2 |
| sig/RSA-2048/sign | 956.1 µs | 851.1 µs | 596.7 µs | 1.60 | yes | bignum | 12.6–14.2 |
| sig/RSA-2048/sign-pss | 913.2 µs | 843.2 µs | - | - | - | bignum | 12.5–14.2 |
| sig/RSA-2048/verify | 20.5 µs | 19.3 µs | 17.0 µs | 1.20 | no | bignum | 12.6–14.2 |
| pkey/RSA-2048/encrypt | 20.6 µs | 20.4 µs | 17.3 µs | 1.19 | no | bignum | 12.6–14.2 |
| pkey/RSA-2048/decrypt | 949.7 µs | 969.0 µs | 583.8 µs | 1.63 | yes | bignum | 12.6–14.2 |
| pkey/RSA-2048/encrypt-oaep | 22.4 µs | 22.5 µs | - | - | - | bignum | 12.5–14.2 |
| pkey/RSA-2048/decrypt-oaep | 960.6 µs | 878.7 µs | - | - | - | bignum | 12.8–14.4 |
| pkey/RSA-3072/keygen | 136.25 ms | 127.25 ms | 110.00 ms | 1.24 | no | bignum | 11.4–18.4 |
| sig/RSA-3072/sign | 2.70 ms | 2.48 ms | 1.52 ms | 1.77 | yes | bignum | 11.4–18.4 |
| sig/RSA-3072/sign-pss | 2.75 ms | 2.50 ms | - | - | - | bignum | 11.4–18.4 |
| sig/RSA-3072/verify | 51.0 µs | 48.3 µs | 30.5 µs | 1.67 | yes | bignum | 11.4–18.4 |
| pkey/RSA-3072/encrypt | 49.0 µs | 46.7 µs | 32.7 µs | 1.50 | no | bignum | 11.4–18.4 |
| pkey/RSA-3072/decrypt | 2.72 ms | 2.42 ms | 1.58 ms | 1.72 | yes | bignum | 11.4–18.4 |
| pkey/RSA-3072/encrypt-oaep | 51.0 µs | 52.1 µs | - | - | - | bignum | 11.3–18.2 |
| pkey/RSA-3072/decrypt-oaep | 2.80 ms | 2.64 ms | - | - | - | bignum | 11.3–18.2 |
| pkey/RSA-4096/keygen | 1.28 s | 1.07 s | 334.00 ms | 3.83 | yes | bignum | 10.6–16.3 |
| sig/RSA-4096/sign | 6.55 ms | 5.32 ms | 3.46 ms | 1.89 | yes | bignum | 10.6–16.3 |
| sig/RSA-4096/sign-pss | 6.13 ms | 6.08 ms | - | - | - | bignum | 10.6–16.2 |
| sig/RSA-4096/verify | 84.1 µs | 76.4 µs | 52.8 µs | 1.59 | yes | bignum | 10.6–16.3 |
| pkey/RSA-4096/encrypt | 78.9 µs | 76.5 µs | 54.2 µs | 1.45 | no | bignum | 10.6–16.3 |
| pkey/RSA-4096/decrypt | 5.78 ms | 5.32 ms | 3.47 ms | 1.66 | yes | bignum | 10.6–16.3 |
| pkey/RSA-4096/encrypt-oaep | 95.1 µs | 91.8 µs | - | - | - | bignum | 10.6–16.2 |
| pkey/RSA-4096/decrypt-oaep | 7.01 ms | 5.87 ms | - | - | - | bignum | 10.6–16.0 |
| pkey/DH-ffdhe2048/keygen | 352.7 µs | 322.2 µs | - | - | - | bignum | 10.6–16.0 |
| pkey/DH-ffdhe2048/derive | 351.4 µs | 321.1 µs | 272.2 µs | 1.29 | no | bignum | 10.5–16.4 |
| pkey/DH-ffdhe3072/keygen | 945.2 µs | 993.1 µs | - | - | - | bignum | 10.5–16.4 |
| pkey/DH-ffdhe3072/derive | 1.03 ms | 962.5 µs | 658.3 µs | 1.56 | yes | bignum | 10.5–16.0 |
| pkey/DH-ffdhe4096/keygen | 1.91 ms | 1.96 ms | - | - | - | bignum | 11.9–15.4 |
| pkey/DH-ffdhe4096/derive | 2.01 ms | 2.00 ms | 1.37 ms | 1.47 | no | bignum | 11.9–15.3 |
| pkey/DH-ffdhe6144/keygen | 4.52 ms | 4.78 ms | - | - | - | bignum | 12.1–15.8 |
| pkey/DH-ffdhe6144/derive | 4.64 ms | 5.15 ms | 3.15 ms | 1.47 | no | bignum | 12.3–16.4 |
| pkey/DH-ffdhe8192/keygen | 8.12 ms | 9.29 ms | - | - | - | bignum | 11.9–16.4 |
| pkey/DH-ffdhe8192/derive | 8.29 ms | 8.18 ms | 5.81 ms | 1.43 | no | bignum | 12.4–16.0 |
| kem/ML-KEM-512/keygen | 31.5 µs | 24.7 µs | 37.7 µs | 0.84 | no |  | 26.2–34.0 |
| kem/ML-KEM-512/encaps | 21.0 µs | 15.2 µs | 30.8 µs | 0.68 | no |  | 26.2–34.0 |
| kem/ML-KEM-512/decaps | 31.7 µs | 25.5 µs | 46.5 µs | 0.68 | no |  | 26.2–34.0 |
| kem/ML-KEM-768/keygen | 49.6 µs | 43.6 µs | 60.8 µs | 0.82 | no |  | 26.0–33.0 |
| kem/ML-KEM-768/encaps | 26.5 µs | 19.4 µs | 44.7 µs | 0.59 | no |  | 26.0–33.0 |
| kem/ML-KEM-768/decaps | 43.6 µs | 33.7 µs | 66.3 µs | 0.66 | no |  | 26.0–33.0 |
| kem/ML-KEM-1024/keygen | 79.0 µs | 63.6 µs | 90.7 µs | 0.87 | no |  | 26.1–32.5 |
| kem/ML-KEM-1024/encaps | 35.0 µs | 25.2 µs | 59.0 µs | 0.59 | no |  | 26.1–32.5 |
| kem/ML-KEM-1024/decaps | 56.6 µs | 44.4 µs | 89.4 µs | 0.63 | no |  | 26.1–32.5 |
| kem/X25519MLKEM768/keygen | 75.4 µs | 64.1 µs | 126.2 µs | 0.60 | no |  | 25.9–31.7 |
| kem/X25519MLKEM768/encaps | 114.1 µs | 100.8 µs | 156.0 µs | 0.73 | no |  | 25.9–31.7 |
| kem/X25519MLKEM768/decaps | 110.7 µs | 89.3 µs | 115.7 µs | 0.96 | no |  | 25.9–31.7 |
| sig/ML-DSA-44/keygen | 92.8 µs | 77.5 µs | 79.4 µs | 1.17 | no |  | 25.1–31.2 |
| sig/ML-DSA-44/sign | 177.6 µs | 131.7 µs | 240.0 µs | 0.74 | no |  | 25.1–31.2 |
| sig/ML-DSA-44/verify | 21.1 µs | 14.2 µs | 63.6 µs | 0.33 | no |  | 25.1–31.2 |
| sig/ML-DSA-65/keygen | 162.9 µs | 149.6 µs | 162.6 µs | 1.00 | no |  | 24.6–31.5 |
| sig/ML-DSA-65/sign | 270.3 µs | 237.2 µs | 417.1 µs | 0.65 | no |  | 24.6–31.5 |
| sig/ML-DSA-65/verify | 25.1 µs | 19.3 µs | 115.9 µs | 0.22 | no |  | 24.6–31.5 |
| sig/ML-DSA-87/keygen | 254.3 µs | 225.9 µs | 234.8 µs | 1.08 | no |  | 23.7–31.3 |
| sig/ML-DSA-87/sign | 320.7 µs | 241.3 µs | 482.8 µs | 0.66 | no |  | 23.7–31.3 |
| sig/ML-DSA-87/verify | 37.7 µs | 26.4 µs | 191.7 µs | 0.20 | no |  | 23.7–31.3 |
| sig/SLH-DSA-SHA2-128s/keygen | 47.85 ms | 31.02 ms | 20.97 ms | 2.28 | yes | SHA-NI | 25.5–31.4 |
| sig/SLH-DSA-SHA2-128s/sign | 369.22 ms | 246.30 ms | 153.33 ms | 2.41 | yes | SHA-NI | 25.5–31.4 |
| sig/SLH-DSA-SHA2-128s/verify | 431.4 µs | 294.4 µs | 158.2 µs | 2.73 | yes | SHA-NI | 25.5–31.4 |
| sig/SLH-DSA-SHA2-128f/keygen | 706.8 µs | 503.3 µs | 338.5 µs | 2.09 | yes | SHA-NI | 24.8–30.8 |
| sig/SLH-DSA-SHA2-128f/sign | 17.41 ms | 11.98 ms | 7.75 ms | 2.25 | yes | SHA-NI | 24.8–30.8 |
| sig/SLH-DSA-SHA2-128f/verify | 1.11 ms | 805.0 µs | 499.3 µs | 2.22 | yes | SHA-NI | 24.8–30.8 |
| sig/SLH-DSA-SHA2-192s/keygen | 71.60 ms | 48.75 ms | 31.33 ms | 2.29 | yes | SHA-NI | 23.6–30.9 |
| sig/SLH-DSA-SHA2-192s/sign | 732.82 ms | 598.21 ms | 400.00 ms | 1.83 | yes | SHA-NI | 23.6–30.9 |
| sig/SLH-DSA-SHA2-192s/verify | 639.2 µs | 486.7 µs | 390.1 µs | 1.64 | yes | SHA-NI | 23.6–30.9 |
| sig/SLH-DSA-SHA2-192f/keygen | 1.07 ms | 811.1 µs | 490.5 µs | 2.18 | yes | SHA-NI | 25.3–29.2 |
| sig/SLH-DSA-SHA2-192f/sign | 32.72 ms | 22.66 ms | 16.05 ms | 2.04 | yes | SHA-NI | 25.3–29.2 |
| sig/SLH-DSA-SHA2-192f/verify | 1.61 ms | 1.19 ms | 901.7 µs | 1.79 | yes | SHA-NI | 25.3–29.2 |
| sig/SLH-DSA-SHA2-256s/keygen | 47.27 ms | 32.26 ms | 19.73 ms | 2.40 | yes | SHA-NI | 23.9–28.8 |
| sig/SLH-DSA-SHA2-256s/sign | 713.47 ms | 551.04 ms | 420.00 ms | 1.70 | yes | SHA-NI | 23.9–28.8 |
| sig/SLH-DSA-SHA2-256s/verify | 873.8 µs | 728.9 µs | 510.0 µs | 1.71 | yes | SHA-NI | 23.9–28.8 |
| sig/SLH-DSA-SHA2-256f/keygen | 2.71 ms | 1.91 ms | 1.27 ms | 2.14 | yes | SHA-NI | 25.0–29.4 |
| sig/SLH-DSA-SHA2-256f/sign | 68.95 ms | 49.90 ms | 34.62 ms | 1.99 | yes | SHA-NI | 25.0–29.4 |
| sig/SLH-DSA-SHA2-256f/verify | 1.75 ms | 1.33 ms | 893.5 µs | 1.96 | yes | SHA-NI | 25.0–29.4 |
| sig/SLH-DSA-SHAKE-128s/keygen | 150.43 ms | 134.48 ms | 141.43 ms | 1.06 | no |  | 25.3–27.4 |
| sig/SLH-DSA-SHAKE-128s/sign | 1.14 s | 1.06 s | 1.04 s | 1.10 | no |  | 25.3–27.4 |
| sig/SLH-DSA-SHAKE-128s/verify | 1.11 ms | 1.01 ms | 1.00 ms | 1.10 | no | Keccak | 25.3–27.4 |
| sig/SLH-DSA-SHAKE-128f/keygen | 2.49 ms | 2.24 ms | 2.18 ms | 1.14 | no | Keccak | 23.8–27.0 |
| sig/SLH-DSA-SHAKE-128f/sign | 68.75 ms | 50.64 ms | 50.00 ms | 1.38 | no | Keccak | 23.8–27.0 |
| sig/SLH-DSA-SHAKE-128f/verify | 3.32 ms | 3.29 ms | 3.01 ms | 1.10 | no | Keccak | 23.8–27.0 |
| sig/SLH-DSA-SHAKE-192s/keygen | 218.10 ms | 206.71 ms | 200.00 ms | 1.09 | no |  | 22.1–28.8 |
| sig/SLH-DSA-SHAKE-192s/sign | 2.19 s | 1.63 s | 1.64 s | 1.33 | no | Keccak | 22.1–28.8 |
| sig/SLH-DSA-SHAKE-192s/verify | 1.73 ms | 1.38 ms | 1.28 ms | 1.35 | no | Keccak | 22.1–28.8 |
| sig/SLH-DSA-SHAKE-192f/keygen | 3.40 ms | 3.00 ms | 3.06 ms | 1.11 | no | Keccak | 22.1–29.8 |
| sig/SLH-DSA-SHAKE-192f/sign | 87.64 ms | 78.17 ms | 76.67 ms | 1.14 | no | Keccak | 22.1–29.8 |
| sig/SLH-DSA-SHAKE-192f/verify | 4.76 ms | 4.36 ms | 4.24 ms | 1.12 | no | Keccak | 22.1–29.8 |
| sig/SLH-DSA-SHAKE-256s/keygen | 151.72 ms | 127.20 ms | 130.00 ms | 1.17 | no | Keccak | 19.9–32.1 |
| sig/SLH-DSA-SHAKE-256s/sign | 1.72 s | 1.58 s | 1.54 s | 1.12 | no | Keccak | 19.9–32.1 |
| sig/SLH-DSA-SHAKE-256s/verify | 2.51 ms | 2.16 ms | 2.16 ms | 1.16 | no | Keccak | 19.9–32.1 |
| sig/SLH-DSA-SHAKE-256f/keygen | 9.80 ms | 8.14 ms | 7.90 ms | 1.24 | no | Keccak | 19.8–34.7 |
| sig/SLH-DSA-SHAKE-256f/sign | 202.42 ms | 172.87 ms | 166.67 ms | 1.21 | no | Keccak | 19.8–34.7 |
| sig/SLH-DSA-SHAKE-256f/verify | 5.23 ms | 5.00 ms | 4.21 ms | 1.24 | no | Keccak | 19.8–34.7 |
| tls-record/AES-128-GCM/send/1024 | 83 MB/s | 87 MB/s | 1,526 MB/s | 18.48 | yes | AES-NI | 20.7–28.3 |
| tls-record/AES-128-GCM/receive/1024 | 59 MB/s | 58 MB/s | 1,372 MB/s | 23.36 | yes | AES-NI, scan | 20.5–28.1 |
| tls-record/AES-128-GCM/send/16384 | 95 MB/s | 101 MB/s | 3,371 MB/s | 35.49 | yes | AES-NI | 20.2–27.6 |
| tls-record/AES-128-GCM/receive/16384 | 63 MB/s | 63 MB/s | 3,256 MB/s | 51.38 | yes | AES-NI, scan | 20.2–27.5 |
| tls-record/AES-256-GCM/send/1024 | 75 MB/s | 78 MB/s | 1,522 MB/s | 20.38 | yes | AES-NI | 19.9–26.3 |
| tls-record/AES-256-GCM/receive/1024 | 55 MB/s | 52 MB/s | 1,258 MB/s | 22.73 | yes | AES-NI, scan | 19.6–26.4 |
| tls-record/AES-256-GCM/send/16384 | 78 MB/s | 81 MB/s | 2,829 MB/s | 36.41 | yes | AES-NI | 19.5–26.3 |
| tls-record/AES-256-GCM/receive/16384 | 54 MB/s | 54 MB/s | 2,650 MB/s | 48.77 | yes | AES-NI, scan | 19.6–28.2 |
| tls-record/ChaCha20-Poly1305/send/1024 | 453 MB/s | 698 MB/s | 2,119 MB/s | 4.68 | yes | ChaCha20 | 47.5–48.4 |
| tls-record/ChaCha20-Poly1305/receive/1024 | 121 MB/s | 137 MB/s | 2,069 MB/s | 17.10 | yes | ChaCha20, scan | 46.9–47.7 |
| tls-record/ChaCha20-Poly1305/send/16384 | 696 MB/s | 1,255 MB/s | 2,416 MB/s | 3.47 | yes | ChaCha20 | 46.1–48.9 |
| tls-record/ChaCha20-Poly1305/receive/16384 | 138 MB/s | 152 MB/s | 2,367 MB/s | 17.19 | yes | ChaCha20, scan | 45.5–49.8 |
| tls/tls13-X25519MLKEM768-ML-DSA-65/server | 893.1 µs | 742.5 µs | 1.25 ms | 0.71 | no |  | 20.5–35.9 |
| tls/tls13-X25519MLKEM768-ML-DSA-65/client | 1.09 ms | 1.04 ms | 1.06 ms | 1.03 | no |  | 20.5–35.9 |
| tls/tls13-X25519MLKEM768-P-256/server | 256.2 µs | 265.2 µs | 613.8 µs | 0.42 | no |  | 20.0–42.2 |
| tls/tls13-X25519MLKEM768-P-256/client | 718.6 µs | 708.9 µs | 1.15 ms | 0.62 | no |  | 20.0–42.2 |
| tls/tls13-X25519-P-256/server | 426.2 µs | 402.3 µs | 751.4 µs | 0.57 | no |  | 21.4–40.3 |
| tls/tls13-X25519-P-256/client | 757.3 µs | 694.1 µs | 1.22 ms | 0.62 | no |  | 21.4–40.3 |
| tls/tls13-X25519-RSA-2048/server | 2.00 ms | 1.72 ms | 1.50 ms | 1.34 | no |  | 41.4–47.5 |
| tls/tls13-X25519-RSA-2048/client | 710.0 µs | 629.0 µs | 1.19 ms | 0.60 | no |  | 41.4–47.5 |
| tls/tls12-ECDHE-ECDSA-AES128-GCM-SHA256/server | 458.6 µs | 380.7 µs | 604.0 µs | 0.76 | no |  | 25.9–37.4 |
| tls/tls12-ECDHE-ECDSA-AES128-GCM-SHA256/client | 689.5 µs | 670.8 µs | 927.8 µs | 0.74 | no |  | 25.9–37.4 |
| tls/tls12-ECDHE-RSA-AES128-GCM-SHA256/server | 2.01 ms | 1.80 ms | 1.42 ms | 1.42 | no |  | 43.5–47.0 |
| tls/tls12-ECDHE-RSA-AES128-GCM-SHA256/client | 673.0 µs | 652.0 µs | 1.05 ms | 0.64 | no |  | 43.5–47.0 |
| cli/rand -hex 32 | 7.21 ms | 6.72 ms | 14.99 ms | 0.48 | no |  | 26.0–29.2 |
| cli/dgst -sha256, 64 bytes | 6.81 ms | 10.99 ms | 26.05 ms | 0.26 | no |  | 26.0–29.2 |
| cli/dgst -sha256, 64 MiB | 718.62 ms | 476.47 ms | 112.29 ms | 6.40 | yes | SHA-NI | 26.0–28.7 |
| cli/dgst -sha3-256, 64 MiB | 287.10 ms | 281.73 ms | 344.89 ms | 0.83 | no |  | 25.9–30.2 |
| cli/enc -aes-256-cbc -pbkdf2, 64 MiB | 2.94 s | 2.61 s | 108.96 ms | 27.02 | yes | AES-NI | 26.0–29.7 |
| cli/enc -chacha20 -pbkdf2, 64 MiB | 109.20 ms | 97.10 ms | 66.00 ms | 1.65 | no | ChaCha20 | 35.2–35.5 |
| cli/genpkey Ed25519 | 3.30 ms | 2.91 ms | 7.51 ms | 0.44 | no |  | 25.8–29.5 |
| cli/genpkey EC P-256 | 3.40 ms | 3.05 ms | 7.13 ms | 0.48 | no |  | 25.8–29.5 |
| cli/genpkey ML-DSA-65 | 3.57 ms | 3.18 ms | 7.82 ms | 0.46 | no |  | 25.8–29.5 |
| cli/genpkey ML-KEM-768 | 3.09 ms | 2.76 ms | 7.51 ms | 0.41 | no |  | 25.8–29.5 |
| cli/genpkey SLH-DSA-SHA2-128f | 4.02 ms | 3.41 ms | 8.18 ms | 0.49 | no |  | 25.8–29.5 |
| cli/genpkey RSA-2048 | 153.16 ms | 123.92 ms | 92.96 ms | 1.65 | no | bignum | 25.8–29.5 |
| cli/genpkey RSA-3072 | 134.28 ms | 198.09 ms | 104.51 ms | 1.28 | no | bignum | 25.8–29.5 |
| cli/pkey -pubout ML-DSA-65 | 10.31 ms | 4.15 ms | 18.85 ms | 0.55 | no |  | 25.8–29.5 |
| cli/pkeyutl -sign Ed25519 | 7.65 ms | 9.08 ms | 16.09 ms | 0.48 | no |  | 25.8–29.5 |
| cli/pkeyutl -sign ML-DSA-65 | 9.91 ms | 10.77 ms | 19.02 ms | 0.52 | no |  | 25.8–29.5 |
| cli/pkeyutl -sign SLH-DSA-SHA2-128s | 581.19 ms | 378.23 ms | 256.97 ms | 2.26 | yes | SHA-NI | 26.0–29.2 |
| cli/dgst -sha256 -sign RSA-2048 | 6.07 ms | 6.14 ms | 15.86 ms | 0.38 | no |  | 26.0–29.2 |
| cli/pkeyutl -sign P-256 | 10.82 ms | 11.03 ms | 20.90 ms | 0.52 | no |  | 26.0–29.2 |

