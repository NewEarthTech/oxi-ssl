# Secret residue, read from outside the process

oxi-ssl wipes secrets structurally: secrets live in types that zeroize on drop, are built in place in their heap home, and every key operation that computes on the stack runs under a stack wipe sized per family (CONTRIBUTING rule 2; decision rows 46, 52, 105, and 133). Until 2026-12-12 the evidence that this worked came from probes outside the repository that read freed memory and the dead stack with `unsafe` code. Decision rows 412 and 413 deleted them and withdrew their results. This note records the evidence rebuilt with safe code alone, by `crates/oxi-ssl-conformance/tests/residue.rs`. Nothing below rests on an `unsafe` measurement.

## Method

The test is Linux-only. CI runs it in the test jobs on ubuntu-latest, on stable and 1.98, in the x86-64-v3 build, and on a release build in a `residue` job of its own. Each case of `oxi_ssl_conformance::residue` runs in a child process, `residue-child`, started with the case's name:

1. The parent sends fresh random input on the child's stdin. The child reads it with an unbuffered `File` on `/dev/stdin`, straight into a buffer wiped on drop, because std's stdin keeps what it reads in a buffer it never wipes.
2. The child runs the case's operations beneath a 32 KiB padding frame, drops every value they made, prints any value only it can learn as hex (TLS traffic secrets, and public inputs such as the server random), prints `ready`, and blocks reading stdin. The padding keeps the printing and the blocking read from writing over the stack the operations left.
3. The parent reads `/proc/<pid>/maps`, then every writable region of `/proc/<pid>/mem` with `FileExt::read_exact_at`: the heap, the whole main-thread stack (the dead part below the live frames included), and anonymous and data mappings. It then closes stdin and waits for the child under the suite's deadline.

The parent computes each secret from the same input with the library and the hash crate, and looks for every 8-byte window of it at every byte offset of every region. It looks for 14 forms of each secret: as stored; byte-reversed, which is a big-endian integer held as little-endian limbs; and loaded into big-endian 32-bit and 64-bit words at each phase within a word, as SHA-2 reads its input. A window with fewer than five distinct byte values is skipped, since it could match by chance. The cases add the forms the library computes in where those differ: curve25519 field elements in five 51-bit limbs and curve448's in eight 56-bit limbs, Ed25519 and Ed448 scalars and nonces reduced modulo L and in Montgomery form, P-curve scalars, nonces, nonce inverses, and shared secrets in Montgomery form modulo n or p, ML-KEM's ŝ as 16-bit coefficients, ML-DSA's t0 and the first eight attempts' masks y as 32-bit coefficients, and HMAC-SHA-256's chaining values after the ipad and opad blocks. Where a form's derivation could be wrong, the case checks it against the library first: Ed25519's and Ed448's S equals r + k·s modulo L, the library accepts n - 1 as a P-curve key and refuses n, the HMAC chaining value finishes to the block's own SHA-256, and ML-DSA's K matches the expanded key.

The child runs with `GLIBC_TUNABLES=glibc.malloc.tcache_count=0`. glibc's thread cache writes two words over the front of every block freed into it, so a freed unwiped 16-byte secret would leave nothing to find; without the cache it is found whole.

Reading another process's memory needs ptrace access to it. With Yama's `ptrace_scope` at 1, a stock Ubuntu's setting, a parent has that access over its own child. Where it is refused, every test prints `SKIP residue` on stderr and passes.

## The planted proof

`the_harness_finds_planted_residue` runs five planted cases on 64 random bytes (16 for the small one) and passes only when each is found where it lies:

| Planted | Found |
| --- | --- |
| A copy the child keeps alive in a `Vec` | 64 of 64 bytes, in `[heap]` |
| A copy in a `Vec` freed unwiped | 64 of 64 bytes, in `[heap]` |
| A 16-byte copy in a `Vec` freed unwiped | 16 of 16 bytes, in `[heap]` |
| A copy in a stack frame that returns unwiped | 64 of 64 bytes, in `[stack]` |
| The same heap and stack copies, each wiped | nothing |

The harness also found residue the child itself left, which the case code then wiped: the ECDSA cases first held the private key and the nonce in a plain `Vec`, and the PKCS #1 v1.5 case its padding string, and the freed copies were reported as the key, the nonce, and the encoded message.

## What the search sees into

A clean result proves something only where the search would see the residue if it were there. To show where it does, `wipe_stack` was emptied in `oxi-ssl-pkey`, `oxi-ssl-hash`, and `oxi-ssl-symm` (the three copies of `stack.rs`), and the release build was run again. The harness then fails on these families, finding:

| Family | Found on the dead stack with the stack wipes removed |
| --- | --- |
| RSA-2048, all six cases | 7 limbs of p, 1 of q, 15 of qInv; in OAEP decryption 4 limbs of the encoded message |
| FFDH ffdhe2048 | 13 limbs of the shared secret |
| P-256, P-384, P-521 ECDH | the shared secret in Montgomery form (24 of 32, 16 of 48, 66 of 66 bytes), and on P-384 and P-521 its plain limbs |
| P-256, P-384, P-521 ECDSA, with a given nonce and with RFC 6979's | the nonce's inverse in Montgomery form |
| X25519, X448 | the shared secret as field limbs (18 of 40, 64 of 64 bytes) |
| SLH-DSA, SHAKE sets | 8 or 16 bytes of a top-tree WOTS+ secret value, the residue decision row 104 describes |
| HMAC-SHA-512 | a word of the key XOR opad block, the class decision row 133 describes |

Making X25519's `SharedSecret` drop without zeroizing put the shared secret in the freed heap, where the harness found it. In the build with debug assertions that `cargo test` makes, the wipe removal shows every one of these but FFDH and HMAC-SHA-512, whose residue depends on the release build's frames.

The wipe removal shows nothing for ML-KEM (which has no stack wipe), ML-DSA, Ed25519, Ed448, the SLH-DSA SHA-2 sets, AES-GCM, ChaCha20-Poly1305, HMAC-SHA-256, HKDF, PBKDF2, scrypt, TLS, and PKCS #8 and #12. For them a clean result says that no copy of a secret in any form above is left, in the heap or on the stack; it says nothing of forms the search does not compute, which are listed under Limits.

## Results

Every case ran on 2a30a1c5 plus the harness alone, with no library change, in the release build, in `cargo test`'s build (optimized, with debug assertions), and in the x86-64-v3 build. No case left a secret behind in any of them, so there was nothing to fix and the results before and after are the same.

| Family | Cases | Secrets looked for | Result |
| --- | --- | --- | --- |
| ML-KEM | key generation, expanded key load, and encapsulation with decapsulation (a valid and an implicitly rejected ciphertext), each at 512, 768, and 1024 | d, z, σ, ŝ encoded and as coefficients, m, K, r, K̄ | none found |
| ML-DSA | key generation and signing at 44, 65, and 87 | ξ, ρ', K, packed s1, s2, and t0, t0's coefficients, rnd, ρ'', y of the first eight attempts | none found |
| SLH-DSA | key generation and signing, all 12 sets | SK.seed, SK.prf, and the top tree's WOTS+ secret values (every leaf of an f set, the first and last 16 of an s set), less those the signature reveals | none found |
| X25519, X448 | both keys' public keys and one agreement | both private keys, both clamped scalars, the shared secret as bytes and as field limbs | none found |
| Ed25519, Ed448 | key from seed and signing | seed, scalar, prefix, nonce hash, scalar and nonce modulo L, plain and in Montgomery form | none found |
| P-256, P-384, P-521 | ECDH; ECDSA with a given nonce; P-256 ECDSA with RFC 6979's nonce | private keys, nonce, nonce inverse, each plain and in Montgomery form; shared secret plain and in Montgomery form; RFC 6979's every K and V | none found |
| RSA-2048 | key generation; PKCS #1 v1.5 and PSS signatures; OAEP decryption; PKCS #1 v1.5 decryption of a valid and of an invalid ciphertext | p, q, d, dP, dQ, qInv; message, OAEP seed, encoded message; for implicit rejection the hash of d, the key derivation key and its HMAC keying, the synthetic lengths and message, and the message returned | none found |
| Finite-field DH | key generation and agreement over ffdhe2048 and ffdhe4096 | both private keys, the shared secret | none found |
| AES-GCM, ChaCha20-Poly1305 | sealing and opening in place and through the allocating calls, AES-128, AES-256 | key, plaintext, keystream, GHASH's H and the tag mask, Poly1305's r (clamped and not) and s | none found |
| HMAC, HKDF, PBKDF2, scrypt | HMAC-SHA-256 and SHA-512; HKDF-SHA-256; PBKDF2-HMAC-SHA-256, 1000 iterations; scrypt, N = 1024, r = 8 | keys and passwords with their ipad and opad blocks and SHA-256 chaining values, PRK, OKM, U_1 of each block, scrypt's B, the derived keys | none found |
| TLS | TLS 1.3 handshake over memory with each of the three AES-GCM and ChaCha20-Poly1305 suites, and TLS 1.2 with ECDHE-ECDSA-AES128-GCM-SHA256; application data each way; close | every secret the client logs, each TLS 1.3 traffic secret's key and IV, the TLS 1.2 master secret and write keys, the ticket key, the application data | none found |
| PKCS #8, PKCS #12 | an encrypted P-256 key written and read back; a PKCS #12 file written and its key read back | private key, password and its HMAC keying; for PKCS #8 the PBES2 key-encryption key, and for PKCS #12 the password as a BMPString | none found |

## Limits

- The search finds a secret only in a form it computes. It does not compute forms such as NTT-domain and Montgomery-scaled polynomials, bitsliced AES round keys, the Keccak state, SHA-256's working variables, safegcd's signed 62-bit limbs, intermediate ladder and point values, FORS secrets, or WOTS+ chain values below the top tree. ML-DSA's s1 and s2 have too few distinct byte values to search.
- It reads memory, not registers, and not kernel buffers such as the pipe the input came through.
- Each test runs once per CI job, on random input. A residue that appears on some inputs only, such as an SLH-DSA s set's leaf outside the 32 it samples, may need several runs to show.
- What a build leaves on the stack depends on the compiler and the target. The test runs in CI on Linux x86-64 for stable, 1.98, and x86-64-v3; macOS and Windows have no `/proc/<pid>/mem`.

## Rerunning

`cargo test -p oxi-ssl-conformance --test residue -- --nocapture` prints a line per case; add `--release` for the release build. To repeat the check that the search sees into a family, empty the body of `wipe_stack` in `crates/oxi-ssl-pkey/src/stack.rs`, `crates/oxi-ssl-hash/src/stack.rs`, and `crates/oxi-ssl-symm/src/stack.rs`, run the release command, and restore the files.
