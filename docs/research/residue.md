# Secret residue, read from outside the process

oxi-ssl wipes secrets structurally: secrets live in types that zeroize on drop, are built in place in their heap home, and every key operation that computes on the stack runs under a stack wipe sized per family (CONTRIBUTING rule 2; decision rows 46, 52, 105, and 133). Until 2026-12-12 the evidence that this worked came from probes outside the repository that read freed memory and the dead stack with `unsafe` code. Decision rows 412 and 413 deleted them and withdrew their results. This note records the evidence rebuilt with safe code alone, by `crates/oxi-ssl-conformance/tests/residue.rs`. Nothing below rests on an `unsafe` measurement. The comments and notes that cited the withdrawn harnesses (the stack wipes' comments in `oxi-ssl-pkey` and `oxi-ssl-hash`, `cli-keys.md`, `cms-oracle.md`, `pkcs12-oracle.md`, `tls12-oracle.md`, `tls13-oracle.md`, and the roadmap) now cite this test, and claims it cannot show are gone from them. The stack wipes were sized from depths measured on 2026-12-04 to 2026-12-11 by painting the stack, inside the window when the `unsafe` probes were written, so those figures are withdrawn too; the same test now measures every wipe's depth with safe code, and the wipes' comments cite that ("Stack depth", below).

## Method

The test is Linux-only. CI runs it in the test jobs on ubuntu-latest, on stable and 1.98, in the x86-64-v3 build, and on a release build in a `residue` job of its own. Each case of `oxi_ssl_conformance::residue` runs in a child process, `residue-child`, started with the case's name:

1. The parent sends fresh random input on the child's stdin. The child reads it with an unbuffered `File` on `/dev/stdin`, straight into a buffer wiped on drop, because std's stdin keeps what it reads in a buffer it never wipes.
2. The child runs the case's operations beneath a 32 KiB padding frame, drops every value they made, prints any value only it can learn as hex (TLS traffic secrets, every value its generator drew, and public values such as the server random, a CMS message, a PKCS #12 file, or the bytes of a TLS connection), prints `ready`, and blocks reading stdin. The padding keeps the printing and the blocking read from writing over the stack the operations left.
3. The parent reads `/proc/<pid>/maps`, then every writable region of `/proc/<pid>/mem` with `FileExt::read_exact_at`: the heap, the whole main-thread stack (the dead part below the live frames included), and anonymous and data mappings. It then closes stdin and waits for the child under the suite's deadline.

The parent computes each secret from the same input with the library and the hash crate, and looks for every 8-byte window of it at every byte offset of every region. It looks for 14 forms of each secret: as stored; byte-reversed, which is a big-endian integer held as little-endian limbs; and loaded into big-endian 32-bit and 64-bit words at each phase within a word, as SHA-2 reads its input. A window with fewer than five distinct byte values is skipped, since it could match by chance. The cases add the forms the library computes in where those differ: curve25519 field elements in five 51-bit limbs and curve448's in eight 56-bit limbs, Ed25519 and Ed448 scalars and nonces reduced modulo L and in Montgomery form, P-curve scalars, nonces, nonce inverses, and shared secrets in Montgomery form modulo n or p, ML-KEM's ŝ as 16-bit coefficients, ML-DSA's t0 and the first eight attempts' masks y as 32-bit coefficients, and HMAC-SHA-256's chaining values after the ipad and opad blocks. The cases added for the hash crate's tier 3 families, the tier 3 ciphers, CMS, PKCS #12, and the TLS modes compute these too: BLAKE2b's and BLAKE2s's chaining value after each block, keyed and unkeyed (RFC 7693), KMAC's keyed state before and after its last permutation (SP 800-185), SipHash's four words after the key and after each message word, Argon2's H_0 and the first two blocks of each lane with each value of H' they are cut from (RFC 9106), HMAC_DRBG's every K and V, a password's BMPString and OpenSSL's legacy form of it, the MAC key and the cipher key and IV each form derives under PKCS #12's appendix B or PBES2, CMS's ECDH, X25519, and ML-KEM shared secrets and the key-encryption keys derived from them or from a password, a Triple DES key with odd parity set, each stream mode's keystream, CMAC's and OCB's L and its doublings, XTS's encrypted tweak and its steps, GCM-SIV's per-nonce keys, TLS 1.2's key block and the HMAC keying of its master secret, pre-master secret, and MAC keys, and TLS 1.3's keys, IVs, GHASH keys, and Finished keys with their HMAC keying.

A value the parent cannot compute, such as a content-encryption key, an ephemeral key, a padding string, an RSA blinding factor, or the random key that stands in for a bad RSA padding, is a value a generator drew. In the CMS and TLS cases the child's generator is the system's, wrapped so that it keeps the hex of each draw, and the child prints them. The parent looks for every draw the case's public output does not show: the CMS message, or every byte a TLS connection sent with the handshake messages the client sent and received, which hold nothing the peer does not see. So a salt, an IV, a random, a session ID, or a ticket is public, and every other draw is a secret.

Where a form's derivation could be wrong, the case checks it against the library first: Ed25519's and Ed448's S equals r + k·s modulo L, the library accepts n - 1 as a P-curve key and refuses n, the HMAC chaining value finishes to the block's own SHA-256, ML-DSA's K matches the expanded key, BLAKE2's last chaining value is the library's output, KMAC's keyed state finishes to the library's tag, SipHash's words give the library's output, HMAC_DRBG's states give the library's output, each CMS key-encryption key over AES unwraps the content-encryption key, which is a draw, the PKCS #12 key and IV of the shrouded key decrypt it, a CMS password recipient's salt is a draw, and each TLS exporter output equals the one the child printed. Argon2's H_0 and H' values are not checked against the library, which does not expose them; the wipe removal below finds only Argon2's tag, so a mistake there would go unseen.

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

The harness also found residue the child itself left, which the case code then wiped: the ECDSA cases first held the private key and the nonce in a plain `Vec`, and the PKCS #1 v1.5 case its padding string, and the freed copies were reported as the key, the nonce, and the encoded message. The Argon2 and tier 3 KDF cases first returned their outputs in arrays, by value, and the copies the moves left on the stack were reported as the outputs; they return them on the heap now.

## What the search sees into

A clean result proves something only where the search would see the residue if it were there. To show where it does, `wipe_stack` was emptied in `oxi-ssl-pkey`, `oxi-ssl-hash`, and `oxi-ssl-symm` (the three copies of `stack.rs`), and, for the families added on 2026-12-12, in `oxi-ssl-pkcs`'s Triple DES schemes and `oxi-ssl-tls`'s CBC MAC too, in a scratch copy of the tree, and the release build was run again. The harness then fails on these families, finding:

| Family | Found on the dead stack with the stack wipes removed |
| --- | --- |
| RSA-2048, all six cases | 7 limbs of p, 1 of q, 15 of qInv; in OAEP decryption 4 limbs of the encoded message |
| FFDH ffdhe2048 | 13 limbs of the shared secret |
| P-256, P-384, P-521 ECDH | the shared secret in Montgomery form (24 of 32, 16 of 48, 66 of 66 bytes), and on P-384 and P-521 its plain limbs |
| P-256, P-384, P-521 ECDSA, with a given nonce and with RFC 6979's | the nonce's inverse in Montgomery form |
| X25519, X448 | the shared secret as field limbs (18 of 40, 64 of 64 bytes) |
| SLH-DSA, SHAKE sets | 8 or 16 bytes of a top-tree WOTS+ secret value, the residue decision row 104 describes |
| HMAC-SHA-512 | a word of the key XOR opad block, the class decision row 133 describes |
| BLAKE2b, BLAKE2s | the half-length digest's first chaining value (64 of 64 bytes for BLAKE2b, 28 of 32 for BLAKE2s), and 8 bytes of BLAKE2b's second |
| KMAC128, KMAC256 | the keyed state (105 and 104 of its 200 bytes), and words of the tag and the XOF output |
| Argon2d, Argon2i, Argon2id | 8 bytes of the tag |
| KDFs over SHA3-256 | 16 bytes of HMAC_DRBG's last V |
| TLS 1.3 with AES-128-CCM and AES-128-CCM_8 | 11 bytes of the client's application traffic IV, as the CCM counter blocks hold it |
| AES-256 in OCB | L_0 (L doubled twice), two copies |

Making X25519's `SharedSecret` drop without zeroizing put the shared secret in the freed heap, where the harness found it. In the build with debug assertions that `cargo test` makes, the wipe removal shows every one of these but FFDH and HMAC-SHA-512, whose residue depends on the release build's frames. It also shows three families that show nothing in the release build: SipHash (its 8-byte output), the KDFs over BLAKE2b-512 (8 bytes of HMAC_DRBG's V), and CMS key transport under AES-256-CBC (8 bytes of the PKCS #1 v1.5 padding string, loaded as big-endian words).

The wipe removal shows nothing for ML-KEM (which has no stack wipe), ML-DSA, Ed25519, Ed448, the SLH-DSA SHA-2 sets, AES-GCM, ChaCha20-Poly1305, HMAC-SHA-256, HKDF, PBKDF2, scrypt, SipHash, the tier 3 AES modes but OCB, Camellia, ARIA, and Triple DES, the KDFs over MD5, RIPEMD-160, BLAKE2b-512, and BLAKE2s-256, CMS, TLS 1.2 in every mode, TLS 1.3 with AES-GCM and ChaCha20-Poly1305 and with resumption and 0-RTT data, and PKCS #8 and #12. In the CMS cases it found one thing in the heap, which the stack wipes do not reach: the IV of the Triple DES key wrap, under an ML-KEM recipient, in every one of 30 runs, and in none of 30 runs of the build with the wipes in place. `des_wrap` kept it in a stack array and in a reversed copy freed unwiped; both are zeroizing now, and 30 runs with the wipes emptied find nothing. For them a clean result says that no copy of a secret in any form above is left, in the heap or on the stack; it says nothing of forms the search does not compute, which are listed under Limits.

## Results

Every case above the tier 3 hash families ran on 2a30a1c5 plus the harness alone, with no library change, in the release build, in `cargo test`'s build (optimized, with debug assertions), and in the x86-64-v3 build. No case left a secret behind in any of them, so there was nothing to fix and the results before and after are the same.

The tier 3 hash families and ciphers, CMS, the two PKCS #12 cases outside ASCII, and the TLS modes were added on 3bf79ebe (2026-12-12), with the GHASH and Finished keys of the TLS row. On the final tree all 131 cases ran three times in each of the three builds, and none found anything. Two families had left a secret behind, and the library now wipes it, keeping every output byte for byte:

- TLS 1.2 CBC records: `Cbc::seal` in `oxi-ssl-tls` appended the content to the output and then the MAC and the padding, and when an append grew the output the old buffer, plaintext and all, was freed unwiped. The test found 8 to 56 bytes of the application data in freed blocks in most runs of AES256-SHA, RSA-PSK-AES256-CBC-SHA384, DHE-PSK-AES256-CBC-SHA384, and AES128-SHA256 resumed by session ID. The seal now reserves the record's room first, as the TLS 1.3 sealer does, and 15 runs find nothing.
- CMS's Triple DES key wrap: its IV, above.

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
| TLS | TLS 1.3 handshake over memory with each of the three AES-GCM and ChaCha20-Poly1305 suites, and TLS 1.2 with ECDHE-ECDSA-AES128-GCM-SHA256; application data each way; close | every secret the client logs, each TLS 1.3 traffic secret's key, IV, and GHASH key, each Finished key and its HMAC keying, the TLS 1.2 master secret with its HMAC keying, write keys, and GHASH keys, the ticket key, the application data | none found |
| PKCS #8, PKCS #12 | an encrypted P-256 key written and read back; a PKCS #12 file written and its key read back | private key, password and its HMAC keying; for PKCS #8 the PBES2 key-encryption key, and for PKCS #12 the password as a BMPString | none found |
| PKCS #12 outside ASCII | a file with a P-256 key and a certificate under a password outside ASCII, with the legacy schemes (Triple DES under appendix B, a SHA-1 MAC) and with PBES2, read with `decrypt_all`, read again through `decrypt_with`, and refused under a wrong password outside ASCII | the key; both passwords as given, as BMPStrings, in the legacy form, and as its BMPString; the MAC key each form derives with its HMAC keying; each encrypted part's key and, under the legacy scheme, its IV | none found |
| BLAKE2 | keyed BLAKE2b and BLAKE2s, tag and verification, and their fixed and half-length digests | key, message, every chaining value of the three runs | none found |
| KMAC | KMAC128 and KMAC256, tag, verification, and XOF output | key, message, keyed state before and after its last permutation, tag, XOF output | none found |
| SipHash | SipHash-2-4 with a 16-byte and an 8-byte output, message fed in two parts, and verification | key, message, the four words after the key and after each message word, output | none found |
| Argon2 | Argon2d, Argon2i, and Argon2id over 2 lanes of 16 KiB, 2 passes, with a secret value K | password, K, H_0, the first two blocks of each lane and each value of H' they are cut from, tag | none found |
| KDFs over the tier 3 digests | PBKDF2, HKDF, SSKDF with a hash and with HMAC, X9.63, the TLS PRF, KBKDF, SSHKDF, and HMAC-DRBG-KDF, each over MD5, RIPEMD-160, BLAKE2b-512, BLAKE2s-256, and SHA3-256 | Z and its HMAC keying, every output, HKDF's PRK and its keying, PBKDF2's U_1, the TLS PRF's A(1) and A(2), HMAC_DRBG's every K and V with K's keying | none found |
| CMS | a message built and decrypted for key transport with PKCS #1 v1.5 and with OAEP, key agreement on P-256 and X25519, a key-encryption key, a password, and ML-KEM-768, each under AES-256-CBC, AES-128-GCM, Triple DES, and ChaCha20-Poly1305 (28 cases); key transport also decrypted with a wrong RSA key | content; every draw the message does not show (content-encryption key, ephemeral keys, padding, blinding, the countermeasure's random key); ECDH, X25519, and ML-KEM shared secrets; key-encryption keys; the password, its HMAC keying, PBKDF2's U_1, and the key it derives; a Triple DES key with odd parity | the Triple DES wrap's IV with the stack wipes emptied, fixed; then none found |
| Tier 3 ciphers | AES-256 in CFB1, CFB8, CFB128, OFB, CTR, CBC-CTS (CS1, CS2, CS3), key wrap with and without padding, CMAC, SIV, CCM, OCB, XTS, and GCM-SIV, and CBC under Camellia-256, ARIA-256, and Triple DES, each encrypting and decrypting in place | keys, plaintext, wrapped key; each stream mode's keystream (plaintext XOR ciphertext); CMAC's and OCB's L and its first four doublings; XTS's encrypted tweak, its steps, and the masked blocks; GCM-SIV's per-nonce keys | none found |
| TLS modes | TLS 1.2 under ECDHE-ECDSA with AES-256-GCM, ChaCha20-Poly1305, and AES-CBC with SHA-384, SHA-256, and SHA-1, MAC then encrypt and encrypt then MAC; RSA key exchange with AES-128-GCM and AES-256-CBC; PSK-AES128-CCM8, ECDHE-PSK-CHACHA20-POLY1305, RSA-PSK-AES256-CBC-SHA384, DHE-RSA-AES128-GCM-SHA256, DHE-PSK-AES256-CBC-SHA384; resumed by ticket (ECDHE-ECDSA-AES256-GCM-SHA384, DHE-RSA-AES256-SHA) and by session ID (AES128-SHA256); TLS 1.3 with AES-128-CCM and AES-128-CCM_8, and resumed with 0-RTT data; each with data each way, an export, and a close | every draw neither the wire nor a handshake message shows (scalars, the RSA pre-master secret's bytes, DHE private values, signing nonces and salts, ML-KEM randomness); X25519 shared secrets and, in TLS 1.2, their HMAC keying; the PSK and the plain PSK pre-master secret; each master secret with its HMAC keying and key block (MAC keys with their keying, write keys, GHASH keys, IVs); each logged TLS 1.3 secret with its key, IV, GHASH key, and Finished key with its keying; the exporter's output; the ticket key; the data | application data in freed blocks under CBC, fixed; then none found |

## Stack depth

Every operation on a secret that computes on the stack runs under a stack wipe: `wiping_stack` runs it in a frame below its caller's, then zeroes a fixed number of words below the caller, which clears the copies the compiler leaves in dead frames. A wipe works only if it reaches as deep as the operation wrote. The residue search above shows that for the families where emptying the wipe exposes a secret, and says nothing for the rest, so the depth is measured on its own, for every wipe, in `tests/residue.rs` with the cases of `oxi_ssl_conformance::residue::depth`.

### Method

1. The child, `residue-child --depth CASE`, builds the case's inputs (a key, a cipher's key schedule, a buffer, a deterministic generator), so that none of that runs in the measured region.
2. Beneath a 32 KiB padding frame, it fills 512 KiB of its stack below the measuring frame with paint: word `i`, counted from the deepest, holds a tag in its high half and `i` in its low half, written through `core::hint::black_box`. Any word of paint left says where the paint lies, so no address is passed or read.
3. It runs the operation in the painted region and never drops what the operation holds or returns (`std::mem::forget`), so no `free` runs there afterward, prints `ready`, and blocks.
4. The parent reads the child's `[stack]` mapping through `/proc/<pid>/mem` with `FileExt::read_exact_at`, finds the paint from the words that still hold it, and takes the deepest word that no longer does: how deep the operation wrote, in bytes below the paint's top.

With the wipes in place an operation's own depth is hidden under the wipe's zeros. The test checks what matters there: the deepest word written lies at most 64 bytes (a callee of the wipe's own) under a run of zeros at least half as long as the case's wipe, the wipe's own zeros less any the frames after it wrote over. One word written between zeros does not end the run: an operation that runs later, deeper, and under its own wipe leaves that wipe's return address over the dead zeros of an earlier one. Until 2026-12-14 the run ended there, and in `cargo test`'s build the zeros below such a word, the earlier wipe's own, read as written below it: SHA-512's paired wipe 576 bytes short and BLAKE2's 536 in CI run 49185897208 (decision rows 454 and 455). `stack_wipes_cover_*`, one test for each family, fail with every case that wrote more than that below its wipe. They run where the residue test runs: every Linux test job, so `cargo test`'s build on stable and 1.98 and the x86-64-v3 build, and the release build in the `residue` job. Where the kernel refuses the read they say `SKIP stack depth` and pass. The wipe is compared in each build with that build's own wipe, so no recorded depth has to hold in another build.

To measure each operation's own depth, `scripts/stack-depths.py` copies the tree with the body of every `wipe_stack` emptied, as the wipe removal above does, runs the ignored `stack_depths` there and in the tree for each build, and prints, for each case, how deep the operation wrote below the top of its wipe: the deepest word written with the wipes emptied, less where the wipe's zeros start in the build with them.

### The planted proof

`stack_depth_finds_planted_depths` runs four planted cases, each a function that fills its own frame with words that are neither paint nor zero, and passes only when each is measured as it is:

| Planted | Measured |
| --- | --- |
| A 4 KiB frame | 4,120 bytes deep: the frame and 24 bytes of the calls to it |
| A 64 KiB frame | 65,560 bytes, exactly 60 KiB deeper |
| The 64 KiB frame under a 72 KiB wipe built as the library's | nothing below the wipe |
| The 64 KiB frame under a 72 KiB wipe, and a later wipe 40 KiB down that splits its zeros | nothing below the wipe; under the rule before 2026-12-14, 32,776 bytes |
| The 64 KiB frame under a 32 KiB wipe | 32,816 bytes below the wipe in a release build |

The first two hold in every build; in the x86-64-v3 build the calls take 88 bytes in place of 24. The last shows the check fails on a wipe too short for its operation.

### Results

The cases cover every wipe and the operations that run under it: RSA at 2048 and 4096 bits (key generation, loading a key from its parts with and without CRT values and with three primes, the key check, exporting its parts, both signatures, every encryption and decryption, implicit and explicit rejection, and RSASVE), finite-field DH over ffdhe2048, 4096, 6144, and 8192, each operation of the three NIST curves, X25519, X448, Ed25519, and Ed448, every `SigningKey` method of ML-DSA at each set, key generation and signing for all twelve SLH-DSA sets, every hash compression path, HMAC, HKDF, PBKDF2, and the other KDFs over every digest they take, KMAC, BLAKE2, SipHash, Argon2, each block cipher and mode, PKCS #12's Triple DES schemes, and a record each way under TLS 1.2's three CBC MACs. The table gives the deepest any case of a wipe wrote below the top of its wipe, measured on 2026-12-13 on e492419d with the harness and the wipes emptied, against the wipe in that build (the debug-assertions builds wipe more for RSA, DH, and ML-DSA).

| Wipe | Depth cases | Release | `cargo test` | x86-64-v3 | Wipe, bytes | Raised from |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| oxi-ssl-pkey RSA | 31 | 3,304 | 3,192 | 5,408 | 12,864, 57,344 |  |
| oxi-ssl-pkey DH | 16 | 5,600 | 5,240 | 5,240 | 9,088, 18,112 |  |
| oxi-ssl-pkey P-256 | 7 | 3,328 | 3,392 | 3,368 | 8,192 |  |
| oxi-ssl-pkey P-384 | 7 | 4,760 | 4,776 | 4,808 | 9,856 |  |
| oxi-ssl-pkey P-521 | 7 | 7,192 | 7,176 | 7,176 | 13,312 |  |
| oxi-ssl-pkey X25519, Ed25519 | 4 | 3,040 | 3,224 | 3,224 | 9,216 |  |
| oxi-ssl-pkey X448, Ed448 | 4 | 7,544 | 6,792 | 6,760 | 12,288 |  |
| oxi-ssl-pkey ML-DSA, building a key | 9 | 2,464 | 2,496 | 2,728 | 5,632, 96,256 to 208,896 |  |
| oxi-ssl-pkey ML-DSA, signing | 18 | 2,160 | 2,144 | 2,008 | 5,632, 47,104 to 68,608 |  |
| oxi-ssl-pkey SLH-DSA | 24 | 15,448 | 15,336 | 17,936 | 33,536 |  |
| Argon2 | 1 | 6,808 | 6,968 | 7,696 | 11,544 | 8,192 |
| BLAKE2 | 1 | 184 | 296 | 320 | 768 |  |
| EVP_BytesToKey | 1 | 984 | 1,112 | 1,136 | 2,624 |  |
| HKDF | 1 | 1,832 | 1,816 | 1,816 | 2,752 | 2,432 |
| HMAC | 1 | 624 | 616 | 664 | 1,600 |  |
| KMAC | 1 | 656 | 656 | 680 | 1,280 |  |
| MD5 | 1 | 264 | 280 | 288 | 600 |  |
| PBKDF2 | 1 | 1,864 | 1,864 | 1,864 | 2,800 | 2,624 |
| RIPEMD-160 | 1 | 248 | 248 | 272 | 408 | 376 |
| SHA-1 | 1 | 224 | 224 | 248 | 376 | 336 |
| SipHash | 1 | 200 | 112 | 200 | 512 |  |
| the other KDFs (`KDF_STACK_WORDS`) | 13 | 1,944 | 1,920 | 1,928 | 2,920 | 2,624 |
| SHA-256, a block at a time | 1 | 368 | 360 | 360 | 568 |  |
| SHA-256, lanes | 1 | 1,584 | 1,584 | 4,640 | 2,896, 6,960 | 2,896, 6,720 |
| SHA-512, a block alone | 1 | 352 | 352 | 320 | 672 |  |
| SHA-512, paired | 2 | 560 | 856 | 792 | 1,288 | 888 |
| SHA-512, lanes (AVX2 only) | 1 | - | - | 5,600 | 8,400 | 6,856 |
| ARIA | 1 | 840 | 824 | 968 | 1,456 | 1,360 |
| Camellia | 1 | 1,544 | 1,832 | 1,832 | 2,752 | 2,424 |
| CCM | 1 | 1,360 | 1,360 | 1,464 | 2,200 | 1,944 |
| CFB | 1 | 224 | 216 | 216 | 1,464 |  |
| ChaCha20 | 1 | 648 | 728 | 976 | 1,600 |  |
| ChaCha20-Poly1305 | 1 | 680 | 688 | 936 | 2,432 |  |
| CMAC | 1 | 520 | 504 | 504 | 1,240 |  |
| CBC-CTS | 1 | 1,688 | 1,704 | 1,688 | 2,560 | 1,440 |
| Triple DES | 1 | 1,472 | 1,464 | 1,464 | 2,712 |  |
| Triple DES, under six blocks | 1 | 192 | 192 | 160 | 304 |  |
| Triple DES key wrap | 1 | 848 | 848 | 864 | 1,920 |  |
| GCM | 1 | 840 | 872 | 872 | 1,600 |  |
| GCM-SIV | 1 | 1,120 | 1,200 | 1,216 | 2,008 |  |
| GHASH | 1 | 360 | 360 | 336 | 640 |  |
| AES key wrap | 1 | 680 | 776 | 776 | 1,296 |  |
| OCB | 1 | 1,576 | 1,656 | 1,608 | 2,896 |  |
| OFB | 1 | 488 | 488 | 488 | 912 |  |
| Poly1305 | 1 | 280 | 192 | 280 | 424 | 320 |
| SIV | 1 | 936 | 952 | 920 | 1,680 |  |
| XTS | 1 | 1,048 | 1,128 | 1,096 | 1,800 |  |
| PKCS #12's Triple DES schemes (oxi-ssl-pkcs) | 1 | 4,336 | 4,496 | 4,480 | 32,768 |  |
| TLS 1.2's CBC MAC (oxi-ssl-tls) | 1 | 912 | 816 | 808 | 4,096 |  |

One wipe was short: CBC-CTS's, 1,440 bytes, which a call wrote 248 bytes past in a release build. Its comment gave 960 bytes, measured with the wipe off. It is 2,560 bytes now, one and a half times the deepest measured. Twelve more covered their operations with less than one and a half times to spare, as little as 1.06 times (Argon2 in the x86-64-v3 build). The depth differs by as much as 1.8 times between the three builds here (SipHash: 112 bytes in `cargo test`'s build, 200 in the other two), so a thin margin can fail in a build not measured, and each of the twelve is now one and a half times its deepest; the last column gives what it was. A larger wipe costs only its stores. The rest were left as they were, at one and a half times or more; ML-DSA's debug-assertions wipes, sized for an unoptimized build, are 24 to 84 times what `cargo test`'s optimized build writes. With the wipes raised, every case passes in all three builds.

On 2026-12-14 the depths were measured again in all three builds, after the band of zeros was fixed (decision rows 454 and 455). No wipe was short in any of them, and the depths moved by at most 88 bytes from the figures above, except three that had come under one and a half times: ARIA's in the x86-64-v3 build (968 bytes under 1,360, 1.40 times), Camellia's in `cargo test`'s and the x86-64-v3 builds (1,832 under 2,424, 1.32 times), and CCM's (1,464 under 1,944 in the x86-64-v3 build, 1.33 times). Each is now one and a half times its deepest (decision row 456), and their rows give that run's depths.

The figures that stood in the wipes' comments came from painting, measured with the wipe off, or a static walk of the compiled call graph. The static bounds over RSA's and DH's compiled call graphs, and over thumbv7em's in `scripts/stack-bound.py`, stay in their comments, since no `unsafe` code gave them; the painted and wipe-off figures are replaced by these. The static walk that sized SHA-2's eight-lane SHA-256 and four-lane SHA-512 paths in the x86-64-v3 build (`docs/PERFORMANCE.md`) gave 4,476 and 4,568 bytes, below the 4,640 and 5,600 measured here.

### Limits of the depth

- It counts words written, not frames reserved: a slot a frame reserves and never writes holds nothing to wipe, and a word written with the value the paint held there already is missed, which the index in every word makes unlikely.
- It measures each case's inputs: one message length, key size, and nonce length per path. A path no case takes is not measured; the cases follow the dispatch in each module, such as SHA-2's single, paired, and lane paths.
- It measures the three builds above on this machine's compiler; another target, toolchain, or an unoptimized build is not measured. The test catches a later build that goes past a wipe only in the builds CI runs.
- Code an operation runs inside its wipe that is not the library's, `malloc` and `free` among them, counts toward its depth.

## Limits

- The search finds a secret only in a form it computes. It does not compute forms such as NTT-domain and Montgomery-scaled polynomials, bitsliced AES round keys, the Keccak state, SHA-256's working variables, safegcd's signed 62-bit limbs, intermediate ladder and point values, FORS secrets, or WOTS+ chain values below the top tree. ML-DSA's s1 and s2 have too few distinct byte values to search.
- It matches 8-byte windows, so a secret shorter than 8 bytes, such as TLS 1.2's 4-byte AES-GCM and AES-CCM salts or a draw that short, or one scattered in smaller pieces, goes unseen.
- Some secrets it does not compute: TLS 1.2's DHE `Z` and the DHE and ECDHE-PSK pre-master secrets, TLS 1.3's resumption secrets, a ticket's PSK, and the resumed early secret and binder key, which no log names, the hybrid groups' ML-KEM shared secret, Argon2's blocks past the first two of each lane, and the RSA encoded messages of CMS key transport. A draw counts as public when the bytes a TLS connection sent or the client's handshake messages hold it, or the CMS message does.
- It runs the library, not the commands: `genpkey`, `pkey`, `pkcs12`, `cms`, `enc`, and the rest read passphrases and keys in `oxi-ssl-cli`, which no case runs.
- It reads memory, not registers, and not kernel buffers such as the pipe the input came through.
- Each test runs once per CI job, on random input. A residue that appears on some inputs only, such as an SLH-DSA s set's leaf outside the 32 it samples, may need several runs to show.
- What a build leaves on the stack depends on the compiler and the target. The test runs in CI on Linux x86-64 for stable, 1.98, and x86-64-v3; macOS and Windows have no `/proc/<pid>/mem`.

## Rerunning

`cargo test -p oxi-ssl-conformance --test residue -- --nocapture` prints a line per case; add `--release` for the release build. The same command runs the stack depth checks; `python3 -I scripts/stack-depths.py` prints each operation's depth below its wipe in the three builds, from a scratch copy of the tree with the wipes emptied under `~/.cache/oxi-ssl-stack-depths`. To repeat the check that the search sees into a family, in a scratch copy of the tree, empty the body of `wipe_stack` in `crates/oxi-ssl-pkey/src/stack.rs`, `crates/oxi-ssl-hash/src/stack.rs`, `crates/oxi-ssl-symm/src/stack.rs`, `crates/oxi-ssl-pkcs/src/pkcs12/scheme.rs`, and `crates/oxi-ssl-tls/src/tls12/cbc.rs`, and run the release command there.
