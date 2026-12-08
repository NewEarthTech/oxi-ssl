# ML-KEM, ML-DSA and SLH-DSA test vectors

This is the reference for the files in `crates/oxi-ssl-conformance/vectors/{acvp,cctv,wycheproof}` that cover milestone M2. For each file it says what the file tests, what each field means, which FIPS 203, 204 or 205 function a test must call and in what argument order, and how the expected outcome is encoded. It also lists every quirk found while building the files. `scripts/vectors/pqc.sh` regenerates every file; `crates/oxi-ssl-conformance/tests/vectors_parse.rs` pins each file's record count and checks that its fields are present and decode.

Section numbers refer to FIPS 203 (August 2024), FIPS 204 (August 2024), FIPS 205 (August 2024) and NIST SP 800-230 ipd (April 2026).

## How the claims here were checked

Every claim about which function a vector feeds and what it expects was checked by running the vectors through small, throwaway Python models written from the FIPS text, standard library only, and not committed. The results were:

- ML-KEM: all 75 ACVP keyGen tests, all 165 plain and 261 `-tr1` encapDecap tests (the full upstream sets, before trimming) and every record of the 12 Wycheproof ML-KEM files matched.
- ML-DSA: all 75 ACVP keyGen tests, all 720 sigGen tests (plain and `-tr1`, before trimming), all 180 sigVer tests, and every record of the 9 Wycheproof ML-DSA files matched.
- SLH-DSA: all 120 plain keyGen tests, the 120 `-tr1` keyGen tests of the 12 FIPS 205 sets, the 24 sigGen and 42 sigVer tests of `SHA2-128s` and `SHAKE-128s` kept before the pre-hash cover (below) matched; the 19 tests the cover added were checked only by oxi-ssl's own tests. For the six SP 800-230 `-24` sets, all 42 kept sigVer tests matched. The 6 kept `-24` sigGen tests were checked in part: the randomizer R (the first n bytes of the signature) equals PRF_msg(SK.prf, PK.seed, M) and the signature verifies under the key. Their full signatures and the `-24` keyGen roots were not recomputed, because each needs the root of a 2^22-leaf XMSS tree, which is out of reach for a Python model; their key layout was checked. The 70 sigVer tests of the ten other FIPS 205 sets are checked by oxi-ssl's own test only.
- CCTV: the ML-KEM 10 000-test hashes and the ML-DSA 100-iteration and field-operation hashes were reproduced. The larger counts (1 000 000 for ML-KEM; 10 000 and 60 000 000 for ML-DSA) were not run.

## Conventions shared by all files

The `.kat` format is a sequence of records separated by blank lines. Each line is `key = value`, and `#` starts a comment. A record repeats its group's fields, so every record stands alone. Read records with `oxi_ssl_conformance::kat::load` and `Record::get`, `Record::bytes` and `Record::number`.

- Byte strings are hex. ACVP writes upper-case hex and CCTV and Wycheproof write lower case; `Record::bytes` accepts either.
- An empty value (`context = `) is an empty byte string, which is different from an absent field. ACVP leaves a field out where it does not apply (no `context` on the internal interface of the FIPS 205 sets, no `additionalRandomness` in deterministic groups), except in the SP 800-230 groups, where both are present and empty.
- Booleans are the strings `true` and `false`.
- Each file's header comments name the upstream file at its pinned commit and every trim applied, so a reader can always tell how many tests upstream had.

## Sources and pins

| Source | Pinned commit | License |
|---|---|---|
| [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) `gen-val/json-files` | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (release v1.1.0.44, 2026-12-01) | NIST software notice in the repository README: software by NIST employees is not subject to copyright protection in the United States; acknowledge NIST and mark changes. The repository has no LICENSE file. |
| [C2SP/CCTV](https://github.com/C2SP/CCTV) | `b88c4b206254ac543df240097e0f1fcc6a664821` | ML-KEM: CC0 1.0 (`ML-KEM/README.md`). ML-DSA: no license stated. |
| [C2SP/wycheproof](https://github.com/C2SP/wycheproof) `testvectors_v1` | `c0cfeee0654850a5f407628a00381e6e685227cd` | Apache License 2.0 |

ACVP's `internalProjection.json` mixes the inputs a test gives, the outputs it expects, and server metadata into one record. The converter keeps every field. The per-file sections below say which fields are inputs, which are expected outputs, and which are metadata that a test must not feed to the function. Every ACVP record also carries `tgId` and `tcId` (group and test numbers), `testType` (`AFT` for a known answer, `VAL` for a validation test) and `deferred` (always `false`); all three are metadata.

## What -tr1 means and which set to use

ACVP's specification (`src/ml-kem/sections/03-supported.adoc` and the matching ML-DSA file in usnistgov/ACVP) says "FIPS203-tr1 indicates a new test revision against the same standard". The revision does not change the algorithm; it changes what the server asks of an implementation:

- ML-KEM encapDecap `-tr1` adds `keyFormat` to decapsulation groups. With `seed` the decapsulation key is given as the seed (d, z) instead of the expanded dk. It also adds more decapsulation reasons (`m' mismatch`, `decrypt pass decapsulation fail`). ACVP-Server added it in v1.1.0.43, and it has been enabled on the production server since 2026-08-17.
- ML-DSA sigGen `-tr1` adds `keyFormat`: `expanded` signs with sk, `seed` signs with the 32-byte seed ξ. Its expanded groups repeat the plain FIPS204 groups.
- SLH-DSA `-tr1` (v1.1.0.44, 2026-12-01) adds the six SP 800-230 draft sets, `SLH-DSA-{SHA2,SHAKE}-{128,192,256}-24`. For the twelve FIPS 205 sets it caps messages at 256 bytes and requires a context of at least one byte. The SP 800-230 sets use 64-byte messages and an empty context. The ACVP specification repository does not yet document SLH-DSA `-tr1`; it runs on NIST's demo server only until SP 800-230 is final.

Recommendation: target `-tr1` for ML-KEM and ML-DSA, since it is what the production server runs and a superset of the plain set. For SLH-DSA, plain FIPS205 is the current production set and covers all twelve roadmap parameter sets. The `-24` sets are a draft outside the roadmap, so their files are here to keep the door open, not as a milestone requirement.

## ACVP: ML-KEM (FIPS 203)

Sizes (FIPS 203 §8, Table 3): ek is 800, 1184 or 1568 bytes; dk is 1632, 2400 or 3168 bytes; c is 768, 1088 or 1568 bytes for ML-KEM-512, -768 and -1024. Shared keys are 32 bytes.

### ML-KEM-keyGen-FIPS203.kat (75 records)

Tests key generation from fixed seeds. Every upstream test is kept: 25 per parameter set.

- Inputs: `parameterSet`, `d` (32 bytes), `z` (32 bytes).
- Expected: `ek`, `dk`.
- Call: `ML-KEM.KeyGen_internal(d, z)` (FIPS 203 §6.1, Algorithm 16), which returns (ek, dk) in that order.

### ML-KEM-encapDecap-FIPS203.kat (42 records) and ML-KEM-encapDecap-FIPS203-tr1.kat (84 records)

These test encapsulation, decapsulation and the two input checks of FIPS 203 §7. The `function` field selects the test:

| `function` | Inputs | Expected | Call |
|---|---|---|---|
| `encapsulation` | `ek`, `m` (32 bytes) | `c`, `k` | `ML-KEM.Encaps_internal(ek, m)` (§6.2, Algorithm 17), which returns (K, c): key first, ciphertext second |
| `decapsulation`, plain, or `-tr1` with `keyFormat = expanded` | `dk`, `c` | `k` | `ML-KEM.Decaps_internal(dk, c)` (§6.3, Algorithm 18) |
| `decapsulation`, `-tr1` with `keyFormat = seed` | `d`, `z`, `c` | `k` | dk = `KeyGen_internal(d, z)`.dk (§6.1), then `Decaps_internal(dk, c)` |
| `encapsulationKeyCheck` | `ek` | `testPassed` | the encapsulation key check of §7.2: the type check, then the modulus check `ByteEncode12(ByteDecode12(ek[0:384k])) = ek[0:384k]` (equation 7.1) |
| `decapsulationKeyCheck` | `dk` | `testPassed` | the decapsulation key type check and hash check of §7.3: `H(dk[384k:768k+32]) = dk[768k+32:768k+64]` (equation 7.2) |

How the outcome is encoded:

- Decapsulation always expects a key in `k`. For a valid ciphertext it is the shared key. For every invalid one (`modified ciphertext`, the `m' mismatch` reasons, `decrypt pass decapsulation fail`) it is the implicit-rejection key K̄ = J(z ‖ c) from Algorithm 18 line 7. Decapsulation never reports failure (§6.3), so a test compares `k` and nothing else.
- On plain decapsulation records, `testPassed` and `reason` describe the ciphertext (`false` for a modified one); they are metadata. A test that treated `testPassed = false` as "decapsulation must fail" would be wrong. `-tr1` decapsulation records have no `testPassed`.
- The key checks expect `testPassed`: `true` for a key that passes, `false` for `noisy linear system values too large` (a coefficient of t̂ at or above q, caught by the modulus check) and `modified H` (caught by the hash check).
- Metadata to ignore: `dk` on encapsulation and encapsulationKeyCheck records, `ek` on decapsulation and decapsulationKeyCheck records, and `d` and `z` on `expanded` decapsulation records.

Trim: two tests of each group for each `reason` (`--limit 2 --per reason`); encapsulation groups have no reason, so they keep two tests each. Every group and every reason survives.

## ACVP: ML-DSA (FIPS 204)

Sizes (FIPS 204 §4, Table 2): pk is 1312, 1952 or 2592 bytes; sk is 2560, 4032 or 4896 bytes; signatures are 2420, 3309 or 4627 bytes for ML-DSA-44, -65 and -87.

### ML-DSA-keyGen-FIPS204.kat (75 records)

Every upstream test is kept: 25 per parameter set.

- Input: `seed` (ξ, 32 bytes).
- Expected: `pk`, `sk`.
- Call: `ML-DSA.KeyGen_internal(ξ)` (FIPS 204 §6.1, Algorithm 6), which returns (pk, sk).

### ML-DSA-sigGen-FIPS204.kat (51 records) and ML-DSA-sigGen-FIPS204-tr1.seed.kat (51 records)

Tests signing. The group fields choose how the signed string reaches `ML-DSA.Sign_internal(sk, M′, rnd)` (§6.2, Algorithm 7):

- Key: `sk`. In the `-tr1` file every group has `keyFormat = seed`: the key is `seed`, and the test must first run `KeyGen_internal(seed)` (§6.1) and sign with the resulting sk. The `sk` field there is that expansion, given as metadata; it matched in every test.
- `rnd`: present when `deterministic = false`. When `deterministic = true` it is absent, and rnd is 32 zero bytes (§3.4; Algorithm 2 line 5).
- `signatureInterface = external`, `preHash = pure`: inputs `message` and `context`. M′ = `0x00 ‖ len(ctx) ‖ ctx ‖ M`, the construction of `ML-DSA.Sign(sk, M, ctx)` (§5.2, Algorithm 2 line 10). `context` may be empty.
- `signatureInterface = external`, `preHash = preHash`: inputs `message`, `context` and `hashAlg`. M′ = `0x01 ‖ len(ctx) ‖ ctx ‖ OID ‖ PH(M)`, the construction of `HashML-DSA.Sign(sk, M, ctx, PH)` (§5.4.1, Algorithm 4 lines 10 to 23).
- `signatureInterface = internal`, `externalMu = false`: input `message`, which is M′ itself.
- `signatureInterface = internal`, `externalMu = true`: input `mu`, the 64-byte μ. It replaces line 6 of Algorithm 7, which says μ "may optionally be computed in a different cryptographic module". There is no `message`.
- Expected: `signature`.
- Metadata: `pk` (the matching public key), `cornerCase` (`none` in every kept test), and `hashAlg = none` outside pre-hash groups.

The pre-hash `hashAlg` values and their OIDs: every OID is the DER encoding `06 09 60 86 48 01 65 03 04 02 xx`, with arc xx = 1 for SHA2-256, 2 SHA2-384, 3 SHA2-512, 4 SHA2-224, 5 SHA2-512/224, 6 SHA2-512/256, 7 SHA3-224, 8 SHA3-256, 9 SHA3-384, 10 SHA3-512, 11 SHAKE-128 and 12 SHAKE-256. PH for SHAKE-128 is a 256-bit output and for SHAKE-256 a 512-bit output. FIPS 204 Algorithm 4 spells out only SHA-256, SHA-512 and SHAKE128 and allows other approved hash functions (§5.4); the other arcs come from NIST's object registry and were confirmed by the passing vectors.

Trim: two tests of every group. The `-tr1` expanded groups repeat the plain groups, so the `-tr1` file keeps only its seed groups (`--group keyFormat=seed`). Two tests per group leave some pre-hash functions out, so each file also keeps the first test of each `hashAlg` the trim missed (`--cover hashAlg`): three more records, all in ML-DSA-44 groups (19 records for ML-DSA-44, 16 each for -65 and -87), and every one of the 12 OIDs is tested.

### ML-DSA-sigVer-FIPS204.kat (63 records)

Tests verification. The inputs follow the sigGen rules above: `pk`, `signature`, and either `message` and `context` (plus `hashAlg` for pre-hash), or `message` as M′, or `mu`.

- Call: `ML-DSA.Verify(pk, M, σ, ctx)` (§5.3, Algorithm 3), `HashML-DSA.Verify(pk, M, σ, ctx, PH)` (§5.4.1, Algorithm 5), or `ML-DSA.Verify_internal(pk, M′, σ)` (§6.3, Algorithm 8), with μ supplied directly when `externalMu = true`.
- Expected: `testPassed`, `true` or `false`.
- `reason` names the change made: `valid signature and message`, `modified message`, `modified signature - z`, `modified signature - hint` and `modified signature - commitment`. It is metadata, as is `sk`.

Trim: one test of each group for each `reason`, plus the first passing test of each `hashAlg` not yet kept (`--cover hashAlg`): 20, 21 and 22 records for ML-DSA-44, -65 and -87. Upstream has passing pre-hash tests for only six functions (SHA2-224, SHA2-256, SHA2-512, SHA3-224, SHA3-256 and SHAKE-256), and all six are kept; every sigGen record above also verifies, which covers the other six.

## ACVP: SLH-DSA (FIPS 205)

Key layout (FIPS 205 §9.1, Figures 15 and 16): PK = PK.seed ‖ PK.root (2n bytes), SK = SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root (4n bytes). Signature sizes are in Table 2 of §11 (7856 bytes for the 128s sets up to 49 856 for 256f).

### SLH-DSA-keyGen-FIPS205.kat (120 records) and SLH-DSA-keyGen-FIPS205-tr1.kat (150 records)

Every upstream test is kept: 10 per parameter set, for 12 sets in the plain file and 15 (the 12 plus three `-24` sets) in `-tr1`.

- Inputs: `skSeed`, `skPrf`, `pkSeed`, each n bytes.
- Expected: `sk`, `pk`.
- Call: `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` (FIPS 205 §9.1, Algorithm 18), which returns (SK, PK): private key first.
- Quirk: upstream names the `-tr1` file `InternalProjection.json`, with a capital I, so the script passes `--file InternalProjection.json`.

### SLH-DSA-sigGen-FIPS205.SHA2-128s.kat and .SHAKE-128s.kat (21 and 20 records)

Tests signing; each file holds every group of one parameter set.

- Inputs: `sk`, `message`, and depending on the group, `context`, `hashAlg` and `additionalRandomness` (n bytes).
- Expected: `signature`.
- Metadata: `pk`.
- `signatureInterface = internal`: call `slh_sign_internal(M, SK, addrnd)` (§9.2, Algorithm 19) with M = `message`. Note the argument order: message first, then the key.
- `signatureInterface = external`, `preHash = pure`: `slh_sign(M, ctx, SK)` (§10.2.1, Algorithm 22), where M′ = `0x00 ‖ len(ctx) ‖ ctx ‖ M`.
- `signatureInterface = external`, `preHash = preHash`: `hash_slh_sign(M, ctx, PH, SK)` (§10.2.2, Algorithm 23), where M′ = `0x01 ‖ len(ctx) ‖ ctx ‖ OID ‖ PH(M)`, with the same OIDs and output lengths as ML-DSA above. Algorithm 23 spells out SHA-256, SHA-512, SHAKE128 and SHAKE256 and allows others; the vectors also use SHA2-224, SHA2-384, SHA2-512/224, SHA2-512/256 and SHA3.
- `deterministic = true`: there is no `additionalRandomness`, and opt_rand = PK.seed (Algorithm 19 line 2). `deterministic = false`: addrnd = `additionalRandomness`.

Trim, and why: a single SLH-DSA signature is 7 to 50 KB, so two tests of all 72 upstream signing groups would take about 30 MB. These two files keep every signing mode (2 interfaces × pure and pre-hash × deterministic or hedged) for the smallest set of each hash family, two tests each, and the first test of each `hashAlg` those leave out (`--cover hashAlg`), so all 12 pre-hash functions sign in each file.

### SLH-DSA-sigGen-FIPS205-tr1.internal.kat (18 records)

One deterministic internal-interface signature for each of the 18 `-tr1` parameter sets, so every FIPS 205 set and every `-24` set signs at least once. Call `slh_sign_internal(M, SK)` with opt_rand = PK.seed, as above. In the six `-24` records, `context` and `additionalRandomness` are present but empty and must be ignored; the twelve FIPS 205 records leave them out.

### SLH-DSA-sigVer-FIPS205.SHA2-128s.kat, .SHAKE-128s.kat (22 records each), and -tr1.SHA2-128-24.kat, -tr1.SHAKE-128-24.kat (21 records each)

Tests verification.

- Inputs: `pk`, `message`, `signature`, and per group `context` and `hashAlg`.
- Call: `slh_verify_internal(M, SIG, PK)` (§9.3, Algorithm 20), `slh_verify(M, SIG, ctx, PK)` (§10.3, Algorithm 24) or `hash_slh_verify(M, SIG, ctx, PH, PK)` (§10.3, Algorithm 25), following the same interface rules as signing. Note the argument order again: message, signature, (context, PH,) key.
- Expected: `testPassed`.
- `reason` is one of: `valid signature and message`, `modified message`, `modified signature - R`, `modified signature - SIGFORS`, `modified signature - SIGHT`, `invalid signature - too large` and `invalid signature - too small`. The last two must fail the length check on line 1 of Algorithm 20.
- Metadata: `reason`, `sk`, and `additionalRandomness` (present on every record, sometimes empty).

Trim: one test of each group for each reason, for the smallest set of each FIPS 205 family and each SP 800-230 family. The two FIPS 205 files also keep the first passing test of each `hashAlg` not yet kept (`--cover hashAlg`). Upstream has passing pre-hash tests for only two functions per set (SHA2-256 and SHA3-256 for SHA2-128s, SHA2-512/224 and SHA3-224 for SHAKE-128s), and both are kept.

### SLH-DSA-sigVer-FIPS205.{SHA2,SHAKE}-{128f,192s,192f,256s,256f}.kat (7 records each)

The ten other FIPS 205 sets, so every set verifies an ACVP signature. Each file keeps one test of each of the seven reasons from the set's external pure group, whose `slh_verify` (Algorithm 24) builds M′ and runs `slh_verify_internal`. The modifications reach what changes from set to set: the FORS trees (k, a), the hypertree (d, h′) and the two length bounds. The internal and pre-hash interfaces do not depend on the set, and the two 128s files above check them for each hash family. All three groups of every set at one test per reason would take about 13 MB; these ten take 4.8 MB. The source, `SLH-DSA-sigVer-FIPS205/internalProjection.json` at the pinned commit, has sha256 `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0`.

| File | sha256 |
|---|---|
| SLH-DSA-sigVer-FIPS205.SHA2-128f.kat | `85290672d749310071f07a25eace024a36b39a4e90bb2d31a2f6c9de2651f152` |
| SLH-DSA-sigVer-FIPS205.SHA2-192s.kat | `41ddf4437ba2d296d08638d66d3e56ba7ccf4368fde66ba5cbc7552e7ee0268e` |
| SLH-DSA-sigVer-FIPS205.SHA2-192f.kat | `dd2b1ddb75faa6b1c38f9f79c19ee7809f347167639ea98b3434571419cb0aad` |
| SLH-DSA-sigVer-FIPS205.SHA2-256s.kat | `58884ad06e4f6bdd1e527e99afeed73fcd636cf14639718fbb4c6cbb5a148bf3` |
| SLH-DSA-sigVer-FIPS205.SHA2-256f.kat | `261aed388e490b264904f42b0b10ecc6244fc8ee94cb63c1136aea7076e54d84` |
| SLH-DSA-sigVer-FIPS205.SHAKE-128f.kat | `0551fe55cc2ffab76b1eda584a3dc0a222575d28da735b72ef6fa938182912e6` |
| SLH-DSA-sigVer-FIPS205.SHAKE-192s.kat | `fe28f3f19e71c83a4d616cc79908feb7a12fd2e6f14498eb7e0767ebb8ce27ce` |
| SLH-DSA-sigVer-FIPS205.SHAKE-192f.kat | `4d9e029ead7561eb9ffd2539d148672dc8c47f8d2fa3c8293cdf73bbcc93ad98` |
| SLH-DSA-sigVer-FIPS205.SHAKE-256s.kat | `3e8c35e020bf1605a765b118dc02c5c9716037179313919ca63ce8d053381a73` |
| SLH-DSA-sigVer-FIPS205.SHAKE-256f.kat | `87f25d3871ecd7adea830d390f7065ad0cc0c7914aca3692732419549c5f5baf` |

### The SP 800-230 `-24` sets

SP 800-230 ipd §2.1, Table 1 gives the parameters, which slot into FIPS 205 unchanged (the same algorithms, with the §11.1 SHAKE and §11.2 SHA2 instantiations):

| Set | n | h | d | h′ | a | k | lg_w | m | pk | sig |
|---|---|---|---|---|---|---|---|---|---|---|
| SLH-DSA-{SHA2,SHAKE}-128-24 | 16 | 22 | 1 | 22 | 24 | 6 | 2 | 21 | 32 | 3856 |
| SLH-DSA-{SHA2,SHAKE}-192-24 | 24 | 21 | 1 | 21 | 25 | 9 | 3 | 32 | 48 | 7752 |
| SLH-DSA-{SHA2,SHAKE}-256-24 | 32 | 21 | 1 | 21 | 25 | 12 | 2 | 41 | 64 | 14 944 |

What an implementation that hard-codes FIPS 205 Table 2 will trip on:

- lg_w is 2 or 3, not 4. So w = 4 or 8, and len1 = ⌈8n / lg_w⌉ and len2 = ⌊log2(len1 (w − 1)) / lg_w⌋ + 1 must be computed (FIPS 205 §5, equations 5.1 to 5.3).
- d = 1, so the hypertree is a single XMSS tree and idx_tree takes 0 bytes of the digest (Algorithm 19 line 7).
- A key may sign at most 2^24 messages (SP 800-230 §3).
- Key generation builds a tree of 2^21 or 2^22 leaves, so it is slow.

## C2SP CCTV

### ML-KEM: what to know first

Every CCTV ML-KEM vector except `strcmp` and `modulus` was generated with the FIPS 203 initial public draft's key generation, (ρ, σ) = G(d), not with FIPS 203 Algorithm 13 line 1, (ρ, σ) = G(d ‖ k). The domain-separation byte k was added in the final standard (FIPS 203 Appendix C.2). The matrix index order is the final standard's, not the draft's. Because of this, a FIPS 203 implementation cannot reproduce those vectors unless it exposes the draft key generation. The affected records carry `kpkeKeyGen = G(d)` to say so. The confirming check: CCTV's intermediate-value file has ρ = SHA3-512(d)[0:32], without the k byte. CCTV last changed these files in January 2024.

### ML-KEM-accumulated.kat (6 records)

Fields: `parameterSet`, `kpkeKeyGen = G(d)`, `iterations` (10 000 or 1 000 000) and `hash` (32 bytes).

The procedure, from `ML-KEM/README.md` and reproduced for 10 000 iterations:

1. Create one SHAKE128 instance with no input; it is the random source, and every read continues the same stream. Its first 16 bytes are `7f9c2ba4e88f827d616045507605853e`.
2. Create a second SHAKE128 instance, the accumulator.
3. For each iteration:
   - Read d (32 bytes), z (32 bytes) and m (32 bytes) from the source.
   - (ek, dk) = KeyGen_internal(d, z).
   - (K, c) = Encaps_internal(ek, m).
   - Check that Decaps_internal(dk, c) = K.
   - Read a random ciphertext c′ of the ciphertext length from the source, and compute K′ = Decaps_internal(dk, c′), the implicit-rejection key.
   - Absorb ek, dk, c, K and K′, in that order, into the accumulator.
4. Read 32 bytes from the accumulator. That is `hash`.

Because of the draft key generation, a FIPS 203 implementation will not match these hashes. The same procedure under final FIPS 203 gives the following values. They were computed for this document, not published upstream:

| Set | 100 | 1 000 | 10 000 |
|---|---|---|---|
| ML-KEM-512 | `449120c6e320ef3e9fbfa2316e5f2d2e1e6dd37d8ff5d086d5d2db7d42aff0a1` | `9144b1054d29546b0f7fdd2e48dbb6d68c573dd468845c5e97eb2dba77a8f1e9` | `705dcffc87f4e67e35a09dcaa31772e86f3341bd3ccf1e78a5fef99ae6a35a13` |
| ML-KEM-768 | `8d65b902f28edc683cebee2872962fd165a4d197c9e24ec74caa4470270df0b7` | `5706194c22e3e0977b570e636de7364abce0609b341433cc4eb48062080b7c76` | `f959d18d3d1180121433bf0e05f11e7908cf9d03edc150b2b07cb90bef5bc1c1` |
| ML-KEM-1024 | `c3ffe9ebecfa479c142656cbfbc6417efa05b77e994fe538eef4daed166363df` | `df23d235ef494a38b2de2deda2704bb1312dd88ef6987ec4fc6f08fe5963ed7f` | `e3bf82b013307b2e9d47dde791ff6dfc82e694e6382404abdb948b908b75bad5` |

An independent final-FIPS-203 anchor is Go's `crypto/mlkem` `TestAccumulated` (golang/go, `src/crypto/mlkem/mlkem_test.go`). Its ML-KEM-768 procedure differs in order:

1. Read a 64-byte seed (d ‖ z) and absorb ek.
2. Read m (32 bytes), encapsulate, and absorb c and K.
3. Check decapsulation.
4. Read a random ciphertext and absorb its decapsulated key.

Its published hashes, `1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415` after 100 iterations and `8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc` after 10 000, were both reproduced by the same model. That is the evidence the final-mode model, and so the table above, is right. Both hashes are good additions to the ML-KEM-768 tests.

### ML-KEM-modulus.kat (58 records)

Fields: `parameterSet`, `line` (line number in CCTV's `modulus/<set>.txt.gz`), `position` (index of the bad coefficient across the k polynomials), `value` (that coefficient, from 3329 to 4095), `ek`, and `result = invalid`.

Each ek has exactly one coefficient of t̂ that is at least q. Pass `ek` to the encapsulation key check of FIPS 203 §7.2: the modulus check (equation 7.1) must reject it.

The selection keeps keys whose bad coefficient is the first or last of its polynomial, or equals q or 4095. Upstream has every position and value (several thousand keys per set). All 58 kept keys were checked to fail the modulus check.

### ML-KEM-strcmp.kat (3 records)

Fields: `parameterSet`, `dk`, `c`, `K`.

The ciphertext differs from its re-encryption only after a zero byte, so an implementation that compares the two with a C-string comparison would wrongly accept it (CCTV `ML-KEM/README.md`). Call `Decaps_internal(dk, c)` (FIPS 203 §6.3) and expect `K`, which is the implicit-rejection key of Algorithm 18 line 7. These vectors use the final key generation and are valid under FIPS 203.

### ML-KEM-unluckysample.kat (3 records)

Fields: `parameterSet`, `kpkeKeyGen = G(d)`, and the vector's own fields (seed, ek, dk, m, c, K and the intermediate names CCTV uses).

The matrix seed ρ makes SampleNTT (FIPS 203 §4.2.2, Algorithm 7) for Â[0][0] (seed ρ ‖ 0 ‖ 0) read more than 575 bytes of SHAKE128, which CCTV's README puts at probability 2^-38. An implementation that draws a fixed number of bytes needs at least 704 for a 2^-128 failure chance (same README; FIPS 203 Appendix B, Table 4, gives the loop limits). The keys come from the draft key generation, so `KeyGen_internal` will not reproduce `ek` and `dk`. Encapsulation and decapsulation still work under FIPS 203 and still exercise the long sampling, because ρ is carried in ek:

- `Encaps_internal(ek, m)` returns `K` and `c`.
- `Decaps_internal(dk, c)` returns `K`.
- dk passes the §7.3 hash check.

Test those calls, not key generation.

### ML-DSA-accumulated.kat (9 records)

Fields: `parameterSet`, `iterations` (100, 10 000 or 60 000 000), `hash`.

The procedure, from `ML-DSA/accumulated/README.md` and reproduced for 100 iterations of all three sets:

1. Create two SHAKE128 instances with no input: the source s and the accumulator a.
2. For each iteration:
   - Read a 32-byte seed from s.
   - Compute (pk, sk) = KeyGen_internal(seed) (FIPS 204 Algorithm 6), and absorb pk into a.
   - Sign the empty message with an empty context, deterministically: rnd = 32 zero bytes and M′ = `0x00 0x00` (Algorithm 2). Absorb the signature into a.
   - Check that the signature verifies.
3. Read 32 bytes from a. That is `hash`.

These vectors use the final FIPS 204, with no draft caveat.

### ML-DSA-field-accumulated.kat (1 record)

Fields: `q = 8380417`, `hash`.

For every r from 0 to q − 1, write twelve values into one SHAKE128 instance. Each value is written as ASCII decimal followed by `\n`. In order, the values are:

1. r mod± q.
2. |r mod± q|.
3. r1 from Power2Round(r).
4. r0 from Power2Round(r), reduced mod q.
5. For γ2 = (q − 1)/88: HighBits(r), UseHint(1, r), LowBits(r) and |LowBits(r)|.
6. For γ2 = (q − 1)/32: the same four.

`hash` is 32 bytes read from the instance. These are the FIPS 204 §7.4 functions (Algorithms 35 to 40). The hash was reproduced.

## C2SP Wycheproof

Every Wycheproof record carries:

- `algorithm` and `type`, the test type, which chooses the call.
- `source.name` and `source.version`, naming where the test came from (for example `CCTV/strcmp`, `FIPS 203`).
- `tcId` and `comment`. A few records have no `comment`.
- `result`: `valid` or `invalid`. No kept test is `acceptable`.
- `flags`: space-separated names, possibly empty. The file header defines every flag with its bug type, as `# flag Name (BUGTYPE): description`.

An implementation passes a test when it produces the expected values for `valid` and rejects for `invalid`. "Rejects" means the input check or length check that the flags name; it never means "returns a different key". The DER and PKCS #8 key fields (`publicKeyDer`, `privateKeyPkcs8`) were dropped, because they repeat the raw keys in every record and are not M2 material.

Trim: a family is a run of tests in one group with the same result, the same flags and the same comment once its digit runs are ignored. The converter keeps the first and last test of each family, so for example "modified at byte 0" and "byte 1087" survive and the bytes in between do not. Without the trim the Wycheproof files would total about 25.6 MB.

Wycheproof has no SLH-DSA vectors at the pinned commit.

### mlkem_{512,768,1024}_test.kat (27 records each), type MLKEMTest

- Inputs: `seed` (64 bytes = d ‖ z) and `c`.
- Expected: `K`. `ek` is also given, to check key generation; it is absent where the seed has the wrong length.
- Call: (ek, dk) = `KeyGen_internal(seed[0:32], seed[32:64])` (FIPS 203 §6.1), then `Decaps_internal(dk, c)` (§6.3).
- `invalid`: a seed that is not 64 bytes ("Private key too short/long"), or a ciphertext of the wrong length ("Ciphertext too short/long", the §7.3 ciphertext type check).
- Modified, bit-flipped and random ciphertexts are `valid`: their `K` is the implicit-rejection key. The `Strcmp` cases also come from CCTV.

### mlkem_{512,768,1024}_encaps_test.kat (19 records each), type MLKEMEncapsTest

- Inputs: `ek` and `m`.
- Expected: `c` and `K`. Both are empty for `invalid` tests.
- Call: the §7.2 encapsulation key check, then `Encaps_internal(ek, m)` (§6.2).
- `invalid`: a public key that is too short, too long or not reduced, and the `ModulusOverflow` keys. A test passes when the check rejects the key.

### mlkem_{512,768,1024}_keygen_seed_test.kat (2 records each), type MLKEMKeyGen

- Input: `seed` (d ‖ z).
- Expected: `ek` and `dk`.
- Call: `KeyGen_internal(seed[0:32], seed[32:64])`.

### mlkem_{512,768,1024}_semi_expanded_decaps_test.kat (9 records each), type MLKEMDecapsValidationTest

- Inputs: `dk` (the expanded key, 768k + 96 bytes) and `c`.
- Expected: `K`, present only for `valid` tests. `ek` is metadata, a copy of the key embedded in dk.
- Call: the §7.3 decapsulation input check, then `Decaps_internal(dk, c)`.
- `invalid`: a ciphertext or key of the wrong length, and a dk whose hash check fails ("corrupted hash", "corrupted embedded encapsulation key").
- The `MalleableCiphertext` cases are `valid`: they catch a re-encryption comparison that skips a byte.

### mldsa_{44,65,87}_sign_seed_test.kat (54, 69 and 69 records), type MlDsaSign

- Inputs:
  - `privateSeed`, the 32-byte ξ.
  - Either `msg` and optional `ctx` (absent means empty), or, for tests flagged `Internal`, only `mu`.
  - `rnd`, only on the `Randomized` test. Absent means 32 zero bytes.
- Expected: `publicKey` and `sig`.
- Call: `KeyGen_internal(privateSeed)` (FIPS 204 §6.1) to get (pk, sk), and check pk. Then `Sign_internal(sk, 0x00 ‖ len(ctx) ‖ ctx ‖ msg, rnd)` (§5.2, §6.2), or `Sign_internal` with μ = `mu` for `Internal` tests.
- Where both `msg` and `mu` are present, `mu` = H(tr ‖ M′, 64) with tr = H(pk, 64) (Algorithm 7 line 6; Algorithm 6 computes tr). It is given for external-μ interfaces and was checked to match.
- `invalid`: a seed of the wrong length (`IncorrectPrivateKeyLength`) and a context over 255 bytes (`InvalidContext`, Algorithm 2 line 1).
- The `ManySteps` and `BoundaryCondition` tests are valid signatures that hit long rejection-sampling runs and edge values of Power2Round, HighBits and LowBits; their comments say which.

### mldsa_{44,65,87}_sign_noseed_test.kat (41, 42 and 42 records), type MlDsaSign

These are the same tests with the expanded private key in `privateKey` (FIPS 204 §7.2 skEncode format) instead of the seed. Upstream's `doc/mldsa.md` says they are for semi-expanded key import, and seed-only implementations can skip them.

- `invalid`: a key of the wrong length, and `InvalidPrivateKey` (an s1 or s2 coefficient outside [−η, η]).
- FIPS 204 §7.2 warns that skDecode can return out-of-range values on malformed input and should only run on trusted input. Wycheproof expects an importer to reject such a key.

### mldsa_{44,65,87}_verify_test.kat (80, 79 and 81 records), type MlDsaVerify

- Inputs: `publicKey`, `msg`, optional `ctx` and `sig`.
- Expected: `result`.
- Call: `ML-DSA.Verify(pk, msg, sig, ctx)` (§5.3, Algorithm 3).
- `invalid` flags and the rules they test:
  - `IncorrectPublicKeyLength` and `IncorrectSignatureLength`: §3.6.2 requires false for any other length.
  - `InvalidContext`.
  - `InvalidHintsEncoding`: HintBitUnpack returns ⊥ (§7.1, Algorithm 21).
  - `InfinityNormViolation`: ‖z‖∞ ≥ γ1 − β (Algorithm 8 line 13).
  - `ModifiedSignature`.
- `ValidSignature` tests must verify, including those flagged `ZeroPublicKey` (FIPS 204 does not reject a zero t1) and `InvalidPrivateKey` (made with a bad key the verifier cannot see).
- ML-DSA-87 adds two `MissingReduction` tests. They catch a verifier whose inverse NTT overflows a 32-bit accumulator.

## Files, record counts and sizes

| File | Records | Size |
|---|---|---|
| acvp/ML-KEM-keyGen-FIPS203.kat | 75 | 544 KB |
| acvp/ML-KEM-encapDecap-FIPS203.kat | 42 | 344 KB |
| acvp/ML-KEM-encapDecap-FIPS203-tr1.kat | 84 | 752 KB |
| acvp/ML-DSA-keyGen-FIPS204.kat | 75 | 860 KB |
| acvp/ML-DSA-sigGen-FIPS204.kat | 51 | 1212 KB |
| acvp/ML-DSA-sigGen-FIPS204-tr1.seed.kat | 51 | 1232 KB |
| acvp/ML-DSA-sigVer-FIPS204.kat | 63 | 1584 KB |
| acvp/SLH-DSA-keyGen-FIPS205.kat | 120 | 68 KB |
| acvp/SLH-DSA-keyGen-FIPS205-tr1.kat | 150 | 84 KB |
| acvp/SLH-DSA-sigGen-FIPS205.SHA2-128s.kat | 21 | 484 KB |
| acvp/SLH-DSA-sigGen-FIPS205.SHAKE-128s.kat | 20 | 480 KB |
| acvp/SLH-DSA-sigGen-FIPS205-tr1.internal.kat | 18 | 728 KB |
| acvp/SLH-DSA-sigVer-FIPS205.SHA2-128s.kat | 22 | 528 KB |
| acvp/SLH-DSA-sigVer-FIPS205.SHAKE-128s.kat | 22 | 516 KB |
| acvp/SLH-DSA-sigVer-FIPS205.SHA2-{128f,192s,192f,256s,256f}.kat | 7 each | 284, 296, 544, 476, 740 KB |
| acvp/SLH-DSA-sigVer-FIPS205.SHAKE-{128f,192s,192f,256s,256f}.kat | 7 each | 300, 312, 556, 480, 732 KB |
| acvp/SLH-DSA-sigVer-FIPS205-tr1.SHA2-128-24.kat | 21 | 172 KB |
| acvp/SLH-DSA-sigVer-FIPS205-tr1.SHAKE-128-24.kat | 21 | 172 KB |
| cctv/ML-KEM-accumulated.kat | 6 | 4 KB |
| cctv/ML-KEM-modulus.kat | 58 | 148 KB |
| cctv/ML-KEM-strcmp.kat | 3 | 24 KB |
| cctv/ML-KEM-unluckysample.kat | 3 | 32 KB |
| cctv/ML-DSA-accumulated.kat | 9 | 4 KB |
| cctv/ML-DSA-field-accumulated.kat | 1 | 4 KB |
| wycheproof/mlkem_{512,768,1024}_test.kat | 27 each | 88, 120, 160 KB |
| wycheproof/mlkem_{512,768,1024}_encaps_test.kat | 19 each | 52, 72, 96 KB |
| wycheproof/mlkem_{512,768,1024}_keygen_seed_test.kat | 2 each | 12, 16, 20 KB |
| wycheproof/mlkem_{512,768,1024}_semi_expanded_decaps_test.kat | 9 each | 60, 88, 116 KB |
| wycheproof/mldsa_{44,65,87}_sign_seed_test.kat | 54, 69, 69 | 396, 708, 960 KB |
| wycheproof/mldsa_{44,65,87}_sign_noseed_test.kat | 41, 42, 42 | 496, 744, 960 KB |
| wycheproof/mldsa_{44,65,87}_verify_test.kat | 80, 79, 81 | 612, 840, 1172 KB |

Totals: acvp 9.5 MB, cctv 220 KB, wycheproof 7.7 MB, about 17 MB in all. To get under a 12 MB budget, these are the largest cuts that lose the least, in order:

1. Drop the Wycheproof `sign_noseed` files (about 2.2 MB; seed-only implementations skip them anyway).
2. Keep one ACVP ML-DSA test per group instead of two (about 1.2 MB).
3. Keep only ML-DSA-44 from Wycheproof sign and verify (about 2.5 MB).

Each is one line in `scripts/vectors/pqc.sh`.
