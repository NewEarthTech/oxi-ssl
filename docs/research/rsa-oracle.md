# RSA: what OpenSSL 4.1.1 and 3.5.10 do that no document says

Every behavior below was found by running the two oracle binaries, and both releases agree on all of them unless a line says otherwise. `crates/oxi-ssl-conformance/tests/rsa_oracle.rs` checks most of them on every run, against each oracle in `OXI_SSL_ORACLES`; the rest are recorded in `oxi_ssl::pkey::rsa`'s documentation and unit tests. In the commands, `O` is the oracle binary, and keys are written with `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:BITS -pkeyopt rsa_keygen_pubexp:E`.

## Key generation

- **Sizes.** 512 bits is the minimum (511 fails with "key size too small"). The maximum is unconfirmed: a 16385-bit request ran past a 60-second timeout without output. `oxi_ssl::pkey::rsa` refuses to generate above 16384 bits, the largest modulus a public operation accepts.
- **Which path, and which `d`.** With at least 2048 bits and `e >= 65537`, the generator follows FIPS 186-5 Appendix A.1.6: an odd size is rounded down (2049 and 3073 give 2048- and 3072-bit keys, 3071 gives 3070), both primes have half the bits, and `d = e^-1 mod lcm(p - 1, q - 1)`. Otherwise (below 2048 bits, or `e` below 65537) the key has exactly the bits asked for, `p` is one bit longer than `q` when the size is odd, and `d = e^-1 mod (p - 1)(q - 1)`. EVP_PKEY-RSA(7) names the A.1.6 path but not the rounding or the other path's `d`. Shown by generating keys at 2047, 2048, 2049, and 3071 bits with `e` of 3, 65535, 65537, and `2^256 + 1`, then comparing `d` from `O rsa -noout -text` with both inverses in Python.
- **Ordering.** Every generated key has `p > q`.
- **Exponents.** `e` must be odd and at least 3: 1, 2, and 65536 fail with "pub exponent out of range", and 3 and 5 work. There is no upper bound: `e = 2^2049 + 1` gives a 2048-bit key with `e > n`, which `O rsa -check` calls ok and which signs, though no public operation will accept it (below).
- **`O genpkey -outform DER`** writes PKCS#8 in 4.1.1 and a bare PKCS#1 `RSAPrivateKey` in 3.5.10.

## Public operations (verification)

These are checks of the public operation, not of key import: `O pkey -pubin -text` loads every key here, and the verify fails.

- An even modulus fails ("no inverse"). A modulus over 16384 bits fails ("modulus too large"); 16384 bits works. There is no minimum size.
- `e >= n` fails ("bad e value"); `e = n - 2` works. With a modulus over 3072 bits, an `e` over 64 bits fails ("bad e value"): a 64-bit `e` works at 3073 and 4096 bits, a 65-bit one fails, and at 3072 bits a 301-bit `e` works. So `O genpkey` makes 4096-bit keys with a 65-bit `e` that it signs with and cannot verify: `O pkeyutl -verify` on such a key's own signature fails with "bad e value".
- `e` of 0, 1, 2, or 65536 loads, and with `e = 1` the PKCS#1 encoding is its own valid signature.
- A signature that is not exactly the modulus length fails ("wrong signature length"), and one at or above `n` fails ("data too large for modulus"). That holds for a signature whose first byte is 00: without that byte, or with a second one, it fails.

## PKCS#1 v1.5

- Verification is strict: only the exact encoding the key would sign passes. A DigestInfo without its NULL, a NULL with content, long-form DER lengths, a trailing byte, another hash's OID, block type 0 or 2, a non-FF padding byte, a nonzero leading byte, an FF separator, and 7 bytes of padding all fail.
- Every DigestInfo, SHA-3 included, carries NULL parameters (`O pkeyutl -verifyrecover -pkeyopt rsa_padding_mode:pkcs1` shows them).
- `digest:` accepts MD5, SHA-1, SHA-2 (all six), SHA-3 (all four), SM3, RIPEMD-160, and MD5-SHA1. SHAKE128 and SHAKE256 fail with "digest not allowed", for PKCS#1 v1.5 and PSS alike; MD4 and MDC2 are unsupported. SHA2-256/192, BLAKE2B-512, BLAKE2S-256, and KECCAK-224 to KECCAK-512 fail earlier, at `-pkeyopt digest:` ("Can't set parameter"), so both releases refuse them for signing and verifying, under PKCS#1 v1.5 and PSS, and as `rsa_mgf1_md`, though OAEP takes all seven (below). oxi-ssl refuses them in the same places with `UnsupportedDigest`, and `rsa_oracle.rs` checks each refusal both ways, verifying a PSS signature that would be valid under the refused hash.
- MD5 and RIPEMD-160 are signed in their DigestInfo, `30 20 30 0c 06 08 2a 86 48 86 f7 0d 02 05 05 00 04 10` (1.2.840.113549.2.5) and `30 21 30 09 06 05 2b 24 03 02 01 05 00 04 14` (1.3.36.3.2.1), and MD5-SHA1's 36 bytes bare, with no DigestInfo, as TLS 1.0 and 1.1 sign them (`O pkeyutl -verifyrecover -pkeyopt rsa_padding_mode:pkcs1`). The two releases sign the same bytes, and so does oxi-ssl. The shortest keys that sign are 45, 46, and 47 bytes: `T` plus 11.
- `O rsa -check` lists every problem it finds and exits 0 either way, ending in "RSA key ok" or "RSA key not ok". It accepts `d` reduced modulo `lcm(p - 1, q - 1)` or `(p - 1)(q - 1)` or any `d` congruent to those (`d + 2 lcm`), and primes in either order. `dP`, `dQ`, and `qInv` must be fully reduced: `dP + (p - 1)` fails as "dmp1 not congruent to d", and `qInv + p` as "iqmp not inverse of q". `p = q` reports "no inverse".
- `d` at or above `n` loads and passes `O rsa -check` when it has no more bits than `n` and the other parts fit it (`d + (p - 1)(q - 1)` on a 1025-bit key whose `d` is reduced modulo `(p - 1)(q - 1)`). One bit longer, the key does not load: 4.1.1 says "Could not find or decode private key" and 3.5.10 "Could not find private key". `oxi_ssl::pkey::rsa` refuses both, so that a key's `d` always has the modulus length; the first is a recorded difference.
- The shortest key that signs with SHA-256 is 62 bytes, the 51-byte DigestInfo plus 3 bytes of framing and 8 of padding: a 61-byte key fails to sign. Shown with keys built from primes the oracle drew with `O prime -generate`, since `O genpkey` makes nothing below 512 bits.

## PSS salt lengths

`rsa_pss_saltlen` takes a byte count or a name, and the names have numeric codes: `digest` is -1, `auto` is -2, `max` is -3, and `auto-digestmax` is -4; -5 fails.

| Setting | Signing uses | Verifying accepts |
|---|---|---|
| a count `s` | `s`, failing if it does not fit | exactly `s` |
| `digest` | the hash length, failing if it does not fit | exactly the hash length |
| `max` | `emLen - hLen - 2` | exactly `emLen - hLen - 2` |
| `auto` | `emLen - hLen - 2` | any length |
| `auto-digestmax` | the hash length, or the maximum when that is shorter | any length |
| none | as `auto-digestmax` | any length |

Shown by signing with each setting, recovering EM with `O pkeyutl -verifyrecover -pkeyopt rsa_padding_mode:none`, and decoding the salt length in Python; then verifying signatures with salts of 0, `hLen`, and the maximum under every setting. The MGF1 hash defaults to the signing hash. With no setting, a SHA-256 signature on a 1024-bit key verifies only under `digest` and 32, and a SHA-512 one only under `max` and 62, the most such a key holds.

At 8k + 1 bits (1025 and 2049) the signature is one byte longer than EM, and that byte must be zero: the private operation applied to `01 || EM` gives a signature that fails, though EM itself is valid.

## RSA-PSS key restrictions

`O genpkey -algorithm RSA-PSS -pkeyopt rsa_pss_keygen_md:X` and `-pkeyopt rsa_pss_keygen_mgf1_md:X` end with "Error writing key(s)" for every hash but SHA-1 and SHA-2, in both releases: the seven above, and SHA3-256, MD5, RIPEMD-160, MD5-SHA1, and SM3 as well. So a key cannot be restricted to a hash PSS refuses; `oxi_ssl::pkcs` names no hash outside SHA-1, SHA-2, and SHA-3 in RSASSA-PSS-params.

## ANSI X9.31

`rsa_padding_mode:x931` signs and verifies with SHA-1, SHA-256, SHA-384, and SHA-512 only, in both releases, and only once `digest:` has named one: before it, or after any other hash (SHA-224, SHA-512/224, SHA-512/256, SHA-3, MD5, RIPEMD-160, MD5-SHA1, SM3), the padding fails with "Can't set parameter". `crates/oxi-ssl-conformance/tests/rsa_oracle.rs` checks every line below against both oracles, and `RsaPrivateKey::sign_x931` and `RsaPublicKey::verify_x931` follow them.

- **The block** is `6b`, then `bb` bytes, then `ba`, the digest, the hash's identifier (`33` SHA-1, `34` SHA-256, `36` SHA-384, `35` SHA-512), and `cc`, as long as the modulus. When the digest and trailer leave one byte, the header is `6a` alone; with none left (a 22-byte key for SHA-1, 66 for SHA-512), signing fails with "Public Key operation error". Shown with `O pkeyutl -verifyrecover -pkeyopt rsa_padding_mode:none` and keys of 176 to 200 and 528 to 544 bits built from `O prime -generate` primes.
- **The signature** is `s` or `n - s`, whichever is smaller: the two releases sign the same bytes, and the CAVP SigGen RSA (X9.31) signatures (`vectors/cavp/rsa-x931-siggen.kat`) are that choice too.
- **Verification** recovers `IR = sig^e mod n`, takes `n - IR` when its last four bits are not 12, and accepts both `s` and `n - s`. The block must be the signer's exactly: a `6a` in front of a longer header, a first byte of `6c` or `4b`, no `ba`, `ba` before the `bb`s, a `00` among them, another hash's identifier, a trailer of `dc`, or the digest moved left a byte all fail.
- **A two-byte header is signed and not verified.** At 24 bytes for SHA-1 and 68 for SHA-512 the block's header is `6b ba`; both releases sign it and refuse their own signature ("invalid padding"). oxi-ssl does the same.
- **Length.** The signature is read as a number: one a byte shorter than the modulus, with its leading zero dropped, verifies, and an empty one is the number 0 ("invalid header"). One longer than the modulus fails with "data greater than mod len", and one at or above `n` with "data too large for modulus". PKCS#1 v1.5 and PSS take only the modulus length (above).

## Encryption and RSASVE

`crates/oxi-ssl-conformance/tests/rsa_encryption_oracle.rs` checks every line below against both oracles on every run, through `O pkeyutl -encrypt`, `-decrypt`, `-encap`, and `-decap`.

- **OAEP's two hashes.** `rsa_oaep_md` sets the label hash, SHA-1 by default, and `rsa_mgf1_md` the MGF1 hash, which defaults to the label hash. Every SHA-1, SHA-2, and SHA-3 hash works in either place, each set apart from the other. So does each of MD5, MD5-SHA1, RIPEMD-160, SHA2-256/192, BLAKE2B-512, BLAKE2S-256, and KECCAK-224 to KECCAK-512, as the label hash and as the MGF1 hash, in 4.1.1 and 3.5.10 alike (`openssl pkeyutl -encrypt -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:KECCAK-256 -pkeyopt rsa_mgf1_md:SHA256`, then the two hashes swapped, each decrypted back), and oxi-ssl takes them all; `oaep_round_trips_with_the_oracles_under_the_other_hashes` checks each one both ways. SHAKE128 and SHAKE256 fail: as the label hash with "invalid length" when encrypting, and as the MGF1 hash with "provider asym cipher failure" and no reason. oxi-ssl refuses both with `UnsupportedDigest`. `rsa_oaep_label` takes the label in hex, and a label of 300 bytes works.
- **Message lengths.** OAEP holds up to `k - 2 hLen - 2` bytes, where `hLen` is the label hash's length; the MGF1 hash does not count. PKCS#1 v1.5 holds up to `k - 11`. One byte more fails with "data too large for key size", and so does an empty message when `k < 2 hLen + 2` (SHA-512 on a 1024-bit key), which decryption then fails with "oaep decoding error".
- **The exponent is checked before the padding.** Encryption and encapsulation apply the checks of verification (`e >= n`, or an `e` of more than 64 bits above 3072 bits, fail with "bad e value"), and a bad `e` is named even for a message too long for the key. An `e` of 0, 1, or 2 encrypts; `e = 0` makes every ciphertext 1.
- **Ciphertext checks, in order.** An empty ciphertext fails with "data too small"; one longer than `k` bytes, leading zero bytes included, with "data greater than mod len"; and one at or above `n` with "data too large for modulus". A shorter one is read as the number it spells: a ciphertext without its leading zero byte decrypts exactly as with it, synthetic messages included, which is the draft's left-padding of `C`. These come before the padding's own refusals: a key too short for OAEP's hash, or a PKCS#1 v1.5 key under 11 bytes, is reported only for a ciphertext in range.
- **OAEP decoding.** Every bad encoding, a nonzero first byte included, fails with "oaep decoding error".
- **PKCS#1 v1.5 decryption** uses implicit rejection by default in both releases. Both return the draft's synthetic messages for all 48 of its vectors, and with `rsa_pkcs1_implicit_rejection:0` every bad padding fails with "pkcs decoding error".
- **The synthetic length's mask is not the draft's.** The draft (draft-irtf-cfrg-rsa-guidance-10, section 7.2, step 3.3.a) cuts each of the 128 candidate lengths to the bit length of `k - 11`, the longest message; both oracles cut it to the bit length of `k - 10`, and still take only lengths up to `k - 11`. The two differ only when `k - 10` is a power of two, keys of 12, 14, 18, 26, 42, 74, 138, 266, 522, and 1034 bytes, where the oracles' mask has one bit more; the draft's vectors, at 256, 257, 384, and 512 bytes, cannot tell them apart. Shown by decrypting 30 random ciphertexts under keys of 12, 13, 17, 18, 19, 26, 27, 42, 43, 74, and 75 bytes built from `O prime -generate` primes, next to a Python reading of the draft with each mask: only the bit length of `k - 10` gave the oracle's message for every ciphertext, while the draft's missed 8 to 14 of the 30 at 12, 18, 26, 42, and 74 bytes and matched at the rest. oxi-ssl follows the oracles, whose synthetic messages it must match; the deviation from the draft's text is recorded here, and the interop test decrypts with 12-, 18-, and 266-byte keys among others, and with 13- and 137-byte keys, where `k - 9` is a power of two and a mask one bit longer still would show.
- **Keys shorter than 11 bytes.** RFC 8017 (section 7.2.2, step 1) and the draft (section 7.2, step 1) say decryption fails. Without implicit rejection the oracles fail with "pkcs decoding error". With it, at 8 and 9 bytes they return `k` bytes that change from one run to the next, and at 10 bytes an empty message. oxi-ssl fails with `PkcsDecoding` either way; a recorded difference.
- **RSASVE.** `-encap` and `-decap` with an RSA key run RSASVE without `-kemop`, and the secret is `k` bytes. The ciphertext must be exactly `k` bytes ("bad length"), and from 2 to `n - 2`: 0 and 1 fail with "data too small", and `n - 1` and above with "data too large for modulus". Encapsulation refuses `e` of 0 or 1 with "invalid key" before any other check; oxi-ssl names that `BadExponent`. An empty ciphertext fails with "Public Key operation error" and no reason; oxi-ssl gives `CiphertextLength`.
- **RSA-PSS keys** refuse `-encrypt`, `-decrypt`, `-encap`, and `-decap` with "operation not supported for this keytype". `oxi_ssl::pkcs` gives such a key no encryption key: `PublicKey::rsa_encryption_key` and `PrivateKey::rsa_decryption_key` return `None` for it.
- **Three-prime keys** decrypt in OpenSSL and in oxi-ssl, and Wycheproof's three files of them are among its vectors (docs/research/rsa-multi-prime.md).

## Loading a private key

Neither oracle checks that a key's parts fit together when it reads the key. Shown by changing one part of the committed 4.1.1 RSA-2048 key (`vectors/oracle/4.1.1/keys/RSA-2048/priv.pem`), writing it back as a PKCS#1 `RSAPrivateKey` in DER, and running `O pkey -inform DER -in K -noout`, then `O pkeyutl -sign -keyform DER -inkey K -pkeyopt digest:sha256` on a SHA-256 digest and `O pkeyutl -verify` against the unchanged public key. Both releases give the same results:

| Change | Loads | Signs | Signature verifies | oxi-ssl |
|---|---|---|---|---|
| none | yes | yes | yes | loads |
| `n + 2` | yes | yes | no | n does not equal p q |
| `d + 2` (so `d e` is not 1 modulo λ) | yes | yes | yes | d e not congruent to 1 |
| `d + λ`, still below `n` | yes | yes | yes | loads |
| `dP + 2`, `dQ + 2`, or `qInv + 1` | yes | yes | yes | dmp1, dmq1, or iqmp, as `rsa -check` names them |
| `dP + (p - 1)` | yes | yes | yes | dmp1 not congruent to d |
| `qInv + p` | yes | no | | iqmp not inverse of q |
| `p` and `q` swapped, CRT values kept | yes | yes | yes | dmp1 not congruent to d |
| `e = 65536` | yes | yes | no | bad e value |

So signing does not use `d` when the CRT values are right, and when a CRT value is wrong the signature is still valid, which a recomputation without the CRT after a failed check would explain. A key file whose primes are each 64 KiB long, with the other parts those of a 2048-bit key, is refused at decoding in 26 ms by 4.1.1 and 33 ms by 3.5.10, most of it process start-up.

`oxi_ssl::pkey::rsa::RsaPrivateKey` checks every part when it reads the key, in the order below, for any number of primes (docs/research/rsa-multi-prime.md). `from_components`, for a caller that builds a key from its parts, refuses the key with the first problem it finds. `read_components`, which every key file goes through, keeps the key as it was given, as the oracles do, with its first problem (`RsaPrivateKey::problem`), which `rsa -check` and `pkey -check` report. Each check is the cheapest that decides it. Only the primes' lengths are checked up front; `d` and the CRT values are read where their checks run, in time linear in their length, so a key with an overlong part and an earlier problem is named by the earlier one: a 64 KiB `p` with `e = 65536` is "bad e value", and a 64 KiB `d` with `n` other than `p q` is "n does not equal p q". The unit test `an_overlong_part_is_named_where_its_check_runs` in `crates/oxi-ssl-pkey/src/rsa/key.rs` pins four such keys. A key file's reading stops at the first problem and still refuses what would make later work grow: an even `e` or `e = 1`, a prime longer than `n`, a `d` not below `n`, and a CRT value longer than `n`.

1. There are at least two primes, `n` is odd, at least 3 and at most 16384 bits, and `e` is at most 16384 bits: the public key's own checks.
2. `e` is odd and above 1.
3. No prime is longer than `n` after its leading zero bytes, since a prime that long cannot divide `n` ("n does not equal p q"). A prime exactly as long as `n` goes on to the next check. This keeps the primes' Montgomery contexts and their product within the primes' count times `n`'s size, so the 64 KiB-primes file is refused in 0.2 ms (it took 32 s when the primes were read first).
4. No more primes than the size allows: 2 below 1024 bits, 3 below 4096, 4 below 8192, 5 from there ("invalid multi prime key").
5. Every prime is odd and at least 3, which its Montgomery context needs ("p not prime", "q not prime", "mp r not prime").
6. `n` is the product of the primes: one product per prime.
7. `d < n`. A `d` with more limbs than `n` is refused without the comparison.
8. `d e = 1` modulo every `r_i - 1`, which together are `d e = 1` modulo `λ(n)`: the remainders of `d` by each `r_i - 1`, which are the CRT exponents and are needed anyway, then each times `e`, reduced by a quotient below `2^64`. No `λ` is computed.
9. Without CRT values, the coefficients are derived, and a key with none (`p = q`, or a prime repeated) is "iqmp not inverse of q" or "mp coefficient not inverse of r". With them, each given coefficient is checked first: below its prime and its product with the primes before it 1 modulo the prime, one Montgomery product. When one fails, the binary GCD decides whether its inverse exists; with none the key is named by that coefficient at once.
10. The given exponents equal the remainders of step 8, in the primes' order ("dmp1 not congruent to d", "dmq1 not congruent to d", "mp exponent not congruent to d").
11. A coefficient that failed step 9 is named last.

Primality is not checked on load; `RsaPrivateKey::check` runs 64 rounds of Miller-Rabin on each prime, as `O rsa -check` does. A key whose given CRT values are wrong signs on a CRT derived from its primes and `e`, and one whose primes do not multiply to `n` on `d` modulo `n`; every signature is checked against `e` before it is released, and a key with no right representation fails there with `FaultDetected`. So the table's rows all sign correctly but `n + 2`, which fails with `FaultDetected` where the oracles release a signature that does not verify, and `qInv + p`, which signs where the oracles do not. The swapped-primes key loads with "dmp1 not congruent to d" and signs correctly, as in the oracles.

## Exponentiation window

`Modulus::pow` reads a secret exponent in fixed windows, and every window scans the whole table. The width was chosen from callgrind instruction counts of one PKCS#1 v1.5 signature with the committed 4.1.1 keys, built with each fixed width (CRT exponents of 1024, 1536, and 2048 bits):

| Key | 4 bits | 5 bits | 6 bits |
|---|---|---|---|
| RSA-2048 | 15.24 M | 15.32 M | 16.07 M |
| RSA-3072 | 43.49 M | 43.07 M | 43.99 M |
| RSA-4096 | 94.31 M | 92.44 M | 93.50 M |

A wider window saves products and builds and scans a larger table; four bits is fewest at 1024-bit exponents and five above. Miller-Rabin keeps four-bit windows, around which its exponent shift is built.

The unit tests in `crates/oxi-ssl-bignum/src/monty.rs` hold the switch (four bits up to 19 limbs, five from 20) and the products and squares `pow` takes at 16 and 24 limbs, and those in `kernel.rs` hold that each of the widths 16, 24, 32, 48, and 64 limbs runs its own unrolled copy of the kernels.

Before these kernels and windows (14fe3e8), the committed RSA-2048 key signed in 23.21 M instructions when read from its key file and in 19.93 M when built by `from_components` from parts without leading zero bytes, as a generated key did. DER writes a 1024-bit prime in 129 bytes, with a zero sign byte in front, and the import kept that byte as a seventeenth limb. Both now sign in 15.26 M, since every import drops leading zero bytes. So the kernels and windows take 23% off a signature, and a key read from a file sees 34%, the rest from the sign byte. These are callgrind counts per call over ten PKCS#1 v1.5 SHA-256 signatures, collected only inside a frame that makes the one library call.
