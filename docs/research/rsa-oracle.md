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
- `digest:` accepts MD5, SHA-1, SHA-2 (all six), SHA-3 (all four), SM3, RIPEMD-160, and MD5-SHA1. SHAKE128 and SHAKE256 fail with "digest not allowed", for PKCS#1 v1.5 and PSS alike; MD4 and MDC2 are unsupported.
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
