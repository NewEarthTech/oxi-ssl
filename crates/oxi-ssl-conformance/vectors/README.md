# Test vectors

Each folder holds vectors from one source. Vectors from upstream test suites are converted to the `.kat` text format that `oxi_ssl_conformance::kat` reads. The `oracle/` folders hold the oracle's own output files (keys, signatures, ciphertexts, and CLI output) as it wrote them, with a `MANIFEST.tsv` naming the command behind each file. A script in `scripts/` regenerates every file. Do not edit a vector file by hand.

| Folder | Source | Version | License | Script |
|---|---|---|---|---|
| `oracle/4.1.1/`, `oracle/3.5.10/` | Output of the `openssl` binary on fixed seeds and messages (see `docs/research/pqc-oracle.md`) | OpenSSL 4.1.1 and 3.5.10, both of 1 Dec 2026 | Generated here; no upstream data | `scripts/oracle-fixtures.sh` |
| `acvp/aes-ecb.kat` | NIST ACVP-Server, `gen-val/json-files/ACVP-AES-ECB-1.0` (all groups) | commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | NIST software notice (public domain in the US) | `scripts/vectors/aes-drbg.sh` |
| `acvp/ctr-drbg-1.0-aes256-df.kat` | NIST ACVP-Server, `gen-val/json-files/ctrDRBG-1.0`, groups `mode = AES-256` and `derFunc = true` | commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | NIST software notice (public domain in the US) | `scripts/vectors/aes-drbg.sh` |
| `acvp/ctr-drbg-sp800-90ar1-aes256-df.kat` | NIST ACVP-Server, `gen-val/json-files/ctrDRBG-SP800-90Ar1`, groups `mode = AES-256` and `derFunc = true` | commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | NIST software notice (public domain in the US) | `scripts/vectors/aes-drbg.sh` |
| `cavp/ctr-drbg-pr-true-aes256-df.kat` | NIST CAVP DRBG test vectors, <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/drbg/drbgtestvectors.zip>, `drbgvectors_pr_true.zip/CTR_DRBG.rsp`, sections `[AES-256 use df]` | zip SHA-256 `5f7e5658ebd5b4e6785a7b12fa32333511d2acc2f2d9c5ae1ffa16b699377769`; CAVS 14.3, generated 2 Apr 2013 | NIST software notice (public domain in the US) | `scripts/vectors/aes-drbg.sh` |
| `cavp/ctr-drbg-pr-false-aes256-df.kat` | NIST CAVP DRBG test vectors, same zip, `drbgvectors_pr_false.zip/CTR_DRBG.rsp`, sections `[AES-256 use df]` | zip SHA-256 `5f7e5658ebd5b4e6785a7b12fa32333511d2acc2f2d9c5ae1ffa16b699377769`; CAVS 14.3, generated 2 Apr 2013 | NIST software notice (public domain in the US) | `scripts/vectors/aes-drbg.sh` |
