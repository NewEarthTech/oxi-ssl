# Test vectors

Each folder holds vectors from one source, converted to the `.kat` text format that `oxi_ssl_conformance::kat` reads. A script in `scripts/` regenerates every file from its upstream source. Do not edit a vector file by hand.

| Folder | Source | Version | License | Script |
|---|---|---|---|---|
| `acvp/aes-ecb.kat` | NIST ACVP-Server, `gen-val/json-files/ACVP-AES-ECB-1.0` (all groups) | commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | NIST software notice (public domain in the US) | `scripts/vectors/aes-drbg.sh` |
| `acvp/ctr-drbg-1.0-aes256-df.kat` | NIST ACVP-Server, `gen-val/json-files/ctrDRBG-1.0`, groups `mode = AES-256` and `derFunc = true` | commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | NIST software notice (public domain in the US) | `scripts/vectors/aes-drbg.sh` |
| `acvp/ctr-drbg-sp800-90ar1-aes256-df.kat` | NIST ACVP-Server, `gen-val/json-files/ctrDRBG-SP800-90Ar1`, groups `mode = AES-256` and `derFunc = true` | commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | NIST software notice (public domain in the US) | `scripts/vectors/aes-drbg.sh` |
