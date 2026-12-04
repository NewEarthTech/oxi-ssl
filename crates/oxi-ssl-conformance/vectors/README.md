# Test vectors

Each folder holds vectors from one source, converted to the `.kat` text format that `oxi_ssl_conformance::kat` reads. A script in `scripts/` regenerates every file from its upstream source. Do not edit a vector file by hand.

| Folder | Source | Version | License | Script |
|---|---|---|---|---|
| `acvp/` (ML-KEM, ML-DSA, SLH-DSA) | [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) `gen-val/json-files`, the `internalProjection.json` of each ML-KEM, ML-DSA, and SLH-DSA folder, plain and `-tr1`; trimmed as `scripts/vectors/pqc.sh` says | commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (release v1.1.0.44) | NIST software notice in the repository's README: software by NIST employees is not subject to copyright protection in the United States; acknowledge NIST as the source and mark changes | `scripts/acvp2kat.py`, run by `scripts/vectors/pqc.sh` |
| `cctv/` | [C2SP/CCTV](https://github.com/C2SP/CCTV) `ML-KEM/` (accumulated hashes, `modulus/` selection, `strcmp/`, `unluckysample/`) and `ML-DSA/accumulated/` | commit `b88c4b206254ac543df240097e0f1fcc6a664821` | ML-KEM: CC0 1.0, per `ML-KEM/README.md`; ML-DSA: no license stated (the files hold only SHA-3 hashes) | `scripts/cctv2kat.py`, run by `scripts/vectors/pqc.sh` |
| `wycheproof/` (ML-KEM, ML-DSA) | [C2SP/wycheproof](https://github.com/C2SP/wycheproof) `testvectors_v1/mlkem_*` and `mldsa_*`; runs of near-identical tests cut to their ends | commit `c0cfeee0654850a5f407628a00381e6e685227cd` | Apache License 2.0 (`LICENSE`) | `scripts/wycheproof2kat.py`, run by `scripts/vectors/pqc.sh` |
