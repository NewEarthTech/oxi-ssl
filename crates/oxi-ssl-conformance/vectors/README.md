# Test vectors

Each folder holds vectors from one source. Vectors from upstream test suites are converted to the `.kat` text format that `oxi_ssl_conformance::kat` reads. The `oracle/` folders hold the oracle's own output files (keys, signatures, ciphertexts, and CLI output) as it wrote them, with a `MANIFEST.tsv` naming the command behind each file. A script in `scripts/` regenerates every file. Do not edit a vector file by hand.

| Folder | Source | Version | License | Script |
|---|---|---|---|---|
| `oracle/4.1.1/`, `oracle/3.5.10/` | Output of the `openssl` binary on fixed seeds and messages (see `docs/research/pqc-oracle.md`) | OpenSSL 4.1.1 and 3.5.10, both of 1 Dec 2026 | Generated here; no upstream data | `scripts/oracle-fixtures.sh` |
