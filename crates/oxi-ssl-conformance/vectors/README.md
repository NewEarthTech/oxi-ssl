# Test vectors

Each folder holds vectors from one source, converted to the `.kat` text format that `oxi_ssl_conformance::kat` reads. A script in `scripts/` regenerates every file from its upstream source. Do not edit a vector file by hand.

| Folder | Source | Version | License | Script |
|---|---|---|---|---|
| `oracle/4.1.1/`, `oracle/3.5.10/` | Output of the `openssl` binary on fixed seeds and messages (see `docs/research/pqc-oracle.md`) | OpenSSL 4.1.1 and 3.5.10, both of 1 Dec 2026 | Generated here; no upstream data | `scripts/oracle-fixtures.sh` |
