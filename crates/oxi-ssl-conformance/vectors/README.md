# Test vectors

Each folder holds vectors from one source, converted to the `.kat` text format that `oxi_ssl_conformance::kat` reads. A script in `scripts/` regenerates every file from its upstream source. Do not edit a vector file by hand.

| Folder | Source | Version | License | Script |
|---|---|---|---|---|
| `rfc7748/` | RFC 7748 sections 5.2, 6.1, and 6.2: X25519 and X448 function, iteration, and Diffie-Hellman vectors (https://www.rfc-editor.org/rfc/rfc7748.txt) | RFC 7748 (January 2016) | IETF Trust Legal Provisions (BCP 78) | `scripts/vectors/curves.sh` (`curves-rfc2kat.py`) |
| `rfc8032/` | RFC 8032 sections 7.1 to 7.5: Ed25519, Ed25519ctx, Ed25519ph, Ed448, and Ed448ph vectors (https://www.rfc-editor.org/rfc/rfc8032.txt) | RFC 8032 (January 2017) | IETF Trust Legal Provisions (BCP 78) | `scripts/vectors/curves.sh` (`curves-rfc2kat.py`) |
| `wycheproof/` (`x25519_test`, `x448_test`, `ed25519_test`, `ed448_test`) | C2SP/wycheproof `testvectors_v1` | commit c0cfeee0654850a5f407628a00381e6e685227cd | Apache-2.0 | `scripts/vectors/curves.sh` (`curves-wycheproof2kat.py`) |
| `acvp/` (`XECDH-*`, `EDDSA-*`) | usnistgov/ACVP-Server `gen-val/json-files`, `internalProjection.json` of each set | commit c719d09ba78c58c8a2083f0967c23fafb2e088bc | NIST software notice (public domain in the US) | `scripts/vectors/curves.sh` (`scripts/acvp2kat.py`) |
| `speccheck/` | novifinancial/ed25519-speccheck `cases.json`: the twelve Ed25519 verification edge cases of "Taming the many EdDSAs" (Chalkias, Garillot, Nikolaenko, 2020) | commit 65519336fda78a3d016e947df6d82848aca0c9da | Apache-2.0 | `scripts/vectors/curves.sh` (`curves-edge2kat.py`) |
| `crafted/` (`ed25519_edge`, `ed448_edge`) | Ed25519 and Ed448 verification edge cases computed from RFC 8032: S at or above L, every small-order point in each of its encodings as A and as R, mixed-order A and R, and (Ed448) stray bits | generated | Apache-2.0 (this project) | `scripts/vectors/curves.sh` (`curves-edge2kat.py`) |
