# Test vectors

Each folder holds vectors from one source, converted to the `.kat` text format that `oxi_ssl_conformance::kat` reads. A script in `scripts/` regenerates every file from its upstream source. Do not edit a vector file by hand.

| Folder | Source | Version | License | Script |
|---|---|---|---|---|
| `acvp/ecdsa-keygen.kat`, `acvp/ecdsa-keyver.kat` | NIST ACVP-Server `ECDSA-KeyGen-FIPS186-5` and `ECDSA-KeyVer-FIPS186-5`, P-256, P-384, and P-521 groups | commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | NIST software license (public domain in the US) | `scripts/vectors/ec.sh` (`scripts/acvp2kat.py`) |
| `cavp/ecc-cdh.kat` | NIST CAVP ECC CDH primitive vectors (`ecccdhtestvectors.zip`, `KAS_ECC_CDH_PrimitiveTest.txt`), P-256, P-384, and P-521 sections; ACVP-Server has no P-curve ECDH set at that commit | zip sha256 `5fff092551f2d72e89a3d9362711878708f9a14b502f0dfae819649105b0ea39` (CAVS 14.1, 2012) | US government work, public domain | `scripts/vectors/ec.sh` (`scripts/vectors/ec-cavp2kat.py`) |
| `wycheproof/ecdh_secp{256,384,521}r1_ecpoint.kat` | C2SP Wycheproof `testvectors_v1/ecdh_secp*r1_ecpoint_test.json` | commit `c0cfeee0654850a5f407628a00381e6e685227cd` | Apache-2.0 | `scripts/vectors/ec.sh` (`scripts/vectors/ec-wycheproof2kat.py`) |
