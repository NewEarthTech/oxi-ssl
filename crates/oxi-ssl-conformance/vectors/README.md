# Test vectors

Each folder holds vectors from one source, converted to the `.kat` text format that `oxi_ssl_conformance::kat` reads. A script in `scripts/` regenerates every file from its upstream source. Do not edit a vector file by hand.

| Folder | Source | Version | License | Script |
|---|---|---|---|---|
| `oracle-der/` | DER and PEM that `openssl` writes: PKCS#8 and SPKI keys for RSA, EC P-256, Ed25519, X25519, ML-KEM-768, ML-DSA-65, and SLH-DSA-SHA2-128s, a self-signed certificate, a certificate signing request, and a CRL. Not `.kat` files. | OpenSSL 4.1.1, generated 2026-12-04 with new keys | Apache-2.0, generated in this repository | `scripts/der-fixtures.sh ORACLE crates/oxi-ssl-conformance/vectors/oracle-der` |
