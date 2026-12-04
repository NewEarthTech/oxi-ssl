#!/usr/bin/env bash
# Known-answer vectors for the AEADs, the AES block cipher modes, and HKDF.
#
# ACVP (NIST ACVP-Server, the commit pinned in scripts/acvp2kat.py):
# AES-GCM keeps every group of the published set; AES-CBC keeps the first 16
# tests of each group, which keeps every GFSBox, MMT, HACT, and Monte Carlo
# test; AES-CTR keeps every group.
#
# Wycheproof (C2SP/wycheproof, the commit pinned in
# scripts/vectors/aead-wycheproof2kat.py): every test of the AES-GCM,
# ChaCha20-Poly1305, and HKDF files, each with its expected result.
set -euo pipefail
cd "$(dirname "$0")/../.."
acvp=crates/oxi-ssl-conformance/vectors/acvp
wycheproof=crates/oxi-ssl-conformance/vectors/wycheproof

python3 -I scripts/acvp2kat.py ACVP-AES-GCM-1.0 "$acvp/aes-gcm.kat"
python3 -I scripts/acvp2kat.py ACVP-AES-CBC-1.0 "$acvp/aes-cbc.kat" --limit 16
python3 -I scripts/acvp2kat.py ACVP-AES-CTR-1.0 "$acvp/aes-ctr.kat"

for name in aes_gcm_test chacha20_poly1305_test \
  hkdf_sha1_test hkdf_sha256_test hkdf_sha384_test hkdf_sha512_test; do
  python3 -I scripts/vectors/aead-wycheproof2kat.py "$name" "$wycheproof/${name%_test}.kat"
done
