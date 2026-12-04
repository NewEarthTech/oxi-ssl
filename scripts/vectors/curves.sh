#!/usr/bin/env bash
# Regenerate the X25519, X448, Ed25519, and Ed448 vectors: the RFC 7748 and
# RFC 8032 test vectors, the Wycheproof files, the NIST ACVP sample sets for
# XECDH and EDDSA, and the Ed25519 speccheck cases, each read at the source
# pinned in its converter, and the crafted Ed25519 and Ed448 edge cases.
set -euo pipefail
cd "$(dirname "$0")/../.."

out=crates/oxi-ssl-conformance/vectors

python3 -I scripts/vectors/curves-rfc2kat.py "$out"

for name in x25519_test x448_test ed25519_test ed448_test; do
  python3 -I scripts/vectors/curves-wycheproof2kat.py "$name" "$out/wycheproof/$name.kat"
done

for folder in XECDH-keyGen-RFC7748 XECDH-keyVer-RFC7748 XECDH-SSC-RFC7748 \
  EDDSA-KeyGen-1.0 EDDSA-KeyVer-1.0 EDDSA-SigGen-1.0 EDDSA-SigVer-1.0; do
  python3 -I scripts/acvp2kat.py "$folder" "$out/acvp/$folder.kat"
done

python3 -I scripts/vectors/curves-edge2kat.py "$out"
