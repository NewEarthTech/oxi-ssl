#!/usr/bin/env bash
# Regenerate the ANSI X9.31 signature vectors: NIST CAVP's FIPS 186-2
# SigGen RSA (X9.31) response file with its private exponents, from the
# pinned 186-2rsatestvectors.zip, converted by scripts/vectors/rsa-x9312kat.py.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=crates/oxi-ssl-conformance/vectors/cavp
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

url=https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/dss/186-2rsatestvectors.zip
sha256=65ea8af4bf3d4ecd09222cf24458b997d6b393d4cd49be32114116f32f42c0df
curl -sSfL -A rsa-x931 -o "$tmp/186-2rsatestvectors.zip" "$url"
python3 -I scripts/vectors/rsa-x9312kat.py "$tmp/186-2rsatestvectors.zip" "$sha256" \
  "$out/rsa-x931-siggen.kat"
