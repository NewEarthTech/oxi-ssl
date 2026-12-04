#!/usr/bin/env bash
# Regenerate the big-integer and RSA known-answer vectors.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=crates/oxi-ssl-conformance/vectors

python3 -I scripts/vectors/bignum.py "$out/bignum/bignum.kat"
