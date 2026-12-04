#!/usr/bin/env bash
# AES known-answer vectors from NIST ACVP-Server, at the commit pinned in
# scripts/acvp2kat.py.
#
# AES-ECB keeps every group: the AFT groups (GFSbox, KeySbox, VarTxt, VarKey,
# MMT) and the Monte Carlo groups, for all three key sizes and both directions.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=crates/oxi-ssl-conformance/vectors/acvp

python3 -I scripts/acvp2kat.py ACVP-AES-ECB-1.0 "$out/aes-ecb.kat"
