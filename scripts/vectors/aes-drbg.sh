#!/usr/bin/env bash
# AES and CTR-DRBG known-answer vectors from NIST ACVP-Server, at the commit
# pinned in scripts/acvp2kat.py.
#
# AES-ECB keeps every group: the AFT groups (GFSbox, KeySbox, VarTxt, VarKey,
# MMT) and the Monte Carlo groups, for all three key sizes and both directions.
# CTR-DRBG keeps AES-256 with the derivation function, OpenSSL's default
# configuration, from both revisions of the ACVP set.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=crates/oxi-ssl-conformance/vectors/acvp

python3 -I scripts/acvp2kat.py ACVP-AES-ECB-1.0 "$out/aes-ecb.kat"
python3 -I scripts/acvp2kat.py ctrDRBG-1.0 "$out/ctr-drbg-1.0-aes256-df.kat" \
  --group mode=AES-256 --group derFunc=true
python3 -I scripts/acvp2kat.py ctrDRBG-SP800-90Ar1 "$out/ctr-drbg-sp800-90ar1-aes256-df.kat" \
  --group mode=AES-256 --group derFunc=true
