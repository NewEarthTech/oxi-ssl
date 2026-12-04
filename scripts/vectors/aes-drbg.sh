#!/usr/bin/env bash
# AES and CTR-DRBG known-answer vectors from NIST ACVP-Server, at the commit
# pinned in scripts/acvp2kat.py, and from NIST CAVP's DRBG test vectors.
#
# AES-ECB keeps every group: the AFT groups (GFSbox, KeySbox, VarTxt, VarKey,
# MMT) and the Monte Carlo groups, for all three key sizes and both directions.
# CTR-DRBG keeps AES-256 with the derivation function, OpenSSL's default
# configuration, from both revisions of the ACVP set and from the CAVP
# prediction-resistance and reseed sets.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=crates/oxi-ssl-conformance/vectors/acvp

python3 -I scripts/acvp2kat.py ACVP-AES-ECB-1.0 "$out/aes-ecb.kat"
python3 -I scripts/acvp2kat.py ctrDRBG-1.0 "$out/ctr-drbg-1.0-aes256-df.kat" \
  --group mode=AES-256 --group derFunc=true
python3 -I scripts/acvp2kat.py ctrDRBG-SP800-90Ar1 "$out/ctr-drbg-sp800-90ar1-aes256-df.kat" \
  --group mode=AES-256 --group derFunc=true

cavp=crates/oxi-ssl-conformance/vectors/cavp
python3 -I scripts/cavp2kat.py \
  https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/drbg/drbgtestvectors.zip \
  5f7e5658ebd5b4e6785a7b12fa32333511d2acc2f2d9c5ae1ffa16b699377769 \
  'AES-256 use df' \
  --member drbgvectors_pr_true.zip/CTR_DRBG.rsp "$cavp/ctr-drbg-pr-true-aes256-df.kat" \
  --member drbgvectors_pr_false.zip/CTR_DRBG.rsp "$cavp/ctr-drbg-pr-false-aes256-df.kat"

# Odd output lengths, which no NIST record has, from an independent CTR_DRBG
# in Python that takes AES from the oracle. It must reproduce the CAVP sets
# above before it writes anything.
python3 -I scripts/vectors/ctr-drbg-reference.py "${OPENSSL:-openssl}" \
  crates/oxi-ssl-conformance/vectors/reference/ctr-drbg-aes256-df.kat \
  "$cavp/ctr-drbg-pr-true-aes256-df.kat" "$cavp/ctr-drbg-pr-false-aes256-df.kat"
