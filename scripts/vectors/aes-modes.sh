#!/usr/bin/env bash
# Known-answer vectors for the AES modes beyond ECB, CBC, CTR, and GCM:
# CFB1, CFB8, CFB128, OFB, CBC-CS1/2/3, CCM, OCB, XTS, CMAC, SIV, GCM-SIV,
# and key wrap with and without padding.
#
# ACVP (NIST ACVP-Server, the commit pinned in scripts/acvp2kat.py): the
# first N tests of each group, as each line says, Monte Carlo groups
# included; GCM-SIV keeps every test. Set ACVP_CACHE to a folder to keep the
# downloads between runs.
#
# Wycheproof (C2SP/wycheproof, the commit pinned in
# scripts/vectors/aead-wycheproof2kat.py): every test of each file, with its
# expected result. Wycheproof has no OCB file at that commit.
#
# RFC examples (scripts/vectors/aes-modes-rfc2kat.py, which pins each RFC's
# sha256): RFC 3394, 3962, 4493, 5297, 5649, 7253, and 8452.
set -euo pipefail
cd "$(dirname "$0")/../.."
acvp=crates/oxi-ssl-conformance/vectors/acvp
wycheproof=crates/oxi-ssl-conformance/vectors/wycheproof
rfc=crates/oxi-ssl-conformance/vectors/rfc-aes-modes
cache=()
[ -n "${ACVP_CACHE:-}" ] && cache=(--cache "$ACVP_CACHE")

convert() { python3 -I scripts/acvp2kat.py "$@" "${cache[@]}"; }
convert ACVP-AES-CFB1-1.0 "$acvp/aes-cfb1.kat" --limit 16
convert ACVP-AES-CFB8-1.0 "$acvp/aes-cfb8.kat" --limit 16
convert ACVP-AES-CFB128-1.0 "$acvp/aes-cfb128.kat" --limit 16
convert ACVP-AES-OFB-1.0 "$acvp/aes-ofb.kat" --limit 16
convert ACVP-AES-CBC-CS1-1.0 "$acvp/aes-cbc-cs1.kat" --limit 8
convert ACVP-AES-CBC-CS2-1.0 "$acvp/aes-cbc-cs2.kat" --limit 8
convert ACVP-AES-CBC-CS3-1.0 "$acvp/aes-cbc-cs3.kat" --limit 8
convert ACVP-AES-CCM-1.0 "$acvp/aes-ccm.kat" --limit 2
convert ACVP-AES-XTS-1.0 "$acvp/aes-xts-1.0.kat" --limit 2
convert ACVP-AES-XTS-2.0 "$acvp/aes-xts-2.0.kat" --limit 8
convert ACVP-AES-KW-1.0 "$acvp/aes-kw.kat" --limit 6
convert ACVP-AES-KWP-1.0 "$acvp/aes-kwp.kat" --limit 6
convert ACVP-AES-GCM-SIV-1.0 "$acvp/aes-gcm-siv.kat"
convert CMAC-AES-1.0 "$acvp/cmac-aes.kat" --limit 4

for name in aes_cmac_test aes_siv_cmac_test aead_aes_siv_cmac_test aes_ccm_test \
  aes_gcm_siv_test aes_wrap_test aes_kwp_test aes_xts_test; do
  python3 -I scripts/vectors/aead-wycheproof2kat.py "$name" "$wycheproof/${name%_test}.kat"
done

python3 -I scripts/vectors/aes-modes-rfc2kat.py "$rfc"
