#!/usr/bin/env bash
# Known-answer vectors for Triple DES, Camellia, and ARIA.
#
# scripts/vectors/symm-ciphers2kat.py (which pins each download's sha256):
# NIST CAVP's TDES TMOVS known-answer tests and multi-block message tests,
# the Camellia designers' t_camellia.txt, and the examples of RFC 3713,
# RFC 5794, and RFC 5528. Set VECTOR_CACHE to a folder to keep the
# downloads between runs.
#
# Wycheproof (C2SP/wycheproof, the commit pinned in
# scripts/vectors/aead-wycheproof2kat.py): every test of its ARIA and
# Camellia files. Wycheproof has no Triple DES file at that commit.
set -euo pipefail
cd "$(dirname "$0")/../.."
vectors=crates/oxi-ssl-conformance/vectors
cache=()
[ -n "${VECTOR_CACHE:-}" ] && cache=(--cache "$VECTOR_CACHE")
python3 -I scripts/vectors/symm-ciphers2kat.py "$vectors" "${cache[@]}"
for name in aria_cbc_pkcs5_test aria_gcm_test aria_ccm_test aria_cmac_test aria_wrap_test \
  aria_kwp_test camellia_cbc_pkcs5_test camellia_ccm_test camellia_cmac_test camellia_wrap_test; do
  python3 -I scripts/vectors/aead-wycheproof2kat.py "$name" "$vectors/wycheproof/${name%_test}.kat"
done
