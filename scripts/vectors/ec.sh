#!/usr/bin/env bash
# Regenerate the NIST P-curve (ECDH and ECDSA) known-answer vectors from their
# pinned upstream sources.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=crates/oxi-ssl-conformance/vectors
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

acvp() {
  local folder=$1 output=$2
  shift 2
  for curve in P-256 P-384 P-521; do
    python3 -I scripts/acvp2kat.py "$folder" "$tmp/$curve.kat" --group "curve=$curve" "$@"
  done
  mkdir -p "$(dirname "$output")"
  cat "$tmp/P-256.kat" "$tmp/P-384.kat" "$tmp/P-521.kat" > "$output"
  echo "$output: $(grep -c '^tcId' "$output") records"
}

acvp ECDSA-KeyGen-FIPS186-5 "$out/acvp/ecdsa-keygen.kat"
acvp ECDSA-KeyVer-FIPS186-5 "$out/acvp/ecdsa-keyver.kat"

cavp_url=https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/components/ecccdhtestvectors.zip
curl -sSfL -o "$tmp/ecccdh.zip" "$cavp_url"
python3 -I scripts/vectors/ec-cavp2kat.py "$tmp/ecccdh.zip" "$out/cavp/ecc-cdh.kat"

for curve in secp256r1 secp384r1 secp521r1; do
  python3 -I scripts/vectors/ec-wycheproof2kat.py "ecdh_${curve}_ecpoint_test" \
    "$out/wycheproof/ecdh_${curve}_ecpoint.kat"
done
