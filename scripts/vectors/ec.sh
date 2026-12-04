#!/usr/bin/env bash
# Regenerate the NIST P-curve (ECDH and ECDSA) known-answer vectors from their
# pinned upstream sources.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=crates/oxi-ssl-conformance/vectors
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# acvp FOLDER OUTPUT [acvp2kat.py options]: the P-256, P-384, and P-521 groups
# of one ACVP-Server vector set. Groups with conformance = SP800-106 hash the
# message with a random prefix first (randomized hashing); that is a message
# encoding outside ECDSA, so they are dropped. awk reads one record (a
# paragraph) at a time.
acvp() {
  local folder=$1 output=$2
  shift 2
  for curve in P-256 P-384 P-521; do
    python3 -I scripts/acvp2kat.py "$folder" "$tmp/$curve.kat" --group "curve=$curve" "$@"
  done
  mkdir -p "$(dirname "$output")"
  awk 'BEGIN { RS = ""; ORS = "\n\n" } !/(^|\n)conformance = SP800-106(\n|$)/' \
    "$tmp/P-256.kat" "$tmp/P-384.kat" "$tmp/P-521.kat" > "$output"
  echo "$output: $(grep -c '^tcId' "$output") records"
}

acvp ECDSA-KeyGen-FIPS186-5 "$out/acvp/ecdsa-keygen.kat"
acvp ECDSA-KeyVer-FIPS186-5 "$out/acvp/ecdsa-keyver.kat"
acvp ECDSA-SigGen-FIPS186-5 "$out/acvp/ecdsa-siggen.kat" --limit 4
acvp ECDSA-SigVer-FIPS186-5 "$out/acvp/ecdsa-sigver.kat"
acvp DetECDSA-SigGen-FIPS186-5 "$out/acvp/detecdsa-siggen.kat" --limit 4

cavp_url=https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/components/ecccdhtestvectors.zip
curl -sSfL -o "$tmp/ecccdh.zip" "$cavp_url"
python3 -I scripts/vectors/ec-cavp2kat.py "$tmp/ecccdh.zip" "$out/cavp/ecc-cdh.kat"

curl -sSfL -o "$tmp/rfc6979.txt" https://www.rfc-editor.org/rfc/rfc6979.txt
python3 -I scripts/vectors/ec-rfc6979-2kat.py "$tmp/rfc6979.txt" "$out/rfc6979/ecdsa.kat"

for curve in secp256r1 secp384r1 secp521r1; do
  python3 -I scripts/vectors/ec-wycheproof2kat.py "ecdh_${curve}_ecpoint_test" \
    "$out/wycheproof/ecdh_${curve}_ecpoint.kat"
done

for name in secp256r1_sha256 secp256r1_sha512 secp384r1_sha384 secp384r1_sha3_384 \
  secp521r1_sha512 secp256r1_sha256_p1363 secp521r1_sha512_p1363; do
  python3 -I scripts/vectors/ec-wycheproof2kat.py "ecdsa_${name}_test" \
    "$out/wycheproof/ecdsa_${name}.kat"
done

du -cb "$out"/acvp/ecdsa-* "$out"/acvp/detecdsa-* "$out"/cavp/ecc-cdh.kat \
  "$out"/rfc6979/ecdsa.kat "$out"/wycheproof/ecdh_* "$out"/wycheproof/ecdsa_* | tail -1
