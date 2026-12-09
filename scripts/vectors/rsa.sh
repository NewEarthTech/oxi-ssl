#!/usr/bin/env bash
# Regenerate the big-integer and RSA known-answer vectors: the big-integer
# answers from Python's integers, and the RSA ones from their pinned upstream
# sources.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=crates/oxi-ssl-conformance/vectors
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

python3 -I scripts/vectors/bignum.py "$out/bignum/bignum.kat"

# acvp FOLDER OUTPUT [acvp2kat.py options]: the 2048-, 3072-, and 4096-bit
# groups of one ACVP-Server vector set, two tests per group unless the options
# say otherwise. Groups with conformance = SP800-106 sign a randomized message
# hash, an encoding outside RFC 8017, and groups whose PSS mask is SHAKE128 or
# SHAKE256 use a mask OpenSSL does not offer, so both are dropped. awk reads
# one record (a paragraph) at a time.
acvp() {
  local folder=$1 output=$2
  shift 2
  for bits in 2048 3072 4096; do
    python3 -I scripts/acvp2kat.py "$folder" "$tmp/$bits.kat" --group "modulo=$bits" --limit 2 "$@"
  done
  mkdir -p "$(dirname "$output")"
  awk 'BEGIN { RS = ""; ORS = "\n\n" }
    !/(^|\n)conformance = SP800-106(\n|$)/ && !/(^|\n)maskFunction = shake-/' \
    "$tmp/2048.kat" "$tmp/3072.kat" "$tmp/4096.kat" > "$output"
  echo "$output: $(grep -c '^tcId' "$output") records"
}

acvp RSA-KeyGen-FIPS186-5 "$out/rsa/acvp-keygen.kat"
acvp RSA-SigGen-FIPS186-5 "$out/rsa/acvp-siggen.kat"
acvp RSA-SigVer-FIPS186-5 "$out/rsa/acvp-sigver.kat" --per reason
acvp RSA-SignaturePrimitive-2.0 "$out/rsa/acvp-sigprim.kat" --per testPassed
acvp RSA-DecryptionPrimitive-Sp800-56Br2 "$out/rsa/acvp-decprim.kat" --per testPassed

for name in signature_2048_sha256 signature_2048_sha512_256 signature_2048_sha3_256 \
  signature_3072_sha384 signature_4096_sha512 \
  pss_2048_sha256_mgf1_0 pss_2048_sha256_mgf1_32 pss_2048_sha256_mgf1sha1_20 \
  pss_2048_sha512_224_mgf1_28 pss_3072_sha256_mgf1_32 pss_4096_sha512_mgf1_64 pss_misc; do
  python3 -I scripts/vectors/rsa-wycheproof2kat.py "rsa_${name}_test" \
    "$out/rsa/wycheproof-${name//_/-}.kat"
done

# RSA encryption: every OAEP file (each label hash with MGF1 over SHA-1 and
# over the same hash, the misc file's every pair, and the three files of
# three-prime keys), and the PKCS#1 v1.5 decryption files.
for name in oaep_2048_sha1_mgf1sha1 oaep_2048_sha224_mgf1sha1 oaep_2048_sha224_mgf1sha224 \
  oaep_2048_sha256_mgf1sha1 oaep_2048_sha256_mgf1sha256 oaep_2048_sha384_mgf1sha1 \
  oaep_2048_sha384_mgf1sha384 oaep_2048_sha512_224_mgf1sha1 oaep_2048_sha512_224_mgf1sha512_224 \
  oaep_2048_sha512_mgf1sha1 oaep_2048_sha512_mgf1sha512 oaep_3072_sha256_mgf1sha1 \
  oaep_3072_sha256_mgf1sha256 oaep_3072_sha512_256_mgf1sha1 oaep_3072_sha512_256_mgf1sha512_256 \
  oaep_3072_sha512_mgf1sha1 oaep_3072_sha512_mgf1sha512 oaep_4096_sha256_mgf1sha1 \
  oaep_4096_sha256_mgf1sha256 oaep_4096_sha512_mgf1sha1 oaep_4096_sha512_mgf1sha512 oaep_misc \
  three_primes_oaep_2048_sha1_mgf1sha1 three_primes_oaep_3072_sha224_mgf1sha224 \
  three_primes_oaep_4096_sha256_mgf1sha256 \
  pkcs1_2048 pkcs1_3072 pkcs1_4096; do
  python3 -I scripts/vectors/rsa-wycheproof2kat.py "rsa_${name}_test" \
    "$out/rsa/wycheproof-${name//_/-}.kat"
done

# The implicit-rejection vectors of draft-irtf-cfrg-rsa-guidance, Appendix B.
python3 -I scripts/vectors/rsa-implicit-rejection2kat.py "$out/rsa/implicit-rejection.kat"

du -cb "$out"/bignum/*.kat "$out"/rsa/*.kat | tail -1
