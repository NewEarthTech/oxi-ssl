#!/usr/bin/env bash
# Regenerate the ML-KEM, ML-DSA, and SLH-DSA vectors from NIST ACVP, C2SP
# CCTV, and C2SP Wycheproof, each read at the commit pinned in its converter.
# Downloads are kept in target/vector-downloads/ and reused on the next run.
# docs/research/pqc-vectors.md explains every file and every trim below.
set -euo pipefail
cd "$(dirname "$0")/../.."

out=crates/oxi-ssl-conformance/vectors
cache=target/vector-downloads

acvp() {
  local folder=$1 name=$2
  shift 2
  python3 -I scripts/acvp2kat.py "$folder" "$out/acvp/$name.kat" --cache "$cache/acvp" "$@"
}

# ML-KEM: every keyGen test; encapDecap keeps two tests of each group for
# each `reason` (encapsulation groups have none, so two tests each).
acvp ML-KEM-keyGen-FIPS203 ML-KEM-keyGen-FIPS203
acvp ML-KEM-encapDecap-FIPS203 ML-KEM-encapDecap-FIPS203 --limit 2 --per reason
acvp ML-KEM-encapDecap-FIPS203-tr1 ML-KEM-encapDecap-FIPS203-tr1 --limit 2 --per reason

# ML-DSA: every keyGen test; two tests of every sigGen group; the -tr1 sigGen
# groups with expanded keys repeat the plain FIPS204 groups, so only its
# seed-format groups are kept; one sigVer test per group for each `reason`.
# Every sigGen and sigVer file also keeps a passing test of each pre-hash
# function that has one.
acvp ML-DSA-keyGen-FIPS204 ML-DSA-keyGen-FIPS204
acvp ML-DSA-sigGen-FIPS204 ML-DSA-sigGen-FIPS204 --limit 2 --cover hashAlg
acvp ML-DSA-sigGen-FIPS204-tr1 ML-DSA-sigGen-FIPS204-tr1.seed --limit 2 --cover hashAlg --group keyFormat=seed
acvp ML-DSA-sigVer-FIPS204 ML-DSA-sigVer-FIPS204 --limit 1 --per reason --cover hashAlg

# SLH-DSA: every keyGen test. A signature runs 7 to 50 KB, so keeping two
# tests of every signing group would take about 30 MB. Instead: every group
# (each signing mode) for the smallest parameter set of each hash family;
# one deterministic internal signature for every parameter set, the six
# SP 800-230 draft sets included; and every sigVer modification for the
# smallest set of each family and of each SP 800-230 family. The FIPS 205
# sigGen and sigVer files also keep a passing test of each pre-hash function
# that has one.
acvp SLH-DSA-keyGen-FIPS205 SLH-DSA-keyGen-FIPS205
acvp SLH-DSA-keyGen-FIPS205-tr1 SLH-DSA-keyGen-FIPS205-tr1 --file InternalProjection.json
for set in SHA2-128s SHAKE-128s; do
  acvp SLH-DSA-sigGen-FIPS205 "SLH-DSA-sigGen-FIPS205.$set" --limit 2 --cover hashAlg --group "parameterSet=SLH-DSA-$set"
  acvp SLH-DSA-sigVer-FIPS205 "SLH-DSA-sigVer-FIPS205.$set" --limit 1 --per reason --cover hashAlg --group "parameterSet=SLH-DSA-$set"
done
# The ten other FIPS 205 sets: every sigVer modification of the external
# pure group, whose verify wraps the internal one. The interfaces and the
# pre-hash wrapper do not depend on the set, and the two files above check
# them all for each hash family.
for set in SHA2-128f SHA2-192s SHA2-192f SHA2-256s SHA2-256f SHAKE-128f SHAKE-192s SHAKE-192f SHAKE-256s SHAKE-256f; do
  acvp SLH-DSA-sigVer-FIPS205 "SLH-DSA-sigVer-FIPS205.$set" --limit 1 --per reason \
    --group "parameterSet=SLH-DSA-$set" --group signatureInterface=external --group preHash=pure
done
acvp SLH-DSA-sigGen-FIPS205-tr1 SLH-DSA-sigGen-FIPS205-tr1.internal --limit 1 \
  --group signatureInterface=internal --group deterministic=true
for set in SHA2-128-24 SHAKE-128-24; do
  acvp SLH-DSA-sigVer-FIPS205-tr1 "SLH-DSA-sigVer-FIPS205-tr1.$set" --limit 1 --per reason --group "parameterSet=SLH-DSA-$set"
done

# CCTV: the accumulated hashes, the strcmp and unlucky-sampling vectors, and
# a selection of the invalid encapsulation keys.
python3 -I scripts/cctv2kat.py mlkem-accumulated "$out/cctv/ML-KEM-accumulated.kat" --cache "$cache/cctv"
python3 -I scripts/cctv2kat.py mlkem-modulus "$out/cctv/ML-KEM-modulus.kat" --cache "$cache/cctv"
python3 -I scripts/cctv2kat.py mlkem-strcmp "$out/cctv/ML-KEM-strcmp.kat" --cache "$cache/cctv"
python3 -I scripts/cctv2kat.py mlkem-unluckysample "$out/cctv/ML-KEM-unluckysample.kat" --cache "$cache/cctv"
python3 -I scripts/cctv2kat.py mldsa-accumulated "$out/cctv/ML-DSA-accumulated.kat" --cache "$cache/cctv"
python3 -I scripts/cctv2kat.py mldsa-field "$out/cctv/ML-DSA-field-accumulated.kat" --cache "$cache/cctv"

# Wycheproof: every file, with runs of near-identical tests cut to their
# first and last member, and the DER and PKCS #8 encodings dropped because
# they repeat the raw keys in every record.
for set in 512 768 1024; do
  for kind in test encaps_test keygen_seed_test semi_expanded_decaps_test; do
    python3 -I scripts/wycheproof2kat.py "mlkem_${set}_$kind" "$out/wycheproof/mlkem_${set}_$kind.kat" \
      --cache "$cache/wycheproof" --family-ends
  done
done
for set in 44 65 87; do
  for kind in sign_seed sign_noseed verify; do
    python3 -I scripts/wycheproof2kat.py "mldsa_${set}_${kind}_test" "$out/wycheproof/mldsa_${set}_${kind}_test.kat" \
      --cache "$cache/wycheproof" --family-ends --drop publicKeyDer --drop privateKeyPkcs8
  done
done
