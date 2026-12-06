#!/usr/bin/env bash
# Regenerate the finite-field Diffie-Hellman vectors from their pinned
# sources: the named groups of RFC 7919, RFC 3526, and RFC 5114, checked
# against each prime's formula; and the NIST ACVP-Server KAS-FFC sets, the
# dhEphem groups of KAS-FFC-SSC-Sp800-56Ar3; the dhStatic groups of
# KAS-FFC-Sp800-56Ar3, the first 4 tests of each and the first passing test
# of each disposition, whose shared secrets z are tested and not their key
# derivation; and safePrimes key generation and verification.
# crates/oxi-ssl-pkey/src/dh/constants.rs comes from the groups' vector file
# through scripts/dh-groups.py.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=crates/oxi-ssl-conformance/vectors

python3 -I scripts/vectors/dh-rfc2kat.py "$out/rfc-groups/dh.kat"

python3 -I scripts/acvp2kat.py KAS-FFC-SSC-Sp800-56Ar3 "$out/acvp/kas-ffc-ssc.kat" \
  --group scheme=dhEphem
python3 -I scripts/acvp2kat.py KAS-FFC-Sp800-56Ar3 "$out/acvp/kas-ffc-dhstatic.kat" \
  --group scheme=dhStatic --limit 4 --cover testCaseDisposition
python3 -I scripts/acvp2kat.py safePrimes-keyGen-1.0 "$out/acvp/safeprimes-keygen.kat"
python3 -I scripts/acvp2kat.py safePrimes-keyVer-1.0 "$out/acvp/safeprimes-keyver.kat"

for file in acvp/kas-ffc-ssc.kat acvp/kas-ffc-dhstatic.kat acvp/safeprimes-keygen.kat \
  acvp/safeprimes-keyver.kat; do
  echo "$out/$file: $(grep -c '^tcId' "$out/$file") records"
done
