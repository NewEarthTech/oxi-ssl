#!/usr/bin/env bash
# Generate the DER and PEM samples that the oxi-ssl-asn1 and oxi-ssl-pem
# round-trip tests read: PKCS#8 and SPKI keys, a self-signed certificate, a
# certificate signing request, and a CRL. Every key is new on each run.
#
# usage: scripts/der-fixtures.sh ORACLE OUTDIR
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 ORACLE OUTDIR" >&2; exit 2; }
oracle=$1
out=$2
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

keys=(
  "rsa-2048 -algorithm RSA -pkeyopt rsa_keygen_bits:2048"
  "ec-p256 -algorithm EC -pkeyopt ec_paramgen_curve:P-256"
  "ed25519 -algorithm Ed25519"
  "x25519 -algorithm X25519"
  "ml-kem-768 -algorithm ML-KEM-768"
  "ml-dsa-65 -algorithm ML-DSA-65"
  "slh-dsa-sha2-128s -algorithm SLH-DSA-SHA2-128s"
)
for entry in "${keys[@]}"; do
  read -r name genpkey_args <<<"$entry"
  read -ra genpkey_args <<<"$genpkey_args"
  "$oracle" genpkey -quiet "${genpkey_args[@]}" -out "$work/$name.pem"
  "$oracle" pkcs8 -topk8 -nocrypt -in "$work/$name.pem" -outform DER -out "$out/$name.pkcs8.der"
  "$oracle" pkcs8 -topk8 -nocrypt -in "$work/$name.pem" -out "$out/$name.pkcs8.pem"
  "$oracle" pkey -in "$work/$name.pem" -pubout -outform DER -out "$out/$name.spki.der"
  "$oracle" pkey -in "$work/$name.pem" -pubout -out "$out/$name.spki.pem"
done

ca_key="$work/ml-dsa-65.pem"
"$oracle" req -x509 -new -key "$ca_key" -days 30 \
  -subj "/C=US/O=oxi-ssl/CN=oxi-ssl fixture CA/emailAddress=ca@fixture.example" \
  -addext "keyUsage=critical,digitalSignature,keyCertSign,cRLSign" \
  -addext "subjectAltName=DNS:ca.fixture.example,email:ca@fixture.example" \
  -out "$work/cert.pem"
"$oracle" x509 -in "$work/cert.pem" -outform DER -out "$out/cert.der"
"$oracle" x509 -in "$work/cert.pem" -out "$out/cert.pem"

"$oracle" req -new -key "$work/ec-p256.pem" \
  -subj "/C=US/O=oxi-ssl/CN=oxi-ssl fixture request" \
  -addext "subjectAltName=DNS:request.fixture.example" \
  -out "$work/csr.pem"
"$oracle" req -in "$work/csr.pem" -outform DER -out "$out/csr.der"
"$oracle" req -in "$work/csr.pem" -out "$out/csr.pem"

"$oracle" x509 -req -in "$work/csr.pem" -CA "$work/cert.pem" -CAkey "$ca_key" \
  -set_serial 4096 -days 30 -out "$work/leaf.pem" 2>/dev/null
: >"$work/index.txt"
echo 01 >"$work/crlnumber"
cat >"$work/ca.cnf" <<EOF
[ ca ]
default_ca = fixture

[ fixture ]
database = $work/index.txt
crlnumber = $work/crlnumber
certificate = $work/cert.pem
private_key = $ca_key
default_md = default
default_crl_days = 30
crl_extensions = crl_extensions

[ crl_extensions ]
authorityKeyIdentifier = keyid:always
EOF
"$oracle" ca -config "$work/ca.cnf" -revoke "$work/leaf.pem" -crl_reason keyCompromise 2>/dev/null
"$oracle" ca -config "$work/ca.cnf" -gencrl -out "$work/crl.pem" 2>/dev/null
"$oracle" crl -in "$work/crl.pem" -outform DER -out "$out/crl.der"
"$oracle" crl -in "$work/crl.pem" -out "$out/crl.pem"

echo "wrote $(find "$out" -maxdepth 1 -type f | wc -l) files to $out with $("$oracle" version)"
