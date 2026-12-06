#!/usr/bin/env bash
# Usage: scripts/x509-csr-fixtures.sh ORACLE OUTDIR
#
# Adds certificate request (PKCS #10) fixtures to an oracle fixture folder
# that scripts/oracle-fixtures.sh made (crates/oxi-ssl-conformance/vectors/
# oracle/<version>): OUTDIR/x509-csr/ and its lines in OUTDIR/MANIFEST.tsv.
#
#   <family>/plain.csr.pem   `openssl req -new` for a key of each signing
#                            family, subject /C=US/O=oxi-ssl/CN=<family>
#   <family>/ext.csr.pem     the same with an extensionRequest (-addext
#                            subjectAltName, keyUsage, extendedKeyUsage and
#                            basicConstraints)
#   attributes/*.csr.pem     Ed25519 requests with a challengePassword, an
#                            unstructuredName, both with extensions, an
#                            empty subject, a multi-valued RDN, the NEW
#                            CERTIFICATE REQUEST label (-newhdr), and every
#                            DirectoryString type for the password
#   *.csr.der                each PEM file's DER, from `openssl req
#                            -outform DER`
#   tools/*.csr.der          requests other tools write that the oracles
#                            read, verify and issue from: Go's crypto/x509
#                            with a challengePassword in its deprecated
#                            Attributes field, which it writes as SEQUENCE
#                            { SEQUENCE { type, PrintableString } }, for an
#                            Ed25519, P-256, RSA and each ML-DSA key
#                            (go-<key>-attrs), and Python cryptography with
#                            an IA5String challengePassword (py-cp-ia5)
#
# Keys are the fixed-seed recipes of scripts/x509-path-fixtures.sh and every
# signature is deterministic but RSASSA-PSS's, so every request but the RSA
# ones regenerates byte for byte and both oracle versions write the same
# bytes. Private keys stay in the temporary directory. The tools/ requests
# need a Go with crypto/mldsa (Go 1.27 wrote these) and a Python 3 with
# cryptography (set X509_CSR_PYTHON when `python3` lacks it); their Ed25519
# keys come from fixed seeds, the others' keys or signatures from the
# tools' randomness, so the P-256, RSA and ML-DSA ones differ from run to
# run.
#
# A rerun removes x509-csr/ and the x509-csr/ manifest lines of the last run
# first.
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 ORACLE OUTDIR" >&2
  exit 2
fi
oracle=$(command -v "$1")
out=$2
if [ ! -f "$out/MANIFEST.tsv" ]; then
  echo "$out has no MANIFEST.tsv; run scripts/oracle-fixtures.sh first" >&2
  exit 2
fi
out=$(cd "$out" && pwd)

export OPENSSL_CONF=/dev/null
export LC_ALL=C

work=$(mktemp -d "$out/.x509-csr-fixtures.XXXXXX")
cleanup() { if [ -d "$work" ]; then rm -r -- "$work"; fi; }
trap cleanup EXIT
cd "$work"
tmp=.tmp
top=x509-csr
mkdir -p "$tmp/keys" "$top"
: > manifest.tsv

log() { printf '%s\t%s\n' "$1" "$2" >> "$work/manifest.tsv"; }
o() { "$oracle" "$@" </dev/null; }

python=${X509_CSR_PYTHON:-python3}
if ! command -v go > /dev/null || ! "$python" -I -c 'import cryptography' 2> /dev/null; then
  echo "the tools/ requests need go and a python3 with cryptography (X509_CSR_PYTHON)" >&2
  exit 2
fi

hexseq() {
  local i s=""
  for ((i = 0; i < $2; i++)); do s+=$(printf '%02x' $((($1 + i) & 255))); done
  printf '%s' "$s"
}

# --- Keys (the recipes of scripts/x509-path-fixtures.sh) ---------------------
key() {
  local alg=$1 start=$2 n oid curve
  k=$tmp/keys/$alg-$start.pem
  if [ -f "$k" ]; then return; fi
  case $alg in
    ML-DSA-*) n=32 ;;
    SLH-DSA-*128*) n=48 ;;
    SLH-DSA-*192*) n=72 ;;
    SLH-DSA-*256*) n=96 ;;
    ED25519) n=32; oid=ED25519 ;;
    ED448) n=57; oid=ED448 ;;
    P-256) n=32; curve=prime256v1 ;;
    P-384) n=48; curve=secp384r1 ;;
    P-521) n=66; curve=secp521r1 ;;
    RSA | RSA+PSS)
      o genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$k"
      echo "genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 (a new key each run)" > "${k%.pem}.txt"
      return ;;
    RSA-PSS)
      o genpkey -quiet -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_pss_keygen_md:sha256 \
        -pkeyopt rsa_pss_keygen_mgf1_md:sha256 -pkeyopt rsa_pss_keygen_saltlen:32 -out "$k"
      echo "genpkey -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_pss_keygen_md:sha256 -pkeyopt rsa_pss_keygen_mgf1_md:sha256 -pkeyopt rsa_pss_keygen_saltlen:32 (a new key each run)" > "${k%.pem}.txt"
      return ;;
    *) echo "no key recipe for $alg" >&2; exit 1 ;;
  esac
  local cnf=${k%.pem}.cnf
  case $alg in
    ML-* | SLH-*)
      o genpkey -algorithm "$alg" -pkeyopt "hexseed:$(hexseq "$start" "$n")" -out "$k"
      echo "genpkey -algorithm $alg -pkeyopt hexseed:<$n bytes counting up from $start>" > "${k%.pem}.txt"
      return ;;
    P-*)
      printf 'asn1=SEQUENCE:pk\n[pk]\nv=INT:0\nalg=SEQUENCE:alg\nkey=OCTWRAP,SEQUENCE:ec\n[alg]\na=OID:id-ecPublicKey\nc=OID:%s\n[ec]\nv=INT:1\nk=FORMAT:HEX,OCT:00%s\n' \
        "$curve" "$(hexseq "$start" $((n - 1)))" > "$cnf"
      echo "PKCS#8 from asn1parse -genconf, $curve private key 00 then $((n - 1)) bytes counting up from $start" > "${k%.pem}.txt" ;;
    *)
      printf 'asn1=SEQUENCE:pk\n[pk]\nv=INT:0\nalg=SEQUENCE:alg\nkey=OCTWRAP,FORMAT:HEX,OCT:%s\n[alg]\na=OID:%s\n' \
        "$(hexseq "$start" "$n")" "$oid" > "$cnf"
      echo "PKCS#8 from asn1parse -genconf, private key $n bytes counting up from $start" > "${k%.pem}.txt" ;;
  esac
  o asn1parse -genconf "$cnf" -noout -out "${k%.pem}.der"
  o pkey -inform DER -in "${k%.pem}.der" -out "$k"
}

keynote() { printf '; key: %s' "$(cat "${1%.pem}.txt")"; }

signer() {
  case $1 in
    ML-DSA-* | SLH-DSA-*) sig=(-sigopt deterministic:1) ;;
    ED*) sig=() ;;
    P-256) sig=(-sha256 -sigopt nonce-type:1) ;;
    P-384) sig=(-sha384 -sigopt nonce-type:1) ;;
    P-521) sig=(-sha512 -sigopt nonce-type:1) ;;
    RSA | RSA-PSS) sig=(-sha256) ;;
    RSA+PSS) sig=(-sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 -sigopt rsa_mgf1_md:sha256) ;;
    *) echo "no signer for $1" >&2; exit 1 ;;
  esac
}

ext=(-addext "subjectAltName=DNS:leaf.example,IP:192.0.2.1" -addext "keyUsage=critical,digitalSignature"
  -addext "extendedKeyUsage=serverAuth,clientAuth" -addext "basicConstraints=critical,CA:FALSE")

# req FILE ALG:START [REQ ARGS...]: FILE (PEM) from `openssl req -new` with
# the key ALG-START, and its DER.
req() {
  local f=$1 spec=$2; shift 2
  local alg=${spec%:*}
  key "$alg" "${spec#*:}"
  signer "$alg"
  mkdir -p "$(dirname "$f")"
  o req -new -key "$k" "${sig[@]}" "$@" -out "$f"
  log "$f" "openssl req -new -key <key> ${sig[*]} $*$(keynote "$k")"
  o req -in "$f" -outform DER -out "${f%.pem}.der"
  log "${f%.pem}.der" "openssl req -in $f -outform DER"
}

seed=0
for f in ML-DSA-44 ML-DSA-65 ML-DSA-87 \
  SLH-DSA-SHA2-128s SLH-DSA-SHA2-128f SLH-DSA-SHA2-192s SLH-DSA-SHA2-192f SLH-DSA-SHA2-256s SLH-DSA-SHA2-256f \
  SLH-DSA-SHAKE-128s SLH-DSA-SHAKE-128f SLH-DSA-SHAKE-192s SLH-DSA-SHAKE-192f SLH-DSA-SHAKE-256s SLH-DSA-SHAKE-256f \
  ED25519 ED448 P-256 P-384 P-521 RSA RSA-PSS RSA+PSS; do
  seed=$((seed + 8))
  subj="/C=US/O=oxi-ssl/CN=${f//+/-}"
  req "$top/$f/plain.csr.pem" "$f:$seed" -subj "$subj"
  req "$top/$f/ext.csr.pem" "$f:$seed" -subj "$subj" "${ext[@]}"
done

# attrcnf NAME [LINE...]: a req config with prompt=no, subject CN=attr and
# the attribute LINEs, in $tmp/NAME.cnf.
attrcnf() {
  local name=$1; shift
  { printf '[req]\ndistinguished_name=dn\nattributes=attrs\nprompt=no\n[dn]\nCN=attr\n[attrs]\n'
    printf '%s\n' "$@"; } > "$tmp/$name.cnf"
  cp "$tmp/$name.cnf" "$top/attributes/$name.cnf"
  log "$top/attributes/$name.cnf" "the req configuration file for $name.csr.pem, written by the script"
}
mkdir -p "$top/attributes"
a=$top/attributes
attrcnf challenge "challengePassword=correct horse"
req "$a/challenge.csr.pem" ED25519:100 -config "$tmp/challenge.cnf"
attrcnf unstructured "unstructuredName=Example Unit 7"
req "$a/unstructured.csr.pem" ED25519:100 -config "$tmp/unstructured.cnf"
attrcnf both "challengePassword=correct horse" "unstructuredName=Example Unit 7"
req "$a/both.csr.pem" ED25519:100 -config "$tmp/both.cnf"
req "$a/both-ext.csr.pem" ED25519:100 -config "$tmp/both.cnf" "${ext[@]}"
attrcnf printable "challengePassword=correct horse" "unstructuredName=Example Unit 7"
sed -i 's/^prompt=no$/prompt=no\nstring_mask=default/' "$tmp/printable.cnf"
cp "$tmp/printable.cnf" "$a/printable.cnf"
req "$a/printable.csr.pem" ED25519:100 -config "$tmp/printable.cnf"
attrcnf latin "challengePassword=caf$(printf '\xc3\xa9') au lait"
req "$a/latin.csr.pem" ED25519:100 -config "$tmp/latin.cnf" -utf8
req "$a/empty-subject.csr.pem" ED25519:100 -subj / "${ext[@]}"
req "$a/multi-valued.csr.pem" ED25519:100 -subj "/O=oxi-ssl/CN=a+UID=b"
req "$a/newhdr.csr.pem" ED25519:100 -subj /CN=newhdr -newhdr
req "$a/every-extension.csr.pem" ED25519:100 -subj /CN=every "${ext[@]}" \
  -addext "subjectKeyIdentifier=hash" -addext "certificatePolicies=1.2.3.4" \
  -addext "nameConstraints=permitted;DNS:example.com" -addext "1.2.3.4=critical,DER:0500" \
  -addext "crlDistributionPoints=URI:http://crl.example/a.crl" -addext "freshestCRL=URI:http://crl.example/d.crl"

# Requests from other tools, each passed by the oracle's `req -verify`; the
# conformance tests issue from them with `x509 -req`.
t=$top/tools
mkdir -p "$t" "$tmp/go"
cat > "$tmp/go/main.go" <<'GO'
// Requests from Go's crypto/x509 with a challengePassword in the deprecated
// Attributes field. Usage: go run . OUTDIR
package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"os"
	"path/filepath"
)

func main() {
	seed := bytes.Repeat([]byte{7}, 32)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	keys := map[string]crypto.Signer{"ed25519": ed25519.NewKeyFromSeed(seed), "p256": ec, "rsa": rsaKey}
	for name, params := range map[string]mldsa.Parameters{"mldsa44": mldsa.MLDSA44(), "mldsa65": mldsa.MLDSA65(), "mldsa87": mldsa.MLDSA87()} {
		key, err := mldsa.NewPrivateKey(params, seed)
		if err != nil {
			panic(err)
		}
		keys[name] = key
	}
	password := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}
	for name, key := range keys {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: "go", Organization: []string{"Org"}},
			DNSNames: []string{"go.example"},
			Attributes: []pkix.AttributeTypeAndValueSET{{Type: password,
				Value: [][]pkix.AttributeTypeAndValue{{{Type: password, Value: "secret"}}}}},
		}, key)
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(filepath.Join(os.Args[1], "go-"+name+"-attrs.csr.der"), der, 0o644); err != nil {
			panic(err)
		}
	}
}
GO
printf 'module csrs\n\ngo 1.26\n' > "$tmp/go/go.mod"
cp "$tmp/go/main.go" "$t/go-main.go.txt"
log "$t/go-main.go.txt" "the Go program that writes tools/go-*-attrs.csr.der, written by the script and run with go run ($(go version))"
(cd "$tmp/go" && go run . "$work/$t")
cat > "$tmp/py.py" <<'PY'
"""A request from Python cryptography with an IA5String challengePassword."""
import sys

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import AttributeOID, NameOID

key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "py"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Org")])
request = (x509.CertificateSigningRequestBuilder().subject_name(name)
           .add_attribute(AttributeOID.CHALLENGE_PASSWORD, b"secret", _tag=x509.name._ASN1Type.IA5String)
           .sign(key, None))
open(sys.argv[1], "wb").write(request.public_bytes(serialization.Encoding.DER))
PY
cp "$tmp/py.py" "$t/py-cp-ia5.py.txt"
log "$t/py-cp-ia5.py.txt" "the Python program that writes tools/py-cp-ia5.csr.der, written by the script and run with cryptography $("$python" -I -c 'import cryptography; print(cryptography.__version__)')"
"$python" -I "$tmp/py.py" "$t/py-cp-ia5.csr.der"
for f in "$t"/*.csr.der; do
  o req -inform DER -in "$f" -verify -noout > /dev/null 2>&1 || { echo "$f: req -verify refused it" >&2; exit 1; }
  case $f in
    */go-*) log "$f" "go run $t/go-main.go.txt; key and signature from Go's crypto/rand but Ed25519's (seed 32 bytes of 7) and ML-DSA's (seed 32 bytes of 7, signature hedged)" ;;
    *) log "$f" "python3 $t/py-cp-ia5.py.txt (Ed25519 seed 32 bytes of 7)" ;;
  esac
done

# Swap the new files in for the last run's, then the manifest lines.
if [ -d "$out/$top" ]; then rm -r -- "${out:?}/$top"; fi
mv "$top" "$out/$top"
{ grep -v "^$top/" "$out/MANIFEST.tsv" || true; grep "^$top/" manifest.tsv; } > merged.tsv
mv merged.tsv "$out/MANIFEST.tsv"
echo "wrote $(grep -c "^$top/" manifest.tsv) x509-csr files to $out/$top"
