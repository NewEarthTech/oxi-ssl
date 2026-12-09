#!/usr/bin/env bash
# Usage: scripts/tls-fixtures.sh ORACLE OUTDIR
#
# Adds TLS 1.3 handshake fixtures to an oracle fixture folder that
# scripts/oracle-fixtures.sh made (crates/oxi-ssl-conformance/vectors/oracle/
# <version>): OUTDIR/tls/ and its lines in OUTDIR/MANIFEST.tsv.
#
#   self/<SCHEME>.pem   self-signed end-entity certificate for each TLS 1.3
#                       CertificateVerify scheme in scope, named as the IANA
#                       registry and `-sigalgs` name it (ecdsa_secp256r1_sha256,
#                       ed25519, mldsa65, slhdsa_shake_256f, ...)
#   self/<SCHEME>.key   its private key, PKCS#8 PEM
#   self/rsa_pss_rsae.{pem,key}, self/rsa_pss_pss.{pem,key}
#                       RSA-2048 keys under rsaEncryption and under RSASSA-PSS
#                       (no parameters), for the rsa_pss_rsae_* and
#                       rsa_pss_pss_* schemes, with self-signed certificates
#                       (sha256WithRSAEncryption and RSASSA-PSS with SHA-256)
#   self/rsa_3prime.{pem,key}
#                       a three-prime RSA-2048 key under rsaEncryption with
#                       its self-signed certificate, as rsa_pss_rsae's
#   chain/root.pem, chain/intermediate.pem, chain/leaf.pem, chain/leaf.key
#                       a three-level ML-DSA chain (ML-DSA-87 root, ML-DSA-65
#                       intermediate, ML-DSA-44 leaf) that must pass
#                       `openssl verify` or the script fails
#   bad/expired.{pem,key}, bad/wrong-host.{pem,key}, bad/unknown-ca.{pem,key},
#   bad/stranger-root.pem
#                       ML-DSA-44 leaves that path validation refuses: one the
#                       chain's root issued that expired in 2021, one it issued
#                       for DNS:wrong.example, and one from a root no test
#                       trusts
#   inputs/ext.cnf, inputs/wrong-host.cnf
#                       the extension sections the commands read
#
# Every certificate names CN=localhost and carries subjectAltName
# DNS:localhost, IP:127.0.0.1, so `s_client -verify_hostname localhost`
# accepts it. Keys are fixed and signatures deterministic, so the files
# regenerate byte for byte, and both oracle versions write the same bytes,
# except the RSA ones, whose keys are new each run (genpkey has no seed for
# RSA) and whose RSASSA-PSS signature salts are random:
# ML-DSA and SLH-DSA keys come from `genpkey -pkeyopt hexseed:` and sign with
# deterministic:1; Ed25519, Ed448 and EC keys are PKCS#8 built with
# `asn1parse -genconf` from fixed private key bytes, and ECDSA signs with
# nonce-type:1 (RFC 6979). These keys are test keys and nothing else.
#
# A rerun removes tls/ and the tls/ manifest lines of the last run first.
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

# As in scripts/oracle-fixtures.sh: no configuration file, fixed locale.
export OPENSSL_CONF=/dev/null
export LC_ALL=C

work=$(mktemp -d "$out/.tls-fixtures.XXXXXX")
cleanup() { if [ -d "$work" ]; then rm -r -- "$work"; fi; }
trap cleanup EXIT
cd "$work"
tmp=.tmp
mkdir -p "$tmp" tls/{self,chain,bad,inputs}
: > manifest.tsv

log() { printf '%s\t%s\n' "$1" "$2" >> "$work/manifest.tsv"; }
o() { "$oracle" "$@" </dev/null; }

# made FILE NOTE ARGS...: run openssl ARGS, which write FILE themselves.
made() {
  local f=$1 note=$2; shift 2
  o "$@"
  log "$f" "openssl $*$note"
}

# hexseq START COUNT: COUNT bytes counting up from START, as hex.
hexseq() {
  local i s=""
  for ((i = 0; i < $2; i++)); do s+=$(printf '%02x' $((($1 + i) & 255))); done
  printf '%s' "$s"
}

notbefore=20260101000000Z
notafter=20360101000000Z

# key ALG START OUT: write OUT, a private key of ALG whose seed or private key
# bytes count up from START; sets note to how it was made.
key() {
  local alg=$1 start=$2 k=$3 n oid curve cnf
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
    *) echo "no key recipe for $alg" >&2; exit 1 ;;
  esac
  case $alg in
    ML-* | SLH-*)
      o genpkey -algorithm "$alg" -pkeyopt "hexseed:$(hexseq "$start" "$n")" -out "$k"
      note="genpkey -algorithm $alg -pkeyopt hexseed:<$n bytes counting up from $start>"
      return ;;
  esac
  cnf=$tmp/key.cnf
  case $alg in
    P-*)
      # The scalar's first byte is 00 so it stays below the group order.
      printf 'asn1=SEQUENCE:pk\n[pk]\nv=INT:0\nalg=SEQUENCE:alg\nkey=OCTWRAP,SEQUENCE:ec\n[alg]\na=OID:id-ecPublicKey\nc=OID:%s\n[ec]\nv=INT:1\nk=FORMAT:HEX,OCT:00%s\n' \
        "$curve" "$(hexseq "$start" $((n - 1)))" > "$cnf"
      note="PKCS#8 from asn1parse -genconf, private key 00 then $((n - 1)) bytes counting up from $start" ;;
    *)
      printf 'asn1=SEQUENCE:pk\n[pk]\nv=INT:0\nalg=SEQUENCE:alg\nkey=OCTWRAP,FORMAT:HEX,OCT:%s\n[alg]\na=OID:%s\n' \
        "$(hexseq "$start" "$n")" "$oid" > "$cnf"
      note="PKCS#8 from asn1parse -genconf, private key $n bytes counting up from $start" ;;
  esac
  o asn1parse -genconf "$cnf" -noout -out "$tmp/key.der"
  o pkey -inform DER -in "$tmp/key.der" -out "$k"
}

# signer ALG: set sig to the signing options for a key of ALG.
signer() {
  case $1 in
    ML-DSA-* | SLH-DSA-*) sig=(-sigopt deterministic:1) ;;
    ED*) sig=() ;;
    P-256) sig=(-sha256 -sigopt nonce-type:1) ;;
    P-384) sig=(-sha384 -sigopt nonce-type:1) ;;
    P-521) sig=(-sha512 -sigopt nonce-type:1) ;;
    *) echo "no signer for $1" >&2; exit 1 ;;
  esac
}

cat > tls/inputs/ext.cnf <<'EOF'
[server]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier=hash

[root]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash

[intermediate]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always

[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EOF
log tls/inputs/ext.cnf "extension sections server (self-signed end-entity certificates), root, intermediate and leaf, written by the script"

# --- self/ -------------------------------------------------------------------
# SCHEME KEY-ALGORITHM
self=(
  "ecdsa_secp256r1_sha256 P-256"
  "ecdsa_secp384r1_sha384 P-384"
  "ecdsa_secp521r1_sha512 P-521"
  "ed25519 ED25519"
  "ed448 ED448"
  "mldsa44 ML-DSA-44"
  "mldsa65 ML-DSA-65"
  "mldsa87 ML-DSA-87"
)
for s in sha2_128s sha2_128f sha2_192s sha2_192f sha2_256s sha2_256f \
  shake_128s shake_128f shake_192s shake_192f shake_256s shake_256f; do
  set="${s%%_*}"
  size="${s#*_}"
  self+=("slhdsa_$s SLH-DSA-${set^^}-$size")
done

serial=8192
start=16
for row in "${self[@]}"; do
  read -r scheme alg <<< "$row"
  f=tls/self/$scheme
  key "$alg" "$start" "$f.key"
  log "$f.key" "openssl $note"
  signer "$alg"
  made "$f.pem" "; key: tls/self/$scheme.key" x509 -new -key "$f.key" -subj /CN=localhost \
    -set_serial "$serial" -not_before "$notbefore" -not_after "$notafter" "${sig[@]}" \
    -extfile tls/inputs/ext.cnf -extensions server -out "$f.pem"
  serial=$((serial + 1))
  start=$((start + 1))
done

# RSA-2048 under rsaEncryption and under RSASSA-PSS with no parameters.
for row in "rsa_pss_rsae RSA -sha256" "rsa_pss_pss RSA-PSS -sha256"; do
  read -r name alg digest <<< "$row"
  f=tls/self/$name
  o genpkey -quiet -algorithm "$alg" -pkeyopt rsa_keygen_bits:2048 -out "$f.key"
  log "$f.key" "openssl genpkey -algorithm $alg -pkeyopt rsa_keygen_bits:2048 (a new key each run)"
  made "$f.pem" "; key: tls/self/$name.key" x509 -new -key "$f.key" -subj /CN=localhost \
    -set_serial "$serial" -not_before "$notbefore" -not_after "$notafter" "$digest" \
    -extfile tls/inputs/ext.cnf -extensions server -out "$f.pem"
  serial=$((serial + 1))
done

# A three-prime RSA-2048 key (RFC 8017, section 3.2) under rsaEncryption.
f=tls/self/rsa_3prime
o genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_keygen_primes:3 -out "$f.key"
log "$f.key" "openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_keygen_primes:3 (a new key each run)"
made "$f.pem" "; key: tls/self/rsa_3prime.key" x509 -new -key "$f.key" -subj /CN=localhost \
  -set_serial "$serial" -not_before "$notbefore" -not_after "$notafter" -sha256 \
  -extfile tls/inputs/ext.cnf -extensions server -out "$f.pem"
serial=$((serial + 1))

# --- chain/ ------------------------------------------------------------------
key ML-DSA-87 96 "$tmp/root.key"
log tls/chain/root.pem "root key: openssl $note (the key is not kept)"
made tls/chain/root.pem "" x509 -new -key "$tmp/root.key" -subj /CN=oxi-ssl-test-root \
  -set_serial 1 -not_before "$notbefore" -not_after "$notafter" -sigopt deterministic:1 \
  -extfile tls/inputs/ext.cnf -extensions root -out tls/chain/root.pem
key ML-DSA-65 97 "$tmp/intermediate.key"
log tls/chain/intermediate.pem "intermediate key: openssl $note (the key is not kept)"
made tls/chain/intermediate.pem "" x509 -new -force_pubkey "$tmp/intermediate.key" \
  -subj /CN=oxi-ssl-test-intermediate -CA tls/chain/root.pem -CAkey "$tmp/root.key" -set_serial 2 \
  -not_before "$notbefore" -not_after "$notafter" -sigopt deterministic:1 \
  -extfile tls/inputs/ext.cnf -extensions intermediate -out tls/chain/intermediate.pem
key ML-DSA-44 98 tls/chain/leaf.key
log tls/chain/leaf.key "openssl $note"
made tls/chain/leaf.pem "; key: tls/chain/leaf.key" x509 -new -force_pubkey tls/chain/leaf.key \
  -subj /CN=localhost -CA tls/chain/intermediate.pem -CAkey "$tmp/intermediate.key" -set_serial 3 \
  -not_before "$notbefore" -not_after "$notafter" -sigopt deterministic:1 \
  -extfile tls/inputs/ext.cnf -extensions leaf -out tls/chain/leaf.pem
o verify -CAfile tls/chain/root.pem -untrusted tls/chain/intermediate.pem tls/chain/leaf.pem > /dev/null

# --- bad/ --------------------------------------------------------------------
# Leaves the chain's root issues directly that path validation refuses: one
# expired, one for another host name, and one from a root no one trusts.
printf '[wrong-host]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:wrong.example\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n' \
  > tls/inputs/wrong-host.cnf
log tls/inputs/wrong-host.cnf "extension section wrong-host: a leaf for DNS:wrong.example, written by the script"
key ML-DSA-87 99 "$tmp/stranger.key"
log tls/bad/stranger-root.pem "stranger root key: openssl $note (the key is not kept)"
made tls/bad/stranger-root.pem "" x509 -new -key "$tmp/stranger.key" -subj /CN=oxi-ssl-test-stranger \
  -set_serial 1 -not_before "$notbefore" -not_after "$notafter" -sigopt deterministic:1 \
  -extfile tls/inputs/ext.cnf -extensions root -out tls/bad/stranger-root.pem
# NAME ISSUER-CERT ISSUER-KEY NOT-BEFORE NOT-AFTER EXTFILE SECTION SEED
for row in "expired tls/chain/root.pem $tmp/root.key 20200101000000Z 20210101000000Z tls/inputs/ext.cnf leaf 100" \
  "wrong-host tls/chain/root.pem $tmp/root.key $notbefore $notafter tls/inputs/wrong-host.cnf wrong-host 101" \
  "unknown-ca tls/bad/stranger-root.pem $tmp/stranger.key $notbefore $notafter tls/inputs/ext.cnf leaf 102"; do
  read -r name issuer issuer_key nb na extfile section seed <<< "$row"
  key ML-DSA-44 "$seed" "tls/bad/$name.key"
  log "tls/bad/$name.key" "openssl $note"
  made "tls/bad/$name.pem" "; key: tls/bad/$name.key" x509 -new -force_pubkey "tls/bad/$name.key" \
    -subj /CN=localhost -CA "$issuer" -CAkey "$issuer_key" -set_serial "$seed" \
    -not_before "$nb" -not_after "$na" -sigopt deterministic:1 \
    -extfile "$extfile" -extensions "$section" -out "tls/bad/$name.pem"
done

# Swap the new files in for the last run's, then the manifest lines.
if [ -d "$out/tls" ]; then rm -r -- "$out/tls"; fi
mv tls "$out/tls"
{ grep -v '^tls/' "$out/MANIFEST.tsv" || true; cat manifest.tsv; } > merged.tsv
mv merged.tsv "$out/MANIFEST.tsv"
echo "wrote $(wc -l < manifest.tsv) tls files to $out/tls"
