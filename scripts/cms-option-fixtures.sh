#!/usr/bin/env bash
# Usage: scripts/cms-option-fixtures.sh ORACLE CMSDIR
#
# Adds the messages of the cms options to a CMS fixture folder that
# scripts/cms-fixtures.sh made (crates/oxi-ssl-conformance/vectors/oracle/
# <version>/cms), from its certs/, keys/ and inputs/, and prints a manifest
# line for each file it writes. cms-fixtures.sh runs it last; run alone, it
# adds the two folders to a folder made before it existed.
#
#   receipt/   signed receipts (RFC 2634): msg.txt signed by ED25519 with
#              each kind of receipt request, attached (all, first, from, to)
#              and detached as S/MIME (detached.eml, its boundary made
#              fixed); the receipts RSA signs for all.der in DER, PEM and
#              S/MIME (all-rsa.*) and ED25519 for first.der (first-ed.der);
#              and all.der with an RSA signer added by -resign -noattr
#              (resigned.der), whose first SignerInfo asks for nothing
#   options/   messages the oracle encrypts or signs at random: Camellia-128
#              and Camellia-256 in CBC and ECB mode and AES-128 in ECB mode to
#              RSA, Camellia to P-256, KEK and password recipients and AES in
#              ECB mode to a password recipient, ARIA-128 and ARIA-256 in CBC
#              mode and ARIA-192 in ECB mode to RSA, ARIA to P-256, KEK and
#              password recipients, ARIA-256 in ECB mode to a password
#              recipient, ARIA-128 in CFB, ARIA-192 in OFB, ARIA-256 in CTR and
#              ARIA-128 in GCM mode to RSA, ARIA-192 in GCM mode to P-256 and
#              ARIA-256 in GCM mode to a KEK recipient, ARIA-128 in CFB mode
#              to a password recipient (which the oracle cannot unwrap
#              itself), AES-128 in CFB, AES-256 in OFB, Camellia-192 in CFB,
#              Camellia-128 in OFB and Camellia-256 in CTR mode to RSA,
#              AES-192 in OFB mode to a KEK recipient, Camellia-128 in CTR
#              mode to P-256, Camellia-256 in OFB mode to a password
#              recipient under a Camellia-CBC -kekcipher and AES-128 in CFB
#              mode to one without (which the oracle cannot unwrap itself),
#              two-key Triple-DES in ECB mode (des-ede) to RSA, P-256 (by
#              its other name, des-ede-ecb), KEK and password recipients,
#              smime's des-ede and AES-128 in ECB mode to RSA (smime-*.der),
#              RFC 3217's Triple-DES wrap over msg.txt's first 64 bytes
#              (des3-wrap*.der) to RSA, P-256 (by its other name,
#              DES3-WRAP), KEK, password (under an AES-128-CBC -kekcipher:
#              without one the oracle crashes) and ML-KEM recipients, and
#              smime's to RSA, over empty content, over 4,080 and 8,192 bytes
#              of msg.txt repeated (which the oracle cannot read: it wraps
#              8,192 bytes as two wraps of 4,096), and the 64 bytes' message
#              to RSA with its last byte changed, so its checksum fails
#              (des3-wrap-bad-checksum.der),
#              cofactor ECDH on P-256 and
#              P-384 under SHA-1, SHA-256 and SHA-384, RSA-PSS signatures
#              with a 20-byte, the longest, and the digest's salt, and two
#              signers for -verify_partial: msg.txt signed by ED25519 with
#              tls.pem (serverAuth only) added by -resign (partial-tls.eml),
#              and the crafted
#              bad-signature.der with RSA added (partial-badsig.der)
#
# The receipt requests carry a random content identifier and the options
# messages a random key, IV, ephemeral key or salt, so a rerun changes every
# file but the receipts' structure; the folders are kept as made once.
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 ORACLE CMSDIR" >&2
  exit 2
fi
oracle=$(command -v "$1")
dir=$(cd "$2" && pwd)
export OPENSSL_CONF=/dev/null
export LC_ALL=C
cd "$dir"
o() { "$oracle" "$@" </dev/null; }
log() { printf 'cms/%s\t%s\n' "$1" "$2"; }

mkdir -p receipt options
sign=(cms -sign -signer certs/ED25519.pem -inkey keys/ED25519.pem -certfile certs/int.pem
  -in inputs/msg.txt -no_signing_time)
o "${sign[@]}" -nodetach -receipt_request_all -receipt_request_to a@example -outform DER -out receipt/all.der
log receipt/all.der "cms -sign ED25519 -nodetach -receipt_request_all -receipt_request_to a@example"
o "${sign[@]}" -nodetach -receipt_request_first -receipt_request_to a@example \
  -receipt_request_to b@example -outform DER -out receipt/first.der
log receipt/first.der "cms -sign ED25519 -nodetach -receipt_request_first, two -receipt_request_to"
o "${sign[@]}" -nodetach -receipt_request_from x@example -receipt_request_from y@example \
  -receipt_request_to a@example -outform DER -out receipt/from.der
log receipt/from.der "cms -sign ED25519 -nodetach, two -receipt_request_from, -receipt_request_to a@example"
o "${sign[@]}" -nodetach -receipt_request_to a@example -outform DER -out receipt/to.der
log receipt/to.der "cms -sign ED25519 -nodetach -receipt_request_to a@example alone (receiptsFrom -1)"
o "${sign[@]}" -receipt_request_all -receipt_request_to a@example -out receipt/detached.tmp
sed 's/----[0-9A-F]\{32\}/----0123456789ABCDEF0123456789ABCDEF/' receipt/detached.tmp >receipt/detached.eml
rm receipt/detached.tmp
log receipt/detached.eml "cms -sign ED25519 -receipt_request_all as multipart/signed, boundary made fixed"
receipt=(cms -sign_receipt -inform DER -in receipt/all.der -signer certs/RSA.pem -inkey keys/RSA.pem
  -certfile certs/int.pem -no_signing_time)
o "${receipt[@]}" -outform DER -out receipt/all-rsa.der
o "${receipt[@]}" -outform PEM -out receipt/all-rsa.pem
o "${receipt[@]}" -out receipt/all-rsa.eml
for form in der pem eml; do
  log "receipt/all-rsa.$form" "cms -sign_receipt of all.der by RSA -certfile int.pem -no_signing_time"
done
o cms -sign_receipt -inform DER -in receipt/first.der -signer certs/ED25519.pem -inkey keys/ED25519.pem \
  -no_signing_time -outform DER -out receipt/first-ed.der
log receipt/first-ed.der "cms -sign_receipt of first.der by ED25519 -no_signing_time"
o cms -resign -inform DER -in receipt/all.der -signer certs/RSA.pem -inkey keys/RSA.pem -md sha512 \
  -noattr -outform DER -out receipt/resigned.der
log receipt/resigned.der "cms -resign of all.der by RSA -md sha512 -noattr (an empty signature, sorted first)"

enc() {
  local file=$1
  shift
  o cms -encrypt -in inputs/msg.txt -outform DER -out "options/$file" "$@"
  log "options/$file" "cms -encrypt $*"
}
senc() {
  local file=$1
  shift
  o smime -encrypt -in inputs/msg.txt -outform DER -out "options/$file" "$@"
  log "options/$file" "smime -encrypt $*"
}
enc camellia128.der -camellia128 certs/RSA.pem
enc camellia256.der -camellia256 certs/RSA.pem
enc camellia128-ecb.der -camellia-128-ecb certs/RSA.pem
enc aes128-ecb.der -aes-128-ecb certs/RSA.pem
enc camellia-kari.der -camellia128 -recip certs/ecdh.pem
enc camellia-kek.der -camellia256 -secretkey 000102030405060708090a0b0c0d0e0f -secretkeyid 01
enc camellia-pwri.der -camellia128 -pwri_password fixture
enc ecb-pwri.der -aes-128-ecb -pwri_password fixture
enc aria128.der -aria128 certs/RSA.pem
enc aria256.der -aria256 certs/RSA.pem
enc aria192-ecb.der -aria-192-ecb certs/RSA.pem
enc aria-kari.der -aria192 -recip certs/ecdh.pem
enc aria-kek.der -aria256 -secretkey 000102030405060708090a0b0c0d0e0f -secretkeyid 01
enc aria-pwri.der -aria128 -pwri_password fixture
enc aria-ecb-pwri.der -aria-256-ecb -pwri_password fixture
enc aria128-cfb.der -aria-128-cfb certs/RSA.pem
enc aria192-ofb.der -aria-192-ofb certs/RSA.pem
enc aria256-ctr.der -aria-256-ctr certs/RSA.pem
enc aria128-gcm.der -aria-128-gcm certs/RSA.pem
enc aria-gcm-kari.der -aria-192-gcm -recip certs/ecdh.pem
enc aria-gcm-kek.der -aria-256-gcm -secretkey 000102030405060708090a0b0c0d0e0f -secretkeyid 01
enc aria-cfb-pwri.der -aria-128-cfb -pwri_password fixture
enc aes128-cfb.der -aes-128-cfb certs/RSA.pem
enc aes256-ofb.der -aes-256-ofb certs/RSA.pem
enc camellia192-cfb.der -camellia-192-cfb certs/RSA.pem
enc camellia128-ofb.der -camellia-128-ofb certs/RSA.pem
enc camellia256-ctr.der -camellia-256-ctr certs/RSA.pem
enc aes-ofb-kek.der -aes-192-ofb -secretkey 000102030405060708090a0b0c0d0e0f -secretkeyid 01
enc camellia-ctr-kari.der -camellia-128-ctr -recip certs/ecdh.pem
enc camellia-ofb-pwri.der -camellia-256-ofb -pwri_password fixture -kekcipher camellia-256-cbc
enc aes-cfb-pwri.der -aes-128-cfb -pwri_password fixture
enc des-ede.der -des-ede certs/RSA.pem
enc des-ede-kari.der -des-ede-ecb -recip certs/ecdh.pem
enc des-ede-kek.der -des-ede -secretkey 000102030405060708090a0b0c0d0e0f -secretkeyid 01
enc des-ede-pwri.der -des-ede -pwri_password fixture
senc smime-des-ede.der -des-ede certs/RSA.pem
senc smime-aes128-ecb.der -aes-128-ecb certs/RSA.pem
# RFC 3217's wrap takes content of whole 8-byte blocks.
wenc() {
  local command=$1 file=$2 input=$3 about=$4
  shift 4
  o "$command" -encrypt -binary -in "options/$input" -outform DER -out "options/$file" "$@"
  log "options/$file" "$command -encrypt -binary $* over $about"
}
head -c 64 inputs/msg.txt >options/whole.tmp
: >options/empty.tmp
for _ in $(seq 121); do cat inputs/msg.txt; done >options/repeated.tmp
head -c 4080 options/repeated.tmp >options/4080.tmp
head -c 8192 options/repeated.tmp >options/8192.tmp
first64="msg.txt's first 64 bytes"
wenc cms des3-wrap.der whole.tmp "$first64" -id-smime-alg-CMS3DESwrap certs/RSA.pem
wenc cms des3-wrap-kari.der whole.tmp "$first64" -DES3-WRAP -recip certs/ecdh.pem
wenc cms des3-wrap-kek.der whole.tmp "$first64" -id-smime-alg-CMS3DESwrap \
  -secretkey 000102030405060708090a0b0c0d0e0f -secretkeyid 01
wenc cms des3-wrap-pwri.der whole.tmp "$first64" -id-smime-alg-CMS3DESwrap -pwri_password fixture \
  -kekcipher aes-128-cbc
wenc cms des3-wrap-kem.der whole.tmp "$first64" -id-smime-alg-CMS3DESwrap -recip certs/kem.pem
wenc smime smime-des3-wrap.der whole.tmp "$first64" -des3-wrap certs/RSA.pem
wenc cms des3-wrap-empty.der empty.tmp "empty content" -id-smime-alg-CMS3DESwrap certs/RSA.pem
wenc cms des3-wrap-4080.der 4080.tmp "4,080 bytes of msg.txt repeated" -id-smime-alg-CMS3DESwrap \
  certs/RSA.pem
wenc cms des3-wrap-8192.der 8192.tmp "8,192 bytes of msg.txt repeated" -id-smime-alg-CMS3DESwrap \
  certs/RSA.pem
rm options/whole.tmp options/empty.tmp options/repeated.tmp options/4080.tmp options/8192.tmp
cp options/des3-wrap.der options/des3-wrap-bad-checksum.der
last=$(($(wc -c <options/des3-wrap.der) - 1))
byte=$(od -An -tu1 -j "$last" -N1 options/des3-wrap.der | tr -d ' \n')
printf "\\$(printf '%03o' $((byte ^ 1)))" |
  dd of=options/des3-wrap-bad-checksum.der bs=1 seek="$last" conv=notrunc status=none
log options/des3-wrap-bad-checksum.der "des3-wrap.der with its last byte changed, so its checksum fails"
enc cofactor.der -recip certs/ecdh.pem -keyopt ecdh_cofactor_mode:1
enc cofactor-sha256.der -recip certs/ecdh.pem -keyopt ecdh_kdf_md:sha256 -keyopt ecdh_cofactor_mode:1
enc cofactor-p384.der -recip certs/p384.pem -keyopt ecdh_cofactor_mode:1 -keyopt ecdh_kdf_md:sha384
for salt in 20 max digest; do
  o cms -sign -signer certs/RSA.pem -inkey keys/RSA.pem -certfile certs/int.pem -keyopt rsa_padding_mode:pss \
    -keyopt "rsa_pss_saltlen:$salt" -in inputs/msg.txt -nodetach -no_signing_time -outform DER \
    -out "options/pss-$salt.der"
  log "options/pss-$salt.der" "cms -sign RSA -keyopt rsa_padding_mode:pss -keyopt rsa_pss_saltlen:$salt -nodetach"
done
o "${sign[@]}" -nodetach -out options/opaque.tmp
o cms -resign -in options/opaque.tmp -signer certs/tls.pem -inkey keys/tls.pem -md sha512 -no_signing_time \
  -out options/partial-tls.eml
rm options/opaque.tmp
log options/partial-tls.eml "cms -resign of an ED25519 message by tls.pem (serverAuth only) -md sha512"
o cms -resign -inform DER -in crafted/bad-signature.der -signer certs/RSA.pem -inkey keys/RSA.pem -md sha512 \
  -no_signing_time -outform DER -out options/partial-badsig.der
log options/partial-badsig.der "cms -resign of crafted/bad-signature.der by RSA -md sha512"
