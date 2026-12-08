#!/usr/bin/env bash
# Usage: scripts/cms-fixtures.sh ORACLE OUTDIR
#
# Adds CMS and PKCS #7 fixtures to an oracle fixture folder that
# scripts/oracle-fixtures.sh made (crates/oxi-ssl-conformance/vectors/oracle/
# <version>): OUTDIR/cms/ and its lines in OUTDIR/MANIFEST.tsv.
#
#   inputs/          msg.txt and bad.txt, the content and a changed copy;
#                    big.txt, 10,000 bytes that `-stream` cuts in segments;
#                    cms.cnf, the extension sections and the `openssl ca`
#                    configuration
#   certs/           ca.pem (an Ed25519 root), int.pem (an Ed25519
#                    intermediate), other.pem (an unrelated self-signed
#                    Ed25519 certificate), one signer certificate per family
#                    issued by int.pem (subject key identifier, keyUsage
#                    digitalSignature and nonRepudiation, and
#                    keyEncipherment for RSA, the key transport recipient;
#                    extendedKeyUsage emailProtection),
#                    tls.pem (a P-256 signer for serverAuth only), kem.pem
#                    (an ML-KEM-768 recipient) and crl.pem (int.pem's CRL)
#   keys/            the signers' and recipients' PKCS #8 keys, test keys
#                    only
#   sign/<family>/   `openssl cms -sign` messages, DER unless named .pem:
#                    detached, attached (-nodetach), noattr, nocerts and
#                    plain (-no_signing_time -nosmimecap); for five core
#                    families also keyid, cades, pem, stream, sha384 and
#                    detached-noattr
#   sign/multi/      four signers in one message, attached and detached
#   smime/<family>/  `openssl smime -sign` (PKCS #7) messages for RSA and
#                    ECDSA, the only keys smime signs with
#   pkcs7/           `crl2pkcs7` certs-only messages, `pkcs7` rewrites, and
#                    the text `pkcs7 -print_certs` and `cms -cmsout` write
#   other/           data, DigestedData, EncryptedData, and EnvelopedData
#                    for each recipient kind, CMS and PKCS #7
#   enc/<cipher>/    `openssl cms -encrypt` messages under each content
#                    cipher, one per recipient form: ktri (RSA PKCS #1
#                    v1.5), oaep, kari (ECDH P-256), kek, pwri, kem
#                    (ML-KEM-768) and multi (all five)
#   enc/forms/       the other recipient forms under AES-256-CBC: -keyid,
#                    OAEP parameters, P-384, P-521, the X9.63 KDF hashes,
#                    cofactor ECDH, the key wraps, KEK key sizes, ML-KEM-512
#                    and -1024, the HKDF hashes and ukm, X25519 and X448,
#                    two RSA recipients, -stream and PEM
#   enc/smime/       `openssl smime -encrypt` (PKCS #7) messages
#   enc/crafted/     messages the Python below edits from enc/: changed
#                    ciphertext, tags, wrapped keys and KEM ciphertexts,
#                    parameters, an OAEP key of the wrong length, and the
#                    ciphertext left out
#   print/           the text `cms -cmsout -print` writes for messages of
#                    every content type and recipient kind, named after
#                    each message's path with / as _
#   enc-refused.tsv  each encryption run the oracle refuses, as
#                    sign-refused.tsv
#   decrypt.tsv      one line per `openssl cms -decrypt` or `smime -decrypt`
#                    run: the message, the arguments, the verdict (OK and
#                    the SHA-256 of what it wrote, or FAIL, the error
#                    reasons joined by " | ", and the command's last line)
#   crafted/         messages the Python below edits from
#                    sign/ED25519/attached.der and signs again with
#                    `pkeyutl -rawin`: attributes against RFC 5652 section
#                    11, a changed signature, changed content, attributes
#                    sent in BER and unsorted, a signing-certificate
#                    attribute that names the signer second, and the
#                    SignerInfos left empty
#   sign-refused.tsv each signing run the oracle refuses: the file it would
#                    have written, the arguments, and the first error reason
#   receipt/,        the signed receipts and the messages of the cms options
#   options/         that scripts/cms-option-fixtures.sh adds
#   verdicts.tsv     one line per `openssl cms -verify` run, tab-separated:
#                    the message, the arguments (paths relative to cms/),
#                    the verdict (OK, or FAIL and the error reasons joined
#                    by " | ", each reason with its data when it has some)
#
# Keys come from fixed seeds or fixed private key bytes, except RSA's (new
# each run). ECDSA signs with -keyopt nonce-type:1 (RFC 6979). ML-DSA and
# SLH-DSA sign hedged, since `cms -sign` refuses their deterministic
# option, and RSA-PSS draws a salt, so those messages differ each run in
# their signatures only, and signing times differ in every run. Every
# verify run passes -attime 1780272000 (2026-06-01T00:00:00Z) unless it
# says otherwise. A rerun removes cms/ and the cms/ manifest lines of the
# last run first.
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
here=$(cd "$(dirname "$0")" && pwd)

work=$(mktemp -d "$out/.cms-fixtures.XXXXXX")
cleanup() { if [ -d "$work" ]; then rm -r -- "$work"; fi; }
trap cleanup EXIT
cd "$work"
tmp=.tmp
top=cms
mkdir -p "$tmp" "$top"/{inputs,certs,keys,sign,smime,pkcs7,other,crafted}
: > manifest.tsv
: > "$top/verdicts.tsv"
: > "$top/sign-refused.tsv"

log() { printf '%s\t%s\n' "$1" "$2" >> "$work/manifest.tsv"; }
o() { "$oracle" "$@" </dev/null; }
version=$(o version | awk '{print $2}')

hexseq() {
  local i s=""
  for ((i = 0; i < $2; i++)); do s+=$(printf '%02x' $((($1 + i) & 255))); done
  printf '%s' "$s"
}

at=1780272000
nb=20260101000000Z
na=20360101000000Z

# --- Inputs -------------------------------------------------------------------
printf 'Content-Type: text/plain\r\n\r\nA message signed for the CMS fixtures.\r\n' > "$top/inputs/msg.txt"
printf 'Content-Type: text/plain\r\n\r\nA message signed for the CMS fixtures!\r\n' > "$top/inputs/bad.txt"
head -c 10000 /dev/zero | tr '\0' 'b' > "$top/inputs/big.txt"
log "$top/inputs/msg.txt" "the content every message signs, written by the script"
log "$top/inputs/bad.txt" "msg.txt with one byte changed, written by the script"
log "$top/inputs/big.txt" "10,000 bytes of 'b', written by the script"

cnf=$top/inputs/cms.cnf
cat > "$cnf" <<'EOF'
[root]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
[leaf]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,nonRepudiation
extendedKeyUsage=emailProtection
subjectAltName=email:signer@example.com
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
[leaf-rsa]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,nonRepudiation,keyEncipherment
extendedKeyUsage=emailProtection
subjectAltName=email:signer@example.com
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
[leaf-tls]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
[leaf-kem]
basicConstraints=CA:FALSE
keyUsage=critical,keyEncipherment
extendedKeyUsage=emailProtection
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
[leaf-ka]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyAgreement
extendedKeyUsage=emailProtection
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
[ca_conf]
dir=.tmp/ca
database=.tmp/ca/index.txt
crlnumber=.tmp/ca/crlnumber
default_md=default
default_crl_days=3650
EOF
log "$cnf" "extension sections and the openssl ca section for crl.pem, written by the script"

# --- Keys and certificates ----------------------------------------------------
# key ALG START: k=<PKCS#8 PEM> from fixed bytes, or a new RSA key.
key() {
  local alg=$1 start=$2 n oid curve
  k=$tmp/$alg-$start.pem
  if [ -f "$k" ]; then return; fi
  case $alg in
    ML-DSA-* | ML-KEM-*) n=64 ;;
    SLH-DSA-*128*) n=48 ;;
    SLH-DSA-*192*) n=72 ;;
    SLH-DSA-*256*) n=96 ;;
    ED25519) n=32; oid=ED25519 ;;
    X25519) n=32; oid=X25519 ;;
    X448) n=56; oid=X448 ;;
    ED448) n=57; oid=ED448 ;;
    P-256) n=32; curve=prime256v1 ;;
    P-384) n=48; curve=secp384r1 ;;
    P-521) n=66; curve=secp521r1 ;;
    RSA)
      o genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$k"
      echo "genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 (a new key each run)" > "${k%.pem}.txt"
      return ;;
    RSA-PSS)
      o genpkey -quiet -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048 -out "$k"
      echo "genpkey -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048 (a new key each run)" > "${k%.pem}.txt"
      return ;;
    *) echo "no key recipe for $alg" >&2; exit 1 ;;
  esac
  local spec=${k%.pem}.cnf
  case $alg in
    ML-DSA-*)
      o genpkey -algorithm "$alg" -pkeyopt "hexseed:$(hexseq "$start" 32)" -out "$k"
      echo "genpkey -algorithm $alg -pkeyopt hexseed:<32 bytes counting up from $start>" > "${k%.pem}.txt"
      return ;;
    ML-KEM-* | SLH-*)
      o genpkey -algorithm "$alg" -pkeyopt "hexseed:$(hexseq "$start" "$n")" -out "$k"
      echo "genpkey -algorithm $alg -pkeyopt hexseed:<$n bytes counting up from $start>" > "${k%.pem}.txt"
      return ;;
    P-*)
      printf 'asn1=SEQUENCE:pk\n[pk]\nv=INT:0\nalg=SEQUENCE:alg\nkey=OCTWRAP,SEQUENCE:ec\n[alg]\na=OID:id-ecPublicKey\nc=OID:%s\n[ec]\nv=INT:1\nk=FORMAT:HEX,OCT:00%s\n' \
        "$curve" "$(hexseq "$start" $((n - 1)))" > "$spec"
      echo "PKCS#8 from asn1parse -genconf, $curve private key 00 then $((n - 1)) bytes counting up from $start" > "${k%.pem}.txt" ;;
    *)
      printf 'asn1=SEQUENCE:pk\n[pk]\nv=INT:0\nalg=SEQUENCE:alg\nkey=OCTWRAP,FORMAT:HEX,OCT:%s\n[alg]\na=OID:%s\n' \
        "$(hexseq "$start" "$n")" "$oid" > "$spec"
      echo "PKCS#8 from asn1parse -genconf, private key $n bytes counting up from $start" > "${k%.pem}.txt" ;;
  esac
  o asn1parse -genconf "$spec" -noout -out "${k%.pem}.der"
  o pkey -inform DER -in "${k%.pem}.der" -out "$k"
}

declare -A keyof
# cert NAME ALG START ISSUER SECTION SERIAL: certs/NAME.pem, ISSUER - for
# self-signed. Every issuer here is Ed25519, which signs deterministically.
cert() {
  local name=$1 alg=$2 start=$3 issuer=$4 section=$5 serial=$6
  key "$alg" "$start"
  local f=$top/certs/$name.pem
  local common=(-set_serial "$serial" -set_subject "/CN=$name" -not_before "$nb" -not_after "$na"
    -extfile "$cnf" -extensions "$section" -out "$f")
  if [ "$issuer" = - ]; then
    o x509 -new -key "$k" "${common[@]}"
  else
    o x509 -new -force_pubkey "$k" -CA "$top/certs/$issuer.pem" -CAkey "${keyof[$issuer]}" "${common[@]}"
  fi
  keyof[$name]=$k
  log "$f" "openssl x509 -new -set_subject /CN=$name -set_serial $serial -not_before $nb -not_after $na -extensions $section$( [ "$issuer" = - ] && echo " (self-signed)" || echo " -CA certs/$issuer.pem"); key: $(cat "${k%.pem}.txt")"
}

cert ca ED25519 1 - root 1
cert int ED25519 2 ca ca 2
cert other ED25519 3 - root 3

families=(RSA RSA-PSS P-256 P-384 P-521 ED25519 ED448 ML-DSA-44 ML-DSA-65 ML-DSA-87
  SLH-DSA-SHA2-128s SLH-DSA-SHA2-128f SLH-DSA-SHA2-192s SLH-DSA-SHA2-192f SLH-DSA-SHA2-256s SLH-DSA-SHA2-256f
  SLH-DSA-SHAKE-128s SLH-DSA-SHAKE-128f SLH-DSA-SHAKE-192s SLH-DSA-SHAKE-192f SLH-DSA-SHAKE-256s SLH-DSA-SHAKE-256f)
core=(RSA P-256 ED25519 ML-DSA-44 SLH-DSA-SHA2-128s)
serial=16
for f in "${families[@]}"; do
  case $f in RSA) section=leaf-rsa ;; *) section=leaf ;; esac
  cert "$f" "$f" $((serial * 3)) int "$section" "$serial"
  cp "${keyof[$f]}" "$top/keys/$f.pem"
  log "$top/keys/$f.pem" "the private key of certs/$f.pem: $(cat "${keyof[$f]%.pem}.txt")"
  serial=$((serial + 1))
done
cert tls P-256 200 int leaf-tls 200
cp "${keyof[tls]}" "$top/keys/tls.pem"
log "$top/keys/tls.pem" "the private key of certs/tls.pem: $(cat "${keyof[tls]%.pem}.txt")"
cert kem ML-KEM-768 210 int leaf-kem 210
cert ecdh P-256 220 int leaf-ka 220
# Recipients for encryption: a second key of each kind for the wrong-key
# runs, the other curves, and the other ML-KEM sets.
cert rsa2 RSA 0 int leaf-rsa 221
cert ecdh2 P-256 222 int leaf-ka 222
cert p384 P-384 223 int leaf-ka 223
cert p521 P-521 224 int leaf-ka 224
cert x25519 X25519 225 int leaf-ka 225
cert x448 X448 226 int leaf-ka 226
cert kem512 ML-KEM-512 227 int leaf-kem 227
cert kem1024 ML-KEM-1024 228 int leaf-kem 228
cert kem2 ML-KEM-768 229 int leaf-kem 229
for r in kem ecdh rsa2 ecdh2 p384 p521 x25519 x448 kem512 kem1024 kem2; do
  cp "${keyof[$r]}" "$top/keys/$r.pem"
  log "$top/keys/$r.pem" "the private key of certs/$r.pem: $(cat "${keyof[$r]%.pem}.txt")"
done

mkdir -p "$tmp/ca"
: > "$tmp/ca/index.txt"
echo 01 > "$tmp/ca/crlnumber"
printf '[ca]\ndefault_ca=ca_conf\n' > "$tmp/ca.cnf"
cat "$cnf" >> "$tmp/ca.cnf"
o ca -config "$tmp/ca.cnf" -gencrl -keyfile "${keyof[int]}" -cert "$top/certs/int.pem" -crl_lastupdate "$nb" \
  -crl_nextupdate "$na" -out "$top/certs/crl.pem" 2>/dev/null
log "$top/certs/crl.pem" "openssl ca -gencrl -cert certs/int.pem -crl_lastupdate $nb -crl_nextupdate $na (no revoked certificates)"

# --- Signing ------------------------------------------------------------------
# sign OUT ARGS...: `cms -sign` (or `smime -sign` when CMD=smime) of
# msg.txt; a refusal goes to sign-refused.tsv.
sign() {
  local file=$1 cmd=${CMD:-cms} input=${INPUT:-$top/inputs/msg.txt}; shift
  local args=("$@") err
  # smime exits 0 after an unknown option, so success is a file written.
  if err=$(o "$cmd" -sign -binary -in "$input" -out "$file" "${args[@]}" 2>&1) && [ -s "$file" ]; then
    log "$file" "openssl $cmd -sign -binary -in ${input#"$top"/} ${args[*]//$top\//}"
    return 0
  fi
  rm -f "$file"
  printf '%s\t%s\t%s\n' "${file#"$top"/}" "$cmd -sign ${args[*]//$top\//}" \
    "$(printf '%s\n' "$err" | awk -F: '/:error:/ {print $6; exit} /Unknown option/ {print; exit}')" >> "$top/sign-refused.tsv"
  return 1
}

# signer FAMILY: the -signer/-inkey/-md/-keyopt options of a family, in s=().
signer() {
  local f=$1 c=$1
  case $f in RSA+PSS) c=RSA ;; esac
  s=(-signer "$top/certs/$c.pem" -inkey "$top/keys/$c.pem")
  case $f in
    P-*) s+=(-keyopt nonce-type:1) ;;
    ED25519) s+=(-md sha512) ;;
    ED448) s+=(-md shake256) ;;
    RSA+PSS) s+=(-keyopt rsa_padding_mode:pss) ;;
  esac
  # 3.5 has no default digest for ML-DSA and SLH-DSA, so it is given the
  # one 4.1.1 picks.
  if [ "${version%%.*}" = 3 ]; then
    case $f in
      ML-DSA-* | SLH-DSA-SHAKE-192* | SLH-DSA-SHAKE-256*) s+=(-md shake256) ;;
      SLH-DSA-SHAKE-128*) s+=(-md shake128) ;;
      SLH-DSA-SHA2-128*) s+=(-md sha256) ;;
      SLH-DSA-SHA2-*) s+=(-md sha512) ;;
    esac
  fi
}

# keepopt: s=() without its -keyopt pairs, which smime does not take.
keepopt() {
  local kept=() i
  for ((i = 0; i < ${#s[@]}; i++)); do
    if [ "${s[i]}" = -keyopt ]; then i=$((i + 1)); else kept+=("${s[i]}"); fi
  done
  s=("${kept[@]}")
}
for f in "${families[@]}" RSA+PSS; do
  d=$top/sign/$f
  mkdir -p "$d"
  signer "$f"
  chain=(-certfile "$top/certs/int.pem")
  sign "$d/detached.der" -outform DER "${s[@]}" "${chain[@]}" || true
  sign "$d/attached.der" -outform DER -nodetach "${s[@]}" "${chain[@]}" || true
  sign "$d/noattr.der" -outform DER -nodetach -noattr "${s[@]}" "${chain[@]}" || true
  sign "$d/nocerts.der" -outform DER -nodetach -nocerts "${s[@]}" || true
  sign "$d/plain.der" -outform DER -nodetach -no_signing_time -nosmimecap "${s[@]}" "${chain[@]}" || true
done
for f in "${core[@]}"; do
  d=$top/sign/$f
  signer "$f"
  chain=(-certfile "$top/certs/int.pem")
  sign "$d/keyid.der" -outform DER -nodetach -keyid "${s[@]}" "${chain[@]}" || true
  sign "$d/cades.der" -outform DER -nodetach -cades "${s[@]}" "${chain[@]}" || true
  sign "$d/detached.pem" -outform PEM "${s[@]}" "${chain[@]}" || true
  sign "$d/detached-noattr.der" -outform DER -noattr "${s[@]}" "${chain[@]}" || true
  case $f in ED25519) ;; *) sign "$d/sha384.der" -outform DER -nodetach -md sha384 "${s[@]}" "${chain[@]}" || true ;; esac
  # Any -keyopt makes -stream fail ("illegal zero content"), so ECDSA
  # streams with a random nonce.
  keepopt
  INPUT=$top/inputs/big.txt sign "$d/stream.der" -outform DER -nodetach -stream "${s[@]}" "${chain[@]}" || true
done
sign "$top/sign/ED25519/econtent-type.der" -outform DER -nodetach -econtent_type 1.2.3.4 -md sha512 \
  -signer "$top/certs/ED25519.pem" -inkey "$top/keys/ED25519.pem" || true
sign "$top/sign/P-256/cades-sha512.der" -outform DER -nodetach -cades -md sha512 \
  -signer "$top/certs/P-256.pem" -inkey "$top/keys/P-256.pem" -keyopt nonce-type:1 || true
sign "$top/sign/P-256/tls.der" -outform DER -nodetach \
  -signer "$top/certs/tls.pem" -inkey "$top/keys/tls.pem" -keyopt nonce-type:1 -certfile "$top/certs/int.pem" || true
mkdir -p "$top/sign/multi"
# -md applies to every signer, so the four sign with SHA-512.
multi=(-certfile "$top/certs/int.pem" -md sha512)
for f in RSA P-256 ED25519 ML-DSA-44; do
  signer "$f"
  for ((i = 0; i < ${#s[@]}; i++)); do
    if [ "${s[i]}" = -md ]; then i=$((i + 1)); else multi+=("${s[i]}"); fi
  done
done
sign "$top/sign/multi/attached.der" -outform DER -nodetach "${multi[@]}" || true
sign "$top/sign/multi/detached.der" -outform DER "${multi[@]}" || true

for f in RSA P-256 P-384 P-521; do
  d=$top/smime/$f
  mkdir -p "$d"
  signer "$f"
  keepopt
  chain=(-certfile "$top/certs/int.pem")
  CMD=smime sign "$d/detached.der" -outform DER "${s[@]}" "${chain[@]}" || true
  CMD=smime sign "$d/attached.der" -outform DER -nodetach "${s[@]}" "${chain[@]}" || true
  CMD=smime sign "$d/noattr.der" -outform DER -nodetach -noattr "${s[@]}" "${chain[@]}" || true
  CMD=smime sign "$d/nocerts.der" -outform DER -nodetach -nocerts "${s[@]}" || true
  CMD=smime sign "$d/attached.pem" -outform PEM -nodetach "${s[@]}" "${chain[@]}" || true
done
for f in ED25519 ML-DSA-44; do
  signer "$f"
  keepopt
  mkdir -p "$top/smime/$f"
  CMD=smime sign "$top/smime/$f/attached.der" -outform DER -nodetach "${s[@]}" || true
done

# --- PKCS #7 ------------------------------------------------------------------
p=$top/pkcs7
o crl2pkcs7 -nocrl -certfile "$top/certs/ca.pem" -certfile "$top/certs/int.pem" -outform DER -out "$p/certs.der"
log "$p/certs.der" "openssl crl2pkcs7 -nocrl -certfile certs/ca.pem -certfile certs/int.pem -outform DER"
o crl2pkcs7 -in "$top/certs/crl.pem" -certfile "$top/certs/ca.pem" -outform DER -out "$p/certs-crl.der"
log "$p/certs-crl.der" "openssl crl2pkcs7 -in certs/crl.pem -certfile certs/ca.pem -outform DER"
o crl2pkcs7 -in "$top/certs/crl.pem" -outform DER -out "$p/crl.der"
log "$p/crl.der" "openssl crl2pkcs7 -in certs/crl.pem -outform DER"
o crl2pkcs7 -nocrl -outform DER -out "$p/empty.der"
log "$p/empty.der" "openssl crl2pkcs7 -nocrl -outform DER"
o crl2pkcs7 -nocrl -certfile "$top/certs/RSA.pem" -certfile "$top/certs/ML-DSA-44.pem" -certfile "$top/certs/ca.pem" -out "$p/certs3.pem"
log "$p/certs3.pem" "openssl crl2pkcs7 -nocrl -certfile certs/RSA.pem -certfile certs/ML-DSA-44.pem -certfile certs/ca.pem"
o pkcs7 -in "$p/certs3.pem" -outform DER -out "$p/certs3.der"
log "$p/certs3.der" "openssl pkcs7 -in pkcs7/certs3.pem -outform DER"
o pkcs7 -inform DER -in "$top/smime/RSA/attached.der" -out "$p/smime-rsa.pem"
log "$p/smime-rsa.pem" "openssl pkcs7 -inform DER -in smime/RSA/attached.der"
for m in certs certs-crl certs3; do
  o pkcs7 -inform DER -in "$p/$m.der" -print_certs -out "$p/$m.print_certs.txt"
  log "$p/$m.print_certs.txt" "openssl pkcs7 -inform DER -in pkcs7/$m.der -print_certs"
done
o cms -cmsout -inform DER -in "$top/sign/ED25519/stream.der" -outform DER -out "$p/stream-cmsout.der"
log "$p/stream-cmsout.der" "openssl cms -cmsout -inform DER -in sign/ED25519/stream.der -outform DER"

# --- Other content types ------------------------------------------------------
x=$top/other
msg=$top/inputs/msg.txt
# other FILE COMMAND ARGS...: `openssl COMMAND -out FILE ARGS...`; -out
# goes first, before any recipient certificate smime reads to the end.
other() {
  local file=$1 command=$2; shift 2
  if o "$command" -out "$file" "$@" 2>/dev/null && [ -s "$file" ]; then
    log "$file" "openssl $command ${*//$top\//}"
  else
    rm -f "$file"
  fi
}
other "$x/data.der" cms -data_create -binary -in "$msg" -outform DER
other "$x/digested.der" cms -digest_create -binary -in "$msg" -outform DER
other "$x/digested-sha512.der" cms -digest_create -binary -md sha512 -in "$msg" -outform DER
other "$x/encrypted.der" cms -EncryptedData_encrypt -binary -in "$msg" -aes-128-cbc \
  -secretkey 000102030405060708090a0b0c0d0e0f -outform DER
other "$x/enveloped-ktri.der" cms -encrypt -binary -in "$msg" -recip "$top/certs/RSA.pem" -outform DER
other "$x/enveloped-ktri-keyid.der" cms -encrypt -binary -in "$msg" -keyid -recip "$top/certs/RSA.pem" -outform DER
other "$x/enveloped-kari.der" cms -encrypt -binary -in "$msg" -recip "$top/certs/ecdh.pem" -outform DER
other "$x/enveloped-kekri.der" cms -encrypt -binary -in "$msg" -secretkey 000102030405060708090a0b0c0d0e0f \
  -secretkeyid 01 -outform DER
other "$x/enveloped-pwri.der" cms -encrypt -binary -in "$msg" -pwri_password fixture -outform DER
other "$x/enveloped-kem.der" cms -encrypt -binary -in "$msg" -recip "$top/certs/kem.pem" -outform DER
other "$x/enveloped-stream.der" cms -encrypt -binary -stream -in "$top/inputs/big.txt" -recip "$top/certs/RSA.pem" -outform DER
other "$x/pkcs7-enveloped.der" smime -encrypt -binary -in "$msg" -outform DER "$top/certs/RSA.pem"

# --- Encryption ----------------------------------------------------------------
# enc FILE ARGS...: `cms -encrypt` (or `smime -encrypt` when CMD=smime) of
# msg.txt, or of INPUT; a refusal goes to enc-refused.tsv. smime reads its
# recipient certificates last, so ARGS end with them there.
: > "$top/enc-refused.tsv"
enc() {
  local file=$1 cmd=${CMD:-cms} input=${INPUT:-$top/inputs/msg.txt}; shift
  local err
  mkdir -p "$(dirname "$file")"
  if err=$(o "$cmd" -encrypt -binary -in "$input" -out "$file" "$@" 2>&1) && [ -s "$file" ]; then
    log "$file" "openssl $cmd -encrypt -binary -in ${input#"$top"/} ${*//$top\//}"
    return 0
  fi
  rm -f "$file"
  printf '%s\t%s\t%s\n' "${file#"$top"/}" "$cmd -encrypt ${*//$top\//}" \
    "$(printf '%s\n' "$err" | awk -F: '/:error:/ {print $6; exit} /Unknown option/ {print; exit}')" >> "$top/enc-refused.tsv"
  return 1
}
n=$top/enc
c=$top/certs
kek16=000102030405060708090a0b0c0d0e0f
kek24=${kek16}1011121314151617
kek32=${kek16}101112131415161718191a1b1c1d1e1f
for cipher in aes-128-cbc aes-192-cbc aes-256-cbc des-ede3-cbc aes-128-gcm aes-192-gcm aes-256-gcm; do
  d=$n/$cipher
  pw=(-pwri_password fixture)
  case $cipher in *gcm) pw+=(-kekcipher aes-128-cbc) ;; esac
  enc "$d/ktri.der" -outform DER "-$cipher" -recip "$c/RSA.pem" || true
  enc "$d/oaep.der" -outform DER "-$cipher" -recip "$c/RSA.pem" -keyopt rsa_padding_mode:oaep || true
  enc "$d/kari.der" -outform DER "-$cipher" -recip "$c/ecdh.pem" || true
  enc "$d/kek.der" -outform DER "-$cipher" -secretkey "$kek16" -secretkeyid 0102 || true
  enc "$d/pwri.der" -outform DER "-$cipher" "${pw[@]}" || true
  enc "$d/kem.der" -outform DER "-$cipher" -recip "$c/kem.pem" || true
  enc "$d/multi.der" -outform DER "-$cipher" -recip "$c/RSA.pem" -recip "$c/ecdh.pem" -recip "$c/kem.pem" \
    -secretkey "$kek16" -secretkeyid 0102 "${pw[@]}" || true
done
d=$n/forms
enc "$d/ktri-keyid.der" -outform DER -keyid -recip "$c/RSA.pem" || true
enc "$d/oaep-params.der" -outform DER -recip "$c/RSA.pem" -keyopt rsa_padding_mode:oaep \
  -keyopt rsa_oaep_md:sha256 -keyopt rsa_mgf1_md:sha384 -keyopt rsa_oaep_label:0102030405 || true
enc "$d/oaep-keyid.der" -outform DER -keyid -recip "$c/RSA.pem" -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha512 || true
enc "$d/ktri-two.der" -outform DER -recip "$c/rsa2.pem" -recip "$c/RSA.pem" || true
enc "$d/oaep-two.der" -outform DER -recip "$c/rsa2.pem" -keyopt rsa_padding_mode:oaep \
  -recip "$c/RSA.pem" -keyopt rsa_padding_mode:oaep || true
enc "$d/kari-keyid.der" -outform DER -keyid -recip "$c/ecdh.pem" || true
enc "$d/kari-p384.der" -outform DER -recip "$c/p384.pem" || true
enc "$d/kari-p521.der" -outform DER -recip "$c/p521.pem" || true
for md in sha224 sha256 sha384 sha512; do
  enc "$d/kari-$md.der" -outform DER -recip "$c/ecdh.pem" -keyopt "ecdh_kdf_md:$md" || true
done
enc "$d/kari-cofactor.der" -outform DER -recip "$c/ecdh.pem" -keyopt ecdh_cofactor_mode:1 || true
enc "$d/kari-aes128-wrap.der" -outform DER -recip "$c/ecdh.pem" -aes128-wrap || true
enc "$d/kari-aes192-wrap.der" -outform DER -recip "$c/ecdh.pem" -aes192-wrap || true
enc "$d/kari-wrap-pad.der" -outform DER -recip "$c/ecdh.pem" -wrap id-aes256-wrap-pad || true
enc "$d/kari-two.der" -outform DER -recip "$c/ecdh2.pem" -recip "$c/ecdh.pem" || true
enc "$d/kari-x25519.der" -outform DER -recip "$c/x25519.pem" || true
enc "$d/kari-x448.der" -outform DER -recip "$c/x448.pem" || true
enc "$d/kek-192.der" -outform DER -secretkey "$kek24" -secretkeyid 0102 || true
enc "$d/kek-256.der" -outform DER -secretkey "$kek32" -secretkeyid 0102 || true
enc "$d/kem-512.der" -outform DER -recip "$c/kem512.pem" || true
enc "$d/kem-1024.der" -outform DER -recip "$c/kem1024.pem" || true
enc "$d/kem-keyid.der" -outform DER -keyid -recip "$c/kem.pem" || true
enc "$d/kem-sha384.der" -outform DER -recip "$c/kem.pem" -recip_kdf HKDF-SHA384 || true
enc "$d/kem-sha512-ukm.der" -outform DER -recip "$c/kem.pem" -recip_kdf HKDF-SHA512 -recip_ukm 0102030405 || true
enc "$d/kem-aes128-wrap.der" -outform DER -recip "$c/kem.pem" -aes128-wrap || true
enc "$d/kem-two.der" -outform DER -recip "$c/kem2.pem" -recip "$c/kem.pem" || true
enc "$d/multi-pem.pem" -outform PEM -recip "$c/RSA.pem" -recip "$c/ecdh.pem" -recip "$c/kem.pem" || true
for r in ktri:RSA kari:ecdh kem:kem; do
  INPUT=$top/inputs/big.txt enc "$d/${r%%:*}-stream.der" -outform DER -stream -recip "$c/${r#*:}.pem" || true
done
INPUT=$top/inputs/big.txt enc "$d/pwri-stream.der" -outform DER -stream -pwri_password fixture || true
INPUT=$top/inputs/big.txt enc "$d/gcm-stream.der" -outform DER -stream -aes-128-gcm -recip "$c/RSA.pem" || true
d=$n/smime
CMD=smime enc "$d/default.der" -outform DER "$c/RSA.pem" || true
CMD=smime enc "$d/aes128.der" -outform DER -aes128 "$c/RSA.pem" || true
CMD=smime enc "$d/des3.der" -outform DER -des3 "$c/RSA.pem" || true
CMD=smime enc "$d/two.der" -outform DER "$c/rsa2.pem" "$c/RSA.pem" || true
CMD=smime enc "$d/default.pem" -outform PEM "$c/RSA.pem" || true
INPUT=$top/inputs/big.txt CMD=smime enc "$d/stream.der" -outform DER -stream "$c/RSA.pem" || true

# Crafted encryption messages: one field of an oracle message changed, so
# that each decryption check has a message that fails it.
mkdir -p "$n/crafted"
python3 -I - "$n" "$oracle" "$top/certs/RSA.pem" <<'PY' >> manifest.tsv
import os, subprocess, sys
top, oracle, rsa = sys.argv[1:]

def header(b, i):
    i += 1
    first = b[i]; i += 1
    if first == 0x80:
        return None, i
    if first & 0x80:
        k = first & 0x7f
        return int.from_bytes(b[i:i + k], 'big'), i + k
    return first, i

def length(n):
    if n < 0x80:
        return bytes([n])
    s = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(s)]) + s

def tlv(tag, body):
    return bytes([tag]) + length(len(body)) + body

def children(b, start, end):
    out, i = [], start
    while i < end:
        n, j = header(b, i)
        out.append((i, j, j + n))
        i = j + n
    return out

def at(b, path):
    s, e, el = 0, len(b), None
    for k in path:
        el = children(b, s, e)[k]
        s, e = el[1], el[2]
    return el

def replace(b, path, index, new):
    el = at(b, path)
    kid = children(b, el[1], el[2])[index]
    out = b[:kid[0]] + new + b[kid[2]:]
    delta = len(new) - (kid[2] - kid[0])
    for k in range(len(path), 0, -1):
        e = at(b, path[:k])
        h = b[e[0]:e[0] + 1] + length(e[2] - e[1] + delta)
        out = out[:e[0]] + h + out[e[1]:]
        delta += len(h) - (e[1] - e[0])
    return out

def element(b, path):
    el = at(b, path)
    return b[el[0]:el[2]]

def contents(b, path):
    el = at(b, path)
    return b[el[1]:el[2]]

def flip(data, index, bit=0x01):
    data = bytearray(data)
    data[index] ^= bit
    return bytes(data)

def load(name):
    return open(f'{top}/{name}', 'rb').read()

def write(name, data, note):
    with open(f'{top}/crafted/{name}.der', 'wb') as f:
        f.write(data)
    print(f'{top}/crafted/{name}.der\t{note}')

ENV = (0, 1, 0)          # EnvelopedData
RIS = ENV + (1,)         # its RecipientInfos
ECI = ENV + (2,)         # its EncryptedContentInfo

def with_content(b, eci, new):
    """b with the [0] encryptedContent of the EncryptedContentInfo at eci
    replaced by `new`."""
    return replace(b, eci, 2, tlv(0x80, new))

# CBC: the last ciphertext byte, and a byte of the block before the last
# that turns the padding's last byte from 0x0c to 0x0d.
m = load('aes-256-cbc/ktri.der')
ct = contents(m, ECI + (2,))
write('cbc-last-byte', with_content(m, ECI, flip(ct, len(ct) - 1)), 'enc/aes-256-cbc/ktri.der with the last ciphertext byte changed')
write('cbc-padding', with_content(m, ECI, flip(ct, len(ct) - 17)), 'enc/aes-256-cbc/ktri.der with the padding length changed through the block before the last')
write('cbc-no-content', replace(m, ECI, 2, b''), 'enc/aes-256-cbc/ktri.der with the encryptedContent left out')
with open(f'{top}/crafted/cbc-no-content.bin', 'wb') as f:
    f.write(ct)
print(f'{top}/crafted/cbc-no-content.bin\tthe ciphertext enc/crafted/cbc-no-content.der leaves out')
iv = element(m, ECI + (1, 1))
write('cbc-iv-short', replace(m, ECI + (1,), 1, tlv(0x04, contents(m, ECI + (1, 1))[:8])), 'enc/aes-256-cbc/ktri.der with an 8-byte IV')
write('cipher-unknown', replace(m, ECI + (1,), 0, tlv(0x06, bytes.fromhex('2a0304'))), 'enc/aes-256-cbc/ktri.der with the content cipher 1.2.3.4')
# The wrapped keys of each recipient kind.
def flip_key(name, path, index, note):
    if not os.path.exists(f'{top}/{name}'):
        return
    b = load(name)
    key = contents(b, path)
    write(note[0], replace(b, path[:-1], path[-1], tlv(0x04, flip(key, index))), f'enc/{name} with {note[1]}')
flip_key('aes-256-cbc/ktri.der', RIS + (0, 3), 0, ('ktri-key', 'the first byte of the encrypted key changed'))
flip_key('aes-256-cbc/oaep.der', RIS + (0, 3), 0, ('oaep-key', 'the first byte of the encrypted key changed'))
flip_key('aes-256-cbc/kari.der', RIS + (0, 3, 0, 1), 0, ('kari-key', 'the first byte of the wrapped key changed'))
flip_key('aes-256-cbc/kek.der', RIS + (0, 3), 0, ('kek-key', 'the first byte of the wrapped key changed'))
flip_key('aes-256-cbc/pwri.der', RIS + (0, 3), 0, ('pwri-key', 'the first byte of the wrapped key changed'))
flip_key('aes-256-cbc/kem.der', RIS + (0, 1, 3), 0, ('kem-ciphertext', 'the first byte of the KEM ciphertext changed'))
flip_key('aes-256-cbc/kem.der', RIS + (0, 1, 7), 0, ('kem-key', 'the first byte of the wrapped key changed'))
# An OAEP recipient whose key decrypts to 15 bytes, not the 32 AES-256
# takes: the countermeasure's random key must hide the length.
m = load('aes-256-cbc/oaep.der')
short = subprocess.run([oracle, 'pkeyutl', '-encrypt', '-certin', '-inkey', rsa, '-pkeyopt', 'rsa_padding_mode:oaep'],
                       input=bytes(range(15)), capture_output=True, check=True).stdout
write('oaep-short-key', replace(m, RIS + (0,), 3, tlv(0x04, short)), 'enc/aes-256-cbc/oaep.der with a 15-byte key encrypted in place of the content key')
m = load('aes-256-cbc/kari.der')
point = contents(m, RIS + (0, 1, 0, 1))
write('kari-point', replace(m, RIS + (0, 1, 0), 1, tlv(0x03, flip(point, 20))), 'enc/aes-256-cbc/kari.der with a byte of the ephemeral public key changed')
# 3.5.10 writes no KEM recipient.
if os.path.exists(f'{top}/aes-256-cbc/kem.der'):
    m = load('aes-256-cbc/kem.der')
    write('kem-length', replace(m, RIS + (0, 1), 5, tlv(0x02, b'\x10')), 'enc/aes-256-cbc/kem.der with a kekLength of 16 for AES-256 key wrap')
# The recipient's issuer as a PrintableString in capitals: names compare
# after case folding (RFC 5280 section 7.1), as X509_NAME_cmp does.
m = load('aes-256-cbc/ktri.der')
rid = element(m, RIS + (0, 1))
write('ktri-issuer-case', replace(m, RIS + (0,), 1, rid.replace(bytes.fromhex('0c03696e74'), bytes.fromhex('1303494e54'))),
      'enc/aes-256-cbc/ktri.der with the recipient\'s issuer CN=int written as the PrintableString INT')
# AES-GCM: the tag and the ciphertext, and an ICV length of 12 for a
# 16-byte tag.
AENV = (0, 1, 0)
AECI = AENV + (2,)
m = load('aes-128-gcm/ktri.der')
mac = contents(m, AENV + (3,))
write('gcm-tag', replace(m, AENV, 3, tlv(0x04, flip(mac, 15))), 'enc/aes-128-gcm/ktri.der with the last tag byte changed')
ct = contents(m, AECI + (2,))
write('gcm-ciphertext', with_content(m, AECI, flip(ct, 0)), 'enc/aes-128-gcm/ktri.der with the first ciphertext byte changed')
write('gcm-icvlen', replace(m, AECI + (1, 1), 1, tlv(0x02, b'\x0c')), 'enc/aes-128-gcm/ktri.der with aes-ICVlen 12 for its 16-byte tag')
write('gcm-mac4', replace(m, AENV, 3, tlv(0x04, mac[:4])), 'enc/aes-128-gcm/ktri.der with its tag cut to the first 4 bytes')
PY

# --- Crafted ------------------------------------------------------------------
c=$top/crafted
python3 -I - "$oracle" "$top/sign/ED25519/attached.der" "$top/sign/ED25519/cades.der" "$top/keys/ED25519.pem" "$c" "$tmp" <<'PY' >> manifest.tsv
import hashlib, subprocess, sys
oracle, src, cades, key, outdir, tmp = sys.argv[1:]

def header(b, i):
    i += 1
    first = b[i]; i += 1
    if first == 0x80:
        return None, i
    if first & 0x80:
        n = first & 0x7f
        return int.from_bytes(b[i:i + n], 'big'), i + n
    return first, i

def length(n):
    if n < 0x80:
        return bytes([n])
    s = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(s)]) + s

def tlv(tag, body):
    return bytes([tag]) + length(len(body)) + body

def children(b, start, end):
    out, i = [], start
    while i < end:
        n, j = header(b, i)
        out.append((i, j, j + n))
        i = j + n
    return out

def at(b, path):
    s, e, el = 0, len(b), None
    for k in path:
        el = children(b, s, e)[k]
        s, e = el[1], el[2]
    return el

def replace(b, path, index, new):
    """b with child `index` of the element at `path` replaced, every
    enclosing length fixed."""
    el = at(b, path)
    kid = children(b, el[1], el[2])[index]
    out = b[:kid[0]] + new + b[kid[2]:]
    delta = len(new) - (kid[2] - kid[0])
    for n in range(len(path), 0, -1):
        e = at(b, path[:n])
        h = b[e[0]:e[0] + 1] + length(e[2] - e[1] + delta)
        out = out[:e[0]] + h + out[e[1]:]
        delta += len(h) - (e[1] - e[0])
    return out

def sign(message):
    with open(f'{tmp}/tbs', 'wb') as f:
        f.write(message)
    return subprocess.run([oracle, 'pkeyutl', '-sign', '-rawin', '-inkey', key, '-in', f'{tmp}/tbs'],
                          capture_output=True, check=True, stdin=subprocess.DEVNULL).stdout

SIGNER = (0, 1, 0, 4, 0)

def load(path):
    b = open(path, 'rb').read()
    el = children(b, *at(b, SIGNER)[1:])[3]
    return b, [b[c[0]:c[2]] for c in children(b, el[1], el[2])]

base, attrs = load(src)
content = b'Content-Type: text/plain\r\n\r\nA message signed for the CMS fixtures.\r\n'

def oid(dotted_hex):
    return bytes.fromhex(dotted_hex)

CT, MD, ST, CS = (oid('06092a864886f70d0109' + x) for x in ('03', '04', '05', '06'))

def has(a, o):
    return a[2:2 + len(o)] == o

def attr(o, *values):
    return tlv(0x30, o + tlv(0x31, b''.join(values)))

def without(o):
    return [a for a in attrs if not has(a, o)]

def resign(name, signed, unsigned=None, sort=True, form=None, note='', start=None, source='attached'):
    body = b''.join(sorted(signed) if sort else signed)
    sig = sign(tlv(0x31, b''.join(sorted(signed))))
    b = replace(base if start is None else start, SIGNER, 5, tlv(0x04, sig))
    if unsigned is not None:
        b = replace(b, SIGNER, 5, tlv(0x04, sig) + tlv(0xa1, b''.join(unsigned)))
    encoded = (b'\xa0\x80' + body + b'\x00\x00') if form == 'indefinite' else tlv(0xa0, body)
    b = replace(b, SIGNER, 3, encoded)
    with open(f'{outdir}/{name}.der', 'wb') as f:
        f.write(b)
    print(f'{outdir}/{name}.der\tsign/ED25519/{source}.der with {note}, signed again with openssl pkeyutl -sign -rawin')

digest = hashlib.sha512(content).digest()
resign('no-message-digest', without(MD), note='no messageDigest attribute')
resign('no-content-type', without(CT), note='no contentType attribute')
resign('message-digest-short', without(MD) + [attr(MD, tlv(0x04, digest[:32]))], note='a 32-byte messageDigest')
resign('message-digest-two-values', without(MD) + [attr(MD, tlv(0x04, digest), tlv(0x04, bytes(64)))], note='a messageDigest with two values')
resign('message-digest-twice', attrs + [a for a in attrs if has(a, MD)], note='the messageDigest attribute twice')
resign('message-digest-utf8', without(MD) + [attr(MD, tlv(0x0c, digest))], note='a messageDigest that is a UTF8String')
resign('content-type-other', without(CT) + [attr(CT, tlv(0x06, oid('2a864886f70d010702')))], note='a contentType of signedData')
resign('signing-time-twice', attrs + [a for a in attrs if has(a, ST)], note='the signingTime attribute twice')
resign('signing-time-two-values', without(ST) + [attr(ST, tlv(0x17, b'260101000000Z'), tlv(0x17, b'260102000000Z'))], note='a signingTime with two values')
resign('signing-time-generalized', without(ST) + [attr(ST, tlv(0x18, b'20260101000000Z'))], note='a GeneralizedTime signingTime in 2026')
resign('countersignature-signed', attrs + [attr(CS, tlv(0x30, b''))], note='a countersignature among the signed attributes')
resign('content-type-unsigned', attrs, unsigned=[attr(CT, tlv(0x06, oid('2a864886f70d010701')))], note='a contentType among unsigned attributes')
resign('countersignature-unsigned', attrs, unsigned=[attr(CS, tlv(0x30, b''))], note='an empty countersignature among unsigned attributes')
resign('unknown-twice', attrs + [attr(oid('06032a0304'), tlv(0x05, b''))] * 2, note='an unknown attribute twice')
resign('attributes-unsorted', list(reversed(sorted(attrs))), sort=False, note='the signed attributes sent in reverse DER order, signed in DER order')
resign('attributes-indefinite', attrs, form='indefinite', note='the signed attributes sent with an indefinite length')

AP = oid('06092a864886f70d010934')
SHA512, SHA256 = (oid('060960864801650304020' + x) for x in ('3', '1'))
ED25519_ID, ED448_ID = oid('06032b6570'), oid('06032b6571')

def protection(digest, signature=ED25519_ID, tag=0xa1, digest_params=b''):
    return tlv(0x30, tlv(0x30, digest + digest_params) + (tlv(tag, signature) if signature else b''))

resign('algorithm-protection', attrs + [attr(AP, protection(SHA512))], note='a CMS algorithm protection attribute naming the signer\'s algorithms')
resign('algorithm-protection-null', attrs + [attr(AP, protection(SHA512, digest_params=b'\x05\x00'))], note='a CMS algorithm protection attribute naming the signer\'s digest with NULL parameters')
resign('algorithm-protection-digest', attrs + [attr(AP, protection(SHA256))], note='a CMS algorithm protection attribute naming SHA-256, not SHA-512')
resign('algorithm-protection-signature', attrs + [attr(AP, protection(SHA512, ED448_ID))], note='a CMS algorithm protection attribute naming Ed448, not Ed25519')
resign('algorithm-protection-mac', attrs + [attr(AP, protection(SHA512, oid('06082b06010505080102'), 0xa2))], note='a CMS algorithm protection attribute naming a MAC algorithm, not the signature algorithm')
resign('algorithm-protection-two-values', attrs + [attr(AP, protection(SHA512), protection(SHA512))], note='a CMS algorithm protection attribute with two values')
resign('algorithm-protection-unsigned', attrs, unsigned=[attr(AP, protection(SHA512))], note='a CMS algorithm protection attribute among unsigned attributes')

cades_base, cades_attrs = load(cades)
SC = oid('060b2a864886f70d010910022f')

def wrong_hash(a):
    if not has(a, SC):
        return a
    i = a.index(bytes.fromhex('0440')) + 2
    return a[:i] + bytes([a[i] ^ 0x01]) + a[i + 1:]

resign('cades-wrong-hash', [wrong_hash(a) for a in cades_attrs], start=cades_base, source='cades',
       note='the first byte of the signingCertificateV2 certificate hash changed')

def second_id(a):
    """The signingCertificateV2 attribute with an ESSCertIDv2 of another
    certificate before the signer's: only the first counts (RFC 5035
    section 5.4)."""
    if not has(a, SC):
        return a
    first = at(a, (0, 1, 0, 0, 0))
    signer = a[first[0]:first[2]]
    i = signer.index(bytes.fromhex('0440')) + 2
    other = signer[:i] + bytes([signer[i] ^ 0x01]) + signer[i + 1:]
    return replace(a, (0, 1, 0), 0, tlv(0x30, other + signer))

resign('cades-second', [second_id(a) for a in cades_attrs], start=cades_base, source='cades',
       note='a signingCertificateV2 naming another certificate before the signer\'s')

def flip(name, index, note):
    b = bytearray(base)
    b[index] ^= 0x01
    with open(f'{outdir}/{name}.der', 'wb') as f:
        f.write(bytes(b))
    print(f'{outdir}/{name}.der\tsign/ED25519/attached.der with {note}')

signer = at(base, SIGNER)
sid = children(base, signer[1], signer[2])[1]
recased = base[sid[0]:sid[2]].replace(bytes.fromhex('0c03696e74'), bytes.fromhex('1303494e54'))
with open(f'{outdir}/sid-issuer-case.der', 'wb') as f:
    f.write(replace(base, SIGNER, 1, recased))
print(f'{outdir}/sid-issuer-case.der\tsign/ED25519/attached.der with the signer\'s issuer CN=int written as the PrintableString INT')
with open(f'{outdir}/no-signers.der', 'wb') as f:
    f.write(replace(base, SIGNER[:3], 4, tlv(0x31, b'')))
print(f'{outdir}/no-signers.der\tsign/ED25519/attached.der with its SignerInfos left empty')

flip('bad-signature', len(base) - 1, 'the last signature byte changed')
flip('bad-content', base.index(content) + 40, 'one byte of the eContent changed')
PY

# --- Verify runs ----------------------------------------------------------------
# verify MESSAGE ARGS...: one verdict line, arguments relative to cms/.
verify() {
  local m=$1; shift
  local args=("$@") err verdict
  [ -f "$top/$m" ] || return 0
  if err=$(cd "$top" && o cms -verify -inform "${FORM:-DER}" -binary -in "$m" -out /dev/null "${args[@]}" 2>&1); then
    verdict=OK
  else
    verdict="FAIL	$(printf '%s\n' "$err" | awk -F: '/:error:/ {r = $6; d = $9; for (i = 10; i <= NF; i++) d = d ":" $i; if (d != "") r = r ": " d; out = out (out == "" ? "" : " | ") r} END {print out}')"
  fi
  printf '%s\t%s\t%s\n' "$m" "${args[*]}" "$verdict" >> "$top/verdicts.tsv"
}

# runs MESSAGE DETACHED [EXTRA...]: the verify runs every signed message gets.
runs() {
  local m=$1 detached=$2; shift 2
  local content=() extra=("$@")
  [ "$detached" = 1 ] && content=(-content inputs/msg.txt)
  verify "$m" -CAfile certs/ca.pem -attime $at "${content[@]}" "${extra[@]}"
  verify "$m" -CAfile certs/other.pem -attime $at "${content[@]}" "${extra[@]}"
  verify "$m" -CAfile certs/int.pem -partial_chain -attime $at "${content[@]}" "${extra[@]}"
  verify "$m" -noverify "${content[@]}" "${extra[@]}"
  verify "$m" -CAfile certs/ca.pem -attime 1735689600 "${content[@]}" "${extra[@]}"
  verify "$m" -CAfile certs/ca.pem -attime $at -purpose sslserver "${content[@]}" "${extra[@]}"
  verify "$m" -noverify -nointern -certfile certs/other.pem "${content[@]}" "${extra[@]}"
  verify "$m" -CAfile certs/ca.pem -attime $at -content inputs/bad.txt "${extra[@]}"
  verify "$m" -noverify -nosigs -content inputs/bad.txt "${extra[@]}"
}

for d in sign smime; do
  for m in $(cd "$top" && find "$d" -name '*.der' | sort); do
    case $m in
      */detached*.der) runs "$m" 1 ;;
      */nocerts.der) runs "$m" 0 -certfile "certs/$(basename "$(dirname "$m")" | sed 's/RSA+PSS/RSA/').pem" ;;
      */stream.der) verify "$m" -CAfile certs/ca.pem -attime $at; verify "$m" -noverify -content inputs/msg.txt ;;
      *) runs "$m" 0 ;;
    esac
  done
done
for m in $(cd "$top" && find sign -name '*.pem' | sort); do
  FORM=PEM verify "$m" -CAfile certs/ca.pem -attime $at -content inputs/msg.txt
done
verify sign/ED25519/attached.der -CAfile certs/ca.pem -attime $at -no_attr_verify -content inputs/bad.txt
verify sign/ED25519/attached.der -CAfile certs/ca.pem -attime $at -no_content_verify -content inputs/bad.txt
verify sign/ED25519/cades.der -CAfile certs/ca.pem -attime $at -cades
verify crafted/cades-wrong-hash.der -CAfile certs/ca.pem -attime $at -cades
verify crafted/cades-second.der -CAfile certs/ca.pem -attime $at -cades
verify sign/ED25519/attached.der -CAfile certs/ca.pem -attime $at -cades
verify sign/P-256/cades-sha512.der -CAfile certs/ca.pem -attime $at -cades
verify sign/ED25519/detached.der -CAfile certs/ca.pem -attime $at
verify sign/ED25519/attached.der -CAfile certs/ca.pem
verify sign/ED25519/attached.der -CAfile certs/ca.pem -attime 2000000000
verify sign/multi/attached.der -CAfile certs/other.pem -attime $at
verify sign/multi/attached.der -noverify -nointern -certfile certs/ED25519.pem
for m in $(cd "$top" && find crafted -name '*.der' | sort); do
  verify "$m" -CAfile certs/ca.pem -attime $at
  verify "$m" -noverify -no_attr_verify
  verify "$m" -noverify -nosigs
done
verify pkcs7/certs.der -noverify

# --- Print ---------------------------------------------------------------------
# The text `cms -cmsout -print` writes for every content type and recipient
# kind: print/<message path with / as _>.txt.
mkdir -p "$top/print"
printed() {
  local m=$1 form=DER name
  case $m in *.pem) form=PEM ;; esac
  name=$(printf '%s' "$m" | tr / _)
  if (cd "$top" && o cms -cmsout -print -inform "$form" -in "$m" -out "print/$name.txt" 2>/dev/null); then
    log "$top/print/$name.txt" "openssl cms -cmsout -print -inform $form -in $m"
  else
    rm -f "$top/print/$name.txt"
  fi
}
for m in $(cd "$top" && { find enc other pkcs7 -name '*.der' -o -name '*.pem'; ls smime/*/attached.der sign/multi/*.der crafted/*.der;
  for f in RSA RSA+PSS P-256 P-384 ED25519 ED448 ML-DSA-44 SLH-DSA-SHA2-128s; do ls "sign/$f"/*.der "sign/$f"/*.pem 2>/dev/null; done; } | sort); do
  printed "$m"
done

# --- Decrypt runs ----------------------------------------------------------------
# decrypt MESSAGE ARGS...: one decrypt.tsv line, arguments relative to cms/;
# CMD=smime runs `smime -decrypt`.
: > "$top/decrypt.tsv"
decrypt() {
  local m=$1; shift
  local cmd=${CMD:-cms} form=DER err verdict result=$work/$tmp/decrypted
  [ -f "$top/$m" ] || return 0
  case $m in *.pem) form=PEM ;; esac
  rm -f "$result"
  if err=$(cd "$top" && o "$cmd" -decrypt -binary -inform "$form" -in "$m" -out "$result" "$@" 2>&1); then
    verdict="OK	$(sha256sum < "$result" | cut -c1-64)"
  else
    verdict="FAIL	$(printf '%s\n' "$err" | awk -F: '/:error:/ {r = $6; out = out (out == "" ? "" : " | ") r} END {print out}')	$(printf '%s\n' "$err" | grep -v ':error:' | tail -1)"
  fi
  printf '%s\t%s\t%s\t%s\n' "$m" "$cmd" "$*" "$verdict" >> "$top/decrypt.tsv"
}

# pk_runs MESSAGE R W: the right key R and a wrong key W, each with and
# without the recipient's certificate, the wrong one with -debug_decrypt,
# and a certificate no recipient names.
pk_runs() {
  local m=$1 r=$2 w=$3
  decrypt "$m" -recip "certs/$r.pem" -inkey "keys/$r.pem"
  [ "${CMD:-cms}" = smime ] && return 0
  decrypt "$m" -inkey "keys/$r.pem"
  decrypt "$m" -recip "certs/$r.pem" -inkey "keys/$w.pem"
  decrypt "$m" -inkey "keys/$w.pem"
  decrypt "$m" -inkey "keys/$w.pem" -debug_decrypt
  decrypt "$m" -recip certs/other.pem -inkey "keys/$r.pem"
}

# kinds MESSAGE: the recipients a message holds, by its name.
kinds() {
  case $(basename "$1") in
    multi*) echo rsa ecdh kem kek16 pwri ;;
    kari-p384*) echo p384 ;;
    kari-p521*) echo p521 ;;
    kari-x25519*) echo x25519 ;;
    kari-x448*) echo x448 ;;
    kari*) echo ecdh ;;
    kem-512*) echo kem512 ;;
    kem-1024*) echo kem1024 ;;
    kem*) echo kem ;;
    kek-192*) echo kek24 ;;
    kek-256*) echo kek32 ;;
    kek*) echo kek16 ;;
    pwri*) echo pwri ;;
    *) echo rsa ;;
  esac
}

key_runs() {
  local m=$1 kind key
  for kind in $(kinds "$m"); do
    case $kind in
      rsa)
        pk_runs "$m" RSA rsa2
        if [ "${CMD:-cms}" = cms ]; then decrypt "$m" -inkey keys/ecdh.pem; fi ;;
      ecdh) pk_runs "$m" ecdh ecdh2 ;;
      p384 | p521) pk_runs "$m" "$kind" ecdh ;;
      x25519 | x448) pk_runs "$m" "$kind" "$kind" ;;
      kem) pk_runs "$m" kem kem2; decrypt "$m" -inkey keys/kem512.pem ;;
      kem512 | kem1024) pk_runs "$m" "$kind" kem ;;
      kek16 | kek24 | kek32)
        key=${kind#kek}; key=kek$key; key=${!key}
        decrypt "$m" -secretkey "$key" -secretkeyid 0102
        decrypt "$m" -secretkey "$key"
        decrypt "$m" -secretkey "${key%?}e" -secretkeyid 0102
        decrypt "$m" -secretkey "${key%?}e"
        decrypt "$m" -secretkey "$key" -secretkeyid 0103
        decrypt "$m" -secretkey "${key}00010203" -secretkeyid 0102 ;;
      pwri)
        decrypt "$m" -pwri_password fixture
        decrypt "$m" -pwri_password Fixture
        decrypt "$m" -pwri_password Fixture -debug_decrypt ;;
    esac
  done
}

for m in $(cd "$top" && find enc -name '*.der' -o -name '*.pem' | sort); do
  case $m in
    enc/smime/*) CMD=smime key_runs "$m"; key_runs "$m" ;;
    *) key_runs "$m" ;;
  esac
done
for m in $(cd "$top" && find other -name 'enveloped-*.der' -o -name 'pkcs7-enveloped.der' | sort); do
  case $m in
    *kari*) pk_runs "$m" ecdh ecdh2 ;;
    *kem*) pk_runs "$m" kem kem2 ;;
    *kekri*) decrypt "$m" -secretkey "$kek16" -secretkeyid 01 ;;
    *pwri*) decrypt "$m" -pwri_password fixture ;;
    *) pk_runs "$m" RSA rsa2 ;;
  esac
done
decrypt enc/crafted/cbc-no-content.der -recip certs/RSA.pem -inkey keys/RSA.pem -content enc/crafted/cbc-no-content.bin

# --- Receipts and the options' messages ------------------------------------------
"$here/cms-option-fixtures.sh" "$oracle" "$top" >> manifest.tsv

# --- Manifest -------------------------------------------------------------------
log "$top/verdicts.tsv" "openssl cms -verify on every message, one line per run (format in scripts/cms-fixtures.sh)"
log "$top/sign-refused.tsv" "each openssl cms -sign and smime -sign run the oracle $version refuses"
log "$top/enc-refused.tsv" "each openssl cms -encrypt and smime -encrypt run the oracle $version refuses"
log "$top/decrypt.tsv" "openssl cms -decrypt and smime -decrypt on every enveloped message, one line per run (format in scripts/cms-fixtures.sh)"

# Swap the new files in.
dest=$out/$top
if [ -d "$dest" ]; then rm -r -- "$dest"; fi
grep -v "^$top/" "$out/MANIFEST.tsv" > "$tmp/manifest.old" || true
mv "$top" "$dest"
cat "$tmp/manifest.old" manifest.tsv > "$out/MANIFEST.tsv"
echo "cms fixtures: $(grep -c . manifest.tsv) files, $(grep -c . "$dest/verdicts.tsv") verify runs, $(grep -c . "$dest/sign-refused.tsv") signing refusals, $(grep -c . "$dest/decrypt.tsv") decrypt runs, $(grep -c . "$dest/enc-refused.tsv") encryption refusals ($version)"
