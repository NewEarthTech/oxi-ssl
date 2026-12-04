#!/usr/bin/env bash
# Usage: scripts/x509-fixtures.sh ORACLE OUTDIR
#
# Adds X.509 certificate fixtures to an oracle fixture folder that
# scripts/oracle-fixtures.sh made (crates/oxi-ssl-conformance/vectors/oracle/
# <version>): OUTDIR/x509/ and its lines in OUTDIR/MANIFEST.tsv.
#
#   self/<NAME>.{pem,der}  self-signed v3 CA certificate per signature algorithm
#   chain/<FAMILY>/        root.pem, intermediate.pem, leaf.pem; each chain must
#                          pass `openssl verify` or the script fails
#   ext/                   ca.pem (ML-DSA-65) and the two certificates it issues
#                          carrying every extension, critical.pem and
#                          noncritical.pem
#   kem/                   ca.pem (ML-DSA-65) and leaves holding ML-KEM, X25519
#                          and X448 public keys
#   v1/                    version 1 certificates
#   time/                  validity dates at the UTCTime/GeneralizedTime switch
#   labels/                certificate.pem, its TRUSTED CERTIFICATE form and its
#                          X509 CERTIFICATE form
#   inputs/                the extension configuration files the commands read
#
# Keys are fixed so the certificates regenerate byte for byte: ML-DSA, SLH-DSA
# and ML-KEM keys come from `genpkey -pkeyopt hexseed:`, and Ed25519, Ed448,
# X25519, X448 and EC keys are PKCS#8 built with `asn1parse -genconf` from
# fixed private key bytes. ML-DSA and SLH-DSA sign with deterministic:1 and
# ECDSA with nonce-type:1. RSA keys are new each run, and RSA-PSS salts are
# random, so the RSA certificates change every run. Private keys stay in the
# temporary directory and are never written to x509/.
#
# A rerun removes x509/ and the x509/ manifest lines of the last run first.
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

work=$(mktemp -d "$out/.x509-fixtures.XXXXXX")
cleanup() { if [ -d "$work" ]; then rm -r -- "$work"; fi; }
trap cleanup EXIT
cd "$work"
# Paths stay relative to OUTDIR, as in scripts/oracle-fixtures.sh. Keys live
# in .tmp, which is removed with the work directory.
tmp=.tmp
mkdir -p "$tmp/keys" x509/{self,chain,ext,kem,v1,time,labels,inputs}
: > manifest.tsv

log() { printf '%s\t%s\n' "$1" "$2" >> "$work/manifest.tsv"; }
o() { "$oracle" "$@"; }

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
dn() { printf '/C=US/O=oxi-ssl/CN=%s' "$1"; }

# --- Keys ----------------------------------------------------------------
# key ALG START: make $tmp/keys/ALG-START.pem, a private key whose seed or
# private key bytes count up from START, and write its description to
# $tmp/keys/ALG-START.txt for the manifest. Sets k to the key's path.
key() {
  local alg=$1 start=$2 n oid curve
  k=$tmp/keys/$alg-$start.pem
  if [ -f "$k" ]; then return; fi
  case $alg in
    ML-DSA-*) n=32 ;;
    ML-KEM-*) n=64 ;;
    SLH-DSA-*128*) n=48 ;;
    SLH-DSA-*192*) n=72 ;;
    SLH-DSA-*256*) n=96 ;;
    ED25519 | X25519) n=32; oid=$alg ;;
    ED448) n=57; oid=ED448 ;;
    X448) n=56; oid=X448 ;;
    P-256) n=32; curve=prime256v1 ;;
    P-384) n=48; curve=secp384r1 ;;
    P-521) n=66; curve=secp521r1 ;;
    RSA)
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
      # The scalar's first byte is 00 so it stays below the group order.
      printf 'asn1=SEQUENCE:pk\n[pk]\nv=INT:0\nalg=SEQUENCE:alg\nkey=OCTWRAP,SEQUENCE:ec\n[alg]\na=OID:id-ecPublicKey\nc=OID:%s\n[ec]\nv=INT:1\nk=FORMAT:HEX,OCT:00%s\n' \
        "$curve" "$(hexseq "$start" $((n - 1)))" > "$cnf"
      echo "PKCS#8 from asn1parse -genconf, private key 00 then $((n - 1)) bytes counting up from $start" > "${k%.pem}.txt" ;;
    *)
      printf 'asn1=SEQUENCE:pk\n[pk]\nv=INT:0\nalg=SEQUENCE:alg\nkey=OCTWRAP,FORMAT:HEX,OCT:%s\n[alg]\na=OID:%s\n' \
        "$(hexseq "$start" "$n")" "$oid" > "$cnf"
      echo "PKCS#8 from asn1parse -genconf, private key $n bytes counting up from $start" > "${k%.pem}.txt" ;;
  esac
  o asn1parse -genconf "$cnf" -noout -out "${k%.pem}.der"
  o pkey -inform DER -in "${k%.pem}.der" -out "$k"
}

# keynote ROLE KEY: " ROLE: <how KEY was made>" for a manifest note.
keynote() { printf '; %s %s: %s' "$1" "$2" "$(cat "${2%.pem}.txt")"; }

# signer ALG [DIGEST]: set sig to the signing options for a key of ALG.
signer() {
  case $1 in
    ML-DSA-* | SLH-DSA-*) sig=(-sigopt deterministic:1) ;;
    ED*) sig=() ;;
    P-*) sig=("-$2" -sigopt nonce-type:1) ;;
    RSA | RSA-PSS) sig=(-sha256) ;;
    RSA-PSS-SIG) sig=(-sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 -sigopt rsa_mgf1_md:sha256) ;;
    *) echo "no signer for $1" >&2; exit 1 ;;
  esac
}

# --- Extension sections ---------------------------------------------------
cat > x509/inputs/chain.cnf <<'EOF'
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
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:leaf.example,IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always

[kem]
basicConstraints=CA:FALSE
keyUsage=critical,keyEncipherment
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always

[kex]
basicConstraints=CA:FALSE
keyUsage=critical,keyAgreement
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EOF
log x509/inputs/chain.cnf "extension sections root, intermediate, leaf, kem (ML-KEM leaves) and kex (X25519 and X448 leaves), written by the script"

# ext_cnf PREFIX: every extension, each value starting with PREFIX.
ext_cnf() {
  local c=$1
  cat <<EOF
[ext]
basicConstraints=${c}CA:TRUE,pathlen:0
keyUsage=${c}digitalSignature,keyCertSign,cRLSign
extendedKeyUsage=${c}serverAuth,clientAuth,emailProtection
subjectAltName=${c}DNS:www.example.com,IP:192.0.2.1,IP:2001:db8::1,email:admin@example.com,URI:https://www.example.com/,dirName:san_dn
issuerAltName=${c}DNS:ca.example.com,URI:https://ca.example.com/
subjectKeyIdentifier=${c}hash
authorityKeyIdentifier=${c}keyid:always,issuer:always
nameConstraints=${c}permitted;DNS:example.com,permitted;IP:192.0.2.0/255.255.255.0,permitted;IP:2001:db8::/ffff:ffff::,permitted;email:.example.com,permitted;dirName:nc_permitted,excluded;DNS:bad.example.com,excluded;IP:198.51.100.0/255.255.255.0,excluded;IP:2001:db8:bad::/ffff:ffff:ffff::,excluded;email:bad.example.com,excluded;dirName:nc_excluded
certificatePolicies=${c}ia5org,2.5.29.32.0,@policy
authorityInfoAccess=${c}OCSP;URI:http://ocsp.example.com/,caIssuers;URI:http://ca.example.com/ca.der

[san_dn]
C=US
O=oxi-ssl
CN=dirname

[nc_permitted]
C=US
O=oxi-ssl

[nc_excluded]
C=US
O=excluded

[policy]
policyIdentifier=1.3.6.1.4.1.99999.1
CPS.1="https://www.example.com/cps"
userNotice.1=@notice

[notice]
explicitText="oxi-ssl test policy"
organization="oxi-ssl"
noticeNumbers=1,2
EOF
}
ext_cnf "critical," > x509/inputs/ext-critical.cnf
log x509/inputs/ext-critical.cnf "extension section ext, every extension marked critical, written by the script"
ext_cnf "" > x509/inputs/ext-noncritical.cnf
log x509/inputs/ext-noncritical.cnf "extension section ext, no extension marked critical, written by the script"

# --- self/ -----------------------------------------------------------------
# NAME, key algorithm, signer (as `signer` takes it), digest
self=(
  "ML-DSA-44 ML-DSA-44 ML-DSA-44 -"
  "ML-DSA-65 ML-DSA-65 ML-DSA-65 -"
  "ML-DSA-87 ML-DSA-87 ML-DSA-87 -"
)
for s in SHA2-128s SHA2-128f SHA2-192s SHA2-192f SHA2-256s SHA2-256f \
  SHAKE-128s SHAKE-128f SHAKE-192s SHAKE-192f SHAKE-256s SHAKE-256f; do
  self+=("SLH-DSA-$s SLH-DSA-$s SLH-DSA-$s -")
done
self+=("ED25519 ED25519 ED25519 -" "ED448 ED448 ED448 -")
for c in P-256 P-384 P-521; do
  for d in SHA224 SHA256 SHA384 SHA512 SHA3-224 SHA3-256 SHA3-384 SHA3-512; do
    self+=("$c-$d $c $c $d")
  done
done
self+=("RSA-SHA256 RSA RSA -" "RSA-PSS-SHA256 RSA RSA-PSS-SIG -" "RSA-PSS-KEY RSA-PSS RSA-PSS -")

selfext=(-addext "basicConstraints=critical,CA:TRUE" -addext subjectKeyIdentifier=hash
  -addext "keyUsage=critical,keyCertSign,cRLSign,digitalSignature" -addext authorityKeyIdentifier=none)
serial=4096
for row in "${self[@]}"; do
  read -r name alg how digest <<< "$row"
  key "$alg" 0
  signer "$how" "$digest"
  f=x509/self/$name
  made "$f.pem" "$(keynote key "$k")" req -x509 -new -key "$k" -subj "$(dn "$name")" -set_serial "$serial" \
    -not_before "$notbefore" -not_after "$notafter" "${sig[@]}" "${selfext[@]}" -out "$f.pem"
  made "$f.der" "" x509 -in "$f.pem" -outform DER -out "$f.der"
  serial=$((serial + 1))
done

# --- chain/ ----------------------------------------------------------------
# issue OUT SECTION SUBJECT_KEY SIGNER_ALG DIGEST SERIAL NAME [ISSUER_CERT ISSUER_KEY]:
# write a certificate for SUBJECT_KEY's public key, self-signed when no issuer
# is given, extensions from SECTION of CNF.
cnf=x509/inputs/chain.cnf
issue() {
  local f=$1 section=$2 subj=$3 alg=$4 digest=$5 serial=$6 name=$7 note
  signer "$alg" "$digest"
  if [ $# -gt 7 ]; then
    note="$(keynote "subject key" "$subj")$(keynote "issuer key" "$9")"
    made "$f" "$note" x509 -new -force_pubkey "$subj" -set_subject "$(dn "$name")" -CA "$8" -CAkey "$9" \
      -set_serial "$serial" -not_before "$notbefore" -not_after "$notafter" "${sig[@]}" \
      -extfile "$cnf" -extensions "$section" -out "$f"
  else
    made "$f" "$(keynote key "$subj")" x509 -new -key "$subj" -set_subject "$(dn "$name")" \
      -set_serial "$serial" -not_before "$notbefore" -not_after "$notafter" "${sig[@]}" \
      -extfile "$cnf" -extensions "$section" -out "$f"
  fi
}

# FAMILY, then key:digest for root, intermediate, leaf (the digest goes with
# the key that signs; the leaf's is unused)
chains=(
  "ml-dsa ML-DSA-87:- ML-DSA-65:- ML-DSA-44:-"
  "slh-dsa SLH-DSA-SHA2-256f:- SLH-DSA-SHAKE-192f:- SLH-DSA-SHA2-128f:-"
  "mixed ML-DSA-87:- ML-DSA-65:- P-256:SHA256"
  "mixed-ed ML-DSA-87:- ML-DSA-65:- ED25519:-"
  "eddsa ED448:- ED25519:- ED25519:-"
  "ecdsa P-521:SHA512 P-384:SHA384 P-256:SHA256"
)
failed=0
for row in "${chains[@]}"; do
  read -r fam r i l <<< "$row"
  d=x509/chain/$fam
  mkdir -p "$d"
  key "${r%:*}" 16; rk=$k
  key "${i%:*}" 32; ik=$k
  key "${l%:*}" 48; lk=$k
  issue "$d/root.pem" root "$rk" "${r%:*}" "${r#*:}" 1 "$fam-root"
  issue "$d/intermediate.pem" intermediate "$ik" "${r%:*}" "${r#*:}" 2 "$fam-intermediate" "$d/root.pem" "$rk"
  issue "$d/leaf.pem" leaf "$lk" "${i%:*}" "${i#*:}" 3 "$fam-leaf" "$d/intermediate.pem" "$ik"
  if ! o verify -CAfile "$d/root.pem" -untrusted "$d/intermediate.pem" "$d/leaf.pem"; then
    echo "chain $fam does not verify" >&2
    failed=1
  fi
done

# --- ext/ ------------------------------------------------------------------
key ML-DSA-65 64; cak=$k
key ML-DSA-44 80; eek=$k
issue x509/ext/ca.pem root "$cak" ML-DSA-65 - 1 ext-ca
cnf=x509/inputs/ext-critical.cnf
issue x509/ext/critical.pem ext "$eek" ML-DSA-65 - 0x7fffffffffffffffffffffffffffffffffffffff ext-critical x509/ext/ca.pem "$cak"
cnf=x509/inputs/ext-noncritical.cnf
issue x509/ext/noncritical.pem ext "$eek" ML-DSA-65 - 128 ext-noncritical x509/ext/ca.pem "$cak"

# --- kem/ ------------------------------------------------------------------
cnf=x509/inputs/chain.cnf
key ML-DSA-65 96; cak=$k
issue x509/kem/ca.pem root "$cak" ML-DSA-65 - 1 kem-ca
serial=2
for alg in ML-KEM-512 ML-KEM-768 ML-KEM-1024 X25519 X448; do
  case $alg in ML-KEM-*) section=kem ;; *) section=kex ;; esac
  key "$alg" 112
  issue "x509/kem/$alg.pem" "$section" "$k" ML-DSA-65 - "$serial" "$alg" x509/kem/ca.pem "$cak"
  if ! o verify -CAfile x509/kem/ca.pem "x509/kem/$alg.pem"; then
    echo "kem/$alg.pem does not verify" >&2
    failed=1
  fi
  serial=$((serial + 1))
done

# --- v1/ -------------------------------------------------------------------
# No -addext at all: 3.5.10 writes a v3 certificate with an empty
# subjectKeyIdentifier for `-addext subjectKeyIdentifier=none` under -x509v1.
serial=1
for row in "ED25519 ED25519 -" "P-256 P-256 SHA256" "ML-DSA-44 ML-DSA-44 -"; do
  read -r name alg digest <<< "$row"
  key "$alg" 0
  signer "$alg" "$digest"
  made "x509/v1/$name.pem" "$(keynote key "$k")" req -x509v1 -new -key "$k" -subj "$(dn "v1-$name")" \
    -set_serial "$serial" -not_before "$notbefore" -not_after "$notafter" "${sig[@]}" -out "x509/v1/$name.pem"
  serial=$((serial + 1))
done

# --- time/ -----------------------------------------------------------------
key ED25519 0
serial=1
for row in "utc-2049 $notbefore 20491231235959Z" "gen-2050 $notbefore 20500101000000Z" \
  "no-expiry $notbefore 99991231235959Z" "utc-1950 19500101000000Z $notafter" \
  "gen-1949 19491231235959Z $notafter"; do
  read -r name nb na <<< "$row"
  made "x509/time/$name.pem" "$(keynote key "$k")" req -x509 -new -key "$k" -subj "$(dn "time-$name")" \
    -set_serial "$serial" -not_before "$nb" -not_after "$na" "${selfext[@]}" -out "x509/time/$name.pem"
  serial=$((serial + 1))
done

# --- labels/ ---------------------------------------------------------------
made x509/labels/certificate.pem "$(keynote key "$k")" req -x509 -new -key "$k" -subj "$(dn labels)" -set_serial 1 \
  -not_before "$notbefore" -not_after "$notafter" "${selfext[@]}" -out x509/labels/certificate.pem
# 4.1.1 writes two status lines ("Certificate may not verify: ...") into the
# output file ahead of the PEM block; only the block is kept.
o x509 -in x509/labels/certificate.pem -addtrust serverAuth -trustout -out "$tmp/trusted.pem"
sed -n '/^-----BEGIN /,$p' "$tmp/trusted.pem" > x509/labels/trusted.pem
log x509/labels/trusted.pem "openssl x509 -in x509/labels/certificate.pem -addtrust serverAuth -trustout -out $tmp/trusted.pem, then the lines from the BEGIN line on (4.1.1 writes two status lines ahead of it)"
sed -e 's/^-----BEGIN CERTIFICATE-----$/-----BEGIN X509 CERTIFICATE-----/' \
  -e 's/^-----END CERTIFICATE-----$/-----END X509 CERTIFICATE-----/' x509/labels/certificate.pem > x509/labels/x509-certificate.pem
log x509/labels/x509-certificate.pem "certificate.pem with its label rewritten to X509 CERTIFICATE by sed (no openssl command writes that label)"

if [ "$failed" -ne 0 ]; then exit 1; fi

# Swap the new files in for the last run's, then the manifest lines.
if [ -d "$out/x509" ]; then rm -r -- "$out/x509"; fi
mv x509 "$out/x509"
{ grep -v '^x509/' "$out/MANIFEST.tsv" || true; cat manifest.tsv; } > merged.tsv
mv merged.tsv "$out/MANIFEST.tsv"
echo "wrote $(wc -l < manifest.tsv) x509 files to $out/x509"
