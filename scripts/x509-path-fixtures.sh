#!/usr/bin/env bash
# Usage: scripts/x509-path-fixtures.sh ORACLE OUTDIR
#
# Adds certificate path validation fixtures to an oracle fixture folder that
# scripts/oracle-fixtures.sh made (crates/oxi-ssl-conformance/vectors/oracle/
# <version>): OUTDIR/x509-path/ and its lines in OUTDIR/MANIFEST.tsv.
#
#   <group>/<case>/  the files one `openssl verify` setup reads: trusted.pem
#                    (-CAfile) or capath/ (-CApath, made by openssl rehash),
#                    untrusted.pem (-untrusted, absent when empty) and leaf.pem
#                    (the target)
#   verdicts.tsv     one line per verify run, tab-separated: the case folder,
#                    the verify arguments as passed (paths relative to the case
#                    folder, the target last), the verdict (OK, the first
#                    "error N at D depth lookup: TEXT" line, or FAIL and the
#                    first stderr line), and every such error line joined by
#                    " | "; FAIL lines for a run with an empty stderr read
#                    "FAIL (exit N, empty stderr)"
#   certs/           every certificate the case files concatenate
#   inputs/path.cnf  the extension sections the certificates use
#
# Groups: chain (one valid chain per signature family, RSA PKCS#1 v1.5 and
# RSASSA-PSS included), time, issuer, ca, nc (name constraints), policy,
# critical, path (cross-signing, loops, -verify_depth, -CApath), purpose, host
# (RFC 9525 reference identities), level (-auth_level), errors (crafted
# certificates and other error codes) and pqku (key usage on ML-DSA, SLH-DSA
# and ML-KEM keys).
#
# Every run passes -attime; the default is 1780272000 (2026-06-01T00:00:00Z)
# and certificates are valid from 20260101000000Z to 20360101000000Z unless a
# case says otherwise. Keys and signatures are fixed as in scripts/
# x509-fixtures.sh, so everything but the RSA certificates (chain/rsa*,
# and level/rsa-2048) regenerates byte for byte, and both oracle versions write the
# same bytes. Certificates in errors/ that OpenSSL cannot write are edited as
# DER hex and re-signed with `pkeyutl -sign -rawin` (Ed25519 issuers only).
# The FAIL lines replace the thread id OpenSSL puts ahead of an error string
# with <tid>, so a rerun writes the same line. Private keys stay in the
# temporary directory and never reach x509-path/.
#
# A rerun removes x509-path/ and the x509-path/ manifest lines of the last run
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

work=$(mktemp -d "$out/.x509-path-fixtures.XXXXXX")
cleanup() { if [ -d "$work" ]; then rm -r -- "$work"; fi; }
trap cleanup EXIT
cd "$work"
tmp=.tmp
top=x509-path
mkdir -p "$tmp/keys" "$top/certs" "$top/inputs"
: > manifest.tsv
: > "$top/verdicts.tsv"

log() { printf '%s\t%s\n' "$1" "$2" >> "$work/manifest.tsv"; }
o() { "$oracle" "$@" </dev/null; }

made() {
  local f=$1 note=$2; shift 2
  o "$@"
  log "$f" "openssl $*$note"
}

hexseq() {
  local i s=""
  for ((i = 0; i < $2; i++)); do s+=$(printf '%02x' $((($1 + i) & 255))); done
  printf '%s' "$s"
}

notbefore=20260101000000Z
notafter=20360101000000Z
at=1780272000
dn() { printf '/C=US/O=oxi-ssl/CN=%s' "$1"; }

# --- Keys (the recipes of scripts/x509-fixtures.sh, plus weak curves) -------
key() {
  local alg=$1 start=$2 n oid curve
  k=$tmp/keys/$alg-$start.pem
  if [ -f "$k" ]; then return; fi
  case $alg in
    ML-DSA-*) n=32 ;;
    ML-KEM-*) n=64 ;;
    SLH-DSA-*128*) n=48 ;;
    ED25519) n=32; oid=ED25519 ;;
    ED448) n=57; oid=ED448 ;;
    P-192) n=24; curve=prime192v1 ;;
    P-224) n=28; curve=secp224r1 ;;
    P-256) n=32; curve=prime256v1 ;;
    P-384) n=48; curve=secp384r1 ;;
    P-521) n=66; curve=secp521r1 ;;
    SECP112R1) n=14; curve=secp112r1 ;;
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
    P-* | SECP*)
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

keynote() { printf '; %s %s: %s' "$1" "$2" "$(cat "${2%.pem}.txt")"; }

# defmd ALG: the digest a key of ALG signs with unless a certificate says md=.
defmd() {
  case $1 in
    P-384) echo SHA384 ;;
    P-521) echo SHA512 ;;
    P-* | SECP* | RSA*) echo SHA256 ;;
    *) echo - ;;
  esac
}

signer() {
  case $1 in
    ML-DSA-* | SLH-DSA-*) sig=(-sigopt deterministic:1) ;;
    ED*) sig=() ;;
    P-* | SECP*) sig=("-$2" -sigopt nonce-type:1) ;;
    RSA) sig=("-$2") ;;
    RSA+PSS | RSA-PSS) sig=("-$2" -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 -sigopt rsa_mgf1_md:sha256) ;;
    *) echo "no signer for $1" >&2; exit 1 ;;
  esac
}

# --- Extension sections -----------------------------------------------------
cnf=$top/inputs/path.cnf
log "$cnf" "extension sections for every certificate in x509-path/certs, written by the script"
# sect NAME LINE...: append section NAME to path.cnf.
sect() {
  local name=$1; shift
  { printf '\n[%s]\n' "$name"; printf '%s\n' "$@"; } >> "$cnf"
}
skid=subjectKeyIdentifier=hash
akid=authorityKeyIdentifier=keyid:always
noakid=authorityKeyIdentifier=none
noskid=subjectKeyIdentifier=none
root_lines=("basicConstraints=critical,CA:TRUE" "keyUsage=critical,keyCertSign,cRLSign" "$skid" "$noakid")
ca_lines=("basicConstraints=critical,CA:TRUE" "keyUsage=critical,keyCertSign,cRLSign" "$skid" "$akid")
leaf_head=("basicConstraints=CA:FALSE" "keyUsage=critical,digitalSignature" "extendedKeyUsage=serverAuth,clientAuth")
: > "$cnf"
sect root "${root_lines[@]}"
sect ca "${ca_lines[@]}"
sect leaf "${leaf_head[@]}" "subjectAltName=DNS:leaf.example,IP:127.0.0.1" "$skid" "$akid"
sect leaf-noakid "${leaf_head[@]}" "subjectAltName=DNS:leaf.example,IP:127.0.0.1" "$skid" "$noakid"
sect leaf-self "${leaf_head[@]}" "subjectAltName=DNS:leaf.example,IP:127.0.0.1" "$skid" "$noakid"

# --- Certificates -------------------------------------------------------------
# cert NAME ALG:START ISSUER SECTION [subj=DN] [nb=TIME] [na=TIME] [md=DIGEST]
#   [v1=1]: write x509-path/certs/NAME.pem for the key ALG-START, signed by the
#   key of pool certificate ISSUER (- for self-signed), extensions from SECTION
#   of path.cnf. v1=1 writes a version 1 certificate with `req -x509v1`.
declare -A keyof algof
serial=1
cert() {
  local name=$1 spec=$2 issuer=$3 section=$4; shift 4
  local subj nb=$notbefore na=$notafter md="" v1="" kv
  subj=$(dn "$name")
  for kv; do
    case $kv in
      subj=*) subj=${kv#subj=} ;;
      nb=*) nb=${kv#nb=} ;;
      na=*) na=${kv#na=} ;;
      md=*) md=${kv#md=} ;;
      v1=*) v1=1 ;;
      *) echo "cert $name: unknown option $kv" >&2; exit 1 ;;
    esac
  done
  local alg=${spec%:*}
  key "$alg" "${spec#*:}"
  local sk=$k f=$top/certs/$name.pem salg
  if [ "$issuer" = - ]; then salg=$alg; else salg=${algof[$issuer]}; fi
  signer "$salg" "${md:-$(defmd "$salg")}"
  local common=(-set_serial "$serial" -not_before "$nb" -not_after "$na" "${sig[@]}")
  if [ -n "$v1" ] && [ "$issuer" = - ]; then
    made "$f" "$(keynote key "$sk")" req -x509v1 -new -key "$sk" -subj "$subj" "${common[@]}" -out "$f"
  elif [ -n "$v1" ]; then
    made "$f" "$(keynote "subject key" "$sk")$(keynote "issuer key" "${keyof[$issuer]}")" \
      req -x509v1 -new -key "$sk" -subj "$subj" -CA "$top/certs/$issuer.pem" -CAkey "${keyof[$issuer]}" \
      "${common[@]}" -out "$f" 2> /dev/null
  elif [ "$issuer" = - ]; then
    made "$f" "$(keynote key "$sk")" x509 -new -key "$sk" -set_subject "$subj" "${common[@]}" \
      -extfile "$cnf" -extensions "$section" -out "$f"
  else
    made "$f" "$(keynote "subject key" "$sk")$(keynote "issuer key" "${keyof[$issuer]}")" \
      x509 -new -force_pubkey "$sk" -set_subject "$subj" -CA "$top/certs/$issuer.pem" -CAkey "${keyof[$issuer]}" \
      "${common[@]}" -extfile "$cnf" -extensions "$section" -out "$f"
  fi
  keyof[$name]=$sk
  algof[$name]=$alg
  serial=$((serial + 1))
}

# patch NEW BASE FROM TO [ISSUER|-]: write certs/NEW.pem, certs/BASE.pem with
# DER hex FROM replaced by TO (FROM must occur once), re-signed with the
# Ed25519 key of pool certificate ISSUER, or left unsigned with -. TO may be
# "tail:HEX", which replaces the last length-of-HEX bytes instead.
patch() {
  local new=$1 base=$2 from=$3 to=$4 issuer=${5:--} hex n f=$top/certs/$1.pem note
  o x509 -in "$top/certs/$base.pem" -outform DER -out "$tmp/patch.der"
  hex=$(xxd -p "$tmp/patch.der" | tr -d '\n')
  if [ "$from" = tail ]; then
    hex=${hex:0:$((${#hex} - ${#to}))}$to
    note="x509-path/certs/$base.pem with its last $((${#to} / 2)) DER bytes replaced by $to"
  else
    local rest=${hex//"$from"/}
    n=$(((${#hex} - ${#rest}) / ${#from}))
    if [ "$n" -ne 1 ]; then echo "patch $new: $from occurs $n times in $base" >&2; exit 1; fi
    hex=${hex/$from/$to}
    note="x509-path/certs/$base.pem with DER hex $from replaced by $to"
  fi
  if [ "$issuer" != - ]; then
    # An Ed25519 certificate ends in its 7-byte AlgorithmIdentifier and a
    # 67-byte BIT STRING; the TBSCertificate sits between the 4-byte outer
    # header and them, and its length does not change.
    local tbs=${hex:8:$((${#hex} - 8 - 148))}
    xxd -r -p <<< "$tbs" > "$tmp/tbs.der"
    o pkeyutl -sign -rawin -inkey "${keyof[$issuer]}" -in "$tmp/tbs.der" -out "$tmp/sig.bin"
    hex=${hex:0:$((${#hex} - 128))}$(xxd -p "$tmp/sig.bin" | tr -d '\n')
    note+=", then re-signed: openssl pkeyutl -sign -rawin -inkey <$issuer's key> over the TBSCertificate$(keynote "issuer key" "${keyof[$issuer]}")"
  fi
  xxd -r -p <<< "$hex" > "$tmp/new.der"
  { echo "-----BEGIN CERTIFICATE-----"; o base64 -in "$tmp/new.der"; echo "-----END CERTIFICATE-----"; } > "$f"
  log "$f" "$note; PEM from openssl base64"
  keyof[$new]=${keyof[$base]}
  algof[$new]=${algof[$base]}
}

# --- Cases --------------------------------------------------------------------
# catcerts FILE NAME...: FILE is the pool certificates NAME... in order.
catcerts() {
  local f=$1 n srcs=(); shift
  for n; do srcs+=("$top/certs/$n.pem"); done
  cat "${srcs[@]}" > "$f"
  log "$f" "cat ${srcs[*]}"
}

# mkcase DIR "TRUSTED..." "UNTRUSTED..." LEAF
mkcase() {
  local d=$top/$1
  mkdir -p "$d"
  # shellcheck disable=SC2086 # the lists are space-separated pool names
  if [ -n "$2" ]; then catcerts "$d/trusted.pem" $2; fi
  # shellcheck disable=SC2086
  if [ -n "$3" ]; then catcerts "$d/untrusted.pem" $3; fi
  catcerts "$d/leaf.pem" "$4"
}

# v DIR [ARG...]: run verify in x509-path/DIR on leaf.pem with the folder's
# store, -attime $at unless ARGs give -attime, and ARGs; append the verdict.
v() {
  local dir=$1 d=$top/$1 args=() rc=0 verdict errs first; shift
  if [ -d "$d/capath" ]; then args+=(-CApath capath -no-CAfile -no-CAstore); else args+=(-CAfile trusted.pem -no-CApath -no-CAstore); fi
  if [ -f "$d/untrusted.pem" ]; then args+=(-untrusted untrusted.pem); fi
  case " $* " in *" -attime "*) ;; *) args+=(-attime "$at") ;; esac
  args+=("$@" leaf.pem)
  (cd "$d" && "$oracle" verify "${args[@]}" </dev/null) > "$work/$tmp/out" 2> "$work/$tmp/err" || rc=$?
  errs=$(cat "$tmp/err" "$tmp/out" | grep -E '^error [0-9]+ at [0-9]+ depth lookup: ' || true)
  if [ "$rc" -eq 0 ] && grep -qx 'leaf.pem: OK' "$tmp/out"; then
    verdict=OK
  elif [ -n "$errs" ]; then
    verdict=${errs%%$'\n'*}
  else
    first=$(grep -m1 . "$tmp/err" | sed -E 's/^[0-9A-F]{8,16}:/<tid>:/' | tr '\t' ' ' || true)
    verdict="FAIL ${first:-(exit $rc, empty stderr)}"
  fi
  printf '%s\t%s\t%s\t%s\n' "$dir" "${args[*]}" "$verdict" "${errs//$'\n'/ | }" >> "$top/verdicts.tsv"
}

failed=0
# want_ok: the last verdict must be OK (the chain/ cases, to catch a broken
# recipe).
want_ok() {
  if [ "$(tail -n1 "$top/verdicts.tsv" | cut -f3)" != OK ]; then
    echo "not OK: $(tail -n1 "$top/verdicts.tsv")" >&2
    failed=1
  fi
}

# chain3 PREFIX ROOTKEY INTKEY LEAFKEY [ROOTSEC INTSEC LEAFSEC]: PREFIX-root,
# PREFIX-int and PREFIX-leaf.
chain3() {
  local p=$1
  cert "$p-root" "$2" - "${5:-root}"
  cert "$p-int" "$3" "$p-root" "${6:-ca}"
  cert "$p-leaf" "$4" "$p-int" "${7:-leaf}"
}

E=ED25519
P1=1.3.6.1.4.1.99999.1
P2=1.3.6.1.4.1.99999.2
ANY=2.5.29.32.0

# --- chain/ ---------------------------------------------------------------------
# FAMILY then key algorithm for root, intermediate, leaf.
chains=(
  "ml-dsa-44 ML-DSA-44 ML-DSA-44 ML-DSA-44"
  "ml-dsa-65 ML-DSA-65 ML-DSA-65 ML-DSA-65"
  "ml-dsa-87 ML-DSA-87 ML-DSA-87 ML-DSA-87"
  "slh-dsa-sha2-128f SLH-DSA-SHA2-128f SLH-DSA-SHA2-128f SLH-DSA-SHA2-128f"
  "slh-dsa-shake-128f SLH-DSA-SHAKE-128f SLH-DSA-SHAKE-128f SLH-DSA-SHAKE-128f"
  "ecdsa-p256 P-256 P-256 P-256"
  "ecdsa-p384 P-384 P-384 P-384"
  "ecdsa-p521 P-521 P-521 P-521"
  "ed25519 ED25519 ED25519 ED25519"
  "ed448 ED448 ED448 ED448"
  "mixed ML-DSA-87 P-384 ED25519"
  "rsa RSA RSA RSA"
)
for row in "${chains[@]}"; do
  read -r fam r i l <<< "$row"
  chain3 "chain-$fam" "$r:16" "$i:32" "$l:48"
  mkcase "chain/$fam" "chain-$fam-root" "chain-$fam-int" "chain-$fam-leaf"
  v "chain/$fam"; want_ok
  v "chain/$fam" -purpose sslserver; want_ok
done

# --- time/ ----------------------------------------------------------------------
old=20250101000000Z
expired=20260501000000Z # 1777593600, before the default -attime
future=20260701000000Z  # 1782864000, after it
cert time-root "$E:16" - root
cert time-int "$E:32" time-root ca
cert time-leaf "$E:48" time-int leaf
for row in "leaf-expired leaf nb=$old na=$expired" "leaf-not-yet-valid leaf nb=$future na=$notafter" \
  "int-expired int nb=$old na=$expired" "int-not-yet-valid int nb=$future na=$notafter" \
  "root-expired root nb=$old na=$expired" "root-not-yet-valid root nb=$future na=$notafter"; do
  read -r c depth nbo nao <<< "$row"
  case $depth in
    leaf)
      cert "time-$c" "$E:48" time-int leaf "$nbo" "$nao"
      mkcase "time/$c" time-root time-int "time-$c" ;;
    int)
      cert "time-$c" "$E:32" time-root ca "$nbo" "$nao" "subj=$(dn "time-$c")"
      cert "time-$c-leaf" "$E:48" "time-$c" leaf
      mkcase "time/$c" time-root "time-$c" "time-$c-leaf" ;;
    root)
      cert "time-$c" "$E:16" - root "$nbo" "$nao"
      cert "time-$c-int" "$E:32" "time-$c" ca
      cert "time-$c-leaf" "$E:48" "time-$c-int" leaf
      mkcase "time/$c" "time-$c" "time-$c-int" "time-$c-leaf" ;;
  esac
  v "time/$c"
done
# The leaf is valid from 20260301000000Z (1772323200) to 20260901000000Z
# (1788220800).
cert time-bounded "$E:48" time-int leaf nb=20260301000000Z na=20260901000000Z
mkcase time/boundaries time-root time-int time-bounded
for t in 1772323199 1772323200 1772323201 1788220799 1788220800 1788220801; do
  v time/boundaries -attime "$t"
done
# The whole chain is valid from 20200101000000Z (1577836800) to
# 20210101000000Z (1609459200); 1590969600 is 2020-06-01.
cert time-past-root "$E:16" - root nb=20200101000000Z na=20210101000000Z
cert time-past-int "$E:32" time-past-root ca nb=20200101000000Z na=20210101000000Z
cert time-past-leaf "$E:48" time-past-int leaf nb=20200101000000Z na=20210101000000Z
mkcase time/past-only time-past-root time-past-int time-past-leaf
v time/past-only -attime 1590969600
v time/past-only
# notBefore 20300101000000Z (1893456000) after notAfter 20270101000000Z
# (1798761600). OpenSSL will not write it, so the two dates of a certificate
# valid the other way round are swapped in its DER.
cert time-inverted-base "$E:48" time-int leaf nb=20270101000000Z na=20300101000000Z
t1=$(printf 270101000000Z | xxd -p)
t2=$(printf 300101000000Z | xxd -p)
patch time-inverted time-inverted-base "170d${t1}170d${t2}" "170d${t2}170d${t1}" time-int
mkcase time/inverted-validity time-root time-int time-inverted
v time/inverted-validity
v time/inverted-validity -attime 1830297600

# --- issuer/ --------------------------------------------------------------------
chain3 iss "$E:16" "$E:32" "$E:48"
cert iss-other-root "$E:64" - root
# A second intermediate with iss-int's name and another key.
cert iss-int-twin "$E:80" iss-root ca "subj=$(dn iss-int)"
cert iss-leaf-wrong-key "$E:48" iss-int-twin leaf-noakid
cert iss-leaf-akid-mismatch "$E:48" iss-int-twin leaf
cert iss-self "$E:96" - leaf-self
mkcase issuer/wrong-key iss-root iss-int iss-leaf-wrong-key
v issuer/wrong-key
mkcase issuer/akid-mismatch iss-root iss-int iss-leaf-akid-mismatch
v issuer/akid-mismatch
mkcase issuer/missing-intermediate iss-root "" iss-leaf
v issuer/missing-intermediate
mkcase issuer/self-signed-leaf-untrusted iss-other-root "" iss-self
v issuer/self-signed-leaf-untrusted
mkcase issuer/self-signed-leaf-trusted iss-self "" iss-self
v issuer/self-signed-leaf-trusted
v issuer/self-signed-leaf-trusted -purpose sslserver
mkcase issuer/intermediate-trusted iss-int "" iss-leaf
v issuer/intermediate-trusted
v issuer/intermediate-trusted -partial_chain
mkcase issuer/leaf-trusted iss-leaf "" iss-leaf
v issuer/leaf-trusted
v issuer/leaf-trusted -partial_chain
mkcase issuer/root-missing iss-other-root iss-int iss-leaf
v issuer/root-missing
mkcase issuer/root-untrusted iss-other-root "iss-int iss-root" iss-leaf
v issuer/root-untrusted
mkcase issuer/root-in-both iss-root "iss-int iss-root" iss-leaf
v issuer/root-in-both

# --- ca/ ------------------------------------------------------------------------
sect ca-false "basicConstraints=critical,CA:FALSE" "keyUsage=critical,keyCertSign,cRLSign" "$skid" "$akid"
sect ca-no-bc "keyUsage=critical,keyCertSign,cRLSign" "$skid" "$akid"
sect ca-bare "$skid" "$akid"
sect ca-no-ku "basicConstraints=critical,CA:TRUE" "$skid" "$akid"
sect ca-pathlen0 "basicConstraints=critical,CA:TRUE,pathlen:0" "keyUsage=critical,keyCertSign,cRLSign" "$skid" "$akid"
sect ca-ku-no-certsign "basicConstraints=critical,CA:TRUE" "keyUsage=critical,digitalSignature,cRLSign" "$skid" "$akid"
sect root-pathlen0 "basicConstraints=critical,CA:TRUE,pathlen:0" "keyUsage=critical,keyCertSign,cRLSign" "$skid" "$noakid"
sect root-ku-no-certsign "basicConstraints=critical,CA:TRUE" "keyUsage=critical,digitalSignature,cRLSign" "$skid" "$noakid"
sect root-ca-false "basicConstraints=critical,CA:FALSE" "keyUsage=critical,keyCertSign,cRLSign" "$skid" "$noakid"
sect root-no-bc "keyUsage=critical,keyCertSign,cRLSign" "$skid" "$noakid"
cert ca-root "$E:16" - root
for c in ca-false ca-no-bc ca-bare ca-no-ku ca-ku-no-certsign; do
  cert "ca-$c-int" "$E:32" ca-root "$c"
  cert "ca-$c-leaf" "$E:48" "ca-$c-int" leaf
  mkcase "ca/int-${c#ca-}" ca-root "ca-$c-int" "ca-$c-leaf"
  v "ca/int-${c#ca-}"
done
v ca/int-no-ku -x509_strict
cert ca-v1-int "$E:32" ca-root - v1=1
cert ca-v1-leaf "$E:48" ca-v1-int leaf-noakid
mkcase ca/int-v1 ca-root ca-v1-int ca-v1-leaf
v ca/int-v1
cert ca-pl0-int "$E:32" ca-root ca-pathlen0
cert ca-pl0-sub "$E:40" ca-pl0-int ca
cert ca-pl0-leaf "$E:48" ca-pl0-sub leaf
mkcase ca/pathlen-exceeded ca-root "ca-pl0-int ca-pl0-sub" ca-pl0-leaf
v ca/pathlen-exceeded
cert ca-pl0-direct-leaf "$E:48" ca-pl0-int leaf
mkcase ca/pathlen-0-leaf ca-root ca-pl0-int ca-pl0-direct-leaf
v ca/pathlen-0-leaf
# A self-issued certificate (key rollover) under the pathlen:0 intermediate:
# same subject and issuer name, another key. RFC 5280 does not count it.
cert ca-self-issued "$E:56" ca-pl0-int ca "subj=$(dn ca-pl0-int)"
cert ca-self-issued-leaf "$E:48" ca-self-issued leaf
mkcase ca/self-issued-under-pathlen-0 ca-root "ca-pl0-int ca-self-issued" ca-self-issued-leaf
v ca/self-issued-under-pathlen-0
for c in root-pathlen0 root-ku-no-certsign root-ca-false root-no-bc; do
  cert "ca-$c" "$E:16" - "$c"
  cert "ca-$c-int" "$E:32" "ca-$c" ca
  cert "ca-$c-leaf" "$E:48" "ca-$c-int" leaf
  mkcase "ca/$c" "ca-$c" "ca-$c-int" "ca-$c-leaf"
  v "ca/$c"
done
v ca/root-ku-no-certsign -check_ss_sig
cert ca-root-pathlen0-direct-leaf "$E:48" ca-root-pathlen0 leaf
mkcase ca/root-pathlen0-leaf ca-root-pathlen0 "" ca-root-pathlen0-direct-leaf
v ca/root-pathlen0-leaf
cert ca-root-v1 "$E:16" - - v1=1
# The v1 root has no subjectKeyIdentifier, so the intermediate carries none
# of its key identifier either (keyid:always would fail).
sect ca-under-v1 "basicConstraints=critical,CA:TRUE" "keyUsage=critical,keyCertSign,cRLSign" "$skid" "$noakid"
cert ca-root-v1-int2 "$E:32" ca-root-v1 ca-under-v1 "subj=$(dn ca-root-v1-int)"
cert ca-root-v1-leaf "$E:48" ca-root-v1-int2 leaf
mkcase ca/root-v1 ca-root-v1 ca-root-v1-int2 ca-root-v1-leaf
v ca/root-v1

# --- nc/ ------------------------------------------------------------------------
# FORM, constraint, then LABEL=NAME leaves: NAME is a subjectAltName value,
# cn:HOST (no SAN, subject CN HOST) or mail:ADDR (no SAN, subject emailAddress
# ADDR).
ncforms=(
  "dns-host DNS:host.example.com same=DNS:host.example.com sub=DNS:a.host.example.com suffix=DNS:xhost.example.com other=DNS:other.example.com"
  "dns-dot DNS:.example.com sub=DNS:a.example.com apex=DNS:example.com other=DNS:a.example.net"
  "dns-domain DNS:example.com apex=DNS:example.com sub=DNS:a.example.com suffix=DNS:badexample.com upper=DNS:A.EXAMPLE.COM cn-in=cn:www.example.com cn-out=cn:www.example.net"
  "ipv4 IP:192.0.2.0/255.255.255.0 in=IP:192.0.2.5 out=IP:198.51.100.5 v6=IP:2001:db8::1 v4-mapped=IP:::ffff:192.0.2.5"
  "ipv6 IP:2001:db8::/ffff:ffff:: in=IP:2001:db8::1 out=IP:2001:db9::1 v4=IP:192.0.2.5"
  "email-mailbox email:a@example.com same=email:a@example.com host-case=email:a@EXAMPLE.COM local-case=email:A@example.com other=email:b@example.com"
  "email-host email:example.com in=email:b@example.com sub=email:b@a.example.com other=email:b@example.net subject-in=mail:b@example.com subject-out=mail:b@example.net"
  "email-domain email:.example.com sub=email:b@a.example.com apex=email:b@example.com other=email:b@a.example.net"
  "uri-host URI:www.example.com same=URI:https://www.example.com/x sub=URI:https://a.www.example.com/x other=URI:https://www.example.net/x"
  "uri-dot URI:.example.com sub=URI:https://www.example.com/x apex=URI:https://example.com/x other=URI:https://www.example.net/x"
  "dirname dirName:nc_dn in=dn:permitted out=dn:other"
)
ncdn() { printf '/C=US/O=oxi-ssl/OU=%s/CN=%s' "$1" "$2"; }
sect nc_dn C=US O=oxi-ssl OU=permitted
sect nc_dn_ex C=US O=oxi-ssl OU=excluded
for row in "${ncforms[@]}"; do
  read -r form cons leaves <<< "$row"
  for kind in permitted excluded; do
    for pos in int root; do
      p=nc-$form-$kind-$pos
      kcons=$cons kleaves=$leaves
      # The excluded subtree is OU=excluded, so the CA names in OU=permitted
      # stay outside it.
      if [ "$form" = dirname ] && [ "$kind" = excluded ]; then
        kcons=dirName:nc_dn_ex kleaves="in=dn:excluded out=dn:permitted"
      fi
      nc="nameConstraints=critical,$kind;$kcons"
      if [ "$pos" = root ]; then
        sect "$p-root" "${root_lines[@]}" "$nc"
        sect "$p-int" "${ca_lines[@]}"
      else
        sect "$p-root" "${root_lines[@]}"
        sect "$p-int" "${ca_lines[@]}" "$nc"
      fi
      cert "$p-root" "$E:16" - "$p-root" "subj=$(ncdn permitted "$p-root")"
      cert "$p-int" "$E:32" "$p-root" "$p-int" "subj=$(ncdn permitted "$p-int")"
      for leaf in $kleaves; do
        label=${leaf%%=*}
        name=${leaf#*=}
        subj=$(ncdn permitted "$p-$label")
        case $name in
          cn:*) subj=$(ncdn permitted "${name#cn:}"); lines=() ;;
          mail:*) subj="$(ncdn permitted "$p-$label")/emailAddress=${name#mail:}"; lines=() ;;
          dn:*) subj=$(ncdn "${name#dn:}" "$p-$label"); lines=() ;;
          *) lines=("subjectAltName=$name") ;;
        esac
        sect "$p-$label" "${leaf_head[@]}" "${lines[@]}" "$skid" "$akid"
        cert "$p-$label" "$E:48" "$p-int" "$p-$label" "subj=$subj"
        mkcase "nc/$form-$kind-$pos-$label" "$p-root" "$p-int" "$p-$label"
        v "nc/$form-$kind-$pos-$label"
      done
    done
  done
done
# Constraint forms OpenSSL may not support, and RFC 9598 SmtpUTF8Mailbox.
cert nc-x-root "$E:16" - root
sect nc-rid-int "${ca_lines[@]}" "nameConstraints=critical,permitted;RID:1.2.3.4"
sect nc-othername-int "${ca_lines[@]}" "nameConstraints=critical,permitted;otherName:1.2.3.4;UTF8:example"
sect nc-email-int "${ca_lines[@]}" "nameConstraints=critical,permitted;email:example.com"
sect nc-email-excluded-int "${ca_lines[@]}" "nameConstraints=critical,excluded;email:example.com"
sect nc-leaf-rid "${leaf_head[@]}" "subjectAltName=RID:1.2.3.4" "$skid" "$akid"
sect nc-leaf-rid-other "${leaf_head[@]}" "subjectAltName=RID:1.2.3.5" "$skid" "$akid"
sect nc-leaf-othername "${leaf_head[@]}" "subjectAltName=otherName:1.2.3.4;UTF8:example" "$skid" "$akid"
sect nc-leaf-smtputf8-in "${leaf_head[@]}" "subjectAltName=@nc_utf8_in" "$skid" "$akid"
sect nc_utf8_in "otherName=1.3.6.1.5.5.7.8.9;FORMAT:UTF8,UTF8String:ü@example.com"
sect nc-leaf-smtputf8-out "${leaf_head[@]}" "subjectAltName=@nc_utf8_out" "$skid" "$akid"
sect nc_utf8_out "otherName=1.3.6.1.5.5.7.8.9;FORMAT:UTF8,UTF8String:ü@example.net"
for row in "rid-permitted dns nc-rid-int leaf" "rid-permitted rid nc-rid-int nc-leaf-rid" \
  "rid-permitted rid-other nc-rid-int nc-leaf-rid-other" \
  "othername-permitted dns nc-othername-int leaf" "othername-permitted othername nc-othername-int nc-leaf-othername" \
  "email-host-permitted smtputf8-in nc-email-int nc-leaf-smtputf8-in" \
  "email-host-permitted smtputf8-out nc-email-int nc-leaf-smtputf8-out" \
  "email-host-excluded smtputf8-in nc-email-excluded-int nc-leaf-smtputf8-in"; do
  read -r c label isec lsec <<< "$row"
  if [ ! -f "$top/certs/nc-x-$c-int.pem" ]; then cert "nc-x-$c-int" "$E:32" nc-x-root "$isec"; fi
  cert "nc-x-$c-$label" "$E:48" "nc-x-$c-int" "$lsec"
  mkcase "nc/$c-int-$label" nc-x-root "nc-x-$c-int" "nc-x-$c-$label"
  v "nc/$c-int-$label"
done

# --- policy/ ------------------------------------------------------------------
cpol() { printf 'certificatePolicies=%s' "$1"; }
sect pol-root "${root_lines[@]}" "$(cpol "$P1")"
sect pol-root-p2 "${root_lines[@]}" "$(cpol "$P2")"
sect pol-ca "${ca_lines[@]}" "$(cpol "$P1")"
sect pol-ca-require "${ca_lines[@]}" "$(cpol "$P1")" "policyConstraints=critical,requireExplicitPolicy:0"
sect pol-ca-map "${ca_lines[@]}" "$(cpol "$P1")" "policyMappings=critical,$P1:$P2"
sect pol-ca-inhibit-map "${ca_lines[@]}" "$(cpol "$P1")" "policyConstraints=critical,inhibitPolicyMapping:0"
sect pol-ca-any "${ca_lines[@]}" "$(cpol "$ANY")"
sect pol-ca-inhibit-any "${ca_lines[@]}" "$(cpol "$P1")" "inhibitAnyPolicy=critical,0"
sect pol-leaf "${leaf_head[@]}" "$(cpol "$P1")" "$skid" "$akid"
sect pol-leaf-p2 "${leaf_head[@]}" "$(cpol "$P2")" "$skid" "$akid"
cert pol-root "$E:16" - pol-root
cert pol-root-none "$E:16" - root "subj=$(dn pol-root)"
cert pol-root-p2 "$E:16" - pol-root-p2 "subj=$(dn pol-root)"
cert pol-int "$E:32" pol-root pol-ca
cert pol-leaf "$E:48" pol-int pol-leaf
cert pol-leaf-none "$E:48" pol-int leaf
cert pol-leaf-p2 "$E:48" pol-int pol-leaf-p2
mkcase policy/all-p1 pol-root pol-int pol-leaf
mkcase policy/leaf-none pol-root pol-int pol-leaf-none
mkcase policy/leaf-other pol-root pol-int pol-leaf-p2
cert pol-int-require "$E:32" pol-root pol-ca-require "subj=$(dn pol-int)"
cert pol-require-leaf "$E:48" pol-int-require pol-leaf
cert pol-require-leaf-none "$E:48" pol-int-require leaf
mkcase policy/require-explicit pol-root pol-int-require pol-require-leaf
mkcase policy/require-explicit-leaf-none pol-root pol-int-require pol-require-leaf-none
cert pol-int-map "$E:32" pol-root pol-ca-map "subj=$(dn pol-int)"
cert pol-map-leaf "$E:48" pol-int-map pol-leaf-p2
mkcase policy/mapping pol-root pol-int-map pol-map-leaf
cert pol-int-inhibit-map "$E:32" pol-root pol-ca-inhibit-map
cert pol-int-map2 "$E:40" pol-int-inhibit-map pol-ca-map
cert pol-map2-leaf "$E:48" pol-int-map2 pol-leaf-p2
mkcase policy/mapping-inhibited-by-cert pol-root "pol-int-inhibit-map pol-int-map2" pol-map2-leaf
cert pol-int-any "$E:32" pol-root pol-ca-any "subj=$(dn pol-int)"
cert pol-any-leaf "$E:48" pol-int-any pol-leaf
mkcase policy/any-policy-int pol-root pol-int-any pol-any-leaf
cert pol-int-inhibit-any "$E:32" pol-root pol-ca-inhibit-any
cert pol-int-any2 "$E:40" pol-int-inhibit-any pol-ca-any
cert pol-any2-leaf "$E:48" pol-int-any2 pol-leaf
mkcase policy/any-policy-inhibited-by-cert pol-root "pol-int-inhibit-any pol-int-any2" pol-any2-leaf
mkcase policy/root-none pol-root-none pol-int pol-leaf
mkcase policy/root-other pol-root-p2 pol-int pol-leaf
# Every policy case under the same option sets.
polruns=("" -policy_check "-policy $P1" "-policy $P2" -explicit_policy "-explicit_policy -policy $ANY"
  "-explicit_policy -policy $P1" "-explicit_policy -policy $P2" "-explicit_policy -policy $P1 -inhibit_map"
  "-explicit_policy -policy $P2 -inhibit_map" "-explicit_policy -policy $P1 -inhibit_any"
  "-explicit_policy -policy $ANY -inhibit_any")
for c in all-p1 leaf-none leaf-other require-explicit require-explicit-leaf-none mapping \
  mapping-inhibited-by-cert any-policy-int any-policy-inhibited-by-cert root-none root-other; do
  for a in "${polruns[@]}"; do
    # shellcheck disable=SC2086 # $a is a list of verify options
    v "policy/$c" $a
  done
done

# --- critical/ ----------------------------------------------------------------
unknown=1.3.6.1.4.1.99999.9
sect crit-root "${root_lines[@]}" "$unknown=critical,DER:0500"
sect crit-ca "${ca_lines[@]}" "$unknown=critical,DER:0500"
sect crit-leaf "${leaf_head[@]}" "subjectAltName=DNS:leaf.example" "$unknown=critical,DER:0500" "$skid" "$akid"
sect noncrit-leaf "${leaf_head[@]}" "subjectAltName=DNS:leaf.example" "$unknown=DER:0500" "$skid" "$akid"
chain3 crit "$E:16" "$E:32" "$E:48"
cert crit-leaf-critical "$E:48" crit-int crit-leaf
cert crit-leaf-noncritical "$E:48" crit-int noncrit-leaf
cert crit-int-critical "$E:32" crit-root crit-ca "subj=$(dn crit-int)"
cert crit-int-critical-leaf "$E:48" crit-int-critical leaf
cert crit-root-critical "$E:16" - crit-root "subj=$(dn crit-root)"
mkcase critical/leaf crit-root crit-int crit-leaf-critical
mkcase critical/leaf-noncritical crit-root crit-int crit-leaf-noncritical
mkcase critical/intermediate crit-root crit-int-critical crit-int-critical-leaf
mkcase critical/root crit-root-critical crit-int crit-leaf
for c in leaf leaf-noncritical intermediate root; do
  v "critical/$c"
  v "critical/$c" -ignore_critical
done

# --- path/ --------------------------------------------------------------------
cert path-other-root "$E:64" - root
# Cross-signing: path-int under root A and under root B (same name and key);
# root A also exists as an expired certificate (same name and key).
cert path-root-a "$E:16" - root
cert path-root-a-expired "$E:16" - root nb=$old na=$expired "subj=$(dn path-root-a)"
cert path-root-b "$E:24" - root
cert path-int-by-a "$E:32" path-root-a ca "subj=$(dn path-int)"
cert path-int-by-b "$E:32" path-root-b ca "subj=$(dn path-int)"
cert path-cross-leaf "$E:48" path-int-by-a leaf
mkcase path/cross-both-trusted "path-root-a path-root-b" "path-int-by-a path-int-by-b" path-cross-leaf
mkcase path/cross-one-expired "path-root-a-expired path-root-b" "path-int-by-a path-int-by-b" path-cross-leaf
mkcase path/cross-one-expired-reversed "path-root-b path-root-a-expired" "path-int-by-b path-int-by-a" path-cross-leaf
mkcase path/cross-only-expired-trusted path-root-a-expired "path-int-by-a path-int-by-b" path-cross-leaf
mkcase path/rollover-expired-and-valid "path-root-a-expired path-root-a" path-int-by-a path-cross-leaf
for c in cross-both-trusted cross-one-expired cross-one-expired-reversed cross-only-expired-trusted rollover-expired-and-valid; do
  v "path/$c"
done
# A loop: path-loop-a issued by path-loop-b and path-loop-b by path-loop-a.
# path-loop-b-seed only exists to sign path-loop-a.
cert path-loop-b-seed "$E:40" - ca "subj=$(dn path-loop-b)"
cert path-loop-a "$E:36" path-loop-b-seed ca
cert path-loop-b "$E:40" path-loop-a ca
cert path-loop-leaf "$E:48" path-loop-a leaf
mkcase path/loop path-other-root "path-loop-a path-loop-b" path-loop-leaf
v path/loop
cert path-depth-root "$E:16" - root
cert path-depth-1 "$E:32" path-depth-root ca
cert path-depth-2 "$E:33" path-depth-1 ca
cert path-depth-3 "$E:34" path-depth-2 ca
cert path-depth-leaf-3 "$E:48" path-depth-3 leaf
cert path-depth-leaf-2 "$E:48" path-depth-2 leaf
mkcase path/depth-3-intermediates path-depth-root "path-depth-1 path-depth-2 path-depth-3" path-depth-leaf-3
for d in 0 1 2 3 4; do v path/depth-3-intermediates -verify_depth "$d"; done
mkcase path/depth-2-intermediates path-depth-root "path-depth-1 path-depth-2" path-depth-leaf-2
for d in 1 2 3; do v path/depth-2-intermediates -verify_depth "$d"; done
# -CApath: capath/ holds path-capath-a under its subject hash name and
# path-capath-c under the wrong name 00000000.0. openssl rehash makes symbolic
# links; they are replaced by copies of the files they point to.
cert path-capath-a "$E:16" - root
cert path-capath-c "$E:24" - root
cert path-capath-leaf-a "$E:48" path-capath-a leaf
cert path-capath-leaf-c "$E:48" path-capath-c leaf
for c in a c; do
  d=$top/path/capath-root-$c
  mkdir -p "$d/capath"
  cp "$top/certs/path-capath-a.pem" "$top/certs/path-capath-c.pem" "$d/capath/"
  o rehash "$d/capath" > /dev/null
  for f in "$d"/capath/*.0; do
    t=$(readlink "$f")
    rm -- "$f"
    if [ "$t" = path-capath-c.pem ]; then f=$d/capath/00000000.0; fi
    cp "$d/capath/$t" "$f"
    log "$f" "openssl rehash $d/capath (a link to $t), replaced by a copy of x509-path/certs/$t$([ "$t" = path-capath-c.pem ] && echo ', renamed from its hash name')"
  done
  rm -- "$d/capath/path-capath-a.pem" "$d/capath/path-capath-c.pem"
  catcerts "$d/leaf.pem" "path-capath-leaf-$c"
  v "path/capath-root-$c"
done

# --- purpose/ -----------------------------------------------------------------
# NAME then the leaf's extension lines (| separates them).
purposes=(sslclient sslserver nssslserver smimesign smimeencrypt crlsign ocsphelper timestampsign codesign any)
pleaves=(
  "tls-server keyUsage=critical,digitalSignature|extendedKeyUsage=serverAuth"
  "tls-server-key-encipherment keyUsage=critical,keyEncipherment|extendedKeyUsage=serverAuth"
  "tls-client keyUsage=critical,digitalSignature|extendedKeyUsage=clientAuth"
  "tls-client-key-agreement keyUsage=critical,keyAgreement|extendedKeyUsage=clientAuth"
  "smime-sign keyUsage=critical,digitalSignature,nonRepudiation|extendedKeyUsage=emailProtection"
  "smime-encrypt keyUsage=critical,keyEncipherment|extendedKeyUsage=emailProtection"
  "crl-signer keyUsage=critical,cRLSign"
  "ocsp-signer keyUsage=critical,digitalSignature|extendedKeyUsage=OCSPSigning"
  "timestamp keyUsage=critical,digitalSignature|extendedKeyUsage=critical,timeStamping"
  "timestamp-eku-noncritical keyUsage=critical,digitalSignature|extendedKeyUsage=timeStamping"
  "timestamp-eku-extra keyUsage=critical,digitalSignature|extendedKeyUsage=critical,timeStamping,serverAuth"
  "timestamp-ku-extra keyUsage=critical,digitalSignature,keyEncipherment|extendedKeyUsage=critical,timeStamping"
  "codesign keyUsage=critical,digitalSignature|extendedKeyUsage=codeSigning"
  "codesign-ku-noncritical keyUsage=digitalSignature|extendedKeyUsage=codeSigning"
  "codesign-eku-serverauth keyUsage=critical,digitalSignature|extendedKeyUsage=codeSigning,serverAuth"
  "codesign-ku-certsign keyUsage=critical,digitalSignature,keyCertSign|extendedKeyUsage=codeSigning"
  "any-eku keyUsage=critical,digitalSignature|extendedKeyUsage=anyExtendedKeyUsage"
  "no-ku-no-eku -"
  "ns-cert-type-client keyUsage=critical,digitalSignature|nsCertType=client"
)
cert pur-root "$E:16" - root
cert pur-int "$E:32" pur-root ca
for row in "${pleaves[@]}"; do
  read -r c ext <<< "$row"
  lines=()
  if [ "$ext" != - ]; then IFS='|' read -r -a lines <<< "$ext"; fi
  sect "pur-$c" "basicConstraints=CA:FALSE" "${lines[@]}" "subjectAltName=DNS:leaf.example" "$skid" "$akid"
  cert "pur-$c" "$E:48" pur-int "pur-$c"
  mkcase "purpose/$c" pur-root pur-int "pur-$c"
done
sect pur-ca-target "basicConstraints=critical,CA:TRUE" "keyUsage=critical,keyCertSign,cRLSign,digitalSignature" "extendedKeyUsage=serverAuth" "$skid" "$akid"
cert pur-ca-target "$E:48" pur-int pur-ca-target
mkcase purpose/ca-target pur-root pur-int pur-ca-target
sect pur-ca-eku-email "${ca_lines[@]}" "extendedKeyUsage=emailProtection"
sect pur-ca-eku-server "${ca_lines[@]}" "extendedKeyUsage=serverAuth"
for c in email server; do
  cert "pur-int-eku-$c" "$E:32" pur-root "pur-ca-eku-$c" "subj=$(dn pur-int)"
  cert "pur-under-int-eku-$c" "$E:48" "pur-int-eku-$c" pur-tls-server
  mkcase "purpose/int-eku-$c" pur-root "pur-int-eku-$c" "pur-under-int-eku-$c"
done
for row in "${pleaves[@]}" "ca-target -" "int-eku-email -" "int-eku-server -"; do
  c=${row%% *}
  v "purpose/$c"
  for p in "${purposes[@]}"; do v "purpose/$c" -purpose "$p"; done
done

# --- host/ ----------------------------------------------------------------------
# NAME, subject CN (- for the case name), subjectAltName (- for none), then the
# verify options, | between runs.
hosts=(
  "exact-match - DNS:www.example.com -verify_hostname|www.example.com|-verify_hostname|WWW.EXAMPLE.COM|-verify_hostname|www.example.com.|-verify_hostname|example.com|-verify_hostname|a.www.example.com|-verify_hostname|ww.example.com"
  "cert-upper-case - DNS:WWW.EXAMPLE.COM -verify_hostname|www.example.com|-verify_hostname|WWW.EXAMPLE.COM"
  "cert-trailing-dot - DNS:www.example.com. -verify_hostname|www.example.com|-verify_hostname|www.example.com."
  "wildcard-leftmost - DNS:*.example.com -verify_hostname|a.example.com|-verify_hostname|A.EXAMPLE.COM|-verify_hostname|a.example.com.|-verify_hostname|a.b.example.com|-verify_hostname|example.com|-verify_hostname|.example.com|-verify_hostname|*.example.com"
  "wildcard-partial-prefix - DNS:f*.example.com -verify_hostname|foo.example.com|-verify_hostname|f.example.com|-verify_hostname|bar.example.com"
  "wildcard-partial-suffix - DNS:*o.example.com -verify_hostname|foo.example.com|-verify_hostname|o.example.com|-verify_hostname|bar.example.com"
  "wildcard-partial-infix - DNS:a*b.example.com -verify_hostname|ab.example.com|-verify_hostname|axb.example.com|-verify_hostname|ac.example.com"
  "wildcard-not-leftmost - DNS:a.*.example.com -verify_hostname|a.b.example.com"
  "wildcard-two-labels - DNS:*.*.example.com -verify_hostname|a.b.example.com|-verify_hostname|a.example.com"
  "wildcard-lone - DNS:* -verify_hostname|example|-verify_hostname|a.example.com"
  "wildcard-public-suffix - DNS:*.com -verify_hostname|example.com"
  "wildcard-over-a-label - DNS:*.xn--bcher-kva.example -verify_hostname|a.xn--bcher-kva.example|-verify_hostname|a.bücher.example"
  "wildcard-in-a-label - DNS:xn--*.example -verify_hostname|xn--bcher-kva.example"
  "a-label - DNS:xn--bcher-kva.example -verify_hostname|xn--bcher-kva.example|-verify_hostname|XN--BCHER-KVA.EXAMPLE|-verify_hostname|bücher.example"
  "ipv4 - IP:127.0.0.1 -verify_ip|127.0.0.1|-verify_ip|127.1|-verify_ip|::ffff:127.0.0.1|-verify_ip|127.0.0.2|-verify_hostname|127.0.0.1"
  "ipv6 - IP:::1 -verify_ip|::1|-verify_ip|0:0:0:0:0:0:0:1|-verify_ip|0::1|-verify_ip|::0.0.0.1|-verify_ip|127.0.0.1|-verify_ip|::ffff:127.0.0.1|-verify_hostname|::1"
  "ipv4-mapped-ipv6 - IP:::ffff:127.0.0.1 -verify_ip|::ffff:127.0.0.1|-verify_ip|127.0.0.1"
  "ip-in-dns-san - DNS:127.0.0.1 -verify_ip|127.0.0.1|-verify_hostname|127.0.0.1"
  "cn-fallback www.example.com - -verify_hostname|www.example.com|-verify_hostname|other.example.com"
  "cn-fallback-wildcard *.example.com - -verify_hostname|a.example.com"
  "cn-ignored-with-dns-san other.example.com DNS:www.example.com -verify_hostname|other.example.com|-verify_hostname|www.example.com"
  "cn-with-ip-san-only www.example.com IP:127.0.0.1 -verify_hostname|www.example.com|-verify_ip|127.0.0.1"
  "cn-ip 127.0.0.1 - -verify_ip|127.0.0.1|-verify_hostname|127.0.0.1"
  "email-san - email:user@example.com -verify_email|user@example.com|-verify_email|USER@example.com|-verify_email|user@EXAMPLE.COM|-verify_email|other@example.com|-verify_email|example.com"
  "email-subject-only mail:user@example.com - -verify_email|user@example.com"
  "email-subject-ignored-with-san mail:other@example.com email:user@example.com -verify_email|other@example.com|-verify_email|user@example.com"
  "uri-san-only - URI:https://www.example.com/ -verify_hostname|www.example.com"
  "multiple-dns-sans - DNS:a.example.com,DNS:b.example.com -verify_hostname|b.example.com|-verify_hostname|c.example.com"
)
cert host-root "$E:16" - root
cert host-int "$E:32" host-root ca
for row in "${hosts[@]}"; do
  read -r c cn san runs <<< "$row"
  case $cn in
    -) subj=$(dn "host-$c") ;;
    mail:*) subj="$(dn "host-$c")/emailAddress=${cn#mail:}" ;;
    *) subj=$(dn "$cn") ;;
  esac
  lines=()
  if [ "$san" != - ]; then lines=("subjectAltName=$san"); fi
  sect "host-$c" "${leaf_head[@]}" "${lines[@]}" "$skid" "$akid"
  cert "host-$c" "$E:48" host-int "host-$c" "subj=$subj"
  mkcase "host/$c" host-root host-int "host-$c"
  IFS='|' read -r -a r <<< "$runs"
  for ((j = 0; j < ${#r[@]}; j += 2)); do v "host/$c" "${r[j]}" "${r[j + 1]}"; done
done
v host/exact-match -verify_hostname nope.example.com -verify_hostname www.example.com
v host/exact-match -verify_hostname www.example.com -verify_hostname nope.example.com
v host/ipv4 -verify_hostname www.example.com -verify_ip 127.0.0.1

# --- level/ ---------------------------------------------------------------------
# NAME, then root key and the digest of its self-signature, intermediate key and
# the digest the root signs it with, leaf key and the digest the intermediate
# signs it with.
levels=(
  "ecdsa-sha1-leaf-sig P-384 SHA384 P-256 SHA384 P-256 SHA1"
  "ecdsa-sha224-leaf-sig P-384 SHA384 P-256 SHA384 P-256 SHA224"
  "ecdsa-sha1-int-sig P-384 SHA384 P-256 SHA1 P-256 SHA256"
  "ecdsa-sha1-root-self-sig P-384 SHA1 P-256 SHA384 P-256 SHA256"
  "p224-leaf P-384 SHA384 P-256 SHA384 P-224 SHA256"
  "p224-int P-384 SHA384 P-224 SHA384 P-256 SHA256"
  "p224-root P-224 SHA256 P-256 SHA256 P-256 SHA256"
  "p192-leaf P-384 SHA384 P-256 SHA384 P-192 SHA256"
  "p192-int P-384 SHA384 P-192 SHA384 P-256 SHA256"
  "secp112r1-leaf P-384 SHA384 P-256 SHA384 SECP112R1 SHA256"
)
for row in "${levels[@]}"; do
  read -r c rk rmd ik imd lk lmd <<< "$row"
  cert "lv-$c-root" "$rk:16" - root "md=$rmd"
  cert "lv-$c-int" "$ik:32" "lv-$c-root" ca "md=$imd"
  cert "lv-$c-leaf" "$lk:48" "lv-$c-int" leaf "md=$lmd"
  mkcase "level/$c" "lv-$c-root" "lv-$c-int" "lv-$c-leaf"
done
for fam in ml-dsa-44 ml-dsa-65 ml-dsa-87 slh-dsa-sha2-128f ed25519 ed448 ecdsa-p256 ecdsa-p384 ecdsa-p521 rsa; do
  c=$fam
  [ "$fam" = rsa ] && c=rsa-2048
  mkcase "level/$c" "chain-$fam-root" "chain-$fam-int" "chain-$fam-leaf"
  levels+=("$c")
done
for row in "${levels[@]}"; do
  c=${row%% *}
  for l in 0 1 2 3 4 5; do v "level/$c" -auth_level "$l"; done
done

# --- errors/ --------------------------------------------------------------------
chain3 err "$E:16" "$E:32" "$E:48"
# An ML-DSA-44 root, and an Ed25519 certificate with its name that signs a
# leaf, so the leaf names the ML-DSA root as issuer but carries an Ed25519
# signature.
cert err-mldsa-root ML-DSA-44:16 - root
cert err-mldsa-twin "$E:16" - root "subj=$(dn err-mldsa-root)"
cert err-mldsa-ed-leaf "$E:48" err-mldsa-twin leaf-noakid
mkcase errors/signature-algorithm-not-issuer-key err-mldsa-root "" err-mldsa-ed-leaf
v errors/signature-algorithm-not-issuer-key
# The intermediate's public key algorithm becomes 1.3.101.121, which no
# provider knows; then a P-256 intermediate whose point is moved off the curve
# (the low bit of y flipped). Each also as the only, partial-chain trusted
# certificate.
patch err-int-unknown-key err-int 302a300506032b65700321 302a300506032b65790321 err-root
mkcase errors/issuer-key-unknown-algorithm err-root err-int-unknown-key err-leaf
mkcase errors/issuer-key-unknown-algorithm-trusted err-int-unknown-key "" err-leaf
cert err-ec-int P-256:32 err-root ca
cert err-ec-leaf "$E:48" err-ec-int leaf
pt=$(o x509 -in "$top/certs/err-ec-int.pem" -outform DER | xxd -p | tr -d '\n')
pt=${pt#*03420004}
pt=${pt:0:128}
patch err-ec-int-off-curve err-ec-int "03420004$pt" "03420004${pt:0:126}$(printf '%02x' $((0x${pt:126:2} ^ 1)))" err-root
mkcase errors/issuer-key-off-curve err-root err-ec-int-off-curve err-ec-leaf
mkcase errors/issuer-key-off-curve-trusted err-ec-int-off-curve "" err-ec-leaf
for c in unknown-algorithm off-curve; do
  v "errors/issuer-key-$c"
  v "errors/issuer-key-$c-trusted" -partial_chain
done
# The outer signatureAlgorithm says Ed448; the TBS one and the signature stay
# Ed25519.
leafhex=$(o x509 -in "$top/certs/err-leaf.pem" -outform DER | xxd -p | tr -d '\n')
patch err-leaf-outer-alg err-leaf tail "300506032b6571034100${leafhex: -128}"
mkcase errors/outer-signature-algorithm-differs err-root err-int err-leaf-outer-alg
v errors/outer-signature-algorithm-differs
v errors/outer-signature-algorithm-differs -x509_strict
# A flipped last signature byte.
last=${leafhex: -2}
patch err-leaf-bad-sig err-leaf tail "$(printf '%02x' $((0x$last ^ 1)))"
mkcase errors/bad-signature err-root err-int err-leaf-bad-sig
v errors/bad-signature
# Duplicate extensions: an issuerAltName (DNS:b.example) and an unknown
# extension 1.3.6.1.4.1.99999.8 written raw, then their OIDs turned into
# subjectAltName and 1.3.6.1.4.1.99999.9, which the certificate already has.
sect err-dup "${leaf_head[@]}" "subjectAltName=DNS:a.example" "2.5.29.18=DER:300B8209622E6578616D706C65" "$skid" "$akid"
sect err-dup-unknown "${leaf_head[@]}" "subjectAltName=DNS:a.example" "1.3.6.1.4.1.99999.8=DER:0500" "1.3.6.1.4.1.99999.9=DER:0500" "$skid" "$akid"
cert err-dup-base "$E:48" err-int err-dup
cert err-dup-unknown-base "$E:48" err-int err-dup-unknown
patch err-leaf-dup-san err-dup-base 0603551d12 0603551d11 err-int
patch err-leaf-dup-unknown err-dup-unknown-base 06092b06010401868d1f08 06092b06010401868d1f09 err-int
mkcase errors/duplicate-subject-alt-name err-root err-int err-leaf-dup-san
mkcase errors/duplicate-unknown-extension err-root err-int err-leaf-dup-unknown
for c in duplicate-subject-alt-name duplicate-unknown-extension; do
  v "errors/$c"
  v "errors/$c" -x509_strict
done
# A root whose self-signature is broken.
roothex=$(o x509 -in "$top/certs/err-root.pem" -outform DER | xxd -p | tr -d '\n')
last=${roothex: -2}
patch err-root-bad-self-sig err-root tail "$(printf '%02x' $((0x$last ^ 1)))"
mkcase errors/root-bad-self-signature err-root-bad-self-sig err-int err-leaf
v errors/root-bad-self-signature
v errors/root-bad-self-signature -check_ss_sig
mkcase errors/no-crl err-root err-int err-leaf
v errors/no-crl -crl_check
v errors/no-crl -crl_check_all
# -x509_strict probes: an intermediate without subjectKeyIdentifier (and so a
# leaf without a key identifier to name), and a leaf without
# authorityKeyIdentifier.
sect err-ca-no-skid "basicConstraints=critical,CA:TRUE" "keyUsage=critical,keyCertSign,cRLSign" "$noskid" "$akid"
cert err-int-no-skid "$E:32" err-root err-ca-no-skid "subj=$(dn err-int)"
cert err-no-skid-leaf "$E:48" err-int-no-skid leaf-noakid
cert err-leaf-no-akid "$E:48" err-int leaf-noakid
mkcase errors/strict-ca-no-skid err-root err-int-no-skid err-no-skid-leaf
mkcase errors/strict-leaf-no-akid err-root err-int err-leaf-no-akid
for c in strict-ca-no-skid strict-leaf-no-akid; do
  v "errors/$c"
  v "errors/$c" -x509_strict
done

# RSASSA-PSS chains, in chain/ but made last so the serial numbers of every
# certificate above stay as they were: PSS signatures by rsaEncryption keys,
# and RSASSA-PSS keys whose parameters bind their signatures.
for row in "rsa-pss-padding RSA+PSS RSA+PSS RSA+PSS" "rsa-pss-key RSA-PSS RSA-PSS RSA-PSS"; do
  read -r fam r i l <<< "$row"
  chain3 "chain-$fam" "$r:16" "$i:32" "$l:48"
  mkcase "chain/$fam" "chain-$fam-root" "chain-$fam-int" "chain-$fam-leaf"
  v "chain/$fam"; want_ok
  v "chain/$fam" -purpose sslserver; want_ok
done

# --- pqku/ ----------------------------------------------------------------------
# Key usage on post-quantum keys: RFC 9881 section 5 and RFC 9909 section 6
# keep ML-DSA and SLH-DSA keys to signing bits, RFC 9935 section 5 keeps an
# ML-KEM key to keyEncipherment alone.
pqku_tail=("$skid" "$akid")
sect pqku-encipher "basicConstraints=CA:FALSE" "keyUsage=critical,keyEncipherment" "${pqku_tail[@]}"
sect pqku-sign-agree "basicConstraints=CA:FALSE" "keyUsage=critical,digitalSignature,keyAgreement" "${pqku_tail[@]}"
sect pqku-sign "basicConstraints=CA:FALSE" "keyUsage=critical,digitalSignature" "${pqku_tail[@]}"
sect pqku-encipher-sign "basicConstraints=CA:FALSE" "keyUsage=critical,keyEncipherment,digitalSignature" "${pqku_tail[@]}"
sect pqku-ca-encipher "basicConstraints=critical,CA:TRUE" "keyUsage=critical,keyCertSign,keyEncipherment" "${pqku_tail[@]}"
cert pqku-root ML-DSA-65:16 - root
rows=(
  "mldsa-sign ML-DSA-44:48 pqku-sign"
  "mldsa-encipher ML-DSA-44:48 pqku-encipher"
  "mldsa-sign-agree ML-DSA-44:48 pqku-sign-agree"
  "slhdsa-encipher SLH-DSA-SHA2-128f:48 pqku-encipher"
  "mlkem-encipher ML-KEM-768:112 pqku-encipher"
  "mlkem-sign ML-KEM-768:112 pqku-sign"
  "mlkem-encipher-sign ML-KEM-768:112 pqku-encipher-sign"
)
for row in "${rows[@]}"; do
  read -r c spec section <<< "$row"
  cert "pqku-$c" "$spec" pqku-root "$section"
  mkcase "pqku/$c" pqku-root "" "pqku-$c"
  v "pqku/$c"
done
cert pqku-int-encipher ML-DSA-65:32 pqku-root pqku-ca-encipher
cert pqku-int-encipher-leaf "$E:48" pqku-int-encipher leaf
mkcase pqku/ca-encipher pqku-root pqku-int-encipher pqku-int-encipher-leaf
v pqku/ca-encipher

if [ "$failed" -ne 0 ]; then exit 1; fi

log "$top/verdicts.tsv" "openssl verify ARGS in each case folder, one line per run: the case folder, ARGS (the target last), the verdict (OK, the first 'error N at D depth lookup: TEXT' line, or FAIL and the first stderr line with OpenSSL's thread id replaced by <tid>), and every such error line joined by ' | '"

# Swap the new files in for the last run's, then the manifest lines.
if [ -d "$out/x509-path" ]; then rm -r -- "$out/x509-path"; fi
mv "$top" "$out/$top"
{ grep -v "^$top/" "$out/MANIFEST.tsv" || true; cat manifest.tsv; } > merged.tsv
mv merged.tsv "$out/MANIFEST.tsv"
echo "wrote $(wc -l < manifest.tsv) x509-path files and $(wc -l < "$out/$top/verdicts.tsv") verdicts to $out/$top"
