#!/usr/bin/env bash
# Usage: scripts/ocsp-fixtures.sh ORACLE OUTDIR
#
# Adds OCSP fixtures to an oracle fixture folder that
# scripts/oracle-fixtures.sh made (crates/oxi-ssl-conformance/vectors/oracle/
# <version>): OUTDIR/ocsp/ and its lines in OUTDIR/MANIFEST.tsv.
#
#   inputs/          ocsp.cnf, the extension sections; index.txt, the
#                    `openssl ca` index every `-index` response reads:
#                    serial 0x10 valid, 0x11 revoked for keyCompromise,
#                    0x20 to 0x2d revoked for each reason the index knows,
#                    with an invalidity date and without a reason, 0x50
#                    expired (left out of responses), 0x12 absent (unknown);
#                    index-edges.txt, revocations 0x70 to 0x76 the oracles
#                    read in ways no other index line shows: dates with a
#                    zone offset, hold instructions, and a keyTime or
#                    holdInstruction without its value
#   certs/           ca.pem (an Ed25519 root), ca2.pem (another root),
#                    int.pem (an Ed25519 intermediate under ca.pem),
#                    leaf16/17/18.pem (serials 0x10 to 0x12, issued by
#                    ca.pem), leaf-int.pem (issued by int.pem), one
#                    delegated responder per key family issued by ca.pem
#                    with OCSPSigning (resp-FAMILY.pem), noeku.pem (no
#                    extended key usage), anyeku.pem (anyExtendedKeyUsage
#                    only), nocheck.pem (OCSPSigning and
#                    id-pkix-ocsp-nocheck), other.pem (OCSPSigning, issued
#                    by ca2.pem), int-resp.pem (OCSPSigning, issued by
#                    int.pem), twin.pem (ca.pem's key under another
#                    name, issued by ca.pem), int-twin.pem (int.pem's name
#                    under another key, issued by ca.pem) and
#                    int-twin-deleg.pem (OCSPSigning, issued by
#                    int-twin.pem), ca2-trusted.pem and ca2-any.pem (ca2.pem as
#                    a TRUSTED CERTIFICATE trusted for OCSPSigning, and for
#                    anyExtendedKeyUsage), ca2-rejected.pem (trusted for
#                    OCSPSigning and rejected for it), int-nocheck.pem (OCSPSigning and
#                    nocheck, issued by int.pem), ca-crl.pem and
#                    int-crl.pem (empty CRLs), ca-crl-revoked.pem
#                    (revoking resp-ED25519.pem and nocheck.pem), and the
#                    -CAfile bundles of a root and its CRLs
#   keys/            the private keys of ca.pem, int.pem and every
#                    responder, test keys only
#   requests/        `ocsp -reqout` requests: one certificate with and
#                    without a nonce, three certificates, `-serial`, SHA-256,
#                    SHA-512, MD5, RIPEMD-160 and BLAKE2 CertIDs, two
#                    issuers, signed with and without certificates and with
#                    `-sign_other`; and requests the Python below writes: a
#                    CertID under a hash no oracle knows, alone and after a
#                    SHA-1 one, an empty request list, and an empty nonce;
#                    each with its `-req_text` output (.txt)
#   responses/       `ocsp -index` responses: signed by ca.pem by name and
#                    by key hash, by each responder above, with `-rother`,
#                    `-resp_no_certs`, `-rcid sha256`, `-ndays`, for the
#                    two-issuer request and for the expired serial alone
#                    (no SingleResponse); family/FAMILY.der signed by each
#                    family's responder (ECDSA with -rsigopt nonce-type:1,
#                    ML-DSA and SLH-DSA with -rsigopt deterministic:1);
#                    status/NN.der, responses with only a status; each with
#                    its `-resp_text` output (.txt)
#   crafted/         responses the Python below edits from
#                    responses/ca.der and signs again with `pkeyutl -rawin`
#                    and ca.pem's key: fixed thisUpdate and nextUpdate
#                    times, a changed serial, a changed signature, BER
#                    encodings, extensions written out of DER, two answers
#                    for one certificate in either order, the responder's
#                    name in another case and string type, and successful
#                    responses whose basic response does not read or is of
#                    another type; each with its `-resp_text` output (.txt)
#   verdicts.tsv     one line per `openssl ocsp -respin` run, tab-separated:
#                    the response, the arguments (paths relative to ocsp/),
#                    the exit status, and what the oracle printed on
#                    standard output and on standard error, each with its
#                    lines joined by " | ", each error line reduced to its
#                    function, reason, and data, and the status times left
#                    out
#
# Keys come from fixed seeds or fixed private key bytes, except RSA's (new
# each run). Responses carry the time of the run as producedAt and
# thisUpdate, except the crafted ones, whose times are fixed; no verdict
# depends on the time of the run until -ndays 3650 runs out in 2036. A
# rerun removes ocsp/ and the ocsp/ manifest lines of the last run first.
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

work=$(mktemp -d "$out/.ocsp-fixtures.XXXXXX")
cleanup() { if [ -d "$work" ]; then rm -r -- "$work"; fi; }
trap cleanup EXIT
cd "$work"
tmp=.tmp
top=ocsp
mkdir -p "$tmp" "$top"/{inputs,certs,keys,requests,responses/family,responses/status,crafted}
: > manifest.tsv
: > "$top/verdicts.tsv"

log() { printf '%s\t%s\n' "$1" "$2" >> "$work/manifest.tsv"; }
o() { "$oracle" "$@" </dev/null; }
version=$(o version | awk '{print $2}')

hexseq() {
  local i s=""
  for ((i = 0; i < $2; i++)); do s+=$(printf '%02x' $((($1 + i) & 255))); done
  printf '%s' "$s"
}

nb=20260101000000Z
na=20360101000000Z

# --- Inputs -------------------------------------------------------------------
cnf=$top/inputs/ocsp.cnf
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
keyUsage=critical,digitalSignature
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
[ocsp]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=OCSPSigning
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
[anyeku]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=anyExtendedKeyUsage
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
[nocheck]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=OCSPSigning
noCheck=ignored
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
[ca_conf]
dir=.tmp/ca
database=.tmp/ca/index.txt
crlnumber=.tmp/ca/crlnumber
default_md=default
default_crl_days=3650
EOF
log "$cnf" "extension sections and the openssl ca section for certs/ca-crl.pem, written by the script"

index=$top/inputs/index.txt
{
  printf 'V\t360101000000Z\t\t10\tunknown\t/CN=leaf16\n'
  printf 'R\t360101000000Z\t260301000000Z,keyCompromise\t11\tunknown\t/CN=leaf17\n'
  i=32
  for r in unspecified keyCompromise CACompromise affiliationChanged superseded cessationOfOperation \
    certificateHold removeFromCRL privilegeWithdrawn AACompromise certificateHold,holdInstructionReject \
    keyCompromise,20260201000000Z CAkeyTime,20260201000000Z ""; do
    printf 'R\t360101000000Z\t260301000000Z%s\t%X\tunknown\t/CN=r%d\n' "${r:+,$r}" "$i" "$i"
    i=$((i + 1))
  done
  printf 'E\t250101000000Z\t\t50\tunknown\t/CN=expired\n'
} > "$index"
log "$index" "an openssl ca index, written by the script (see the header of scripts/ocsp-fixtures.sh)"

edges=$top/inputs/index-edges.txt
{
  i=112
  for r in 260301000000+0100,keyCompromise 2603010000-0130 260301000000Z,holdInstruction,1.2.3.4 \
    260301000000Z,holdInstruction,holdInstructionReject 260301000000Z,keyTime 260301000000Z,holdInstruction \
    491231230000-0200,superseded; do
    printf 'R\t360101000000Z\t%s\t%X\tunknown\t/CN=e%d\n' "$r" "$i" "$i"
    i=$((i + 1))
  done
} > "$edges"
log "$edges" "an openssl ca index of revocations at its edges, written by the script (see the header of scripts/ocsp-fixtures.sh)"

# --- Keys and certificates ----------------------------------------------------
# key ALG START: k=<PKCS#8 PEM> from fixed bytes, or a new RSA key.
key() {
  local alg=$1 start=$2 n oid curve
  k=$tmp/$alg-$start.pem
  if [ -f "$k" ]; then return; fi
  case $alg in
    ML-DSA-*) n=64 ;;
    SLH-DSA-*128*) n=48 ;;
    SLH-DSA-*192*) n=72 ;;
    SLH-DSA-*256*) n=96 ;;
    ED25519) n=32; oid=ED25519 ;;
    ED448) n=57; oid=ED448 ;;
    P-256) n=32; curve=prime256v1 ;;
    P-384) n=48; curve=secp384r1 ;;
    P-521) n=66; curve=secp521r1 ;;
    RSA | RSA-PSS)
      o genpkey -quiet -algorithm "$alg" -pkeyopt rsa_keygen_bits:2048 -out "$k"
      echo "genpkey -algorithm $alg -pkeyopt rsa_keygen_bits:2048 (a new key each run)" > "${k%.pem}.txt"
      return ;;
    *) echo "no key recipe for $alg" >&2; exit 1 ;;
  esac
  local spec=${k%.pem}.cnf
  case $alg in
    ML-DSA-*)
      o genpkey -algorithm "$alg" -pkeyopt "hexseed:$(hexseq "$start" 32)" -out "$k"
      echo "genpkey -algorithm $alg -pkeyopt hexseed:<32 bytes counting up from $start>" > "${k%.pem}.txt"
      return ;;
    SLH-*)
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
# cert NAME ALG START ISSUER SECTION SERIAL [SUBJECT]: certs/NAME.pem,
# named /CN=NAME unless SUBJECT says, ISSUER - for self-signed, its key
# copied to keys/NAME.pem. Every issuer here is Ed25519, which signs
# deterministically.
cert() {
  local name=$1 alg=$2 start=$3 issuer=$4 section=$5 serial=$6 subject=${7:-/CN=$1}
  key "$alg" "$start"
  local f=$top/certs/$name.pem
  local common=(-set_serial "$serial" -set_subject "$subject" -not_before "$nb" -not_after "$na"
    -extfile "$cnf" -extensions "$section" -out "$f")
  if [ "$issuer" = - ]; then
    o x509 -new -key "$k" "${common[@]}"
  else
    o x509 -new -force_pubkey "$k" -CA "$top/certs/$issuer.pem" -CAkey "${keyof[$issuer]}" "${common[@]}"
  fi
  keyof[$name]=$k
  cp "$k" "$top/keys/$name.pem"
  log "$f" "openssl x509 -new -set_subject $subject -set_serial $serial -not_before $nb -not_after $na -extensions $section$( [ "$issuer" = - ] && echo " (self-signed)" || echo " -CA certs/$issuer.pem")"
  log "$top/keys/$name.pem" "the private key of certs/$name.pem: $(cat "${k%.pem}.txt")"
}

cert ca ED25519 1 - root 1
cert ca2 ED25519 2 - root 2
cert int ED25519 3 ca ca 3
cert leaf16 ED25519 4 ca leaf 0x10
cert leaf17 ED25519 4 ca leaf 0x11
cert leaf18 ED25519 4 ca leaf 0x12
cert leaf-int ED25519 4 int leaf 0x10
cert noeku ED25519 5 ca leaf 0x60
cert anyeku ED25519 5 ca anyeku 0x61
cert nocheck ED25519 5 ca nocheck 0x62
cert other ED25519 5 ca2 ocsp 0x63
cert int-resp ED25519 5 int ocsp 0x64
cert int-nocheck ED25519 5 int nocheck 0x65
cert twin ED25519 1 ca leaf 0x66
cert int-twin ED25519 6 ca ca 0x67 /CN=int
cert int-twin-deleg ED25519 5 int-twin ocsp 0x68

families=(RSA RSA-PSS P-256 P-384 P-521 ED25519 ED448 ML-DSA-44 ML-DSA-65 ML-DSA-87
  SLH-DSA-SHA2-128s SLH-DSA-SHA2-128f SLH-DSA-SHA2-192s SLH-DSA-SHA2-192f SLH-DSA-SHA2-256s SLH-DSA-SHA2-256f
  SLH-DSA-SHAKE-128s SLH-DSA-SHAKE-128f SLH-DSA-SHAKE-192s SLH-DSA-SHAKE-192f SLH-DSA-SHAKE-256s SLH-DSA-SHAKE-256f)
serial=256
for f in "${families[@]}"; do
  cert "resp-$f" "$f" $((serial % 200 + 16)) ca ocsp "$serial"
  serial=$((serial + 1))
done

o x509 -in "$top/certs/ca2.pem" -addtrust OCSPSigning -out "$top/certs/ca2-trusted.pem"
log "$top/certs/ca2-trusted.pem" "openssl x509 -in certs/ca2.pem -addtrust OCSPSigning"
o x509 -in "$top/certs/ca2.pem" -addtrust anyExtendedKeyUsage -out "$top/certs/ca2-any.pem"
log "$top/certs/ca2-any.pem" "openssl x509 -in certs/ca2.pem -addtrust anyExtendedKeyUsage"
o x509 -in "$top/certs/ca2.pem" -addtrust OCSPSigning -addreject OCSPSigning -out "$top/certs/ca2-rejected.pem"
log "$top/certs/ca2-rejected.pem" "openssl x509 -in certs/ca2.pem -addtrust OCSPSigning -addreject OCSPSigning"

cat "$top/certs/int-resp.pem" "$top/certs/int.pem" > "$top/certs/int-chain.pem"
log "$top/certs/int-chain.pem" "certs/int-resp.pem then certs/int.pem"

# crl NAME ISSUER INDEX-LINES: certs/NAME.pem, ISSUER's CRL listing the
# index lines given (none for an empty CRL).
crl() {
  local name=$1 issuer=$2 lines=$3
  rm -rf "$tmp/ca"
  mkdir -p "$tmp/ca"
  printf '%b' "$lines" > "$tmp/ca/index.txt"
  echo 01 > "$tmp/ca/crlnumber"
  printf '[ca]\ndefault_ca=ca_conf\n' > "$tmp/ca.cnf"
  cat "$cnf" >> "$tmp/ca.cnf"
  o ca -config "$tmp/ca.cnf" -gencrl -keyfile "${keyof[$issuer]}" -cert "$top/certs/$issuer.pem" -crl_lastupdate "$nb" \
    -crl_nextupdate "$na" -out "$top/certs/$name.pem" 2>/dev/null
  log "$top/certs/$name.pem" "openssl ca -gencrl -cert certs/$issuer.pem -crl_lastupdate $nb -crl_nextupdate $na$( [ -z "$lines" ] && echo " (no revoked certificates)" || echo " revoking $4")"
}
crl ca-crl ca ""
crl int-crl int ""
crl ca-crl-revoked ca 'R\t360101000000Z\t260301000000Z,keyCompromise\t0105\tunknown\t/CN=resp-ED25519\nR\t360101000000Z\t260301000000Z,keyCompromise\t62\tunknown\t/CN=nocheck\n' "certs/resp-ED25519.pem and certs/nocheck.pem"
bundle() {
  local name=$1; shift
  local parts=()
  for part in "$@"; do parts+=("$top/certs/$part.pem"); done
  cat "${parts[@]}" > "$top/certs/$name.pem"
  log "$top/certs/$name.pem" "$(printf 'certs/%s.pem ' "$@")joined, for -CAfile"
}
bundle ca-bundle ca ca-crl
bundle ca-int-bundle ca ca-crl int-crl
bundle ca-revoked-bundle ca ca-crl-revoked

# --- Requests -----------------------------------------------------------------
# request NAME ARGS...: requests/NAME.der and its -req_text output.
request() {
  local name=$1; shift
  local f=$top/requests/$name.der
  o ocsp -reqout "$f" "$@" > /dev/null
  o ocsp -reqin "$f" -req_text > "${f%.der}.txt"
  log "$f" "openssl ocsp -reqout ${*//$top\//}"
  log "${f%.der}.txt" "openssl ocsp -reqin requests/$name.der -req_text"
}
c=$top/certs
request plain -issuer "$c/ca.pem" -cert "$c/leaf16.pem"
request no-nonce -issuer "$c/ca.pem" -cert "$c/leaf16.pem" -no_nonce
request three -issuer "$c/ca.pem" -cert "$c/leaf16.pem" -cert "$c/leaf17.pem" -cert "$c/leaf18.pem"
request serial -issuer "$c/ca.pem" -serial 16 -serial 0x20 -serial 80 -no_nonce
serials=()
for s in 16 17 18 $(seq 32 45) 80; do serials+=(-serial "$s"); done
request all -issuer "$c/ca.pem" "${serials[@]}" -no_nonce
request sha256 -sha256 -issuer "$c/ca.pem" -cert "$c/leaf16.pem" -cert "$c/leaf17.pem"
request sha512 -sha512 -issuer "$c/ca.pem" -cert "$c/leaf16.pem"
for d in md5 ripemd160 blake2b512 blake2s256; do
  request "$d" "-$d" -issuer "$c/ca.pem" -cert "$c/leaf16.pem" -no_nonce
done
request mixed -issuer "$c/ca.pem" -cert "$c/leaf16.pem" -issuer "$c/int.pem" -cert "$c/leaf-int.pem" -no_nonce
request int -issuer "$c/int.pem" -cert "$c/leaf-int.pem" -no_nonce
request expired -issuer "$c/ca.pem" -serial 80 -no_nonce
request signed -issuer "$c/ca.pem" -cert "$c/leaf16.pem" -signer "$c/leaf17.pem" -signkey "$top/keys/leaf17.pem"
request signed-nocerts -issuer "$c/ca.pem" -cert "$c/leaf16.pem" -signer "$c/leaf17.pem" -signkey "$top/keys/leaf17.pem" -no_certs -no_nonce
request signed-other -issuer "$c/ca.pem" -cert "$c/leaf16.pem" -signer "$c/leaf17.pem" -signkey "$top/keys/leaf17.pem" -sign_other "$c/ca.pem"
request signed-p256 -issuer "$c/ca.pem" -cert "$c/leaf16.pem" -signer "$c/resp-P-256.pem" -signkey "$top/keys/resp-P-256.pem" -no_nonce

# Requests no oracle writes: a CertID under the hash 1.2.3.4, alone and
# after a SHA-1 one, an empty request list, and a nonce with an empty value.
python3 -I - "$top/requests/no-nonce.der" "$top/requests" <<'PY' >> manifest.tsv
import sys
src, outdir = sys.argv[1:]

def length(n):
    if n < 0x80:
        return bytes([n])
    s = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(s)]) + s

def tlv(tag, body):
    return bytes([tag]) + length(len(body)) + body

def body(el):
    i = 1
    first = el[i]; i += 1
    n = first
    if first & 0x80:
        n = int.from_bytes(el[i:i + (first & 0x7f)], 'big'); i += first & 0x7f
    return el[i:i + n]

def kids(b):
    out, i = [], 0
    while i < len(b):
        first = b[i + 1]; j = i + 2; n = first
        if first & 0x80:
            n = int.from_bytes(b[j:j + (first & 0x7f)], 'big'); j += first & 0x7f
        out.append(b[i:j + n]); i = j + n
    return out

base = open(src, 'rb').read()
single = kids(body(kids(body(kids(body(base))[0]))[0]))[0]
cid = kids(body(single))[0]
parts = kids(body(cid))
unknown = tlv(0x30, tlv(0x30, tlv(0x30, b'\x06\x03\x2a\x03\x04\x05\x00') + b''.join(parts[1:])))
nonce = tlv(0xa2, tlv(0x30, tlv(0x30, b'\x06\x09\x2b\x06\x01\x05\x05\x07\x30\x01\x02' + tlv(0x04, b''))))
def write(name, requests, note, extensions=b''):
    with open(f'{outdir}/{name}.der', 'wb') as f:
        f.write(tlv(0x30, tlv(0x30, tlv(0x30, b''.join(requests)) + extensions)))
    print(f'{outdir}/{name}.der\trequests/no-nonce.der (leaf16) with {note}, written by the script')
write('unknown-hash', [unknown], 'its CertID labeled with the hash 1.2.3.4')
write('sha1-unknown-hash', [single, unknown], 'a second CertID labeled with the hash 1.2.3.4')
write('empty', [], 'an empty request list')
write('empty-nonce', [single], 'a nonce extension whose value is empty', extensions=nonce)
PY
for r in unknown-hash sha1-unknown-hash empty empty-nonce; do
  o ocsp -reqin "$top/requests/$r.der" -req_text > "$top/requests/$r.txt"
  log "$top/requests/$r.txt" "openssl ocsp -reqin requests/$r.der -req_text"
done

# --- Responses ----------------------------------------------------------------
# respond NAME REQUEST SIGNER ARGS...: responses/NAME.der from -index and
# its -resp_text output.
respond() {
  local name=$1 req=$2 signer=$3; shift 3
  local f=$top/responses/$name.der
  # The index's privilegeWithdrawn and AACompromise lines make -index
  # complain "invalid reason code" and answer without a reason.
  o ocsp -index "$index" -CA "$c/ca.pem" -rsigner "$c/$signer.pem" -rkey "$top/keys/$signer.pem" \
    -reqin "$top/requests/$req.der" -respout "$f" "$@" > /dev/null 2> "$tmp/respond.err"
  o ocsp -respin "$f" -resp_text -noverify > "${f%.der}.txt"
  log "$f" "openssl ocsp -index inputs/index.txt -CA certs/ca.pem -rsigner certs/$signer.pem -rkey keys/$signer.pem -reqin requests/$req.der ${*//$top\//}"
  log "${f%.der}.txt" "openssl ocsp -respin responses/$name.der -resp_text -noverify"
}
respond ca three ca
respond ca-key three ca -resp_key_id
respond ca-nonce plain ca
respond ca-no-nonce no-nonce ca
respond all all ca
respond deleg three resp-ED25519
respond deleg-key three resp-ED25519 -resp_key_id
respond deleg-nocerts three resp-ED25519 -resp_no_certs
respond deleg-rother three resp-ED25519 -rother "$c/int.pem"
respond noeku three noeku
respond anyeku three anyeku
respond nocheck three nocheck
respond twin three twin
respond other three other
respond rcid256 three ca -rcid sha256
respond sha256 sha256 ca
respond sha512 sha512 ca
respond ndays three ca -ndays 3650
respond mixed mixed ca
respond expired expired ca
respond signed signed ca
o ocsp -index "$index" -CA "$c/int.pem" -rsigner "$c/int-resp.pem" -rkey "$top/keys/int-resp.pem" \
  -reqin "$top/requests/int.der" -respout "$top/responses/int-resp.der" -rother "$c/int.pem" > /dev/null
o ocsp -respin "$top/responses/int-resp.der" -resp_text -noverify > "$top/responses/int-resp.txt"
log "$top/responses/int-resp.der" "openssl ocsp -index inputs/index.txt -CA certs/int.pem -rsigner certs/int-resp.pem -rkey keys/int-resp.pem -reqin requests/int.der -rother certs/int.pem"
log "$top/responses/int-resp.txt" "openssl ocsp -respin responses/int-resp.der -resp_text -noverify"
o ocsp -index "$index" -CA "$c/int.pem" -rsigner "$c/int-nocheck.pem" -rkey "$top/keys/int-nocheck.pem" \
  -reqin "$top/requests/int.der" -respout "$top/responses/int-nocheck.der" -rother "$c/int.pem" > /dev/null
o ocsp -respin "$top/responses/int-nocheck.der" -resp_text -noverify > "$top/responses/int-nocheck.txt"
log "$top/responses/int-nocheck.der" "openssl ocsp -index inputs/index.txt -CA certs/int.pem -rsigner certs/int-nocheck.pem -rkey keys/int-nocheck.pem -reqin requests/int.der -rother certs/int.pem"
log "$top/responses/int-nocheck.txt" "openssl ocsp -respin responses/int-nocheck.der -resp_text -noverify"
for twin in int-twin int-twin-deleg; do
  other=()
  if [ "$twin" = int-twin-deleg ]; then other=(-rother "$c/int-twin.pem"); fi
  o ocsp -index "$index" -CA "$c/int.pem" -rsigner "$c/$twin.pem" -rkey "$top/keys/$twin.pem" \
    -reqin "$top/requests/int.der" -respout "$top/responses/$twin.der" "${other[@]}" > /dev/null
  o ocsp -respin "$top/responses/$twin.der" -resp_text -noverify > "$top/responses/$twin.txt"
  log "$top/responses/$twin.der" "openssl ocsp -index inputs/index.txt -CA certs/int.pem -rsigner certs/$twin.pem -rkey keys/$twin.pem -reqin requests/int.der ${other[*]//$top\//}"
  log "$top/responses/$twin.txt" "openssl ocsp -respin responses/$twin.der -resp_text -noverify"
done
o ocsp -index "$index" -CA "$c/int.pem" -rsigner "$c/int-resp.pem" -rkey "$top/keys/int-resp.pem" \
  -reqin "$top/requests/int.der" -respout "$top/responses/int-resp-nocerts.der" -resp_no_certs > /dev/null
o ocsp -respin "$top/responses/int-resp-nocerts.der" -resp_text -noverify > "$top/responses/int-resp-nocerts.txt"
log "$top/responses/int-resp-nocerts.der" "openssl ocsp -index inputs/index.txt -CA certs/int.pem -rsigner certs/int-resp.pem -rkey keys/int-resp.pem -reqin requests/int.der -resp_no_certs"
log "$top/responses/int-resp-nocerts.txt" "openssl ocsp -respin responses/int-resp-nocerts.der -resp_text -noverify"
for f in "${families[@]}"; do
  opt=()
  case $f in
    P-*) opt=(-rsigopt nonce-type:1) ;;
    ML-DSA-* | SLH-DSA-*) opt=(-rsigopt deterministic:1) ;;
  esac
  respond "family/$f" no-nonce "resp-$f" "${opt[@]}"
done
for s in 01 02 03 04 05 06 07; do
  f=$top/responses/status/$s.der
  printf '\x30\x03\x0a\x01\x'"$s" > "$f"
  log "$f" "an OCSPResponse with responseStatus $s and no responseBytes, written by the script"
done
printf '\x30\x03\x0a\x01\x00' > "$top/responses/status/00.der"
log "$top/responses/status/00.der" "a successful OCSPResponse without responseBytes, written by the script"

# --- Crafted ------------------------------------------------------------------
python3 -I - "$oracle" "$top/responses/ca.der" "$top/keys/ca.pem" "$top/crafted" "$tmp" <<'PY' >> manifest.tsv
import subprocess, sys
oracle, src, key, outdir, tmp = sys.argv[1:]

def header(b, i):
    tag = b[i]; i += 1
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

def body(el):
    n, j = header(el, 0)
    return el[j:j + n]

def kids(b):
    out, i = [], 0
    while i < len(b):
        n, j = header(b, i)
        out.append(b[i:j + n])
        i = j + n
    return out

def sign(message):
    with open(f'{tmp}/tbs', 'wb') as f:
        f.write(message)
    return subprocess.run([oracle, 'pkeyutl', '-sign', '-rawin', '-inkey', key, '-in', f'{tmp}/tbs'],
                          capture_output=True, check=True, stdin=subprocess.DEVNULL).stdout

base = open(src, 'rb').read()
status, rb = kids(body(base))
oid, octets = kids(body(kids(body(rb))[0]))
basic = body(octets)
tbs, alg, sig, certs = kids(body(basic))
fields = kids(body(tbs))
rid, produced, responses = fields[:3]
singles = kids(body(responses))

def gt(text):
    return tlv(0x18, text.encode())

def single(index=0, this=None, nxt=None, status=None, cid=None, exts=None):
    parts = kids(body(singles[index]))
    out = [cid if cid is not None else parts[0], status if status is not None else parts[1]]
    out.append(gt(this) if this else parts[2])
    if nxt:
        out.append(tlv(0xa0, gt(nxt)))
    if exts is not None:
        out.append(tlv(0xa1, tlv(0x30, exts)))
    return tlv(0x30, b''.join(out))

def response(tbs_sent, signed=None, sig_bytes=None):
    s = sig_bytes if sig_bytes is not None else sign(signed if signed is not None else tbs_sent)
    b = tlv(0x30, tbs_sent + alg + tlv(0x03, b'\x00' + s) + certs)
    return tlv(0x30, status + tlv(0xa0, tlv(0x30, oid + tlv(0x04, b))))

def tbs_of(sr_list, extra=b'', version=b'', rid_el=None):
    return tlv(0x30, version + (rid_el or rid) + produced + tlv(0x30, b''.join(sr_list)) + extra)

def write(name, data, note):
    with open(f'{outdir}/{name}.der', 'wb') as f:
        f.write(data)
    print(f'{outdir}/{name}.der\tresponses/ca.der (leaf16 good, leaf17 revoked, leaf18 unknown) with {note}, signed again with openssl pkeyutl -sign -rawin')

def resigned(name, sr_list, note, **kw):
    t = tbs_of(sr_list, **kw)
    write(name, response(t), note)

rest = singles[1:]
resigned('stale', [single(0, '20260101000000Z', '20260102000000Z')] + rest, 'leaf16 at thisUpdate 2026-01-01 and nextUpdate 2026-01-02')
resigned('future', [single(0, '20990101000000Z')] + rest, 'leaf16 at thisUpdate 2099-01-01')
resigned('old', [single(0, '20260101000000Z')] + rest, 'leaf16 at thisUpdate 2026-01-01 and no nextUpdate')
resigned('backwards', [single(0, '20260102000000Z', '20260101000000Z')] + rest, 'leaf16 at thisUpdate 2026-01-02 and nextUpdate 2026-01-01')
resigned('long', [single(0, '20260101000000Z', '20990101000000Z')] + rest, 'leaf16 at thisUpdate 2026-01-01 and nextUpdate 2099-01-01')
cid = kids(body(singles[0]))[0]
c = kids(body(cid))
resigned('wrong-serial', [single(0, cid=tlv(0x30, b''.join(c[:3]) + tlv(0x02, b'\x13')))] + rest, 'leaf16 answered as serial 0x13')
def flip_byte(el):
    return el[:-1] + bytes([el[-1] ^ 1])
resigned('wrong-name-hash', [single(0, cid=tlv(0x30, c[0] + flip_byte(c[1]) + c[2] + c[3]))] + rest, 'leaf16 with the last byte of issuerNameHash changed')
resigned('wrong-key-hash', [single(0, cid=tlv(0x30, c[0] + c[1] + flip_byte(c[2]) + c[3]))] + rest, 'leaf16 with the last byte of issuerKeyHash changed')
resigned('certid-other-algorithm', [single(0, cid=tlv(0x30, tlv(0x30, b'\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00') + b''.join(c[1:])))] + rest,
         'leaf16 labeled SHA-256 with its SHA-1 hashes')
alg_kids = kids(body(c[0]))
resigned('certid-no-params', [single(0, cid=tlv(0x30, tlv(0x30, alg_kids[0]) + b''.join(c[1:])))] + rest, 'leaf16 under SHA-1 without NULL parameters')
resigned('revoked-reason-7', [single(0, status=tlv(0xa1, gt('20260301000000Z') + tlv(0xa0, b'\x0a\x01\x07')))] + rest, 'leaf16 revoked with reason code 7, which RFC 5280 does not name')
resigned('unknown-critical', singles, 'a critical response extension 1.2.3.4',
         extra=tlv(0xa1, tlv(0x30, tlv(0x30, b'\x06\x03\x2a\x03\x04\x01\x01\xff\x04\x02\x05\x00'))))
resigned('version-v1', singles, 'version [0] INTEGER 0 written out', version=tlv(0xa0, b'\x02\x01\x00'))
resigned('version-v2', singles, 'version [0] INTEGER 1', version=tlv(0xa0, b'\x02\x01\x01'))
resigned('empty-extensions', singles, 'an empty response extension list', extra=tlv(0xa1, tlv(0x30, b'')))
resigned('nonce-twice', singles, 'two nonce extensions', extra=tlv(0xa1, tlv(0x30,
         tlv(0x30, b'\x06\x09\x2b\x06\x01\x05\x05\x07\x30\x01\x02' + tlv(0x04, tlv(0x04, b'A' * 16))) * 2)))
resigned('single-extension', [single(0, exts=tlv(0x30, b'\x06\x03\x55\x1d\x18' + tlv(0x04, gt('20260201000000Z'))))] + rest,
         'an invalidity date singleExtension on leaf16')
revoked16 = single(1, cid=cid)
resigned('duplicate-good-revoked', [singles[0], revoked16] + rest, 'leaf16 answered good, then revoked')
resigned('duplicate-revoked-good', [revoked16, singles[0]] + rest, 'leaf16 answered revoked, then good')
other_case = tlv(0x30, tlv(0x31, tlv(0x30, b'\x06\x03\x55\x04\x03' + tlv(0x13, b'CA'))))
resigned('responder-name-other-form', singles, 'the responder named CN=CA in a PrintableString, where ca.pem is CN=ca in a UTF8String',
         rid_el=tlv(0xa1, other_case))
padded = tlv(0x30, b''.join(c[:3]) + tlv(0x02, b'\x00\x10'))
resigned('padded-serial', [single(0, cid=padded)] + rest, "leaf16's serial number written with a padding octet, so the basic response does not read")
with open(f'{outdir}/basic-not-der.der', 'wb') as f:
    f.write(tlv(0x30, status + tlv(0xa0, tlv(0x30, oid + tlv(0x04, b'\x30\x03\x02\x01\x05')))))
print(f'{outdir}/basic-not-der.der\ta successful OCSPResponse whose basic response bytes are an INTEGER in a SEQUENCE')
with open(f'{outdir}/other-type.der', 'wb') as f:
    f.write(tlv(0x30, status + tlv(0xa0, tlv(0x30, b'\x06\x03\x2a\x03\x04' + tlv(0x04, b'xyz')))))
print(f'{outdir}/other-type.der\ta successful OCSPResponse of the response type 1.2.3.4')

t = tbs_of(singles)
write('bad-signature', response(t, sig_bytes=sign(t)[:-1] + bytes([sign(t)[-1] ^ 1])), 'the last signature byte changed')
write('bad-tbs', response(tbs_of([single(1)] + singles[1:]), signed=t), 'leaf16 answered as leaf17, the signature over the original')
write('ber-outer-signed-der', response(b'\x30\x84' + len(body(t)).to_bytes(4, 'big') + body(t), signed=t),
      'tbsResponseData in a five-octet length, signed over its DER')
write('ber-outer-signed-ber', response(b'\x30\x84' + len(body(t)).to_bytes(4, 'big') + body(t)),
      'tbsResponseData in a five-octet length, signed as sent')
write('ber-indefinite-signed-der', response(b'\x30\x80' + body(t) + b'\x00\x00', signed=t),
      'tbsResponseData with an indefinite length, signed over its DER')
write('ber-indefinite-signed-ber', response(b'\x30\x80' + body(t) + b'\x00\x00'),
      'tbsResponseData with an indefinite length, signed as sent')
name = kids(body(rid))[0]
ber_name = b'\x30\x81' + bytes([len(body(name))]) + body(name)
tn = tbs_of(singles, rid_el=tlv(0xa1, ber_name))
write('ber-name-signed-der', response(tn, signed=t), 'the responder name in a long-form length, signed over the DER')
write('ber-name-signed-ber', response(tn), 'the responder name in a long-form length, signed as sent')
crit = lambda octet: tbs_of(singles, extra=tlv(0xa1, tlv(0x30, tlv(0x30,
    b'\x06\x03\x2a\x03\x04' + bytes([0x01, 0x01, octet]) + b'\x04\x02\x05\x00'))))
plain_ext = tbs_of(singles, extra=tlv(0xa1, tlv(0x30, tlv(0x30, b'\x06\x03\x2a\x03\x04\x04\x02\x05\x00'))))
ff_ext = crit(0xff)
write('critical-false-signed-der', response(crit(0), signed=plain_ext), 'extension 1.2.3.4 with critical FALSE written out, signed with it left out')
write('critical-false-signed-ber', response(crit(0)), 'extension 1.2.3.4 with critical FALSE written out, signed as sent')
write('critical-01-signed-der', response(crit(1), signed=ff_ext), 'extension 1.2.3.4 with critical TRUE as 01, signed with FF')
write('critical-01-signed-ber', response(crit(1)), 'extension 1.2.3.4 with critical TRUE as 01, signed as sent')
# A signature BIT STRING with one unused bit: producedAt moves a second
# at a time until the Ed25519 signature's last octet is even, so the
# encoding stays DER.
for second in range(60):
    moved = tlv(0x18, produced[2:-3] + b'%02dZ' % second)
    tu = tlv(0x30, rid + moved + tlv(0x30, b''.join(singles)))
    s_u = sign(tu)
    if s_u[-1] % 2 == 0:
        b = tlv(0x30, tu + alg + tlv(0x03, b'\x01' + s_u) + certs)
        write('signature-unused-bits', tlv(0x30, status + tlv(0xa0, tlv(0x30, oid + tlv(0x04, b)))),
              'the signature BIT STRING declaring one unused bit')
        break
seg = b'\x24\x80' + b''.join(tlv(0x04, basic[i:i + 100]) for i in range(0, len(basic), 100)) + b'\x00\x00'
with open(f'{outdir}/ber-segments.der', 'wb') as f:
    f.write(b'\x30\x80' + status + b'\xa0\x80\x30\x80' + oid + seg + b'\x00\x00\x00\x00\x00\x00')
print(f'{outdir}/ber-segments.der\tresponses/ca.der with every outer length indefinite and the response OCTET STRING in 100-byte segments')
PY

for r in $(cd "$top" && find crafted -name '*.der' | sort); do
  o ocsp -respin "$top/$r" -resp_text -noverify > "$top/${r%.der}.txt" 2> /dev/null || true
  log "$top/${r%.der}.txt" "openssl ocsp -respin $r -resp_text -noverify"
done

# --- Verify runs ----------------------------------------------------------------
# norm: the lines of standard input joined by " | ", each error line
# reduced to its function, reason, and data, and the status times left out.
norm() {
  awk -F: '
    /^\t(This|Next) Update:/ || /^\tRevocation Time:/ { next }
    /:error:/ { r = $5 ":" $6; d = $9; for (i = 10; i <= NF; i++) d = d ":" $i; if (d != "") r = r ": " d; print r; next }
    { sub(/^\t/, ""); print }' | awk 'BEGIN { ORS = "" } { if (NR > 1) print " | "; print } END { print "\n" }'
}

# verify RESPONSE ARGS...: one verdict line, arguments relative to ocsp/.
verify() {
  local r=$1; shift
  local args=("$@") so code=0
  so=$(cd "$top" && o ocsp -respin "$r" "${args[@]}" 2> "$work/$tmp/stderr") || code=$?
  printf '%s\t%s\t%s\t%s\t%s\n' "$r" "${args[*]}" "$code" "$(printf '%s\n' "$so" | norm)" \
    "$(norm < "$work/$tmp/stderr")" >> "$top/verdicts.tsv"
}

ids=(-issuer certs/ca.pem -cert certs/leaf16.pem -cert certs/leaf17.pem -cert certs/leaf18.pem -no_nonce)
# runs RESPONSE [EXTRA...]: the verify runs every response about ca.pem's
# certificates gets.
runs() {
  local r=$1; shift
  verify "$r" -CAfile certs/ca.pem "${ids[@]}" "$@"
  verify "$r" -CAfile certs/ca2.pem "${ids[@]}" "$@"
  verify "$r" -noverify "${ids[@]}" "$@"
  verify "$r" -CAfile certs/ca.pem -attime 1735689600 "${ids[@]}" "$@"
  verify "$r" -CAfile certs/ca.pem -no_intern "${ids[@]}" "$@"
  verify "$r" -CAfile certs/ca.pem -purpose sslserver "${ids[@]}" "$@"
}
for r in ca ca-key ca-nonce ca-no-nonce deleg deleg-key deleg-nocerts deleg-rother noeku anyeku nocheck other twin \
  rcid256 ndays signed; do
  runs "responses/$r.der"
done
for f in "${families[@]}"; do
  verify "responses/family/$f.der" -CAfile certs/ca.pem -issuer certs/ca.pem -serial 16 -no_nonce
done
for r in $(cd "$top" && find crafted -name '*.der' | sort); do
  verify "$r" -CAfile certs/ca.pem "${ids[@]}"
  verify "$r" -noverify "${ids[@]}"
done
for r in $(cd "$top" && find responses/status -name '*.der' | sort); do
  verify "$r" -CAfile certs/ca.pem "${ids[@]}"
done
# The status window, for leaf16 alone: the other SingleResponses carry
# the time of the run, which -status_age would judge differently later.
for r in crafted/stale.der crafted/future.der crafted/old.der crafted/backwards.der crafted/long.der; do
  verify "$r" -CAfile certs/ca.pem -issuer certs/ca.pem -serial 16 -no_nonce -validity_period 4000000000
  verify "$r" -CAfile certs/ca.pem -issuer certs/ca.pem -serial 16 -no_nonce -status_age 3600
  verify "$r" -CAfile certs/ca.pem -issuer certs/ca.pem -serial 16 -no_nonce -status_age 2000000000
done
# The responder's lookup, path, and authority.
d=responses/deleg.der
verify "$d" -CAfile certs/ca.pem -no_intern -verify_other certs/resp-ED25519.pem "${ids[@]}"
verify responses/deleg-nocerts.der -CAfile certs/ca.pem -verify_other certs/resp-ED25519.pem "${ids[@]}"
verify responses/deleg-key.der -CAfile certs/ca.pem -no_intern -verify_other certs/resp-ED25519.pem "${ids[@]}"
verify responses/noeku.der -CAfile certs/ca.pem -no_cert_checks "${ids[@]}"
verify responses/noeku.der -CAfile certs/ca.pem -trust_other -verify_other certs/noeku.pem "${ids[@]}"
verify responses/noeku.der -VAfile certs/noeku.pem "${ids[@]}"
verify responses/noeku.der -CAfile certs/ca.pem -trust_other "${ids[@]}"
verify responses/noeku.der -CAfile certs/ca.pem -no_signature_verify "${ids[@]}"
verify responses/other.der -CAfile certs/ca.pem -no_cert_verify "${ids[@]}"
verify responses/other.der -CAfile certs/ca.pem -CAfile certs/ca2.pem "${ids[@]}"
verify responses/other.der -CAfile certs/ca2-trusted.pem "${ids[@]}"
verify responses/other.der -CAfile certs/ca2-any.pem "${ids[@]}"
verify responses/other.der -CAfile certs/ca2-trusted.pem -no_explicit "${ids[@]}"
verify responses/other.der -CAfile certs/ca2-rejected.pem "${ids[@]}"
verify responses/deleg.der -CAfile certs/ca.pem -crl_check "${ids[@]}"
verify responses/nocheck.der -CAfile certs/ca.pem -crl_check "${ids[@]}"
verify responses/nocheck.der -CAfile certs/ca.pem -crl_check_all "${ids[@]}"
verify responses/ca.der -CAfile certs/ca.pem -crl_check "${ids[@]}"
verify responses/deleg.der -CAfile certs/ca-bundle.pem -crl_check "${ids[@]}"
verify responses/deleg.der -CAfile certs/ca-revoked-bundle.pem -crl_check "${ids[@]}"
verify responses/nocheck.der -CAfile certs/ca-revoked-bundle.pem -crl_check "${ids[@]}"
verify responses/nocheck.der -CAfile certs/ca-revoked-bundle.pem -crl_check_all "${ids[@]}"
iids=(-issuer certs/int.pem -cert certs/leaf-int.pem -no_nonce)
verify responses/int-nocheck.der -CAfile certs/ca-bundle.pem -crl_check_all "${iids[@]}"
verify responses/int-nocheck.der -CAfile certs/ca.pem -crl_check_all "${iids[@]}"
verify responses/int-nocheck.der -CAfile certs/ca.pem -crl_check "${iids[@]}"
verify responses/int-resp.der -CAfile certs/ca-int-bundle.pem -crl_check_all "${iids[@]}"
verify responses/int-resp.der -CAfile certs/ca-bundle.pem -crl_check_all "${iids[@]}"
verify responses/int-resp.der -CAfile certs/ca-bundle.pem -crl_check "${iids[@]}"
for twin in int-twin int-twin-deleg; do
  verify "responses/$twin.der" -CAfile certs/ca.pem "${iids[@]}"
  verify "responses/$twin.der" -CAfile certs/ca.pem -no_cert_checks "${iids[@]}"
done
verify crafted/bad-signature.der -CAfile certs/ca2.pem "${ids[@]}"
verify crafted/bad-signature.der -CAfile certs/ca.pem -no_signature_verify "${ids[@]}"
verify responses/expired.der -CAfile certs/ca.pem -issuer certs/ca.pem -serial 80 -no_nonce
verify responses/expired.der -CAfile certs/ca2.pem -issuer certs/ca.pem -serial 80 -no_nonce
verify responses/mixed.der -CAfile certs/ca.pem -issuer certs/ca.pem -cert certs/leaf16.pem -no_nonce
verify responses/all.der -CAfile certs/ca.pem -issuer certs/ca.pem "${serials[@]}" -no_nonce
verify responses/rcid256.der -CAfile certs/ca.pem -sha256 "${ids[@]}"
verify responses/sha256.der -CAfile certs/ca.pem -sha256 "${ids[@]}"
verify responses/sha512.der -CAfile certs/ca.pem -sha512 "${ids[@]}"
for x in "" -no_chain; do
  verify responses/int-resp.der -CAfile certs/ca.pem $x -issuer certs/int.pem -cert certs/leaf-int.pem -no_nonce
  verify responses/int-resp.der -CAfile certs/ca.pem $x -verify_other certs/int.pem -issuer certs/int.pem -cert certs/leaf-int.pem -no_nonce
done
# A second attempt with the -issuer certificates: do they join
# -verify_other's or replace them?
verify responses/int-resp-nocerts.der -CAfile certs/ca.pem -verify_other certs/int-resp.pem -issuer certs/int.pem -cert certs/leaf-int.pem -no_nonce
verify responses/int-resp-nocerts.der -CAfile certs/ca.pem -verify_other certs/int-resp.pem -reqin requests/int.der
verify responses/int-resp-nocerts.der -CAfile certs/ca.pem -verify_other certs/int-chain.pem -reqin requests/int.der
verify responses/int-resp-nocerts.der -CAfile certs/ca.pem -verify_other certs/int-chain.pem -no_chain -reqin requests/int.der
# The nonce.
verify responses/ca-nonce.der -CAfile certs/ca.pem -reqin requests/plain.der
verify responses/ca-nonce.der -CAfile certs/ca.pem -reqin requests/three.der
verify responses/ca-nonce.der -CAfile certs/ca.pem -reqin requests/no-nonce.der
verify responses/ca-no-nonce.der -CAfile certs/ca.pem -reqin requests/plain.der
verify responses/ca-no-nonce.der -CAfile certs/ca.pem -reqin requests/no-nonce.der
verify responses/ca-nonce.der -noverify -reqin requests/three.der
verify crafted/nonce-twice.der -CAfile certs/ca.pem -reqin requests/plain.der

# --- Manifest -------------------------------------------------------------------
log "$top/verdicts.tsv" "openssl ocsp -respin on every response, one line per run (format in scripts/ocsp-fixtures.sh)"

# Swap the new files in.
dest=$out/$top
if [ -d "$dest" ]; then rm -r -- "$dest"; fi
grep -v "^$top/" "$out/MANIFEST.tsv" > "$tmp/manifest.old" || true
mv "$top" "$dest"
cat "$tmp/manifest.old" manifest.tsv > "$out/MANIFEST.tsv"
echo "ocsp fixtures: $(grep -c . manifest.tsv) files, $(grep -c . "$dest/verdicts.tsv") verify runs ($version)"
