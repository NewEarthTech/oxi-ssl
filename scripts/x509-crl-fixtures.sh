#!/usr/bin/env bash
# Usage: scripts/x509-crl-fixtures.sh ORACLE OUTDIR
#
# Adds CRL and revocation-checking fixtures to an oracle fixture folder that
# scripts/oracle-fixtures.sh made (crates/oxi-ssl-conformance/vectors/oracle/
# <version>): OUTDIR/x509-crl/ and its lines in OUTDIR/MANIFEST.tsv.
#
#   crl/<family>/    ca.pem, a self-signed CA of one signing family, and the
#                    CRLs `openssl ca -gencrl` writes with its key: v1.crl.pem
#                    (no extension) and v2.crl.pem (cRLNumber, AKID and a
#                    reasonCode on each entry), with .der copies from
#                    `openssl crl -outform DER`
#   crl/ext/         CRLs of one Ed25519 CA carrying each CRL extension and
#                    each entry extension `openssl ca` writes, a delta CRL
#                    from `openssl crl -gendelta`, and a CRL with its last
#                    signature byte changed by `openssl crl -badsig`
#   revocation/<group>/<case>/
#                    the files one `openssl verify` setup reads: trusted.pem
#                    (-CAfile) or capath/ (-CApath, made by openssl rehash),
#                    untrusted.pem, leaf.pem and the CRLs NAME.crl.pem the
#                    runs pass with -CRLfile
#   verdicts.tsv     one line per verify run, tab-separated: the case folder,
#                    the verify arguments (paths relative to the case folder,
#                    the target last), the verdict (OK, the first "error N at
#                    D depth lookup: TEXT" line, or FAIL and the first stderr
#                    line), and every such error line joined by " | "
#
# Keys are the fixed-seed recipes of scripts/x509-path-fixtures.sh, CRL dates
# are fixed and the index files `openssl ca` reads are written here, so every
# file but the RSA ones regenerates byte for byte and both oracle versions
# write the same bytes. CRLs OpenSSL cannot write (a critical unknown entry
# extension, a version 0 field, an empty revokedCertificates list, no
# nextUpdate, a certificateIssuer entry) are built as DER by the Python below
# and signed with `openssl pkeyutl -sign -rawin` (Ed25519 issuers only).
# Every run passes -attime 1780272000 (2026-06-01T00:00:00Z) unless it says
# otherwise. Private keys stay in the temporary directory.
#
# A rerun removes x509-crl/ and the x509-crl/ manifest lines of the last run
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

work=$(mktemp -d "$out/.x509-crl-fixtures.XXXXXX")
cleanup() { if [ -d "$work" ]; then rm -r -- "$work"; fi; }
trap cleanup EXIT
cd "$work"
tmp=.tmp
top=x509-crl
mkdir -p "$tmp/keys" "$tmp/certs" "$top"
: > manifest.tsv
: > "$top/verdicts.tsv"

log() { printf '%s\t%s\n' "$1" "$2" >> "$work/manifest.tsv"; }
o() { "$oracle" "$@" </dev/null; }

hexseq() {
  local i s=""
  for ((i = 0; i < $2; i++)); do s+=$(printf '%02x' $((($1 + i) & 255))); done
  printf '%s' "$s"
}

at=1780272000
nb=20260101000000Z
na=20360101000000Z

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

keynote() { printf '; %s %s: %s' "$1" "$2" "$(cat "${2%.pem}.txt")"; }

# signer ALG: the signing options for a key of ALG, in sig=().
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

# --- Extension sections -------------------------------------------------------
cnf=$tmp/ext.cnf
cat > "$cnf" <<'EOF'
[root]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=none
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
[ca-nocrlsign]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
[ca-noku]
basicConstraints=critical,CA:TRUE
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
[leaf]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:leaf.example
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
[leaf-crit]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:leaf.example
1.2.3.4=critical,DER:0500
authorityKeyIdentifier=keyid:always
[leaf-dp]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:leaf.example
authorityKeyIdentifier=keyid:always
crlDistributionPoints=URI:http://crl.example/a.crl
[leaf-fresh]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:leaf.example
authorityKeyIdentifier=keyid:always
freshestCRL=URI:http://crl.example/delta.crl
[ca-nc]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
nameConstraints=critical,permitted;DNS:other.example
[leaf-x]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:leaf.example
authorityKeyIdentifier=keyid:always
crlDistributionPoints=dp-x
[dp-x]
fullname=URI:http://crl.example/x.crl
CRLissuer=dirName:dir-x
[dir-x]
CN=X
EOF
mkdir -p "$top/inputs"
cp "$cnf" "$top/inputs/crl.cnf"
log "$top/inputs/crl.cnf" "extension sections for every certificate, written by the script"

# cert NAME ALG:START ISSUER SECTION [subj=DN] [nb=TIME] [na=TIME] [serial=N]
# [cnf=FILE]: a certificate for the key ALG-START, signed by certificate
# ISSUER (- for self-signed) with extensions from SECTION of FILE (the
# script's sections by default). Serial numbers are given.
declare -A keyof algof
cert() {
  local name=$1 spec=$2 issuer=$3 section=$4; shift 4
  local cnb=$nb cna=$na serial=1 subj=/CN=${name//+/-} ccnf=$cnf kv
  for kv; do
    case $kv in
      subj=*) subj=${kv#subj=} ;;
      nb=*) cnb=${kv#nb=} ;;
      na=*) cna=${kv#na=} ;;
      serial=*) serial=${kv#serial=} ;;
      cnf=*) ccnf=${kv#cnf=} ;;
      *) echo "cert $name: unknown option $kv" >&2; exit 1 ;;
    esac
  done
  local alg=${spec%:*}
  key "$alg" "${spec#*:}"
  local sk=$k f=$tmp/certs/$name.pem salg
  if [ "$issuer" = - ]; then salg=$alg; else salg=${algof[$issuer]}; fi
  signer "$salg"
  local common=(-set_serial "$serial" -set_subject "$subj" -not_before "$cnb" -not_after "$cna" "${sig[@]}" -extfile "$ccnf" -extensions "$section" -out "$f")
  if [ "$issuer" = - ]; then
    o x509 -new -key "$sk" "${common[@]}"
  else
    o x509 -new -force_pubkey "$sk" -CA "$tmp/certs/$issuer.pem" -CAkey "${keyof[$issuer]}" "${common[@]}"
  fi
  keyof[$name]=$sk
  algof[$name]=$alg
}

# gencrl OUT ISSUER ENTRIES [LAST NEXT [EXTLINE...]]: OUT (PEM), from
# `openssl ca -gencrl` with ISSUER's key. ENTRIES is a space-separated list
# of SERIAL[:REASON[:TIME]] in hex, each revoked at 260301000000Z; REASON is
# an `openssl ca -crl_reason` name, or hold:OID for certificateHold with a
# hold instruction, and TIME a GeneralizedTime for keyCompromise or
# CACompromise. LAST and NEXT default to $nb and $na; with EXTLINEs a v2 CRL
# carries them as its crlExts section (an empty "-" gives an empty section),
# except crlNumber=N, which goes in the crlnumber file `openssl ca` reads.
declare -A crlnote
gencrl() {
  local outf=$1 issuer=$2 entries=$3 last=${4:-$nb} next=${5:-$na}
  shift 3; shift $(($# < 2 ? $# : 2))
  local db=$tmp/db e serial reason note="openssl ca -gencrl -cert <$issuer> -keyfile <$issuer's key> -crl_lastupdate $last -crl_nextupdate $next"
  rm -rf "$db"; mkdir -p "$db"; : > "$db/index.txt"
  for e in $entries; do
    serial=${e%%:*}; reason=""
    if [ $((${#serial} % 2)) -eq 1 ]; then serial=0$serial; fi
    case $e in *:*) reason=${e#*:} ;; esac
    case $reason in
      hold:*) reason="holdInstruction,${reason#hold:}" ;;
      keyCompromise:*) reason="keyTime,${reason#*:}" ;;
      CACompromise:*) reason="CAkeyTime,${reason#*:}" ;;
    esac
    printf 'R\t360101000000Z\t260301000000Z%s\t%s\tunknown\t/CN=x%s\n' "${reason:+,$reason}" "$serial" "$serial" >> "$db/index.txt"
  done
  local l number=""
  for l; do case $l in crlNumber=0x*) number=${l#crlNumber=0x} ;; crlNumber=*) number=$(printf '%02X' "${l#crlNumber=}") ;; esac; done
  { printf '[ca]\ndefault_ca=d\n[d]\ndatabase=%s/index.txt\ndefault_md=default\n' "$db"
    if [ -n "$number" ]; then printf '%s\n' "$number" > "$db/crlnumber"; printf 'crlnumber=%s/crlnumber\n' "$db"; fi
    if [ $# -gt 0 ]; then printf '[crlext]\n'; for l; do case $l in - | crlNumber=*) ;; *) printf '%s\n' "$l" ;; esac; done; fi; } > "$db/ca.cnf"
  local ext=()
  if [ $# -gt 0 ]; then ext=(-crlexts crlext); note+=" -crlexts with: $*"; fi
  signer "${algof[$issuer]}"
  local a casig=()
  for a in "${sig[@]}"; do case $a in -sha*) casig+=(-md "${a#-}") ;; *) casig+=("$a") ;; esac; done
  o ca -config "$db/ca.cnf" -gencrl -cert "$tmp/certs/$issuer.pem" -keyfile "${keyof[$issuer]}" \
    -crl_lastupdate "$last" -crl_nextupdate "$next" "${ext[@]}" "${casig[@]}" -out "$outf" 2> "$tmp/ca.err" || { cat "$tmp/ca.err" >&2; exit 1; }
  crlnote[$outf]="$note; index entries: ${entries:-none}$(keynote "issuer key" "${keyof[$issuer]}")"
}

# craft OUT ISSUER SPEC: OUT (PEM), a CRL built as DER by craft.py from
# SPEC and signed with ISSUER's Ed25519 key over its TBSCertList.
craft() {
  local outf=$1 issuer=$2 spec=$3
  python3 -I "$tmp/craft.py" "$tmp/certs/$issuer.pem" "$tmp/craft.tbs" "$spec" > "$tmp/craft.hex"
  xxd -r -p "$tmp/craft.hex" > "$tmp/craft.tbs.der"
  o pkeyutl -sign -rawin -inkey "${keyof[$issuer]}" -in "$tmp/craft.tbs.der" -out "$tmp/craft.sig"
  python3 -I "$tmp/craft.py" --assemble "$tmp/craft.tbs.der" "$tmp/craft.sig" "$spec" > "$tmp/craft.der"
  python3 -I -c 'import base64, sys
der = open(sys.argv[1], "rb").read()
text = base64.encodebytes(der).replace(b"\n", b"")
lines = [text[i:i + 64] for i in range(0, len(text), 64)]
sys.stdout.buffer.write(b"-----BEGIN X509 CRL-----\n" + b"\n".join(lines) + b"\n-----END X509 CRL-----\n")' "$tmp/craft.der" > "$outf"
  case $spec in
    *"'unchecked':True"*) ;;
    *) o crl -in "$outf" -noout || { echo "craft $outf: $spec" >&2; exit 1; } ;;
  esac
  crlnote[$outf]="DER or BER from scripts/x509-crl-fixtures.sh's craft.py, spec $spec, signed with openssl pkeyutl -sign -rawin$(keynote "issuer key" "${keyof[$issuer]}"); PEM written by the script, the bytes as built"
}

cat > "$tmp/craft.py" <<'EOF'
"""Builds a TBSCertList, or with --assemble the CertificateList, from a spec:
a dict with this, next (None to leave out), version (None for v1), entries
[(serial, date, [(oid hex, critical, value hex)] or None)], empty_list, exts
[(oid hex, critical, value hex)] or None, and badsig. BER the oracles read:
vlong writes the version 1 with a long-form length (02 82 00 01 01),
indefinite gives the TBSCertList and the CertificateList indefinite
lengths, and outer_alg and inner_alg (hex) replace the signatureAlgorithm
of the CertificateList and of the TBSCertList. raw_exts (hex) are whole
Extension elements put after exts, so an extnValue can be in segments;
issuer (hex) is the issuer Name as written, in place of the certificate's
subject;
sig_segments writes the signatureValue as a constructed BIT STRING: "one"
segment, "two" segments of 32 octets each with its unused-bits octet, or
"raw", two whose second lacks that octet. unchecked builds a CRL the oracle
may refuse to load."""
import ast
import base64
import sys


def tlv(tag, body):
    n = len(body)
    if n < 128:
        length = bytes([n])
    else:
        octets = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(octets)]) + octets
    return bytes([tag]) + length + body


def integer(value):
    return tlv(2, value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big", signed=True))


def time(text):
    return tlv(0x17 if len(text) == 13 else 0x18, text.encode())


def ext(oid, critical, value):
    return tlv(0x30, bytes.fromhex(oid) + (b"\x01\x01\xff" if critical else b"") + tlv(4, bytes.fromhex(value)))


def elements(body):
    i, out = 0, []
    while i < len(body):
        length, head = body[i + 1], 2
        if length & 0x80:
            count = length & 0x7F
            length, head = int.from_bytes(body[i + 2:i + 2 + count], "big"), 2 + count
        out.append(body[i:i + head + length])
        i += head + length
    return out


def contents(element):
    head = 2 + (element[1] & 0x7F if element[1] & 0x80 else 0)
    return element[head:]


ALG = bytes.fromhex("300506032b6570")
if sys.argv[1] == "--assemble":
    tbs = open(sys.argv[2], "rb").read()
    sig = open(sys.argv[3], "rb").read()
    spec = ast.literal_eval(sys.argv[4])
    if spec.get("badsig"):
        sig = sig[:-1] + bytes([sig[-1] ^ 1])
    alg = bytes.fromhex(spec["outer_alg"]) if spec.get("outer_alg") else ALG
    segments = {
        None: lambda: tlv(3, b"\0" + sig),
        "one": lambda: tlv(0x23, tlv(3, b"\0" + sig)),
        "two": lambda: tlv(0x23, tlv(3, b"\0" + sig[:32]) + tlv(3, b"\0" + sig[32:])),
        "raw": lambda: tlv(0x23, tlv(3, b"\0" + sig[:32]) + tlv(3, sig[32:])),
    }
    body = tbs + alg + segments[spec.get("sig_segments")]()
    if spec.get("indefinite"):
        sys.stdout.buffer.write(b"\x30\x80" + body + b"\0\0")
    else:
        sys.stdout.buffer.write(tlv(0x30, body))
    sys.exit(0)
cert_pem, _, spec = sys.argv[1:4]
spec = ast.literal_eval(spec)
cert = open(cert_pem).read()
body = base64.b64decode("".join(l for l in cert.splitlines() if not l.startswith("-----")))
tbs = elements(contents(elements(contents(body))[0]))
if tbs[0][0] == 0xA0:
    tbs = tbs[1:]
subject = bytes.fromhex(spec["issuer"]) if spec.get("issuer") else tbs[4]
out = b""
if spec.get("vlong"):
    out += bytes.fromhex("0282000101")
elif spec.get("version") is not None:
    out += integer(spec["version"])
out += (bytes.fromhex(spec["inner_alg"]) if spec.get("inner_alg") else ALG) + subject + time(spec["this"])
if spec.get("next"):
    out += time(spec["next"])
entries = spec.get("entries") or []
if entries or spec.get("empty_list"):
    listed = b""
    for serial, date, extensions in entries:
        entry = integer(serial) + time(date)
        if extensions is not None:
            entry += tlv(0x30, b"".join(ext(*e) for e in extensions))
        listed += tlv(0x30, entry)
    out += tlv(0x30, listed)
if spec.get("exts") is not None:
    raw = b"".join(bytes.fromhex(e) for e in spec.get("raw_exts", []))
    out += tlv(0xA0, tlv(0x30, b"".join(ext(*e) for e in spec["exts"]) + raw))
print((b"\x30\x80" + out + b"\0\0" if spec.get("indefinite") else tlv(0x30, out)).hex())
EOF

# --- Fixture CRLs for reading ---------------------------------------------------
# keep FILE: move a CRL into x509-crl/, with a DER copy, and log both.
keep() {
  local src=$1 dst=$2
  mkdir -p "$(dirname "$dst")"
  cp "$src" "$dst"
  log "$dst" "${crlnote[$src]}"
  o crl -in "$dst" -outform DER -out "${dst%.pem}.der"
  log "${dst%.pem}.der" "openssl crl -in $dst -outform DER"
}

families=(ML-DSA-44 ML-DSA-65 ML-DSA-87
  SLH-DSA-SHA2-128s SLH-DSA-SHA2-128f SLH-DSA-SHA2-192s SLH-DSA-SHA2-192f SLH-DSA-SHA2-256s SLH-DSA-SHA2-256f
  SLH-DSA-SHAKE-128s SLH-DSA-SHAKE-128f SLH-DSA-SHAKE-192s SLH-DSA-SHAKE-192f SLH-DSA-SHAKE-256s SLH-DSA-SHAKE-256f
  ED25519 ED448 P-256 P-384 P-521 RSA RSA-PSS RSA+PSS)
seed=0
for f in "${families[@]}"; do
  seed=$((seed + 8))
  cert "fam-$f" "$f:$seed" - root
  d=$top/crl/$f
  mkdir -p "$d"
  cp "$tmp/certs/fam-$f.pem" "$d/ca.pem"
  log "$d/ca.pem" "openssl x509 -new -key <key> -set_subject /CN=fam-$f -set_serial 1 -not_before $nb -not_after $na -extfile <root section>$(keynote key "${keyof[fam-$f]}")"
  gencrl "$tmp/v1.pem" "fam-$f" "10 2A"
  keep "$tmp/v1.pem" "$d/v1.crl.pem"
  gencrl "$tmp/v2.pem" "fam-$f" "10:keyCompromise 2A:superseded" "$nb" "$na" "crlNumber=7" "authorityKeyIdentifier=keyid:always"
  keep "$tmp/v2.pem" "$d/v2.crl.pem"
done

# One Ed25519 CA, each extension on its own.
cert x-ca ED25519:200 - root
d=$top/crl/ext
mkdir -p "$d"
cp "$tmp/certs/x-ca.pem" "$d/ca.pem"
log "$d/ca.pem" "openssl x509 -new -key <key> -set_subject /CN=x-ca -set_serial 1 -extfile <root section>$(keynote key "${keyof[x-ca]}")"
n=0
xcrl() {
  local name=$1 entries=$2; shift 2
  gencrl "$tmp/x.pem" x-ca "$entries" "$nb" "$na" "$@"
  keep "$tmp/x.pem" "$d/$name.crl.pem"
}
xcrl v2-empty-section "" -
xcrl crl-number "" "crlNumber=0x0102030405060708090a0b0c0d0e0f1011121314"
xcrl akid-keyid "" "authorityKeyIdentifier=keyid:always"
xcrl akid-issuer "" "authorityKeyIdentifier=keyid,issuer:always"
xcrl idp-fullname "" "issuingDistributionPoint=critical,@idp" "[idp]" "fullname=URI:http://crl.example/a.crl"
xcrl idp-relativename "" "issuingDistributionPoint=critical,@idp" "[idp]" "relativename=rdn" "[rdn]" "CN=part1"
xcrl idp-onlyuser "" "issuingDistributionPoint=critical,@idp" "[idp]" "onlyuser=TRUE"
xcrl idp-onlyca "" "issuingDistributionPoint=critical,@idp" "[idp]" "onlyCA=TRUE"
xcrl idp-onlyaa "" "issuingDistributionPoint=critical,@idp" "[idp]" "onlyAA=TRUE"
xcrl idp-reasons "" "issuingDistributionPoint=critical,@idp" "[idp]" "onlysomereasons=keyCompromise,CACompromise,AACompromise"
xcrl idp-indirect "" "issuingDistributionPoint=critical,@idp" "[idp]" "indirectCRL=TRUE"
xcrl freshest "" "freshestCRL=URI:http://crl.example/delta.crl"
xcrl issuer-alt-name "" "issuerAltName=DNS:ca.example"
xcrl reasons "1:unspecified 2:keyCompromise 3:CACompromise 4:affiliationChanged 5:superseded 6:cessationOfOperation 7:certificateHold 8:removeFromCRL" "crlNumber=1"
xcrl hold "9:hold:holdInstructionCallIssuer" "crlNumber=2"
xcrl compromise "A:keyCompromise:20260201000000Z B:CACompromise:20260115000000Z" "crlNumber=3"
xcrl many "$(for i in $(seq 256 1279); do printf '%x ' "$i"; done)" "crlNumber=4"
# `crl -gendelta` signs with an explicit digest, which EdDSA refuses, so
# its delta comes from a P-256 CA; ECDSA here draws its nonce, so this pair
# differs from run to run.
cert x-ec P-256:220 - root
g=$top/crl/gendelta
mkdir -p "$g"
cp "$tmp/certs/x-ec.pem" "$g/ca.pem"
log "$g/ca.pem" "openssl x509 -new -key <key> -set_subject /CN=x-ec -set_serial 1 -extfile <root section>$(keynote key "${keyof[x-ec]}")"
gencrl "$tmp/old.pem" x-ec "1 2" "$nb" "$na" "crlNumber=10"
gencrl "$tmp/new.pem" x-ec "1 2 3:keyCompromise" 20260201000000Z "$na" "crlNumber=11"
keep "$tmp/old.pem" "$g/base.crl.pem"
o crl -gendelta "$tmp/new.pem" -in "$tmp/old.pem" -key "${keyof[x-ec]}" -sha256 -out "$g/delta.crl.pem"
crlnote[$g/delta.crl.pem]="openssl crl -gendelta <the crlNumber 11 CRL adding entry 3> -in $g/base.crl.pem -key <x-ec's key> -sha256"
log "$g/delta.crl.pem" "${crlnote[$g/delta.crl.pem]}"
o crl -in "$g/delta.crl.pem" -outform DER -out "$g/delta.crl.der"
log "$g/delta.crl.der" "openssl crl -in $g/delta.crl.pem -outform DER"
o crl -in "$d/reasons.crl.pem" -badsig -out "$d/badsig.crl.pem"
log "$d/badsig.crl.pem" "openssl crl -in $d/reasons.crl.pem -badsig"
o crl -in "$d/badsig.crl.pem" -outform DER -out "$d/badsig.crl.der"
log "$d/badsig.crl.der" "openssl crl -in $d/badsig.crl.pem -outform DER"
for spec in \
  "certificate-issuer|{'version':1,'this':'260101000000Z','next':'360101000000Z','entries':[(5,'260301000000Z',[('0603551d1d',True,'3011a40f300d310b300906035504030c027879')]),(6,'260301000000Z',None)],'exts':[('0603551d1c',True,'30038401ff')]}" \
  "no-next-update|{'version':1,'this':'260101000000Z','next':None,'entries':[(5,'260301000000Z',None)],'exts':None}" \
  "generalized-times|{'version':None,'this':'20260101000000Z','next':'20360101000000Z','entries':[(5,'20260301000000Z',None)],'exts':None}" \
  "invalidity-date|{'version':1,'this':'260101000000Z','next':'360101000000Z','entries':[(5,'260301000000Z',[('0603551d18',False,'180f32303236303230313030303030305a')])],'exts':None}"; do
  craft "$tmp/c.pem" x-ca "${spec#*|}"
  keep "$tmp/c.pem" "$d/${spec%%|*}.crl.pem"
done

# --- Revocation cases ---------------------------------------------------------
catcerts() {
  local f=$1 n srcs=(); shift
  for n; do srcs+=("$tmp/certs/$n.pem"); done
  cat "${srcs[@]}" > "$f"
  log "$f" "cat of the certificates ${*}"
}

# mkcase DIR "TRUSTED..." "UNTRUSTED..." LEAF [CRLNAME=FILE...]
mkcase() {
  local d=$top/revocation/$1 t=$2 u=$3 l=$4 c; shift 4
  mkdir -p "$d"
  # shellcheck disable=SC2086 # the lists are space-separated names
  if [ -n "$t" ]; then catcerts "$d/trusted.pem" $t; fi
  # shellcheck disable=SC2086
  if [ -n "$u" ]; then catcerts "$d/untrusted.pem" $u; fi
  catcerts "$d/leaf.pem" "$l"
  for c; do
    cp "${c#*=}" "$d/${c%%=*}.crl.pem"
    log "$d/${c%%=*}.crl.pem" "${crlnote[${c#*=}]}"
  done
  if [ "$t" = root ] && [ ! -f "$d/root.crl.pem" ]; then
    cp "$tmp/root.pem" "$d/root.crl.pem"
    log "$d/root.crl.pem" "${crlnote[$tmp/root.pem]}"
  fi
}

# run1 DIR [ARG...]: run verify in revocation/DIR on leaf.pem, or on the
# targets TARGETS lists in order, in one command, appending the verdict:
# OK when every target is OK.
run1() {
  local dir=revocation/$1 d=$top/revocation/$1 args=() rc=0 verdict errs first targets t ok=1; shift
  read -ra targets <<< "${TARGETS:-leaf.pem}"
  if [ -d "$d/capath" ]; then args+=(-CApath capath -no-CAfile -no-CAstore); else args+=(-CAfile trusted.pem -no-CApath -no-CAstore); fi
  if [ -f "$d/untrusted.pem" ]; then args+=(-untrusted untrusted.pem); fi
  case " $* " in *" -attime "*) ;; *) args+=(-attime "$at") ;; esac
  args+=("$@" "${targets[@]}")
  (cd "$d" && "$oracle" verify "${args[@]}" </dev/null) > "$work/$tmp/out" 2> "$work/$tmp/err" || rc=$?
  errs=$(cat "$tmp/err" "$tmp/out" | grep -E '^error [0-9]+ at [0-9]+ depth lookup: ' || true)
  for t in "${targets[@]}"; do grep -qx "$t: OK" "$tmp/out" || ok=""; done
  if [ "$rc" -eq 0 ] && [ -n "$ok" ]; then
    verdict=OK
  elif [ -n "$errs" ]; then
    verdict=${errs%%$'\n'*}
  else
    first=$(grep -m1 . "$tmp/err" | sed -E 's/^[0-9A-F]{8,16}:/<tid>:/' | tr '\t' ' ' || true)
    verdict="FAIL ${first:-(exit $rc, empty stderr)}"
  fi
  printf '%s\t%s\t%s\t%s\n' "$dir" "${args[*]}" "$verdict" "${errs//$'\n'/ | }" >> "$top/verdicts.tsv"
}

# v DIR [ARG...]: run1, and when ARGs say -crl_check, run1 again with
# -crl_check_all in its place and the root's CRL added when the case has
# one (every case under the main root gets its clean CRL as root.crl.pem).
v() {
  local dir=$1 a all=() swapped=""; shift
  run1 "$dir" "$@"
  for a; do
    if [ "$a" = -crl_check ]; then all+=(-crl_check_all); swapped=1; else all+=("$a"); fi
  done
  if [ -z "$swapped" ]; then return; fi
  if [ -f "$top/revocation/$dir/root.crl.pem" ] && [[ " ${all[*]} " != *" root.crl.pem "* ]]; then
    all+=(-CRLfile root.crl.pem)
  fi
  run1 "$dir" "${all[@]}"
}
both() { local dir=$1; shift; v "$dir" -crl_check "$@"; }
crls() { local c; for c in "$@"; do printf -- '-CRLfile %s.crl.pem ' "$c"; done; }

# The main Ed25519 chain: root, int (serial 2), leaf (serial 4).
cert root ED25519:10 - root serial=1
cert int ED25519:20 root ca serial=2
cert leaf ED25519:30 int leaf serial=4
cert leaf-exp ED25519:30 int leaf serial=4 na=20260301000000Z
cert leaf-crit ED25519:30 int leaf-crit serial=4
cert leaf-dp ED25519:30 int leaf-dp serial=4
cert leaf-fresh ED25519:30 int leaf-fresh serial=4
cert other ED25519:40 - root serial=1
cert int-other-key ED25519:50 - ca-noku serial=9 subj=/CN=int
cert int-alt ED25519:55 root ca serial=6 subj=/CN=int
cert int2 ED25519:60 root ca-nocrlsign serial=3
cert leaf2 ED25519:30 int2 leaf serial=4
cert int-noku ED25519:70 root ca-noku serial=3
cert leaf3 ED25519:30 int-noku leaf serial=4
cert int-nc ED25519:80 root ca-nc serial=5
cert leaf-nc ED25519:30 int-nc leaf serial=4
o x509 -in "$tmp/certs/leaf.pem" -outform DER -out "$tmp/leaf.der"
python3 -I -c 'import sys; d=bytearray(open(sys.argv[1],"rb").read()); d[-1]^=1; open(sys.argv[2],"wb").write(d)' "$tmp/leaf.der" "$tmp/leafbad.der"
o x509 -inform DER -in "$tmp/leafbad.der" -out "$tmp/certs/leaf-badsig.pem"
keyof[leaf-badsig]=${keyof[leaf]}; algof[leaf-badsig]=ED25519

gencrl "$tmp/int.pem" int ""
gencrl "$tmp/int-rev.pem" int "4"
gencrl "$tmp/int-rev-kc.pem" int "4:keyCompromise"
gencrl "$tmp/int-hold.pem" int "4:certificateHold"
gencrl "$tmp/int-remove.pem" int "4:removeFromCRL"
gencrl "$tmp/int-other.pem" int "5 6"
gencrl "$tmp/root.pem" root ""
gencrl "$tmp/root-rev.pem" root "2"
gencrl "$tmp/root-rev1.pem" root "1"
gencrl "$tmp/int-exp.pem" int "" "$nb" 20260201000000Z
gencrl "$tmp/int-exp-rev.pem" int "4" "$nb" 20260201000000Z
gencrl "$tmp/int-nyv-rev.pem" int "4" 20270101000000Z "$na"
gencrl "$tmp/int-nyv.pem" int "" 20270101000000Z "$na"
gencrl "$tmp/int-at-this.pem" int "4" 20260601000000Z "$na"
gencrl "$tmp/int-at-next.pem" int "4" "$nb" 20260601000000Z
gencrl "$tmp/int-before-next.pem" int "4" "$nb" 20260531235959Z
gencrl "$tmp/int-crit.pem" int "4" "$nb" "$na" "1.2.3.4=critical,DER:0500"
gencrl "$tmp/int-crit0.pem" int "" "$nb" "$na" "1.2.3.4=critical,DER:0500"
gencrl "$tmp/int-crit-exp.pem" int "4" "$nb" 20260201000000Z "1.2.3.4=critical,DER:0500"
gencrl "$tmp/int-crit-nyv.pem" int "4" 20270101000000Z "$na" "1.2.3.4=critical,DER:0500"
craft "$tmp/int-crit-number.pem" int "{'version':1,'this':'260101000000Z','next':'360101000000Z','entries':[],'exts':[('0603551d14',True,'020101')]}"
gencrl "$tmp/int-crit-akid.pem" int "" "$nb" "$na" "authorityKeyIdentifier=critical,keyid:always"
gencrl "$tmp/int-crit-fresh.pem" int "" "$nb" "$na" "freshestCRL=critical,URI:http://crl.example/d.crl"
gencrl "$tmp/int-crit-idp.pem" int "4" "$nb" "$na" "issuingDistributionPoint=critical,@idp" "[idp]" "onlyuser=TRUE"
gencrl "$tmp/int-idp-ca.pem" int "4" "$nb" "$na" "issuingDistributionPoint=critical,@idp" "[idp]" "onlyCA=TRUE"
gencrl "$tmp/int-idp-ca-exp.pem" int "4" "$nb" 20260201000000Z "issuingDistributionPoint=critical,@idp" "[idp]" "onlyCA=TRUE"
gencrl "$tmp/int-idp-ca-crit.pem" int "4" "$nb" "$na" "1.2.3.4=critical,DER:0500" "issuingDistributionPoint=critical,@idp" "[idp]" "onlyCA=TRUE"
gencrl "$tmp/int-idp-aa.pem" int "" "$nb" "$na" "issuingDistributionPoint=critical,@idp" "[idp]" "onlyAA=TRUE"
gencrl "$tmp/root-idp-user.pem" root "" "$nb" "$na" "issuingDistributionPoint=critical,@idp" "[idp]" "onlyuser=TRUE"
gencrl "$tmp/root-idp-ca.pem" root "" "$nb" "$na" "issuingDistributionPoint=critical,@idp" "[idp]" "onlyCA=TRUE"
gencrl "$tmp/int-idp-dp.pem" int "" "$nb" "$na" "issuingDistributionPoint=critical,@idp" "[idp]" "fullname=URI:http://crl.example/a.crl"
gencrl "$tmp/int-idp-dp-other.pem" int "" "$nb" "$na" "issuingDistributionPoint=critical,@idp" "[idp]" "fullname=URI:http://crl.example/b.crl"
gencrl "$tmp/int-idp-indirect.pem" int "" "$nb" "$na" "issuingDistributionPoint=critical,@idp" "[idp]" "indirectCRL=TRUE"
gencrl "$tmp/int-some.pem" int "" "$nb" "$na" "issuingDistributionPoint=critical,@idp" "[idp]" "onlysomereasons=keyCompromise,CACompromise"
gencrl "$tmp/int-some-rev.pem" int "4:keyCompromise" "$nb" "$na" "issuingDistributionPoint=critical,@idp" "[idp]" "onlysomereasons=keyCompromise,CACompromise"
gencrl "$tmp/int-rest.pem" int "" "$nb" "$na" "issuingDistributionPoint=critical,@idp" "[idp]" "onlysomereasons=affiliationChanged,superseded,cessationOfOperation,certificateHold,privilegeWithdrawn,AACompromise"
gencrl "$tmp/int-all-listed.pem" int "" "$nb" "$na" "issuingDistributionPoint=critical,@idp" "[idp]" "onlysomereasons=keyCompromise,CACompromise,affiliationChanged,superseded,cessationOfOperation,certificateHold,privilegeWithdrawn,AACompromise"
gencrl "$tmp/int-newer-clean.pem" int "" 20260201000000Z "$na"
gencrl "$tmp/other.pem" other "4"
gencrl "$tmp/int-other-key.pem" int-other-key "4"
gencrl "$tmp/int-other-key-akid.pem" int-other-key "4" "$nb" "$na" "authorityKeyIdentifier=keyid:always"
gencrl "$tmp/int-alt-rev.pem" int-alt "4" "$nb" "$na" "authorityKeyIdentifier=keyid:always"
gencrl "$tmp/int2.pem" int2 ""
gencrl "$tmp/int2-rev.pem" int2 "4"
gencrl "$tmp/int2-exp.pem" int2 "4" "$nb" 20260201000000Z
gencrl "$tmp/int2-crit.pem" int2 "4" "$nb" "$na" "1.2.3.4=critical,DER:0500"
gencrl "$tmp/int-noku.pem" int-noku "4"
gencrl "$tmp/int-nc-rev.pem" int-nc "4"
cp "$tmp/int-rev.pem" "$tmp/int-badsig-src.pem"
o crl -in "$tmp/int-rev.pem" -badsig -out "$tmp/int-badsig.pem"
crlnote[$tmp/int-badsig.pem]="openssl crl -badsig of: ${crlnote[$tmp/int-rev.pem]}"
o crl -in "$tmp/int.pem" -badsig -out "$tmp/int-badsig0.pem"
crlnote[$tmp/int-badsig0.pem]="openssl crl -badsig of: ${crlnote[$tmp/int.pem]}"
o crl -in "$tmp/int-exp-rev.pem" -badsig -out "$tmp/int-exp-badsig.pem"
crlnote[$tmp/int-exp-badsig.pem]="openssl crl -badsig of: ${crlnote[$tmp/int-exp-rev.pem]}"
o crl -in "$tmp/int-crit.pem" -badsig -out "$tmp/int-crit-badsig.pem"
crlnote[$tmp/int-crit-badsig.pem]="openssl crl -badsig of: ${crlnote[$tmp/int-crit.pem]}"
o crl -in "$tmp/int-idp-ca.pem" -badsig -out "$tmp/int-idp-ca-badsig.pem"
crlnote[$tmp/int-idp-ca-badsig.pem]="openssl crl -badsig of: ${crlnote[$tmp/int-idp-ca.pem]}"
o crl -in "$tmp/int2-rev.pem" -badsig -out "$tmp/int2-badsig.pem"
crlnote[$tmp/int2-badsig.pem]="openssl crl -badsig of: ${crlnote[$tmp/int2-rev.pem]}"
craft "$tmp/int-entry-crit.pem" int "{'version':1,'this':'260101000000Z','next':'360101000000Z','entries':[(4,'260301000000Z',[('06032a0304',True,'0500')])],'exts':None}"
craft "$tmp/int-entry-crit-other.pem" int "{'version':1,'this':'260101000000Z','next':'360101000000Z','entries':[(5,'260301000000Z',[('06032a0304',True,'0500')])],'exts':None}"
craft "$tmp/int-entry-noncrit.pem" int "{'version':1,'this':'260101000000Z','next':'360101000000Z','entries':[(5,'260301000000Z',[('06032a0304',False,'0500')])],'exts':None}"
craft "$tmp/int-entry-reason-crit.pem" int "{'version':1,'this':'260101000000Z','next':'360101000000Z','entries':[(5,'260301000000Z',[('0603551d15',True,'0a0101')])],'exts':None}"
craft "$tmp/int-entry-issuer-crit.pem" int "{'version':1,'this':'260101000000Z','next':'360101000000Z','entries':[(5,'260301000000Z',[('0603551d1d',True,'3010a40e300c310a300806035504030c0178')])],'exts':[('0603551d1c',True,'30038401ff')]}"
craft "$tmp/int-no-next.pem" int "{'version':1,'this':'260101000000Z','next':None,'entries':[(4,'260301000000Z',None)],'exts':None}"
craft "$tmp/int-empty-list.pem" int "{'version':1,'this':'260101000000Z','next':'360101000000Z','entries':[],'empty_list':True,'exts':[('0603551d14',False,'020101')]}"
craft "$tmp/int-reason-bad.pem" int "{'version':1,'this':'260101000000Z','next':'360101000000Z','entries':[(4,'260301000000Z',[('0603551d15',False,'0101ff')])],'exts':None}"
craft "$tmp/int-future.pem" int "{'version':None,'this':'260101000000Z','next':'360101000000Z','entries':[(4,'270301000000Z',None)],'exts':None}"
# Delta CRLs: N is cRLNumber, D the deltaCRLIndicator, F a freshestCRL.
N=0603551d14; D=0603551d1b; F=0603551d2e
FV=$(python3 -I -c '
uri = b"http://crl.example/delta.crl"
t = lambda tag, body: bytes([tag, len(body)]) + body
print(t(0x30, t(0x30, t(0xA0, t(0xA0, t(0x86, uri))))).hex())')
base() { craft "$tmp/$1.pem" int "{'version':1,'this':'$2','next':'$3','entries':[$4],'exts':[$5]}"; }
base base1 260101000000Z 360101000000Z "" "('$N',False,'020101')"
base base1f 260101000000Z 360101000000Z "" "('$N',False,'020101'),('$F',False,'$FV')"
base base1f-rev 260101000000Z 360101000000Z "(4,'260301000000Z',None)" "('$N',False,'020101'),('$F',False,'$FV')"
base base1f-exp 260101000000Z 260201000000Z "" "('$N',False,'020101'),('$F',False,'$FV')"
base base1f-crit 260101000000Z 360101000000Z "" "('$N',False,'020101'),('$F',False,'$FV'),('06032a0304',True,'0500')"
base base0f 260101000000Z 360101000000Z "" "('$F',False,'$FV')"
base base3f 260101000000Z 360101000000Z "" "('$N',False,'020103'),('$F',False,'$FV')"
base d2 260201000000Z 360101000000Z "(4,'260301000000Z',None)" "('$N',False,'020102'),('$D',True,'020101')"
base d2-remove 260201000000Z 360101000000Z "(4,'260301000000Z',[('0603551d15',False,'0a0108')])" "('$N',False,'020102'),('$D',True,'020101')"
base d2-base5 260201000000Z 360101000000Z "(4,'260301000000Z',None)" "('$N',False,'020106'),('$D',True,'020105')"
base d2-exp 260201000000Z 260301000000Z "(4,'260301000000Z',None)" "('$N',False,'020102'),('$D',True,'020101')"
base d2-exp0 260201000000Z 260301000000Z "" "('$N',False,'020102'),('$D',True,'020101')"
base d2-nyv 270201000000Z 360101000000Z "(4,'260301000000Z',None)" "('$N',False,'020102'),('$D',True,'020101')"
base d2-nonum 260201000000Z 360101000000Z "(4,'260301000000Z',None)" "('$D',True,'020101')"
base d2-crit 260201000000Z 360101000000Z "(4,'260301000000Z',None)" "('$N',False,'020102'),('$D',True,'020101'),('06032a0304',True,'0500')"
base d3 260301000000Z 360101000000Z "" "('$N',False,'020103'),('$D',True,'020101')"
base d3-crit 260301000000Z 360101000000Z "" "('$N',False,'020103'),('$D',True,'020101'),('06032a0304',True,'0500')"
o crl -in "$tmp/d2.pem" -badsig -out "$tmp/d2-badsig.pem"
crlnote[$tmp/d2-badsig.pem]="openssl crl -badsig of: ${crlnote[$tmp/d2.pem]}"
o crl -in "$tmp/base1f-rev.pem" -badsig -out "$tmp/base1f-badsig.pem"
crlnote[$tmp/base1f-badsig.pem]="openssl crl -badsig of: ${crlnote[$tmp/base1f-rev.pem]}"

# basic
mkcase basic/good root int leaf int="$tmp/int.pem" root="$tmp/root.pem"
both basic/good $(crls int root)
mkcase basic/leaf-revoked root int leaf int="$tmp/int-rev.pem" root="$tmp/root.pem"
both basic/leaf-revoked $(crls int root)
mkcase basic/int-revoked root int leaf int="$tmp/int.pem" root="$tmp/root-rev.pem"
both basic/int-revoked $(crls int root)
mkcase basic/both-revoked root int leaf int="$tmp/int-rev.pem" root="$tmp/root-rev.pem"
both basic/both-revoked $(crls int root)
mkcase basic/no-crl root int leaf
both basic/no-crl
mkcase basic/no-root-crl root int leaf int="$tmp/int.pem"
both basic/no-root-crl $(crls int)
mkcase basic/root-revoked-itself root int leaf int="$tmp/int.pem" root="$tmp/root-rev1.pem"
both basic/root-revoked-itself $(crls int root)
mkcase basic/other-serials root int leaf int="$tmp/int-other.pem" root="$tmp/root.pem"
both basic/other-serials $(crls int root)
mkcase basic/hold root int leaf int="$tmp/int-hold.pem"
v basic/hold -crl_check $(crls int)
mkcase basic/remove-from-crl root int leaf int="$tmp/int-remove.pem"
v basic/remove-from-crl -crl_check $(crls int)
mkcase basic/key-compromise root int leaf int="$tmp/int-rev-kc.pem"
v basic/key-compromise -crl_check $(crls int)
mkcase basic/revoked-after-time root int leaf int="$tmp/int-future.pem"
v basic/revoked-after-time -crl_check $(crls int)
mkcase basic/v1-crl root int leaf int="$tmp/int-rev.pem"
v basic/v1-crl -crl_check $(crls int)
mkcase basic/no-next-update root int leaf int="$tmp/int-no-next.pem"
v basic/no-next-update -crl_check $(crls int)
mkcase basic/empty-list root int leaf int="$tmp/int-empty-list.pem"
v basic/empty-list -crl_check $(crls int)
mkcase basic/reason-undecodable root int leaf int="$tmp/int-reason-bad.pem"
v basic/reason-undecodable -crl_check $(crls int)
mkcase basic/root-target root "" root root="$tmp/root-rev1.pem"
both basic/root-target $(crls root)
# time
mkcase time/expired root int leaf int="$tmp/int-exp.pem"
v time/expired -crl_check $(crls int)
mkcase time/expired-revoked root int leaf int="$tmp/int-exp-rev.pem"
v time/expired-revoked -crl_check $(crls int)
mkcase time/not-yet-valid root int leaf int="$tmp/int-nyv.pem"
v time/not-yet-valid -crl_check $(crls int)
mkcase time/not-yet-valid-revoked root int leaf int="$tmp/int-nyv-rev.pem"
v time/not-yet-valid-revoked -crl_check $(crls int)
mkcase time/expired-and-leaf-expired root int leaf-exp int="$tmp/int-exp.pem"
v time/expired-and-leaf-expired -crl_check $(crls int)
mkcase time/at-this-update root int leaf int="$tmp/int-at-this.pem"
v time/at-this-update -crl_check $(crls int)
v time/at-this-update -crl_check -attime 1780271999 $(crls int)
mkcase time/at-next-update root int leaf int="$tmp/int-at-next.pem"
v time/at-next-update -crl_check $(crls int)
v time/at-next-update -crl_check -attime 1780272001 $(crls int)
mkcase time/no-check-time root int leaf int="$tmp/int-exp-rev.pem"
v time/no-check-time -crl_check -no_check_time $(crls int)
mkcase time/no-check-time-leaf root int leaf-exp int="$tmp/int.pem"
v time/no-check-time-leaf -crl_check -no_check_time $(crls int)
# select: which of several CRLs is used
mkcase select/expired-then-valid root int leaf a="$tmp/int-exp-rev.pem" b="$tmp/int.pem"
v select/expired-then-valid -crl_check $(crls a b)
v select/expired-then-valid -crl_check $(crls b a)
mkcase select/critical-then-valid root int leaf a="$tmp/int-crit.pem" b="$tmp/int.pem"
v select/critical-then-valid -crl_check $(crls a b)
v select/critical-then-valid -crl_check $(crls b a)
mkcase select/badsig-then-valid root int leaf a="$tmp/int-badsig0.pem" b="$tmp/int.pem"
v select/badsig-then-valid -crl_check $(crls a b)
v select/badsig-then-valid -crl_check $(crls b a)
mkcase select/scope-then-valid root int leaf a="$tmp/int-idp-ca.pem" b="$tmp/int.pem"
v select/scope-then-valid -crl_check $(crls a b)
mkcase select/not-yet-valid-or-expired root int leaf a="$tmp/int-nyv-rev.pem" b="$tmp/int-exp.pem"
v select/not-yet-valid-or-expired -crl_check $(crls a b)
v select/not-yet-valid-or-expired -crl_check $(crls b a)
mkcase select/critical-or-expired root int leaf a="$tmp/int-crit.pem" b="$tmp/int-exp.pem"
v select/critical-or-expired -crl_check $(crls a b)
mkcase select/scope-or-expired root int leaf a="$tmp/int-idp-ca.pem" b="$tmp/int-exp.pem"
v select/scope-or-expired -crl_check $(crls a b)
mkcase select/newer-wins root int leaf a="$tmp/int-rev.pem" b="$tmp/int-newer-clean.pem"
v select/newer-wins -crl_check $(crls a b)
v select/newer-wins -crl_check $(crls b a)
mkcase select/same-time-first-wins root int leaf a="$tmp/int-rev.pem" b="$tmp/int.pem"
v select/same-time-first-wins -crl_check $(crls a b)
v select/same-time-first-wins -crl_check $(crls b a)
# order: two failures in one check
mkcase order/critical-expired root int leaf a="$tmp/int-crit-exp.pem"
v order/critical-expired -crl_check $(crls a)
mkcase order/scope-expired root int leaf a="$tmp/int-idp-ca-exp.pem"
v order/scope-expired -crl_check $(crls a)
mkcase order/critical-scope root int leaf a="$tmp/int-idp-ca-crit.pem"
v order/critical-scope -crl_check $(crls a)
mkcase order/critical-badsig root int leaf a="$tmp/int-crit-badsig.pem"
v order/critical-badsig -crl_check $(crls a)
mkcase order/scope-badsig root int leaf a="$tmp/int-idp-ca-badsig.pem"
v order/scope-badsig -crl_check $(crls a)
mkcase order/expired-badsig root int leaf a="$tmp/int-exp-badsig.pem"
v order/expired-badsig -crl_check $(crls a)
mkcase order/not-yet-valid-critical root int leaf a="$tmp/int-crit-nyv.pem"
v order/not-yet-valid-critical -crl_check $(crls a)
for c in exp crit badsig; do
  mkcase "order/no-crl-sign-$c" root int2 leaf2 a="$tmp/int2-$c.pem"
  v "order/no-crl-sign-$c" -crl_check $(crls a)
done
mkcase order/purpose-revoked root int leaf a="$tmp/int-rev.pem"
v order/purpose-revoked -crl_check -purpose smimesign $(crls a)
v order/purpose-revoked -crl_check -purpose smimesign -crl_check
mkcase order/critical-cert-revoked root int leaf-crit a="$tmp/int-rev.pem"
v order/critical-cert-revoked -crl_check $(crls a)
mkcase order/hostname-revoked root int leaf a="$tmp/int-rev.pem"
v order/hostname-revoked -crl_check -verify_hostname other.example $(crls a)
mkcase order/expired-leaf-revoked root int leaf-exp a="$tmp/int-rev.pem"
v order/expired-leaf-revoked -crl_check $(crls a)
mkcase order/badsig-leaf-revoked root int leaf-badsig a="$tmp/int-rev.pem"
v order/badsig-leaf-revoked -crl_check $(crls a)
mkcase order/name-constraints-revoked root int-nc leaf-nc a="$tmp/int-nc-rev.pem"
v order/name-constraints-revoked -crl_check $(crls a)
mkcase order/expired-crl-purpose root int leaf a="$tmp/int-exp-rev.pem"
v order/expired-crl-purpose -crl_check -purpose smimesign $(crls a)
# issuer: whose CRL it is
mkcase issuer/other-key-no-akid root int leaf a="$tmp/int-other-key.pem"
v issuer/other-key-no-akid -crl_check $(crls a)
mkcase issuer/other-key-akid root int leaf a="$tmp/int-other-key-akid.pem"
v issuer/other-key-akid -crl_check $(crls a)
mkcase issuer/alternate-key root "int int-alt" leaf a="$tmp/int-alt-rev.pem"
v issuer/alternate-key -crl_check $(crls a)
v issuer/alternate-key -crl_check -extended_crl $(crls a)
mkcase issuer/alternate-key-unvalidated root "int int-other-key" leaf a="$tmp/int-other-key-akid.pem"
v issuer/alternate-key-unvalidated -crl_check -extended_crl $(crls a)
mkcase issuer/unrelated root int leaf a="$tmp/other.pem"
v issuer/unrelated -crl_check $(crls a)
mkcase issuer/no-crl-sign root int2 leaf2 a="$tmp/int2.pem"
both issuer/no-crl-sign $(crls a)
mkcase issuer/no-key-usage root int-noku leaf3 a="$tmp/int-noku.pem"
v issuer/no-key-usage -crl_check $(crls a)
mkcase issuer/leaf-anchor-no-issuer leaf "" leaf a="$tmp/int-rev.pem"
v issuer/leaf-anchor-no-issuer -crl_check -partial_chain $(crls a)
mkcase issuer/leaf-anchor-issuer-untrusted leaf int leaf a="$tmp/int-rev.pem"
v issuer/leaf-anchor-issuer-untrusted -crl_check -partial_chain $(crls a)
mkcase issuer/leaf-anchor-issuer-clean leaf int leaf a="$tmp/int.pem"
v issuer/leaf-anchor-issuer-clean -crl_check -partial_chain $(crls a)
mkcase issuer/int-anchor int "" leaf a="$tmp/int.pem" b="$tmp/root-rev.pem"
both issuer/int-anchor -partial_chain $(crls a b)
# crit: critical extensions
for c in crit0 crit-number crit-akid crit-fresh crit-idp entry-crit entry-crit-other entry-noncrit entry-reason-crit entry-issuer-crit; do
  mkcase "crit/$c" root int leaf a="$tmp/int-$c.pem"
  v "crit/$c" -crl_check $(crls a)
done
v crit/entry-issuer-crit -crl_check -extended_crl $(crls a)
mkcase crit/ignore-critical root int leaf a="$tmp/int-crit.pem"
v crit/ignore-critical -crl_check -ignore_critical $(crls a)
v crit/ignore-critical -crl_check $(crls a)
# scope: the issuing distribution point
mkcase scope/only-ca-on-leaf root int leaf a="$tmp/int-idp-ca.pem"
v scope/only-ca-on-leaf -crl_check $(crls a)
mkcase scope/only-attribute root int leaf a="$tmp/int-idp-aa.pem"
v scope/only-attribute -crl_check $(crls a)
mkcase scope/only-user-on-ca root int leaf int="$tmp/int.pem" root="$tmp/root-idp-user.pem"
v scope/only-user-on-ca -crl_check_all $(crls int root)
mkcase scope/only-ca-on-ca root int leaf int="$tmp/int.pem" root="$tmp/root-idp-ca.pem"
v scope/only-ca-on-ca -crl_check_all $(crls int root)
mkcase scope/dp-match root int leaf-dp a="$tmp/int-idp-dp.pem"
v scope/dp-match -crl_check $(crls a)
mkcase scope/dp-mismatch root int leaf-dp a="$tmp/int-idp-dp-other.pem"
v scope/dp-mismatch -crl_check $(crls a)
mkcase scope/dp-but-certificate-has-none root int leaf a="$tmp/int-idp-dp.pem"
v scope/dp-but-certificate-has-none -crl_check $(crls a)
mkcase scope/indirect root int leaf a="$tmp/int-idp-indirect.pem"
v scope/indirect -crl_check $(crls a)
v scope/indirect -crl_check -extended_crl $(crls a)
# reasons: onlySomeReasons
mkcase reasons/some root int leaf a="$tmp/int-some.pem"
v reasons/some -crl_check $(crls a)
v reasons/some -crl_check -extended_crl $(crls a)
mkcase reasons/some-and-rest root int leaf a="$tmp/int-some.pem" b="$tmp/int-rest.pem"
v reasons/some-and-rest -crl_check $(crls a b)
v reasons/some-and-rest -crl_check -extended_crl $(crls a b)
mkcase reasons/all-listed root int leaf a="$tmp/int-all-listed.pem"
v reasons/all-listed -crl_check $(crls a)
v reasons/all-listed -crl_check -extended_crl $(crls a)
mkcase reasons/some-revoked root int leaf a="$tmp/int-some-rev.pem"
v reasons/some-revoked -crl_check -extended_crl $(crls a)
mkcase reasons/some-and-full root int leaf a="$tmp/int-some.pem" b="$tmp/int-rev.pem"
v reasons/some-and-full -crl_check -extended_crl $(crls a b)
# delta: -use_deltas
dcase() { local name=$1 leaf=$2; shift 2; mkcase "delta/$name" root int "$leaf" "$@"; }
dcase base-and-delta leaf a="$tmp/base1f.pem" b="$tmp/d2.pem"
v delta/base-and-delta -crl_check $(crls a b)
v delta/base-and-delta -crl_check -use_deltas $(crls a b)
dcase no-freshest leaf a="$tmp/base1.pem" b="$tmp/d2.pem"
v delta/no-freshest -crl_check -use_deltas $(crls a b)
dcase certificate-freshest leaf-fresh a="$tmp/base1.pem" b="$tmp/d2.pem"
v delta/certificate-freshest -crl_check -use_deltas $(crls a b)
dcase remove leaf a="$tmp/base1f-rev.pem" b="$tmp/d2-remove.pem"
v delta/remove -crl_check -use_deltas $(crls a b)
v delta/remove -crl_check $(crls a b)
dcase base-too-old leaf a="$tmp/base1f.pem" b="$tmp/d2-base5.pem"
v delta/base-too-old -crl_check -use_deltas $(crls a b)
dcase base-too-new leaf a="$tmp/base3f.pem" b="$tmp/d2.pem"
v delta/base-too-new -crl_check -use_deltas $(crls a b)
dcase delta-expired leaf a="$tmp/base1f.pem" b="$tmp/d2-exp.pem"
v delta/delta-expired -crl_check -use_deltas $(crls a b)
dcase delta-not-yet-valid leaf a="$tmp/base1f.pem" b="$tmp/d2-nyv.pem"
v delta/delta-not-yet-valid -crl_check -use_deltas $(crls a b)
dcase base-expired leaf a="$tmp/base1f-exp.pem" b="$tmp/d2.pem"
v delta/base-expired -crl_check -use_deltas $(crls a b)
dcase both-expired leaf a="$tmp/base1f-exp.pem" b="$tmp/d2-exp.pem"
v delta/both-expired -crl_check -use_deltas $(crls a b)
dcase both-stale-empty leaf a="$tmp/base1f-exp.pem" b="$tmp/d2-exp0.pem"
v delta/both-stale-empty -crl_check -use_deltas $(crls a b)
dcase expired-and-not-yet-valid leaf a="$tmp/base1f-exp.pem" b="$tmp/d2-nyv.pem"
v delta/expired-and-not-yet-valid -crl_check -use_deltas $(crls a b)
dcase delta-no-number leaf a="$tmp/base1f.pem" b="$tmp/d2-nonum.pem"
v delta/delta-no-number -crl_check -use_deltas $(crls a b)
dcase base-no-number leaf a="$tmp/base0f.pem" b="$tmp/d2.pem"
v delta/base-no-number -crl_check -use_deltas $(crls a b)
dcase delta-badsig leaf a="$tmp/base1f.pem" b="$tmp/d2-badsig.pem"
v delta/delta-badsig -crl_check -use_deltas $(crls a b)
dcase base-badsig leaf a="$tmp/base1f-badsig.pem" b="$tmp/d2-crit.pem"
v delta/base-badsig -crl_check -use_deltas $(crls a b)
dcase delta-critical leaf a="$tmp/base1f.pem" b="$tmp/d2-crit.pem"
v delta/delta-critical -crl_check -use_deltas $(crls a b)
dcase base-critical-delta-revokes leaf a="$tmp/base1f-crit.pem" b="$tmp/d2.pem"
v delta/base-critical-delta-revokes -crl_check -use_deltas $(crls a b)
dcase base-critical-delta-empty leaf a="$tmp/base1f-crit.pem" b="$tmp/d3.pem"
v delta/base-critical-delta-empty -crl_check -use_deltas $(crls a b)
dcase base-revokes-delta-critical leaf a="$tmp/base1f-rev.pem" b="$tmp/d3-crit.pem"
v delta/base-revokes-delta-critical -crl_check -use_deltas $(crls a b)
dcase delta-alone leaf b="$tmp/d2.pem"
v delta/delta-alone -crl_check -use_deltas $(crls b)
dcase delta-alone-freshest leaf-fresh b="$tmp/d2.pem"
v delta/delta-alone-freshest -crl_check -use_deltas $(crls b)
dcase two-deltas leaf a="$tmp/base1f.pem" b="$tmp/d2.pem" c="$tmp/d3.pem"
v delta/two-deltas -crl_check -use_deltas $(crls a b c)
v delta/two-deltas -crl_check -use_deltas $(crls a c b)
dcase base-revokes-empty-delta leaf a="$tmp/base1f-rev.pem" c="$tmp/d3.pem"
v delta/base-revokes-empty-delta -crl_check -use_deltas $(crls a c)
# sources: -CAfile and -CApath CRLs
mkcase sources/cafile-crl root int leaf
cat "$tmp/int-rev.pem" >> "$top/revocation/sources/cafile-crl/trusted.pem"
v sources/cafile-crl -crl_check
mkcase sources/crlfile-before-cafile root int leaf a="$tmp/int.pem"
cat "$tmp/int-rev.pem" >> "$top/revocation/sources/crlfile-before-cafile/trusted.pem"
v sources/crlfile-before-cafile -crl_check $(crls a)
mkcase sources/cafile-before-crlfile root int leaf a="$tmp/int-rev.pem"
cat "$tmp/int.pem" >> "$top/revocation/sources/cafile-before-crlfile/trusted.pem"
v sources/cafile-before-crlfile -crl_check $(crls a)
for c in capath capath-two; do
  mkcase "sources/$c" "" int leaf
  d=$top/revocation/sources/$c
  mkdir -p "$d/capath"
  cp "$tmp/certs/root.pem" "$d/capath/root.pem"
  if [ "$c" = capath ]; then cp "$tmp/int-rev.pem" "$d/capath/a.crl"; else cp "$tmp/int.pem" "$d/capath/a.crl"; cp "$tmp/int-rev.pem" "$d/capath/b.crl"; fi
  o rehash "$d/capath" 2> /dev/null
  for f in "$d/capath"/*; do
    if [ -L "$f" ]; then cp --remove-destination "$(readlink -f "$f")" "$f"; fi
    log "$f" "openssl rehash of the folder (links copied as files)"
  done
  v "sources/$c" -crl_check
done
# review: the fix round's cases. Deltas whose deltaCRLIndicator or complete
# CRL's number is negative (02 01 C8 is 200 written without its leading
# zero), deltas with another AKID or IDP or the same number, IDPs that break
# the profile, indirect CRLs' certificateIssuer, CRLs signed off the path by
# a CA that only shares the issuer's name, -CAfile CRL blocks whose version
# field RFC 5280 does not allow, and one that does not decode.
skid() { o x509 -in "$tmp/certs/$1.pem" -noout -ext subjectKeyIdentifier | tail -1 | tr -d ' :\n'; }
# gns ITEM...: GeneralNames DER in hex; ITEM is dir:CN for a directoryName
# CN=CN (UTF8String) or uri:TEXT.
gns() {
  python3 -I -c '
import sys
def t(tag, body):
    n = len(body)
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x81, n])) + body
out = b""
for item in sys.argv[1:]:
    kind, _, text = item.partition(":")
    if kind == "dir":
        name = t(0x30, t(0x31, t(0x30, bytes.fromhex("0603550403") + t(0x0C, text.encode()))))
        out += t(0xA4, name)
    else:
        out += t(0x86, text.encode())
print(t(0x30, out).hex())' "$@"
}
A=0603551d23; I=0603551d1d; P=0603551d1c; R=0603551d15
akid() { printf '30168014%s' "$(skid "$1")"; }
cert int-namesake ED25519:90 - root serial=7 subj=/CN=int
printf '[copy]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=%s\nauthorityKeyIdentifier=none\n' "$(skid int)" > "$tmp/copy.cnf"
cp "$tmp/copy.cnf" "$top/inputs/copy.cnf"
log "$top/inputs/copy.cnf" "the extension section of int-copy, a self-signed CN=int whose subjectKeyIdentifier is int's, written by the script"
cert int-copy ED25519:90 - copy serial=8 subj=/CN=int cnf="$tmp/copy.cnf"
cert root-b ED25519:95 - root serial=1 subj=/CN=rootB
cert int-b ED25519:96 root-b ca serial=21 subj=/CN=int
cert x ED25519:110 root ca serial=3 subj=/CN=X
cert leaf-x ED25519:30 int leaf-x serial=4
cert root-y ED25519:115 - root serial=1 subj=/CN=rootY
cert x-y ED25519:110 root-y ca serial=42 subj=/CN=X
T1=260101000000Z; T2=260201000000Z; T3=260301000000Z; NA=360101000000Z
rc() { craft "$tmp/$1.pem" "$2" "{'version':1,'this':'$3','next':'$NA','entries':[$4],'exts':[$5]}"; }
rc r-base200 int $T1 "(4,'$T3',None)" "('$N',False,'020200c8'),('$F',False,'$FV')"
rc r-delta-neg int $T3 "" "('$N',False,'020200c9'),('$D',True,'0201c8')"
rc r-base1 int $T1 "(4,'$T3',None)" "('$N',False,'020101')"
rc r-delta-ff int $T3 "" "('$N',False,'020102'),('$D',True,'0201ff')"
rc r-hold1f int $T1 "(4,'$T3',[('$R',False,'0a0106')])" "('$N',False,'020101'),('$F',False,'$FV')"
rc r-kc2f int $T1 "(4,'$T3',[('$R',False,'0a0101')])" "('$N',False,'020102'),('$F',False,'$FV')"
rc r-d2-remove-akid int $T2 "(4,'$T3',[('$R',False,'0a0108')])" "('$N',False,'020102'),('$D',True,'020101'),('$A',False,'$(akid int)')"
rc r-d2-remove-idp int $T2 "(4,'$T3',[('$R',False,'0a0108')])" "('$N',False,'020102'),('$D',True,'020101'),('$P',True,'30038101ff')"
rc r-d2-remove-same int $T2 "(4,'$T3',[('$R',False,'0a0108')])" "('$N',False,'020102'),('$D',True,'020101')"
rc r-neg-complete int $T1 "" "('$N',False,'0201c8'),('$F',False,'$FV')"
rc r-neg-delta int $T2 "(4,'$T3',None)" "('$N',False,'020200c9'),('$D',True,'0201c8')"
rc r-neg-delta-proper int $T2 "(4,'$T3',None)" "('$N',False,'020200c9'),('$D',True,'020101')"
rc r-idp-two-flags int $T1 "" "('$N',False,'020101'),('$P',True,'30068101ff8201ff')"
rc r-idp-empty int $T1 "" "('$N',False,'020101'),('$P',True,'3000')"
ind() { rc "$1" x $T1 "$2" "('$P',True,'30038401ff')"; }
ind r-x-second-dn "(4,'$T3',[('$I',True,'$(gns dir:other dir:int)')])"
ind r-x-uri-only "(17,'$T3',[('$I',True,'$(gns dir:int)')]),(4,'$T3',[('$I',True,'$(gns uri:http://other.example/)')])"
ind r-x-malformed "(17,'$T3',[('$I',True,'$(gns dir:int)')]),(4,'$T3',[('$I',True,'3003020105')])"
ind r-x-inherits-int "(17,'$T3',[('$I',True,'$(gns dir:int)')]),(4,'$T3',None)"
ind r-x-uri-ends-run "(17,'$T3',[('$I',True,'$(gns dir:int)')]),(18,'$T3',[('$I',True,'$(gns uri:http://other.example/)')]),(4,'$T3',None)"
rc r-xy x-y $T1 "" "('$P',True,'30038401ff')"
rc r-namesake int-namesake $T3 "" "('$N',False,'020101')"
rc r-namesake-akid int-namesake $T3 "" "('$N',False,'020102'),('$A',False,'$(akid int-namesake)')"
rc r-copy int-copy $T3 "" "('$N',False,'020101')"
rc r-copy-akid int-copy $T3 "" "('$N',False,'020101'),('$A',False,'$(akid int)')"
rc r-int-akid int $T1 "(4,'$T3',None)" "('$N',False,'020101'),('$A',False,'$(akid int)')"
rc r-intb-akid int-b $T3 "" "('$N',False,'020109'),('$A',False,'$(akid int-b)')"
craft "$tmp/r-v0.pem" int "{'version':0,'this':'$T1','next':'$NA','entries':[(4,'$T3',None)],'exts':None}"
craft "$tmp/r-v2.pem" int "{'version':2,'this':'$T1','next':'$NA','entries':[(4,'$T3',None)],'exts':[('$N',False,'020101')]}"
craft "$tmp/r-v1-ext.pem" int "{'version':None,'this':'$T1','next':'$NA','entries':[(4,'$T3',None)],'exts':[('$N',False,'020101')]}"
# Signed CRL numbers: a complete CRL putting the leaf on hold and a delta
# releasing it, numbers in hex DER: 200 is 020200c8, 0201c8 is -56.
sgn() { rc "$1-complete" int $T1 "(4,'$T3',[('$R',False,'0a0106')])" "('$N',False,'$2'),('$F',False,'$FV')"; rc "$1-delta" int $T2 "(4,'$T3',[('$R',False,'0a0108')])" "('$N',False,'$4'),('$D',True,'$3')"; }
sgn r-sgn-base-c8 020200c8 0201c8 020200c9
sgn r-sgn-base-ff 020200c8 0201ff 020200c9
sgn r-sgn-base-8000 020200c8 02028000 020200c9
sgn r-sgn-negative-applies 0201c8 02019c 0201ce
sgn r-sgn-negative-base-above 0201c8 0201ce 0201d8
sgn r-sgn-negative-number 020200c8 020200c8 0201c9
mkcase delta/negative-base-alone root int leaf a="$tmp/r-delta-neg.pem"
v delta/negative-base-alone -crl_check $(crls a)
mkcase delta/negative-base-after-base root int leaf a="$tmp/r-base200.pem" b="$tmp/r-delta-neg.pem"
v delta/negative-base-after-base -crl_check $(crls a b)
v delta/negative-base-after-base -crl_check -use_deltas $(crls a b)
mkcase delta/negative-base-minus-one root int leaf a="$tmp/r-base1.pem" b="$tmp/r-delta-ff.pem"
v delta/negative-base-minus-one -crl_check $(crls a b)
for c in other-akid:r-hold1f:akid other-idp:r-hold1f:idp same-number:r-kc2f:same; do
  IFS=: read -r name first delta <<< "$c"
  mkcase "delta/remove-$name" root int leaf a="$tmp/$first.pem" b="$tmp/r-d2-remove-$delta.pem"
  v "delta/remove-$name" -crl_check -use_deltas $(crls a b)
done
mkcase delta/negative-complete-number root int leaf a="$tmp/r-neg-complete.pem" b="$tmp/r-neg-delta.pem"
v delta/negative-complete-number -crl_check -use_deltas $(crls a b)
mkcase delta/negative-complete-number-proper-delta root int leaf a="$tmp/r-neg-complete.pem" b="$tmp/r-neg-delta-proper.pem"
v delta/negative-complete-number-proper-delta -crl_check -use_deltas $(crls a b)
for c in base-c8 base-ff base-8000 negative-applies negative-base-above negative-number; do
  mkcase "delta/signed-$c" root int leaf a="$tmp/r-sgn-$c-complete.pem" b="$tmp/r-sgn-$c-delta.pem"
  v "delta/signed-$c" -crl_check -use_deltas $(crls a b)
done
for c in two-flags empty; do
  mkcase "scope/idp-$c" root int leaf a="$tmp/r-idp-$c.pem"
  v "scope/idp-$c" -crl_check $(crls a)
done
for c in second-dn uri-only malformed inherits-int uri-ends-run; do
  mkcase "indirect/$c" root "int x" leaf-x a="$tmp/r-x-$c.pem"
  v "indirect/$c" -crl_check -extended_crl $(crls a)
done
mkcase indirect/x-under-other-anchor "root root-y" "int x-y" leaf-x a="$tmp/r-xy.pem"
run1 indirect/x-under-other-anchor -crl_check -extended_crl $(crls a)
mkcase anchor/namesake leaf int-namesake leaf a="$tmp/r-namesake.pem" b="$tmp/int-rev.pem"
v anchor/namesake -crl_check -partial_chain $(crls a b)
mkcase anchor/namesake-alone leaf int-namesake leaf a="$tmp/r-namesake.pem"
v anchor/namesake-alone -crl_check -partial_chain $(crls a)
mkcase anchor/key-id-copy leaf int-copy leaf a="$tmp/r-copy.pem" b="$tmp/int-rev.pem"
v anchor/key-id-copy -crl_check -partial_chain $(crls a b)
mkcase anchor/key-id-copy-akid leaf int-copy leaf a="$tmp/r-copy-akid.pem" b="$tmp/int-rev.pem"
v anchor/key-id-copy-akid -crl_check -partial_chain $(crls a b)
mkcase anchor/name-collision leaf int-b leaf a="$tmp/r-int-akid.pem" b="$tmp/r-intb-akid.pem"
v anchor/name-collision -crl_check -partial_chain $(crls a b)
mkcase anchor/name-collision-both leaf "int int-b" leaf a="$tmp/r-int-akid.pem" b="$tmp/r-intb-akid.pem"
v anchor/name-collision-both -crl_check -partial_chain $(crls a b)
mkcase issuer/namesake-akid-signs-clean root "int int-namesake" leaf a="$tmp/int-rev.pem" b="$tmp/r-namesake-akid.pem"
v issuer/namesake-akid-signs-clean -crl_check $(crls a b)
v issuer/namesake-akid-signs-clean -crl_check -extended_crl $(crls a b)
mkcase sources/cafile-version-0-crl root int leaf
cat "$tmp/r-v0.pem" >> "$top/revocation/sources/cafile-version-0-crl/trusted.pem"
run1 sources/cafile-version-0-crl
v sources/cafile-version-0-crl -crl_check
# A CRL the oracles read listed before a clean one of the same issuer and
# thisUpdate: the first is used, so skipping it would hide the revocation.
for c in v0 v2 v1-ext; do
  d=sources/cafile-crl-$c-then-clean
  mkcase "$d" "" int leaf
  cat "$tmp/r-$c.pem" "$tmp/certs/root.pem" "$tmp/int.pem" > "$top/revocation/$d/trusted.pem"
  log "$top/revocation/$d/trusted.pem" "cat of ${crlnote[$tmp/r-$c.pem]}; the certificate root; ${crlnote[$tmp/int.pem]}"
  run1 "$d" -crl_check
done
mkcase sources/cafile-undecodable-crl root int leaf
printf -- '-----BEGIN X509 CRL-----\nMAMCAQU=\n-----END X509 CRL-----\n' >> "$top/revocation/sources/cafile-undecodable-crl/trusted.pem"
run1 sources/cafile-undecodable-crl
# Second review: BER CRLs in a hashed directory and as -CRLfile, a CRL file
# that does not read, trust-settings anchors under -crl_check_all, the
# first path both oracles keep, and signed CRL numbers of mixed lengths.
# capdir CASE CRL...: CASE/capath holding the root, the root's CRL, and the
# CRLs given as int's .r0, .r1, ... (a "-" leaves a gap).
capdir() {
  local d=$top/revocation/$1 i=0 f; shift
  local rh ih
  rh=$(o x509 -subject_hash -noout -in "$tmp/certs/root.pem")
  ih=$(o x509 -subject_hash -noout -in "$tmp/certs/int.pem")
  mkdir -p "$d/capath"
  cp "$tmp/certs/root.pem" "$d/capath/$rh.0"
  log "$d/capath/$rh.0" "the certificate root, named by its subject hash"
  cp "$tmp/root.pem" "$d/capath/$rh.r0"
  log "$d/capath/$rh.r0" "${crlnote[$tmp/root.pem]}"
  for f; do
    if [ "$f" != - ]; then
      cp "$f" "$d/capath/$ih.r$i"
      log "$d/capath/$ih.r$i" "${crlnote[$f]:-a PEM block holding the DER 30 03 02 01 05, which is no CRL}"
    fi
    i=$((i + 1))
  done
}
rc r-clean1 int $T1 "" "('$N',False,'020101')"
rc r-rev2 int $T3 "(4,'$T3',None)" "('$N',False,'020102')"
rc r-rev1 int $T1 "(4,'$T3',None)" "('$N',False,'020101')"
craft "$tmp/r-vlong-rev2.pem" int "{'vlong':True,'this':'$T3','next':'$NA','entries':[(4,'$T3',None)],'exts':[('$N',False,'020102')]}"
craft "$tmp/r-vlong-clean2.pem" int "{'vlong':True,'this':'$T3','next':'$NA','entries':[],'exts':[('$N',False,'020102')]}"
craft "$tmp/r-indef-rev2.pem" int "{'version':1,'indefinite':True,'this':'$T3','next':'$NA','entries':[(4,'$T3',None)],'exts':[('$N',False,'020102')]}"
craft "$tmp/r-null-rev2.pem" int "{'version':1,'outer_alg':'300706032b65700500','this':'$T3','next':'$NA','entries':[(4,'$T3',None)],'exts':[('$N',False,'020102')]}"
craft "$tmp/r-inull-rev2.pem" int "{'version':1,'inner_alg':'300706032b65700500','this':'$T3','next':'$NA','entries':[(4,'$T3',None)],'exts':[('$N',False,'020102')]}"
craft "$tmp/r-bnull-clean2.pem" int "{'version':1,'inner_alg':'300706032b65700500','outer_alg':'300706032b65700500','this':'$T3','next':'$NA','entries':[],'exts':[('$N',False,'020102')]}"
printf -- '-----BEGIN X509 CRL-----\nMAMCAQU=\n-----END X509 CRL-----\n' > "$tmp/r-garbage.pem"
cat "$tmp/r-rev2.pem" "$tmp/r-garbage.pem" > "$tmp/r-rev2-garbage.pem"
crlnote[$tmp/r-rev2-garbage.pem]="cat of ${crlnote[$tmp/r-rev2.pem]}; then a PEM block holding the DER 30 03 02 01 05, which is no CRL"
for c in "der-clean-then-vlong-revoking r-clean1 r-vlong-rev2" "vlong-revoking-only r-vlong-rev2" \
  "der-clean-then-indefinite-revoking r-clean1 r-indef-rev2" "indefinite-revoking-only r-indef-rev2" \
  "vlong-clean-newer-der-revoking-older r-rev1 r-vlong-clean2" "der-clean-then-null-params-revoking r-clean1 r-null-rev2" \
  "der-clean-then-inner-null-params-revoking r-clean1 r-inull-rev2" "der-clean-then-null-params-both-clean r-clean1 r-bnull-clean2" \
  "revoking-then-undecodable-block-in-one-file r-rev2-garbage" "clean-then-undecodable r-clean1 r-garbage" \
  "undecodable-then-revoking r-garbage r-rev2"; do
  read -r name files <<< "$c"
  mkcase "capath/$name" "" int leaf
  args=()
  for f in $files; do args+=("$tmp/$f.pem"); done
  capdir "capath/$name" "${args[@]}"
  cp "$tmp/root.pem" "$top/revocation/capath/$name/root.crl.pem"
  log "$top/revocation/capath/$name/root.crl.pem" "${crlnote[$tmp/root.pem]}"
  v "capath/$name" -crl_check
done
mkcase sources/crlfile-ber root int leaf a="$tmp/r-vlong-rev2.pem" b="$tmp/r-indef-rev2.pem"
v sources/crlfile-ber -crl_check $(crls a)
v sources/crlfile-ber -crl_check $(crls b)
# int trusted for serverAuth by its trust settings, not self-signed: the
# path ends there, and under -crl_check_all both oracles check it.
o x509 -in "$tmp/certs/int.pem" -addtrust serverAuth -trustout -out "$tmp/int-trust.pem"
for c in int-anchor-int-revoked-by-root int-anchor-plus-root-stored-int-revoked; do
  d=$top/revocation/trust/$c
  mkcase "trust/$c" "" "" leaf a="$tmp/int.pem"
  sed -n '/^-----BEGIN/,$p' "$tmp/int-trust.pem" > "$d/trusted.pem"
  if [ "$c" = int-anchor-plus-root-stored-int-revoked ]; then cat "$tmp/certs/root.pem" >> "$d/trusted.pem"; fi
  log "$d/trusted.pem" "openssl x509 -in <int> -addtrust serverAuth -trustout, from its -----BEGIN line on$([ "$c" = int-anchor-plus-root-stored-int-revoked ] && echo ', then the certificate root')"
  cp "$tmp/root-rev.pem" "$d/root.crl.pem"
  log "$d/root.crl.pem" "${crlnote[$tmp/root-rev.pem]}"
  v "trust/$c" -crl_check -purpose sslserver $(crls a)
  run1 "trust/$c" -crl_check_all -purpose sslserver -partial_chain $(crls a root)
  run1 "trust/$c" -crl_check_all -purpose sslserver -extended_crl $(crls a root)
done
# One int key certified by two roots; root A has revoked its certificate,
# listed first: both oracles build through it and stop at 23.
cert alt-root-a ED25519:120 - root serial=1 subj=/CN=rootA
cert alt-root-b ED25519:121 - root serial=1 subj=/CN=rootB
cert alt-int-a ED25519:20 alt-root-a ca serial=11 subj=/CN=int
cert alt-int-b ED25519:20 alt-root-b ca serial=12 subj=/CN=int
gencrl "$tmp/alt-root-a-rev.pem" alt-root-a "B"
gencrl "$tmp/alt-root-b.pem" alt-root-b ""
mkcase path/revoked-first "alt-root-a alt-root-b" "alt-int-a alt-int-b" leaf a="$tmp/int.pem" b="$tmp/alt-root-a-rev.pem" c="$tmp/alt-root-b.pem"
run1 path/revoked-first -crl_check_all $(crls a b c)
run1 path/revoked-first -crl_check $(crls a b c)
mkcase path/revoked-second "alt-root-a alt-root-b" "alt-int-b alt-int-a" leaf a="$tmp/int.pem" b="$tmp/alt-root-a-rev.pem" c="$tmp/alt-root-b.pem"
run1 path/revoked-second -crl_check_all $(crls a b c)
# A stored leaf under -partial_chain with a namesake copying int's key
# identifier listed before the real int: both oracles take the namesake.
mkcase anchor/key-id-copy-and-real leaf "int-copy int" leaf a="$tmp/r-copy.pem" b="$tmp/int-rev.pem"
v anchor/key-id-copy-and-real -crl_check -partial_chain $(crls a b)
run1 anchor/key-id-copy-and-real -partial_chain
mkcase anchor/real-and-key-id-copy leaf "int int-copy" leaf a="$tmp/r-copy.pem" b="$tmp/int-rev.pem"
v anchor/real-and-key-id-copy -crl_check -partial_chain $(crls a b)
# A stored self-signed target is the whole path under -partial_chain too,
# though a namesake with another key could stand above it.
cert root-namesake ED25519:122 - root serial=9 subj=/CN=root
mkcase anchor/self-signed-target-namesake root root-namesake root
run1 anchor/self-signed-target-namesake -partial_chain
run1 anchor/self-signed-target-namesake
v anchor/self-signed-target-namesake -crl_check -partial_chain
sgn r-sgn-mixed-negative-lengths 0201ff 0202ff7f 020100
sgn r-sgn-mixed-negative-lengths-above 0202ff7f 0201ff 020100
sgn r-sgn-positive-lengths 020102 020101 02020100
sgn r-sgn-positive-lengths-base 02020100 020102 02020101
for c in mixed-negative-lengths mixed-negative-lengths-above positive-lengths positive-lengths-base; do
  mkcase "delta/signed-$c" root int leaf a="$tmp/r-sgn-$c-complete.pem" b="$tmp/r-sgn-$c-delta.pem"
  v "delta/signed-$c" -crl_check -use_deltas $(crls a b)
done
# Third review. Two certificates of int's key from root, serial 11 expiring
# in 2034 and 12 in 2036, in either order, from -untrusted or -CAfile, root's
# CRL revoking one: both oracles take the first valid one in the order given.
cert int-11 ED25519:20 root ca serial=11 subj=/CN=int na=20340101000000Z
cert int-12 ED25519:20 root ca serial=12 subj=/CN=int
gencrl "$tmp/root-rev-11.pem" root "B"
gencrl "$tmp/root-rev-12.pem" root "C"
for order in "11 12" "12 11"; do
  read -r one two <<< "$order"
  for revoked in 11 12; do
    d=path/order-$one-$two-revoked-$revoked
    mkcase "$d" root "int-$one int-$two" leaf a="$tmp/int.pem" b="$tmp/root-rev-$revoked.pem"
    run1 "$d" -crl_check_all $(crls a b)
    d=path/store-order-$one-$two-revoked-$revoked
    mkcase "$d" "root int-$one int-$two" "" leaf a="$tmp/int.pem" b="$tmp/root-rev-$revoked.pem"
    run1 "$d" -crl_check_all $(crls a b)
  done
done
# Hashed directories: both oracles open H.rN only when they look up the
# CRLs of a checked certificate's issuer whose name hashes to H, from the
# target up, never for a cRLIssuer, then keep every CRL it holds; and they
# open H.N and H.rN only for N written without leading zeros.
# capfiles CASE NAME=FILE[+FILE...]...: CASE/capath holding each NAME, a
# leading R, I or X standing for the subject hash of root, int or X, and a
# leading @CERT. for that of the certificate CERT, made of the files given,
# joined.
capfiles() {
  local d=$top/revocation/$1 spec name src note rh ih xh parts c; shift
  rh=$(o x509 -subject_hash -noout -in "$tmp/certs/root.pem")
  ih=$(o x509 -subject_hash -noout -in "$tmp/certs/int.pem")
  xh=$(o x509 -subject_hash -noout -in "$tmp/certs/x.pem")
  mkdir -p "$d/capath"
  for spec; do
    name=${spec%%=*}
    case $name in
      @*) c=${name#@}; name=$(o x509 -subject_hash -noout -in "$tmp/certs/${c%%.*}.pem").${c#*.} ;;
      R*) name=$rh${name#R} ;; I*) name=$ih${name#I} ;; X*) name=$xh${name#X} ;;
    esac
    : > "$d/capath/$name"; note=""
    IFS=+ read -ra parts <<< "${spec#*=}"
    for src in "${parts[@]}"; do
      cat "$src" >> "$d/capath/$name"
      note+="${note:+; then }${crlnote[$src]:-the certificate $(basename "$src" .pem)}"
    done
    log "$d/capath/$name" "$note"
  done
}
gencrl "$tmp/root-newer-rev.pem" root "2" 20260201000000Z "$na"
gencrl "$tmp/root-newer-clean.pem" root "" 20260201000000Z "$na"
RC=$tmp/certs/root.pem
hcase() { local name=$1; shift; mkcase "capath-hash/$name" "" int leaf; capfiles "capath-hash/$name" "$@"; }
hcase misfiled-newer-revoking R.0="$RC" I.r0="$tmp/int.pem+$tmp/root-newer-rev.pem" R.r0="$tmp/root.pem"
hcase unlooked-hash-newer-clean R.0="$RC" I.r0="$tmp/int.pem" R.r0="$tmp/root-rev.pem" deadbeef.r0="$tmp/root-newer-clean.pem"
hcase looked-up-after-another-file R.0="$RC" I.r0="$tmp/int.pem+$tmp/root.pem" R.r0="$tmp/root-newer-rev.pem"
hcase one-crl-in-two-files R.0="$RC" I.r0="$tmp/int.pem+$tmp/root-newer-rev.pem" 00000000.r0="$tmp/root-newer-rev.pem" R.r0="$tmp/root.pem"
hcase zero-padded-r01 R.0="$RC" I.r0="$tmp/int.pem" R.r0="$tmp/root-rev.pem" R.r01="$tmp/root-newer-clean.pem"
hcase zero-padded-r00 R.0="$RC" I.r0="$tmp/int.pem" R.r00="$tmp/root.pem"
hcase zero-padded-anchor R.00="$RC" I.r0="$tmp/int.pem" R.r0="$tmp/root.pem"
for c in misfiled-newer-revoking unlooked-hash-newer-clean looked-up-after-another-file one-crl-in-two-files zero-padded-r01 zero-padded-r00 zero-padded-anchor; do
  run1 "capath-hash/$c" -crl_check_all
done
hcase not-yet-opened R.0="$RC" R.r0="$tmp/root.pem+$tmp/int-rev.pem"
run1 capath-hash/not-yet-opened -crl_check
run1 capath-hash/not-yet-opened -crl_check_all
# A delta releasing the leaf beside the complete CRL that revokes it in
# int's file, filed under a hash no lookup opens or in int's file too.
hcase unlooked-delta-releases R.0="$RC" I.r0="$tmp/base1f-rev.pem" R.r0="$tmp/root.pem" deadbeef.r0="$tmp/d2-remove.pem"
run1 capath-hash/unlooked-delta-releases -crl_check -use_deltas
hcase looked-up-delta-releases R.0="$RC" I.r0="$tmp/base1f-rev.pem+$tmp/d2-remove.pem" R.r0="$tmp/root.pem"
run1 capath-hash/looked-up-delta-releases -crl_check -use_deltas
# Both oracles search the -CRLfile CRLs first and the store (-CAfile CRLs
# and the hashed files the search opens) only when none of those is a
# candidate in scope; a delta comes from where its complete CRL came from.
gencrl "$tmp/int-newer-rev.pem" int "4" 20260201000000Z "$na"
# tcase NAME LISTED STORED...: int's CRL LISTED as -CRLfile, the root and the
# STORED CRLs in -CAfile, under -crl_check, with -use_deltas for delta/.
tcase() {
  local name=$1 listed=$2 d f note; shift 2
  d=$top/revocation/$name
  mkcase "$name" "" int leaf a="$listed"
  cat "$tmp/certs/root.pem" "$@" > "$d/trusted.pem"
  note="cat of the certificate root"
  for f; do note+="; then ${crlnote[$f]}"; done
  log "$d/trusted.pem" "$note"
  case $name in delta/*) run1 "$name" -crl_check -use_deltas $(crls a) ;; *) run1 "$name" -crl_check $(crls a) ;; esac
}
tcase sources/crlfile-older-revoking-cafile-newer-clean "$tmp/int-rev.pem" "$tmp/int-newer-clean.pem"
tcase sources/crlfile-older-clean-cafile-newer-revoking "$tmp/int.pem" "$tmp/int-newer-rev.pem"
tcase sources/crlfile-expired-revoking-cafile-clean "$tmp/int-exp-rev.pem" "$tmp/int.pem"
tcase sources/crlfile-critical-cafile-newer-clean "$tmp/int-crit0.pem" "$tmp/int-newer-clean.pem"
tcase sources/crlfile-out-of-scope-cafile-revoking "$tmp/int-idp-ca.pem" "$tmp/int-rev.pem"
tcase sources/crlfile-other-key-cafile-revoking "$tmp/int-other-key-akid.pem" "$tmp/int-rev.pem"
tcase delta/crlfile-complete-cafile-delta-releases "$tmp/base1f-rev.pem" "$tmp/d2-remove.pem"
tcase delta/cafile-complete-crlfile-delta-releases "$tmp/d2-remove.pem" "$tmp/base1f-rev.pem"
tcase delta/crlfile-complete-cafile-delta-revokes "$tmp/base1f.pem" "$tmp/d2.pem"
tcase delta/cafile-complete-crlfile-delta-revokes "$tmp/d2.pem" "$tmp/base1f.pem"
mkcase capath-hash/crlfile-serves-int-file-root-newer-clean "" int leaf a="$tmp/int.pem"
capfiles capath-hash/crlfile-serves-int-file-root-newer-clean R.0="$RC" I.r0="$tmp/root-newer-clean.pem" R.r0="$tmp/root-rev.pem"
run1 capath-hash/crlfile-serves-int-file-root-newer-clean -crl_check_all $(crls a)
mkcase capath-hash/crlfile-serves-int-file-newer-revoking "" int leaf a="$tmp/int.pem"
capfiles capath-hash/crlfile-serves-int-file-newer-revoking R.0="$RC" I.r0="$tmp/int-newer-rev.pem" R.r0="$tmp/root.pem"
run1 capath-hash/crlfile-serves-int-file-newer-revoking -crl_check $(crls a)
mkcase capath-hash/crlfile-expired-int-file-revoking "" int leaf a="$tmp/int-exp.pem"
capfiles capath-hash/crlfile-expired-int-file-revoking R.0="$RC" I.r0="$tmp/int-rev.pem" R.r0="$tmp/root.pem"
run1 capath-hash/crlfile-expired-int-file-revoking -crl_check $(crls a)
mkcase capath-hash/crlfile-out-of-scope-int-file-revoking "" int leaf a="$tmp/int-idp-ca.pem"
capfiles capath-hash/crlfile-out-of-scope-int-file-revoking R.0="$RC" I.r0="$tmp/int-rev.pem" R.r0="$tmp/root.pem"
run1 capath-hash/crlfile-out-of-scope-int-file-revoking -crl_check $(crls a)
rc r-x-older-clean x $T1 "" "('$N',False,'020101'),('$P',True,'30038401ff')"
rc r-x-newer-clean x $T2 "" "('$N',False,'020102'),('$P',True,'30038401ff')"
mkcase capath-hash/crl-issuer-hash-only "" "int x" leaf-x
capfiles capath-hash/crl-issuer-hash-only R.0="$RC" R.r0="$tmp/root.pem" X.r0="$tmp/r-x-older-clean.pem"
mkcase capath-hash/crl-issuer-hash-newer-clean "" "int x" leaf-x a="$tmp/r-x-inherits-int.pem"
capfiles capath-hash/crl-issuer-hash-newer-clean R.0="$RC" R.r0="$tmp/root.pem" X.r0="$tmp/r-x-newer-clean.pem"
for check in -crl_check -crl_check_all; do
  run1 capath-hash/crl-issuer-hash-only "$check" -extended_crl
  run1 capath-hash/crl-issuer-hash-newer-clean "$check" -extended_crl $(crls a)
done
# BER inside CRL extension values, which both oracles read from the first
# element of the value: X's newer CRL revoking the leaf through a
# certificateIssuer with a long-form length or a NULL after it, or beside an
# entry whose certificateIssuer does not decode, with X's older clean CRL;
# int's CRL whose AKID names another key in BER or before a NULL, or is cut
# short; a complete CRL whose freshestCRL is BER or NULL, with a delta that
# revokes.
berlong() { printf '%s81%s' "${1:0:2}" "${1:2}"; }
rc r-x-ci-longlen x $T2 "(4,'$T3',[('$I',True,'$(berlong "$(gns dir:int)")')])" "('$N',False,'020102'),('$P',True,'30038401ff')"
rc r-x-ci-trailing x $T2 "(4,'$T3',[('$I',True,'$(gns dir:int)0500')])" "('$N',False,'020102'),('$P',True,'30038401ff')"
rc r-x-ci-undecodable x $T2 "(4,'$T3',[('$I',True,'$(gns dir:int)')]),(5,'$T3',[('$I',True,'3003020105')])" "('$N',False,'020102'),('$P',True,'30038401ff')"
for c in ci-longlen ci-trailing ci-undecodable; do
  mkcase "indirect/newer-$c" root "int x" leaf-x a="$tmp/r-x-older-clean.pem" b="$tmp/r-x-$c.pem"
  v "indirect/newer-$c" -crl_check -extended_crl $(crls a b)
done
OA=$(akid other)
OS=$(skid other)
for c in "longlen $(berlong "$OA")" "indefinite 3080${OA:4}0000" "segmented-key-id 301aa018040a${OS:0:20}040a${OS:20:20}" "trailing ${OA}0500" "cut-short 300580"; do
  read -r name value <<< "$c"
  rc "r-akid-$name" int $T1 "" "('$N',False,'020101'),('$A',False,'$value')"
  mkcase "sources/akid-$name" root int leaf a="$tmp/r-akid-$name.pem"
  v "sources/akid-$name" -crl_check $(crls a)
done
base base1f-ber 260101000000Z 360101000000Z "" "('$N',False,'020101'),('$F',False,'$(berlong "$FV")')"
base base1f-null 260101000000Z 360101000000Z "" "('$N',False,'020101'),('$F',False,'0500')"
for c in ber null; do
  dcase "freshest-$c" leaf a="$tmp/base1f-$c.pem" b="$tmp/d2.pem"
  v "delta/freshest-$c" -crl_check -use_deltas $(crls a b)
done
# BER CRLs: a signatureValue in one segment, two whole segments, or two
# whose second lacks its unused-bits octet; an unknown extension's value
# six or seven constructed OCTET STRINGs deep, in -CAfile, which neither
# oracle loads at seven.
for c in one two raw; do
  craft "$tmp/r-sig-$c.pem" int "{'version':1,'this':'$T1','next':'$NA','entries':[],'exts':[('$N',False,'020101')],'sig_segments':'$c'}"
  mkcase "sources/signature-segments-$c" root int leaf a="$tmp/r-sig-$c.pem"
  v "sources/signature-segments-$c" -crl_check $(crls a)
done
for n in 6 7; do
  nested=$(python3 -I -c '
import sys
value = bytes.fromhex("04020500")
for _ in range(int(sys.argv[1])):
    value = bytes([0x24, len(value)]) + value
body = bytes.fromhex("06042a030405") + value
print((bytes([0x30, len(body)]) + body).hex())' "$n")
  craft "$tmp/r-nested-$n.pem" int "{'version':1,'this':'$T1','next':'$NA','entries':[],'exts':[('$N',False,'020101')],'raw_exts':['$nested'],'unchecked':True}"
  d=sources/cafile-crl-strings-nested-$n
  mkcase "$d" "" int leaf
  cat "$tmp/certs/root.pem" "$tmp/int.pem" "$tmp/r-nested-$n.pem" > "$top/revocation/$d/trusted.pem"
  log "$top/revocation/$d/trusted.pem" "cat of the certificate root; ${crlnote[$tmp/int.pem]}; then ${crlnote[$tmp/r-nested-$n.pem]}, its extension 1.2.3.4.5 holding NULL in $n constructed OCTET STRINGs"
  run1 "$d" -crl_check
done
# Constructed strings of any string type count toward the nesting both
# oracles load: a BMPString CN=int, or an ObjectDescriptor in an attribute
# 1.2.3.4 beside CN=int, as the issuer's name, its segments OCTET STRINGs
# nested to six or seven constructed strings in all, in -CAfile beside
# int's CRL.
for kind in bmp objdesc; do
  for n in 6 7; do
    issuer=$(python3 -I -c '
import sys
kind, n = sys.argv[1], int(sys.argv[2])
def t(tag, body):
    return bytes([tag]) + (bytes([len(body)]) if len(body) < 128 else bytes([0x81, len(body)])) + body
value = t(0x04, "int".encode("utf-16-be") if kind == "bmp" else b"od")
for _ in range(n - 1):
    value = t(0x24, value)
value = t(0x3E if kind == "bmp" else 0x27, value)
cn = bytes.fromhex("0603550403") + (value if kind == "bmp" else t(0x0C, b"int"))
name = t(0x31, t(0x30, cn))
if kind == "objdesc":
    name += t(0x31, t(0x30, bytes.fromhex("06032a0304") + value))
print(t(0x30, name).hex())' "$kind" "$n")
    spec="{'version':1,'this':'$T1','next':'$NA','entries':[],'exts':[('$N',False,'020101')],'issuer':'$issuer'"
    if [ "$n" = 7 ]; then spec+=",'unchecked':True"; fi
    craft "$tmp/r-$kind-nested-$n.pem" int "$spec}"
    d=sources/cafile-crl-$kind-nested-$n
    mkcase "$d" "" int leaf
    cat "$tmp/certs/root.pem" "$tmp/int.pem" "$tmp/r-$kind-nested-$n.pem" > "$top/revocation/$d/trusted.pem"
    log "$top/revocation/$d/trusted.pem" "cat of the certificate root; ${crlnote[$tmp/int.pem]}; then ${crlnote[$tmp/r-$kind-nested-$n.pem]}, its issuer's $kind value $n constructed strings deep"
    run1 "$d" -crl_check
  done
done
# BER inside the issuingDistributionPoint, cRLNumber and deltaCRLIndicator
# values, which both oracles read from the value's first element, whatever
# follows it: a flag written 01, long-form lengths with or without leading
# zeros, nine length octets, an indefinite SEQUENCE, onlySomeReasons
# constructed, and octets after the element, each in a CRL from int that
# is clean and in one that revokes the leaf.
for c in "idp-user-01 3003810101" "idp-user-trailing 30038101ff05" "idp-length-zeros 308200038101ff" \
  "idp-nine-length-octets 3089000000000000000003 8101ff" "idp-ca-01 3003820101" "idp-ca-long-form 300482810 1ff" \
  "idp-indefinite 30808201ff0000" "idp-sequence-long-form 3081038201ff" "idp-reasons-long-form 30058381020640" \
  "idp-reasons-constructed 3006a30403020640" "idp-attribute-01 3003850101" "idp-indirect-01 3003840101"; do
  read -r name value <<< "$c"
  value=${value// /}
  for revoked in clean revoking; do
    entries=""
    if [ $revoked = revoking ]; then entries="(4,'$T3',None)"; fi
    rc "r-$name-$revoked" int $T1 "$entries" "('$N',False,'020101'),('$P',True,'$value')"
    mkcase "sources/$name-$revoked" root int leaf a="$tmp/r-$name-$revoked.pem"
    run1 "sources/$name-$revoked" -crl_check $(crls a)
  done
done
for c in "number-long-form 02810105" "number-length-zeros 0282000105" "number-trailing 0201050500" \
  "number-trailing-cut 02010505" "number-nine-length-octets 02890000000000000000 0105"; do
  read -r name value <<< "$c"
  value=${value// /}
  for revoked in clean revoking; do
    entries=""
    if [ $revoked = revoking ]; then entries="(4,'$T3',None)"; fi
    rc "r-$name-$revoked" int $T1 "$entries" "('$N',False,'$value')"
    mkcase "sources/$name-$revoked" root int leaf a="$tmp/r-$name-$revoked.pem"
    run1 "sources/$name-$revoked" -crl_check $(crls a)
  done
done
# A delta whose deltaCRLIndicator (base 1) is BER, revoking the leaf beside
# a clean complete CRL, or releasing it beside one that revokes it.
for c in "long-form 02810101" "trailing 0201010500"; do
  read -r name value <<< "$c"
  rc "r-d2-$name" int $T2 "(4,'$T3',None)" "('$N',False,'020102'),('$D',True,'$value')"
  rc "r-d2-remove-$name" int $T2 "(4,'$T3',[('$R',False,'0a0108')])" "('$N',False,'020102'),('$D',True,'$value')"
  dcase "indicator-$name-revokes" leaf a="$tmp/base1f.pem" b="$tmp/r-d2-$name.pem"
  run1 "delta/indicator-$name-revokes" -crl_check -use_deltas $(crls a b)
  dcase "indicator-$name-releases" leaf a="$tmp/base1f-rev.pem" b="$tmp/r-d2-remove-$name.pem"
  run1 "delta/indicator-$name-releases" -crl_check -use_deltas $(crls a b)
done
# Every certificate of a file a lookup opens stays in the store: root filed
# only in int's certificate file, after int or before it.
for c in "in-int $tmp/certs/int.pem+$RC" "before-int $RC+$tmp/certs/int.pem"; do
  read -r name files <<< "$c"
  mkcase "capath-hash/misfiled-root-$name" "" "" leaf
  capfiles "capath-hash/misfiled-root-$name" I.0="$files" I.r0="$tmp/int.pem" R.r0="$tmp/root.pem"
  run1 "capath-hash/misfiled-root-$name"
  run1 "capath-hash/misfiled-root-$name" -crl_check_all
done
# Of two CRLs that rank the same, both oracles use the one in the file
# opened first: root's CRLs of 20260201, one clean and one revoking int, in
# int's file, which the leaf's check opens, and in root's own, whose hash
# is the lower.
for c in "clean $tmp/root-newer-clean.pem $tmp/root-newer-rev.pem" "revoking $tmp/root-newer-rev.pem $tmp/root-newer-clean.pem"; do
  read -r name in_int in_root <<< "$c"
  mkcase "capath-hash/tie-int-file-$name" "" int leaf
  capfiles "capath-hash/tie-int-file-$name" R.0="$RC" I.r0="$tmp/int.pem+$in_int" R.r0="$in_root"
  run1 "capath-hash/tie-int-file-$name" -crl_check_all
done
# A CRL issuer's own path shares the store with the path it serves: X, the
# leaf's cRLIssuer, is issued by XI, whose CRL file X's path opens under
# -crl_check_all; when that file holds root's newer CRL revoking int, int
# is revoked, root's own file holding an older clean one.
cert xi ED25519:118 root ca serial=31 subj=/CN=XI
cert x-xi ED25519:119 xi ca serial=32 subj=/CN=X
gencrl "$tmp/xi.pem" xi ""
rc r-xxi-clean x-xi $T1 "" "('$N',False,'020101'),('$P',True,'30038401ff')"
for c in "xi-file-holds-root-newer-revoking $tmp/xi.pem+$tmp/root-newer-rev.pem $tmp/root.pem" \
  "xi-file-clean $tmp/xi.pem $tmp/root.pem" "root-file-holds-root-newer-revoking $tmp/xi.pem $tmp/root.pem+$tmp/root-newer-rev.pem"; do
  read -r name xi_file root_file <<< "$c"
  mkcase "capath-hash/$name" "" "int x-xi xi" leaf-x a="$tmp/r-xxi-clean.pem"
  capfiles "capath-hash/$name" R.0="$RC" @xi.r0="$xi_file" R.r0="$root_file"
  run1 "capath-hash/$name" -crl_check_all -extended_crl $(crls a)
done
# One command, two targets: both oracles keep one store for the command,
# so a file the first target's checks opened counts for the second's:
# root's newer CRL revoking intB filed in intA's CRL file, or an intB of
# intB's key that root revokes filed in intA's certificate file, before
# intB's own file holds a clean one. In the other order neither file is
# open in time. A first target with an unhandled critical extension (34),
# which verify goes on past, opens the files all the same.
cert mt-int-a ED25519:130 root ca serial=11 subj=/CN=intA
cert mt-int-b ED25519:131 root ca serial=12 subj=/CN=intB
cert mt-int-b13 ED25519:131 root ca serial=13 subj=/CN=intB
cert mt-leaf-a ED25519:30 mt-int-a leaf serial=4 subj=/CN=leafA
cert mt-leaf-b ED25519:30 mt-int-b leaf serial=4 subj=/CN=leafB
cert mt-leaf-a-crit ED25519:30 mt-int-a leaf-crit serial=4 subj=/CN=leafA
gencrl "$tmp/mt-int-a.pem" mt-int-a ""
gencrl "$tmp/mt-int-b.pem" mt-int-b ""
gencrl "$tmp/root-rev-c-newer.pem" root "C" 20260201000000Z "$na"
gencrl "$tmp/root-rev-d.pem" root "D"
for c in "crl-carried mt-leaf-a $tmp/certs/mt-int-a.pem $tmp/mt-int-a.pem+$tmp/root-rev-c-newer.pem $tmp/root.pem" \
  "crl-carried-after-34 mt-leaf-a-crit $tmp/certs/mt-int-a.pem $tmp/mt-int-a.pem+$tmp/root-rev-c-newer.pem $tmp/root.pem" \
  "cert-carried mt-leaf-a $tmp/certs/mt-int-a.pem+$tmp/certs/mt-int-b13.pem $tmp/mt-int-a.pem $tmp/root-rev-d.pem"; do
  read -r name leaf_a a_certs a_crls root_crls <<< "$c"
  d=$top/revocation/capath-hash/$name
  mkdir -p "$d"
  catcerts "$d/leafA.pem" "$leaf_a"
  catcerts "$d/leafB.pem" mt-leaf-b
  capfiles "capath-hash/$name" R.0="$RC" @mt-int-a.0="$a_certs" @mt-int-b.0="$tmp/certs/mt-int-b.pem" \
    @mt-int-a.r0="$a_crls" @mt-int-b.r0="$tmp/mt-int-b.pem" R.r0="$root_crls"
  TARGETS="leafA.pem leafB.pem" run1 "capath-hash/$name" -crl_check_all
  TARGETS="leafB.pem leafA.pem" run1 "capath-hash/$name" -crl_check_all
done
# An indirect CRL whose issuer X, under another root XR, is only in
# -CApath, under -extended_crl: both oracles find no CRL to use (3).
cert xr ED25519:140 - root serial=1 subj=/CN=XR
cert x-xr ED25519:141 xr ca serial=33 subj=/CN=X
rc r-xxr-clean x-xr $T1 "" "('$N',False,'020101'),('$P',True,'30038401ff')"
mkcase capath-hash/crl-issuer-only-in-capath "" int leaf-x a="$tmp/r-xxr-clean.pem"
capfiles capath-hash/crl-issuer-only-in-capath R.0="$RC" @x-xr.0="$tmp/certs/x-xr.pem" @xr.0="$tmp/certs/xr.pem"
run1 capath-hash/crl-issuer-only-in-capath -crl_check -extended_crl $(crls a)
# A path reported again starts from the files open when it was first
# validated: int A, listed first and carrying an unknown critical
# extension (34, which verify goes on past), fails before revocation, so
# the search goes on to int B, of the same key and expired, under rootB,
# whose CRL file holds rootA's newer CRL revoking int A; reported again,
# int A's check does not see that file, which both oracles never open.
printf '[ca-crit]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n1.2.3.4=critical,DER:0500\n' > "$tmp/ca-crit.cnf"
cp "$tmp/ca-crit.cnf" "$top/inputs/ca-crit.cnf"
log "$top/inputs/ca-crit.cnf" "the extension section of rp-int-a, a CA with an unknown critical extension, written by the script"
cert rp-root-a ED25519:150 - root serial=1 subj=/CN=rpRootA
cert rp-root-b ED25519:151 - root serial=1 subj=/CN=rpRootB
cert rp-int-a ED25519:152 rp-root-a ca-crit serial=11 subj=/CN=rpInt cnf="$tmp/ca-crit.cnf"
cert rp-int-b ED25519:152 rp-root-b ca serial=12 subj=/CN=rpInt nb=20250101000000Z na=20260201000000Z
cert rp-leaf ED25519:30 rp-int-a leaf serial=4
gencrl "$tmp/rp-int.pem" rp-int-a ""
gencrl "$tmp/rp-root-a.pem" rp-root-a ""
gencrl "$tmp/rp-root-a-newer-rev.pem" rp-root-a "B" 20260201000000Z "$na"
gencrl "$tmp/rp-root-b.pem" rp-root-b ""
mkcase capath-hash/replay-from-its-start "" "rp-int-a rp-int-b" rp-leaf
capfiles capath-hash/replay-from-its-start @rp-root-a.0="$tmp/certs/rp-root-a.pem" @rp-root-b.0="$tmp/certs/rp-root-b.pem" \
  @rp-int-a.r0="$tmp/rp-int.pem" @rp-root-a.r0="$tmp/rp-root-a.pem" @rp-root-b.r0="$tmp/rp-root-b.pem+$tmp/rp-root-a-newer-rev.pem"
run1 capath-hash/replay-from-its-start -crl_check_all
# -CAstore naming a file: int there, root in -CApath, which a lookup of
# int's issuer opens.
mkcase capath-hash/castore-int-capath-root "" "" leaf
capfiles capath-hash/castore-int-capath-root R.0="$RC"
cp "$tmp/certs/int.pem" "$top/revocation/capath-hash/castore-int-capath-root/store.pem"
log "$top/revocation/capath-hash/castore-int-capath-root/store.pem" "the certificate int"
run1 capath-hash/castore-int-capath-root -CAstore store.pem
# crl -verify looks up the CRL's issuer under its own name hash: X filed
# there, or only in int's file (`crl -verify` runs in cli_verify.rs).
mkcase capath-hash/crl-verify-x "" "" leaf-x a="$tmp/r-x-older-clean.pem"
capfiles capath-hash/crl-verify-x X.0="$tmp/certs/x.pem"
mkcase capath-hash/crl-verify-x-misfiled "" "" leaf-x a="$tmp/r-x-older-clean.pem"
capfiles capath-hash/crl-verify-x-misfiled I.0="$tmp/certs/int.pem+$tmp/certs/x.pem"
# The first path's revocation failure ends the search, whatever the code:
# int's key is certified by rootA, listed first, and by rootB, and rootA's
# side fails with 3, 8, 11, 12, 35, 36, 44 or 54 where rootB's would pass.
cert alt-root-a-nocrlsign ED25519:120 - ca-nocrlsign serial=1 subj=/CN=rootA
cert alt-root-a-impostor ED25519:121 - root serial=1 subj=/CN=rootA
cert alt-root-a-other ED25519:123 - root serial=5 subj=/CN=rootA
gencrl "$tmp/alt-root-a.pem" alt-root-a ""
gencrl "$tmp/alt-root-a-exp.pem" alt-root-a "" "$nb" 20260201000000Z
gencrl "$tmp/alt-root-a-nyv.pem" alt-root-a "" 20270101000000Z "$na"
gencrl "$tmp/alt-root-a-crit.pem" alt-root-a "" "$nb" "$na" "1.2.3.4=critical,DER:0500"
gencrl "$tmp/alt-root-a-user.pem" alt-root-a "" "$nb" "$na" "issuingDistributionPoint=critical,@idp" "[idp]" "onlyuser=TRUE"
gencrl "$tmp/alt-root-a-badsig.pem" alt-root-a-impostor ""
gencrl "$tmp/alt-root-a-other.pem" alt-root-a-other "" "$nb" "$na" "authorityKeyIdentifier=keyid:always"
for c in "3-no-crl alt-root-a -" "8-signature alt-root-a alt-root-a-badsig" "11-not-yet-valid alt-root-a alt-root-a-nyv" \
  "12-expired alt-root-a alt-root-a-exp" "35-no-crl-sign alt-root-a-nocrlsign alt-root-a" "36-critical alt-root-a alt-root-a-crit" \
  "44-scope alt-root-a alt-root-a-user" "54-crl-path alt-root-a alt-root-a-other"; do
  read -r name root crl <<< "$c"
  d=path/first-$name
  if [ "$crl" = - ]; then
    mkcase "$d" "$root alt-root-b" "alt-int-a alt-int-b" leaf a="$tmp/int.pem" c="$tmp/alt-root-b.pem"
    run1 "$d" -crl_check_all $(crls a c)
  elif [ "$name" = 54-crl-path ]; then
    mkcase "$d" "$root alt-root-b" "alt-int-a alt-int-b alt-root-a-other" leaf a="$tmp/int.pem" b="$tmp/$crl.pem" c="$tmp/alt-root-b.pem"
    run1 "$d" -crl_check_all -extended_crl $(crls a b c)
  else
    mkcase "$d" "$root alt-root-b" "alt-int-a alt-int-b" leaf a="$tmp/int.pem" b="$tmp/$crl.pem" c="$tmp/alt-root-b.pem"
    run1 "$d" -crl_check_all $(crls a b c)
  fi
done
# family: a revoked leaf under every signing family's CRL
fseed=300
for f in ML-DSA-44 ML-DSA-65 ML-DSA-87 SLH-DSA-SHA2-128f SLH-DSA-SHAKE-128f ED25519 ED448 P-256 P-384 P-521 RSA RSA-PSS RSA+PSS; do
  fseed=$((fseed + 4))
  cert "f-$f-root" "$f:$fseed" - root serial=1
  cert "f-$f-int" "$f:$((fseed + 1))" "f-$f-root" ca serial=2
  cert "f-$f-leaf" ED25519:30 "f-$f-int" leaf serial=4
  gencrl "$tmp/f-int.pem" "f-$f-int" "4" "$nb" "$na" "crlNumber=1" "authorityKeyIdentifier=keyid:always"
  gencrl "$tmp/f-root.pem" "f-$f-root" "" "$nb" "$na" "crlNumber=1" "authorityKeyIdentifier=keyid:always"
  mkcase "family/$f" "f-$f-root" "f-$f-int" "f-$f-leaf" int="$tmp/f-int.pem" root="$tmp/f-root.pem"
  both "family/$f" $(crls int root)
done

log "$top/verdicts.tsv" "openssl verify ARGS in each revocation/ case folder, one line per run: the case folder, ARGS (the target last), the verdict (OK, the first 'error N at D depth lookup: TEXT' line, or FAIL and the first stderr line with OpenSSL's thread id replaced by <tid>), and every such error line joined by ' | '"

# Swap the new files in for the last run's, then the manifest lines.
if [ -d "$out/$top" ]; then rm -r -- "${out:?}/$top"; fi
mv "$top" "$out/$top"
{ grep -v "^$top/" "$out/MANIFEST.tsv" || true; grep "^$top/" manifest.tsv; } > merged.tsv
mv merged.tsv "$out/MANIFEST.tsv"
echo "wrote $(grep -c "^$top/" manifest.tsv) x509-crl files and $(wc -l < "$out/$top/verdicts.tsv") verdicts to $out/$top"
