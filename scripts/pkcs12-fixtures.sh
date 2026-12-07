#!/usr/bin/env bash
# Usage: scripts/pkcs12-fixtures.sh ORACLE OUTDIR [passwords]
#        scripts/pkcs12-fixtures.sh --rfc9579 OUTDIR
#
# With --rfc9579, writes the six test vectors of RFC 9579, appendix A, as
# OUTDIR/A.1.p12 to A.6.p12, from the RFC's text at the RFC Editor (the
# password of each is "1234"; A.1 to A.3 must read, A.4 to A.6 must not).
#
# Adds pkcs12/ to an oracle fixture folder that scripts/oracle-fixtures.sh
# made (crates/oxi-ssl-conformance/vectors/oracle/<version>), and its lines
# to MANIFEST.tsv. Run it after that script, which replaces the whole folder.
#
# pkcs12/ca/ holds a root and an intermediate CA (EC P-256), and
# pkcs12/keys/<name>/ a `genpkey` key of each algorithm with a certificate
# for it from the intermediate (`x509 -new -force_pubkey`, so that keys
# that cannot sign get one too). pkcs12/files/ holds what `pkcs12 -export`
# writes: <name>.p12 for every key with the chain, -name, and -caname, and
# a P-256 key under every encryption and MAC option, with and without
# names and a chain, under empty and non-ASCII passwords, under PBES2 over
# Triple DES and each Camellia and ARIA cipher, and in the -legacy form the
# default provider reads. pkcs12/unsupported/ holds a file both oracles
# read that oxi-ssl refuses (an SM3 MAC), and pkcs12/legacy/ files the
# oracle writes with -legacy and its default provider refuses (RC2, RC4,
# DES, PBES1).
#
# pkcs12/passwords/ holds the P-256 key under 16 passwords that test how a
# password becomes a BMPString (surrogates, overlong and five- and six-byte
# forms, code points above U+10FFFF, bytes that are not UTF-8, a BOM,
# U+FFFE, an emoji, Latin-1, a cut-off sequence, 3,000 bytes), each under
# Triple DES for the key and certificates and the appendix B MAC, so every
# derivation takes the password's BMPString. With `passwords`, only that
# folder is written again, into a pkcs12/ folder a whole run made.
#
# Beside each file, <file>.nodes.pem is what `pkcs12 -nodes` prints from it
# and <file>.info.txt what `pkcs12 -info -noout` prints, both with stderr
# and the exit status on the last line. pkcs12/cases.tsv lists every file
# with its password in hex, the outcome oxi-ssl must give (ok,
# unsupported-mac, unsupported-encryption, or legacy:NAME, the cipher the
# oracle fails to fetch), and the export options.
#
# genpkey takes no seed for most of these algorithms, and salts and IVs are
# random, so every run writes new files. A rerun removes the last run's
# files and manifest lines first.
set -euo pipefail

if [ "${1:-}" = "--rfc9579" ] && [ $# -eq 2 ]; then
  mkdir -p "$2"
  text=$(curl -fsS https://www.rfc-editor.org/rfc/rfc9579.txt)
  for n in 1 2 3 4 5 6; do
    # The base64 lines of section A.n: indented, one word each, up to the
    # next section.
    printf '%s\n' "$text" | awk -v n="$n" '
      $0 ~ "^A\\." n "\\.  " { on = 1; next }
      on && /^(A\.[0-9]\.  |Appendix B\.)/ { on = 0 }
      on && /^   [A-Za-z0-9+\/=]+$/ { gsub(/ /, ""); print }' | base64 -d > "$2/A.$n.p12"
  done
  echo "wrote $2/A.1.p12 to A.6.p12"
  exit 0
fi

if [ $# -lt 2 ] || [ $# -gt 3 ] || { [ $# -eq 3 ] && [ "$3" != passwords ]; }; then
  echo "usage: $0 ORACLE OUTDIR [passwords]" >&2
  exit 2
fi
group=${3:-all}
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

passphrase="oxi-ssl fixture passphrase"

work=$(mktemp -d "$out/.pkcs12-fixtures.XXXXXX")
cleanup() { if [ -d "$work" ]; then rm -r -- "$work"; fi; }
trap cleanup EXIT
cd "$work"
: > manifest.tsv
log() { printf '%s\t%s\n' "$1" "$2" >> "$work/manifest.tsv"; }

# run ARGS...: the oracle with no stdin, so a passphrase prompt fails
# instead of hanging.
run() { "$oracle" "$@" </dev/null; }

hex() { printf '%s' "$1" | od -An -v -tx1 | tr -d ' \n'; }

if [ "$group" = passwords ]; then
  if [ ! -f "$out/pkcs12/keys/P-256/key.pem" ]; then
    echo "$out/pkcs12 has no keys; run this script without a group first" >&2
    exit 2
  fi
  cp -r "$out/pkcs12" pkcs12
  rm -rf pkcs12/passwords
  grep -v -P '^passwords/' pkcs12/cases.tsv > cases.tsv
  mv cases.tsv pkcs12/cases.tsv
else
  mkdir -p pkcs12/ca pkcs12/keys pkcs12/files pkcs12/unsupported pkcs12/legacy
  printf '%s' "$passphrase" > pkcs12/passphrase.txt
  log pkcs12/passphrase.txt "the passphrase of every file here but those cases.tsv gives another, without a newline"
  printf 'file\tpassword\texpect\toptions\n' > pkcs12/cases.tsv

  ca=pkcs12/ca
  run genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $ca/root.key
  run req -x509 -new -key $ca/root.key -subj /CN=pkcs12-root -days 7300 \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out $ca/root.pem
  run genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $ca/int.key
  run x509 -new -CA $ca/root.pem -CAkey $ca/root.key -force_pubkey <(run pkey -in $ca/int.key -pubout) \
    -subj /CN=pkcs12-intermediate -days 7300 -extfile <(printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n') \
    -out $ca/int.pem
  cat $ca/int.pem $ca/root.pem > $ca/chain.pem
  log $ca/root.key "openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 (a new key each run)"
  log $ca/root.pem "openssl req -x509 -new -key root.key -subj /CN=pkcs12-root -days 7300 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign"
  log $ca/int.key "openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 (a new key each run)"
  log $ca/int.pem "openssl x509 -new -CA root.pem -CAkey root.key -force_pubkey <int public key> -subj /CN=pkcs12-intermediate -days 7300 with a CA extension file"
  log $ca/chain.pem "cat int.pem root.pem"

  names=(RSA-2048 RSA-PSS P-256 P-384 P-521 ED25519 ED448 X25519 X448 ML-KEM-512 ML-KEM-768
    ML-KEM-1024 ML-DSA-44 ML-DSA-65 ML-DSA-87 SLH-DSA-SHA2-128s SLH-DSA-SHAKE-256f DH DHX)
  for name in "${names[@]}"; do
    dir=pkcs12/keys/$name
    mkdir -p "$dir"
    case $name in
      RSA-2048) gen=(-algorithm RSA -pkeyopt rsa_keygen_bits:2048) ;;
      RSA-PSS) gen=(-algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048) ;;
      P-*) gen=(-algorithm EC -pkeyopt "ec_paramgen_curve:$name") ;;
      DH) gen=(-algorithm DH -pkeyopt group:ffdhe2048) ;;
      DHX) gen=(-algorithm DHX -pkeyopt dh_rfc5114:2) ;;
      *) gen=(-algorithm "$name") ;;
    esac
    run genpkey "${gen[@]}" -out "$dir/key.pem"
    run x509 -new -CA $ca/int.pem -CAkey $ca/int.key -force_pubkey <(run pkey -in "$dir/key.pem" -pubout) \
      -subj "/CN=pkcs12 $name" -days 7300 -out "$dir/cert.pem"
    log "$dir/key.pem" "openssl genpkey ${gen[*]} (a new key each run)"
    log "$dir/cert.pem" "openssl x509 -new -CA int.pem -CAkey int.key -force_pubkey <key.pem's public key> -subj '/CN=pkcs12 $name' -days 7300"
  done
fi

# case DIR FILE PASSWORD EXPECT OPTIONS...: `pkcs12 -export OPTIONS` into
# DIR/FILE.p12 under PASSWORD, then the oracle's reading of it.
case_() {
  local dir=$1 file=$2 password=$3 expect=$4 status
  shift 4
  local path=pkcs12/$dir/$file.p12
  run pkcs12 -export "$@" -passout "pass:$password" -out "$path"
  status=0
  run pkcs12 -in "$path" -nodes -passin "pass:$password" > "$path.nodes.pem" 2>&1 || status=$?
  printf 'exit %s\n' "$status" >> "$path.nodes.pem"
  status=0
  run pkcs12 -in "$path" -info -noout -passin "pass:$password" > "$path.info.txt" 2>&1 || status=$?
  printf 'exit %s\n' "$status" >> "$path.info.txt"
  printf '%s\t%s\t%s\t%s\n' "$dir/$file.p12" "$(hex "$password")" "$expect" "$*" >> pkcs12/cases.tsv
  log "$path" "openssl pkcs12 -export $* -passout pass:<password> (new salts and IVs each run)"
  log "$path.nodes.pem" "openssl pkcs12 -in $file.p12 -nodes -passin pass:<password>, stdout and stderr, then the exit status"
  log "$path.info.txt" "openssl pkcs12 -in $file.p12 -info -noout -passin pass:<password>, stdout and stderr, then the exit status"
}

pp=$passphrase
ca=pkcs12/ca
key=(-in pkcs12/keys/P-256/cert.pem -inkey pkcs12/keys/P-256/key.pem)
if [ "$group" = all ]; then
  for name in "${names[@]}"; do
    dir=pkcs12/keys/$name
    case_ files "$name" "$pp" ok -in "$dir/cert.pem" -inkey "$dir/key.pem" -certfile $ca/chain.pem \
      -name "$name key" -caname "intermediate CA" -caname "root CA"
  done

  chain=(-certfile $ca/chain.pem -name "P-256 key" -caname "intermediate CA")
  case_ files default "$pp" ok "${key[@]}"
  case_ files descert "$pp" ok "${key[@]}" -descert
  case_ files descert-chain "$pp" ok "${key[@]}" "${chain[@]}" -descert
  case_ files 3des-2des "$pp" ok "${key[@]}" -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-2DES
  case_ files 2des-3des "$pp" ok "${key[@]}" "${chain[@]}" -keypbe PBE-SHA1-2DES -certpbe PBE-SHA1-3DES
  case_ files none "$pp" ok "${key[@]}" "${chain[@]}" -keypbe NONE -certpbe NONE
  case_ files aes128-aes192 "$pp" ok "${key[@]}" -keypbe AES-128-CBC -certpbe AES-192-CBC
  case_ files nomac "$pp" ok "${key[@]}" -nomac
  case_ files nomac-3des "$pp" ok "${key[@]}" -nomac -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES
  case_ files noiter "$pp" ok "${key[@]}" -noiter
  case_ files nomaciter "$pp" ok "${key[@]}" -nomaciter
  case_ files iter-10000 "$pp" ok "${key[@]}" -iter 10000
  case_ files iter-1-3des "$pp" ok "${key[@]}" -iter 1 -descert -keypbe PBE-SHA1-3DES
  for digest in sha1 sha224 sha256 sha384 sha512 sha512-224 sha512-256 sha3-224 sha3-256 sha3-384 \
    sha3-512 md5 ripemd160 blake2b512 blake2s256; do
    case_ files "macalg-$digest" "$pp" ok "${key[@]}" -macalg "$digest"
  done
  for prf in sha1 sha224 sha256 sha384 sha512 sha512-224 sha512-256 sha3-224 sha3-256 sha3-384 sha3-512; do
    case_ files "pbmac1-$prf" "$pp" ok "${key[@]}" -pbmac1_pbkdf2 -pbmac1_pbkdf2_md "$prf"
  done
  case_ files pbmac1-hmac-sha512 "$pp" ok "${key[@]}" -pbmac1_pbkdf2 -macalg sha512
  case_ files pbmac1-hmac-sha3-256 "$pp" ok "${key[@]}" -pbmac1_pbkdf2 -macalg sha3-256 -pbmac1_pbkdf2_md sha384
  case_ files pbmac1-nomaciter "$pp" ok "${key[@]}" -pbmac1_pbkdf2 -nomaciter
  case_ files macsaltlen-8 "$pp" ok "${key[@]}" -macsaltlen 8
  case_ files macsaltlen-32 "$pp" ok "${key[@]}" -macsaltlen 32
  case_ files legacy-descert "$pp" ok "${key[@]}" "${chain[@]}" -legacy -descert
  case_ files nokeys "$pp" ok "${key[@]}" "${chain[@]}" -nokeys
  case_ files nocerts "$pp" ok "${key[@]}" -name "P-256 key" -nocerts
  case_ files csp-lmk-keyex "$pp" ok "${key[@]}" -name "P-256 key" -CSP "Microsoft Enhanced Cryptographic Provider v1.0" -LMK -keyex
  case_ files keysig "$pp" ok "${key[@]}" -keysig -keypbe NONE
  case_ files jdktrust "$pp" ok "${key[@]}" "${chain[@]}" -jdktrust anyExtendedKeyUsage
  case_ files name-non-ascii "$pp" ok "${key[@]}" -name "clé ✓ ключ" -caname "intermédiaire" -certfile $ca/int.pem
  case_ files password-empty "" ok "${key[@]}" "${chain[@]}" -descert
  case_ files password-non-ascii "naïve €𝄞" ok "${key[@]}" -descert -keypbe PBE-SHA1-3DES
  case_ files password-non-ascii-aes "naïve €𝄞" ok "${key[@]}"
  case_ files password-latin1 "$(printf 'caf\xe9')" ok "${key[@]}" -descert -keypbe PBE-SHA1-3DES
  case_ files password-long "$(printf 'x%.0s' {1..200})" ok "${key[@]}" -descert
  for cipher in DES-EDE3-CBC CAMELLIA-128-CBC CAMELLIA-192-CBC CAMELLIA-256-CBC ARIA-128-CBC \
    ARIA-192-CBC ARIA-256-CBC; do
    name=$(printf '%s' "${cipher%-CBC}" | tr 'A-Z' 'a-z')
    case_ files "pbes2-$name" "$pp" ok "${key[@]}" "${chain[@]}" -keypbe "$cipher" -certpbe "$cipher"
  done

  case_ unsupported macalg-sm3 "$pp" unsupported-mac "${key[@]}" -macalg sm3

  for pbe in PBE-SHA1-RC2-40:RC2-40-CBC PBE-SHA1-RC2-128:RC2-CBC PBE-SHA1-RC4-128:RC4 PBE-SHA1-RC4-40:RC4-40 \
    PBE-SHA1-DES:DES-CBC PBE-MD5-DES:DES-CBC PBE-SHA1-RC2-64:RC2-64-CBC DES-CBC:des-cbc; do
    case_ legacy "${pbe%%:*}" "$pp" "legacy:${pbe#*:}" "${key[@]}" -legacy -certpbe "${pbe%%:*}"
  done
  case_ legacy legacy "$pp" legacy:RC2-40-CBC "${key[@]}" -legacy
fi

# Passwords whose BMPString takes care to form, as hex.
passwords=(
  above:6162f49080806364 bom:efbbbf616263 c1:c1bf cont:8081 emoji:70f09f988077 f5:f5808080
  fffe:6162efbfbe6364 five:6162f8888080806364 latin1:636166e9 mixed-widths:c3a9e282ac
  overlong2:6162c0af6364 overlong3:6162e080af6364 six:6162fc84808080806364
  surrogate:6162eda0806364 trunc:616263e282
)
mkdir -p pkcs12/passwords
for entry in "${passwords[@]}"; do
  password=$(printf "$(printf '%s' "${entry#*:}" | sed 's/../\\x&/g')")
  case_ passwords "${entry%%:*}" "$password" ok "${key[@]}" -descert -keypbe PBE-SHA1-3DES
done
case_ passwords long "$(printf 'p\xc3\xa4ssw\xc3\xb6rd%.0s' {1..300})" ok "${key[@]}" -descert -keypbe PBE-SHA1-3DES

log pkcs12/cases.tsv "every file with its password in hex, the outcome oxi-ssl gives, and the export options"

rm -rf -- "$out/pkcs12"
mv pkcs12 "$out/pkcs12"
if [ "$group" = passwords ]; then
  stale='^pkcs12/(passwords/|cases\.tsv\t)'
else
  stale='^pkcs12/'
fi
grep -v -P "$stale" "$out/MANIFEST.tsv" > "$work/kept.tsv" || true
cat "$work/kept.tsv" "$work/manifest.tsv" > "$out/MANIFEST.tsv"
echo "wrote $out/pkcs12 ($(grep -c . "$out/pkcs12/cases.tsv") lines in cases.tsv)"
