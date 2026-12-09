#!/usr/bin/env bash
# Usage: scripts/key-fixtures.sh ORACLE OUTDIR [GROUP...]
#
# Adds the key files that are not post-quantum to an oracle fixture folder
# that scripts/oracle-fixtures.sh made (crates/oxi-ssl-conformance/vectors/
# oracle/<version>), and their lines to its MANIFEST.tsv. Run it after that
# script, which replaces the whole folder. The groups, all of them when none
# is named:
#
# classical  For X25519, X448, ED25519, ED448, and EC on P-256, P-384, and
#            P-521, keys/<name>/ gets two keys from `genpkey`, one written as
#            PEM and one as DER, and each one's public key from `pkey
#            -pubout`. keys/P-256/ also gets the PEM key and its public key
#            with compressed and hybrid points (`pkey -ec_conv_form`), and a
#            key with explicit curve parameters (`-pkeyopt
#            ec_param_enc:explicit`) with its public key.
# sec1       For each curve, keys/SEC1-<curve>/ gets a `genpkey` key as
#            PKCS#8 and its public key, and the same key in the SEC1 forms:
#            `pkey -traditional`, `ec -outform DER`, `ec -no_public`, and
#            `ec -conv_form compressed`; P-256 also `ec -param_enc explicit`.
# rsa        keys/RSA-2048/, RSA-3072/, and RSA-4096/ get a `genpkey` key as
#            PEM and its public key, another written as DER and its public
#            key, and the PEM key's PKCS#1 forms: `pkey -traditional`, `rsa
#            -traditional -outform DER`, and `rsa -RSAPublicKey_out` as PEM
#            and DER. RSA-2048/ also gets a three-prime key, as PKCS#8 and
#            PKCS#1. keys/RSA-PSS/ gets 2048-bit RSA-PSS keys without
#            parameters (PEM and DER), with all three parameters set, with
#            only the hash set, and with the defaults written out, each with
#            its public key.
# multiprime keys/RSA-MULTIPRIME/ gets `genpkey` keys of more than two
#            primes (RFC 8017, section 3.2), each as PKCS#8 PEM and in its
#            PKCS#1 form from `pkey -traditional`: 2048 bits of three
#            primes, also encrypted by `pkcs8 -topk8 -v2 aes-256-cbc` under
#            the passphrase of the encrypted group; 3072 bits of three; 4096
#            of four and 8192 of five, whose coefficients after the first
#            the oracle writes against the wrong products of primes
#            (docs/research/rsa-multi-prime.md); and a 2048-bit RSA-PSS key
#            of three primes.
# encrypted  encrypted-keys/<name>/ gets a `genpkey` key, plain.pem, its
#            PKCS#8 DER, plain.der, and the key encrypted by `pkcs8 -topk8`
#            under the passphrase in encrypted-keys/passphrase.txt: with each
#            AES-CBC cipher and HMAC-SHA-256 for X25519, X448, ED25519, ED448,
#            P-256, P-384, P-521, ML-KEM-768, ML-DSA-65, and
#            SLH-DSA-SHA2-128s; with every cipher and every PRF, at 1 and
#            10,000 iterations, and as DER for ED25519, and with Triple DES
#            and each Camellia and ARIA cipher in CBC mode and HMAC-SHA-256;
#            and as `genpkey -aes-256-cbc` writes it for ML-DSA-65, whose
#            key comes from the seed 00 01 .. 1f so that both files hold it.
#            encrypted-keys/refused/ gets the ED25519 key under schemes
#            oxi-ssl did not read when the group was written.
# modes      encrypted-modes/ gets a `genpkey` Ed25519 key, plain.pem, its
#            PKCS#8 DER, plain.der, 48 bytes, whole semiblocks for the key
#            wraps, and the key encrypted by `pkcs8 -topk8 -v2` under the
#            passphrase of the encrypted group with each PBES2 cipher outside
#            CBC and ECB the oracle writes: AES, Camellia, and ARIA in OFB
#            and CFB, Camellia and ARIA in CTR, AES's key wraps with and
#            without padding, and AES's CFB8 and CFB1, which it writes as
#            CFB; and with scrypt under AES-256-OFB and AES-256-WRAP-PAD.
# legacy     keys/LEGACY-ENCRYPTED/ gets a 2048-bit RSA key and a P-256 key
#            from `genpkey`, and each encrypted in the traditional PEM form,
#            with `Proc-Type` and `DEK-Info` headers, under the passphrase of
#            the encrypted group: `rsa -aes256 -traditional` and `ec -aes256`.
#
# genpkey takes no seed for these algorithms, and the salt and IV of an
# encrypted key are random, so every run writes new files. A rerun of a
# group removes that group's files and manifest lines of the last run first.
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "usage: $0 ORACLE OUTDIR [classical|sec1|rsa|multiprime|encrypted|modes|legacy]..." >&2
  exit 2
fi
oracle=$(command -v "$1")
out=$2
shift 2
groups=("$@")
if [ ${#groups[@]} -eq 0 ]; then groups=(classical sec1 rsa multiprime encrypted modes legacy); fi
if [ ! -f "$out/MANIFEST.tsv" ]; then
  echo "$out has no MANIFEST.tsv; run scripts/oracle-fixtures.sh first" >&2
  exit 2
fi
out=$(cd "$out" && pwd)

# As in scripts/oracle-fixtures.sh: no configuration file, fixed locale.
export OPENSSL_CONF=/dev/null
export LC_ALL=C

passphrase="oxi-ssl fixture passphrase"

work=$(mktemp -d "$out/.key-fixtures.XXXXXX")
cleanup() { if [ -d "$work" ]; then rm -r -- "$work"; fi; }
trap cleanup EXIT
cd "$work"
: > manifest.tsv

log() { printf '%s\t%s\n' "$1" "$2" >> "$work/manifest.tsv"; }

# made FILE NOTE ARGS...: run openssl ARGS, which write FILE themselves. The
# oracle reads no stdin, so a passphrase prompt fails instead of hanging.
made() {
  local f=$1 note=$2; shift 2
  "$oracle" "$@" </dev/null
  log "$f" "openssl $*$note"
}

# The folders the groups of this run own.
folders=()

classical() {
  local names=(X25519 X448 ED25519 ED448 P-256 P-384 P-521) name dir gen form
  for name in "${names[@]}"; do
    dir=keys/$name
    mkdir -p "$dir"
    folders+=("$dir")
    case $name in
      P-*) gen=(-algorithm EC -pkeyopt "ec_paramgen_curve:$name") ;;
      *) gen=(-algorithm "$name") ;;
    esac
    made "$dir/priv.pem" " (a new key each run)" genpkey "${gen[@]}" -out "$dir/priv.pem"
    made "$dir/priv.der" " (a new key each run)" genpkey "${gen[@]}" -outform DER -out "$dir/priv.der"
    made "$dir/pub.pem" "" pkey -in "$dir/priv.pem" -pubout -out "$dir/pub.pem"
    made "$dir/pub.der" "" pkey -inform DER -in "$dir/priv.der" -pubout -outform DER -out "$dir/pub.der"
  done

  dir=keys/P-256
  for form in compressed hybrid; do
    made "$dir/priv-$form.pem" "" pkey -in "$dir/priv.pem" -ec_conv_form "$form" -out "$dir/priv-$form.pem"
    made "$dir/pub-$form.pem" "" pkey -in "$dir/priv.pem" -ec_conv_form "$form" -pubout -out "$dir/pub-$form.pem"
  done
  made "$dir/priv-explicit.der" " (a new key each run)" genpkey -algorithm EC \
    -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:explicit -outform DER -out "$dir/priv-explicit.der"
  made "$dir/pub-explicit.der" "" pkey -inform DER -in "$dir/priv-explicit.der" -pubout -outform DER \
    -out "$dir/pub-explicit.der"
}

sec1() {
  local curve dir
  for curve in P-256 P-384 P-521; do
    dir=keys/SEC1-$curve
    mkdir -p "$dir"
    folders+=("$dir")
    made "$dir/priv.pem" " (a new key each run)" genpkey -algorithm EC \
      -pkeyopt "ec_paramgen_curve:$curve" -out "$dir/priv.pem"
    made "$dir/pub.pem" "" pkey -in "$dir/priv.pem" -pubout -out "$dir/pub.pem"
    made "$dir/priv-sec1.pem" "" pkey -in "$dir/priv.pem" -traditional -out "$dir/priv-sec1.pem"
    made "$dir/priv-sec1.der" "" ec -in "$dir/priv.pem" -outform DER -out "$dir/priv-sec1.der"
    made "$dir/priv-sec1-no-public.pem" "" ec -in "$dir/priv.pem" -no_public \
      -out "$dir/priv-sec1-no-public.pem"
    made "$dir/priv-sec1-compressed.pem" "" ec -in "$dir/priv.pem" -conv_form compressed \
      -out "$dir/priv-sec1-compressed.pem"
  done
  dir=keys/SEC1-P-256
  made "$dir/priv-sec1-explicit.pem" "" ec -in "$dir/priv.pem" -param_enc explicit \
    -out "$dir/priv-sec1-explicit.pem"
}

rsa() {
  local bits dir name option
  for bits in 2048 3072 4096; do
    dir=keys/RSA-$bits
    mkdir -p "$dir"
    folders+=("$dir")
    made "$dir/priv.pem" " (a new key each run)" genpkey -algorithm RSA \
      -pkeyopt "rsa_keygen_bits:$bits" -out "$dir/priv.pem"
    made "$dir/priv.der" " (a new key each run)" genpkey -algorithm RSA \
      -pkeyopt "rsa_keygen_bits:$bits" -outform DER -out "$dir/priv.der"
    made "$dir/pub.pem" "" pkey -in "$dir/priv.pem" -pubout -out "$dir/pub.pem"
    made "$dir/pub.der" "" pkey -inform DER -in "$dir/priv.der" -pubout -outform DER -out "$dir/pub.der"
    made "$dir/priv-pkcs1.pem" "" pkey -in "$dir/priv.pem" -traditional -out "$dir/priv-pkcs1.pem"
    made "$dir/priv-pkcs1.der" "" rsa -in "$dir/priv.pem" -traditional -outform DER \
      -out "$dir/priv-pkcs1.der"
    made "$dir/pub-pkcs1.pem" "" rsa -in "$dir/priv.pem" -RSAPublicKey_out -out "$dir/pub-pkcs1.pem"
    made "$dir/pub-pkcs1.der" "" rsa -in "$dir/priv.pem" -RSAPublicKey_out -outform DER \
      -out "$dir/pub-pkcs1.der"
  done
  dir=keys/RSA-2048
  made "$dir/priv-3prime.pem" " (a new key each run)" genpkey -algorithm RSA \
    -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_keygen_primes:3 -out "$dir/priv-3prime.pem"
  made "$dir/priv-3prime-pkcs1.pem" "" pkey -in "$dir/priv-3prime.pem" -traditional \
    -out "$dir/priv-3prime-pkcs1.pem"

  dir=keys/RSA-PSS
  mkdir -p "$dir"
  folders+=("$dir")
  # Each RSA-PSS key's -pkeyopt settings: none, all three, the hash only,
  # and the defaults, which OpenSSL writes as an empty SEQUENCE.
  local names=(priv priv-sha256 priv-sha384 priv-sha1)
  local settings=(
    ""
    "rsa_pss_keygen_md:sha256 rsa_pss_keygen_mgf1_md:sha256 rsa_pss_keygen_saltlen:32"
    "rsa_pss_keygen_md:sha384"
    "rsa_pss_keygen_md:sha1"
  )
  local i args
  for i in "${!names[@]}"; do
    name=${names[$i]}
    args=(-algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048)
    for option in ${settings[$i]}; do args+=(-pkeyopt "$option"); done
    made "$dir/$name.pem" " (a new key each run)" genpkey "${args[@]}" -out "$dir/$name.pem"
    made "$dir/pub${name#priv}.pem" "" pkey -in "$dir/$name.pem" -pubout -out "$dir/pub${name#priv}.pem"
  done
  made "$dir/priv.der" " (a new key each run)" genpkey -algorithm RSA-PSS \
    -pkeyopt rsa_keygen_bits:2048 -outform DER -out "$dir/priv.der"
  made "$dir/pub.der" "" pkey -inform DER -in "$dir/priv.der" -pubout -outform DER -out "$dir/pub.der"
}

multiprime() {
  local dir=keys/RSA-MULTIPRIME name spec
  mkdir -p "$dir"
  folders+=("$dir")
  for spec in 2048:3 3072:3 4096:4 8192:5; do
    name=priv-${spec%:*}-${spec#*:}
    made "$dir/$name.pem" " (a new key each run)" genpkey -algorithm RSA \
      -pkeyopt "rsa_keygen_bits:${spec%:*}" -pkeyopt "rsa_keygen_primes:${spec#*:}" \
      -out "$dir/$name.pem"
    made "$dir/$name-pkcs1.pem" "" pkey -in "$dir/$name.pem" -traditional -out "$dir/$name-pkcs1.pem"
  done
  made "$dir/priv-2048-3-aes256.pem" " (a new salt and IV each run)" pkcs8 -topk8 \
    -in "$dir/priv-2048-3.pem" -v2 aes-256-cbc -passout "pass:$passphrase" \
    -out "$dir/priv-2048-3-aes256.pem"
  made "$dir/priv-pss-2048-3.pem" " (a new key each run)" genpkey -algorithm RSA-PSS \
    -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_keygen_primes:3 -out "$dir/priv-pss-2048-3.pem"
}

encrypted() {
  local names=(X25519 X448 ED25519 ED448 P-256 P-384 P-521 ML-KEM-768 ML-DSA-65 SLH-DSA-SHA2-128s)
  local ciphers=(aes-128-cbc aes-192-cbc aes-256-cbc)
  local other_ciphers=(des-ede3-cbc camellia-128-cbc camellia-192-cbc camellia-256-cbc aria-128-cbc
    aria-192-cbc aria-256-cbc)
  local prfs=(hmacWithSHA1 hmacWithSHA224 hmacWithSHA256 hmacWithSHA384 hmacWithSHA512
    hmacWithSHA512-224 hmacWithSHA512-256 hmac-sha3-224 hmac-sha3-256 hmac-sha3-384 hmac-sha3-512)
  local salted=" (a new salt and IV each run)" pass="pass:$passphrase" name dir gen cipher prf note
  local ml_dsa_seed=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
  mkdir -p encrypted-keys
  folders+=(encrypted-keys)
  printf '%s' "$passphrase" > encrypted-keys/passphrase.txt
  log encrypted-keys/passphrase.txt "the passphrase of every encrypted key here, without a newline"
  for name in "${names[@]}"; do
    dir=encrypted-keys/$name
    mkdir -p "$dir"
    case $name in
      P-*) gen=(-algorithm EC -pkeyopt "ec_paramgen_curve:$name") ;;
      # genpkey.pem below encrypts this key, so it comes from a seed.
      ML-DSA-65) gen=(-algorithm "$name" -pkeyopt "hexseed:$ml_dsa_seed") ;;
      *) gen=(-algorithm "$name") ;;
    esac
    note=" (a new key each run)"
    if [ "$name" = ML-DSA-65 ]; then note=""; fi
    made "$dir/plain.pem" "$note" genpkey "${gen[@]}" -out "$dir/plain.pem"
    made "$dir/plain.der" "" pkcs8 -topk8 -nocrypt -in "$dir/plain.pem" -outform DER -out "$dir/plain.der"
    for cipher in "${ciphers[@]}"; do
      if [ "$name" = ED25519 ]; then
        for prf in "${prfs[@]}"; do
          made "$dir/$cipher-$prf.pem" "$salted" pkcs8 -topk8 -in "$dir/plain.pem" -v2 "$cipher" \
            -v2prf "$prf" -passout "$pass" -out "$dir/$cipher-$prf.pem"
        done
      else
        made "$dir/$cipher-hmacWithSHA256.pem" "$salted" pkcs8 -topk8 -in "$dir/plain.pem" \
          -v2 "$cipher" -v2prf hmacWithSHA256 -passout "$pass" -out "$dir/$cipher-hmacWithSHA256.pem"
      fi
    done
  done

  dir=encrypted-keys/ED25519
  made "$dir/iter-1.pem" "$salted" pkcs8 -topk8 -in "$dir/plain.pem" -iter 1 -passout "$pass" \
    -out "$dir/iter-1.pem"
  made "$dir/iter-10000.pem" "$salted" pkcs8 -topk8 -in "$dir/plain.pem" -iter 10000 \
    -passout "$pass" -out "$dir/iter-10000.pem"
  made "$dir/default.der" "$salted" pkcs8 -topk8 -in "$dir/plain.pem" -passout "$pass" \
    -outform DER -out "$dir/default.der"
  for cipher in "${other_ciphers[@]}"; do
    made "$dir/$cipher-hmacWithSHA256.pem" "$salted" pkcs8 -topk8 -in "$dir/plain.pem" \
      -v2 "$cipher" -v2prf hmacWithSHA256 -passout "$pass" -out "$dir/$cipher-hmacWithSHA256.pem"
  done
  dir=encrypted-keys/ML-DSA-65
  made "$dir/genpkey.pem" "$salted" genpkey -algorithm ML-DSA-65 -pkeyopt "hexseed:$ml_dsa_seed" \
    -aes-256-cbc -pass "$pass" -out "$dir/genpkey.pem"

  dir=encrypted-keys/refused
  mkdir -p "$dir"
  local source=encrypted-keys/ED25519/plain.pem
  made "$dir/scrypt.pem" "$salted" pkcs8 -topk8 -in "$source" -scrypt -passout "$pass" \
    -out "$dir/scrypt.pem"
  made "$dir/pbe-sha1-3des.pem" "$salted" pkcs8 -topk8 -in "$source" -v1 PBE-SHA1-3DES \
    -passout "$pass" -out "$dir/pbe-sha1-3des.pem"
  made "$dir/aes-128-ofb.pem" "$salted" pkcs8 -topk8 -in "$source" -v2 aes-128-ofb \
    -passout "$pass" -out "$dir/aes-128-ofb.pem"
  made "$dir/hmacWithMD5.pem" "$salted" pkcs8 -topk8 -in "$source" -v2prf hmacWithMD5 \
    -passout "$pass" -out "$dir/hmacWithMD5.pem"
}

modes() {
  local dir=encrypted-modes pass="pass:$passphrase" cipher
  local salted=" (a new salt and IV each run)"
  local ciphers=(aes-128-ofb aes-192-ofb aes-256-ofb aes-128-cfb aes-192-cfb aes-256-cfb
    aes-128-cfb8 aes-256-cfb1 camellia-128-ofb camellia-192-ofb camellia-256-ofb camellia-128-cfb
    camellia-192-cfb camellia-256-cfb camellia-128-ctr camellia-192-ctr camellia-256-ctr
    aria-128-ofb aria-192-ofb aria-256-ofb aria-128-cfb aria-192-cfb aria-256-cfb aria-128-ctr
    aria-192-ctr aria-256-ctr id-aes128-wrap id-aes192-wrap id-aes256-wrap id-aes128-wrap-pad
    id-aes192-wrap-pad id-aes256-wrap-pad)
  mkdir -p "$dir"
  folders+=("$dir")
  made "$dir/plain.pem" " (a new key each run)" genpkey -algorithm ED25519 -out "$dir/plain.pem"
  made "$dir/plain.der" "" pkcs8 -topk8 -nocrypt -in "$dir/plain.pem" -outform DER -out "$dir/plain.der"
  for cipher in "${ciphers[@]}"; do
    made "$dir/$cipher.pem" "$salted" pkcs8 -topk8 -in "$dir/plain.pem" -v2 "$cipher" \
      -passout "$pass" -out "$dir/$cipher.pem"
  done
  for cipher in aes-256-ofb id-aes256-wrap-pad; do
    made "$dir/scrypt-$cipher.pem" "$salted" pkcs8 -topk8 -in "$dir/plain.pem" -scrypt \
      -v2 "$cipher" -passout "$pass" -out "$dir/scrypt-$cipher.pem"
  done
}

legacy() {
  local dir=keys/LEGACY-ENCRYPTED pass="pass:$passphrase"
  mkdir -p "$dir"
  folders+=("$dir")
  made "$dir/priv-rsa.pem" " (a new key each run)" genpkey -algorithm RSA \
    -pkeyopt rsa_keygen_bits:2048 -out "$dir/priv-rsa.pem"
  made "$dir/priv-rsa-aes256.pem" " (a new salt each run)" rsa -in "$dir/priv-rsa.pem" -aes256 \
    -traditional -passout "$pass" -out "$dir/priv-rsa-aes256.pem"
  made "$dir/priv-ec.pem" " (a new key each run)" genpkey -algorithm EC \
    -pkeyopt ec_paramgen_curve:P-256 -out "$dir/priv-ec.pem"
  made "$dir/priv-ec-aes256.pem" " (a new salt each run)" ec -in "$dir/priv-ec.pem" -aes256 \
    -passout "$pass" -out "$dir/priv-ec-aes256.pem"
}

patterns=()
for group in "${groups[@]}"; do
  case $group in
    classical) patterns+=('keys/(X25519|X448|ED25519|ED448|P-256|P-384|P-521)/') ;;
    sec1) patterns+=('keys/SEC1-P-(256|384|521)/') ;;
    rsa) patterns+=('keys/RSA-(2048|3072|4096|PSS)/') ;;
    multiprime) patterns+=('keys/RSA-MULTIPRIME/') ;;
    encrypted) patterns+=('encrypted-keys/') ;;
    modes) patterns+=('encrypted-modes/') ;;
    legacy) patterns+=('keys/LEGACY-ENCRYPTED/') ;;
    *) echo "unknown group: $group" >&2; exit 2 ;;
  esac
  "$group"
done

# Swap the new files in for the last run's, then the manifest lines.
for folder in "${folders[@]}"; do
  if [ -d "$out/$folder" ]; then rm -r -- "${out:?}/$folder"; fi
  mv "$folder" "$out/$folder"
done
pattern="^($(IFS='|'; echo "${patterns[*]}"))"
{ grep -Ev "$pattern" "$out/MANIFEST.tsv" || true; cat manifest.tsv; } > merged.tsv
mv merged.tsv "$out/MANIFEST.tsv"
echo "wrote $(wc -l < manifest.tsv) key files to $out (${groups[*]})"
