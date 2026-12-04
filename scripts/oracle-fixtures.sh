#!/usr/bin/env bash
# Usage: scripts/oracle-fixtures.sh ORACLE OUTDIR
#
# Regenerates the black-box fixtures in docs/research/pqc-oracle.md from one
# openssl binary. Every input is fixed (seeds, messages, encapsulation and
# signing entropy), so two runs against the same binary write the same bytes.
# Each OUTDIR gets MANIFEST.tsv, one line per file: the path and the command
# that made it, with the binary written as `openssl` and run from OUTDIR.
#
# Two things are rewritten so the files do not change between runs or
# machines, and the manifest says where: the per-thread number that starts
# each line of an OpenSSL error stack becomes <thread>, and the CPUINFO value
# of `version -c` and `version -a` becomes <cpuinfo>.
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 ORACLE OUTDIR" >&2
  exit 2
fi
oracle=$(command -v "$1")
out=$2
case "$out" in
  "" | / ) echo "refusing OUTDIR '$out'" >&2; exit 2 ;;
esac

# The oracle runs with no configuration file, so the caller's openssl.cnf
# cannot change what it writes. The default provider loads on its own.
export OPENSSL_CONF=/dev/null
export LC_ALL=C

mkdir -p "$(dirname "$out")"
work=$(mktemp -d "$out.new.XXXXXX")
work=$(cd "$work" && pwd)
cleanup() { if [ -d "$work" ]; then rm -r -- "$work"; fi; }
trap cleanup EXIT
cd "$work"
# Paths stay relative to OUTDIR so no command line or message names the
# temporary directory.
tmp=.tmp
mkdir -p "$tmp"
: > MANIFEST.tsv

log() { printf '%s\t%s\n' "$1" "$2" >> "$work/MANIFEST.tsv"; }
o() { "$oracle" "$@"; }
mask_thread() { sed -E 's/^[0-9A-F]{16}:error:/<thread>:error:/'; }

# cap FILE ARGS...: run openssl ARGS, write its stdout to FILE.
cap() {
  local f=$1; shift
  o "$@" > "$f"
  log "$f" "openssl $* > $(basename "$f")"
}

# made FILE ARGS...: run openssl ARGS, which write FILE themselves.
made() {
  local f=$1; shift
  o "$@"
  log "$f" "openssl $*"
}

# outcome FILE [STDIN] -- ARGS...: run openssl ARGS that may fail, and write
# the command, its exit status, its stdout, and its stderr to FILE.
outcome() {
  local f=$1 in=/dev/null shown=""
  shift
  if [ "$1" != "--" ]; then in=$1; shown=" < $(basename "$in")"; shift; fi
  shift
  local rc=0
  o "$@" < "$in" > "$tmp/so" 2> "$tmp/se" || rc=$?
  {
    printf '$ openssl %s%s\n' "$*" "$shown"
    printf 'exit: %s\n' "$rc"
    printf -- '--- stdout\n'
    cat "$tmp/so"
    printf -- '--- stderr\n'
    mask_thread < "$tmp/se"
  } > "$f"
  log "$f" "openssl $*$shown (exit status, stdout, stderr; thread numbers masked)"
}

# hexseq START COUNT: COUNT bytes counting up from START, as hex.
hexseq() {
  local i s=""
  for ((i = 0; i < $2; i++)); do s+=$(printf '%02x' $((($1 + i) & 255))); done
  printf '%s' "$s"
}

# binfile FILE HEX: write the bytes HEX names to FILE.
binfile() {
  local hex=$2 esc="" i
  for ((i = 0; i < ${#hex}; i += 2)); do esc+="\\x${hex:i:2}"; done
  printf "$esc" > "$1"
}

# --- Inputs --------------------------------------------------------------
mkdir -p inputs
printf 'The quick brown fox jumps over the lazy dog' > inputs/msg.txt
log inputs/msg.txt "printf 'The quick brown fox jumps over the lazy dog'"
printf 'abc' > inputs/abc.txt
log inputs/abc.txt "printf 'abc'"
: > inputs/empty.bin
log inputs/empty.bin "empty file"
binfile inputs/mu.bin "$(hexseq 0 64)"
log inputs/mu.bin "64 bytes 00 01 .. 3f (an external mu value)"

ikme=$(hexseq 128 32)
entropy=$(hexseq 32 32)

# --- version and list ----------------------------------------------------
mkdir -p version list
cap version/version.txt version
for flag in v b o f p d m r; do cap "version/version-$flag.txt" version "-$flag"; done
o version -c | sed -E 's/^(CPUINFO: ).*/\1<cpuinfo>/' > version/version-c.txt
log version/version-c.txt "openssl version -c > version-c.txt (CPUINFO value masked)"
o version -a | sed -E 's/^(CPUINFO: ).*/\1<cpuinfo>/' > version/version-a.txt
log version/version-a.txt "openssl version -a > version-a.txt (CPUINFO value masked)"
for what in digest-algorithms kem-algorithms signature-algorithms key-managers \
  public-key-algorithms key-exchange-algorithms; do
  cap "list/$what.txt" list "-$what"
done

# --- Keys ----------------------------------------------------------------
# family name, seed bytes, kind (kem, sig) per parameter set
algs=(
  "ML-KEM-512 ml-kem 64 kem"
  "ML-KEM-768 ml-kem 64 kem"
  "ML-KEM-1024 ml-kem 64 kem"
  "ML-DSA-44 ml-dsa 32 mldsa"
  "ML-DSA-65 ml-dsa 32 mldsa"
  "ML-DSA-87 ml-dsa 32 mldsa"
  "SLH-DSA-SHA2-128s slh-dsa 48 slh"
  "SLH-DSA-SHA2-128f slh-dsa 48 slh"
  "SLH-DSA-SHA2-192s slh-dsa 72 slh"
  "SLH-DSA-SHA2-192f slh-dsa 72 slh"
  "SLH-DSA-SHA2-256s slh-dsa 96 slh"
  "SLH-DSA-SHA2-256f slh-dsa 96 slh"
  "SLH-DSA-SHAKE-128s slh-dsa 48 slh"
  "SLH-DSA-SHAKE-128f slh-dsa 48 slh"
  "SLH-DSA-SHAKE-192s slh-dsa 72 slh"
  "SLH-DSA-SHAKE-192f slh-dsa 72 slh"
  "SLH-DSA-SHAKE-256s slh-dsa 96 slh"
  "SLH-DSA-SHAKE-256f slh-dsa 96 slh"
)
formats=(seed-priv seed-only priv-only oqskeypair bare-seed bare-priv)

for row in "${algs[@]}"; do
  read -r alg fam seedlen kind <<< "$row"
  d="keys/$alg"
  mkdir -p "$d"
  seed=$(hexseq 0 "$seedlen")
  printf '%s\n' "$seed" > "$d/seed.hex"
  log "$d/seed.hex" "the seed: $seedlen bytes 00 01 .. counting up, as hex"

  made "$d/priv.pem" genpkey -algorithm "$alg" -pkeyopt "hexseed:$seed" -out "$d/priv.pem"
  made "$d/priv.der" genpkey -algorithm "$alg" -pkeyopt "hexseed:$seed" -outform DER -out "$d/priv.der"
  cap "$d/genpkey-text.txt" genpkey -algorithm "$alg" -pkeyopt "hexseed:$seed" -text
  if [ "$fam" != slh-dsa ]; then
    for f in "${formats[@]}"; do
      made "$d/priv-$f.pem" pkey -provparam "$fam.output_formats=$f" -in "$d/priv.pem" -out "$d/priv-$f.pem"
      made "$d/priv-$f.der" pkey -provparam "$fam.output_formats=$f" -in "$d/priv.pem" -outform DER -out "$d/priv-$f.der"
    done
    cap "$d/text-priv-only.txt" pkey -in "$d/priv-priv-only.pem" -text -noout
  fi
  made "$d/pub.pem" pkey -in "$d/priv.pem" -pubout -out "$d/pub.pem"
  made "$d/pub.der" pkey -in "$d/priv.pem" -pubout -outform DER -out "$d/pub.der"
  cap "$d/priv.asn1parse.txt" asn1parse -inform DER -in "$d/priv.der" -i
  cap "$d/pub.asn1parse.txt" asn1parse -inform DER -in "$d/pub.der" -i
  cap "$d/text.txt" pkey -in "$d/priv.pem" -text -noout
  cap "$d/text_pub.txt" pkey -in "$d/priv.pem" -text_pub -noout
  cap "$d/pub-text.txt" pkey -pubin -in "$d/pub.pem" -text -noout
  cap "$d/pubout-text.txt" pkey -in "$d/priv.pem" -pubout -text

  case "$kind" in
    kem)
      made "$d/ct.bin" pkeyutl -encap -pubin -inkey "$d/pub.pem" -pkeyopt "hexikme:$ikme" -out "$d/ct.bin" -secret "$d/ss.bin"
      log "$d/ss.bin" "written by the command for $d/ct.bin"
      cap "$d/encap-hexdump.txt" pkeyutl -encap -pubin -inkey "$d/pub.pem" -pkeyopt "hexikme:$ikme" -secret /dev/null -hexdump
      made "$d/ss-decap.bin" pkeyutl -decap -inkey "$d/priv.pem" -in "$d/ct.bin" -secret "$d/ss-decap.bin"
      first=$(od -An -tu1 -N1 "$d/ct.bin" | tr -d ' ')
      { printf "\\x$(printf '%02x' $((first ^ 1)))"; tail -c +2 "$d/ct.bin"; } > "$d/ct-corrupt.bin"
      log "$d/ct-corrupt.bin" "ct.bin with the low bit of byte 0 flipped"
      made "$d/ss-reject.bin" pkeyutl -decap -inkey "$d/priv.pem" -in "$d/ct-corrupt.bin" -secret "$d/ss-reject.bin"
      ;;
    mldsa)
      made "$d/sig-det.bin" pkeyutl -sign -inkey "$d/priv.pem" -in inputs/msg.txt -pkeyopt deterministic:1 -out "$d/sig-det.bin"
      made "$d/sig-det-ctx.bin" pkeyutl -sign -inkey "$d/priv.pem" -in inputs/msg.txt -pkeyopt deterministic:1 -pkeyopt context-string:oxi-ssl -out "$d/sig-det-ctx.bin"
      made "$d/sig-entropy.bin" pkeyutl -sign -inkey "$d/priv.pem" -in inputs/msg.txt -pkeyopt "hextest-entropy:$entropy" -out "$d/sig-entropy.bin"
      made "$d/sig-msgenc0.bin" pkeyutl -sign -inkey "$d/priv.pem" -in inputs/msg.txt -pkeyopt deterministic:1 -pkeyopt message-encoding:0 -out "$d/sig-msgenc0.bin"
      made "$d/sig-mu.bin" pkeyutl -sign -inkey "$d/priv.pem" -in inputs/mu.bin -pkeyopt deterministic:1 -pkeyopt mu:1 -out "$d/sig-mu.bin"
      outcome "$d/verify-det.txt" -- pkeyutl -verify -pubin -inkey "$d/pub.pem" -in inputs/msg.txt -sigfile "$d/sig-det.bin"
      outcome "$d/verify-det-ctx.txt" -- pkeyutl -verify -pubin -inkey "$d/pub.pem" -in inputs/msg.txt -sigfile "$d/sig-det-ctx.bin" -pkeyopt context-string:oxi-ssl
      outcome "$d/verify-ctx-missing.txt" -- pkeyutl -verify -pubin -inkey "$d/pub.pem" -in inputs/msg.txt -sigfile "$d/sig-det-ctx.bin"
      outcome "$d/verify-mu.txt" -- pkeyutl -verify -pubin -inkey "$d/pub.pem" -in inputs/mu.bin -sigfile "$d/sig-mu.bin" -pkeyopt mu:1
      ;;
    slh)
      made "$d/sig-det.bin" pkeyutl -sign -inkey "$d/priv.pem" -in inputs/msg.txt -pkeyopt deterministic:1 -out "$d/sig-det.bin"
      outcome "$d/verify-det.txt" -- pkeyutl -verify -pubin -inkey "$d/pub.pem" -in inputs/msg.txt -sigfile "$d/sig-det.bin"
      ;;
  esac
done

# --- HashSLH-DSA ---------------------------------------------------------
# The command line has no HashSLH-DSA, so M' = 1 || len(ctx) || ctx ||
# DER(OID) || PH(M) of FIPS 205 Algorithm 23 is built here, with the digest
# `openssl dgst` computes, and signed as is with message-encoding:0: every
# pre-hash function, on one fast set, with the context "oxi-ssl".
d=keys/SLH-DSA-SHAKE-128f
ctx=$(printf 'oxi-ssl' | od -An -tx1 | tr -d ' \n')
# dgst name, last arc of the OID under 2.16.840.1.101.3.4.2, XOF length
prehash=(
  "sha256 01" "sha384 02" "sha512 03" "sha224 04" "sha512-224 05" "sha512-256 06"
  "sha3-224 07" "sha3-256 08" "sha3-384 09" "sha3-512 0a" "shake128 0b 32" "shake256 0c 64"
)
for row in "${prehash[@]}"; do
  read -r g arc xoflen <<< "$row"
  dgst=(dgst "-$g" -binary)
  if [ -n "$xoflen" ]; then dgst=(dgst "-$g" -xoflen "$xoflen" -binary); fi
  ph=$(o "${dgst[@]}" inputs/msg.txt | od -An -tx1 | tr -d ' \n')
  binfile "$d/prehash-$g.bin" "0107${ctx}06096086480165030402${arc}${ph}"
  log "$d/prehash-$g.bin" "01 07 'oxi-ssl' 06 09 60 86 48 01 65 03 04 02 $arc, then the output of: openssl ${dgst[*]} inputs/msg.txt"
  made "$d/sig-prehash-$g.bin" pkeyutl -sign -inkey "$d/priv.pem" -in "$d/prehash-$g.bin" -pkeyopt deterministic:1 -pkeyopt message-encoding:0 -out "$d/sig-prehash-$g.bin"
done

# --- Private key format controls ----------------------------------------
mkdir -p formats
s32=$(hexseq 0 32)
s64=$(hexseq 0 64)
made formats/ml-dsa-44-retain-seed-no.der genpkey -provparam ml-dsa.retain_seed=no -algorithm ML-DSA-44 -pkeyopt "hexseed:$s32" -outform DER -out formats/ml-dsa-44-retain-seed-no.der
made formats/ml-kem-512-retain-seed-no.der genpkey -provparam ml-kem.retain_seed=no -algorithm ML-KEM-512 -pkeyopt "hexseed:$s64" -outform DER -out formats/ml-kem-512-retain-seed-no.der
cap formats/ml-dsa-44-retain-seed-no-text.txt pkey -provparam ml-dsa.retain_seed=no -in keys/ML-DSA-44/priv.pem -text -noout
made formats/ml-dsa-44-retain-seed-no-list.der pkey -provparam ml-dsa.retain_seed=no -provparam "ml-dsa.output_formats=seed-only,priv-only" -in keys/ML-DSA-44/priv.pem -outform DER -out formats/ml-dsa-44-retain-seed-no-list.der
made formats/ml-dsa-44-prefer-seed-no.der pkey -provparam ml-dsa.prefer_seed=no -in keys/ML-DSA-44/priv.pem -outform DER -out formats/ml-dsa-44-prefer-seed-no.der
made formats/ml-dsa-44-seed-only-then-priv-only.der pkey -provparam "ml-dsa.output_formats=seed-only,priv-only" -in keys/ML-DSA-44/priv-priv-only.pem -outform DER -out formats/ml-dsa-44-seed-only-then-priv-only.der
outcome formats/ml-dsa-44-seed-only-without-seed.txt -- pkey -provparam ml-dsa.output_formats=seed-only -in keys/ML-DSA-44/priv-priv-only.pem -outform DER -out "$tmp/x.der"
outcome formats/ml-dsa-44-unknown-output-format.txt -- pkey -provparam ml-dsa.output_formats=bogus -in keys/ML-DSA-44/priv.pem -outform DER -out "$tmp/x.der"
outcome formats/ml-dsa-44-input-format-disabled.txt -- pkey -provparam ml-dsa.input_formats=seed-only -in keys/ML-DSA-44/priv-priv-only.pem -noout
outcome formats/ml-kem-512-input-format-disabled.txt -- pkey -provparam ml-kem.input_formats=seed-priv -in keys/ML-KEM-512/priv-seed-only.pem -noout
outcome formats/ml-dsa-44-encopt.txt -- genpkey -provparam ml-dsa.retain_seed=no -encopt output_formats:seed-only -algorithm ML-DSA-44 -pkeyopt "hexseed:$s32" -outform DER -out "$tmp/encopt.der"
if [ -s "$tmp/encopt.der" ]; then
  cp "$tmp/encopt.der" formats/ml-dsa-44-encopt-seed-only.der
  log formats/ml-dsa-44-encopt-seed-only.der "the key written by the command in formats/ml-dsa-44-encopt.txt"
fi
# Each private key form read back with the defaults, written in the default form.
for fam in ML-DSA-44 ML-KEM-512; do
  for f in "${formats[@]}"; do
    made "formats/$fam-read-$f.der" pkey -in "keys/$fam/priv-$f.der" -inform DER -outform DER -out "formats/$fam-read-$f.der"
  done
done

# --- Encrypted PKCS#8 ----------------------------------------------------
# Salt and IV are random, so only the structure is kept, every hex value masked.
mkdir -p encrypted
mask_hex() { sed -E 's/(\[HEX DUMP\]:).*/\1<masked>/'; }
o genpkey -algorithm ML-DSA-44 -pkeyopt "hexseed:$s32" -aes-256-cbc -pass pass:oxi-ssl -out "$tmp/enc.pem"
head -1 "$tmp/enc.pem" > encrypted/pem-label.txt
log encrypted/pem-label.txt "head -1 of: openssl genpkey -algorithm ML-DSA-44 -pkeyopt hexseed:<seed> -aes-256-cbc -pass pass:oxi-ssl -out enc.pem"
o asn1parse -in "$tmp/enc.pem" -i | mask_hex > encrypted/pem.asn1parse.txt
log encrypted/pem.asn1parse.txt "openssl asn1parse -in enc.pem -i (hex dumps masked)"
made encrypted/decrypted.der pkey -in "$tmp/enc.pem" -passin pass:oxi-ssl -outform DER -out encrypted/decrypted.der
o genpkey -algorithm ML-DSA-44 -pkeyopt "hexseed:$s32" -aes-256-cbc -pass pass:oxi-ssl -outform DER -out "$tmp/enc.der"
o asn1parse -inform DER -in "$tmp/enc.der" -i | mask_hex > encrypted/der.asn1parse.txt
log encrypted/der.asn1parse.txt "openssl genpkey -algorithm ML-DSA-44 -pkeyopt hexseed:<seed> -aes-256-cbc -pass pass:oxi-ssl -outform DER, then asn1parse -inform DER -i (hex dumps masked)"
outcome encrypted/pkey-der-cipher.txt -- pkey -in keys/ML-DSA-44/priv.pem -aes-256-cbc -passout pass:oxi-ssl -outform DER -out "$tmp/penc.der"
outcome encrypted/wrong-pass.txt -- pkey -in "$tmp/enc.pem" -passin pass:wrong -noout

# --- dgst ----------------------------------------------------------------
mkdir -p dgst
digests=(sha1 sha224 sha256 sha384 sha512 sha512-224 sha512-256 sha3-224 sha3-256 sha3-384 sha3-512)
for g in "${digests[@]}"; do
  cap "dgst/$g.txt" dgst "-$g" inputs/empty.bin inputs/abc.txt inputs/msg.txt
  cap "dgst/$g-r.txt" dgst "-$g" -r inputs/empty.bin inputs/abc.txt inputs/msg.txt
  cap "dgst/$g-c.txt" dgst "-$g" -c inputs/abc.txt
  cap "dgst/$g-hex.txt" dgst "-$g" -hex inputs/abc.txt
  cap "dgst/$g-binary.bin" dgst "-$g" -binary inputs/abc.txt
  o dgst "-$g" < inputs/abc.txt > "dgst/$g-stdin.txt"
  log "dgst/$g-stdin.txt" "openssl dgst -$g < abc.txt > $g-stdin.txt"
  o dgst "-$g" -r < inputs/abc.txt > "dgst/$g-stdin-r.txt"
  log "dgst/$g-stdin-r.txt" "openssl dgst -$g -r < abc.txt > $g-stdin-r.txt"
done
for g in shake128 shake256; do
  for n in 16 32 64; do
    cap "dgst/$g-xoflen$n.txt" dgst "-$g" -xoflen "$n" inputs/empty.bin inputs/abc.txt inputs/msg.txt
  done
  cap "dgst/$g-xoflen32-r.txt" dgst "-$g" -xoflen 32 -r inputs/abc.txt
  cap "dgst/$g-xoflen32-c.txt" dgst "-$g" -xoflen 32 -c inputs/abc.txt
  cap "dgst/$g-xoflen32-binary.bin" dgst "-$g" -xoflen 32 -binary inputs/abc.txt
  o dgst "-$g" -xoflen 32 < inputs/abc.txt > "dgst/$g-xoflen32-stdin.txt"
  log "dgst/$g-xoflen32-stdin.txt" "openssl dgst -$g -xoflen 32 < abc.txt > $g-xoflen32-stdin.txt"
  outcome "dgst/$g-no-xoflen.txt" -- dgst "-$g" inputs/abc.txt
done
cap dgst/default.txt dgst inputs/abc.txt
cap dgst/c-and-r.txt dgst -sha1 -c -r inputs/abc.txt
outcome dgst/xoflen-on-sha256.txt -- dgst -sha256 -xoflen 8 inputs/abc.txt
outcome dgst/xoflen-zero.txt -- dgst -shake128 -xoflen 0 inputs/abc.txt

# --- Errors --------------------------------------------------------------
mkdir -p errors
k=keys/ML-DSA-44
head -c 300 "$k/priv.pem" > "$tmp/trunc.pem"
printf '\n-----END PRIVATE KEY-----\n' >> "$tmp/trunc.pem"
cp "$tmp/trunc.pem" errors/input-truncated.pem
log errors/input-truncated.pem "the first 300 bytes of keys/ML-DSA-44/priv.pem, then a newline and the END line"
head -c 1000 "$k/priv.der" > errors/input-truncated.der
log errors/input-truncated.der "the first 1000 bytes of keys/ML-DSA-44/priv.der"
{ head -c 30 "$k/priv.der"; printf '\xff'; tail -c +32 "$k/priv.der"; } > errors/input-seed-mismatch.der
log errors/input-seed-mismatch.der "keys/ML-DSA-44/priv.der with byte 30 (the first seed byte) set to ff, so seed and expanded key disagree"
sed '3s/^./!/' "$k/priv.pem" > errors/input-bad-base64.pem
log errors/input-bad-base64.pem "keys/ML-DSA-44/priv.pem with the first character of line 3 replaced by !"

outcome errors/pkey-missing-file.txt -- pkey -in missing.pem -noout
outcome errors/pkeyutl-missing-key.txt -- pkeyutl -sign -inkey missing.pem -in inputs/msg.txt
outcome errors/pkeyutl-missing-input.txt -- pkeyutl -sign -inkey "$k/priv.pem" -in missing.txt
outcome errors/dgst-missing-file.txt -- dgst -sha256 missing.txt
outcome errors/dgst-one-file-missing.txt -- dgst -sha256 inputs/abc.txt missing.txt
outcome errors/pkeyutl-encap-with-ml-dsa.txt -- pkeyutl -encap -inkey "$k/priv.pem" -secret "$tmp/ss" -out "$tmp/ct"
outcome errors/pkeyutl-decap-with-ml-dsa.txt -- pkeyutl -decap -inkey "$k/priv.pem" -in keys/ML-KEM-768/ct.bin -secret "$tmp/ss"
outcome errors/pkeyutl-sign-with-ml-kem.txt -- pkeyutl -sign -inkey keys/ML-KEM-768/priv.pem -in inputs/msg.txt -out "$tmp/s"
outcome errors/pkeyutl-verify-wrong-key.txt -- pkeyutl -verify -inkey keys/SLH-DSA-SHA2-128s/priv.pem -in inputs/msg.txt -sigfile "$k/sig-det.bin"
outcome errors/pkeyutl-decap-with-public-key.txt -- pkeyutl -decap -pubin -inkey keys/ML-KEM-768/pub.pem -in keys/ML-KEM-768/ct.bin -secret "$tmp/ss"
outcome errors/pkeyutl-decap-short-ciphertext.txt -- pkeyutl -decap -inkey keys/ML-KEM-768/priv.pem -in inputs/msg.txt -secret "$tmp/ss"
outcome errors/pkeyutl-encap-no-secret.txt -- pkeyutl -encap -pubin -inkey keys/ML-KEM-768/pub.pem -pkeyopt "hexikme:$ikme" -out "$tmp/ct"
outcome errors/pkeyutl-encap-short-ikme.txt -- pkeyutl -encap -pubin -inkey keys/ML-KEM-768/pub.pem -pkeyopt hexikme:0011 -out "$tmp/ct" -secret "$tmp/ss"
outcome errors/pkeyutl-sign-stdin.txt inputs/msg.txt -- pkeyutl -sign -inkey "$k/priv.pem" -pkeyopt deterministic:1 -out "$tmp/s"
outcome errors/pkeyutl-sign-digest.txt -- pkeyutl -sign -inkey "$k/priv.pem" -in inputs/msg.txt -digest sha256 -out "$tmp/s"
outcome errors/pkeyutl-sign-mu-wrong-length.txt -- pkeyutl -sign -inkey "$k/priv.pem" -in inputs/msg.txt -pkeyopt mu:1 -out "$tmp/s"
outcome errors/pkeyutl-sign-context-too-long.txt -- pkeyutl -sign -inkey "$k/priv.pem" -in inputs/msg.txt -pkeyopt "hexcontext-string:$(hexseq 0 256)" -out "$tmp/s"
outcome errors/pkeyutl-sign-short-entropy.txt -- pkeyutl -sign -inkey "$k/priv.pem" -in inputs/msg.txt -pkeyopt hextest-entropy:0011 -out "$tmp/s"
outcome errors/pkey-truncated-pem.txt -- pkey -in errors/input-truncated.pem -noout
outcome errors/pkey-truncated-der.txt -- pkey -inform DER -in errors/input-truncated.der -noout
outcome errors/pkey-seed-mismatch.txt -- pkey -inform DER -in errors/input-seed-mismatch.der -noout
outcome errors/pkey-bad-base64.txt -- pkey -in errors/input-bad-base64.pem -noout
outcome errors/pkey-public-as-private.txt -- pkey -in "$k/pub.pem" -noout
outcome errors/genpkey-seed-length-ml-dsa.txt -- genpkey -algorithm ML-DSA-44 -pkeyopt hexseed:00
outcome errors/genpkey-seed-length-ml-kem.txt -- genpkey -algorithm ML-KEM-512 -pkeyopt hexseed:00
outcome errors/genpkey-seed-length-slh-dsa.txt -- genpkey -algorithm SLH-DSA-SHAKE-128f -pkeyopt hexseed:00
outcome errors/genpkey-seed-not-hex.txt -- genpkey -algorithm ML-DSA-44 -pkeyopt hexseed:zz
outcome errors/genpkey-unknown-pkeyopt.txt -- genpkey -algorithm ML-DSA-44 -pkeyopt bogus:1
outcome errors/genpkey-unknown-algorithm.txt -- genpkey -algorithm FOO
outcome errors/genpkey-hybrid.txt -- genpkey -algorithm X25519MLKEM768
outcome errors/dgst-unknown-digest.txt -- dgst -foo inputs/abc.txt
outcome errors/genpkey-unknown-option.txt -- genpkey -bogus
outcome errors/genpkey-unknown-option-with-algorithm.txt -- genpkey -algorithm ML-DSA-44 -bogus
outcome errors/pkey-unknown-option.txt -- pkey -bogus
outcome errors/pkeyutl-unknown-option.txt -- pkeyutl -bogus
outcome errors/dgst-unknown-option.txt -- dgst -bogus inputs/abc.txt
outcome errors/rand-unknown-option.txt -- rand -bogus 4
outcome errors/list-unknown-option.txt -- list -bogus
outcome errors/unknown-command.txt -- bogus
outcome errors/rand-zero.txt -- rand -hex 0
outcome errors/rand-bad-suffix.txt -- rand -hex 4k

# --- Swap in ------------------------------------------------------------
rm -r -- "$tmp"
cd - > /dev/null
if [ -e "$out" ]; then
  if [ ! -f "$out/MANIFEST.tsv" ]; then
    echo "$out exists and has no MANIFEST.tsv; not replacing it" >&2
    exit 1
  fi
  rm -r -- "$out"
fi
mv -- "$work" "$out"
echo "wrote $(wc -l < "$out/MANIFEST.tsv") files to $out"
