#!/usr/bin/env bash
# Usage: scripts/key-fixtures.sh ORACLE OUTDIR
#
# Adds the classical key files to an oracle fixture folder that
# scripts/oracle-fixtures.sh made (crates/oxi-ssl-conformance/vectors/oracle/
# <version>), and their lines to its MANIFEST.tsv. Run it after that script,
# which replaces the whole folder.
#
# For X25519, X448, ED25519, ED448, and EC on P-256, P-384, and P-521,
# keys/<name>/ gets two keys from `genpkey`, one written as PEM and one as
# DER, and each one's public key from `pkey -pubout`. keys/P-256/ also gets
# the PEM key and its public key with compressed and hybrid points
# (`pkey -ec_conv_form`), and a key with explicit curve parameters
# (`-pkeyopt ec_param_enc:explicit`) with its public key.
#
# genpkey takes no seed for these algorithms, so every run writes new keys.
# A rerun removes the files and manifest lines of the last run first.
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

names=(X25519 X448 ED25519 ED448 P-256 P-384 P-521)
pattern="^keys/($(IFS='|'; echo "${names[*]}"))/"

work=$(mktemp -d "$out/.key-fixtures.XXXXXX")
cleanup() { if [ -d "$work" ]; then rm -r -- "$work"; fi; }
trap cleanup EXIT
cd "$work"
: > manifest.tsv

log() { printf '%s\t%s\n' "$1" "$2" >> "$work/manifest.tsv"; }

# made FILE NOTE ARGS...: run openssl ARGS, which write FILE themselves.
made() {
  local f=$1 note=$2; shift 2
  "$oracle" "$@"
  log "$f" "openssl $*$note"
}

for name in "${names[@]}"; do
  dir=keys/$name
  mkdir -p "$dir"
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

# Swap the new files in for the last run's, then the manifest lines.
for name in "${names[@]}"; do
  if [ -d "$out/keys/$name" ]; then rm -r -- "$out/keys/$name"; fi
  mv "keys/$name" "$out/keys/$name"
done
{ grep -Ev "$pattern" "$out/MANIFEST.tsv" || true; cat manifest.tsv; } > merged.tsv
mv merged.tsv "$out/MANIFEST.tsv"
echo "wrote $(wc -l < manifest.tsv) classical key files to $out/keys"
