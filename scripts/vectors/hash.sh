#!/usr/bin/env bash
# Regenerate the digest and HMAC known-answer vectors in
# crates/oxi-ssl-conformance/vectors/acvp/ from NIST's ACVP-Server, at the
# commit scripts/acvp2kat.py pins.
#
# oxi-ssl hashes whole bytes, so records whose message length is not a
# multiple of 8 bits are dropped. To keep the files small, each functional
# (AFT) and variable-output (VOT) group keeps its first 32 byte-aligned
# tests, and each large-data (LDT) group keeps only its 1 GiB message. Every
# Monte Carlo (MCT) group and every HMAC test is kept.
set -euo pipefail
cd "$(dirname "$0")/../.."

out=crates/oxi-ssl-conformance/vectors/acvp
commit=$(sed -n 's/^COMMIT = "\(.*\)"$/\1/p' scripts/acvp2kat.py)
limit=32
ldt_max_bits=8589934592

# Trim one acvp2kat.py output in place, as the header above describes.
trim() {
  local file=$1
  awk -v limit="$limit" -v ldt_max="$ldt_max_bits" '
    BEGIN { RS = ""; FS = "\n"; ORS = "\n\n" }
    /^#/ {
      print $0 "\n# kept: byte-aligned messages, the first " limit " AFT and VOT tests of each group, LDT tests up to " ldt_max " bits"
      next
    }
    {
      delete field
      for (i = 1; i <= NF; i++) {
        at = index($i, " = ")
        field[substr($i, 1, at - 1)] = substr($i, at + 3)
      }
      if (("len" in field) && field["len"] % 8 != 0) next
      type = field["testType"]
      if (type == "LDT" && field["largeMsg.fullLength"] + 0 > ldt_max + 0) next
      if ((type == "AFT" || type == "VOT") && kept[field["tgId"]]++ >= limit) next
      print
    }
  ' "$file" > "$file.tmp"
  mv "$file.tmp" "$file"
  echo "$file: kept $(grep -c '^testType' "$file") records, $(wc -c < "$file") bytes"
}

for folder in \
  SHA2-224-1.0 SHA2-256-1.0 SHA2-384-1.0 SHA2-512-1.0 SHA2-512-224-1.0 SHA2-512-256-1.0 \
  SHA3-224-2.0 SHA3-256-2.0 SHA3-384-2.0 SHA3-512-2.0 \
  SHAKE-128-FIPS202 SHAKE-256-FIPS202 SHAKE-128-1.0 SHAKE-256-1.0; do
  python3 -I scripts/acvp2kat.py "$folder" "$out/$folder.kat"
  trim "$out/$folder.kat"
done

# cSHAKE: the functional tests, whose function names are the four cSHAKE
# takes, trimmed as above. The Monte Carlo group is left out: it changes the
# customization string each round in a way only the ACVP specification
# defines. A customization string can start or end with a space, which the
# .kat reader trims, so it is written as hex, `customizationHex`.
for folder in cSHAKE-128-1.0 cSHAKE-256-1.0; do
  python3 -I scripts/acvp2kat.py "$folder" "$out/$folder.kat" --group testType=AFT
  trim "$out/$folder.kat"
  python3 -I -c '
import sys
path = sys.argv[1]
lines = open(path, encoding="utf-8").read().split("\n")
prefix = "customization = "
lines = [("customizationHex = " + line[len(prefix):].encode().hex().upper()) if line.startswith(prefix) else line for line in lines]
open(path, "w", encoding="utf-8").write("\n".join(lines))
' "$out/$folder.kat"
done

for folder in \
  HMAC-SHA-1-2.0 HMAC-SHA2-224-2.0 HMAC-SHA2-256-2.0 HMAC-SHA2-384-2.0 HMAC-SHA2-512-2.0 \
  HMAC-SHA2-512-224-2.0 HMAC-SHA2-512-256-2.0 \
  HMAC-SHA3-224-2.0 HMAC-SHA3-256-2.0 HMAC-SHA3-384-2.0 HMAC-SHA3-512-2.0; do
  python3 -I scripts/acvp2kat.py "$folder" "$out/$folder.kat"
done

# ACVP-Server has no SHA-1 vector set; its legacy CAVS files for bit-oriented
# SHA-1 hold the byte-aligned messages too. Convert them to ACVP-shaped
# records: Len, Msg, and MD become an AFT record's len, msg, and md, and the
# Monte file becomes one standard MCT record seeded with its Seed.
cavs=https://raw.githubusercontent.com/usnistgov/ACVP-Server/$commit/gen-val/src/generation/LegacyCavsFiles/sha2/BitOriented
sha1=$out/SHA1-LegacyCavs.kat
{
  echo "# source: https://github.com/usnistgov/ACVP-Server/blob/$commit/gen-val/src/generation/LegacyCavsFiles/sha2/BitOriented/SHA1ShortMsg.rsp"
  echo "# source: https://github.com/usnistgov/ACVP-Server/blob/$commit/gen-val/src/generation/LegacyCavsFiles/sha2/BitOriented/SHA1LongMsg.rsp"
  echo "# source: https://github.com/usnistgov/ACVP-Server/blob/$commit/gen-val/src/generation/LegacyCavsFiles/sha2/BitOriented/SHA1Monte.rsp"
  echo "# algorithm: SHA-1"
  echo "# kept: byte-aligned messages, the first $limit LongMsg tests"
  echo
  for name in SHA1ShortMsg SHA1LongMsg; do
    curl -fsSL "$cavs/$name.rsp" | tr -d '\r' | awk -v limit="$limit" -v long="$([ "$name" = SHA1LongMsg ] && echo 1 || echo 0)" '
      BEGIN { RS = ""; FS = "\n"; ORS = "\n\n" }
      $1 ~ /^Len = / {
        len = substr($1, 7)
        if (len % 8 != 0 || (long && kept++ >= limit)) next
        print "testType = AFT\nlen = " len "\nmsg = " substr($2, 7) "\nmd = " substr($3, 6)
      }
    '
  done
  curl -fsSL "$cavs/SHA1Monte.rsp" | tr -d '\r' | awk '
    BEGIN { RS = ""; FS = "\n" }
    $1 ~ /^Seed = / { printf "testType = MCT\nmctVersion = standard\nlen = 160\nmsg = %s\n", substr($1, 8) }
    $1 ~ /^COUNT = / { printf "resultsArray.%s.md = %s\n", substr($1, 9), substr($2, 6) }
    END { print "" }
  '
} > "$sha1"
echo "$sha1: $(grep -c '^testType' "$sha1") records, $(wc -c < "$sha1") bytes"

du -cb "$out"/SHA* "$out"/cSHAKE-* "$out"/HMAC-* | tail -1
