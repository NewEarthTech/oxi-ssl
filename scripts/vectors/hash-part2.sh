#!/usr/bin/env bash
# Regenerate the known-answer vectors of the MD5, RIPEMD-160, BLAKE2, and
# Keccak digests, the KMAC and SipHash MACs, and the SSKDF, X9.63, X9.42,
# TLS1-PRF, KBKDF, and SSHKDF key derivations:
# - crates/oxi-ssl-conformance/vectors/keccak/: the Keccak team's KATs for
#   the original Keccak, from KeccakKAT-3.zip (its SHA-256 is pinned below),
#   byte-aligned messages only: every ShortMsgKAT record and the first 16
#   LongMsgKAT records of each output length;
# - vectors/acvp/: NIST ACVP-Server sets at the commit scripts/acvp2kat.py
#   pins, trimmed as each comment below says;
# - vectors/wycheproof/: C2SP Wycheproof's KMAC and SipHash files in full,
#   at the commit scripts/vectors/aead-wycheproof2kat.py pins.
# The RFC and paper examples (RFC 1321, RFC 7693, RFC 7914, RFC 9106, RFC
# 2631, NIST's KMAC samples, the RIPEMD-160 and SipHash papers) are written
# into the unit tests of each module, from the documents vectors/README.md
# names.
set -euo pipefail
cd "$(dirname "$0")/../.."

vectors=crates/oxi-ssl-conformance/vectors
acvp=$vectors/acvp
cache=${ACVP_CACHE:-target/acvp-cache}
keccak_zip=https://keccak.team/obsolete/KeccakKAT-3.zip
keccak_sha256=af92d22d23527a0d168a6bbe70b28c840a43bba5bcea828a6d9a5e7ad79378ce

# Drops the records of an acvp2kat.py output whose bit lengths are not
# whole bytes, then keeps the first LIMIT records of each test group.
byte_aligned() {
  local file=$1 limit=$2
  awk -v limit="$limit" '
    BEGIN { RS = ""; FS = "\n"; ORS = "\n\n" }
    /^#/ { print $0 "\n# kept: byte-aligned keys, messages, and outputs, the first " limit " of each group"; next }
    {
      delete field
      for (i = 1; i <= NF; i++) {
        at = index($i, " = ")
        field[substr($i, 1, at - 1)] = substr($i, at + 3)
      }
      if (field["keyLen"] % 8 || field["msgLen"] % 8 || field["macLen"] % 8) next
      if (kept[field["tgId"]]++ >= limit) next
      print
    }
  ' "$file" > "$file.tmp"
  mv "$file.tmp" "$file"
  echo "$file: kept $(grep -c '^tcId' "$file") records"
}

acvp2kat() {
  python3 -I scripts/acvp2kat.py --cache "$cache" "$@"
}

# KMAC: every group, byte-aligned tests, 12 per group. ACVP draws key,
# message, and MAC lengths in bits, so few tests are byte-aligned in all
# three; Wycheproof's KMAC files below hold the rest.
for folder in KMAC-128-1.0 KMAC-256-1.0; do
  acvp2kat "$folder" "$acvp/$folder.kat"
  byte_aligned "$acvp/$folder.kat" 12
done

# SP 800-56C one-step KDF: 1 test of each group.
acvp2kat KDA-OneStep-Sp800-56Cr2 "$acvp/KDA-OneStep-Sp800-56Cr2.kat" --limit 1

# SP 800-108 KBKDF in the two layouts OpenSSL computes: counter mode and
# feedback mode with the counter before the fixed data (the CMAC groups
# come along and the tests skip them), 1 test of each group.
acvp2kat KDF-1.0 "$acvp/KDF-1.0-counter.kat" --limit 1 \
  --group kdfMode=counter --group "counterLocation=before fixed data"
acvp2kat KDF-1.0 "$acvp/KDF-1.0-feedback.kat" --limit 1 \
  --group kdfMode=feedback --group "counterLocation=before fixed data"
acvp2kat KDF-KMAC-Sp800-108r1 "$acvp/KDF-KMAC-Sp800-108r1.kat"

# The KDF components: TLS 1.0 to 1.2, ANSI X9.63, SSH, and ANSI X9.42.
acvp2kat kdf-components-tls-1.0 "$acvp/kdf-components-tls-1.0.kat" --limit 4
acvp2kat kdf-components-ansix9.63-1.0 "$acvp/kdf-components-ansix9.63-1.0.kat" --limit 2
acvp2kat kdf-components-ssh-1.0 "$acvp/kdf-components-ssh-1.0.kat" --limit 4
acvp2kat kdf-components-ansix9.42-1.0 "$acvp/kdf-components-ansix9.42-1.0.kat" --limit 6

# Wycheproof KMAC and SipHash, every test.
for name in kmac128_no_customization_test kmac256_no_customization_test \
  siphash_1_3_test siphash_2_4_test siphash_4_8_test siphashx_2_4_test siphashx_4_8_test; do
  python3 -I scripts/vectors/aead-wycheproof2kat.py "$name" "$vectors/wycheproof/${name%_test}.kat"
done

# The original Keccak: the KATs of the SHA-3 submission package.
mkdir -p "$vectors/keccak" "$cache"
zip=$cache/KeccakKAT-3.zip
[ -f "$zip" ] || curl -fsSL -o "$zip" "$keccak_zip"
echo "$keccak_sha256  $zip" | sha256sum -c --quiet
for bits in 224 256 384 512; do
  out=$vectors/keccak/keccak_$bits.kat
  {
    echo "# source: $keccak_zip (sha256 $keccak_sha256)"
    echo "# files: KeccakKAT/ShortMsgKAT_$bits.txt, KeccakKAT/LongMsgKAT_$bits.txt"
    echo "# kept: byte-aligned messages, every ShortMsgKAT record and the first 16 LongMsgKAT records"
    echo
    for kind in ShortMsgKAT LongMsgKAT; do
      python3 -I -c '
import sys, zipfile
name, limit = sys.argv[2], int(sys.argv[3])
text = zipfile.ZipFile(sys.argv[1]).read(name).decode().replace("\r", "")
# A record starts at its Len line; LongMsgKAT has no blank lines between.
records, fields = [], None
for line in text.splitlines():
    key, _, value = line.partition(" = ")
    if key == "Len":
        fields = {}
        records.append(fields)
    if fields is not None and value:
        fields[key] = value
kept = 0
for fields in records:
    if int(fields["Len"]) % 8:
        continue
    if kept >= limit:
        break
    length = int(fields["Len"])
    msg = fields["Msg"] if length else ""
    md = fields["MD"]
    print(f"len = {length}\nmsg = {msg}\nmd = {md}\n")
    kept += 1
' "$zip" "KeccakKAT/${kind}_$bits.txt" "$([ "$kind" = ShortMsgKAT ] && echo 100000 || echo 16)"
    done
  } > "$out"
  echo "$out: $(grep -c '^md = ' "$out") records"
done
