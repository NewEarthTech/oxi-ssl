#!/usr/bin/env bash
# Regenerate the known-answer vectors of the tier 3 KDFs and MACs:
# - vectors/acvp/: NIST ACVP-Server sets at the commit scripts/acvp2kat.py
#   pins, trimmed as each comment below says: TLS 1.3's key schedule, the
#   IKEv2, SNMP, and SRTP KDF components, HMAC_DRBG, and CMAC over Triple
#   DES. KBKDF over CMAC reads the CMAC groups of the KDF-1.0 files that
#   scripts/vectors/hash-part2.sh writes.
# The RFC examples (RFC 3414 appendix A.3, RFC 3711 appendix B.3, RFC 3961
# appendices A.1 and A.3, RFC 3962 appendix B) are written into the unit
# tests of oxi-ssl-hash, from the documents vectors/README.md names.
set -euo pipefail
cd "$(dirname "$0")/../.."

acvp=crates/oxi-ssl-conformance/vectors/acvp
cache=${ACVP_CACHE:-target/acvp-cache}

acvp2kat() {
  python3 -I scripts/acvp2kat.py --cache "$cache" "$@"
}

# Keeps the groups whose bit lengths, the group fields named, are all
# whole bytes.
whole_bytes() {
  local file=$1
  shift
  awk -v fields="$*" '
    BEGIN { RS = ""; FS = "\n"; ORS = "\n\n"; n = split(fields, names, " ") }
    /^#/ { print $0 "\n# kept: groups whose " fields " are whole bytes"; next }
    {
      for (i = 1; i <= NF; i++) {
        at = index($i, " = ")
        field[substr($i, 1, at - 1)] = substr($i, at + 3)
      }
      for (j = 1; j <= n; j++) if (field[names[j]] % 8) next
      print
    }
  ' "$file" > "$file.tmp"
  mv "$file.tmp" "$file"
  echo "$file: kept $(grep -c '^tcId' "$file") records"
}

# TLS 1.3's key schedule over SHA-256 and SHA-384, in each running mode: 2
# tests of each group.
acvp2kat TLS-v1.3-KDF-RFC8446 "$acvp/TLS-v1.3-KDF-RFC8446.kat" --limit 2

# IKEv2: 3 tests of each group whose lengths are whole bytes.
acvp2kat kdf-components-ikev2-1.0 "$acvp/kdf-components-ikev2-1.0.kat" --limit 3
whole_bytes "$acvp/kdf-components-ikev2-1.0.kat" dhLength nInitLength nRespLength \
  derivedKeyingMaterialLength derivedKeyingMaterialChildLength

# SNMP: 8 tests of each group, each hashing a megabyte.
acvp2kat kdf-components-snmp-1.0 "$acvp/kdf-components-snmp-1.0.kat" --limit 8

# SRTP: 1 test of each group, every key size and key derivation rate.
acvp2kat kdf-components-srtp-1.0 "$acvp/kdf-components-srtp-1.0.kat" --limit 1

# HMAC_DRBG: 2 tests of each group, every hash, with and without
# prediction resistance.
acvp2kat hmacDRBG-1.0 "$acvp/hmacDRBG-1.0.kat" --limit 2

# CMAC over Triple DES, both keying options: 2 tests of each group,
# generation and verification.
acvp2kat CMAC-TDES-1.0 "$acvp/cmac-tdes.kat" --limit 2
