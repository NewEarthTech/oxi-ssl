#!/usr/bin/env bash
# Regenerate RFC 9936's appendix C example: Bob's ML-KEM-512 private key and
# the AuthEnvelopedData Alice sends him (a KEMRecipientInfo, HKDF with
# SHA-256, AES-128 key wrap, AES-128-GCM), cut from the pinned RFC text.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=crates/oxi-ssl-conformance/vectors/rfc9936
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

url=https://www.rfc-editor.org/rfc/rfc9936.txt
sha256=7bbac39e518bed30b85fcfd1ba9d385219d4ad38dbd952f648649158920d86a5
curl -sSfL -A rfc9936 -o "$tmp/rfc9936.txt" "$url"
echo "$sha256  $tmp/rfc9936.txt" | sha256sum -c --quiet
mkdir -p "$out"
block() {
  sed -n "/-----BEGIN $1-----/,/-----END $1-----/p" "$tmp/rfc9936.txt" | sed 's/^ *//'
}
block 'PRIVATE KEY' > "$out/bob-ml-kem-512.pem"
block CMS > "$out/example.pem"
