#!/usr/bin/env bash
# Known-answer vectors for TLS 1.3: the five example handshake traces of
# RFC 8448, read from rfc-editor.org and checked against the SHA-256 pinned
# in scripts/vectors/tls13-rfc8448-2kat.py.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=crates/oxi-ssl-conformance/vectors/rfc8448
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

curl -sSfL -o "$tmp/rfc8448.txt" https://www.rfc-editor.org/rfc/rfc8448.txt
python3 -I scripts/vectors/tls13-rfc8448-2kat.py "$tmp/rfc8448.txt" "$out"
