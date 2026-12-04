#!/usr/bin/env python3
"""Convert the deterministic ECDSA examples of RFC 6979 to .kat.

Usage: python3 -I scripts/vectors/ec-rfc6979-2kat.py RFC_TXT OUTPUT

RFC_TXT is a download of URL, checked against the pinned SHA256. The script
keeps appendices A.2.5, A.2.6, and A.2.7 (P-256, P-384, and P-521). Each
record holds curve, x (the private key), ux and uy (the public key), hash,
msg (the message, hex), and k, r, and s, each hex value in whole bytes.
"""

import argparse
import hashlib
import pathlib
import re

URL = "https://www.rfc-editor.org/rfc/rfc6979.txt"
SHA256 = "456e8f17558fdbd206f968b96fc6f1b4a71ea331ab30ad17f711ab3adaa7d701"
SECTIONS = {"A.2.5.": "P-256", "A.2.6.": "P-384", "A.2.7.": "P-521"}
HEX = re.compile(r"^[0-9A-F]+$")
FIELD = re.compile(r"^(x|Ux|Uy|k|r|s) = ([0-9A-F]+)$")
SIGNATURE = re.compile(r'^With (SHA-\d+), message = "(\w+)":$')


def whole_bytes(value):
    """Left-pads a hex value with a zero digit when it has an odd length, as
    the RFC prints 521-bit values."""
    return "0" + value if len(value) % 2 else value


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("rfc")
    parser.add_argument("output")
    args = parser.parse_args()

    raw = pathlib.Path(args.rfc).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != SHA256:
        raise SystemExit(f"{args.rfc}: sha256 {digest}, expected {SHA256}")

    lines = [f"# source: {URL} (sha256 {SHA256}), appendices A.2.5 to A.2.7", ""]
    count = 0
    curve = None
    key = {}
    current = None
    last = None

    def flush():
        nonlocal count, current
        if current and all(name in current for name in ("k", "r", "s")):
            hex_fields = [("x", key["x"]), ("ux", key["Ux"]), ("uy", key["Uy"])]
            hex_fields += [(name, current[name]) for name in ("msg", "k", "r", "s")]
            lines.extend([f"curve = {curve}", f"hash = {current['hash']}"])
            lines.extend(f"{name} = {whole_bytes(value)}" for name, value in hex_fields)
            lines.append("")
            count += 1
        current = None

    for line in raw.decode("ascii").splitlines():
        text = line.strip()
        heading = text.split(" ", 1)[0]
        if heading.startswith("A.") and heading.endswith(".") and not line.startswith(" "):
            flush()
            curve = SECTIONS.get(heading)
            key = {}
            last = None
            continue
        if curve is None:
            continue
        match = SIGNATURE.match(text)
        if match:
            flush()
            current = {"hash": match.group(1), "msg": match.group(2).encode().hex()}
            last = None
            continue
        match = FIELD.match(text)
        if match:
            name, value = match.groups()
            target = key if name in ("x", "Ux", "Uy") else current
            target[name] = value
            last = (target, name)
            continue
        if last and HEX.match(text):
            target, name = last
            target[name] += text
            continue
        if text and not text.startswith(("Pornin", "RFC 6979", "\f")):
            last = None
    flush()

    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines))
    print(f"{output}: {count} records, {output.stat().st_size} bytes")


if __name__ == "__main__":
    main()
