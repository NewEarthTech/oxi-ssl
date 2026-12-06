#!/usr/bin/env python3
"""Writes crates/oxi-ssl-pkey/src/dh/constants.rs: the p, g, and q of every
named finite-field Diffie-Hellman group, big-endian, from the group vector
file crates/oxi-ssl-conformance/vectors/rfc-groups/dh.kat, which
scripts/vectors/dh-rfc2kat.py extracts from RFC 7919, RFC 3526, and
RFC 5114 and checks against each prime's formula. The conformance test
`dh_groups` reads the same vector file and compares every constant, so an
edit to either side shows.

    scripts/dh-groups.py
"""

import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
KAT = ROOT / "crates/oxi-ssl-conformance/vectors/rfc-groups/dh.kat"
OUT = ROOT / "crates/oxi-ssl-pkey/src/dh/constants.rs"


def records():
    current = {}
    for line in KAT.read_text().splitlines():
        line = line.strip()
        if not line:
            if current:
                yield current
                current = {}
            continue
        if line.startswith("#"):
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        current[key] = value
    if current:
        yield current


def array(name, value, doc):
    data = bytes.fromhex(value if len(value) % 2 == 0 else "0" + value)
    body = ", ".join(f"0x{byte:02x}" for byte in data)
    return f"/// {doc}\npub(super) const {name}: [u8; {len(data)}] = [{body}];\n"


def main():
    parts = [
        "//! The named groups' p, g, and q, big-endian. Written by\n"
        "//! `scripts/dh-groups.py` from\n"
        "//! `crates/oxi-ssl-conformance/vectors/rfc-groups/dh.kat`; do not edit.\n"
    ]
    for record in records():
        name = record["name"].upper()
        source = record["source"]
        parts.append(array(f"{name}_P", record["p"], f"{record['name']}'s p ({source})."))
        if record["g"] != "2":
            parts.append(array(f"{name}_G", record["g"], f"{record['name']}'s g ({source})."))
        if not record["name"].startswith(("ffdhe", "modp")):
            parts.append(array(f"{name}_Q", record["q"], f"{record['name']}'s q ({source})."))
    OUT.write_text("\n".join(parts))
    subprocess.run(["rustfmt", "--edition", "2024", str(OUT)], check=True)
    print(f"{OUT.relative_to(ROOT)}: written")


main()
