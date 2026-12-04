#!/usr/bin/env python3
"""Convert one Wycheproof curve test file to the .kat format.

Usage: python3 -I scripts/vectors/curves-wycheproof2kat.py NAME OUTPUT

NAME is a file under testvectors_v1 in C2SP/wycheproof without its .json
suffix: x25519_test, x448_test, ed25519_test, or ed448_test. The script reads
it at the pinned COMMIT.

Each record holds the group's fields, then the test's fields. Nested objects
flatten to dotted keys (publicKey.pk). The test's flags are one
space-separated `flags` field. The group's DER, PEM, and JWK encodings of the
public key repeat publicKey.pk and are left out.
"""

import json
import pathlib
import sys
import urllib.request

COMMIT = "c0cfeee0654850a5f407628a00381e6e685227cd"
BASE = "https://raw.githubusercontent.com/C2SP/wycheproof"
DROP = {"publicKeyDer", "publicKeyPem", "publicKeyJwk", "source"}


def flatten(prefix, value, out):
    if isinstance(value, dict):
        for key, item in value.items():
            flatten(f"{prefix}.{key}" if prefix else key, item, out)
    elif isinstance(value, list):
        out.append((prefix, " ".join(str(item) for item in value)))
    else:
        text = str(value)
        if "\n" in text:
            raise SystemExit(f"field {prefix} holds a newline")
        out.append((prefix, text))


def main():
    name, output = sys.argv[1], pathlib.Path(sys.argv[2])
    path = f"testvectors_v1/{name}.json"
    with urllib.request.urlopen(f"{BASE}/{COMMIT}/{path}") as response:
        data = json.load(response)

    lines = [
        f"# source: https://github.com/C2SP/wycheproof/blob/{COMMIT}/{path}",
        f"# algorithm: {data['algorithm']}",
        "# flags: " + " ".join(sorted(data.get("notes", {}))),
        "",
    ]
    count = 0
    for group in data["testGroups"]:
        group_fields = []
        flatten("", {k: v for k, v in group.items() if k not in DROP and k != "tests"}, group_fields)
        for test in group["tests"]:
            test_fields = []
            flatten("", test, test_fields)
            for key, value in group_fields + test_fields:
                lines.append(f"{key} = {value}")
            lines.append("")
            count += 1
    if count != data["numberOfTests"]:
        raise SystemExit(f"{name}: {count} tests, header says {data['numberOfTests']}")

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines))
    print(f"{output}: {count} records, {output.stat().st_size} bytes")


if __name__ == "__main__":
    main()
