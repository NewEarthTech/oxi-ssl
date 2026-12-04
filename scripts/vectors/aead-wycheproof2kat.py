#!/usr/bin/env python3
"""Convert one Wycheproof vector file to the .kat format.

Usage: python3 -I scripts/vectors/aead-wycheproof2kat.py NAME OUTPUT

NAME is a file under testvectors_v1/ in C2SP/wycheproof without its .json
suffix, such as aes_gcm_test. The script reads it at the pinned COMMIT.

Each record holds the group's scalar fields (ivSize, keySize, tagSize, ...),
then the test's fields in file order. A test's flags list becomes one
space-separated field. Every test is kept, with its result (valid, invalid,
or acceptable), so the tests can honor it.
"""

import argparse
import json
import pathlib
import urllib.request

COMMIT = "c0cfeee0654850a5f407628a00381e6e685227cd"
BASE = "https://raw.githubusercontent.com/C2SP/wycheproof"


def scalar(key, value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return " ".join(str(item) for item in value)
    text = str(value)
    if "\n" in text:
        raise SystemExit(f"field {key} holds a newline")
    return text


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("name")
    parser.add_argument("output")
    args = parser.parse_args()

    path = f"testvectors_v1/{args.name}.json"
    with urllib.request.urlopen(f"{BASE}/{COMMIT}/{path}") as response:
        data = json.load(response)

    lines = [
        f"# source: https://github.com/C2SP/wycheproof/blob/{COMMIT}/{path}",
        f"# algorithm: {data['algorithm']}",
        f"# tests: {data['numberOfTests']}",
        "",
    ]
    count = 0
    for group in data["testGroups"]:
        group_fields = [
            (key, scalar(key, value))
            for key, value in group.items()
            if key != "tests" and not isinstance(value, dict)
        ]
        for test in group["tests"]:
            fields = group_fields + [(key, scalar(key, value)) for key, value in test.items()]
            lines.extend(f"{key} = {value}" for key, value in fields)
            lines.append("")
            count += 1
    if count != data["numberOfTests"]:
        raise SystemExit(f"{args.name}: {count} tests, header says {data['numberOfTests']}")

    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines))
    print(f"{output}: {count} records, {output.stat().st_size} bytes")


if __name__ == "__main__":
    main()
