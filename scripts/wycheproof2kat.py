#!/usr/bin/env python3
"""Convert one Wycheproof test vector file to the .kat format.

Usage: python3 -I scripts/wycheproof2kat.py NAME OUTPUT [--cache DIR]
       [--drop KEY]... [--family-ends]

NAME is a file under testvectors_v1 in C2SP/wycheproof without its .json
suffix, such as mlkem_768_test. The script reads it at the pinned COMMIT.

Each record holds the file's algorithm, the group's fields, then the test's
fields. The test's flags are written as one space-separated `flags` field,
empty when the test has none, and its `result` (valid, invalid or
acceptable) is kept as is. The header lists every flag the file defines.
Nested objects flatten to dotted keys (source.name).

--cache DIR keeps the download under DIR and reads it from there on the next
run. --drop KEY leaves out a group or test field, such as a DER encoding
that repeats another field. --family-ends trims runs of near-identical
tests: within a group, the tests that share a result, a set of flags, and a
comment that matches once every run of digits reads N form a family, and
only the first and the last test of each family are kept.
"""

import argparse
import json
import pathlib
import re
import urllib.request

COMMIT = "c0cfeee0654850a5f407628a00381e6e685227cd"
BASE = "https://raw.githubusercontent.com/C2SP/wycheproof"


def fetch(path, cache):
    url = f"{BASE}/{COMMIT}/{path}"
    if cache is None:
        with urllib.request.urlopen(url) as response:
            return response.read()
    local = pathlib.Path(cache) / COMMIT / path
    if not local.exists():
        local.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(url) as response:
            body = response.read()
        partial = local.with_name(local.name + ".partial")
        partial.write_bytes(body)
        partial.replace(local)
    return local.read_bytes()


def flatten(prefix, value, out):
    if isinstance(value, dict):
        for key, item in value.items():
            flatten(f"{prefix}.{key}" if prefix else key, item, out)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            flatten(f"{prefix}.{index}", item, out)
    elif isinstance(value, bool):
        out.append((prefix, "true" if value else "false"))
    elif value is None:
        out.append((prefix, ""))
    else:
        text = str(value)
        if "\n" in text:
            raise SystemExit(f"field {prefix} holds a newline")
        out.append((prefix, text))


def family_ends(tests):
    families = {}
    for index, test in enumerate(tests):
        comment = re.sub(r"[0-9]+", "N", test.get("comment", ""))
        key = (test["result"], tuple(test.get("flags", [])), comment)
        families.setdefault(key, []).append(index)
    keep = {members[0] for members in families.values()}
    keep |= {members[-1] for members in families.values()}
    return [test for index, test in enumerate(tests) if index in keep]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("name")
    parser.add_argument("output")
    parser.add_argument("--cache")
    parser.add_argument("--drop", action="append", default=[])
    parser.add_argument("--family-ends", action="store_true")
    args = parser.parse_args()

    path = f"testvectors_v1/{args.name}.json"
    data = json.loads(fetch(path, args.cache))

    lines = [
        f"# source: https://github.com/C2SP/wycheproof/blob/{COMMIT}/{path}",
        f"# algorithm: {data['algorithm']}",
        f"# schema: {data['schema']}",
    ]
    for text in data.get("header", []):
        lines.append(f"# header: {text}")
    for flag, note in sorted(data.get("notes", {}).items()):
        description = " ".join(note.get("description", "").split())
        lines.append(f"# flag {flag} ({note.get('bugType', '')}): {description}")
    for key in args.drop:
        lines.append(f"# dropped field: {key}")
    if args.family_ends:
        lines.append("# trimmed: first and last test of each family (same result, flags, and comment up to its numbers)")
    lines.append("")

    count = 0
    for group in data["testGroups"]:
        group_fields = [("algorithm", str(data["algorithm"]))]
        flatten("", {k: v for k, v in group.items() if k != "tests" and k not in args.drop}, group_fields)
        tests = group["tests"]
        if args.family_ends:
            tests = family_ends(tests)
        for test in tests:
            flags = test.get("flags", [])
            test_fields = []
            body = {k: v for k, v in test.items() if k not in ("flags", "result") and k not in args.drop}
            flatten("", body, test_fields)
            test_fields.append(("result", test["result"]))
            test_fields.append(("flags", " ".join(flags)))
            for key, value in group_fields + test_fields:
                lines.append(f"{key} = {value}")
            lines.append("")
            count += 1

    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines))
    print(f"{output}: {count} records, {output.stat().st_size} bytes")


if __name__ == "__main__":
    main()
