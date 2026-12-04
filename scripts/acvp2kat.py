#!/usr/bin/env python3
"""Convert one NIST ACVP-Server vector set to the .kat format.

Usage: python3 -I scripts/acvp2kat.py FOLDER OUTPUT [--limit N] [--group KEY=VALUE]...

FOLDER is a folder under gen-val/json-files in usnistgov/ACVP-Server, such as
ML-KEM-keyGen-FIPS203. The script reads its internalProjection.json, which
holds each test's inputs and expected results, at the pinned COMMIT.

Each record holds the group's fields, then the test's fields. Nested objects
flatten to dotted keys (largeMsg.content) and lists to indexed keys
(resultsArray.0.md). --limit keeps the first N tests of each group.
--group keeps only groups whose field KEY equals VALUE; repeat it to require
several fields.
"""

import argparse
import json
import pathlib
import urllib.request

COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
BASE = "https://raw.githubusercontent.com/usnistgov/ACVP-Server"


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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("folder")
    parser.add_argument("output")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--group", action="append", default=[])
    args = parser.parse_args()

    path = f"gen-val/json-files/{args.folder}/internalProjection.json"
    url = f"{BASE}/{COMMIT}/{path}"
    with urllib.request.urlopen(url) as response:
        data = json.load(response)

    wanted = [item.split("=", 1) for item in args.group]
    lines = [
        f"# source: https://github.com/usnistgov/ACVP-Server/blob/{COMMIT}/{path}",
        "# algorithm: " + " ".join(str(data[k]) for k in ("algorithm", "mode", "revision") if data.get(k)),
    ]
    if args.limit is not None:
        lines.append(f"# trimmed: first {args.limit} tests of each group")
    for key, value in wanted:
        lines.append(f"# groups: {key} = {value}")
    lines.append("")

    count = 0
    for group in data["testGroups"]:
        group_fields = []
        flatten("", {k: v for k, v in group.items() if k != "tests"}, group_fields)
        values = dict(group_fields)
        if any(values.get(key) != value for key, value in wanted):
            continue
        tests = group["tests"] if args.limit is None else group["tests"][: args.limit]
        for test in tests:
            test_fields = []
            flatten("", test, test_fields)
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
