#!/usr/bin/env python3
"""Convert one NIST ACVP-Server vector set to the .kat format.

Usage: python3 -I scripts/acvp2kat.py FOLDER OUTPUT [--limit N [--per FIELD]]
       [--cover FIELD] [--group KEY=VALUE]... [--file NAME] [--cache DIR]

FOLDER is a folder under gen-val/json-files in usnistgov/ACVP-Server, such as
ML-KEM-keyGen-FIPS203. The script reads its internalProjection.json, which
holds each test's inputs and expected results, at the pinned COMMIT. --file
names that file when a folder spells it differently.

Each record holds the group's fields, then the test's fields. Nested objects
flatten to dotted keys (largeMsg.content) and lists to indexed keys
(resultsArray.0.md). --limit keeps the first N tests of each group.
--per FIELD applies --limit to each distinct value of the test field FIELD
within a group instead (each sigVer `reason`, say).
--cover FIELD then adds, for each value of the test field FIELD that no kept
passing test holds, the first passing test that holds it, taking groups in
order: each pre-hash `hashAlg`, say. A test passes unless its testPassed is
false.
--group keeps only groups whose field KEY equals VALUE; repeat it to require
several fields. --cache DIR keeps the download under DIR and reads it from
there on the next run.
"""

import argparse
import json
import pathlib
import urllib.request

COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
BASE = "https://raw.githubusercontent.com/usnistgov/ACVP-Server"


def fetch(path, cache):
    url = f"{BASE}/{COMMIT}/{path}"
    if cache is None:
        with urllib.request.urlopen(url) as response:
            return json.load(response)
    local = pathlib.Path(cache) / COMMIT / path
    if not local.exists():
        local.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(url) as response:
            body = response.read()
        partial = local.with_name(local.name + ".partial")
        partial.write_bytes(body)
        partial.replace(local)
    return json.loads(local.read_bytes())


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
    parser.add_argument("--per")
    parser.add_argument("--cover")
    parser.add_argument("--group", action="append", default=[])
    parser.add_argument("--file", default="internalProjection.json")
    parser.add_argument("--cache")
    args = parser.parse_args()
    if args.per is not None and args.limit is None:
        raise SystemExit("--per needs --limit")

    path = f"gen-val/json-files/{args.folder}/{args.file}"
    data = fetch(path, args.cache)

    wanted = [item.split("=", 1) for item in args.group]
    lines = [
        f"# source: https://github.com/usnistgov/ACVP-Server/blob/{COMMIT}/{path}",
        "# algorithm: " + " ".join(str(data[k]) for k in ("algorithm", "mode", "revision") if data.get(k)),
    ]
    if args.per is not None:
        lines.append(f"# trimmed: first {args.limit} tests of each group for each {args.per}")
    elif args.limit is not None:
        lines.append(f"# trimmed: first {args.limit} tests of each group")
    if args.cover is not None:
        lines.append(f"# covered: the first passing test of each {args.cover} the trim left out")
    for key, value in wanted:
        lines.append(f"# groups: {key} = {value}")
    lines.append("")

    kept = []
    for group in data["testGroups"]:
        group_fields = []
        flatten("", {k: v for k, v in group.items() if k != "tests"}, group_fields)
        values = dict(group_fields)
        if any(values.get(key) != value for key, value in wanted):
            continue
        tests = group["tests"]
        if args.per is not None:
            seen = {}
            chosen = set()
            for index, test in enumerate(tests):
                value = test.get(args.per)
                seen[value] = seen.get(value, 0) + 1
                if seen[value] <= args.limit:
                    chosen.add(index)
        elif args.limit is not None:
            chosen = set(range(min(args.limit, len(tests))))
        else:
            chosen = set(range(len(tests)))
        kept.append((group_fields, tests, chosen))

    if args.cover is not None:
        def passes(test):
            return test.get("testPassed") is not False

        covered = {
            tests[index].get(args.cover)
            for _, tests, chosen in kept
            for index in chosen
            if passes(tests[index])
        }
        for _, tests, chosen in kept:
            for index, test in enumerate(tests):
                value = test.get(args.cover)
                if value is not None and value not in covered and passes(test):
                    chosen.add(index)
                    covered.add(value)

    count = 0
    for group_fields, tests, chosen in kept:
        for index in sorted(chosen):
            test = tests[index]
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
