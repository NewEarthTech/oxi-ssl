#!/usr/bin/env python3
"""Convert NIST CAVP response files (.rsp) inside a published zip to .kat.

Usage: python3 -I scripts/cavp2kat.py URL SHA256 SECTION --member PATH OUTPUT ...

URL is a CAVP test vector zip on csrc.nist.gov and SHA256 its digest; the
script stops if the download does not match. PATH names a .rsp file in the
zip, through any nested zips, such as drbgvectors_pr_true.zip/CTR_DRBG.rsp.
Repeat --member to convert several files from one download.

A .rsp file is a list of sections. Each opens with a bracketed name, such as
[AES-256 use df], and bracketed [key = value] parameters, followed by records
of key = value lines. Only sections named SECTION are kept. Each record holds
`section = SECTION`, the section's parameters, then its own fields. A key that
appears more than once in a record is numbered in order: AdditionalInput.0,
AdditionalInput.1.
"""

import argparse
import collections
import hashlib
import io
import pathlib
import urllib.request
import zipfile


def read_member(archive, path):
    """The bytes of `path` in `archive`, opening nested zips on the way."""
    head, _, rest = path.partition("/")
    data = archive.read(head)
    if not rest:
        return data
    with zipfile.ZipFile(io.BytesIO(data)) as inner:
        return read_member(inner, rest)


def sections(text):
    """Yield (name, parameters, records) for each section of a .rsp file."""
    name, parameters, records, record = None, [], [], []
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("["):
            inner = line.strip("[]")
            if "=" not in inner:
                if record:
                    records.append(record)
                if name is not None:
                    yield name, parameters, records
                name, parameters, records, record = inner, [], [], []
            else:
                key, value = (part.strip() for part in inner.split("=", 1))
                parameters.append((key, value))
        elif not line:
            if record:
                records.append(record)
            record = []
        elif not line.startswith("#"):
            key, value = (part.strip() for part in line.split("=", 1))
            record.append((key, value))
    if record:
        records.append(record)
    if name is not None:
        yield name, parameters, records


def numbered(record):
    """The record's fields, with each repeated key numbered in order."""
    totals = collections.Counter(key for key, _ in record)
    seen = collections.Counter()
    out = []
    for key, value in record:
        if totals[key] > 1:
            out.append((f"{key}.{seen[key]}", value))
            seen[key] += 1
        else:
            out.append((key, value))
    return out


def line(key, value):
    return f"{key} = {value}" if value else f"{key} ="


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("url")
    parser.add_argument("sha256")
    parser.add_argument("section")
    parser.add_argument("--member", nargs=2, action="append", required=True,
                        metavar=("PATH", "OUTPUT"))
    args = parser.parse_args()

    # csrc.nist.gov refuses urllib's default User-Agent.
    request = urllib.request.Request(args.url, headers={"User-Agent": "cavp2kat"})
    with urllib.request.urlopen(request) as response:
        data = response.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != args.sha256:
        raise SystemExit(f"{args.url}: SHA-256 {digest}, expected {args.sha256}")

    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for member, output in args.member:
            text = read_member(archive, member).decode("ascii")
            lines = [
                f"# source: {args.url}",
                f"# sha256: {args.sha256}",
                f"# member: {member}",
                f"# sections: {args.section}",
            ]
            lines += [raw.strip() for raw in text.splitlines() if raw.startswith("#")]
            lines.append("")
            count = 0
            for name, parameters, records in sections(text):
                if name != args.section:
                    continue
                for record in records:
                    fields = [("section", name)] + parameters + numbered(record)
                    lines += [line(key, value) for key, value in fields]
                    lines.append("")
                    count += 1
            path = pathlib.Path(output)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("\n".join(lines))
            print(f"{path}: {count} records, {path.stat().st_size} bytes")


if __name__ == "__main__":
    main()
