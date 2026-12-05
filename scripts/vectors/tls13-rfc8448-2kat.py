#!/usr/bin/env python3
"""Convert the example handshake traces of RFC 8448 to .kat files.

Usage: python3 -I scripts/vectors/tls13-rfc8448-2kat.py RFC_TXT OUTDIR

RFC_TXT is a download of URL, checked against the pinned SHA256. The script
writes one file per trace into OUTDIR: simple-1rtt.kat (section 3),
resumed-0rtt.kat (4), hello-retry-request.kat (5), client-authentication.kat
(6), and compatibility-mode.kat (7).

Each record is one step of a trace, in the order the RFC gives them: `side`
(client or server), `step` (the RFC's words, such as `derive secret "tls13 c
hs traffic"`), and one field per value the step shows, named as the RFC names
it in lower case with spaces as underscores: `prk`, `hash`, `info`,
`expanded`, `key_expanded`, `iv_expanded`, `payload`, `complete_record`,
`clienthello`, and so on. An empty value is the RFC's "(empty)", or, for a
salt, its "0": a hash length of zero bytes, which HKDF-Extract also takes an
empty salt to mean. Steps the RFC shows without values ("same as server") are
left out. Every value is checked against the length the RFC states for it.
"""

import argparse
import hashlib
import pathlib
import re

URL = "https://www.rfc-editor.org/rfc/rfc8448.txt"
SHA256 = "6564d1376d1ec744fc7a9993da15ebc1b9be361908b166091f47ef605c537fba"
TRACES = {
    "3": "simple-1rtt",
    "4": "resumed-0rtt",
    "5": "hello-retry-request",
    "6": "client-authentication",
    "7": "compatibility-mode",
}
SECTION = re.compile(r"^(\d+)\.  (.+)$")
STEP = re.compile(r"^   \{(client|server)\}  (.+)$")
FIELD = re.compile(r"^      (\S.*?) \((\d+) octets?\):  (.*)$")
ZERO_SALT = re.compile(r"^      salt:  0 \(all zero octets\)$")
HEX = re.compile(r"^(?:[0-9a-f]{2} ?)+$")
CONTINUATION = re.compile(r"^         (\S.*)$")


def page_lines(text):
    """The RFC's lines without form feeds, page footers, and page headers."""
    for line in text.replace("\f", "").splitlines():
        if re.match(r"^Thomson\s+Informational\s+\[Page \d+\]$", line):
            continue
        if re.match(r"^RFC 8448\s+TLS 1\.3 Traces\s+January 2019$", line):
            continue
        yield line.rstrip()


def hex_value(text):
    text = text.strip()
    if text == "(empty)":
        return ""
    if not HEX.match(text):
        raise SystemExit(f"not hex: {text!r}")
    return text.replace(" ", "")


def parse(lines):
    """Steps per trace, each a dict with side, step, and its fields."""
    traces = {name: [] for name in TRACES.values()}
    trace = None
    step = None
    field = None
    for line in lines:
        if not line:
            continue
        section = SECTION.match(line)
        if section:
            trace = traces.get(TRACES.get(section.group(1)))
            step = field = None
            continue
        if trace is None:
            continue
        start = STEP.match(line)
        if start:
            step = {"side": start.group(1), "step": start.group(2), "fields": []}
            trace.append(step)
            field = None
            continue
        match = FIELD.match(line)
        if match and step is not None:
            name = match.group(1).lower().replace(" ", "_")
            field = [name, int(match.group(2)), hex_value(match.group(3))]
            step["fields"].append(field)
            continue
        if ZERO_SALT.match(line) and step is not None:
            step["fields"].append(["salt", 0, ""])
            field = None
            continue
        more = CONTINUATION.match(line)
        if more and field is not None and HEX.match(more.group(1)):
            field[2] += hex_value(more.group(1))
            continue
        if more and step is not None and field is None and not step["fields"]:
            # A step's own words wrapped onto a second line.
            step["step"] += " " + more.group(1).strip()
            continue
        field = None
    return traces


def write(path, steps):
    lines = [f"# source: {URL} (sha256 {SHA256})", ""]
    count = 0
    for step in steps:
        if not step["fields"]:
            continue
        text = step["step"].rstrip(":")
        lines.append(f"side = {step['side']}")
        lines.append(f"step = {text}")
        for name, octets, value in step["fields"]:
            if name != "salt" and len(value) != 2 * octets:
                raise SystemExit(f"{path.name}: {text}: {name} has {len(value) // 2} of {octets} octets")
            lines.append(f"{name} = {value}")
        lines.append("")
        count += 1
    path.write_text("\n".join(lines))
    print(f"{path}: {count} records, {path.stat().st_size} bytes")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("rfc")
    parser.add_argument("outdir")
    args = parser.parse_args()
    raw = pathlib.Path(args.rfc).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != SHA256:
        raise SystemExit(f"{args.rfc}: sha256 {digest}, expected {SHA256}")
    outdir = pathlib.Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    for name, steps in parse(page_lines(raw.decode("ascii"))).items():
        write(outdir / f"{name}.kat", steps)


if __name__ == "__main__":
    main()
