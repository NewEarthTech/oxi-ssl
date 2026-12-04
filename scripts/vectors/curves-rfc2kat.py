#!/usr/bin/env python3
"""Extract the test vectors of RFC 7748 and RFC 8032 to .kat files.

Usage: python3 -I scripts/vectors/curves-rfc2kat.py OUTDIR

Reads the RFC text from www.rfc-editor.org and writes
OUTDIR/rfc7748/x25519.kat, OUTDIR/rfc7748/x448.kat,
OUTDIR/rfc8032/ed25519.kat, and OUTDIR/rfc8032/ed448.kat.

RFC 7748 records have a `kind`: `function` (section 5.2, scalar, u, output),
`iterate` (section 5.2, start, iterations, output), or `dh` (section 6, the
two key pairs and the shared secret). RFC 8032 records hold the test name,
the algorithm, the keys, the message, the context when the test has one, and
the signature. Every value is checked against the length the RFC states.
"""

import pathlib
import re
import sys
import urllib.request

BASE = "https://www.rfc-editor.org/rfc"


def fetch(number):
    with urllib.request.urlopen(f"{BASE}/rfc{number}.txt") as response:
        text = response.read().decode("ascii")
    # Drop page footers, page headers, and form feeds so that values that
    # cross a page break read as one block.
    lines = []
    for line in text.replace("\f", "").splitlines():
        if re.match(r"^\S.*\[Page \d+\]$", line) or re.match(rf"^RFC {number} ", line):
            continue
        lines.append(line)
    return lines


HEX = re.compile(r"^[0-9a-f]+$")


def write(path, source, records):
    lines = [f"# source: {source}", ""]
    for record in records:
        for key, value in record:
            lines.append(f"{key} = {value}")
        lines.append("")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines))
    print(f"{path}: {len(records)} records, {path.stat().st_size} bytes")


def rfc7748(outdir):
    lines = fetch(7748)
    sizes = {"x25519": 32, "x448": 56}
    start = {"x25519": "09" + "00" * 31, "x448": "05" + "00" * 55}
    labels = {
        "Input scalar:": "scalar",
        "Input u-coordinate:": "u",
        "Output u-coordinate:": "output",
        "After one iteration:": "1",
        "After 1,000 iterations:": "1000",
        "After 1,000,000 iterations:": "1000000",
        "Alice's private key, a:": "alice_private",
        "Bob's private key, b:": "bob_private",
        "Their shared secret, K:": "shared",
    }
    records = {"x25519": [], "x448": []}
    curve = None
    field = None
    pending = {}
    values = {}

    def finish():
        nonlocal field
        if field is None:
            return
        value = "".join(values.pop(field))
        if len(value) != 2 * sizes[curve]:
            raise SystemExit(f"RFC 7748 {curve} {field}: {len(value) // 2} bytes")
        if field == "output":
            records[curve].append([("kind", "function"), ("scalar", pending.pop("scalar")),
                                   ("u", pending.pop("u")), ("output", value)])
        elif field.isdigit():
            records[curve].append([("kind", "iterate"), ("start", start[curve]),
                                   ("iterations", field), ("output", value)])
        elif field == "shared":
            records[curve].append([("kind", "dh")] + [(k, pending.pop(k)) for k in (
                "alice_private", "alice_public", "bob_private", "bob_public")] + [("shared", value)])
        else:
            pending[field] = value
        field = None

    for raw in lines:
        line = raw.strip()
        if field is not None and HEX.match(line):
            values[field].append(line)
            continue
        finish()
        if line in ("X25519:", "For X25519:") or line.startswith("6.1.  Curve25519"):
            curve = "x25519"
        elif line in ("X448:", "For X448:") or line.startswith("6.2.  Curve448"):
            curve = "x448"
        elif line in labels:
            field = labels[line]
        elif line.startswith("Alice's public key,"):
            field = "alice_public"
        elif line.startswith("Bob's public key,"):
            field = "bob_public"
        if field is not None:
            values[field] = []
    finish()
    if pending:
        raise SystemExit(f"RFC 7748: unused fields {sorted(pending)}")
    source = f"{BASE}/rfc7748.txt sections 5.2, 6.1, and 6.2"
    for name, recs in records.items():
        write(outdir / "rfc7748" / f"{name}.kat", source, recs)


def rfc8032(outdir):
    lines = fetch(8032)
    labels = {
        "ALGORITHM:": "algorithm",
        "SECRET KEY:": "secret",
        "PUBLIC KEY:": "public",
        "CONTEXT:": "context",
        "SIGNATURE:": "signature",
    }
    tests = []
    field = None
    for raw in lines:
        line = raw.strip()
        if line.startswith("-----"):
            tests.append({"name": line[5:]})
            field = None
            continue
        if not tests:
            continue
        message = re.match(r"^MESSAGE \(length (\d+) bytes?\):$", line)
        if message:
            field = "message"
            tests[-1]["message"] = ""
            tests[-1]["message_length"] = int(message.group(1))
        elif line in labels:
            field = labels[line]
            tests[-1][field] = ""
        elif not line:
            continue
        elif field == "algorithm" and not tests[-1]["algorithm"]:
            tests[-1]["algorithm"] = line
        elif field is not None and HEX.match(line):
            tests[-1][field] += line
        else:
            field = None
    sizes = {"Ed25519": (32, 64), "Ed448": (57, 114)}
    records = {"Ed25519": [], "Ed448": []}
    for test in tests:
        if "signature" not in test:
            continue
        curve = "Ed25519" if test["algorithm"].startswith("Ed25519") else "Ed448"
        key, sig = sizes[curve]
        checks = [("secret", key), ("public", key), ("signature", sig),
                  ("message", test["message_length"])]
        for name, size in checks:
            if len(test[name]) != 2 * size:
                raise SystemExit(f"RFC 8032 {test['name']} {name}: {len(test[name]) // 2} bytes")
        record = [(k, test[k]) for k in ("name", "algorithm", "secret", "public", "message")]
        if "context" in test:
            record.append(("context", test["context"]))
        record.append(("signature", test["signature"]))
        records[curve].append(record)
    source = f"{BASE}/rfc8032.txt sections 7.1 to 7.5"
    for name, recs in records.items():
        write(outdir / "rfc8032" / f"{name.lower()}.kat", source, recs)


def main():
    outdir = pathlib.Path(sys.argv[1])
    rfc7748(outdir)
    rfc8032(outdir)


if __name__ == "__main__":
    main()
