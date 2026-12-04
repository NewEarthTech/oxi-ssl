#!/usr/bin/env python3
"""Convert C2SP CCTV ML-KEM and ML-DSA vectors to the .kat format.

Usage: python3 -I scripts/cctv2kat.py KIND OUTPUT [--cache DIR]

KIND is one of:

  mlkem-accumulated   the accumulated pq-crystals hashes from ML-KEM/README.md
  mlkem-modulus       a selection of the invalid encapsulation keys in
                      ML-KEM/modulus/ (see select_modulus)
  mlkem-strcmp        ML-KEM/strcmp/, one record per parameter set
  mlkem-unluckysample ML-KEM/unluckysample/, one record per parameter set
  mldsa-accumulated   the key generation and signing hashes from
                      ML-DSA/accumulated/README.md
  mldsa-field         the field operation hash from the same README

The script reads each file at the pinned COMMIT. --cache DIR keeps the
downloads under DIR and reads them from there on the next run.
"""

import argparse
import gzip
import pathlib
import re
import urllib.request

COMMIT = "b88c4b206254ac543df240097e0f1fcc6a664821"
BASE = "https://raw.githubusercontent.com/C2SP/CCTV"
MLKEM = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
MLDSA = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
Q = 3329
IPD_NOTE = (
    "# kpkeKeyGen = G(d): these values come from the FIPS 203 initial public draft key generation,"
    " (rho, sigma) = G(d), not G(d || k) as in FIPS 203 Algorithm 13; the matrix index order is FIPS 203's"
)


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


def source(path):
    return f"# source: https://github.com/C2SP/CCTV/blob/{COMMIT}/{path}"


def key_value_file(text):
    """Parse a CCTV `name = hex` file into its fields, in order."""
    fields = []
    for line in text.splitlines():
        if line.strip():
            key, value = line.split(" = ", 1)
            fields.append((key.strip(), value.strip()))
    return fields


def mlkem_accumulated(cache):
    path = "ML-KEM/README.md"
    text = fetch(path, cache).decode()
    header = [source(path), IPD_NOTE]
    records = []
    for count, label in ((10000, "10 000"), (1000000, "1 000 000")):
        block = text.split(f"The resulting hashes for {label} consecutive tests are:", 1)[1]
        block = block.split("\n\n", 2)[1]
        for name in MLKEM:
            match = re.search(rf"\* {name}: `([0-9a-f]{{64}})`", block)
            if match is None:
                raise SystemExit(f"{path}: no {count}-test hash for {name}")
            records.append([("parameterSet", name), ("kpkeKeyGen", "G(d)"), ("iterations", str(count)), ("hash", match.group(1))])
    return header, records


def mldsa_accumulated(cache):
    path = "ML-DSA/accumulated/README.md"
    text = fetch(path, cache).decode()
    records = []
    for name in MLDSA:
        section = text.split(f"### {name}\n", 1)[1].split("\n#", 1)[0]
        for label, count in (("100", 100), ("10 000", 10000), ("60 000 000", 60000000)):
            match = re.search(rf"- {label} iterations: `([0-9a-f]{{64}})`", section)
            if match is None:
                raise SystemExit(f"{path}: no {count}-iteration hash for {name}")
            records.append([("parameterSet", name), ("iterations", str(count)), ("hash", match.group(1))])
    return [source(path)], records


def mldsa_field(cache):
    path = "ML-DSA/accumulated/README.md"
    text = fetch(path, cache).decode()
    section = text.split("## Field operation tests", 1)[1]
    match = re.search(r"```\n([0-9a-f]{64})\n```", section)
    if match is None:
        raise SystemExit(f"{path}: no field operation hash")
    return [source(path)], [[("q", "8380417"), ("hash", match.group(1))]]


def coefficients(ek):
    """Decode every 12-bit coefficient of an encapsulation key's t vector."""
    k = (len(ek) - 32) // 384
    out = []
    for i in range(0, 384 * k, 3):
        x = ek[i] | ek[i + 1] << 8 | ek[i + 2] << 16
        out += [x & 0xFFF, x >> 12]
    return out


def select_modulus(position, value):
    """Keep a key whose bad coefficient opens or closes its polynomial, or
    is q or 2^12 - 1, the two ends of the out-of-range values."""
    return position % 256 in (0, 255) or value in (Q, 4095)


def mlkem_modulus(cache):
    header = ["# selection: keys whose out-of-range coefficient is the first or last of its polynomial, or equals q (3329) or 4095"]
    records = []
    for name in MLKEM:
        path = f"ML-KEM/modulus/{name}.txt.gz"
        header.insert(len(header) - 1, source(path))
        lines = gzip.decompress(fetch(path, cache)).decode().split()
        for number, line in enumerate(lines, 1):
            ek = bytes.fromhex(line)
            bad = [(i, c) for i, c in enumerate(coefficients(ek)) if c >= Q]
            if len(bad) != 1:
                raise SystemExit(f"{path}:{number}: expected one out-of-range coefficient")
            position, value = bad[0]
            if select_modulus(position, value):
                records.append([
                    ("parameterSet", name),
                    ("line", str(number)),
                    ("position", str(position)),
                    ("value", str(value)),
                    ("ek", line),
                    ("result", "invalid"),
                ])
    return header, records


def mlkem_files(folder, extra):
    def convert(cache):
        header = [IPD_NOTE] if extra else []
        records = []
        for name in MLKEM:
            path = f"ML-KEM/{folder}/{name}.txt"
            header.append(source(path))
            records.append([("parameterSet", name)] + extra + key_value_file(fetch(path, cache).decode()))
        return header, records

    return convert


KINDS = {
    "mlkem-accumulated": mlkem_accumulated,
    "mlkem-modulus": mlkem_modulus,
    "mlkem-strcmp": mlkem_files("strcmp", []),
    "mlkem-unluckysample": mlkem_files("unluckysample", [("kpkeKeyGen", "G(d)")]),
    "mldsa-accumulated": mldsa_accumulated,
    "mldsa-field": mldsa_field,
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("kind", choices=sorted(KINDS))
    parser.add_argument("output")
    parser.add_argument("--cache")
    args = parser.parse_args()

    header, records = KINDS[args.kind](args.cache)
    lines = header + [""]
    for record in records:
        lines += [f"{key} = {value}" for key, value in record]
        lines.append("")

    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines))
    print(f"{output}: {len(records)} records, {output.stat().st_size} bytes")


if __name__ == "__main__":
    main()
