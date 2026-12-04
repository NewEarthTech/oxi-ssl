#!/usr/bin/env python3
"""Convert the NIST CAVP ECC CDH primitive vectors to .kat.

Usage: python3 -I scripts/vectors/ec-cavp2kat.py ZIP OUTPUT

Reads KAS_ECC_CDH_PrimitiveTest.txt (SP 800-56A section 5.7.1.2) from ZIP, a
download of ecccdhtestvectors.zip from URL on csrc.nist.gov, checks the zip
against the pinned SHA256, and keeps the P-256, P-384, and P-521 sections. Each record holds
curve, count, qcavsx, qcavsy (the peer's public key), diut, qiutx, qiuty (the
private key and its public key), and ziut (the shared secret).
"""

import argparse
import hashlib
import io
import pathlib
import zipfile

URL = (
    "https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program"
    "/documents/components/ecccdhtestvectors.zip"
)
SHA256 = "5fff092551f2d72e89a3d9362711878708f9a14b502f0dfae819649105b0ea39"
MEMBER = "KAS_ECC_CDH_PrimitiveTest.txt"
CURVES = ("P-256", "P-384", "P-521")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("zip")
    parser.add_argument("output")
    args = parser.parse_args()

    archive = pathlib.Path(args.zip).read_bytes()
    digest = hashlib.sha256(archive).hexdigest()
    if digest != SHA256:
        raise SystemExit(f"{URL}: sha256 {digest}, expected {SHA256}")
    text = zipfile.ZipFile(io.BytesIO(archive)).read(MEMBER).decode("ascii")

    lines = [f"# source: {URL} ({MEMBER}, sha256 of the zip {SHA256})", ""]
    count = 0
    curve = None
    record = []
    for raw in text.splitlines() + [""]:
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            curve = line[1:-1]
            continue
        if not line:
            if record and curve in CURVES:
                lines += [f"curve = {curve}"] + record + [""]
                count += 1
            record = []
            continue
        if line.startswith("#"):
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        record.append(f"{key.lower()} = {value}")

    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines))
    print(f"{output}: {count} records, {output.stat().st_size} bytes")


if __name__ == "__main__":
    main()
