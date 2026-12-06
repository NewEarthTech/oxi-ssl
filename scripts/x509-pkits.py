#!/usr/bin/env python3
"""Vendor the NIST PKITS suite as .kat files for the path-validation tests.

Usage: python3 -I scripts/x509-pkits.py

Downloads PKITS_data.zip and PKITS.pdf (the 2011 edition, both pinned by
SHA-256) into a cache folder on disk ($XDG_CACHE_HOME/oxi-ssl-pkits, or
~/.cache/oxi-ssl-pkits), turns the PDF into text with poppler's `pdftotext
-layout`, and writes crates/oxi-ssl-conformance/vectors/pkits/cases.kat and
files.kat.

Each section 4 test of PKITS.pdf names its certification path (trust anchor,
intermediate certificates and their CRLs, end entity) and its expected
result: one case per test, or one per numbered input when the test lists
several ("default settings, but with initial-explicit-policy set ..."). A
test's title says Valid or Invalid; the few whose title says neither and
that list no inputs take it from their Expected Result text.

cases.kat holds one record per case, in PDF order: id (4.x.y, with -N for
the Nth input), name, expected (valid or invalid), explicit_policy,
inhibit_mapping and inhibit_any (true when the input sets them), policies
(the initial-policy-set, comma-separated object identifiers; omitted for
any-policy), certs (the file names from the trust anchor down to the end
entity) and crls. files.kat holds one record per file the cases name: name
and der (lowercase hex).
"""

import hashlib
import os
import pathlib
import re
import subprocess
import sys
import urllib.request
import zipfile

BASE = "https://csrc.nist.gov/CSRC/media/Projects/PKI-Testing/documents"
FILES = {
    "PKITS_data.zip": "592f66030d2eff80fced7ad022e197d96b7ee4ccce7da9df9c9b2007b1665665",
    "PKITS.pdf": "506913f4b727704ee1b52b17aa472dc6fbcf01e41e7ad88ba505f29c1a74d9ea",
}
ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "crates/oxi-ssl-conformance/vectors/pkits"
POLICY = "2.16.840.1.101.3.2.1.48."
HEADING = re.compile(r"^\s*(4\.\d+\.\d+)\s+(\S.*\S)\s*$")
INPUT = re.compile(r"^\s*(\d+)\.\s+(default settings.*)$")


def cache_dir():
    base = os.environ.get("XDG_CACHE_HOME") or pathlib.Path.home() / ".cache"
    return pathlib.Path(base) / "oxi-ssl-pkits"


def digest(path):
    hasher = hashlib.sha256()
    with open(path, "rb") as file:
        while chunk := file.read(1 << 20):
            hasher.update(chunk)
    return hasher.hexdigest()


def fetch(name):
    path = cache_dir() / name
    if not path.exists() or digest(path) != FILES[name]:
        path.parent.mkdir(parents=True, exist_ok=True)
        part = path.with_suffix(".part")
        with urllib.request.urlopen(f"{BASE}/{name}") as response, open(part, "wb") as out:
            while chunk := response.read(1 << 20):
                out.write(chunk)
        if digest(part) != FILES[name]:
            raise SystemExit(f"{name}: sha256 {digest(part)}, expected {FILES[name]}")
        part.replace(path)
    return path


def settings(text):
    """The inputs a sentence of 'default settings, but with ...' sets."""
    text = " ".join(text.split())
    found = {
        "explicit_policy": "initial-explicit-policy set" in text,
        "inhibit_mapping": "initial-policy-mapping-inhibit set" in text,
        "inhibit_any": "initial-inhibit-any-policy set" in text or "initial-any-policy-inhibit set" in text,
        "policies": None,
    }
    match = re.search(r"initial-policy-set\s*=\s*\{([^}]*)\}", text)
    if match:
        found["policies"] = [
            POLICY + n for n in re.findall(r"NIST-test-policy-(\d+)", match.group(1))
        ]
    return found


def expected_of(text):
    text = " ".join(text.split())
    if re.search(r"should not validate|should not be accepted|not validate successfully", text):
        return "invalid"
    if re.search(r"should validate successfully", text):
        return "valid"
    return None


def parse(text):
    lines = text.splitlines()
    heads = [(i, m) for i, line in enumerate(lines) if (m := HEADING.match(line))]
    heads = [(i, m) for i, m in heads if not re.match(r"^\s*4\.\d+\.\d+\s+\S+\s+\d+$", lines[i])]
    cases = []
    for k, (i, m) in enumerate(heads):
        end = heads[k + 1][0] if k + 1 < len(heads) else len(lines)
        body = lines[i + 1:end]
        joined = "\n".join(body)
        path = re.search(r"Certification Path:.*?objects:(.*)", joined, re.S)
        if not path:
            continue
        objects, current = [], ""
        for line in path.group(1).splitlines():
            s = line.strip()
            if not s or re.fullmatch(r"\d+", s):
                continue
            if s.startswith("•"):
                if current:
                    objects.append(current)
                current = s.lstrip("• ").strip()
            elif current and not re.match(r"^\d+(\.\d+)*\s+\S", s):
                current += " " + s
            else:
                break
        if current:
            objects.append(current)
        objects = [re.split(r"\s+See\s|\.(\s|$)", o)[0] for o in objects]
        names = [n.strip() for o in objects for n in o.split(",") if n.strip()]
        certs = [n for n in names if not is_crl(n)]
        crls = [n for n in names if is_crl(n)]
        title = m.group(2)
        inputs, item = [], None
        for line in body:
            if (im := INPUT.match(line)):
                if item:
                    inputs.append(item)
                item = im.group(2)
            elif item is not None:
                if re.match(r"^\s*Procedure:", line) or re.match(r"^\s*\d+\.\s", line):
                    inputs.append(item)
                    item = None
                else:
                    item += " " + line.strip()
        if item:
            inputs.append(item)
        base = {"name": title, "certs": certs, "crls": crls}
        if inputs:
            for n, sentence in enumerate(inputs, 1):
                expected = expected_of(sentence)
                if expected is None:
                    raise SystemExit(f"{m.group(1)} input {n}: no expected result in {sentence!r}")
                cases.append({**base, "id": f"{m.group(1)}-{n}", "expected": expected, **settings(sentence)})
        else:
            result = re.search(r"Expected Result:(.*?)Certification Path:", joined, re.S)
            procedure = re.search(r"Procedure:(.*?)Expected Result:", joined, re.S)
            expected = "valid" if title.startswith("Valid") else "invalid" if title.startswith("Invalid") else None
            if expected is None and result:
                expected = expected_of(result.group(1))
            if expected is None:
                raise SystemExit(f"{m.group(1)}: no expected result")
            cases.append({**base, "id": m.group(1), "expected": expected, **settings(procedure.group(1) if procedure else "")})
    return cases


def is_crl(name):
    return re.search(r"CRL\d*$", name) is not None


def file_name(name, members):
    """The archive's file for an object the PDF names: its words run
    together, matched without case or hyphens, as the archive spells
    some."""
    suffix = ".crl" if is_crl(name) else ".crt"
    key = lambda text: text.replace(" ", "").replace("-", "").lower()
    wanted = key(name) + suffix
    for member in members:
        if key(member) == wanted:
            return member
    return name.replace(" ", "") + suffix


def main():
    data = fetch("PKITS_data.zip")
    pdf = fetch("PKITS.pdf")
    text = subprocess.run(["pdftotext", "-layout", str(pdf), "-"], check=True, capture_output=True).stdout.decode()
    cases = parse(text)
    with zipfile.ZipFile(data) as archive:
        members = {pathlib.PurePosixPath(n).name: n for n in archive.namelist() if n.startswith(("certs/", "crls/"))}
        files = {}
        for case in cases:
            for name in case["certs"] + case["crls"]:
                fname = file_name(name, members)
                if fname not in members:
                    raise SystemExit(f"{case['id']}: no file {fname} for {name!r}")
                files[fname] = archive.read(members[fname])
    OUT.mkdir(parents=True, exist_ok=True)
    header = [
        f"# source: {BASE}/PKITS_data.zip and {BASE}/PKITS.pdf",
        f"# sha256: PKITS_data.zip {FILES['PKITS_data.zip']}, PKITS.pdf {FILES['PKITS.pdf']}",
        "# license: NIST, US government work (public domain in the US)",
        "# script: scripts/x509-pkits.py",
    ]
    with open(OUT / "cases.kat", "w") as out:
        out.write("\n".join(header + [f"# cases: {len(cases)}"]) + "\n")
        for case in cases:
            out.write("\n")
            out.write(f"id = {case['id']}\nname = {case['name']}\nexpected = {case['expected']}\n")
            for flag in ("explicit_policy", "inhibit_mapping", "inhibit_any"):
                if case[flag]:
                    out.write(f"{flag} = true\n")
            if case["policies"] is not None:
                out.write(f"policies = {','.join(case['policies'])}\n")
            out.write("certs = " + ",".join(file_name(n, files) for n in case["certs"]) + "\n")
            if case["crls"]:
                out.write("crls = " + ",".join(file_name(n, files) for n in case["crls"]) + "\n")
    with open(OUT / "files.kat", "w") as out:
        out.write("\n".join(header + [f"# files: {len(files)}"]) + "\n")
        for name in sorted(files):
            out.write(f"\nname = {name}\nder = {files[name].hex()}\n")
    print(f"wrote {len(cases)} cases and {len(files)} files to {OUT}", file=sys.stderr)


if __name__ == "__main__":
    main()
