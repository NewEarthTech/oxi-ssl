#!/usr/bin/env python3
"""Vendor C2SP x509-limbo as .kat files for the path-validation tests.

Usage: python3 -I scripts/x509-limbo.py

Downloads limbo.json at the pinned COMMIT into a cache folder on disk
($XDG_CACHE_HOME/oxi-ssl-limbo, or ~/.cache/oxi-ssl-limbo), checks its
SHA-256, and writes crates/oxi-ssl-conformance/vectors/x509-limbo/cases.kat
and certs.kat. Testcases in the crl namespace or carrying CRLs are left out.

certs.kat holds one record per distinct certificate (by DER), in the order
the kept testcases first name it: index (from 0) and der (lowercase hex).

cases.kat holds one record per kept testcase, in limbo order. Fields, each
omitted when empty or null: id, description (whitespace collapsed), features,
conflicts_with, importance, kind (SERVER or CLIENT), time (validation_time in
Unix seconds, floored; "none" when limbo gives none), expected (SUCCESS or
FAILURE), peer_name and peer_names (KIND:value), max_depth, eku, key_usage,
signature_algorithms, trusted and untrusted (certs.kat indices), and peer
(one index). Lists are comma-separated.
"""

import base64
import datetime
import hashlib
import json
import os
import pathlib
import sys
import urllib.request

COMMIT = "b12423782a88abead01141fa6582254e3eb49e74"
URL = f"https://raw.githubusercontent.com/C2SP/x509-limbo/{COMMIT}/limbo.json"
SHA256 = "56799cefd65fc9e0bdb9cb0f97fce6734533b45df3de4fc17fdc7b7b79654fca"
ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "crates/oxi-ssl-conformance/vectors/x509-limbo"
EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def cache_dir():
    base = os.environ.get("XDG_CACHE_HOME") or pathlib.Path.home() / ".cache"
    return pathlib.Path(base) / "oxi-ssl-limbo"


def fetch():
    path = cache_dir() / f"limbo-{COMMIT}.json"
    if not path.exists() or digest(path) != SHA256:
        path.parent.mkdir(parents=True, exist_ok=True)
        part = path.with_suffix(".part")
        with urllib.request.urlopen(URL) as response, open(part, "wb") as out:
            while chunk := response.read(1 << 20):
                out.write(chunk)
        if digest(part) != SHA256:
            raise SystemExit(f"{URL}: sha256 {digest(part)}, expected {SHA256}")
        part.replace(path)
    return path


def digest(path):
    hasher = hashlib.sha256()
    with open(path, "rb") as file:
        while chunk := file.read(1 << 20):
            hasher.update(chunk)
    return hasher.hexdigest()


def der(pem):
    lines = pem.strip().splitlines()
    if (
        lines[0] != "-----BEGIN CERTIFICATE-----"
        or lines[-1] != "-----END CERTIFICATE-----"
        or any(line.startswith("-----") for line in lines[1:-1])
    ):
        raise SystemExit(f"not one PEM certificate: {lines[0]!r}")
    return base64.b64decode("".join(lines[1:-1]), validate=True)


def unix_seconds(text):
    if text is None:
        return "none"
    moment = datetime.datetime.fromisoformat(text)
    if moment.tzinfo is None:
        raise SystemExit(f"validation_time without a zone: {text}")
    return str((moment - EPOCH) // datetime.timedelta(seconds=1))


def names(peers):
    out = []
    for peer in peers:
        value = peer["value"]
        if "," in value or value != value.strip() or "\n" in value:
            raise SystemExit(f"peer name does not fit a .kat list: {value!r}")
        out.append(f"{peer['kind']}:{value}")
    return out


def single_line(text):
    return " ".join(text.split())


def main():
    limbo = json.loads(fetch().read_bytes())
    if limbo["version"] != 1:
        raise SystemExit(f"limbo version {limbo['version']}")
    testcases = limbo["testcases"]

    indices = {}

    def index(pem):
        return str(indices.setdefault(der(pem), len(indices)))

    records = []
    crl_namespace = 0
    with_crls = 0
    for case in testcases:
        if case["id"].split("::")[0] == "crl":
            crl_namespace += 1
            continue
        if case["crls"]:
            with_crls += 1
            continue
        peer_name = case["expected_peer_name"]
        fields = [
            ("id", case["id"]),
            ("description", single_line(case["description"])),
            ("features", ",".join(case["features"])),
            ("conflicts_with", ",".join(case["conflicts_with"])),
            ("importance", case["importance"]),
            ("kind", case["validation_kind"]),
            ("time", unix_seconds(case["validation_time"])),
            ("expected", case["expected_result"]),
            ("peer_name", names([peer_name])[0] if peer_name else ""),
            ("peer_names", ",".join(names(case["expected_peer_names"]))),
            ("max_depth", "" if case["max_chain_depth"] is None else str(case["max_chain_depth"])),
            ("eku", ",".join(case["extended_key_usage"])),
            ("key_usage", ",".join(case["key_usage"])),
            ("signature_algorithms", ",".join(case["signature_algorithms"])),
            ("trusted", ",".join(index(pem) for pem in case["trusted_certs"])),
            ("untrusted", ",".join(index(pem) for pem in case["untrusted_intermediates"])),
            ("peer", index(case["peer_certificate"])),
        ]
        records.append("".join(f"{key} = {value}\n" for key, value in fields if value))

    header = [
        f"# source: https://github.com/C2SP/x509-limbo/blob/{COMMIT}/limbo.json",
        f"# commit: {COMMIT}",
        f"# sha256: {SHA256}",
        "# license: Apache-2.0 (x509-limbo; its bettertls cases come from Netflix/bettertls, also Apache-2.0)",
        "# script: scripts/x509-limbo.py",
        f"# testcases in limbo.json: {len(testcases)}",
        f"# excluded: {crl_namespace} in the crl namespace, {with_crls} more carrying CRLs",
        f"# cases: {len(records)}",
        f"# certificates: {len(indices)}",
    ]
    OUT.mkdir(parents=True, exist_ok=True)
    write(OUT / "cases.kat", header, records)
    certs = [f"index = {i}\nder = {cert.hex()}\n" for i, cert in enumerate(indices)]
    write(OUT / "certs.kat", header, certs)
    print(f"cases.kat: {len(records)} cases; certs.kat: {len(indices)} certificates", file=sys.stderr)


def write(path, header, records):
    with open(path, "w", encoding="utf-8", newline="\n") as out:
        out.write("\n".join(header) + "\n\n" + "\n".join(records))


if __name__ == "__main__":
    main()
