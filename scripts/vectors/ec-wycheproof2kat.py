#!/usr/bin/env python3
"""Convert one Wycheproof ECDH (ecpoint) or ECDSA verification file to .kat.

Usage: python3 -I scripts/vectors/ec-wycheproof2kat.py NAME OUTPUT

NAME is a file under testvectors_v1/ in C2SP/wycheproof without its .json
suffix, such as ecdh_secp256r1_ecpoint_test. The script reads it at the
pinned COMMIT.

Every record carries its curve (P-256, P-384, or P-521), tcId, result,
flags, and comment. ECDH records add public (a SEC 1 point), private
(big-endian, normalized to the order length), and shared. ECDSA records add
sha, public (the uncompressed SEC 1 point), msg, and sig, with format = der
or p1363.
"""

import argparse
import json
import pathlib
import urllib.request

COMMIT = "c0cfeee0654850a5f407628a00381e6e685227cd"
BASE = "https://raw.githubusercontent.com/C2SP/wycheproof"
CURVES = {"secp256r1": ("P-256", 32), "secp384r1": ("P-384", 48), "secp521r1": ("P-521", 66)}
FORMATS = {
    "ecdsa_verify_schema_v1.json": "der",
    "ecdsa_p1363_verify_schema_v1.json": "p1363",
}


def normalize_private(hex_value, length):
    value = bytes.fromhex(hex_value).lstrip(b"\0")
    if len(value) > length:
        raise SystemExit(f"private key longer than {length} bytes: {hex_value}")
    return value.rjust(length, b"\0").hex()


def common(curve, test):
    if "\n" in test["comment"]:
        raise SystemExit(f"tcId {test['tcId']}: comment holds a newline")
    return [
        ("curve", curve),
        ("tcId", str(test["tcId"])),
        ("result", test["result"]),
        ("flags", ",".join(test["flags"])),
        ("comment", test["comment"]),
    ]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("name")
    parser.add_argument("output")
    args = parser.parse_args()

    path = f"testvectors_v1/{args.name}.json"
    with urllib.request.urlopen(f"{BASE}/{COMMIT}/{path}") as response:
        data = json.load(response)

    lines = [
        f"# source: https://github.com/C2SP/wycheproof/blob/{COMMIT}/{path}",
        f"# algorithm: {data['algorithm']} ({data['schema']})",
        "",
    ]
    count = 0
    for group in data["testGroups"]:
        if data["schema"] == "ecdh_ecpoint_test_schema_v1.json":
            curve, length = CURVES[group["curve"]]
            for test in group["tests"]:
                fields = common(curve, test) + [
                    ("public", test["public"]),
                    ("private", normalize_private(test["private"], length)),
                    ("shared", test["shared"]),
                ]
                lines += [f"{k} = {v}" for k, v in fields] + [""]
                count += 1
        elif data["schema"] in FORMATS:
            key = group["publicKey"]
            curve, _ = CURVES[key["curve"]]
            for test in group["tests"]:
                fields = common(curve, test) + [
                    ("format", FORMATS[data["schema"]]),
                    ("sha", group["sha"]),
                    ("public", key["uncompressed"]),
                    ("msg", test["msg"]),
                    ("sig", test["sig"]),
                ]
                lines += [f"{k} = {v}" for k, v in fields] + [""]
                count += 1
        else:
            raise SystemExit(f"unsupported schema {data['schema']}")

    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines))
    print(f"{output}: {count} records, {output.stat().st_size} bytes")


if __name__ == "__main__":
    main()
