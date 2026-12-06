#!/usr/bin/env python3
"""Convert NIST CAVP's ANSI X9.31 signature generation vectors to .kat.

Usage: python3 -I scripts/vectors/rsa-x9312kat.py ZIP SHA256 OUTPUT

ZIP is 186-2rsatestvectors.zip, as downloaded from csrc.nist.gov, and SHA256
its digest; the script stops if the file does not match. It reads
SigGenRSA_186-2.txt, the response file SigGenRSA_186-2.rsp with each
modulus's private exponent d added for testing (the zip's Readme.txt), and
keeps the first 2 records of each modulus and hash. Each record carries its
group's n, e (without its leading zero bytes), and d, and the primes p and q,
which the script factors from n, e, and d and checks against n, since a
private key needs them.
"""

import hashlib
import io
import math
import sys
import zipfile

MEMBER = "SigGenRSA_186-2.txt"
PER_GROUP = 2


def factor(n, e, d):
    """The primes of n, from e and d: d e - 1 is a multiple of the order of
    every unit, so some square root of 1 met on the way up from g^t, for an
    odd t with d e - 1 = 2^s t, is nontrivial and shares a prime with n."""
    k = d * e - 1
    t = k
    while t % 2 == 0:
        t //= 2
    for g in range(2, 1000):
        x = pow(g, t, n)
        while x not in (1, n - 1):
            y = x * x % n
            if y == 1:
                p = math.gcd(x - 1, n)
                q = n // p
                assert p * q == n and 1 < p < n
                return max(p, q), min(p, q)
            x = y
    raise SystemExit("no factor found")


def even_hex(x):
    """x in hex, without leading zero bytes."""
    digits = format(x, "x")
    return digits.rjust(len(digits) + len(digits) % 2, "0")


def main():
    path, expected, output = sys.argv[1:4]
    data = open(path, "rb").read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected:
        raise SystemExit(f"{path}: SHA-256 {digest}, expected {expected}")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        text = archive.read(MEMBER).decode("ascii")
    lines = [
        "# source: https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/dss/186-2rsatestvectors.zip",
        f"# sha256: {expected}",
        f"# member: {MEMBER}",
        f"# trimmed: first {PER_GROUP} records of each modulus and hash",
        "# p, q: factored from n, e, and d by scripts/vectors/rsa-x9312kat.py",
    ]
    lines += [raw.strip() for raw in text.splitlines() if raw.startswith("#")]
    lines.append("")
    group, record, kept, count = {}, {}, {}, 0

    def flush():
        nonlocal count
        if "S" not in record:
            return
        key = (group["mod"], record["SHAAlg"])
        kept[key] = kept.get(key, 0) + 1
        if kept[key] > PER_GROUP:
            return
        fields = [("mod", group["mod"]), ("n", group["n"]), ("e", group["e"]),
                  ("d", group["d"]), ("p", group["p"]), ("q", group["q"]),
                  ("SHAAlg", record["SHAAlg"]), ("Msg", record["Msg"]), ("S", record["S"])]
        lines.extend(f"{name} = {value}" for name, value in fields)
        lines.append("")
        count += 1

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            flush()
            record = {}
            name, value = (part.strip() for part in line.strip("[]").split("=", 1))
            group = {name: value}
            continue
        name, value = (part.strip() for part in line.split("=", 1))
        if name in ("n", "e", "d"):
            if name == "e":
                value = even_hex(int(value, 16))
            group[name] = value
            if name == "d":
                n, e, d = (int(group[x], 16) for x in ("n", "e", "d"))
                group["p"], group["q"] = (even_hex(x) for x in factor(n, e, d))
            continue
        if name == "SHAAlg":
            flush()
            record = {}
        record[name] = value
    flush()
    with open(output, "w") as f:
        f.write("\n".join(lines))
    print(f"{output}: {count} records")


if __name__ == "__main__":
    main()
