#!/usr/bin/env python3
"""Extract the finite-field Diffie-Hellman groups of RFC 7919, RFC 3526, and
RFC 5114 to a .kat file, and check each one.

Usage: python3 -I scripts/vectors/dh-rfc2kat.py OUTPUT [RFCDIR]

Reads rfc7919.txt, rfc3526.txt, and rfc5114.txt from www.rfc-editor.org, or
from RFCDIR when given, and refuses a text whose SHA-256 is not the one
pinned here. Each record holds a group's name (OpenSSL's, as
EVP_PKEY-DH(7) lists them), the RFC and section, p, g, and q in hex, and for
the RFC 7919 groups the shortest secret key the RFC recommends (its
Appendix A, `exponent_bits`).

Before writing, every group is checked:
- RFC 7919's p against its formula, 2^b - 2^(b-64) + ([2^(b-130) e] + X)
  2^64 - 1, and RFC 3526's against 2^b - 2^(b-64) - 1 + 2^64 ([2^(b-130)
  pi] + X), with e and pi computed here to the bits needed;
- p and q prime (8 Miller-Rabin rounds with bases from a fixed seed), and
  q = (p - 1) / 2 for the safe-prime groups (the RFC 7919 text prints q;
  RFC 3526 does not) or q dividing p - 1 for RFC 5114's;
- g^q = 1 mod p, so g generates the subgroup of order q.
"""

import hashlib
import pathlib
import random
import re
import sys
import urllib.request

BASE = "https://www.rfc-editor.org/rfc"
PINNED = {
    7919: "e7ffd3d8109670aa48d218964ceccf82cc6d2fd36132403c89589434bf8a4d72",
    3526: "6c95b231eb1c2d9ffa480efbe3ae53477231271f3438570a3af370b2aa4a968b",
    5114: "7fde6217be0cf9c036e755fda502ef8345dbd7c274e8fa87ca87c69b8e4ce25b",
}
# RFC 7919, Appendix A: the X of each prime's formula.
FFDHE_X = {2048: 560316, 3072: 2625351, 4096: 5736041, 6144: 15705020, 8192: 10965728}
# RFC 3526, sections 2 to 7.
MODP_X = {1536: 741804, 2048: 124476, 3072: 1690314, 4096: 240904, 6144: 929484, 8192: 4743158}
MODP_SECTION = {1536: 2, 2048: 3, 3072: 4, 4096: 5, 6144: 6, 8192: 7}
FFDHE_SECTION = {2048: "A.1", 3072: "A.2", 4096: "A.3", 6144: "A.4", 8192: "A.5"}
RFC5114 = [("dh_1024_160", "2.1"), ("dh_2048_224", "2.2"), ("dh_2048_256", "2.3")]


def fetch(number, folder):
    if folder is not None:
        body = (pathlib.Path(folder) / f"rfc{number}.txt").read_bytes()
    else:
        with urllib.request.urlopen(f"{BASE}/rfc{number}.txt") as response:
            body = response.read()
    digest = hashlib.sha256(body).hexdigest()
    if digest != PINNED[number]:
        raise SystemExit(f"rfc{number}.txt has sha256 {digest}, not the pinned one")
    lines = []
    for line in body.decode("ascii").splitlines():
        line = line.replace("\f", "")
        # Page footers and headers, so a value that crosses a page reads on.
        if re.search(r"\[Page \d+\]\s*$", line) or re.match(r"^RFC \d{4} ", line):
            continue
        lines.append(line)
    return lines


HEX_LINE = re.compile(r"^\s*(?:[pgq] =\s+)?((?:[0-9A-F]{2,8}\s*)+)$")


def hex_after(lines, start, stop=None):
    """The hex value whose first line is at or after index `start`: lines of
    hex words, blank lines between them skipped, up to the first other line."""
    words = []
    index = start
    while index < len(lines):
        line = lines[index]
        if not line.strip():
            if words and stop is not None and index > stop:
                break
            index += 1
            continue
        match = HEX_LINE.match(line)
        if not match:
            if words:
                break
            index += 1
            continue
        words.append(re.sub(r"\s+", "", match.group(1)))
        index += 1
    return int("".join(words), 16), index


def find(lines, pattern, start=0):
    for index in range(start, len(lines)):
        if re.search(pattern, lines[index]):
            return index
    raise SystemExit(f"no line matches {pattern!r}")


def constant_e(bits):
    """floor(e 2^bits), from the series sum 1/k!, with guard bits."""
    guard = 64
    scale = 1 << (bits + guard)
    total, term, k = 0, scale, 0
    while term:
        total += term
        k += 1
        term //= k
    return total >> guard


def arctan_inverse(x, scale):
    """atan(1/x) times scale, by its Taylor series."""
    total, power, k, sign = 0, scale // x, 1, 1
    while power:
        total += sign * (power // k)
        power //= x * x
        k += 2
        sign = -sign
    return total


def constant_pi(bits):
    """floor(pi 2^bits), by Machin's formula, with guard bits."""
    guard = 64
    scale = 1 << (bits + guard)
    pi = 4 * (4 * arctan_inverse(5, scale) - arctan_inverse(239, scale))
    return pi >> guard


def is_prime(n, rounds=8):
    if n < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % small == 0:
            return n == small
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    rng = random.Random(20261205)
    for _ in range(rounds):
        a = rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def ffdhe(lines):
    out = []
    for bits, section in FFDHE_SECTION.items():
        at = find(lines, rf"^A\.\d\.\s+ffdhe{bits}\s*$")
        p, _ = hex_after(lines, find(lines, r"hexadecimal representation of p", at) + 1)
        q, _ = hex_after(lines, find(lines, r"hexadecimal representation of q", at) + 1)
        g = int(re.search(r"g = (\d+)", lines[find(lines, r"The generator is: g =", at)]).group(1))
        exponent = int(re.search(r"(\d+)", lines[find(lines, r"^\s*\d+ bits\.\s*$", find(lines, r"secret key of at least", at))]).group(1))
        formula = (1 << bits) - (1 << (bits - 64)) + (constant_e(bits - 130) + FFDHE_X[bits]) * (1 << 64) - 1
        if p != formula:
            raise SystemExit(f"ffdhe{bits}: p is not its formula")
        if q != (p - 1) // 2:
            raise SystemExit(f"ffdhe{bits}: q is not (p - 1) / 2")
        out.append((f"ffdhe{bits}", f"RFC 7919 appendix {section}", p, g, q, exponent))
    return out


def modp(lines):
    out = []
    for bits, section in MODP_SECTION.items():
        at = find(lines, rf"^{section}\.\s+{bits}-bit MODP Group\s*$")
        p, _ = hex_after(lines, find(lines, r"hexadecimal value is:", at) + 1)
        g = int(re.search(r"generator is: (\d+)", lines[find(lines, r"The generator is:", at)]).group(1))
        formula = (1 << bits) - (1 << (bits - 64)) - 1 + (1 << 64) * (constant_pi(bits - 130) + MODP_X[bits])
        if p != formula:
            raise SystemExit(f"modp_{bits}: p is not its formula")
        out.append((f"modp_{bits}", f"RFC 3526 section {section}", p, g, (p - 1) // 2, None))
    return out


def rfc5114(lines):
    out = []
    for name, section in RFC5114:
        at = find(lines, rf"^{re.escape(section)}\.\s+\d+-bit MODP Group with")
        p, _ = hex_after(lines, find(lines, r"^\s*p =", at))
        g, _ = hex_after(lines, find(lines, r"^\s*g =", at))
        q, _ = hex_after(lines, find(lines, r"^\s*q =", at))
        out.append((name, f"RFC 5114 section {section}", p, g, q, None))
    return out


def main():
    output = pathlib.Path(sys.argv[1])
    folder = sys.argv[2] if len(sys.argv) > 2 else None
    groups = ffdhe(fetch(7919, folder)) + modp(fetch(3526, folder)) + rfc5114(fetch(5114, folder))
    for name, _, p, g, q, _ in groups:
        if not (is_prime(p) and is_prime(q)):
            raise SystemExit(f"{name}: p or q is not prime")
        if (p - 1) % q:
            raise SystemExit(f"{name}: q does not divide p - 1")
        if not 1 < g < p - 1 or pow(g, q, p) != 1:
            raise SystemExit(f"{name}: g does not generate the subgroup of order q")
    lines = [
        "# Finite-field Diffie-Hellman groups: RFC 7919 appendix A, RFC 3526",
        "# sections 2 to 7, and RFC 5114 sections 2.1 to 2.3, under OpenSSL's",
        "# names. Written by scripts/vectors/dh-rfc2kat.py; do not edit.",
        "",
    ]
    for name, source, p, g, q, exponent in groups:
        lines += [f"name = {name}", f"source = {source}", f"p = {p:x}", f"g = {g:x}", f"q = {q:x}"]
        if exponent is not None:
            lines.append(f"exponent_bits = {exponent}")
        lines.append("")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines))
    print(f"{output}: {len(groups)} records")


main()
