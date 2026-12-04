#!/usr/bin/env python3
"""Generate known answers for oxi-ssl-bignum from Python's built-in integers.

Usage: python3 -I scripts/vectors/bignum.py OUTPUT

Python's int is the independent reference: every expected value below is
computed with its arithmetic (`*`, `%`, `pow`, `math.gcd`), never with
oxi-ssl. Inputs come from random.Random with a fixed seed, so the output is
the same on every run.

Each record has `op` and hex fields. A hex field holds exactly 8 bytes per
limb of the width the test should use, so OS2IP of the field gives that
width. Operations:

  mul     a * b = r                     (r has the width of a plus b)
  mod     x mod m = r                   (m odd; x up to three times wider)
  modexp  base^exp mod m = r            (m odd)
  inv     x^-1 mod m = r, or r = none
  gcd     gcd(a, b) = r
  lcm     lcm(a, b) = r                 (r has the width of a plus b)
  prime   is w prime = true | false     (with the source of the claim)
"""

import math
import pathlib
import random
import sys

SEED = 20261204
WIDTHS = [1, 2, 3, 8, 16, 32, 64, 129]


def field(value, limbs):
    return value.to_bytes(8 * limbs, "big").hex()


def odd_modulus(rng, limbs):
    return rng.getrandbits(64 * limbs) | (1 << (64 * limbs - 1)) | 1


def is_prime(n, rng):
    """Miller-Rabin with 64 random bases: error below 2^-128."""
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for _ in range(64):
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


def random_prime(rng, bits):
    while True:
        candidate = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(candidate, rng):
            return candidate


def main():
    rng = random.Random(SEED)
    records = []

    def add(**fields):
        records.append(fields)

    for la in WIDTHS:
        for lb in (1, la):
            for a, b in [
                (rng.getrandbits(64 * la), rng.getrandbits(64 * lb)),
                ((1 << (64 * la)) - 1, (1 << (64 * lb)) - 1),
            ]:
                add(op="mul", a=field(a, la), b=field(b, lb), r=field(a * b, la + lb))

    for lm in WIDTHS:
        m = odd_modulus(rng, lm)
        for lx in (lm, 2 * lm, 3 * lm):
            for x in (rng.getrandbits(64 * lx), (1 << (64 * lx)) - 1, m):
                add(op="mod", x=field(x, lx), m=field(m, lm), r=field(x % m, lm))

    for lm in WIDTHS:
        m = odd_modulus(rng, lm)
        base = rng.randrange(m)
        cases = [(0, 1), (1, 1), (m - 1, lm), (rng.getrandbits(64 * lm), lm)]
        if lm <= 32:
            cases.append((rng.getrandbits(128 * lm), 2 * lm))
        for exp, le in cases:
            add(op="modexp", base=field(base, lm), exp=field(exp, le), m=field(m, lm), r=field(pow(base, exp, m), lm))
    for bits in (61, 127, 521):
        m = (1 << bits) - 1
        lm = (bits + 63) // 64
        for base in (2, 3, m - 1):
            add(op="modexp", base=field(base, lm), exp=field(m - 1, lm), m=field(m, lm), r=field(pow(base, m - 1, m), lm))

    for lm in WIDTHS:
        m = odd_modulus(rng, lm)
        top = 1 << (64 * lm - 1)
        for x in (0, 1, 2, m - 1, top, rng.randrange(m), rng.randrange(m), m - 2):
            inverse = pow(x, -1, m) if math.gcd(x, m) == 1 else None
            add(op="inv", x=field(x, lm), m=field(m, lm), r="none" if inverse is None else field(inverse, lm))
        # A shared factor: x = 3 i with m = 3 j.
        m3 = 3 * (rng.getrandbits(64 * lm - 2) | 1)
        add(op="inv", x=field(3 * rng.randrange(m3 // 3), lm), m=field(m3, lm), r="none")
    for lm in (1, 2, 16, 32):
        m = (1 << (64 * lm)) - 1
        for x in (1 << (64 * lm - 1), (1 << (64 * lm - 2)) + 1):
            inverse = pow(x, -1, m) if math.gcd(x, m) == 1 else None
            add(op="inv", x=field(x, lm), m=field(m, lm), r="none" if inverse is None else field(inverse, lm))
    for lm in (1, 2, 16, 32, 64):
        m = rng.getrandbits(64 * lm) | (1 << (64 * lm - 1))
        m -= m % 2
        for x in (65537, 3, (1 << 255) + 1, rng.getrandbits(64) | 1):
            lx = max(1, (x.bit_length() + 63) // 64)
            inverse = pow(x, -1, m) if math.gcd(x, m) == 1 else None
            add(op="inv", x=field(x, lx), m=field(m, lm), r="none" if inverse is None else field(inverse, lm))

    for la in (1, 2, 16, 32):
        g = rng.getrandbits(32 * la) | 1
        for a, b in [
            (rng.getrandbits(64 * la), rng.getrandbits(64 * la)),
            (g * rng.getrandbits(32 * la) << 3, g * rng.getrandbits(32 * la) << 5),
            (0, rng.getrandbits(64 * la)),
            (rng.getrandbits(64 * la) << 1, 0),
        ]:
            a %= 1 << (64 * la)
            b %= 1 << (64 * la)
            add(op="gcd", a=field(a, la), b=field(b, la), r=field(math.gcd(a, b), la))
            add(op="lcm", a=field(a, la), b=field(b, la), r=field(a * b // math.gcd(a, b) if a and b else 0, 2 * la))
    for bits in (512, 1024, 1536, 2048):
        p, q = random_prime(rng, bits), random_prime(rng, bits)
        la = bits // 64
        add(op="lcm", a=field(p - 1, la), b=field(q - 1, la), r=field((p - 1) * (q - 1) // math.gcd(p - 1, q - 1), 2 * la))

    def prime_record(w, expected, source):
        limbs = max(1, (w.bit_length() + 63) // 64)
        add(op="prime", w=field(w, limbs), expected="true" if expected else "false", source=source)

    for exponent in (61, 89, 107, 127, 521, 607, 1279, 2203):
        prime_record((1 << exponent) - 1, True, f"Mersenne prime 2^{exponent}-1")
    for exponent in (67, 257, 1061):
        prime_record((1 << exponent) - 1, False, f"Mersenne number 2^{exponent}-1, composite")
    prime_record(65537, True, "Fermat prime F4")
    prime_record((1 << 64) + 1, False, "Fermat number F6 = 274177 * 67280421310721")
    prime_record(7 * (1 << 20) + 1, True, "Proth prime 7*2^20+1")
    for bits in (64, 128, 512, 1024, 1536, 2048):
        prime_record(random_prime(rng, bits), True, f"random {bits}-bit prime (Python Miller-Rabin, 64 rounds)")
        p = random_prime(rng, bits // 2)
        q = random_prime(rng, bits // 2)
        prime_record(p * q, False, f"product of two {bits // 2}-bit primes")
    for n in (561, 1105, 1729, 2465, 2821, 6601, 8911, 41041, 825265, 321197185, 5394826801, 232250619601, 9746347772161):
        prime_record(n, False, "Carmichael number (OEIS A002997)")
    # Chernick (1939): (6k+1)(12k+1)(18k+1) is a Carmichael number when all
    # three factors are prime.
    found = 0
    k = (1 << 100) + rng.getrandbits(90)
    while found < 2:
        factors = (6 * k + 1, 12 * k + 1, 18 * k + 1)
        if all(is_prime(f, rng) for f in factors):
            prime_record(math.prod(factors), False, "Chernick Carmichael number (6k+1)(12k+1)(18k+1)")
            found += 1
        k += 1
    # Strong pseudoprimes to every prime base up to a bound (OEIS A014233,
    # Jaeschke 1993; Zhang and Tang 2003).
    for n, bases in [
        (2047, "2"),
        (1373653, "2, 3"),
        (25326001, "2..5"),
        (3215031751, "2..7"),
        (2152302898747, "2..11"),
        (3474749660383, "2..13"),
        (341550071728321, "2..17"),
        (3825123056546413051, "2..23"),
        (318665857834031151167461, "2..37"),
        (3317044064679887385961981, "2..41"),
    ]:
        prime_record(n, False, f"strong pseudoprime to prime bases {bases} (OEIS A014233)")

    lines = [
        "# Generated by scripts/vectors/bignum.py from Python's built-in integers.",
        f"# seed: {SEED}",
        "",
    ]
    for record in records:
        lines.extend(f"{key} = {value}" for key, value in record.items())
        lines.append("")
    output = pathlib.Path(sys.argv[1])
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines))
    print(f"{output}: {len(records)} records, {output.stat().st_size} bytes")


if __name__ == "__main__":
    main()
