# Test vectors

Each folder holds vectors from one source, converted to the `.kat` text format that `oxi_ssl_conformance::kat` reads. A script in `scripts/` regenerates every file from its upstream source. Do not edit a vector file by hand.

| Folder | Source | Version | License | Script |
|---|---|---|---|---|
| `bignum/` | Python's built-in integers (`int`, `pow`, `math.gcd`) with a fixed seed; known primes, Carmichael numbers (OEIS A002997, Chernick 1939), and strong pseudoprimes (OEIS A014233) | seed 20261204 | generated, Apache-2.0 | `scripts/vectors/bignum.py`, run by `scripts/vectors/rsa.sh` |
