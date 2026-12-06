#!/usr/bin/env python3
"""Derive the constant-time S-box layers of Camellia, ARIA, and DES.

    python3 -I scripts/symm-sbox-circuits.py SPECS_DIR > OUT

SPECS_DIR holds rfc3713.txt, rfc5794.txt, and fips46-3.txt (the FIPS 46-3
PDF converted with `pdftotext -layout`); the script checks each digest
before it reads a table. It prints, as Rust, what crates/oxi-ssl-symm keeps
in camellia.rs, aria.rs, and des/sbox.rs:

- Camellia: SBOX1(x) = OUT(S(IN(x ^ 0xc5))) ^ OUT_CONST, where S is the AES
  S-box (FIPS 197) and IN and OUT are linear maps over GF(2). SBOX1 is an
  inversion in GF(2^8) between linear maps (RFC 3713 §2.4.1 and the Camellia
  specification), and so is S, with its own representation of the field;
  `linear_equivalence` finds the maps by the method of Biryukov, De
  Canniere, Braeken, and Preneel ("A Toolbox for Cryptanalysis: Linear and
  Affine Equivalence Algorithms", EUROCRYPT 2003), and the script then picks,
  among the equivalent pairs the inversion's own symmetries give, the pair
  with the fewest XORs.
- ARIA: SB2(x) = L(S(x)) ^ C, because SB2(x) = B x^247 ^ 0xe2 (RFC 5794
  §2.4.2) and x^247 is the Frobenius map x -> x^8 after inversion; SB3 is
  S^-1, and SB4 = SB2^-1 is S^-1(L^-1(x ^ C)).
- DES: a Boolean circuit for each of S1 to S8 (FIPS 46-3), by Shannon
  decomposition: each output bit is split on one input bit at a time, f =
  f0 ^ (x & (f0 ^ f1)) with the shortcuts for constant, equal, and
  complementary halves, and every subfunction is computed once and shared by
  the four outputs. The script tries every order of the six inputs and of the
  four outputs and keeps the circuit with the fewest gates.

Each matrix is printed as eight rows: bit i of the output is the parity of
row i AND the input, bit 0 the least significant. The Rust unit tests check
every map and circuit against the specification's table for all inputs.
"""

import hashlib
import itertools
import pathlib
import re
import sys

DIGESTS = {
    "rfc3713.txt": "126cea1768aed9257fbdf52a4e1938eb15d79c8aacb83d14f60f1320d5b8770f",
    "rfc5794.txt": "e83bdeb56937cb26fc4e3cd6c230ddfa971bc27056c5f202d55820af350cd89d",
    "fips46-3.txt": None,
}
FIPS_PDF_SHA256 = "38dc009ca59d391814328fbbf3df0dfe30c69e75dc22b280efd807621e0244b1"


def read(folder, name):
    data = (folder / name).read_bytes()
    want = DIGESTS[name]
    if want is not None and hashlib.sha256(data).hexdigest() != want:
        sys.exit(f"{name}: digest does not match")
    return data.decode("latin-1")


def gf_mul(a, b):
    product = 0
    for _ in range(8):
        if b & 1:
            product ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= 0x1B
        b >>= 1
    return product


def rotl8(b, n):
    return ((b << n) | (b >> (8 - n))) & 0xFF


INV = [0] * 256
for x in range(1, 256):
    INV[x] = next(y for y in range(1, 256) if gf_mul(x, y) == 1)
AES_S = [
    INV[x] ^ rotl8(INV[x], 1) ^ rotl8(INV[x], 2) ^ rotl8(INV[x], 3) ^ rotl8(INV[x], 4) ^ 0x63
    for x in range(256)
]
assert AES_S[0x53] == 0xED


def inverse(table):
    out = [0] * 256
    for x, y in enumerate(table):
        out[y] = x
    return out


AES_SINV = inverse(AES_S)


# Linear maps over GF(2)^8 as column lists: column j is the image of 1 << j.
def apply(cols, x):
    y = 0
    for j in range(8):
        if (x >> j) & 1:
            y ^= cols[j]
    return y


def compose(a, b):
    """a after b."""
    return [apply(a, c) for c in b]


def from_function(f):
    cols = [f(1 << j) for j in range(8)]
    assert all(apply(cols, x) == f(x) for x in range(256)), "not linear"
    return cols


def invert(cols):
    table = [apply(cols, x) for x in range(256)]
    back = inverse(table)
    return from_function(lambda y: back[y])


def rows(cols):
    return [sum(((cols[j] >> i) & 1) << j for j in range(8)) for i in range(8)]


def xor_cost(cols):
    return sum(bin(r).count("1") - 1 for r in rows(cols))


def extend(partial, x, y):
    """Add x -> y to a partial linear map closed under XOR; False on a clash."""
    if x in partial:
        return partial[x] == y
    for a, b in list(partial.items()):
        partial[a ^ x] = b ^ y
    return True


def linear_equivalence(s1, s2):
    """Linear A and B with s2 = B o s1 o A, for bijections fixing 0."""
    s1_inv, s2_inv = inverse(s1), inverse(s2)
    for guess in itertools.product(range(1, 256), repeat=2):
        a, b = {0: 0}, {0: 0}
        ok = extend(a, 1, guess[0]) and extend(a, 2, guess[1])
        grew = True
        while ok and grew and len(a) < 256:
            grew = False
            for x, ax in list(a.items()):
                if s1[ax] not in b:
                    ok = ok and extend(b, s1[ax], s2[x])
                    grew = True
                elif b[s1[ax]] != s2[x]:
                    ok = False
            for y, by in list(b.items()):
                x = s2_inv[by]
                if x not in a:
                    ok = ok and extend(a, x, s1_inv[y])
                    grew = True
                elif s1[a[x]] != y:
                    ok = False
        if ok and len(a) == 256 and len(b) == 256:
            a_cols = from_function(lambda x: a[x])
            b_cols = from_function(lambda x: b[x])
            if all(s2[x] == apply(b_cols, s1[apply(a_cols, x)]) for x in range(256)):
                return a_cols, b_cols
    sys.exit("no linear equivalence")


def camellia(rfc):
    block = rfc[rfc.index("SBOX1:") :]
    table = [int(v) for row in re.findall(r"^\s+[0-9a-f]0:((?:\s+\d+){16})", block, re.M)[:16] for v in row.split()]
    assert len(table) == 256 and table[0x3D] == 86 and table[0xC5] == 0x6E
    t = [table[x ^ 0xC5] ^ 0x6E for x in range(256)]
    a, b = linear_equivalence(INV, t)
    aes_m = from_function(lambda x: x ^ rotl8(x, 1) ^ rotl8(x, 2) ^ rotl8(x, 3) ^ rotl8(x, 4))
    m_inv = invert(aes_m)
    best = None
    # The inversion's symmetries: inv(c x) = c^-1 inv(x), inv(x^2) = inv(x)^2.
    square = [gf_mul(x, x) for x in range(256)]
    frob = [list(range(256))]
    for _ in range(7):
        frob.append([square[y] for y in frob[-1]])
    for c in range(1, 256):
        mul = [gf_mul(c, 1 << j) for j in range(8)]
        for k in range(8):
            forward = [frob[k][1 << j] for j in range(8)]
            back = [frob[(8 - k) % 8][1 << j] for j in range(8)]
            a2 = compose(mul, compose(forward, a))
            out = compose(b, compose(back, compose(mul, m_inv)))
            cost = xor_cost(a2) + xor_cost(out)
            if best is None or cost < best[0]:
                best = (cost, a2, out)
    _, l_in, l_out = best
    out_const = apply(l_out, 0x63) ^ 0x6E
    for x in range(256):
        assert table[x] == apply(l_out, AES_S[apply(l_in, x ^ 0xC5)]) ^ out_const
    print(f"// Camellia: {xor_cost(l_in)} + {xor_cost(l_out)} XORs")
    print(f"const SBOX1_IN: [u8; 8] = {fmt_rows(rows(l_in))};")
    print(f"const SBOX1_OUT: [u8; 8] = {fmt_rows(rows(l_out))};")
    print(f"const SBOX1_OUT_CONST: u8 = {out_const:#04x};")


def aria(rfc):
    def table(name):
        block = rfc[rfc.index(f"      {name}:") :]
        rows_ = re.findall(r"^\s+[0-9a-f]0((?:\s+[0-9a-f]{1,2}){16})\s*$", block, re.M)[:16]
        return [int(v, 16) for row in rows_ for v in row.split()]

    sb1, sb2, sb3, sb4 = (table(n) for n in ("SB1", "SB2", "SB3", "SB4"))
    assert sb1 == AES_S and sb3 == AES_SINV and sb4 == inverse(sb2)
    const = sb2[AES_SINV[0]]
    lin = from_function(lambda y: sb2[AES_SINV[y]] ^ const)
    lin_inv = invert(lin)
    for x in range(256):
        assert sb2[x] == apply(lin, AES_S[x]) ^ const
        assert sb4[x] == AES_SINV[apply(lin_inv, x ^ const)]
    print(f"// ARIA: {xor_cost(lin)} and {xor_cost(lin_inv)} XORs")
    print(f"const SB2_OUT: [u8; 8] = {fmt_rows(rows(lin))};")
    print(f"const SB4_IN: [u8; 8] = {fmt_rows(rows(lin_inv))};")
    print(f"const SB2_CONST: u8 = {const:#04x};")


def fmt_rows(values):
    return "[" + ", ".join(f"{v:#010b}" for v in values) + "]"


FULL = (1 << 64) - 1


def var(k):
    """Bit k + 1 of a 6-bit S-box input, FIPS numbering (bit 1 first)."""
    return sum(1 << x for x in range(64) if (x >> (5 - k)) & 1)


VARS = [var(k) for k in range(6)]


def cofactor(f, k, value):
    v, shift = VARS[k], 1 << (5 - k)
    if value:
        g = f & v
        return g | (g >> shift)
    g = f & ~v & FULL
    return g | ((g << shift) & FULL)


class Circuit:
    def __init__(self):
        self.gates = []
        self.wires = {VARS[k]: f"a{k + 1}" for k in range(6)}

    def gate(self, text, truth):
        if truth not in self.wires:
            name = f"t{len(self.gates)}"
            self.gates.append((name, text))
            self.wires[truth] = name
        return self.wires[truth]

    def build(self, f, order):
        if f in self.wires:
            return self.wires[f]
        if f ^ FULL in self.wires:
            return self.gate(f"!{self.wires[f ^ FULL]}", f)
        for i, k in enumerate(order):
            f0, f1 = cofactor(f, k, 0), cofactor(f, k, 1)
            if f0 != f1:
                break
        rest, v, x = order[i + 1 :], VARS[k], f"a{k + 1}"
        if f0 == 0:
            return self.gate(f"{x} & {self.build(f1, rest)}", f)
        if f1 == 0:
            return self.gate(f"{self.build(f0, rest)} & !{x}", f)
        if f1 == FULL:
            return self.gate(f"{x} | {self.build(f0, rest)}", f)
        if f0 == FULL:
            low = self.build(f1 ^ FULL, rest)
            return self.gate(f"!({x} & {low})", f)
        if f1 == f0 ^ FULL:
            return self.gate(f"{x} ^ {self.build(f0, rest)}", f)
        g = f0 ^ f1
        if f1 in self.wires and f0 not in self.wires:
            high, diff = self.build(f1, rest), self.build(g, rest)
            masked = self.gate(f"{diff} & !{x}", g & ~v & FULL)
            return self.gate(f"{high} ^ {masked}", f)
        low, diff = self.build(f0, rest), self.build(g, rest)
        masked = self.gate(f"{x} & {diff}", v & g)
        return self.gate(f"{low} ^ {masked}", f)


def des(fips):
    start = fips.index("The primitive functions S1,...,S8 are:")
    part = fips[start : fips.index("The primitive function P is:", start)]
    lines = [list(map(int, line.split())) for line in part.splitlines() if len(line.split()) == 16]
    assert len(lines) == 32
    boxes = [lines[4 * s : 4 * s + 4] for s in range(8)]

    def output(s, bit):
        total = 0
        for x in range(64):
            row, col = ((x >> 4) & 2) | (x & 1), (x >> 1) & 15
            total |= ((boxes[s][row][col] >> (3 - bit)) & 1) << x
        return total

    total = 0
    for s in range(8):
        outs = [output(s, bit) for bit in range(4)]
        best = None
        for order in itertools.permutations(range(6)):
            for first in itertools.permutations(range(4)):
                circuit = Circuit()
                for bit in first:
                    circuit.build(outs[bit], list(order))
                if best is None or len(circuit.gates) < len(best.gates):
                    best = circuit
        names = [best.wires[o] for o in outs]
        total += len(best.gates)
        print(f"/// S{s + 1} of FIPS 46-3: {len(best.gates)} gates.")
        print("#[inline(always)]")
        print(f"pub(super) fn s{s + 1}([a1, a2, a3, a4, a5, a6]: [u64; 6]) -> [u64; 4] {{")
        used = set(" ".join(text for _, text in best.gates).replace("!", " ").replace("(", " ").replace(")", " ").split())
        for name, text in best.gates:
            print(f"    let {name} = {text};")
        print(f"    [{', '.join(names)}]")
        print("}")
        print()
        assert all(f"a{k + 1}" in used or f"a{k + 1}" in names for k in range(6))
    print(f"// DES: {total} gates in all")


def main():
    folder = pathlib.Path(sys.argv[1])
    pdf = folder / "fips46-3.pdf"
    if hashlib.sha256(pdf.read_bytes()).hexdigest() != FIPS_PDF_SHA256:
        sys.exit("fips46-3.pdf: digest does not match")
    camellia(read(folder, "rfc3713.txt"))
    aria(read(folder, "rfc5794.txt"))
    des(read(folder, "fips46-3.txt"))


if __name__ == "__main__":
    main()
