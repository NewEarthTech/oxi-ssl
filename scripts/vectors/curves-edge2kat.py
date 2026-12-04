#!/usr/bin/env python3
"""Craft Ed25519 and Ed448 verification edge cases and write them as .kat.

Usage: python3 -I scripts/vectors/curves-edge2kat.py OUTDIR

Writes OUTDIR/crafted/ed25519_edge.kat and OUTDIR/crafted/ed448_edge.kat,
and converts the twelve Ed25519 cases of "Taming the many EdDSAs"
(Chalkias, Garillot, Nikolaenko, 2020) from novifinancial/ed25519-speccheck
at the pinned COMMIT to OUTDIR/speccheck/cases.kat.

Each crafted record names its `case`, says what it holds in `note`, and gives
the public key, message, context (Ed448 only), and signature. The records
hold no verdict: the conformance tests say what OpenSSL decides for each
case, and the differential tests check that against the oracles.

The arithmetic follows RFC 8032 with affine coordinates and big integers.
Every choice is fixed, so the output is the same on every run.
"""

import hashlib
import json
import pathlib
import sys
import urllib.request

COMMIT = "65519336fda78a3d016e947df6d82848aca0c9da"
SPECCHECK = f"https://raw.githubusercontent.com/novifinancial/ed25519-speccheck/{COMMIT}/cases.json"


class Curve:
    def __init__(self, p, a, d, order, cofactor, size, base_y, base_x_odd, hash_fn):
        self.p, self.a, self.d, self.order, self.cofactor = p, a, d, order, cofactor
        self.size, self.hash = size, hash_fn
        self.base = self.recover(base_y, base_x_odd)
        self.identity = (0, 1)

    def on_curve(self, pt):
        x, y = pt
        p = self.p
        return (self.a * x * x + y * y - 1 - self.d * x * x * y * y) % p == 0

    def add(self, p1, p2):
        (x1, y1), (x2, y2) = p1, p2
        p = self.p
        t = self.d * x1 * x2 * y1 * y2 % p
        x3 = (x1 * y2 + y1 * x2) * pow(1 + t, -1, p) % p
        y3 = (y1 * y2 - self.a * x1 * x2) * pow(1 - t, -1, p) % p
        return (x3, y3)

    def neg(self, pt):
        return ((-pt[0]) % self.p, pt[1])

    def mul(self, k, pt):
        acc = self.identity
        while k:
            if k & 1:
                acc = self.add(acc, pt)
            pt = self.add(pt, pt)
            k >>= 1
        return acc

    def sqrt(self, v):
        p = self.p
        if p % 4 == 3:
            r = pow(v, (p + 1) // 4, p)
        else:
            r = pow(v, (p + 3) // 8, p)
            if r * r % p != v % p:
                r = r * pow(2, (p - 1) // 4, p) % p
        return r if r * r % p == v % p else None

    def recover(self, y, x_odd):
        p = self.p
        x = self.sqrt((y * y - 1) * pow(self.d * y * y - self.a, -1, p) % p)
        if x is None:
            return None
        if x & 1 != x_odd:
            x = (-x) % p
        return (x, y)

    def encode_xy(self, x_odd, y):
        """Encodes y and a sign bit as given, canonical or not."""
        return (y | (x_odd << (8 * self.size - 1))).to_bytes(self.size, "little")

    def encode(self, pt):
        return self.encode_xy(pt[0] & 1, pt[1])

    def order_of(self, pt):
        for n in range(1, 9):
            if self.mul(n, pt) == self.identity:
                return n
        return None


def ed25519_hash(context, data):
    return hashlib.sha512(data).digest()


def ed448_hash(context, data):
    dom = b"SigEd448" + bytes([0, len(context)]) + context
    return hashlib.shake_256(dom + data).digest(114)


P25519 = 2**255 - 19
P448 = 2**448 - 2**224 - 1
ED25519 = Curve(
    p=P25519, a=-1, d=-121665 * pow(121666, -1, P25519) % P25519,
    order=2**252 + 27742317777372353535851937790883648493, cofactor=8, size=32,
    base_y=4 * pow(5, -1, P25519) % P25519, base_x_odd=0, hash_fn=ed25519_hash,
)
ED448 = Curve(
    p=P448, a=1, d=-39081 % P448,
    order=2**446 - 13818066809895115352007386748515426880336692474882178609894547503885,
    cofactor=4, size=57,
    base_y=298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660,
    base_x_odd=0, hash_fn=ed448_hash,
)


def challenge(curve, context, r_bytes, a_bytes, msg):
    return int.from_bytes(curve.hash(context, r_bytes + a_bytes + msg), "little") % curve.order


def signature(curve, r_bytes, s):
    return r_bytes + s.to_bytes(curve.size, "little")


def small_order_point(curve, order):
    """The first point of the given order found from y = 2, 3, ...."""
    y = 2
    while True:
        for x_odd in (0, 1):
            pt = curve.recover(y, x_odd)
            if pt is not None:
                torsion = curve.mul(curve.order, pt)
                for k in range(1, curve.cofactor + 1):
                    candidate = curve.mul(k, torsion)
                    if curve.order_of(candidate) == order:
                        return candidate
        y += 1


def cases(curve, context):
    out = []
    L = curve.order
    a = 0x1D2C3B4A5968778695A4B3C2D1E0F0E1D2C3B4A5968778695A4B3C2D1E0F % L
    r = 0x5A5A5A5A0F0F0F0FC3C3C3C3969696966969696930303030A5A5A5A5F0F0 % L
    A = curve.mul(a, curve.base)
    A_bytes = curve.encode(A)
    R = curve.mul(r, curve.base)
    R_bytes = curve.encode(R)

    def sign(pub_bytes, r_bytes, secret, nonce, msg):
        k = challenge(curve, context, r_bytes, pub_bytes, msg)
        return signature(curve, r_bytes, (nonce + k * secret) % L)

    def add(case, note, pub_bytes, msg, sig):
        out.append([("case", case), ("note", note), ("public", pub_bytes.hex()), ("msg", msg.hex()),
                    ("context", context.hex()), ("sig", sig.hex())])

    msg = b"edge case"
    valid = sign(A_bytes, R_bytes, a, r, msg)
    add("valid", "an ordinary signature", A_bytes, msg, valid)
    s = int.from_bytes(valid[curve.size:], "little")
    add("s_plus_order", "S + L in place of S", A_bytes, msg, signature(curve, R_bytes, s + L))
    s_wide = s + (1 << (8 * curve.size - 1))
    add("s_top_bit", "S with the top bit of its last byte set", A_bytes, msg, signature(curve, R_bytes, s_wide))

    # Every small-order point T, in each encoding it has, as A and as R.
    # As A: R = [r]B and S = r, so [S]B - R is the identity and the
    # cofactorless equation holds exactly when [k]T is the identity; the
    # message picks k so that it does (`_kills`) or does not (`_survives`).
    # As R: S = k a with an ordinary A, so [S]B - [k]A is the identity, and
    # the cofactorless equation holds only for T = identity.
    for n in [1] + [m for m in (2, 4, 8) if m <= curve.cofactor]:
        T = curve.identity if n == 1 else small_order_point(curve, n)
        y_bits = 8 * curve.size - 1 if curve is ED25519 else 448
        encodings = [("", curve.encode(T))]
        if T[0] == 0:
            encodings.append(("_sign_bit", curve.encode_xy(1, T[1])))
        if T[1] + curve.p < 2**y_bits:
            encodings.append(("_y_plus_p", curve.encode_xy(T[0] & 1, T[1] + curve.p)))
        for suffix, enc in encodings:
            note = f"of order {n}" + {"": "", "_sign_bit": ", x = 0 with the sign bit set",
                                     "_y_plus_p": ", y + p in place of y"}[suffix]
            wanted = ["kills"] if n == 1 else ["kills", "survives"]
            for want in wanted:
                for i in range(256):
                    m = b"small order key %d" % i
                    k = challenge(curve, context, R_bytes, enc, m)
                    if (curve.mul(k, T) == curve.identity) == (want == "kills"):
                        add(f"a_order{n}{suffix}_{want}", f"A {note}; [k]A is {'' if want == 'kills' else 'not '}the identity",
                            enc, m, signature(curve, R_bytes, r))
                        break
            add(f"r_order{n}{suffix}", f"R {note}, A of full order", A_bytes, msg, sign(A_bytes, enc, a, 0, msg))

    if curve is ED448:
        stray = bytearray(A_bytes)
        stray[56] |= 1
        add("a_stray_bit", "A with bit 448 set, outside y and the sign bit", bytes(stray), msg,
            sign(bytes(stray), R_bytes, a, r, msg))
        stray = bytearray(R_bytes)
        stray[56] |= 1
        add("r_stray_bit", "R with bit 448 set, outside y and the sign bit", A_bytes, msg,
            signature(curve, bytes(stray), s))

    # Mixed-order A: A + T for T of order `cofactor`. The cofactorless
    # equation fails unless [k]T is the identity; pick a message where it is not.
    torsion = small_order_point(curve, curve.cofactor)
    mixed = curve.add(A, torsion)
    mixed_bytes = curve.encode(mixed)
    for n in range(256):
        m = b"mixed order key %d" % n
        k = challenge(curve, context, R_bytes, mixed_bytes, m)
        if curve.mul(k, torsion) != curve.identity:
            add("a_mixed_order", "A plus a point of order h; only the cofactored equation holds",
                mixed_bytes, m, signature(curve, R_bytes, (r + k * a) % L))
            break
    # Mixed-order R: R + T with S for R.
    mixed_r = curve.encode(curve.add(R, torsion))
    add("r_mixed_order", "R plus a point of order h; only the cofactored equation holds",
        A_bytes, msg, sign(A_bytes, mixed_r, a, r, msg))
    return out


def write(path, source, records):
    lines = [f"# source: {source}", ""]
    for record in records:
        lines += [f"{key} = {value}" for key, value in record] + [""]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines))
    print(f"{path}: {len(records)} records, {path.stat().st_size} bytes")


def main():
    outdir = pathlib.Path(sys.argv[1])
    source = "scripts/vectors/curves-edge2kat.py"
    write(outdir / "crafted" / "ed25519_edge.kat", source, cases(ED25519, b""))
    write(outdir / "crafted" / "ed448_edge.kat", source, cases(ED448, b""))
    with urllib.request.urlopen(SPECCHECK) as response:
        speccheck = json.load(response)
    records = [[("case", str(i)), ("public", c["pub_key"]), ("msg", c["message"]), ("sig", c["signature"])]
               for i, c in enumerate(speccheck)]
    write(outdir / "speccheck" / "cases.kat",
          f"https://github.com/novifinancial/ed25519-speccheck/blob/{COMMIT}/cases.json", records)


if __name__ == "__main__":
    main()
