#!/usr/bin/env python3
"""Convert the examples of the AES mode RFCs to the .kat format.

Usage: python3 -I scripts/vectors/aes-modes-rfc2kat.py OUTDIR [--cache DIR]

Reads each RFC's text from rfc-editor.org, checks it against the sha256
pinned below, and writes OUTDIR/rfc<N>.kat:

- RFC 3394 section 4: AES key wrap (kek, key_data, ciphertext);
- RFC 3962 appendix B: AES-128 CBC with ciphertext stealing, which is
  CBC-CS3 (key, iv, input, output);
- RFC 4493 section 4: AES-CMAC (key, message, mac);
- RFC 5297 appendix A: SIV (key, ad.N, plaintext, output = V || C);
- RFC 5649 section 6: AES key wrap with padding (kek, key, wrap);
- RFC 7253 appendix A: OCB (key, nonce, aad, plaintext, ciphertext with the
  tag, taglen in bits), and the iterated test's outputs (keylen, taglen,
  output);
- RFC 8452 appendix C: AES-GCM-SIV (key, nonce, aad, plaintext, result =
  C || tag).

Each RFC lays its values out differently, but all of them as a label and a
hex value that may continue on the following lines. The parser keeps a
value open while the lines after its label hold only hex (after an offset
such as `0010:` or a leading `:`), and ignores blank lines and page breaks.
"""

import argparse
import hashlib
import pathlib
import re
import urllib.request

RFCS = {
    3394: "faa400c69c22e5f4a911222dc19c17091931a4b8c0658adc7011163e63b253ff",
    3962: "1a6bf9edff650f92e8c5f85a450335c168545169bfdd51977393d15a6932f1f0",
    4493: "252850ac038a44e931fdce6cb02b444a18ed1da0c9e212bfdd1da0ed3366fc1c",
    5297: "498a200ee427a67b27d643b3837ac04b1122755d2337b3cbe68de9c52e86a8cd",
    5649: "5555b0a3a22543985d56c2136c8ad3c5c3bf30835638006d56096b84ffb63a91",
    7253: "c32892a848c40853a13f2ac087c7a847707a1d9d5d22678c84125954f7e72545",
    8452: "ca48ec466b401ce5d68d6d1628127a1800adcc16f2573646aaa3d7df284d3c17",
}

PAGE_BREAK = re.compile(r"\[Page \d+\]\s*$|^RFC \d{4} ")
CONTINUATION = re.compile(r"^\s*(?:[0-9a-fA-F]{4}:|:)?\s*([0-9a-fA-F ]+)\s*$")


def fetch(number, cache):
    name = f"rfc{number}.txt"
    local = pathlib.Path(cache) / name if cache else None
    if local is not None and local.exists():
        body = local.read_bytes()
    else:
        with urllib.request.urlopen(f"https://www.rfc-editor.org/rfc/{name}") as response:
            body = response.read()
        if local is not None:
            local.parent.mkdir(parents=True, exist_ok=True)
            local.write_bytes(body)
    digest = hashlib.sha256(body).hexdigest()
    if digest != RFCS[number]:
        raise SystemExit(f"{name}: sha256 {digest}, pinned {RFCS[number]}")
    return body.decode("ascii")


def section(text, start, end):
    """The lines from the line starting with `start` to the next line starting
    with `end`, without page breaks."""
    lines = text.replace("\f", "\n").split("\n")
    begin = next(i for i, line in enumerate(lines) if line.startswith(start))
    stop = next(i for i in range(begin + 1, len(lines)) if lines[i].startswith(end))
    return [line for line in lines[begin:stop] if not PAGE_BREAK.search(line)]


def fields(lines, labels):
    """(label, hex) pairs in order: each label matches a regex whose group 1
    is the value's first part on its own line."""
    out, current = [], None
    for line in lines:
        if not line.strip():
            continue
        for name, pattern in labels:
            match = re.match(pattern, line)
            if match:
                value = match.group(1).strip()
                value = "" if value == "<empty string>" else value
                current = [name, value.replace(" ", "")]
                out.append(current)
                break
        else:
            match = CONTINUATION.match(line)
            if current is not None and match:
                current[1] += match.group(1).replace(" ", "")
            else:
                current = None
    for name, value in out:
        if not re.fullmatch(r"[0-9a-fA-F]*", value) or len(value) % 2:
            raise SystemExit(f"{name}: not hex: {value!r}")
    return [(name, value.lower()) for name, value in out]


def records(pairs, first):
    """Split (label, value) pairs into records, each starting at `first`."""
    out = []
    for name, value in pairs:
        if name == first:
            out.append([])
        if out:
            out[-1].append((name, value))
    return out


def rfc3394(text):
    lines = section(text, "4.1 Wrap", "5. Security")
    pairs = fields(lines, [
        ("section", r"^4\.\d Wrap()"),
        ("kek", r"^\s+KEK:\s*([0-9A-F ]*)$"),
        ("key_data", r"^\s+Key Data:\s*([0-9A-F ]*)$"),
        ("ciphertext", r"^\s+Ciphertext:?\s*([0-9A-F ]*)$"),
    ])
    out = []
    for record in records(pairs, "section"):
        values = {}
        for name, value in record:
            values.setdefault(name, value)
        out.append([(k, values[k]) for k in ("kek", "key_data", "ciphertext")])
    return out


def rfc3962(text):
    lines = section(text, "   Some test vectors for CBC with ciphertext stealing", "Normative")
    pairs = fields(lines, [
        ("key", r"^\s+AES 128-bit key:()$"),
        ("iv", r"^\s+IV:()$"),
        ("input", r"^\s+Input:()$"),
        ("output", r"^\s+Output:()$"),
        ("next_iv", r"^\s+Next IV:()$"),
    ])
    key = next(value for name, value in pairs if name == "key")
    out = []
    for record in records(pairs, "iv"):
        values = dict(record)
        out.append([("key", key), ("iv", values["iv"]), ("input", values["input"]),
                    ("output", values["output"])])
    return out


def rfc4493(text):
    lines = section(text, "4.  Test Vectors", "5.  Acknowledgement")
    pairs = fields(lines, [
        ("key", r"^\s+K\s{2,}([0-9a-f ]+)$"),
        ("example", r"^\s+Example \d+: len = \d+()$"),
        ("message", r"^\s+M\s{2,}(<empty string>|[0-9a-f ]+)$"),
        ("mac", r"^\s+AES-CMAC\s{2,}([0-9a-f ]+)$"),
    ])
    key = next(value for name, value in pairs if name == "key")
    return [[("key", key)] + [(n, v) for n, v in record if n != "example"]
            for record in records(pairs, "example")]


def rfc5297(text):
    lines = section(text, "A.1.  Deterministic", "Author's Address")
    pairs = fields(lines, [
        ("example", r"^A\.\d\.  ()"),
        ("key", r"^\s+Key:()$"),
        ("ad", r"^\s+AD\d?:()$"),
        ("nonce", r"^\s+Nonce:()$"),
        ("plaintext", r"^\s+Plaintext:()$"),
        ("output", r"^\s+IV \|\| C:()$"),
    ])
    out = []
    for record in records(pairs, "example"):
        ads = [value for name, value in record if name in ("ad", "nonce")]
        values = dict(record)
        out.append([("key", values["key"])]
                   + [(f"ad.{i}", value) for i, value in enumerate(ads)]
                   + [("ad_count", str(len(ads))), ("plaintext", values["plaintext"]),
                      ("output", values["output"])])
    return out


def rfc5649(text):
    lines = section(text, "6.  Padded Key Wrap Examples", "7.  Security")
    pairs = fields(lines, [
        ("kek", r"^\s+KEK\s+:\s+([0-9a-f ]+)$"),
        ("key", r"^\s+Key\s+:\s+([0-9a-f ]+)$"),
        ("wrap", r"^\s+Wrap\s+:\s+([0-9a-f ]+)$"),
    ])
    return records(pairs, "kek")


def rfc7253(text):
    lines = section(text, "Appendix A.  Sample Results", "Authors' Addresses")
    pairs = fields(lines, [
        ("key", r"^\s+K\s?:\s*([0-9A-F]+)$"),
        ("nonce", r"^\s+N:\s*([0-9A-F]*)$"),
        ("aad", r"^\s+A:\s*([0-9A-F]*)$"),
        ("plaintext", r"^\s+P:\s*([0-9A-F]*)$"),
        ("ciphertext", r"^\s+C:\s*([0-9A-F]*)$"),
    ])
    out, key, taglen = [], None, 128
    for name, value in pairs:
        if name == "key":
            key = value
            # The second key's example is the one with a 96-bit tag.
            taglen = 128 if key.startswith("00") else 96
        elif name == "nonce":
            out.append([("key", key), ("taglen", str(taglen)), ("nonce", value)])
        elif name in ("aad", "plaintext", "ciphertext"):
            out[-1].append((name, value))
    for line in lines:
        match = re.match(r"^\s+AEAD_AES_(\d+)_OCB_TAGLEN(\d+) Output\s?:\s*([0-9A-F]+)$", line)
        if match:
            out.append([("keylen", match.group(1)), ("taglen", match.group(2)),
                        ("output", match.group(3).lower())])
    return out


def rfc8452(text):
    lines = section(text, "C.1.  AEAD_AES_128_GCM_SIV", "Acknowledgements")
    pairs = fields(lines, [
        ("plaintext", r"^\s+Plaintext \(\d+ bytes\) =\s*([0-9a-f]*)$"),
        ("aad", r"^\s+AAD \(\d+ bytes\) =\s*([0-9a-f]*)$"),
        ("key", r"^\s+Key =\s*([0-9a-f]+)$"),
        ("nonce", r"^\s+Nonce =\s*([0-9a-f]+)$"),
        ("result", r"^\s+Result \(\d+ bytes\) =\s*([0-9a-f]+)$"),
    ])
    return records(pairs, "plaintext")


CONVERTERS = {3394: rfc3394, 3962: rfc3962, 4493: rfc4493, 5297: rfc5297, 5649: rfc5649,
              7253: rfc7253, 8452: rfc8452}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("outdir")
    parser.add_argument("--cache")
    args = parser.parse_args()
    outdir = pathlib.Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    for number, convert in CONVERTERS.items():
        found = convert(fetch(number, args.cache))
        lines = [
            f"# source: https://www.rfc-editor.org/rfc/rfc{number}.txt",
            f"# sha256: {RFCS[number]}",
            f"# records: {len(found)}",
            "",
        ]
        for record in found:
            lines.extend(f"{name} = {value}" for name, value in record)
            lines.append("")
        path = outdir / f"rfc{number}.kat"
        path.write_text("\n".join(lines))
        print(f"{path}: {len(found)} records, {path.stat().st_size} bytes")


if __name__ == "__main__":
    main()
