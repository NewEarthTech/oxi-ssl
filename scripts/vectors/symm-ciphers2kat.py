#!/usr/bin/env python3
"""Known-answer vectors for Triple DES, Camellia, and ARIA, as .kat files.

Usage: python3 -I scripts/vectors/symm-ciphers2kat.py VECTORS_DIR [--cache DIR]

Writes, under VECTORS_DIR:

- cavp/tdes-{ecb,cbc,cfb1,cfb8,cfb64,ofb}.kat: NIST CAVP's TDES vectors,
  the TMOVS known-answer tests of KAT_TDES.zip (variable plaintext, inverse
  permutation, variable key, permutation operation, substitution table; one
  key used three times) and the multi-block message tests of tdesmmt.zip
  (two and three keys), both directions. Each record holds `test` (the
  .rsp file's name), `direction`, key1, key2, key3, iv (none for ECB), and
  pt and ct. CFB1 payloads are bit strings, `pt_bits` and `ct_bits`.
- camellia/t_camellia.kat: the Camellia designers' known-answer tests,
  t_camellia.txt from NTT, every record: key, pt, ct.
- rfc-symm-ciphers/camellia.kat, aria.kat: RFC 3713 and RFC 5794
  Appendix A. camellia-ctr.kat and camellia-ccm.kat: RFC 5528 §4, the
  Camellia-CTR and Camellia-CCM test vectors. des3-wrap.kat: RFC 3217
  §3.4, the Triple-DES key wrap example (cek, kek, icv, iv, result).

Every download is checked against the SHA-256 pinned below; the script stops
on a mismatch. --cache DIR keeps the downloads.
"""

import argparse
import hashlib
import io
import pathlib
import re
import urllib.request
import zipfile

CAVP = "https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/des/"
SOURCES = {
    "KAT_TDES.zip": (CAVP + "KAT_TDES.zip",
                     "19d8841f84ae3415350b069a4768bd416c05a0533ee43e905ab099adb8ccb374"),
    "tdesmmt.zip": (CAVP + "tdesmmt.zip",
                    "04db93728ebf994330b0ba4555d397f8f03c29fd8547d9d586219fabe00e8c78"),
    "t_camellia.txt": ("https://info.isl.ntt.co.jp/crypt/eng/camellia/dl/cryptrec/t_camellia.txt",
                       "035c98319fa10e93f86f0fd2f1739c28b23d90d3cf15aa4e8b925b0513765b7e"),
    "rfc3713.txt": ("https://www.rfc-editor.org/rfc/rfc3713.txt",
                    "126cea1768aed9257fbdf52a4e1938eb15d79c8aacb83d14f60f1320d5b8770f"),
    "rfc5794.txt": ("https://www.rfc-editor.org/rfc/rfc5794.txt",
                    "e83bdeb56937cb26fc4e3cd6c230ddfa971bc27056c5f202d55820af350cd89d"),
    "rfc5528.txt": ("https://www.rfc-editor.org/rfc/rfc5528.txt",
                    "3477959e97dcadfdd78abfd106f3e9bd94dd4a40bdec279b77d84e89e83760b9"),
    "rfc3217.txt": ("https://www.rfc-editor.org/rfc/rfc3217.txt",
                    "e188cec693fcdef17b6653e1cf35a9d28d01d52b1207c1ede60480b0231be0ba"),
}

MODES = {
    "ecb": "TECB",
    "cbc": "TCBC",
    "cfb1": "TCFB1",
    "cfb8": "TCFB8",
    "cfb64": "TCFB64",
    "ofb": "TOFB",
}
KATS = ["vartext", "invperm", "varkey", "permop", "subtab"]


def fetch(name, cache):
    url, digest = SOURCES[name]
    local = pathlib.Path(cache) / name if cache else None
    if local and local.exists():
        data = local.read_bytes()
    else:
        request = urllib.request.Request(url, headers={"User-Agent": "symm-ciphers2kat"})
        with urllib.request.urlopen(request) as response:
            data = response.read()
        if local:
            local.parent.mkdir(parents=True, exist_ok=True)
            local.write_bytes(data)
    actual = hashlib.sha256(data).hexdigest()
    if actual != digest:
        raise SystemExit(f"{name}: SHA-256 {actual}, expected {digest}")
    return data, url, actual


def rsp_records(text):
    """(direction, fields) for every record of a CAVP .rsp file."""
    direction, record = None, []
    for raw in text.splitlines() + [""]:
        line = raw.strip()
        if line.startswith("#"):
            continue
        if line.startswith("["):
            if record:
                yield direction, record
            direction, record = line.strip("[]").lower(), []
        elif not line:
            if record:
                yield direction, record
            record = []
        else:
            key, value = (part.strip() for part in line.split("=", 1))
            record.append((key, value))


def tdes(out, cache):
    kat, kat_url, kat_sha = fetch("KAT_TDES.zip", cache)
    mmt, mmt_url, mmt_sha = fetch("tdesmmt.zip", cache)
    kat_zip, mmt_zip = zipfile.ZipFile(io.BytesIO(kat)), zipfile.ZipFile(io.BytesIO(mmt))
    for mode, prefix in MODES.items():
        bits = mode == "cfb1"
        lines = [
            f"# source: {kat_url} (sha256 {kat_sha})",
            f"# source: {mmt_url} (sha256 {mmt_sha})",
            f"# TDES {mode.upper()}: the TMOVS KATs and the MMT2/MMT3 tests",
            "",
        ]
        count = 0
        members = [(kat_zip, f"KAT_TDES/{prefix}{kind}.rsp") for kind in KATS]
        members += [(mmt_zip, f"{prefix}MMT{keys}.rsp") for keys in (2, 3)]
        for archive, member in members:
            test = member.rsplit("/", 1)[-1].removesuffix(".rsp")
            for direction, record in rsp_records(archive.read(member).decode("ascii")):
                fields = dict(record)
                if "KEYs" in fields:
                    keys = [fields["KEYs"]] * 3
                else:
                    keys = [fields["KEY1"], fields["KEY2"], fields["KEY3"]]
                lines.append(f"test = {test}")
                lines.append(f"direction = {direction}")
                for i, key in enumerate(keys, 1):
                    lines.append(f"key{i} = {key}")
                if "IV" in fields:
                    lines.append(f"iv = {fields['IV']}")
                suffix = "_bits" if bits else ""
                lines.append(f"pt{suffix} = {fields['PLAINTEXT']}")
                lines.append(f"ct{suffix} = {fields['CIPHERTEXT']}")
                lines.append("")
                count += 1
        path = out / "cavp" / f"tdes-{mode}.kat"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines))
        print(f"{path}: {count} records")


def camellia_designers(out, cache):
    data, url, digest = fetch("t_camellia.txt", cache)
    text = data.decode("ascii")
    lines = [f"# source: {url} (sha256 {digest})", "# the Camellia designers' known-answer tests", ""]
    key, count = None, 0
    pending = None
    for raw in text.splitlines():
        m = re.match(r"([KPC]) No\.(\d+)\s*:\s*((?:[0-9A-Fa-f]{2}\s*)+)$", raw.strip())
        if not m:
            continue
        kind, value = m.group(1), m.group(3).replace(" ", "").lower()
        if kind == "K":
            key = value
        elif kind == "P":
            pending = value
        else:
            lines += [f"key = {key}", f"pt = {pending}", f"ct = {value}", ""]
            count += 1
    path = out / "camellia" / "t_camellia.kat"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines))
    print(f"{path}: {count} records")


def hex_after(label, text):
    """The hex bytes after `label:`, with the continuation lines below it
    that hold only hex digits (after an optional colon)."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"\s*(?:-\s*)?" + re.escape(label) + r"\s*:(.*)$", line)
        if m:
            digits = m.group(1)
            for more in lines[i + 1 :]:
                if not re.fullmatch(r"\s+:?[\s0-9A-Fa-f]+", more):
                    break
                digits += more
            return re.sub(r"[^0-9A-Fa-f]", "", digits).lower()
    raise SystemExit(f"no {label}")


def appendix(rfc_name, out, cache, name, cipher):
    data, url, digest = fetch(rfc_name, cache)
    text = data.decode("ascii")
    section = text[text.rindex("Appendix A.  Example Data") :]
    lines = [f"# source: {url} (sha256 {digest})", f"# {cipher}: Appendix A", ""]
    count = 0
    for part in re.split(r"\n(?=[ \t]+(?:-[ \t]+)?Key[ \t]+:)", section)[1:]:
        key = hex_after("Key", part)
        pt = hex_after("Plaintext", part)
        ct = hex_after("Ciphertext", part)
        lines += [f"key = {key}", f"pt = {pt}", f"ct = {ct}", ""]
        count += 1
    path = out / "rfc-symm-ciphers" / f"{name}.kat"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines))
    print(f"{path}: {count} records")


def camellia_rfc5528(out, cache):
    data, url, digest = fetch("rfc5528.txt", cache)
    text = re.sub(r"\n\n+Kato, et al\.[^\n]*\n\f?\nRFC 5528[^\n]*\n", "\n", data.decode("ascii"))
    ctr = text[text.index("4.1.  Camellia-CTR") : text.index("4.2.  Camellia-CCM")]
    lines = [f"# source: {url} (sha256 {digest})", "# RFC 5528 §4.1, Camellia-CTR", ""]
    count = 0
    for part in re.split(r"\n\s+TV #\d+:", ctr)[1:]:
        lines.append(f"key = {hex_after('Camellia Key', part)}")
        lines.append(f"counter = {hex_after('Counter Block (1)', part)}")
        lines.append(f"pt = {hex_after('Plaintext', part)}")
        lines.append(f"ct = {hex_after('Ciphertext', part)}")
        lines.append("")
        count += 1
    path = out / "rfc-symm-ciphers" / "camellia-ctr.kat"
    path.write_text("\n".join(lines))
    print(f"{path}: {count} records")

    ccm = text[text.index("4.2.  Camellia-CCM") :]
    lines = [f"# source: {url} (sha256 {digest})", "# RFC 5528 §4.2, Camellia-CCM", ""]
    count = 0
    for part in re.split(r"=+ Packet Vector #\d+ =+", ccm)[1:]:
        key = re.sub(r"\s", "", re.search(r"CAM Key:\s*([0-9A-F ]+)\n", part).group(1)).lower()
        nonce = re.sub(r"\s", "", re.search(r"Nonce =\s*([0-9A-F ]+)\n", part).group(1)).lower()
        header = int(re.search(r"Input \((\d+) cleartext header octets\)", part).group(1))
        tag = len(re.sub(r"\s", "", re.search(r"MIC tag\s*:\s*([0-9A-F ]+)\n", part).group(1))) // 2
        blocks = re.findall(r"Total packet length =\s*\d+\.\s*\[[^\]]*\]\s*\n((?:\s+(?:[0-9A-F]{2}\s*)+\n)+)", part)
        packet, encrypted = (re.sub(r"\s", "", b).lower() for b in blocks[:2])
        lines.append(f"key = {key}")
        lines.append(f"nonce = {nonce}")
        lines.append(f"aad = {packet[: 2 * header]}")
        lines.append(f"pt = {packet[2 * header :]}")
        lines.append(f"ct = {encrypted[2 * header : len(encrypted) - 2 * tag]}")
        lines.append(f"tag = {encrypted[len(encrypted) - 2 * tag :]}")
        lines.append("")
        count += 1
    path = out / "rfc-symm-ciphers" / "camellia-ccm.kat"
    path.write_text("\n".join(lines))
    print(f"{path}: {count} records")


def des3_wrap_rfc3217(out, cache):
    data, url, digest = fetch("rfc3217.txt", cache)
    text = data.decode("ascii")
    section = text[text.index("3.4  Triple-DES Key Wrap Example") : text.index("4  RC2 Key Wrapping")]
    lines = [f"# source: {url} (sha256 {digest})", "# RFC 3217 §3.4, Triple-DES key wrap", ""]
    for label in ("CEK", "KEK", "ICV", "IV", "RESULT"):
        lines.append(f"{label.lower()} = {hex_after(label, section)}")
    lines.append("")
    path = out / "rfc-symm-ciphers" / "des3-wrap.kat"
    path.write_text("\n".join(lines))
    print(f"{path}: 1 record")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("vectors")
    parser.add_argument("--cache")
    args = parser.parse_args()
    out = pathlib.Path(args.vectors)
    tdes(out, args.cache)
    camellia_designers(out, args.cache)
    appendix("rfc3713.txt", out, args.cache, "camellia", "Camellia")
    appendix("rfc5794.txt", out, args.cache, "aria", "ARIA")
    camellia_rfc5528(out, args.cache)
    des3_wrap_rfc3217(out, args.cache)


if __name__ == "__main__":
    main()
