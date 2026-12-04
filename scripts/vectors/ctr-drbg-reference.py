#!/usr/bin/env python3
"""Known answers for the CtrDrbg paths that no NIST vector set reaches.

Usage: python3 -I scripts/vectors/ctr-drbg-reference.py OPENSSL OUTPUT CAVP_KAT...

Every NIST ACVP and CAVP CTR_DRBG record asks for 16, 32, 64, or 512 bytes,
a whole number of AES blocks. This script is an independent CTR_DRBG with
AES-256 and the derivation function, written from NIST SP 800-90A Rev. 1
(section 10.2.1 and section 10.3.2), that takes AES-256 from `OPENSSL enc
-aes-256-ecb`. It first replays the COUNT = 0 record of every section of the
CAVP_KAT files (the CAVP DRBG sets as scripts/cavp2kat.py writes them) and
stops unless it reproduces each one. Then it writes OUTPUT.

Each case drives the DRBG the way CtrDrbg's API does. `new` draws 48 bytes
from the source: 32 bytes of entropy input, then the 16-byte nonce. `reseed`
draws 32. With prediction resistance on, each generate request draws 32,
reseeds with the request's additional input, and then generates without it
(section 9.3.1). No case asks for more than 65,536 bytes at once or makes
65,536 requests, so CtrDrbg's request split and reseed interval never apply.

A record lists what the source hands out, in order (source.0, source.1, ...),
then its steps: `generate` (additionalInput, returnedBits), `reseed`
(additionalInput), and `reseedWithEntropy` (entropyInput, additionalInput),
which reseeds with the given entropy input instead of drawing from the source.
"""

import pathlib
import subprocess
import sys

KEY_LEN = 32
BLOCK = 16
SEED_LEN = KEY_LEN + BLOCK


class Aes256:
    """AES-256 in ECB mode, from the openssl binary."""

    def __init__(self, openssl):
        self.openssl = openssl

    def encrypt(self, key, blocks):
        assert len(key) == KEY_LEN and len(blocks) % BLOCK == 0
        command = [self.openssl, "enc", "-aes-256-ecb", "-nopad", "-K", key.hex()]
        out = subprocess.run(command, input=blocks, capture_output=True, check=True).stdout
        assert len(out) == len(blocks)
        return out


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def block_cipher_df(aes, input_string, out_len):
    """Block_Cipher_df, section 10.3.2, with out_len in bytes."""
    s = len(input_string).to_bytes(4, "big") + out_len.to_bytes(4, "big")
    s += input_string + b"\x80"
    s += bytes(-len(s) % BLOCK)
    key = bytes(range(KEY_LEN))
    # Steps 9 and 10: BCC (section 10.3.3) over IV_i || S for i = 0, 1, 2,
    # the three chains advancing together one block at a time.
    chains = [bytes(BLOCK)] * 3
    ivs = [i.to_bytes(4, "big") + bytes(BLOCK - 4) for i in range(3)]
    for index in range(-1, len(s) // BLOCK):
        blocks = ivs if index < 0 else [s[index * BLOCK:(index + 1) * BLOCK]] * 3
        out = aes.encrypt(key, b"".join(xor(c, b) for c, b in zip(chains, blocks)))
        chains = [out[i * BLOCK:(i + 1) * BLOCK] for i in range(3)]
    temp = b"".join(chains)
    key, x = temp[:KEY_LEN], temp[KEY_LEN:SEED_LEN]
    out = b""
    while len(out) < out_len:
        x = aes.encrypt(key, x)
        out += x
    return out[:out_len]


class CtrDrbg:
    """CTR_DRBG with AES-256, the derivation function, and ctr_len = blocklen."""

    def __init__(self, aes, entropy_input, nonce, personalization):
        self.aes = aes
        self.key = bytes(KEY_LEN)
        self.v = 0
        self.update(block_cipher_df(aes, entropy_input + nonce + personalization, SEED_LEN))

    def counter_blocks(self, count):
        blocks = b""
        for _ in range(count):
            self.v = (self.v + 1) % (1 << 128)
            blocks += self.v.to_bytes(BLOCK, "big")
        return blocks

    def update(self, provided_data):
        """CTR_DRBG_Update, section 10.2.1.2."""
        temp = self.aes.encrypt(self.key, self.counter_blocks(SEED_LEN // BLOCK))
        temp = xor(temp, provided_data)
        self.key, self.v = temp[:KEY_LEN], int.from_bytes(temp[KEY_LEN:], "big")

    def reseed(self, entropy_input, additional):
        """CTR_DRBG_Reseed_algorithm, section 10.2.1.4.2."""
        self.update(block_cipher_df(self.aes, entropy_input + additional, SEED_LEN))

    def generate(self, length, additional):
        """CTR_DRBG_Generate_algorithm, section 10.2.1.5.2, for `length` bytes."""
        if additional:
            additional = block_cipher_df(self.aes, additional, SEED_LEN)
            self.update(additional)
        else:
            additional = bytes(SEED_LEN)
        temp = self.aes.encrypt(self.key, self.counter_blocks(-(-length // BLOCK)))
        self.update(additional)
        return temp[:length]


class Api:
    """CtrDrbg's public API over a scripted source."""

    def __init__(self, aes, source, personalization, prediction_resistance):
        self.source = list(source)
        self.drawn = 0
        seed = self.draw(48)
        self.drbg = CtrDrbg(aes, seed[:32], seed[32:], personalization)
        self.prediction_resistance = prediction_resistance

    def draw(self, length):
        chunk = self.source[self.drawn]
        assert len(chunk) == length, (len(chunk), length)
        self.drawn += 1
        return chunk

    def reseed(self, additional):
        self.drbg.reseed(self.draw(32), additional)

    def generate(self, length, additional):
        if self.prediction_resistance:
            self.drbg.reseed(self.draw(32), additional)
            return self.drbg.generate(length, b"")
        return self.drbg.generate(length, additional)


def read_kat(path):
    records, record = [], {}
    for raw in pathlib.Path(path).read_text().splitlines():
        line = raw.strip()
        if not line:
            if record:
                records.append(record)
            record = {}
        elif not line.startswith("#"):
            key, value = (part.strip() for part in line.split("=", 1))
            record[key] = value
    if record:
        records.append(record)
    return records


def check_cavp(aes, path):
    """Reproduce the COUNT = 0 record of every section in a CAVP .kat file."""
    checked = 0
    for record in read_kat(path):
        if record["COUNT"] != "0":
            continue

        def field(name):
            return bytes.fromhex(record[name])

        prediction_resistance = record["PredictionResistance"] == "True"
        if prediction_resistance:
            reseeds = [field("EntropyInputPR.0"), field("EntropyInputPR.1")]
        else:
            reseeds = [field("EntropyInputReseed")]
        api = Api(aes, [field("EntropyInput") + field("Nonce")] + reseeds,
                  field("PersonalizationString"), prediction_resistance)
        if not prediction_resistance:
            api.reseed(field("AdditionalInputReseed"))
        length = int(record["ReturnedBitsLen"]) // 8
        api.generate(length, field("AdditionalInput.0"))
        out = api.generate(length, field("AdditionalInput.1"))
        if out != field("ReturnedBits") or api.drawn != len(api.source):
            raise SystemExit(f"{path}: the reference does not reproduce {record}")
        checked += 1
    print(f"{path}: reproduced {checked} records")
    if checked == 0:
        raise SystemExit(f"{path}: no COUNT = 0 records")


def pattern(seed, length):
    """Distinct, fixed test bytes: (seed + 7 i) mod 256 for i < length."""
    return bytes((seed + 7 * i) % 256 for i in range(length))


# (name, personalization, prediction resistance, source, steps). A step is
# ("generate", additional, length), ("reseed", additional), or
# ("reseedWithEntropy", entropy_input, additional).
CASES = [
    (
        "no personalization, odd output lengths, reseed without additional input",
        b"",
        False,
        [pattern(1, 48), pattern(2, 32)],
        [
            ("generate", b"", 64),
            ("generate", b"", 100),
            ("generate", b"adin", 17),
            ("reseed", b""),
            ("generate", b"", 33),
            ("generate", b"", 1),
            # 4 + 4 + 7 + 1 bytes: S needs no padding in Block_Cipher_df.
            ("generate", pattern(3, 7), 15),
            ("generate", b"", 31),
        ],
    ),
    (
        "personalization, reseed with 40 and 39 bytes of entropy input",
        b"oxi-ssl personalization",
        False,
        [pattern(4, 48)],
        [
            ("generate", b"", 5),
            ("reseedWithEntropy", pattern(5, 40), b"xyz"),
            ("generate", pattern(6, 300), 70),
            ("reseedWithEntropy", pattern(7, 39), b""),
            ("generate", b"", 47),
        ],
    ),
    (
        "prediction resistance from the source, odd output lengths",
        b"",
        True,
        [pattern(8, 48)] + [pattern(9 + i, 32) for i in range(6)],
        [
            ("generate", b"", 1),
            ("generate", b"adin", 47),
            ("generate", b"", 65),
            ("reseed", b"explicit"),
            ("generate", b"", 16),
            ("generate", pattern(15, 300), 63),
        ],
    ),
]


def main():
    openssl, output, *cavp = sys.argv[1:]
    if not cavp:
        raise SystemExit(__doc__)
    aes = Aes256(openssl)
    for path in cavp:
        check_cavp(aes, path)

    lines = [
        "# source: scripts/vectors/ctr-drbg-reference.py, an independent SP 800-90A",
        "# CTR_DRBG (AES-256, derivation function) with AES from `openssl enc`",
        "",
    ]
    for name, personalization, prediction_resistance, source, steps in CASES:
        api = Api(aes, source, personalization, prediction_resistance)
        fields = [
            ("case", name),
            ("persoString", personalization.hex()),
            ("predResistance", "true" if prediction_resistance else "false"),
        ]
        fields += [(f"source.{i}", chunk.hex()) for i, chunk in enumerate(source)]
        for i, (op, *args) in enumerate(steps):
            fields.append((f"step.{i}.op", op))
            if op == "generate":
                additional, length = args
                fields.append((f"step.{i}.additionalInput", additional.hex()))
                fields.append((f"step.{i}.returnedBits", api.generate(length, additional).hex()))
            elif op == "reseed":
                (additional,) = args
                api.reseed(additional)
                fields.append((f"step.{i}.additionalInput", additional.hex()))
            else:
                entropy_input, additional = args
                api.drbg.reseed(entropy_input, additional)
                fields.append((f"step.{i}.entropyInput", entropy_input.hex()))
                fields.append((f"step.{i}.additionalInput", additional.hex()))
        assert api.drawn == len(source), name
        lines += [f"{key} = {value}" if value else f"{key} =" for key, value in fields]
        lines.append("")

    path = pathlib.Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines))
    print(f"{path}: {len(CASES)} records, {path.stat().st_size} bytes")


if __name__ == "__main__":
    main()
