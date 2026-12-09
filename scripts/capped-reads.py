#!/usr/bin/env python3
"""Every read of a whole file or stream in the CLI goes through its capped
reader, so a file the user names, which may be /dev/zero, a FIFO, or a
file of many gigabytes, is never read into memory without bound.

Lists each std::fs::read, read_to_string, read_to_end, and read_secret call
in crates/oxi-ssl-cli/src outside the capped reader and outside test code,
and exits non-zero when there is one. A read that cannot go through the
capped reader is listed in EXCEPTIONS by file and function, with its
reason; an exception that no longer matches a read is reported too, so
the list cannot outlive the reads it names.
"""
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SRC = os.path.join(ROOT, "crates", "oxi-ssl-cli", "src")

READ = re.compile(r"\bfs::read\b|\bread_to_string\b|\bread_to_end\b|\bread_secret\s*\(")
FN = re.compile(r"^(\s*)(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?fn\s+(\w+)")

# The capped reader: the only functions that read a whole input, each to
# at most MAX_INPUT bytes (16 MiB).
CAPPED = {
    ("keys/file.rs", "read_input"),
    ("keys/file.rs", "read_capped"),
    ("keys/file.rs", "read_secret_capped"),
}

# Reads that do not go through the capped reader, and why.
EXCEPTIONS = {
    ("keys/pass.rs", "of"): "reads /proc/self/fdinfo/N, a kernel file of a few lines, not a file the user names",
    ("commands/rehash.rs", "credentials"): "reads /proc/self/status, a kernel file of a few KiB, not a file the user names",
    ("config.rs", "read_file"): "takes MAX_INPUT + 1 bytes itself: the parser needs the first 16 MiB and whether more follows",
    ("net/session.rs", "read"): "takes at most MOST (1 MiB) + 1 bytes, which no session reaches",
    ("commands/dgst/sign.rs", "read_mapped"): "a regular file only, which the oracle maps into memory whole; its length bounds the read",
    ("commands/s_client.rs", "connection"): "-early_data; s_client.rs belongs to its own unit",
    ("commands/s_server.rs", "prepare"): "-CAfile's names for a certificate request; s_server.rs belongs to its own unit",
    ("commands/pkcs12/store.rs", "load"): "the cipher fix round caps the PKCS #12 store",
    ("commands/pkcs12/import.rs", "read_input"): "the cipher fix round caps pkcs12's input",
    ("commands/pkcs12/export.rs", "input_certificates"): "the cipher fix round caps pkcs12's input",
    ("commands/pkeyutl.rs", "read_signature"): "capped by the pkeyutl fix round, not merged yet",
    ("commands/pkeyutl.rs", "read_input"): "capped by the pkeyutl fix round, not merged yet",
    ("commands/pkeyutl.rs", "read_oneshot"): "capped by the pkeyutl fix round, not merged yet",
    ("commands/pkeyutl.rs", "decap"): "capped by the pkeyutl fix round, not merged yet",
    ("commands/genpkey.rs", "read_paramfiles"): "capped by the pkeyutl fix round, not merged yet",
    ("commands/cms/load.rs", "stdin_certificate"): "capped by the pkeyutl fix round, not merged yet",
    ("commands/cms/load.rs", "read_input"): "capped by the pkeyutl fix round, not merged yet",
    ("commands/cms/load.rs", "content_file"): "capped by the pkeyutl fix round, not merged yet",
}


def test_code(lines):
    """The indexes of the lines of `lines` that are test code: an item under
    `#[cfg(test)]`, to the closing brace at its own indentation."""
    skipped = set()
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if stripped.startswith("#[cfg(test)]"):
            indent = len(lines[i]) - len(lines[i].lstrip())
            close = " " * indent + "}"
            j = i
            while j < len(lines):
                skipped.add(j)
                line = lines[j].rstrip("\n")
                if j > i and (line == close or (line.endswith(";") and "{" not in "".join(lines[i:j + 1]))):
                    break
                j += 1
            i = j + 1
            continue
        i += 1
    return skipped


def enclosing_fn(lines, at):
    """The name of the innermost function whose body holds line `at`."""
    indent = len(lines[at]) - len(lines[at].lstrip())
    for i in range(at, -1, -1):
        match = FN.match(lines[i])
        if match and len(match.group(1)) < indent:
            return match.group(2)
    return None


def scan():
    found = []
    for folder, _, files in os.walk(SRC):
        for name in sorted(files):
            path = os.path.join(folder, name)
            rel = os.path.relpath(path, SRC).replace(os.sep, "/")
            if not name.endswith(".rs") or name == "tests.rs" or "/tests/" in f"/{rel}":
                continue
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()
            tests = test_code(lines)
            for i, line in enumerate(lines):
                code = line.split("//", 1)[0]
                if i in tests or not READ.search(code) or re.search(r"\bfn\s+read_secret\b", code):
                    continue
                found.append((rel, i + 1, enclosing_fn(lines, i), line.strip()))
    return found


def main():
    unbounded = []
    used = set()
    for rel, number, function, text in scan():
        key = (rel, function)
        if key in CAPPED:
            continue
        if key in EXCEPTIONS:
            used.add(key)
            continue
        unbounded.append(f"crates/oxi-ssl-cli/src/{rel}:{number}: in {function}: {text}")
    stale = [f"{rel} {function}: {why}" for (rel, function), why in EXCEPTIONS.items()
             if (rel, function) not in used]
    if unbounded:
        print("reads outside the capped reader (keys::file::read_capped and its friends):")
        print("\n".join(unbounded))
    if stale:
        print("exceptions that match no read any more; remove them:")
        print("\n".join(stale))
    if unbounded or stale:
        sys.exit(1)
    if "-v" in sys.argv:
        for (rel, function), why in sorted(EXCEPTIONS.items()):
            print(f"excepted: {rel} {function}: {why}")


if __name__ == "__main__":
    main()
