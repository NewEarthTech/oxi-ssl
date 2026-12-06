#!/usr/bin/env bash
# Mechanical enforcement of the project's headline guarantees (see docs/adr/).
# Run locally or in CI; fails loudly on the first violation.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0

# 1. Every crate root forbids unsafe code.
for f in crates/*/src/lib.rs crates/*/src/main.rs examples/src/lib.rs; do
  [ -e "$f" ] || continue
  grep -q '#!\[forbid(unsafe_code)\]' "$f" || { echo "MISSING #![forbid(unsafe_code)]: $f"; fail=1; }
done

# 1b. Every crate inherits the workspace lints, which forbid unsafe code in
#     every target: libraries, binaries, tests, benches, and examples.
grep -qE '^unsafe_code *= *"forbid"' Cargo.toml \
  || { echo "the workspace lints must forbid unsafe_code: Cargo.toml"; fail=1; }
for f in crates/*/Cargo.toml examples/Cargo.toml; do
  [ -e "$f" ] || continue
  awk '/^\[lints\]/{l=1;next} /^\[/{l=0} l&&/^workspace *= *true/{ok=1} END{exit !ok}' "$f" \
    || { echo "MISSING [lints] workspace = true: $f"; fail=1; }
done

# 1c. No Rust file anywhere in the tree uses unsafe: no unsafe block, fn,
#     impl, trait, extern block, or attribute.
found=$(git ls-files -co --exclude-standard -- '*.rs' | python3 -c '
import os, re, sys
pattern = re.compile(r"\bunsafe\s*(\{|\(|fn\b|impl\b|trait\b|extern\b)")
for path in sys.stdin.read().splitlines():
    if not os.path.exists(path):
        continue
    with open(path, encoding="utf-8", errors="replace") as f:
        for number, line in enumerate(f, 1):
            if pattern.search(line):
                print(f"{path}:{number}: {line.strip()}")')
[ -z "$found" ] || { echo "unsafe is banned in every file:"; echo "$found"; fail=1; }

# 2. No build scripts anywhere.
found=$(find crates examples -name build.rs) || true
[ -z "$found" ] || { echo "build.rs is banned:"; echo "$found"; fail=1; }

# 2b. Every tracked path checks out on Linux, macOS, and Windows: UTF-8, no
#     Windows device name (CON, PRN, AUX, NUL, COM0-9, LPT0-9, with or without
#     an extension), no character Windows refuses, no name ending in a dot or
#     a space, and no two paths that differ only in case.
found=$(git ls-files -z | python3 -c '
import re, sys
device = re.compile(r"^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?$", re.I)
refused = re.compile(r"[<>:\"|?*\\\x00-\x1f]")
seen = {}
for raw in sys.stdin.buffer.read().split(b"\0"):
    if not raw:
        continue
    try:
        path = raw.decode("utf-8")
    except UnicodeDecodeError:
        print(f"not UTF-8: {raw!r}")
        continue
    for part in path.split("/"):
        if device.match(part) or refused.search(part) or part.endswith((".", " ")):
            print(f"{path}: {part!r} cannot be checked out on Windows")
            break
    folded = path.casefold()
    if folded in seen:
        print(f"{path} and {seen[folded]} differ only in case")
    seen[folded] = path')
[ -z "$found" ] || { echo "paths that do not check out everywhere:"; echo "$found"; fail=1; }

# 3. Runtime dependency allowlist (ADR 0003). Additions require a new ADR
#    and an entry here. Pre-approved by ADR 0003/0004: getrandom, subtle, zeroize.
allowed="getrandom subtle zeroize"
deps=$(cargo metadata --format-version 1 --no-deps \
  | python3 -c '
import json, sys
meta = json.load(sys.stdin)
internal = {p["name"] for p in meta["packages"]}
ext = set()
for p in meta["packages"]:
    for d in p["dependencies"]:
        if d["kind"] is None and d["name"] not in internal:
            ext.add(d["name"])
print("\n".join(sorted(ext)))')
for dep in $deps; do
  echo "$allowed" | tr " " "\n" | grep -qx "$dep" \
    || { echo "runtime dependency not on allowlist (needs an ADR): $dep"; fail=1; }
done

[ "$fail" -eq 0 ] && echo "policy gates: OK"
exit "$fail"
