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

# 2. No build scripts anywhere.
found=$(find crates examples -name build.rs) || true
[ -z "$found" ] || { echo "build.rs is banned:"; echo "$found"; fail=1; }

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
