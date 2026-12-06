#!/usr/bin/env bash
# The coverage gate of the constant-time scans. A scan that reports nothing
# on code it never reaches proves nothing, so this plants one branch on a
# secret in each secret entry point that scripts/ct-plants.tsv lists, in a
# scratch copy of the tree (target/ct-coverage/tree, the files git tracks or
# would track), runs every scan on the planted copy with its own
# scripts/ct-check.sh, and prints which scan caught each plant on riscv64
# and x86_64. It fails if a plant the table ties to a scan is not caught by
# that scan on both targets, if a plant marked clean is flagged, or if a scan
# does not run. Plants the table marks with "-" are expected misses, listed
# with the part of the library that owns them.
#
# It rebuilds every scanned crate for both targets, so it is not part of
# scripts/check.sh. With scan names as arguments (ct-coverage.sh rand
# kdfs), only the plants tied to those scans go in, and only those scans
# run. The log is target/ct-coverage/scan.log.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
work="$PWD/target/ct-coverage"
copy="$work/tree"
rm -rf "$copy"
mkdir -p "$copy"
git ls-files -z -co --exclude-standard | tar --null -T - -cf - | tar -C "$copy" -m -xf -
python3 scripts/ct-plants.py apply scripts/ct-plants.tsv "$copy" "$@" >"$work/lines.tsv"
echo "ct-coverage: $(wc -l <"$work/lines.tsv") plants in $copy; scanning"
(cd "$copy" && ./scripts/ct-check.sh "$@") >"$work/scan.log" 2>&1 || true
python3 scripts/ct-plants.py match scripts/ct-plants.tsv "$work/lines.tsv" "$work/scan.log" "$@"
