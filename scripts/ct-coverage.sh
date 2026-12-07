#!/usr/bin/env bash
# The coverage gate of the constant-time scans. A scan that reports nothing
# on code it never reaches proves nothing, so this plants one branch on a
# secret in each secret entry point that scripts/ct-plants.tsv lists, and
# one instance of each check of scripts/ct-taint.py that
# scripts/ct-plants-checks.tsv lists, in a scratch copy of the tree
# (target/ct-coverage/tree, the files git tracks or would track), runs every
# scan on the planted copy with its own scripts/ct-check.sh, and prints which
# scan caught each plant on riscv64 and x86_64. It fails if a plant the
# tables tie to a scan is not caught by that scan on both targets, if a plant
# marked clean is flagged, if a scan does not run, or if a row's anchor does
# not resolve; every row whose anchor resolves is still planted and scanned.
# Plants the table marks with "-" are expected misses, listed with the part
# of the library that owns them.
#
# Without scan names, ct-check.sh first runs the scanner's self-test
# (scripts/ct-selftest.py), whose failure fails the gate as a scan error.
#
# With --mutants first, it then rescans the planted copy with each mutant of
# the scanner that `ct-selftest.py --list-mutants --gate` names, each with
# one check deleted, and fails if a mutant leaves no plant failing that
# passed with the scanner as it is; these rescans name every scan and the
# draw check, so that only the plants, not the self-test, can catch a
# mutant, and the draw plant passes as it did.
#
# It rebuilds every scanned crate for both targets, so it is not part of
# scripts/check.sh. With scan names as arguments (ct-coverage.sh rand
# kdfs), only the plants tied to those scans go in, and only those scans
# run. The log is target/ct-coverage/scan.log.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
mutants=""
if [ "${1:-}" = "--mutants" ]; then
  mutants=1
  shift
fi
status=0
work="$PWD/target/ct-coverage"
copy="$work/tree"
rm -rf "$copy"
mkdir -p "$copy"
git ls-files -z -co --exclude-standard | tar --null -T - -cf - | tar -C "$copy" -m -xf -
python3 scripts/ct-plants.py apply "$copy" "$@" >"$work/lines.tsv"
echo "ct-coverage: $(grep -vc $'\terror\t' "$work/lines.tsv") plants in $copy; scanning"
(cd "$copy" && ./scripts/ct-check.sh "$@") >"$work/scan.log" 2>&1 || true
python3 scripts/ct-plants.py match "$work/lines.tsv" "$work/scan.log" "$@" | tee "$work/match.txt" ||
  status=1
[ -n "$mutants" ] || exit "$status"

# What fails: each plant that is not as the tables want, and each scan error.
# Sorted bytewise, as comm compares them.
failures() { grep -E '^(\S+ .*(MISSED|FLAGGED|ANCHOR)|scan error:)' "$1" | LC_ALL=C sort -u || true; }
failures "$work/match.txt" >"$work/failures.txt"
cp "$copy/scripts/ct-taint.py" "$work/ct-taint.py"
named=("$@")
[ "$#" -gt 0 ] || mapfile -t named < <(basename -s .scan scripts/ct-scans/*.scan)
for name in $(python3 scripts/ct-selftest.py --list-mutants --gate); do
  python3 scripts/ct-selftest.py --mutant "$name" "$copy/scripts/ct-taint.py"
  (cd "$copy" && ./scripts/ct-check.sh "${named[@]}" draws) >"$work/scan-$name.log" 2>&1 || true
  python3 scripts/ct-plants.py match "$work/lines.tsv" "$work/scan-$name.log" "$@" \
    >"$work/match-$name.txt" || true
  caught=$(failures "$work/match-$name.txt" | LC_ALL=C comm -13 "$work/failures.txt" - |
    sed -E 's/^scan error: ([^,]+),.*/\1:scan-error/; s/^(\S+) .*/\1/' | sort -u | tr '\n' ' ')
  if [ -n "$caught" ]; then
    echo "mutant $name: killed by $caught"
  else
    echo "mutant $name: SURVIVED"
    status=1
  fi
done
cp "$work/ct-taint.py" "$copy/scripts/ct-taint.py"
exit "$status"
