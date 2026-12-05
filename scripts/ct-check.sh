#!/usr/bin/env bash
# Scans the optimized LLVM IR of the code that scripts/ct-scans/*.scan names,
# for riscv64 and x86_64, for branches, selects, memory indexes and divisions
# on secrets (scripts/ct-taint.py). riscv64gc has no conditional move, so it
# lowers a select to a branch.
#
# Each .scan file is one scan, one directive per line:
#   package NAME              the cargo package whose library IR is scanned
#   scope PATH                report only code in files whose path holds PATH
#   public FUNCTION           a function that reads only public data
#   root SYMBOL[:PARAM,...]   where the scan starts, and its secret parameters
# `public` and `root` repeat. Blank lines and lines starting with # are
# comments. A new area of secret code adds its own .scan file.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
out="$PWD/target/ct-check"
mkdir -p "$out"
installed=$(rustup target list --installed)
scans=(scripts/ct-scans/*.scan)
[ -e "${scans[0]}" ] || { echo "ct-check: no scans in scripts/ct-scans"; exit 1; }
status=0
for target in riscv64gc-unknown-linux-gnu x86_64-unknown-linux-gnu; do
  grep -qx "$target" <<<"$installed" ||
    { echo "ct-check: install the $target target with rustup"; exit 1; }
  built=" "
  for scan in "${scans[@]}"; do
    package="" scope="" args=()
    while read -r key value; do
      case "$key" in
        "" | "#"*) ;;
        package) package=$value ;;
        scope) scope=$value ;;
        public) args+=(--public "$value") ;;
        root) args+=("$value") ;;
        *) echo "ct-check: $scan: unknown directive '$key'"; exit 1 ;;
      esac
    done <"$scan"
    [ -n "$package" ] && [ -n "$scope" ] ||
      { echo "ct-check: $scan needs a package and a scope"; exit 1; }
    ir="$out/$target-$package.ll"
    if [[ "$built" != *" $package "* ]]; then
      cargo rustc -q -p "$package" --release --lib --target "$target" --target-dir "$out" \
        -- --emit "llvm-ir=$ir" -C debuginfo=line-tables-only
      built+="$package "
    fi
    echo "$(basename "$scan" .scan), $target:"
    python3 scripts/ct-taint.py "$ir" "$scope" "${args[@]}" || status=1
  done
done
exit "$status"
