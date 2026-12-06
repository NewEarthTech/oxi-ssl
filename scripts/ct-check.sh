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
#   root SYMBOL[:PARAM,...]   where the scan starts, and its secret parameters,
#                             each named as in the IR or as #N, the N-th
#                             parameter counted from 0
#   strict-calls              a secret given to a function the module does
#                             not define is a finding, unless that function
#                             is a root of its own crate's scan or on
#                             ct-taint.py's allowlist
# `scope`, `public` and `root` repeat. Blank lines and lines starting with #
# are comments. A new area of secret code adds its own .scan file.
#
# Every scan lists the calls out of its module that are given a secret, with
# the scan that roots each callee, so a scan without strict-calls shows what
# turning it on would take.
#
# With scan names as arguments (ct-check.sh rand kdfs), only those scans run.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
out="$PWD/target/ct-check"
mkdir -p "$out"
installed=$(rustup target list --installed)
scans=(scripts/ct-scans/*.scan)
[ -e "${scans[0]}" ] || { echo "ct-check: no scans in scripts/ct-scans"; exit 1; }

# Each scan's package and ct-taint.py arguments, and every root of every scan
# as SCAN:CRATE:SYMBOL, which tells each scan the calls another scan covers.
declare -A packages arguments
rooted=()
for scan in "${scans[@]}"; do
  name=$(basename "$scan" .scan)
  package="" scope=() args=()
  while read -r key value; do
    case "$key" in
      "" | "#"*) ;;
      package) package=$value ;;
      scope) scope+=("$value") ;;
      public) args+=(--public "$value") ;;
      root) args+=("$value") rooted+=(--rooted "$name:${package//-/_}:${value%%:*}") ;;
      strict-calls) args+=(--strict-calls) ;;
      *) echo "ct-check: $scan: unknown directive '$key'"; exit 1 ;;
    esac
  done <"$scan"
  [ -n "$package" ] && [ "${#scope[@]}" -gt 0 ] ||
    { echo "ct-check: $scan needs a package and a scope"; exit 1; }
  extra=()
  for path in "${scope[@]:1}"; do extra+=(--scope "$path"); done
  args=("${extra[@]}" "${args[@]}")
  packages[$name]=$package
  arguments[$name]=$(printf '%q ' "${scope[0]}" "${args[@]}")
done

for name in "$@"; do
  [ -n "${packages[$name]:-}" ] || { echo "ct-check: no scan named $name"; exit 1; }
done

status=0
for target in riscv64gc-unknown-linux-gnu x86_64-unknown-linux-gnu; do
  grep -qx "$target" <<<"$installed" ||
    { echo "ct-check: install the $target target with rustup"; exit 1; }
  built=" "
  for scan in "${scans[@]}"; do
    name=$(basename "$scan" .scan)
    [ "$#" -eq 0 ] || [[ " $* " == *" $name "* ]] || continue
    package=${packages[$name]}
    eval "args=(${arguments[$name]})"
    ir="$out/$target-$package.ll"
    if [[ "$built" != *" $package "* ]]; then
      cargo rustc -q -p "$package" --release --lib --target "$target" --target-dir "$out" \
        -- --emit "llvm-ir=$ir" -C debuginfo=line-tables-only
      built+="$package "
    fi
    echo "$name, $target:"
    python3 scripts/ct-taint.py "$ir" "${args[@]}" "${rooted[@]}" || status=1
  done
done
exit "$status"
