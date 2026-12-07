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
#   declassify FUNCTION       a public function whose caller takes the value
#                             it returns as public: where the code releases
#                             an outcome its specification lets show
#   root SYMBOL[:PARAM,...]   where the scan starts, and its secret parameters,
#                             each named as in the IR or as #N, the N-th
#                             parameter counted from 0; &PARAM, a pointer to
#                             memory that holds pointers to secrets and no
#                             secret of its own
#   strict-calls              a secret given to a function the module does
#                             not define is a finding, unless that function
#                             is a root of its own crate's scan that holds
#                             secret every parameter the call gives a
#                             secret, or on ct-taint.py's allowlist
# `scope`, `public`, `declassify` and `root` repeat. Blank lines and lines starting with #
# are comments. A new area of secret code adds its own .scan file.
#
# Every scan lists the calls out of its module that are given a secret, with
# the scan that roots each callee, so a scan without strict-calls shows what
# turning it on would take.
#
# With scan names as arguments (ct-check.sh rand kdfs), only those scans run;
# `draws` and `selftest`, below, may be named as well.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
out="$PWD/target/ct-check"
mkdir -p "$out"
installed=$(rustup target list --installed)
scans=(scripts/ct-scans/*.scan)
[ -e "${scans[0]}" ] || { echo "ct-check: no scans in scripts/ct-scans"; exit 1; }

# Each scan's package, ct-taint.py arguments and roots.
declare -A packages arguments roots
for scan in "${scans[@]}"; do
  name=$(basename "$scan" .scan)
  package="" scope=() args=() specs=()
  while read -r key value; do
    case "$key" in
      "" | "#"*) ;;
      package) package=$value ;;
      scope) scope+=("$value") ;;
      public) args+=(--public "$value") ;;
      declassify) args+=(--declassify "$value") ;;
      root) specs+=("$value") ;;
      strict-calls) args+=(--strict-calls) ;;
      *) echo "ct-check: $scan: unknown directive '$key'"; exit 1 ;;
    esac
  done <"$scan"
  [ -n "$package" ] && [ "${#scope[@]}" -gt 0 ] && [ "${#specs[@]}" -gt 0 ] ||
    { echo "ct-check: $scan needs a package, a scope and a root"; exit 1; }
  extra=()
  for path in "${scope[@]:1}"; do extra+=(--scope "$path"); done
  args=("${extra[@]}" "${args[@]}")
  packages[$name]=$package
  arguments[$name]=$(printf '%q ' "${scope[0]}" "${args[@]}")
  roots[$name]=$(printf '%q ' "${specs[@]}")
done

# `draws` names the draw check (scripts/ct-draws.py): every public function
# that takes a random generator, in a crate a scan reads, hands its draw to
# code a scan roots. It runs with the scans, or alone when named.
draws=no
[ "$#" -eq 0 ] && draws=yes
# `selftest` names the scanner's self-test (scripts/ct-selftest.py), whose
# probes each show one thing ct-taint.py must report or leave alone, on both
# targets. It runs before the scans, or alone when named.
selftest=no
[ "$#" -eq 0 ] && selftest=yes
for name in "$@"; do
  [ "$name" = draws ] && { draws=yes; continue; }
  [ "$name" = selftest ] && { selftest=yes; continue; }
  [ -n "${packages[$name]:-}" ] || { echo "ct-check: no scan named $name"; exit 1; }
done

# The packages whose roots matter to the scans that run: their own, and
# every workspace package they depend on, which they can call into.
needed=" ${packages[*]} "
if [ "$#" -gt 0 ]; then
  wanted=()
  for name in "$@"; do
    [ "$name" = draws ] || [ "$name" = selftest ] || wanted+=("${packages[$name]}")
  done
  needed=" $(cargo metadata -q --format-version 1 --no-deps | python3 -c '
import json, sys
meta = json.load(sys.stdin)
deps = {p["name"]: [d["name"] for d in p["dependencies"] if d.get("path")] for p in meta["packages"]}
todo, seen = list(sys.argv[1:]), set()
while todo:
    name = todo.pop()
    if name not in seen:
        seen.add(name)
        todo.extend(deps.get(name, []))
print(" ".join(sorted(seen)))
' "${wanted[@]}") "
fi

status=0
if [ "$selftest" = yes ]; then
  python3 scripts/ct-selftest.py || { echo "ct-check: the scanner's self-test failed"; status=1; }
fi
for target in riscv64gc-unknown-linux-gnu x86_64-unknown-linux-gnu; do
  grep -qx "$target" <<<"$installed" ||
    { echo "ct-check: install the $target target with rustup"; exit 1; }
  # Every root of every scan as SCAN:CRATE:SYMBOL:INDEXES, the indexes of the
  # parameters it holds secret on this target, which tells each scan the
  # calls another scan covers. Resolving them builds every package needed.
  built=" " rooted=()
  for scan in "${scans[@]}"; do
    name=$(basename "$scan" .scan)
    package=${packages[$name]}
    [[ "$needed" == *" $package "* ]] || continue
    ir="$out/$target-$package.ll"
    if [[ "$built" != *" $package "* ]]; then
      cargo rustc -q -p "$package" --release --lib --target "$target" --target-dir "$out" \
        -- --emit "llvm-ir=$ir" -C debuginfo=line-tables-only
      built+="$package "
    fi
    eval "specs=(${roots[$name]})"
    resolved=$(python3 scripts/ct-taint.py --resolve "$ir" "${specs[@]}" 2>&1) ||
      { echo "$name, $target:"; echo "$resolved"; status=1; continue; }
    while read -r spec; do
      rooted+=(--rooted "$name:${package//-/_}:$spec")
    done <<<"$resolved"
  done
  # The scans run CARGO_BUILD_JOBS at a time, each into its own file, and
  # print in order.
  results=$(mktemp -d)
  ran=()
  for scan in "${scans[@]}"; do
    name=$(basename "$scan" .scan)
    [ "$#" -eq 0 ] || [[ " $* " == *" $name "* ]] || continue
    package=${packages[$name]}
    eval "args=(${arguments[$name]})"
    eval "specs=(${roots[$name]})"
    while [ "$(jobs -rp | wc -l)" -ge "$CARGO_BUILD_JOBS" ]; do wait -n || true; done
    (
      code=0
      python3 scripts/ct-taint.py "$out/$target-$package.ll" "${args[@]}" "${specs[@]}" \
        "${rooted[@]}" >"$results/$name" 2>&1 || code=$?
      echo "$code" >"$results/$name.status"
    ) &
    ran+=("$name")
  done
  wait
  for name in "${ran[@]}"; do
    echo "$name, $target:"
    cat "$results/$name"
    [ "$(cat "$results/$name.status")" = 0 ] || status=1
  done
  rm -rf "$results"
  [ "$draws" = no ] || python3 scripts/ct-draws.py "$target" || status=1
done
exit "$status"
