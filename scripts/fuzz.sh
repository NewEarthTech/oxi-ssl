#!/usr/bin/env bash
# Builds oxi-ssl-fuzz with coverage instrumentation, overflow checks, and
# debug assertions, then fuzzes (docs/adr/0010-fuzzing-in-safe-rust.md).
#
#   scripts/fuzz.sh list                    the targets
#   scripts/fuzz.sh <target> <seconds> [..] one target for that many CPU
#                                           seconds, the fuzzer's and its
#                                           children's together; more
#                                           options go to `oxi-ssl-fuzz run`
#   scripts/fuzz.sh all <seconds> [K/N]     every target, one after another,
#                                           each for that many CPU seconds;
#                                           with K/N, the K-th of N shards of
#                                           the targets in list order
#   scripts/fuzz.sh coverage <target>       regions the target's seeds and
#                                           corpus cover, through llvm-cov
#   scripts/fuzz.sh cmin <target> [dir]     adds to the committed corpus the
#                                           fewest inputs from a run's corpus
#                                           (default target/fuzz/out/<target>
#                                           /corpus) that reach counters its
#                                           seeds do not
#
# Linux only: the memory cap uses prlimit and /proc. Exits non-zero when a
# target finds a crash; each crash is saved, minimized, under
# crates/oxi-ssl-fuzz/corpus/<target>/crashes/ with its replay command.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
build="$PWD/target/fuzz"
bin="$build/release/oxi-ssl-fuzz"

RUSTFLAGS="${RUSTFLAGS:-} -C instrument-coverage -C debug-assertions -C overflow-checks" \
  CARGO_TARGET_DIR="$build" cargo build --release --quiet -p oxi-ssl-fuzz
# The parent is instrumented too; its own profile goes here, not into the
# working directory.
export LLVM_PROFILE_FILE="$build/parent-%p.profraw"
trap 'rm -f "$build"/parent-*.profraw' EXIT

usage() { echo "usage: scripts/fuzz.sh list | <target> <seconds> [options] | all <seconds> [K/N] | coverage <target> | cmin <target> [dir]" >&2; exit 2; }

case "${1:-}" in
  "" ) usage ;;
  list ) "$bin" list ;;
  all )
    [ $# -eq 2 ] || [ $# -eq 3 ] || usage
    shard=${3:-1/1}
    case "$shard" in [0-9]*/[0-9]*) ;; *) usage ;; esac
    index=${shard%/*} count=${shard#*/}
    case "$index$count" in *[!0-9]*) usage ;; esac
    [ "$count" -ge 1 ] && [ "$index" -ge 1 ] && [ "$index" -le "$count" ] || usage
    failed=""
    n=0
    for target in $("$bin" list | cut -d' ' -f1); do
      n=$((n + 1))
      [ $(((n - 1) % count + 1)) -eq "$index" ] || continue
      echo "== $target"
      "$bin" run "$target" --cpu-seconds "$2" || failed="$failed $target"
    done
    [ -z "$failed" ] || { echo "crashes in:$failed"; exit 1; }
    ;;
  coverage )
    [ $# -eq 2 ] || usage
    sysroot=$(rustc --print sysroot)
    tools="$sysroot/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
    [ -x "$tools/llvm-cov" ] || { echo "needs llvm-tools: rustup component add llvm-tools" >&2; exit 2; }
    corpus="$build/out/$2/corpus"
    profiles=$(mktemp -d "$build/coverage-XXXXXX")
    trap 'rm -rf "$profiles" "$build"/parent-*.profraw' EXIT
    seeds=$("$bin" seeds "$2" --generated "$profiles/generated")
    { echo "$seeds"; find "$corpus" -type f 2>/dev/null || true; } | { grep . || true; } \
      | LLVM_PROFILE_FILE="$profiles/replay-%p.profraw" xargs -r -d '\n' -n 2000 "$bin" replay "$2" > /dev/null
    ls "$profiles"/replay-*.profraw > /dev/null 2>&1 || { echo "$2: no inputs replayed, so it covers nothing"; exit 0; }
    "$tools/llvm-profdata" merge -sparse "$profiles"/replay-*.profraw -o "$profiles/merged.profdata"
    "$tools/llvm-cov" report "$bin" -instr-profile="$profiles/merged.profdata" \
      -ignore-filename-regex='(/rustc/|/\.cargo/|crates/oxi-ssl-fuzz/)' \
      | awk 'NR <= 2 || $1 ~ /\.rs$/ || /^TOTAL/' | grep -v ' 0.00% ' || true
    ;;
  cmin )
    [ $# -ge 2 ] && [ $# -le 3 ] || usage
    found="${3:-$build/out/$2/corpus}"
    [ -d "$found" ] || { echo "no corpus at $found" >&2; exit 2; }
    "$bin" cmin "$2" "crates/oxi-ssl-fuzz/corpus/$2" "$found"
    ;;
  * )
    [ $# -ge 2 ] || usage
    target=$1 seconds=$2
    shift 2
    "$bin" run "$target" --cpu-seconds "$seconds" "$@"
    ;;
esac
