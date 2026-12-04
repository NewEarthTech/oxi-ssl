#!/usr/bin/env bash
# Records rust/app-cases/ from the oracle: every case in
# rust/app-cases/cases.jsonl, run twice by `rust-anything app record`.
#
#   scripts/cli-cases.sh [ORACLE]    ORACLE defaults to `openssl` on PATH
#
# The recording runs in an empty folder, so the documented examples under
# docs/ are not recorded, and is copied over the recorded files here. The
# hand-written files (cases.jsonl, pending.jsonl, README.md, .gitignore) stay.
#
# Two normalizers apply to both sides at replay:
# - stack: OpenSSL's error-stack lines (`<thread>:error:<code>:...`) at the end
#   of a stream carry thread ids and OpenSSL's source paths. They are removed:
#   the end of every stream becomes one placeholder, whether stack lines were
#   there or not, so the readable lines before them still compare exactly.
# - rand: a line that is entirely hex or base64 of a length the rand cases ask
#   for becomes a placeholder. A rand case must ask for a length listed here;
#   a body of any other length stays literal and fails the replay.
set -euo pipefail
cd "$(dirname "$0")/.."
oracle="${1:-openssl}"
cases=rust/app-cases

version=$("$oracle" version)
case "$version" in
  "OpenSSL 4.1."*) ;;
  *) echo "cli-cases: $oracle is $version; the parity target is 4.1 (ADR 0005)" >&2; exit 1 ;;
esac

hex_lengths=(2 8 32 66 2048)
base64_lines=('[A-Za-z0-9+/]{64}' '[A-Za-z0-9+/]{22}==' '[A-Za-z0-9+/]{6}==' '[A-Za-z0-9+/]{3}=' '[A-Za-z0-9+/]{2}==')
bodies=()
for n in "${hex_lengths[@]}"; do bodies+=("[0-9a-f]{$n}"); done
bodies+=("${base64_lines[@]}")
rand_regex="(?m)^(?:$(IFS='|'; echo "${bodies[*]}"))\$"
stack_regex='(?m)(?:^[0-9A-F]+:error:[^\n]*\n)*(?:\[\.\.\])?\z'

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export OPENSSL_CONF=/dev/null
rust-anything app record "$work" --no-traps \
  --inputs "$PWD/$cases/cases.jsonl" \
  --normalize "rand=$rand_regex" \
  --normalize "stack=$stack_regex" \
  -- "$oracle"

find "$cases" -mindepth 1 -maxdepth 1 \
  ! -name cases.jsonl ! -name pending.jsonl ! -name README.md ! -name .gitignore \
  -exec rm -rf {} +
cp -R "$work/$cases/." "$cases/"
rm -f "$cases/replay-report.md"
echo "cli-cases: recorded $(grep -c . "$cases/cases.jsonl") cases from $version"
