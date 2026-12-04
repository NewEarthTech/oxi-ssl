#!/usr/bin/env bash
# Regenerate every known-answer vector file. Each script in scripts/vectors/
# fetches one topic's vectors from its pinned upstream source.
set -euo pipefail
cd "$(dirname "$0")/.."
for script in scripts/vectors/*.sh; do
  echo "== $script"
  bash "$script"
done
