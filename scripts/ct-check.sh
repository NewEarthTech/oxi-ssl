#!/usr/bin/env bash
# Scans the optimized LLVM IR of ML-KEM decapsulation, encapsulation and key
# generation, for riscv64 and x86_64, for branches, selects, memory indexes
# and divisions on secrets (scripts/ct-taint.py). riscv64gc has no
# conditional move, so it lowers a select to a branch. sample_ntt rejects
# samples by their value, but it reads only rho, which is public: it is half
# of the encapsulation key.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
out="$PWD/target/ct-check"
mkdir -p "$out"
installed=$(rustup target list --installed)
status=0
for target in riscv64gc-unknown-linux-gnu x86_64-unknown-linux-gnu; do
  grep -qx "$target" <<<"$installed" ||
    { echo "ct-check: install the $target target with rustup"; exit 1; }
  cargo rustc -q -p oxi-ssl-pkey --release --lib --target "$target" --target-dir "$out" \
    -- --emit "llvm-ir=$out/$target.ll" -C debuginfo=line-tables-only
  python3 scripts/ct-taint.py "$out/$target.ll" oxi-ssl-pkey/src/ml_kem/ \
    --public sample_ntt \
    DecapsulationKey11decapsulate \
    EncapsulationKey20encapsulate_internal:m \
    DecapsulationKey9from_seed:seed || status=1
done
exit "$status"
