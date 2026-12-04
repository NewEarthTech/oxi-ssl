#!/usr/bin/env bash
# Scans the optimized LLVM IR of ML-KEM and ML-DSA, for riscv64 and x86_64,
# for branches, selects, memory indexes and divisions on secrets
# (scripts/ct-taint.py). riscv64gc has no conditional move, so it lowers a
# select to a branch.
#
# ML-KEM: decapsulation, encapsulation and key generation. sample_ntt
# rejects samples by their value, but it reads only rho, which is public: it
# is half of the encapsulation key.
#
# ML-DSA: key generation, key loading and signing. The functions named
# public branch only where FIPS 204 or the Dilithium specification lets the
# outcome show (crates/oxi-ssl-pkey/src/ml_dsa/mod.rs, "Side channels"):
# rej_ntt_poly samples A from the public rho; rej_bounded_poly accepts
# half-bytes of ExpandS output independently of the values it keeps;
# sample_in_ball works on the challenge hash; sign_mu branches on which
# norm check rejected a candidate and counts the attempts; from_expanded
# branches on whether the key it reads is valid; hint_bit_pack encodes the
# hint of an accepted, published signature. store_encoding drops an empty
# Vec, whose capacity the scan cannot tell from a secret because it loads
# it from the heap.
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
  python3 scripts/ct-taint.py "$out/$target.ll" oxi-ssl-pkey/src/ml_dsa/ \
    --public rej_ntt_poly --public rej_bounded_poly --public sample_in_ball \
    --public sign_mu --public from_expanded --public hint_bit_pack \
    --public store_encoding \
    6ml_dsaNtB5_10SigningKey9from_seed:seed \
    6ml_dsaNtB5_10SigningKey13from_expanded:bytes.0 \
    6ml_dsaNtB5_10SigningKey7sign_mu:rnd || status=1
done
exit "$status"
