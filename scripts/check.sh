#!/usr/bin/env bash
# The done bar for every change: formatting, lints, tests on stable and on the
# MSRV, the no_std build of each core crate, and the policy gates. Stops at the
# first failure and exits non-zero.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
msrv=$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)
core="oxi-ssl-bignum oxi-ssl-asn1 oxi-ssl-pem oxi-ssl-hash oxi-ssl-symm oxi-ssl-rand oxi-ssl-pkey oxi-ssl-x509 oxi-ssl-pkcs oxi-ssl-cms oxi-ssl-ocsp oxi-ssl-tls"

step() { echo "== $*"; }
step fmt;       cargo fmt --all --check
step kernels;   python3 -I scripts/bignum-kernels.py --check
step clippy;    cargo clippy --workspace --all-targets -- -D warnings
step warnings
warnings=$(cargo check --workspace --all-targets --message-format short 2>&1 | grep -c '^warning' || true)
[ "$warnings" -eq 0 ] || { cargo check --workspace --all-targets 2>&1 | grep -A5 '^warning'; exit 1; }
step test;      cargo test --workspace
step "test $msrv"; cargo "+$msrv" test --workspace
for crate in $core; do
  step "no_std $crate"
  RUSTFLAGS="-D warnings" cargo check -q -p "$crate" --no-default-features
  RUSTFLAGS="-D warnings" cargo check -q -p "$crate" --no-default-features --target thumbv7em-none-eabi
done
step policy;    ./scripts/policy-gates.sh
step reads;     ./scripts/capped-reads.py
step waits;     ./scripts/test-waits.py
step copies;    ./scripts/identical-copies.py
step ct;        ./scripts/ct-check.sh
step docs;      RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps -q
echo "check: OK"
