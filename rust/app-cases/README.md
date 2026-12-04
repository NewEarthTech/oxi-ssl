# Recorded CLI cases

What `openssl` 4.1.1 does for each command line in `cases.jsonl`, recorded by `rust-anything app record`, so that `oxi-ssl` can be checked against it with `rust-anything app replay`. Each case is a trycmd file set: `<case>.toml` holds the arguments, environment, and exit code, and `<case>.stdin`, `.stdout`, `.stderr`, `.in/` (files the command reads), and `.out/` (files it writes) hold the rest.

## Replay

From the repository root:

```
cargo build --release -p oxi-ssl-cli
rust-anything app replay . --build "$PWD/target/release/oxi-ssl"
```

Every case must pass. The report lands in `rust/app-cases/replay-report.md`, which git ignores. A plain `cargo test` cannot replay without rust-anything installed, so there is no replay test; the differential tests in `crates/oxi-ssl-conformance/tests/cli_dgst.rs` and `cli_rand.rs` run under `cargo test`.

## Record

```
scripts/cli-cases.sh [path to openssl 4.1]
```

The script refuses an oracle outside the 4.1 line (ADR 0005), records into an empty folder so nothing else in the repository becomes a case, and replaces every recorded file here, keeping `cases.jsonl`, `pending.jsonl`, this README, and `.gitignore`. It runs the oracle with `OPENSSL_CONF=/dev/null`. To add a case, add a line to `cases.jsonl` and run the script: `{"name": ..., "args": [...], "stdin": ..., "env": {...}, "files": {"name": "contents"}}`, every field but `name` and `args` optional.

## Normalizers

Two normalizers in `rust-anything.json` turn text into `[..]` on both sides, at record time and at replay:

- `stack` removes OpenSSL's error-stack lines (`<thread id>:error:<code>:...`), which carry thread ids and OpenSSL's source paths, and ends every stream with `[..]`. oxi-ssl prints no such lines; parity is the exit code, stdout, and the readable stderr lines.
- `rand` replaces each line of `rand` output: lowercase hex of 2, 8, 32, 66, or 2048 digits, and base64 lines of 64 symbols or a padded short line of 4, 8, or 24 symbols. A line of another length does not match and fails the case, but within that set the corpus does not check which length belongs to which count. `crates/oxi-ssl-conformance/tests/cli_rand.rs` checks the exact shape of every count against the oracle.

## Left out

- `version` prints oxi-ssl's own name and version on purpose, so it has no recorded case; unit tests in `crates/oxi-ssl-cli/src/commands/version.rs` cover it.
- Raw `rand` output and any case whose binary output changes between runs cannot be recorded; `cli_rand.rs` compares their lengths.
- `pending.jsonl` holds 24 command lines the oracle answers with output oxi-ssl cannot give yet, each with the reason: the full `help`, `-help`, `dgst -list`, and `list` tables, which name commands, options, and algorithms oxi-ssl does not implement (its own tables list only what it has, in the oracle's layout); MD5 and CMAC; the provider options; and `dgst -sign`. Move a line into `cases.jsonl` and rerun the script when the unit that implements it lands.
