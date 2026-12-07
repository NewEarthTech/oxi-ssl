# Recorded CLI cases

What `openssl` 4.1.1 does for each command line in `cases.jsonl`, recorded by `rust-anything app record`, so that `oxi-ssl` can be checked against it with `rust-anything app replay`. Each case is a trycmd file set: `<case>.toml` holds the arguments, environment, and exit code, and `<case>.stdin`, `.stdout`, `.stderr`, `.in/` (files the command reads), and `.out/` (files it writes) hold the rest.

## Replay

From the repository root:

```
cargo build --release -p oxi-ssl-cli
rust-anything app replay . --build "$PWD/target/release/oxi-ssl"
```

Every case must pass. The report lands in `rust/app-cases/replay-report.md`, which git ignores. `cargo test` replays the corpus too, without rust-anything: `crates/oxi-ssl-cli/tests/corpus.rs` runs every case against the binary the package builds and compares the exit code, stdout, stderr, and every file written, after the same normalizers, so CI replays it on every push. A case whose behavior is the platform's is listed in `platforms.jsonl`, one line each, `{"name": ..., "only": "unix" or "linux", "why": ...}`: the test replays it on those platforms only and prints a `SKIP` line with the reason elsewhere, and fails when a line names a case that is not recorded. The cases listed open a folder as a file, which Windows cannot do, and give `-rand` a list of two files, whose separator is `;` on Windows. A case that reads a device under `/dev/`, writes to one (`genpkey -out /dev/null`, which records that a key is made without recording the random key), or reads a descriptor other than 0 through `fd:`, belongs there too. `.gitattributes` keeps every file here byte for byte, so no checkout changes a line ending.

## Record

```
scripts/cli-cases.sh [path to openssl 4.1]
```

The script refuses an oracle outside the 4.1 line (ADR 0005), records into an empty folder so nothing else in the repository becomes a case, and replaces every recorded file here, keeping `cases.jsonl`, `pending.jsonl`, `platforms.jsonl`, this README, `.gitignore`, and `.gitattributes`. It runs the oracle with `OPENSSL_CONF=/dev/null`. To add a case, add a line to `cases.jsonl` and run the script: `{"name": ..., "args": [...], "stdin": ..., "env": {...}, "files": {"name": "contents"}}`, every field but `name` and `args` optional. `files` holds text only.

## Key fixtures

The `genpkey`, `pkey`, `pkeyparam`, `pkeyutl`, `dgst -sign`, and `list` key cases read `keys/`, which the script makes with the oracle before it records (`key_fixtures` in `scripts/cli-cases.sh`) and which is snapshotted into `files/keys/` and copied into every case's folder before the case runs. Every file in it comes from a fixed seed or fixed bytes, so recording again makes the same files:

- `<set>.pem`, `.der`, `.pub`, and `.pub.der` for every ML-KEM, ML-DSA, and SLH-DSA parameter set, generated from the seed `00 01 02 ...` of the set's length.
- `ML-KEM-<n>.ct` and `.ss`: a ciphertext and its shared secret, encapsulated with the randomness `40 41 42 ...`.
- `<set>.sig` and `<set>.ctx.sig` for every ML-DSA and SLH-DSA set: the deterministic signature of `msg.txt`, without and with the context string `oxi-ssl`.
- X25519, X448, ED25519, and ED448 keys built from fixed private bytes, the X keys with a `-peer`, and fixed EC keys on P-256 (with a peer), P-384, and P-521, each in the same four files; `ED25519.sig` and `ED448.sig`, their signatures of `msg.txt`; `P-256.sig`, an ECDSA signature of `P-256.digest`; `P-256.msg.sig`, `P-384.msg.sig`, and `P-521.msg.sig`, deterministic ECDSA signatures (RFC 6979) of `msg.txt` under SHA-256, SHA-384, and SHA-256; `P-256.<digest>.sig`, P-256's deterministic signature of `msg.txt` under each digest `dgst` signs with an EC key.
- `P-256.sec1.pem`, `P-256.sec1.der`, and `P-521.sec1.pem`: those EC keys as SEC 1 ECPrivateKeys, written by the oracle's `ec`.
- `RSA`, `RSA-PSS`, and `RSA-PSS-SHA256` (restricted to SHA-256, MGF1 with SHA-256, and salts of at least 32 bytes): 2048-bit keys the oracle made once, kept in the script as written, each in the same four files; `RSA.trad.pem` and `.der`, the RSA key as a PKCS#1 RSAPrivateKey; `RSA.pkcs1pub.pem` and `.der`, its PKCS#1 RSAPublicKey, written by the oracle's `rsa`; `msg.sha256` and `msg.sha1`, the SHA-256 and SHA-1 digests of `msg.txt`; `RSA.sig`, its PKCS#1 v1.5 signature, `RSA.<digest>.sig`, the RSA key's PKCS#1 v1.5 signature of `msg.txt` under each digest `dgst` signs with an RSA key, and `RSA.raw.sig`, the PKCS#1 v1.5 signature of `msg.txt` itself with no DigestInfo; and four PSS signatures of the digest, kept as made once: `RSA.pss.sig` (32-byte salt), `RSA.pss-max-sha1.sig` (the longest salt, MGF1 over SHA-1), `RSA-PSS.sig`, and `RSA-PSS-SHA256.sig`; `RSA.pss0.sig`, its PSS signature with no salt, which the oracle makes as it records since it carries no randomness.
- `RSA-PSS-MD-SHA256` (restricted to SHA-256 alone, so MGF1 over SHA-1 and salts of at least 20 bytes) and `RSA-PSS-MGF1-SHA384` (SHA-256, MGF1 over SHA-384, salts of any length): 1024-bit keys kept as made once, in the same four files; `RSA-PSS-MD-SHA256.sig`, its PSS signature of the digest, kept as made once, and `RSA-PSS-MGF1-SHA384.sig`, the other's, with no salt, made as it records; `RSA.x931.sig`, the RSA key's ANSI X9.31 signature of the digest, made as it records; `x931.txt` and `RSA.x931short.sig`, the RSA key's X9.31 signature of it under SHA-256, which starts with a zero byte, with that byte dropped.
- `ED25519.enc.pem` (AES-256-CBC), `RSA.enc.pem` (AES-128-CBC), and `P-256.enc.der` (AES-192-CBC, DER): those keys encrypted under the passphrase `secret`, kept as made once; `ED25519.iter600k.pem` and `ED25519.iter-over.pem`, ED25519 encrypted with 600,000 PBKDF2 iterations and, edited by hand, with 2^31, one more than OpenSSL reads; `pass.txt`, the lines `secret` and `next`.
- `ber-c14.der` to `ber-c25.der` and `ber-c19.pem`: an Ed25519 key in BER that is not DER, one way each (`docs/research/key-formats.md`, "BER key files"), and `ber.sig`, its signature of `msg.txt`.
- DH and DHX keys and parameters, kept as made once: `DH`, `DH-peer`, `DH-short` (whose secret with `DH-peer` starts with a zero byte), `DH-privlen` (made with `priv_len:300`), `DHX`, and `DHX-peer` in ffdhe2048; `DHX-5114` and `DHX-5114-peer` in `dh_1024_160`; `DHX-explicit.params.pem`, explicit X9.42 parameters with a seed and a counter, with `DHX-explicit` and `DHX-explicit-peer` on them; `DHX-seed.params.pem`, the same with `j` and a seed of their own, and `DHX-seed`, a key that carries both; `DH-explicit.params.pem`, explicit PKCS #3 parameters with a privateValueLength, and `DH-explicit`, made with `priv_len:200`. Each key has a `.pub`; `DH` and `DHX` also `.der` and `.pub.der`; `DH.params.pem` and `DHX.params.pem` are ffdhe2048's parameters of each kind.
- `msg.txt`, `mu.bin` (a 64-byte μ), and two files that hold no key, `truncated.pem` and `garbage.pem`.

## Enc fixtures

The `enc` cases read `enc/`, which `enc_fixtures` in `scripts/cli-cases.sh` makes with the oracle and which is snapshotted into `files/enc/` and copied into every case's folder like `keys/`. Every file comes from fixed bytes, a fixed key and IV, or a fixed salt, so recording again makes the same files:

- `text.txt` (three lines), `16.bin` and `17.bin` (bytes counting up from 0), `bytes.bin` (every byte value four times), `big.bin` (100,000 bytes of an AES-128-CTR keystream under the zero key and IV), and `empty.bin`.
- For each cipher `enc` runs: `<cipher>.legacy` and `<cipher>.pbkdf2`, `text.txt` encrypted under the passphrase `secret` and the salt `01 02 ... 08` by the legacy derivation and by PBKDF2, each after `Salted__` and the salt, as encrypting with a random salt writes them; `<cipher>.raw`, `text.txt` under the key `00 01 ...` and the IV `a0 a1 ...`; and `<cipher>.legacy.b64`, the first in base64.
- `aes-128-cbc.big` with `.big.b64` and `.big.b64A`, `big.bin` under the passphrase, in base64 lines and on one line; `aes-128-cbc.badpad`, a block whose padding is wrong; `aes-128-cbc.short`, 15 bytes; and `nomagic.bin`.

## Verify fixtures

The `verify` cases read `verify/`, which `verify_fixtures` in `scripts/cli-cases.sh` makes and which is snapshotted into `files/verify/` and copied into every case's folder like `keys/`. Every key comes from fixed bytes and every certificate from fixed fields and a deterministic signature, so recording again makes the same files:

- `root`, `int`, and `leaf`: an Ed25519 chain valid from 2026 to 2036, the leaf with the DNS name `leaf.example`, as the study of `openssl verify` built it (`docs/research/cli-verify.md`); `-old` variants valid in 2020 and `-new` ones from 2030, and variants with one defect each: `int-noca`, `int-noku`, `int-pl0` with `int2` and `leaf2` under it, `int-nc` with `leaf-nc`, `int-anypol`, `leaf-crit`, `leaf-client`, `leaf-pol`, `leaf-pol2`, `leaf-q` and `leaf-uq` (policy qualifiers), `leaf-named-policy` (a policy OpenSSL has a name for), `leaf-ids` (an email address and an IP address), `leaf-names` (a subject with multi-valued RDNs, UTF-8 and RFC 2253 specials), `leaf-weak` (an RSA-1024 key, kept as made once), `leaf-badsig`, and `self`.
- Bundles and forms: `chain.pem`, `pl0.pem`, `two.pem`, `keyleaf.pem`, `pubkey.pem` (a public key and no certificate), the DER forms `root.der`, `int.der` and `leaf.der`, `root-trust.pem` and `root-reject.pem` (trust settings for serverAuth), `capath/` (the root under its subject hash), `garbage.pem`, and `empty.pem`.
- `xp/`: chains of the x509-path fixtures copied from `vectors/oracle/4.1.1/x509-path/`, every post-quantum family among them; `crl/`: eighteen revocation fixtures copied from `vectors/oracle/4.1.1/x509-crl/revocation/`, `int.crl.der`, and `root-and-crl.pem` (a root and a CRL in one file); `limbo/`: four x509-limbo chains from `vectors/x509-limbo/`.

## X509 fixtures

The `x509` cases read `x509/`, which `x509_fixtures` in `scripts/cli-cases.sh` makes from `keys/` and which is snapshotted into `files/x509/` and copied into every case's folder like `keys/`. Every certificate is signed deterministically over fixed fields, so recording again makes the same files:

- `ca.pem`, a self-signed Ed25519 CA with a key identifier and an alternative name, its key `keys/ED25519.pem`; `ca.srl`, its serial file at 02; `ca.cnf`, its extension sections, `full` holding every common kind.
- `leaf.csr` and `leaf.csr.der`, an Ed448 request with an email address in its subject and two requested extensions; `mldsa.csr`, an ML-DSA-44 request signed deterministically; `bad.csr.der`, the first with its last signature octet changed.
- `mldsa.pem`, `slhdsa.pem`, `p256.pem` and `rsa.pem`, self-signed certificates of those families with the `full` section, for the text form; `inc/`, files and a folder for the `.include` cases.

The configuration and extension-line cases carry their own `e.cnf` in `files`, one config(5) construct or x509v3_config(5) line each (`docs/research/cli-x509.md`).

## CMS fixtures

The `cms`, `smime`, `pkcs7`, and `crl2pkcs7` cases read `cms/`, which `cms_fixtures` in `scripts/cli-cases.sh` copies out of the CMS fixtures of `vectors/oracle/4.1.1/cms/` (made by `scripts/cms-fixtures.sh`) and snapshots into `files/cms/` like `keys/`. Recording again makes the same files:

- `certs/` and `keys/`: an Ed25519 root (`ca`), its intermediate (`int`), an unrelated root (`other`), a signer of every family (RSA, RSA-PSS, P-256, P-384, P-521, Ed25519, Ed448, ML-DSA-44/65/87 and the twelve SLH-DSA sets), a recipient of every kind (RSA, P-256, P-384, P-521, X25519, X448, ML-KEM-512/768/1024, and second RSA, P-256 and ML-KEM keys for wrong-key runs), `tls` (serverAuth only), `crl.pem` (int's CRL), and the keys.
- `msg.txt`, the content every message signs, already canonical with a text/plain header, and `bad.txt`, a changed copy.
- `sign/`, `smime/`, `enc/`, `other/`, `pkcs7/`, `crafted/`: a few of the oracle's signed, encrypted, other and crafted messages of each kind.
- `signed.eml` and `opaque.eml`: `msg.txt` signed by Ed25519 with `-no_signing_time`, detached (its boundary made fixed) and opaque; `smime-signed.eml`, `smime/RSA/detached.der` and `msg.txt` as the multipart/signed message `smime` writes; `smime-opaque.eml`, `enc.eml`, `enc-gcm.eml`, `enc-kem.eml` and `smime-enc.eml`, fixture messages as S/MIME parts; `capath/`, the root under its subject hash; `ca-crl.pem`, the root and int's CRL in one file.

The cases sign only with keys that sign the same way twice (EdDSA, RSA PKCS #1 v1.5, and ECDSA with `-keyopt nonce-type:1`), without a signing time, and decrypt only what the oracle encrypted once; `crates/oxi-ssl-conformance/tests/cli_cms.rs` covers what changes each run (`docs/research/cli-cms.md`).

`scripts/cli-cases.sh --fixtures DIR` makes `keys/`, `enc/`, `verify/`, `x509/`, `sessions/`, and `cms/` in `DIR` and stops, for running both binaries over the same files by hand.

## Session fixtures

The `sess_id` cases, and the `s_client -sess_in` refusals, read `sessions/`, which `session_fixtures` in `scripts/cli-cases.sh` makes and which is snapshotted into `files/sessions/` and copied into every case's folder like `keys/`. A session holds a random session ID, secrets, a ticket, and a start time, so each file is kept in the script as the oracle wrote it once, and recording again makes the same files:

- `4.1.1-*.pem` and `3.5.10-*.pem`, from each oracle's `s_client -sess_out` against its own `s_server`: `tls13` (TLS 1.3 by ticket, an ECDSA certificate, ALPN `h2`, 0-RTT allowed), `tls12-ticket` and `tls12-id` (TLS 1.2 by ticket and by session ID), `psk12-ticket` and `psk12-id` (TLS 1.2 with a pre-shared key, a PSK identity hint, and no certificate), and `psk13` (TLS 1.3 with the key as an external PSK, which OpenSSL saves with the verify result 1).
- `4.1.1-tls13.der` and `4.1.1-tls12-id.der`: two of them in DER, written by the oracle's `sess_id` as it records.

## Normalizers

Five normalizers in `rust-anything.json` turn text into `[..]` on both sides, at record time and at replay. A replay then compares the normalized text exactly: `[..]` is a placeholder, not a wildcard.

- `stack` removes OpenSSL's error-stack lines (`<thread id>:error:<code>:...`), which carry thread ids and OpenSSL's source paths, and ends every stream with `[..]`. oxi-ssl prints no such lines; parity is the exit code, stdout, and the readable stderr lines.
- `stack-inner` covers the one place the oracle prints its error stack in the middle of a stream: `pkeyutl` prints it between the line that says why a key did not load and its own `pkeyutl: Error loading key`. The stack and that closing line become `[..]` at the end of the line before, on both sides, so oxi-ssl must still print both lines.
- `stack-connect` covers the other place the oracle prints its stack mid-stream: `s_client` prints the stack of a failed connect before its `connect:errno=N`. The stack and `connect:errno=` become `[..]` on both sides, so oxi-ssl must still print the line and its number.
- `boundary` replaces the random boundary of a multipart/signed message `cms` and `smime` write, `----` and 32 upper-case hex digits, wherever it stands, so the parts around it still compare exactly.
- `rand` replaces a stream made only of `rand` output lines with one `[..]`: lowercase hex of 2, 8, 32, 66, or 2048 digits, and base64 lines of 64 symbols or a padded short line of 4, 8, or 24 symbols. A line of another length does not match and fails the case, but the corpus checks neither which length belongs to which count nor how many lines there are. It matches whole streams so that the base64 lines of a PEM block, which follow its `-----BEGIN` line, stay literal. `crates/oxi-ssl-conformance/tests/cli_rand.rs` checks the exact shape of every count against the oracle.

## Left out

- `s_client` and `s_server` cases record only what ends before a socket opens: option errors and start-up refusals (`s-client-*`, `s-server-*`), a session file read before a failed connect among them. Sessions are not deterministic, so `crates/oxi-ssl-conformance/tests/cli_s_client_server.rs` runs them against both oracles in both pairings, and reads every session file its clients write with both binaries' `sess_id`. `sess_id`'s own cases (`sess-id-*`) read the fixed session files above.

- `version` prints oxi-ssl's own lines on purpose, so only `version -help` and its refusals are recorded; unit tests in `crates/oxi-ssl-cli/src/commands/version.rs` cover the rest.
- Raw `rand` output and any case whose binary output changes between runs cannot be recorded; `cli_rand.rs` compares their lengths.
- Random keys, hedged signatures, ECDSA signatures with a random nonce, encapsulations with fresh randomness, encrypted keys (a fresh salt and IV each time), and PSS signatures cannot be recorded; `crates/oxi-ssl-conformance/tests/cli_keys.rs` passes them between oxi-ssl and each oracle in both directions. The corpus records what around them is fixed: refusals, encrypted fixtures read back, `-noout` runs, and signatures verified.
- `enc` under a passphrase with a random salt cannot be recorded, and neither can `-p` after `-K` without `-nosalt`, where the oracle prints whatever its salt buffer holds; `crates/oxi-ssl-conformance/tests/cli_enc.rs` decrypts each side's ciphertext with the other for every cipher, derivation, and passphrase source, and checks the fixed-key and fixed-salt runs byte for byte. It also compares the `enc -kfile` runs whose file does not open, where the oracle prints its error stack between the reason and the usage hint, and 300 generated base64 inputs, malformed ones included. An `enc` case whose stdout is binary and whose stderr carries the error stack writes its output to a file, since the recording does not normalize either stream next to binary stdout, and no base64 case ends in a line the `rand` normalizer would take for random output.
- `pending.jsonl` holds 205 command lines the oracle answers with output oxi-ssl cannot or will not give, each with the reason: the full `help`, `-help`, `dgst -list`, and `list` tables, which name commands, options, and algorithms oxi-ssl does not implement (its own tables list only what it has, in the oracle's layout); `version` and `-version`, which print oxi-ssl's own lines by design; MD5, BLAKE2, and CMAC; the provider options; `enc -help`, `-list`, and `-ciphers`; the `enc` ciphers oxi-ssl does not implement ("tier 3": AES in CFB and OFB, SM4, key wrap, CBC-CTS, `NULL`), and the oracle losing a `-nopad -a` encryption's blocks before a bad final block; `enc -debug` and the opaque-key options; key-file ciphers other than AES-CBC, and the traditional PEM encryption, whose key MD5 derives; RSA keys of more than two primes or more than 16,384 bits, RSA encryption, `-verifyrecover`, and RSA encapsulation; `-check` on an RSA key whose private values do not agree; a key read from stdin with the prompt's answer after it; DHKEM; DH parameter generation, its settings, and `-paramfile`; DH's X9.42 key derivation; `pkeyparam -help` and EC parameters; `s_client` and `s_server` options the TLS library cannot serve yet (`-msg` and the other message dumps, SRP; `docs/research/cli-s-client-server.md`) and their `-help`; explicit EC parameters and curves other than the three NIST ones; `verify -help`, `-crl_download`, `-x509_strict`, `-allow_proxy_certs`, the Suite B modes, `-vfyopt`, and `-policy` by object name (`docs/research/cli-verify.md`); the few places oxi-ssl refuses what the oracle accepts; and the `x509` lines the X.509 library refuses to sign because RFC 5280 forbids them, those where the oracle prints its error stack before its own line, `-certopt ext_parse`, `-x509toreq -text`, `-vfyopt`, `-writerand` and the provider options (`docs/research/cli-x509.md`); the `cms`, `smime`, and `pkcs7` options oxi-ssl does not implement (receipts, `-resign`, `-digest`, `-verify_partial`, `-originator`, `-nochain`, `pkcs7 -print`, `-print` under another `-nameopt`), the ciphers and keyopts the CMS library does not encrypt or sign with, and the places oxi-ssl verifies, decrypts or streams otherwise on purpose (`docs/research/cli-cms.md`); and writes to `/dev/full`, where oxi-ssl exits 1 on purpose (`docs/research/cli-keys.md`, "Write failures") or, for `enc`, says `error writing output file` where the oracle says `bad encrypt` (`docs/research/cli-enc.md`). Move a line into `cases.jsonl` and rerun the script when the unit that implements it lands.
- A file name that holds a newline, or an argument that is not UTF-8, cannot be a case: Windows cannot check such a file out, and JSON holds no such string. `crates/oxi-ssl-conformance/tests/cli_dgst.rs` checks them against both oracles on Unix, and `crates/oxi-ssl-cli/tests/files.rs` checks file modes and write failures, which the corpus does not compare.
