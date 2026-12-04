# Key files: PKCS#8 and SubjectPublicKeyInfo in OpenSSL 4.1.1 and 3.5.10

What `openssl genpkey` and `openssl pkey` read and write for private and public key files, for X25519, X448, Ed25519, Ed448, EC on P-256, P-384 and P-521, ML-KEM, ML-DSA and SLH-DSA, and where `oxi-ssl-pkcs` reads differently. The post-quantum encodings themselves, the six ML-KEM and ML-DSA forms and their options, are in `pqc-oracle.md` ("Encodings"); this note covers the containers, the classical keys, the load-time checks, and the differences between the two versions.

## Method

Clean room: behavior comes from the man pages (openssl-pkey(1), openssl-genpkey(1), EVP_PKEY-EC(7), EVP_PKEY-X25519(7), EVP_PKEY-ML-KEM(7), EVP_PKEY-ML-DSA(7), EVP_PKEY-SLH-DSA(7)) and from running the binaries, `OPENSSL_CONF=/dev/null`. No OpenSSL source was read.

- Fixtures: `scripts/key-fixtures.sh ORACLE OUTDIR` adds `keys/{X25519,X448,ED25519,ED448,P-256,P-384,P-521}/` to each `vectors/oracle/<version>/` folder that `scripts/oracle-fixtures.sh` made: a `genpkey` key written as PEM and another written as DER, each with its `pkey -pubout` public key, plus P-256 keys rewritten with `-ec_conv_form compressed` and `hybrid`, and a key made with `-pkeyopt ec_param_enc:explicit`. `genpkey` takes no seed for these algorithms, so each run writes new keys; the script removes the last run's files and manifest lines first.
- Tests in `crates/oxi-ssl-conformance/tests/`: `pkcs8_pqc.rs` (the post-quantum fixtures), `keys_classical.rs` (the classical fixtures), `keys_oracle.rs` (keys oxi-ssl writes, read live by each oracle, and the edge cases below), `keys_robustness.rs` (truncations and random changes), `keys_speed.rs` (timings).
- Marks: `[both]` was seen on both binaries, `[4.1.1]` on 4.1.1 only. `[live]` rows are checked on every run of `keys_oracle.rs` against every oracle in `OXI_SSL_ORACLES`, which compares both the oracle's verdict and oxi-ssl's.

## The containers

Every private key either version writes as PKCS#8 is a PrivateKeyInfo version 0 (RFC 5208; OneAsymmetricKey v1 of RFC 5958) with no attributes and no public key, and every public key is a SubjectPublicKeyInfo, under the PEM labels `PRIVATE KEY` and `PUBLIC KEY` `[both]`. The AlgorithmIdentifier has its parameters absent, never NULL, for X25519, X448, Ed25519, Ed448 (RFC 8410 section 3) and the post-quantum sets; for EC it holds the named curve's OID (RFC 5480 section 2.1.1).

Reading, `[4.1.1]` unless marked:

| Input | OpenSSL | oxi-ssl |
|---|---|---|
| OneAsymmetricKey v2 (version 1) without the public key | read | read |
| v2 with a public key, including a wrong or short one | read; the public key is ignored | read; ignored |
| v1 (version 0) with a public key | refused | refused |
| version 2 | refused | refused |
| attributes, including an empty SET | read; not written back | read; not written back |
| the public key before the attributes | refused | refused |
| the v2 public key as a constructed `[1]` (`a1`) | read | refused (strict DER: `[1]` is IMPLICIT BIT STRING, primitive) |
| NULL parameters for a curve or post-quantum key, PKCS#8 or SPKI | refused (post-quantum checked for ML-KEM-512, ML-DSA-44 and SLH-DSA-SHA2-128s) | refused |
| bytes after the outer SEQUENCE of an SPKI read from a file | read | refused (`from_der` reads exactly one element) |
| an SPKI BIT STRING with unused bits | read, the bits ignored `[both, live]` | refused |

oxi-ssl writes what both versions write: version 0, no attributes, no public key.

## X25519, X448, Ed25519, Ed448

The privateKey OCTET STRING holds `CurvePrivateKey ::= OCTET STRING` of the key's length, 32 bytes for X25519 and Ed25519, 56 for X448 and 57 for Ed448; the SPKI BIT STRING holds the raw public key `[both]`. Both versions write the same structure as PEM and as DER `[both]`. Every fixture reads and writes back byte for byte (`keys_classical.rs`).

| Input | OpenSSL | oxi-ssl |
|---|---|---|
| the key without the inner OCTET STRING, or an inner one too short or too long | refused | refused |
| bytes after the inner OCTET STRING | read `[both, live]` | refused |
| an Ed25519 or Ed448 SPKI that is not a point | read; nothing checks it on loading `[both, live]` | refused, by the module's point decoding |

The Ed25519 module decodes a non-canonical y (y at or above p, such as 32 bytes of `ff`) without error, so oxi-ssl reads such an SPKI as OpenSSL does; the refusal above is for a y with no x on the curve.

## EC keys

What goes inside, `[both]` for PEM and `[4.1.1]` for DER:

- PKCS#8 AlgorithmIdentifier: `id-ecPublicKey` (1.2.840.10045.2.1) with the curve's OID as parameters (prime256v1, secp384r1, secp521r1).
- ECPrivateKey (RFC 5915, SEC 1 section C.4): version 1; privateKey, the scalar d big-endian at the length of the group order (32, 48, 66 bytes); no `[0]` parameters; `[1]` the public key as an uncompressed point.
- SPKI: the named curve as parameters, the uncompressed point (`04 x y`).

Point forms. `pkey -ec_conv_form compressed` or `hybrid` rewrites both the ECPrivateKey's `[1]` and the SPKI point (`02`/`03`, or `06`/`07`), and a key read in one form is written back in it (EVP_PKEY-EC(7), "point-format"). oxi-ssl keeps the form it read (`PointFormat`), and writes a key it made uncompressed. A key read without `[1]` is written back without it, by both (`[both, live]`, "EC, no public key").

| Input | OpenSSL | oxi-ssl |
|---|---|---|
| `[1]` a valid point of another key | read; that point is used as the public key `[both, live]` | refused (`KeyMismatch`) |
| `[1]` a point not on the curve | refused | refused |
| d = n, or d > n | read and written back as given, without `[1]`; `[both, live]` reads d = n | refused |
| d = 0 | read; the public key becomes the point at infinity | refused |
| d shorter than the order | read, padded on the left | read, padded on the left |
| d one byte longer, with a leading zero | read, normalized | read, normalized |
| ECPrivateKey version 0 or 2 | read `[both, live]` for 0 | refused |
| bytes after the ECPrivateKey inside privateKey | read | refused |
| `[0]` naming the same curve as the AlgorithmIdentifier | read; not written back | read; not written back |
| `[0]` naming another curve | refused | refused |
| no parameters, or NULL, in the AlgorithmIdentifier | refused | refused |

Explicit curve parameters. 4.1.1 still makes them: `genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:explicit` writes a PKCS#8 key whose AlgorithmIdentifier holds the full ECParameters SEQUENCE (field, curve, base point, order, cofactor), and `pkey -pubout` writes an SPKI with the same SEQUENCE `[both]`. Both versions read keys with explicit parameters equal to a named curve and keep the explicit encoding when they write the public key `[both]` (the `pub-explicit.der` fixtures). oxi-ssl reads named curves only and refuses explicit parameters with `Error::ExplicitParameters` (`keys_classical.rs`, `keys/P-256/priv-explicit.der` and `pub-explicit.der`).

## Post-quantum keys

The forms, the defaults, and the `output_formats`, `retain_seed`, `input_formats` and `prefer_seed` parameters are in `pqc-oracle.md`. oxi-ssl writes and reads them all, byte for byte against every fixture of both versions (`pkcs8_pqc.rs`), and each oracle reads every form oxi-ssl writes and rewrites it under its own `output_formats` to the same bytes (`keys_oracle.rs`). What the readers check on loading:

| Input | OpenSSL | oxi-ssl |
|---|---|---|
| `seed-priv` whose expanded key is not the seed's | refused `[both]` (`errors/input-seed-mismatch.der`) | refused (`KeyMismatch`), comparing in constant time |
| `seed-priv`, ML-KEM, d changed, `prefer_seed=no` | read from the expanded key; written `priv-only` `[both, live]` | the same |
| `seed-priv`, ML-KEM, z changed, `prefer_seed=no` | refused: "implicit rejection secret does not match seed" `[both, live]` | refused: the seed's second half must be dk's z |
| `seed-priv`, ML-DSA, seed changed, `prefer_seed=no` | read from the expanded key; the seed is not compared; written `priv-only` `[both, live]` | the same |
| `oqskeypair` with a wrong public half | read; the half is not checked `[both, live]` | read; not checked |
| ML-KEM `priv-only` with z changed | read `[both, live]` | read |
| ML-KEM `priv-only` with ŝ changed | refused by the import pairwise test, "public part of ML-KEM-512 private key fails to match private"; read with `ml-kem.import_pct_type=none` `[both, live]` | refused: a pairwise test with a fixed message on every expanded-key load |
| ML-DSA `priv-only` with tr, t0 or s1 inconsistent | refused; a changed K loads `[both]` (`ml_dsa_oracle.rs`) | the same, by the module's `from_expanded` |
| SLH-DSA key whose PK.root does not match its seeds | read; signs; only `pkey -check` says "Key is invalid" `[both, live]` | refused (`KeyMismatch`) |
| `seed-only` with bytes after it, as a constructed `[0]`, or `seed-priv` with a third element | refused `[4.1.1]` | refused: each form matches by exact layout and length |
| a form left out of `input_formats` | refused, "No supported data to decode" `[both]` | refused (`FormatDisabled`) |

Format lists. `output_formats` and `input_formats` take names in any letter case, separated by commas, spaces or tabs, in order. Unknown names and empty items are skipped: `bogus,priv-only` writes `priv-only`, `priv-only,` and ` priv-only` work, and a semicolon is not a separator, so `seed-only;priv-only` is one unknown name. A list left with no known name is refused, for output with "no ML-DSA-44 private key output formats are enabled" `[4.1.1]`. `MlKeyFormat::parse_list` reads lists the same way.

## Differences between 3.5.10 and 4.1.1

1. `genpkey -outform DER` and `pkey -outform DER` for EC: 3.5.10 writes a bare SEC1 ECPrivateKey (RFC 5915, the "traditional" form) with `[0]` naming the curve and `[1]` the public key, not PKCS#8; 4.1.1 writes PKCS#8. 4.1.1 reads the 3.5.10 file and writes it as PKCS#8 whose ECPrivateKey has no `[0]`. For every other algorithm both versions write PKCS#8 DER. The `keys/P-*/priv.der` and `keys/P-256/priv-explicit.der` fixtures of 3.5.10 are such SEC1 files; oxi-ssl's PKCS#8 reader refuses them (`Error::Der`), and `keys_classical.rs` checks that they are SEC1.
2. PEM output is the same in both for every key here: PKCS#8, and for EC no `[0]`. `pkey -traditional` writes the SEC1 form under `-----BEGIN EC PRIVATE KEY-----` in both.
3. `retain_seed=no` keeps the seed in the key in 4.1.1 and only leaves it out of the PKCS#8 output; 3.5.10 drops it when the key loads. The bytes written are the same (`pqc-oracle.md`). oxi-ssl follows 4.1.1: `EncodeOptions::retain_seed` decides only what is written.
4. `-encopt output_formats:` exists only in 4.1.1, where it overrides `retain_seed=no`; with oxi-ssl a caller sets `output_formats` and leaves `retain_seed` true.
5. Failure wording: "Could not find or decode private key" (4.1.1) against "Could not find private key" (3.5.10), with different error stacks (`pqc-oracle.md`, "Error behavior").

Every key byte both versions write is otherwise the same: the same seed gives the same post-quantum files, and the classical keys have the same structure.

## Not covered

- Reading SEC1 ECPrivateKey files (DER, and PEM labelled `EC PRIVATE KEY`), which both versions read. The CLI needs them to read 3.5.10's DER output.
- Encrypted PKCS#8 (PBES2) and RSA keys, part 2 of this work.
- Whether 3.5.10 agrees with 4.1.1 on the rows marked `[4.1.1]`.
