# Key files: PKCS#8 and SubjectPublicKeyInfo in OpenSSL 4.1.1 and 3.5.10

What `openssl genpkey` and `openssl pkey` read and write for private and public key files, for X25519, X448, Ed25519, Ed448, EC on P-256, P-384 and P-521, ML-KEM, ML-DSA and SLH-DSA, and where `oxi-ssl-pkcs` reads differently. The post-quantum encodings themselves, the six ML-KEM and ML-DSA forms and their options, are in `pqc-oracle.md` ("Encodings"); this note covers the containers, the classical keys, the load-time checks, and the differences between the two versions.

## Method

Clean room: behavior comes from the man pages (openssl-pkey(1), openssl-genpkey(1), EVP_PKEY-EC(7), EVP_PKEY-X25519(7), EVP_PKEY-ML-KEM(7), EVP_PKEY-ML-DSA(7), EVP_PKEY-SLH-DSA(7)) and from running the binaries, `OPENSSL_CONF=/dev/null`. No OpenSSL source was read.

- Fixtures: `scripts/key-fixtures.sh ORACLE OUTDIR` adds `keys/{X25519,X448,ED25519,ED448,P-256,P-384,P-521}/` to each `vectors/oracle/<version>/` folder that `scripts/oracle-fixtures.sh` made: a `genpkey` key written as PEM and another written as DER, each with its `pkey -pubout` public key, plus P-256 keys rewritten with `-ec_conv_form compressed` and `hybrid`, and a key made with `-pkeyopt ec_param_enc:explicit`. `genpkey` takes no seed for these algorithms, so each run writes new keys; the script removes the last run's files and manifest lines first.
- Tests in `crates/oxi-ssl-conformance/tests/`: `pkcs8_pqc.rs` (the post-quantum fixtures), `keys_classical.rs` (the classical fixtures), `keys_oracle.rs` (keys oxi-ssl writes, read live by each oracle, and the edge cases below), `keys_pem.rs` (PEM key files with other blocks before the key, read by `from_pem` and live by each oracle; `pem-leniency.md` has the PEM layer's rules), `keys_robustness.rs` (truncations and random changes), `keys_speed.rs` (timings).
- Marks: `[both]` was seen on both binaries, `[4.1.1]` on 4.1.1 only. `[live]` rows are edge cases of `keys_oracle.rs`, built there from constants and committed fixtures: oxi-ssl's result, down to the error, is checked on every run with or without an oracle, and the oracle's verdict on the same bytes against every oracle in `OXI_SSL_ORACLES`.

## The containers

Every private key either version writes as PKCS#8 is a PrivateKeyInfo version 0 (RFC 5208; OneAsymmetricKey v1 of RFC 5958) with no attributes and no public key, and every public key is a SubjectPublicKeyInfo, under the PEM labels `PRIVATE KEY` and `PUBLIC KEY` `[both]`. The AlgorithmIdentifier has its parameters absent, never NULL, for X25519, X448, Ed25519, Ed448 (RFC 8410 section 3) and the post-quantum sets; for EC it holds the named curve's OID (RFC 5480 section 2.1.1).

Reading, `[4.1.1]` unless marked:

| Input | OpenSSL | oxi-ssl |
|---|---|---|
| OneAsymmetricKey v2 (version 1) without the public key | read `[both, live]` | read |
| v2 with a public key: its own, another key's, 3 bytes long, or with one unused bit | read; the public key is ignored `[both, live]` | read; ignored |
| v2 with an empty `[1]`, without its unused-bits octet | refused `[both, live]` | refused |
| v1 (version 0) with a public key | refused `[both, live]` | refused (`UnsupportedVersion`) |
| version 2, or 256 | refused `[both, live]` | refused (`UnsupportedVersion`) |
| version 0 in two octets (`02 02 00 00`) | refused `[both, live]` | refused: an INTEGER takes its fewest octets (X.690 8.3.2) |
| the public key before the attributes, or a `[2]` after the public key | refused `[both, live]` | refused |
| the v2 public key as a constructed `[1]` (`a1`, c14) | read `[both, live]` | read: BER, which allows a constructed BIT STRING (BER key files, below) |
| NULL parameters for a curve or post-quantum key, PKCS#8 or SPKI | refused (post-quantum checked for ML-KEM-512, ML-DSA-44 and SLH-DSA-SHA2-128s; Ed25519 and the ML-KEM-512 SPKI `[both, live]`) | refused (`InvalidParameters`) |
| an empty SEQUENCE as Ed25519 parameters | refused `[both, live]` | refused (`InvalidParameters`) |
| an algorithm OID neither knows | refused `[both, live]` | refused (`UnknownAlgorithm`) |
| an SPKI without its BIT STRING, with an algorithm that is not a SEQUENCE or is empty, or an Ed25519 key of 0, 31 or 33 bytes | refused `[both, live]` | refused |
| two zero bytes after the PrivateKeyInfo or the SPKI, or a newline after the PrivateKeyInfo | read `[both, live]` | refused (`from_der` reads exactly one element; on purpose, below) |

oxi-ssl writes what both versions write: version 0, no attributes, no public key. A PrivateKeyInfo oxi-ssl reads writes back to the same bytes when it is v1, v2 with its public key, or v2 with attributes and its public key; a v2 key without its public key writes back as v1 (`containers_write_back_what_they_read`).

Attributes. `[0]` is `Attributes ::= SET OF Attribute`, each `SEQUENCE { type OBJECT IDENTIFIER, values SET OF }` (RFC 5958 section 2, under IMPLICIT TAGS, so `[0]` replaces the SET's tag and stays constructed). oxi-ssl checks that structure and keeps the attributes' bytes as read, without decoding the values.

| Input | OpenSSL | oxi-ssl |
|---|---|---|
| an empty `[0]` (`a0 00`), one friendlyName attribute, two attributes out of DER order, or an attribute with an empty set of values | read; not written back `[both, live]` | read; not written back |
| `[0]` holding a cut-off BOOLEAN (`a0 03 01 02 03`) or an empty SEQUENCE (`a0 02 30 00`) | refused `[both, live]` | refused (`Der(Truncated)`) |
| an attribute whose type is an INTEGER, with no values, with its values in a SEQUENCE, or with an element after its values | refused `[both, live]` | refused |
| a value that is not a whole element, or is cut short | refused `[both, live]` | refused |
| a NULL after an attribute | refused `[both, live]` | refused |
| attributes as a primitive `[0]` (`80 00`) | read `[both, live]` | refused (on purpose, below) |

## X25519, X448, Ed25519, Ed448

The privateKey OCTET STRING holds `CurvePrivateKey ::= OCTET STRING` of the key's length, 32 bytes for X25519 and Ed25519, 56 for X448 and 57 for Ed448; the SPKI BIT STRING holds the raw public key `[both]`. Both versions write the same structure as PEM and as DER `[both]`. Every fixture reads and writes back byte for byte (`keys_classical.rs`).

| Input | OpenSSL | oxi-ssl |
|---|---|---|
| the key without the inner OCTET STRING, or an inner one too short or too long | refused (Ed25519 without it `[both, live]`) | refused |
| bytes after the inner OCTET STRING | read `[both, live]` | refused |
| an Ed25519 or Ed448 SPKI that is not a point | read; nothing checks it on loading `[both, live]` | refused, by the module's point decoding |
| an X25519 SPKI whose BIT STRING has one unused bit | read, the bit ignored `[both, live]` | refused |
| an X25519 SPKI of 32 zero bytes | read `[both, live]` | read |

The Ed25519 module decodes a non-canonical y (y at or above p, such as 32 bytes of `ff`) without error, so oxi-ssl reads such an SPKI as OpenSSL does; the refusal above is for a y with no x on the curve.

## EC keys

What goes inside, `[both]` for PEM and `[4.1.1]` for DER:

- PKCS#8 AlgorithmIdentifier: `id-ecPublicKey` (1.2.840.10045.2.1) with the curve's OID as parameters (prime256v1, secp384r1, secp521r1).
- ECPrivateKey (RFC 5915, SEC 1 section C.4): version 1; privateKey, the scalar d big-endian at the length of the group order (32, 48, 66 bytes); no `[0]` parameters; `[1]` the public key as an uncompressed point.
- SPKI: the named curve as parameters, the uncompressed point (`04 x y`).

Point forms. `pkey -ec_conv_form compressed` or `hybrid` rewrites both the ECPrivateKey's `[1]` and the SPKI point (`02`/`03`, or `06`/`07`), and a key read in one form is written back in it (EVP_PKEY-EC(7), "point-format"). oxi-ssl keeps the form it read (`PointFormat`), and writes a key it made uncompressed. RFC 5480 section 2.2 allows only `04`, `02` and `03` as the first octet and says the hybrid form must not be used; oxi-ssl reads hybrid points all the same, because both versions write them on request and read them back. A key read without `[1]` is written back without it, by both (`[both, live]`, "EC, no public key").

| Input | OpenSSL | oxi-ssl |
|---|---|---|
| `[1]` a compressed or hybrid point of the key | read `[both, live]` | read; the form is kept |
| `[1]` a valid point of another key | read; that point is used as the public key `[both, live]` | refused (`KeyMismatch`) |
| `[1]` a point not on the curve, empty, a hybrid point of the wrong parity, or a primitive `[1]` | refused `[both, live]` | refused |
| `[1]` the point at infinity (`00`) | read `[both, live]` | refused (`InvalidPublicKey`) |
| `[1]` whose BIT STRING has one unused bit | read `[both, live]` | refused (`InvalidPublicKey`) |
| d = n, or d > n | read and written back as given, without `[1]`; `[both, live]` reads d = n and a 33-octet d starting `01` | refused |
| d = 0, or an empty d | read `[both, live]`; for d = 0 the public key becomes the point at infinity | refused |
| d = n − 1 | read `[both, live]` | read |
| d shorter than the order: 31 or 30 octets, or d = 5 in one octet | read, padded on the left `[both, live]` | read, padded on the left |
| d one or two octets longer, with leading zeros | read, normalized `[both, live]` | read, normalized |
| ECPrivateKey version 0 or 2 | read `[both, live]` | refused (`UnsupportedVersion`) |
| bytes after the ECPrivateKey inside privateKey | read `[both, live]` | refused |
| the ECPrivateKey not inside an OCTET STRING, or `[1]` before `[0]` | refused `[both, live]` | refused |
| `[0]` naming the same curve as the AlgorithmIdentifier | read; not written back `[both, live]` | read; not written back |
| `[0]` naming another curve, or holding NULL | refused `[both, live]` | refused (`InvalidParameters`) |
| `[0]` holding explicit parameters | refused `[both, live]` | refused (`ExplicitParameters`) |
| no parameters in the AlgorithmIdentifier, even with `[0]` naming the curve, or NULL | refused `[both, live]` | refused (`InvalidParameters`) |
| a P-256 key under P-384 parameters | refused `[both, live]` | refused |
| an SPKI point compressed or hybrid | read `[both, live]` | read |
| an SPKI point not on the curve, of the wrong hybrid parity, one octet short or long, empty, or with x of all ones (above p), compressed or not | refused `[both, live]` | refused (`InvalidPublicKey`) |
| an SPKI point at infinity (`00`) | read `[both, live]` | refused (`InvalidPublicKey`) |
| an SPKI with no parameters, or NULL | refused `[both, live]` | refused (`InvalidParameters`) |
| an SPKI on secp256k1 (its generator) | read `[both, live]` | refused (`UnsupportedCurve`): oxi-ssl implements P-256, P-384 and P-521 |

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
| ML-KEM `priv-only` with ŝ changed | refused by the import pairwise test, "public part of ML-KEM-512 private key fails to match private"; read with `ml-kem.import_pct_type=none` `[both, live]` | refused (`KeyMismatch`) by the import pairwise test |
| ML-KEM-512 `priv-only` whose ŝ is crafted so that the ciphertext for one message still decrypts (opus review, pct-craft.py) | refused by the import pairwise test `[both, live]`; also with `import_pct_type=fixed`, whose message is not the one the key was crafted for; read with `none` `[both]` | refused (`KeyMismatch`): the test's message is drawn from the caller's `Rng` on every load, as OpenSSL's default `import_pct_type=random` does (EVP_PKEY-ML-KEM(7)) |
| ML-DSA `priv-only` with tr, t0 or s1 inconsistent | refused; a changed K loads `[both]` (`ml_dsa_oracle.rs`) | the same, by the module's `from_expanded` |
| SLH-DSA key whose PK.root does not match its seeds | read; signs; only `pkey -check` says "Key is invalid" `[both, live]` | refused (`KeyMismatch`) |
| `seed-only` with bytes after it, as a constructed `[0]`, or `seed-priv` with a third element | refused `[4.1.1]` | refused: each form matches by exact layout and length |
| ML-KEM-512 `seed-only` of 65 bytes, or `oqskeypair` one byte long or short | refused `[both, live]` | refused (`InvalidPrivateKey`) |
| a `bare-seed` whose first two bytes read as a `[0]` header (`80 3e` for ML-KEM-512's 64 bytes, `80 1e` for ML-DSA-44's 32) | read as the bare seed `[both, live]` | read as the bare seed: no other form has that length |
| an ML-KEM-512 SPKI with a coefficient of t̂ at or above q | refused `[both, live]` | refused (`InvalidPublicKey`) |
| a form left out of `input_formats` | refused, "No supported data to decode" `[both]` | refused (`FormatDisabled`) |

Format lists. `output_formats` and `input_formats` take names in any letter case, separated by commas, spaces or tabs, in order. Unknown names and empty items are skipped: `bogus,priv-only` writes `priv-only`, `priv-only,` and ` priv-only` work, and a semicolon is not a separator, so `seed-only;priv-only` is one unknown name. A list left with no known name is refused, for output with "no ML-DSA-44 private key output formats are enabled" `[4.1.1]`. `MlKeyFormat::parse_list` reads lists the same way.

## BER key files

RFC 5958 section 2 settles the encoding of OneAsymmetricKey, which is PrivateKeyInfo when its version is 0: "generators SHOULD use DER [X.690] and receivers MUST support BER [X.690], which also includes DER [X.690]." Both oracles read BER key files, and oxi-ssl does too: `PrivateKey::from_der_with`, and so `from_pem_with` and the std-only `from_der` and `from_pem`, first rewrite the input as DER with `oxi_ssl_asn1::ber_to_der`, then read that DER as before. It names `[1]` as an IMPLICIT BIT STRING, so a constructed `[1]` is a BIT STRING in segments; `[0]` needs no hint, since a SET OF is constructed in BER as in DER, and its attributes stay in the order read. `PublicKey::from_der` and `from_pem` do the same for a SubjectPublicKeyInfo file: no RFC asks for it there, but both oracles read BER SPKI, and the value is the same. A key read from BER writes back as DER: the PrivateKeyInfo or SPKI of the same key, which is what both oracles write for each file below (`ber_files_write_back_as_der`). Signed data, a certificate's TBS bytes or a CRL, never goes through `ber_to_der`: its signature covers the encoding.

Every row is an Ed25519 key, `[both, live]`; the `c` numbers are the opus review's inputs.

| Input | OpenSSL | oxi-ssl |
|---|---|---|
| the PrivateKeyInfo length in two octets (`30 81 2e`, c18) or in five (`30 84 00 00 00 2e`) | read | read |
| the PrivateKeyInfo length indefinite (`30 80 … 00 00`, c19) | read | read |
| the AlgorithmIdentifier length indefinite | read | read |
| privateKey as a constructed OCTET STRING of one segment (c17), of two, or of nested indefinite segments | read | read |
| the `[0]` attributes with an indefinite length, or an attribute value as a constructed BMPString | read | read |
| the v2 public key as a constructed `[1]` (c14), or as an indefinite `[1]` of two segments | read | read |
| the v2 public key with its unused bit set (X.690 8.6.2.3 leaves it to the sender in BER; 11.2.1 makes it zero in DER) | read | read; written back without the public key, as both oracles write it |
| the SPKI length in two octets (c25) or indefinite | read | read |
| the SPKI AlgorithmIdentifier length in two octets | read | read |
| the SPKI BIT STRING as a constructed BIT STRING of one segment (c24) | read | read |
| the SPKI BIT STRING in two segments, indefinite or not, or after an empty first segment | refused | read: valid BER (X.690 8.6.4) for the same key as the one-segment form both oracles read |
| the SPKI BIT STRING with unused bits in a segment before the last | refused | refused (`Der(InvalidBitString)`): X.690 8.6.4 gives every segment but the last no unused bits |
| two zero bytes after the PrivateKeyInfo or the SPKI (c20, c23) | read | refused (`Der(TrailingData)`): below |
| attributes as a primitive `[0]` (c12) | read | refused (`Der(TrailingData)`): below |

`ber_to_der` rewrites lengths in their fewest octets and indefinite ones as definite, joins the segments of a constructed string, writes TRUE as `ff`, zeroes a BIT STRING's unused bits, and sorts the components of each SET as a SET OF. It refuses what is not BER (a primitive element of indefinite length, the reserved length octet `ff`, a segment of another type, a constructed form X.690 forbids for its type), nests no deeper than `Reader::MAX_DEPTH`, measures its output before writing it and refuses past a cap (1 MiB for key files) before allocating, and writes into one zeroizing buffer of exactly that size.

## What OpenSSL reads and oxi-ssl refuses on purpose

Both oracles read every input below, and oxi-ssl refuses it because the standard in the last column rules it out. Every row is `[both, live]`; the `c` numbers are the opus review's inputs, which `keys_oracle.rs` holds byte for byte. BER that oxi-ssl reads is in the section before. Left out: inputs oxi-ssl does not implement, such as secp256k1 and explicit curve parameters (EC keys, above).

| Input | OpenSSL | oxi-ssl | The rule |
|---|---|---|---|
| attributes as a primitive `[0]` (`80 00`, c12) | read | refused (`Der(TrailingData)`) | `[0] Attributes` is a SET OF under IMPLICIT TAGS (RFC 5958 section 2 and its module). An implicit tag keeps the form of the encoding it replaces, and a SET OF is constructed (X.690 8.12 and 8.14), so the attributes field is always `a0`. |
| two zero bytes after a PrivateKeyInfo (c20) or an SPKI (c23), or a newline after a PrivateKeyInfo | read | refused (`Der(TrailingData)`) | The file is the DER encoding of one PrivateKeyInfo (RFC 5208, RFC 5958) or SubjectPublicKeyInfo (RFC 5280). `00 00` is an end-of-contents marker, which only closes an indefinite length (X.690 8.1.5), and DER has no indefinite length (X.690 10.1). |
| an EC `[1]` whose BIT STRING has one unused bit (c41) | read | refused (`InvalidPublicKey`) | RFC 5915 section 3 gives `[1]` the format of RFC 5480 section 2.2, where the ECPoint's octets map onto the BIT STRING bit for bit, so it has no unused bits. |
| an EC SPKI point at infinity, `00` (c49), and the same point as an ECPrivateKey's `[1]` | read | refused (`InvalidPublicKey`) | SEC 1 section 3.2.2.1: a valid public key is not the point at infinity. RFC 5480 section 2.2 also allows only `04`, `02` and `03` as the first octet: "The public key MUST be rejected if any other value is included in the first octet." |
| an EC `[1]` holding another key's valid point | read; that point becomes the public key | refused (`KeyMismatch`) | RFC 5915 section 3: `[1]` is the public key of the private key it sits with. |
| d = 0, an empty d, d = n, or a 33-octet d starting `01` | read | refused (`InvalidPrivateKey`) | SEC 1 section 3.2.1: d lies in [1, n − 1]. |
| ECPrivateKey version 0 or 2 | read | refused (`UnsupportedVersion`) | RFC 5915 section 3: the version is ecPrivkeyVer1, 1. |
| bytes after the ECPrivateKey inside privateKey | read | refused (`Der(TrailingData)`) | privateKey holds one ECPrivateKey (RFC 5915 section 3), nothing after it. |
| bytes after the inner OCTET STRING of an Ed25519 key | read | refused (`Der(TrailingData)`) | RFC 8410 section 7: privateKey holds one `CurvePrivateKey ::= OCTET STRING`, nothing after it. |
| BER inside privateKey: an Ed25519 CurvePrivateKey whose length takes two octets, or that is a constructed OCTET STRING | read | refused (`Der(NonMinimalLength)`, `Der(InvalidTag)`) | RFC 5958 section 2's BER rule covers the encoding of OneAsymmetricKey, and privateKey is an OCTET STRING whose contents "the algorithm identifier dictates". The key is read from them as DER, so `ber_to_der` leaves the contents of every OCTET STRING as they are. |
| an X25519 SPKI whose BIT STRING has one unused bit | read | refused (`InvalidPublicKey`) | RFC 8410 section 4: these algorithms "always encode the public key as an exact multiple of 8 bits." |
| an Ed25519 SPKI whose y has no x on the curve | read | refused (`InvalidPublicKey`) | RFC 8032 section 5.1.3: decoding fails when x² has no square root. |
| an SLH-DSA key whose PK.root does not match its seeds | read; signs | refused (`KeyMismatch`) | FIPS 205 section 9.1: PK.root is the root of the top XMSS tree, computed from SK.seed and PK.seed. |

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
