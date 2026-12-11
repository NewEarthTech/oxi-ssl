# Key files: PKCS#8, encrypted PKCS#8, SubjectPublicKeyInfo, SEC1, and PKCS#1 in OpenSSL 4.1.1 and 3.5.10

What `openssl genpkey` and `openssl pkey` read and write for private and public key files, for X25519, X448, Ed25519, Ed448, EC on P-256, P-384 and P-521, ML-KEM, ML-DSA, SLH-DSA, RSA and RSA-PSS, encrypted with a passphrase or not, and in the traditional forms of EC and RSA keys (SEC1 and PKCS#1), and where `oxi-ssl-pkcs` reads differently. The post-quantum encodings themselves, the six ML-KEM and ML-DSA forms and their options, are in `pqc-oracle.md` ("Encodings"); this note covers the containers, the classical keys, the load-time checks, and the differences between the two versions.

## Method

Clean room: behavior comes from the man pages (openssl-pkey(1), openssl-genpkey(1), EVP_PKEY-EC(7), EVP_PKEY-X25519(7), EVP_PKEY-ML-KEM(7), EVP_PKEY-ML-DSA(7), EVP_PKEY-SLH-DSA(7), EVP_PKEY-RSA(7), openssl-pkcs8(1), openssl-rsa(1), openssl-ec(1), openssl-passphrase-options(1)) and from running the binaries, `OPENSSL_CONF=/dev/null`. No OpenSSL source was read.

- Fixtures: `scripts/key-fixtures.sh ORACLE OUTDIR classical` adds `keys/{X25519,X448,ED25519,ED448,P-256,P-384,P-521}/` to each `vectors/oracle/<version>/` folder that `scripts/oracle-fixtures.sh` made: a `genpkey` key written as PEM and another written as DER, each with its `pkey -pubout` public key, plus P-256 keys rewritten with `-ec_conv_form compressed` and `hybrid`, and a key made with `-pkeyopt ec_param_enc:explicit`. `genpkey` takes no seed for these algorithms, so each run writes new keys; the script removes the last run's files and manifest lines first. The `sec1` group adds `keys/SEC1-{P-256,P-384,P-521}/`: a PKCS#8 key and the same key as `pkey -traditional`, `ec -outform DER`, `ec -no_public`, and `ec -conv_form compressed` write it, and on P-256 with explicit parameters. The `rsa` group adds `keys/{RSA-2048,RSA-3072,RSA-4096}/`, each a `genpkey` key in PKCS#8 PEM with its PKCS#1 forms and public keys, another written as DER, and on 2048 bits a three-prime key, and `keys/RSA-PSS/` with 2048-bit RSA-PSS keys without parameters, with the defaults written out, with the hash alone, and with all three. The `encrypted` group adds `encrypted-keys/`: ten keys (the classical seven, ML-KEM-768, ML-DSA-65 and SLH-DSA-SHA2-128s) encrypted by `pkcs8 -topk8` under each AES-CBC cipher, the ED25519 key under every AES-CBC cipher and PRF, at 1 and 10,000 iterations and as DER, and under Triple DES and each Camellia and ARIA cipher, `genpkey -aes-256-cbc` output, each folder with its plaintext `plain.der`, and in `refused/` the ED25519 key under schemes oxi-ssl lacks. Run with no group, the script makes all four.
- Tests in `crates/oxi-ssl-conformance/tests/`: `pkcs8_pqc.rs` (the post-quantum fixtures), `keys_classical.rs` (the classical fixtures), `keys_oracle.rs` (keys oxi-ssl writes, encrypted or not and in SEC1 and PKCS#1, read live by each oracle, the keys each oracle encrypts read by oxi-ssl, the SEC1 fixtures, and the edge cases below), `keys_pem.rs` (PEM key files with other blocks before the key, read by `from_pem` and live by each oracle; `pem-leniency.md` has the PEM layer's rules), `keys_encrypted.rs` (the encrypted fixtures), `keys_rsa.rs` (the RSA and RSA-PSS fixtures), `keys_robustness.rs` (truncations and random changes, and wrong passphrases), `keys_speed.rs`, `keys_encrypted.rs` and `keys_rsa.rs` (timings, ignored by default).
- Marks: `[both]` was seen on both binaries, `[4.1.1]` on 4.1.1 only, `[3.5.10: read]` where 3.5.10 reads what 4.1.1 refuses. `[live]` rows are edge cases of `keys_oracle.rs`, built there from constants and committed fixtures: oxi-ssl's result, down to the error, is checked on every run with or without an oracle, and the oracle's verdict on the same bytes against every oracle in `OXI_SSL_ORACLES`.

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

## Encrypted PKCS#8

An encrypted key is an EncryptedPrivateKeyInfo (RFC 5958, section 3) under the PEM label `ENCRYPTED PRIVATE KEY` (RFC 7468, section 11): the encryption scheme's AlgorithmIdentifier and an OCTET STRING of ciphertext, whose plaintext is the PrivateKeyInfo the key would have unencrypted. `pkcs8 -topk8` and `genpkey -<cipher>` write PBES2 (RFC 8018, section 6.2) with PBKDF2 (section 5.2) `[both]`: by default HMAC-SHA-256, 2,048 iterations, a 16-byte salt, and AES-256-CBC with a 16-byte IV (`pqc-oracle.md`, "Encrypted PKCS#8"). The PBKDF2-params carry no keyLength. HMAC-SHA-1 is the PRF's DEFAULT, so it is left out; every other PRF is written with NULL parameters `[both]`. `-v2prf` takes `hmacWithSHA1`, `hmacWithSHA224`, `hmacWithSHA256`, `hmacWithSHA384`, `hmacWithSHA512`, `hmacWithSHA512-224`, `hmacWithSHA512-256`, the four SHA-3 PRFs under `hmac-sha3-256`, `id-hmacWithSHA3-256` or their OIDs (not `hmacWithSHA3-256`), `hmacWithMD5` and `hmacWithSM3` `[both]`.

oxi-ssl reads and writes PBES2 with PBKDF2 under every PRF the oracle offers that `oxi-ssl-hash` has (SHA-1, the six SHA-2 hashes, the four SHA-3 hashes) and AES-128, AES-192, and AES-256, three-key Triple DES, Camellia-128, -192, and -256, and ARIA-128, -192, and -256, all in CBC mode (`Pbes2Cipher`, `Pbkdf2Prf`, `EncryptOptions`, whose default is 4.1.1's); Triple DES takes an 8-byte IV, the others a 16-byte one. The parameters parse whole into a `Pbes2Parameters` before any key is derived. The derived key lives in a wiped buffer of its length and is copied only into the cipher's key schedule; the plaintext is decrypted in place, in a wiped copy of the ciphertext, by oxi-ssl-symm's CBC core, which every CBC in oxi-ssl runs over. Encryption pads the plaintext in the buffer it returns and encrypts it there, so no plaintext block is left behind. The PKCS#7 padding is checked in constant time over the last block by oxi-ssl-symm's `pkcs7_unpadded_len`, which gives the length without the padding and the verdict with no branch. What can fail, the iteration limit, an IV that is not one block, a ciphertext that is not whole blocks, is checked before anything is derived, and the decryption itself cannot fail, so the constant-time scan follows it (`scripts/ct-scans/pkcs8.scan` finds none on x86_64 or riscv64). The plaintext, without its padding when the padding checks and whole when it does not, is then always rewritten as DER and parsed, and only after that does the verdict count, so the time a read takes does not tell bad padding from good: at one iteration, an RSA-4096 key whose padding fails read 120 to 230 ns faster than one whose padding checks before, and 50 ns slower to 1 ns faster after (medians of 50,000 interleaved reads each, one pinned core). A wrong passphrase, padding that does not check, and decrypted bytes that are not a PrivateKeyInfo give one error, `DecryptionFailed`, as OpenSSL gives one ("Could not find or decode private key"). Every fixture of both versions (71 each) decrypts to the oracle's `plain.der` byte for byte, reads as that key, and writes back byte for byte when encrypted again with its salt, IV and iteration count (`keys_encrypted.rs`). Each oracle decrypts what oxi-ssl encrypts for every key and scheme, oxi-ssl decrypts the oracle's, and both refuse a wrong passphrase: 710 comparisons per oracle (`keys_oracle.rs`).

What the oracles write and oxi-ssl refuses with `UnsupportedEncryption`, `[both]`, all read back by both oracles (`encrypted-keys/refused/`): scrypt (`-scrypt`), DES-EDE3-CBC (`-v2 des3`), the PKCS#12 scheme `pbeWithSHA1And3-KeyTripleDES-CBC` (`-v1 PBE-SHA1-3DES`), AES-128-OFB, Camellia-256-CBC, and HMAC-MD5. What the oracles do not write: the PBES1 schemes `-v1 PBE-MD5-DES`, `PBE-SHA1-DES` and `PBE-SHA1-RC2-64` fail without the legacy provider (`inner_evp_generic_fetch:unsupported`, for DES-CBC or RC2-64-CBC in 4.1.1 and for PBKDF1 in 3.5.10), AEAD ciphers give "AEAD ciphers not supported", `aes-128-ctr` and `chacha20` "cipher has no object identifier", and 4.1.1 knows no `rc2-cbc`, `bf-cbc` or `des-cbc` ("Unknown option or cipher") while 3.5.10 knows them and cannot fetch them `[both]`. A hand-built PBES1 key is refused by both (below).

The edge cases encrypt the Ed25519 key of the containers, `[both, live]`:

| Input | OpenSSL | oxi-ssl |
|---|---|---|
| PBES2 as OpenSSL writes it, the empty passphrase, or an empty salt | read | read |
| a wrong passphrase | refused | refused (`DecryptionFailed`) |
| keyLength 32 written out under AES-256 | read | read |
| keyLength 16 under AES-256 | refused | refused (`InvalidParameters`) |
| HMAC-SHA-1 left out, or written out with NULL | read | read; written back left out |
| the PRF without its NULL | read | read |
| the PRF with an OCTET STRING as parameters | read | refused (`InvalidParameters`): RFC 8018 appendix B.1 gives the PRFs NULL parameters |
| an unknown PRF, a salt from `otherSource`, an unknown key derivation function, or PBES1 `pbeWithMD5AndDES-CBC` | refused | refused (`UnsupportedEncryption`) |
| iteration count 0, an IV of 15 bytes, or PBES2 without parameters | refused | refused (`InvalidParameters`) |
| iteration count 2^31 or 2^32 − 1 | refused | refused (`InvalidParameters`) |
| iteration count 2^32 + 2048 | read, as 2,048 | refused (`InvalidParameters`) |
| 70,000 iterations | read | read |
| keyLength 16 under AES-128, or 24 under AES-192 | read | read |
| keyLength 32 under AES-128, or 16 under AES-192 | refused | refused (`InvalidParameters`) |
| a PrivateKeyInfo of whole blocks encrypted with no padding block | refused | refused (`DecryptionFailed`) |
| a ciphertext one byte short, or empty | refused | refused (`DecryptionFailed`) |
| a ciphertext that decrypts to an empty SEQUENCE | refused | refused (`DecryptionFailed`) |
| a ciphertext that decrypts to a PrivateKeyInfo with two zero bytes after it | read | refused (`DecryptionFailed`): on purpose, below |
| two zero bytes after the EncryptedPrivateKeyInfo | read | refused (`Der(TrailingData)`) |
| BER: the EncryptedPrivateKeyInfo with an indefinite length, encryptedData in two segments, or the PrivateKeyInfo inside with an indefinite length | read | read; written back as DER |

An iteration count above 2^31 − 1 is refused (`InvalidParameters`), on reading and writing, as both versions refuse it: reading ("OSSL_PARAM_get_uint64: param unsigned integer negative value unsupported") and with `pkcs8 -topk8 -iter 2147483648` ("outside integer range") `[both]`. Both read 2^31 − 1, still deriving at a 3-second timeout `[both]`. A key file's iteration count sets how long reading it takes: at 2^31 − 1, over an hour under the slowest PRF. OpenSSL sets no lower limit; oxi-ssl refuses a count above `DecodeOptions::max_iterations` with `TooManyIterations` before deriving anything. The default, 500,000, is about one second under the slowest PRF, HMAC-SHA3-224 deriving an AES-256 key, at 2.2 µs an iteration on one core of a Ryzen 7 6800H, and 0.4 s under HMAC-SHA-256 (`pbkdf2_at_the_default_limit` in `keys_encrypted.rs`, which measured 1.25 to 1.36 s for the two slowest PRFs at a load average of 30). `EncryptedPrivateKeyInfo::decrypt` applies the default; a caller that reads as OpenSSL does sets the limit to 2^31 − 1. scrypt's N r p counts against the same limit: `pkcs8 -scrypt` writes N 16,384, r 8, p 1, which is 131,072. Both oracles hold scrypt in a password-based scheme to 32 MiB, `128 r (N + p + 2)` bytes: `pkcs8 -topk8` writes 2^25 bytes (N 4, r 32768, p 2) and at 2^25 + 128 (N 2, r 52429, p 1) prints "Error setting PBE algorithm" (memory limit exceeded) and exits 1; reading such a key, written elsewhere, `pkcs8` prints "Error decrypting key", and `pkey`, `ec`, `rsa`, `req`, `x509`, `dgst`, `pkeyutl`, `cms` and `pkcs12 -export` print the lines they print for a wrong passphrase `[both]`. The `kdf` command has no such limit `[both]`. oxi-ssl holds scrypt to the same 32 MiB, reading and writing (`ScryptParameters::limits`), refused before anything is allocated, so at p 1 no more than 262,144 of N r p reads; N 16,384, r 8, p 4 (524,288) is the kind of file both oracles read and the library's default refuses, which the `pkcs8` command, at 2^31 − 1, reads (`pkcs12_robustness.rs`, the `*-scrypt-memory-*` cases).

## SEC1 EC keys

The traditional form of an EC key is a bare ECPrivateKey (RFC 5915, SEC 1 v2 appendix C.4) under `EC PRIVATE KEY`. `pkey -traditional`, `ec`, and 3.5.10's `genpkey -outform DER` write it with version 1, the scalar at the order's length, `[0]` naming the curve and `[1]` the public key `[both]`; `ec -no_public` leaves out `[1]`, and `ec -conv_form compressed` compresses it. oxi-ssl reads SEC1 DER and PEM (`PrivateKey::from_sec1_der`, `from_sec1_pem`) with the checks of an ECPrivateKey in PKCS#8, needing `[0]` since nothing else names the curve, and writes it as both versions do (`to_sec1_der`, `to_sec1_pem`), keeping a missing `[1]` missing and the point form it read. Every SEC1 fixture reads and writes back byte for byte as the key of its PKCS#8 file, 3.5.10's `genpkey -outform DER` keys included, and the explicit-parameter key is refused (`ExplicitParameters`). Each oracle checks oxi-ssl's SEC1 keys with `pkey -check`, reads their public key, and writes the same SEC1 PEM and DER from them (`keys_oracle.rs`), with two exceptions recorded there: `ec` puts `[1]` back into a key read without one, where `pkey -traditional` and oxi-ssl leave it out `[both]`, and 3.5.10's `pkey -traditional` writes a compressed point uncompressed.

| Input | OpenSSL | oxi-ssl |
|---|---|---|
| SEC1 as OpenSSL writes it, or without `[1]` | read `[both, live]` | read |
| without `[0]`, or with NULL in `[0]` | refused `[both, live]` | refused (`InvalidParameters`) |
| on secp256k1 | read `[both, live]` | refused (`UnsupportedCurve`) |
| version 0 | read `[both, live]` | refused (`UnsupportedVersion`) |
| `[1]` holding another key's point | read `[both, live]` | refused (`KeyMismatch`) |
| d = 0 | read `[both, live]` | refused (`InvalidPrivateKey`) |
| two zero bytes after it | read `[both, live]` | refused (`Der(TrailingData)`) |
| BER: an indefinite length | read `[both, live]` | read; written back as DER |

## RSA keys

`genpkey -algorithm RSA` writes PKCS#8 with `rsaEncryption` (1.2.840.113549.1.1.1) and NULL parameters, the privateKey an RSAPrivateKey (RFC 8017, appendix A.1.2) of version 0 with the eight values in their fewest octets, and `pkey -pubout` an SPKI with the same identifier around an RSAPublicKey `[both]`. `pkey -traditional` and `rsa -traditional` write the RSAPrivateKey under `RSA PRIVATE KEY`, and `rsa -RSAPublicKey_out` the RSAPublicKey under `RSA PUBLIC KEY` `[both]`. `openssl list` names the algorithm `RSA`, `rsaEncryption` and `2.5.8.1.1`. oxi-ssl reads and writes all of these (`KeyAlgorithm::Rsa`, `PrivateKey::Rsa`, `PublicKey::Rsa`, `from_pkcs1_der`, `from_pkcs1_pem`, `to_pkcs1_der`, `to_pkcs1_pem`), and importing a private key runs the RSA module's checks (`RsaPrivateKey::from_components`, those of `openssl rsa -check` short of primality, and d below n). Before any arithmetic, the reader refuses (`InvalidPrivateKey`) d or a CRT value longer than n, and p and q longer together than n and one octet, which no key whose parts fit together is: the RSA module multiplies p by q before it compares the product with n, so primes of 64 KB held the reader for 34 s and p = 2^800000 + 1 for 87 s, and each is now refused in under 0.1 ms, as PKCS#1, PKCS#8 or encrypted PKCS#8 (`crafted_slow_files_are_refused_quickly`). Both versions refuse both files at once. Every fixture of 2048, 3072 and 4096 bits reads and writes back byte for byte, and all forms of one key give the same key (`keys_rsa.rs`). Each oracle checks oxi-ssl's keys with `pkey -check`, reads their PKCS#1 forms, and writes the same PKCS#8, PKCS#1 and RSAPublicKey bytes from them (`keys_oracle.rs`).

Three-prime keys (`-pkeyopt rsa_keygen_primes:3`, RSAPrivateKey version 1 with otherPrimeInfos): both versions make them, read them, and pass them with `pkey -check` `[both]`, and so does oxi-ssl, in PKCS#8, PKCS#1, and encrypted PKCS#8, writing them back byte for byte; keys of four and five primes too, whose PKCS#1 PEM form the oracle's `pkey -traditional` writes with its third and later primes reversed (docs/research/rsa-multi-prime.md).

RSA-PSS keys. `genpkey -algorithm RSA-PSS` writes PKCS#8 under `id-RSASSA-PSS` (1.2.840.113549.1.1.10) with the same RSAPrivateKey, and the SPKI carries the same identifier `[both]`. With no `rsa_pss_keygen_*` option the identifier has no parameters; with any, it carries RSASSA-PSS-params (RFC 4055, section 3.1) in DER, the fields equal to their DEFAULT left out, so `rsa_pss_keygen_md:sha1` or `rsa_pss_keygen_saltlen:20` give an empty SEQUENCE and `rsa_pss_keygen_md:sha384` alone gives only `[0]`, and each hash identifier has NULL parameters `[both]`. oxi-ssl keeps the parameters as `Option<RsaPssParameters>` (absent and an empty SEQUENCE differ) and writes them back the same; every RSA-PSS fixture writes back byte for byte (`keys_rsa.rs`). RSA-PSS has no traditional form: `pkey -traditional` refuses it ("unsupported public key type"), and `rsa -traditional` and `rsa -RSAPublicKey_out` write its RSAPrivateKey and RSAPublicKey under `RSA-PSS PRIVATE KEY` and `RSA-PSS PUBLIC KEY`, labels neither version reads back `[both]`; oxi-ssl writes neither (`NoOutputFormat`). A saltLength above 2^31 − 1 is refused on reading and by `RsaPssParameters::new` (`InvalidParameters`). Both versions read any saltLength but keep it in a 32-bit signed integer, so they write 2^32 and 2^40 back as other numbers and fail to write 2^31 and 2^63 (the second review's runs): such a key has no meaning both sides share, and no modulus oxi-ssl takes is long enough for such a salt.

The edge cases use the RSA-2048 fixture of 4.1.1, `[both, live]` unless marked:

| Input | OpenSSL | oxi-ssl |
|---|---|---|
| PKCS#1, or PKCS#8 or SPKI under `rsaEncryption`, as OpenSSL writes them | read | read |
| PKCS#1 version 1 without otherPrimeInfos | refused | refused (`UnsupportedVersion`) |
| PKCS#1 version 0 with otherPrimeInfos | read | refused (`UnsupportedVersion`) |
| n not p q, d e not 1, dP not d mod (p − 1), qInv not the inverse of q, or e = 1 | read | refused (`Rsa(InvalidPrivateKey(_))` with the problem) |
| e = −1 | `[3.5.10: read]`, refused by 4.1.1 | refused (`InvalidPrivateKey`) |
| p and q as long as n | read | refused (`InvalidPrivateKey`) |
| d or qInv an octet longer than n | refused | refused (`InvalidPrivateKey`) |
| p and q of 64 KB, or p = 2^800000 + 1 | refused | refused (`InvalidPrivateKey`) |
| two zero bytes after an RSAPrivateKey | read | refused (`Der(TrailingData)`) |
| RSAPublicKey with an even modulus | read | refused (`Rsa(InvalidModulus)`) |
| RSAPublicKey with a negative modulus, or exponent −1 | `[3.5.10: read]`, refused by 4.1.1 | refused (`InvalidPublicKey`) |
| BER: an RSAPrivateKey or RSAPublicKey with an indefinite length | read | read; written back as DER |
| `rsaEncryption` without parameters, in PKCS#8 or SPKI, or with an empty SEQUENCE as parameters | read | refused (`InvalidParameters`) |
| an SPKI with bytes after the RSAPublicKey | read | refused (`Der(TrailingData)`) |
| an SPKI whose BIT STRING has one unused bit | read | refused (`InvalidPublicKey`) |
| RSA-PSS without parameters, with the defaults, with the three parameters, with saltLength 20 or trailerField 1 written out, with SHA-256 lacking its NULL, with SHA3-256, or with a salt longer than the key allows (1,000 bytes for 2,048 bits) | read | read |
| RSA-PSS with trailerField 2 | read | refused (`InvalidParameters`) |
| RSA-PSS with SHAKE128 as the hash | read | refused (`InvalidParameters`) |
| RSA-PSS with an OCTET STRING as SHA-256's parameters | read | refused (`InvalidParameters`): RFC 4055 section 2.1 allows NULL or none |
| RSA-PSS with saltLength 2^31 − 1 | read | read |
| RSA-PSS with saltLength 2^31 | read | refused (`InvalidParameters`): below |
| RSA-PSS with a mask generation function other than MGF1 | refused | refused (`InvalidParameters`) |
| RSA-PSS with NULL parameters | refused | refused (`Der(UnexpectedTag)`) |

## Left out

- Traditional encrypted PEM: `pkey -traditional -aes256 -passout` writes the SEC1 or PKCS#1 key encrypted under `Proc-Type: 4,ENCRYPTED` and `DEK-Info: AES-256-CBC,<IV>` headers, and both versions read it `[both]`. Its key comes from the passphrase through MD5 (EVP_BytesToKey), a tier 3 digest, so oxi-ssl does not read it: the PEM layer refuses headers (`Error::Pem(Headers)`), which the SEC1 and PKCS#1 readers give for each version's `rsa -aes256 -traditional` and `ec -aes256` files (`keys/LEGACY-ENCRYPTED/`, `keys_pem.rs`).
- DSA and DH keys, tier 3: both versions write and read DSA keys (`dsaEncryption` in PKCS#8, `DSA PRIVATE KEY` with `-traditional`) and DH keys (`genpkey -algorithm DH -pkeyopt group:ffdhe2048`, `dhKeyAgreement`) `[both]`; oxi-ssl refuses them (`UnknownAlgorithm`).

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
| a PBKDF2 PRF with parameters other than NULL | read | refused (`InvalidParameters`) | RFC 8018 appendix B.1: the parameters of each HMAC PRF "shall have type NULL". |
| an EncryptedPrivateKeyInfo whose plaintext has bytes after the PrivateKeyInfo, or with two zero bytes after it | read | refused (`DecryptionFailed`, `Der(TrailingData)`) | RFC 5958 section 3: encryptedData is the encryption of one PrivateKeyInfo, and the file one EncryptedPrivateKeyInfo. |
| a SEC1 key of version 0, with another key's point, or with d = 0 | read | refused (`UnsupportedVersion`, `KeyMismatch`, `InvalidPrivateKey`) | RFC 5915 section 3 and SEC 1 section 3.2.1, as for the ECPrivateKey in PKCS#8. |
| an RSAPrivateKey of version 0 with otherPrimeInfos | read | refused (`UnsupportedVersion`) | RFC 8017 appendix A.1.2: the version "SHALL be 0" for two primes and otherPrimeInfos "SHALL be omitted if version is 0". |
| an RSAPrivateKey with e = 1 | read; `pkey -check` says so | refused (`Rsa(InvalidPrivateKey(BadE))`) | RFC 8017 section 3.1: e is in [3, n − 1]. A key whose other parts do not fit (n ≠ p q, d e ≠ 1, dP, qInv) is read by both, which keep its problem for `-check` and never release a result that fails `s^e = m` (docs/research/rsa-multi-prime.md). |
| an RSAPublicKey with an even modulus | read | refused (`Rsa(InvalidModulus)`) | RFC 8017 section 3.1: n is a product of odd primes. |
| `rsaEncryption` without its NULL parameters, or with other parameters | read | refused (`InvalidParameters`) | RFC 3279 section 2.3.1 and RFC 8017 appendix A.1: "the parameters component of that type SHALL be the ASN.1 type NULL". |
| an RSA SPKI with bytes after the RSAPublicKey, or with an unused bit | read | refused (`Der(TrailingData)`, `InvalidPublicKey`) | RFC 3279 section 2.3.1: the BIT STRING holds the DER encoding of one RSAPublicKey. |
| RSA-PSS parameters with trailerField 2 | read | refused (`InvalidParameters`) | RFC 4055 section 3.1 and RFC 8017 appendix A.2.3: trailerField "SHALL be 1". |
| RSA-PSS parameters naming SHAKE128 as the hash | read | refused (`InvalidParameters`) | RFC 4055 section 2.1 and RFC 8017 appendix A.2.3 name SHA-1 and SHA-2; RSASSA-PSS with SHAKE has its own identifiers without parameters (RFC 8702). |

## Differences between 3.5.10 and 4.1.1

1. `genpkey -outform DER` and `pkey -outform DER` for EC: 3.5.10 writes a bare SEC1 ECPrivateKey (RFC 5915, the "traditional" form) with `[0]` naming the curve and `[1]` the public key, not PKCS#8; 4.1.1 writes PKCS#8. 4.1.1 reads the 3.5.10 file and writes it as PKCS#8 whose ECPrivateKey has no `[0]`. For every other algorithm both versions write PKCS#8 DER. The `keys/P-*/priv.der` and `keys/P-256/priv-explicit.der` fixtures of 3.5.10 are such SEC1 files; oxi-ssl's PKCS#8 reader refuses them (`Error::Der`), and `keys_classical.rs` checks that they are SEC1, which `from_sec1_der` reads (`keys_oracle.rs`, `sec1_key_files_round_trip_byte_for_byte`).
2. PEM output is the same in both for every key here: PKCS#8, and for EC no `[0]`. `pkey -traditional` writes the SEC1 form under `-----BEGIN EC PRIVATE KEY-----` in both.
3. `retain_seed=no` keeps the seed in the key in 4.1.1 and only leaves it out of the PKCS#8 output; 3.5.10 drops it when the key loads. The bytes written are the same (`pqc-oracle.md`). oxi-ssl follows 4.1.1: `EncodeOptions::retain_seed` decides only what is written.
4. `-encopt output_formats:` exists only in 4.1.1, where it overrides `retain_seed=no`; with oxi-ssl a caller sets `output_formats` and leaves `retain_seed` true.
5. Failure wording: "Could not find or decode private key" (4.1.1) against "Could not find private key" (3.5.10), with different error stacks (`pqc-oracle.md`, "Error behavior").
6. RSA keys in DER: 3.5.10's `genpkey -outform DER` and `pkey -outform DER` write the PKCS#1 RSAPrivateKey, as they write EC keys in SEC1; 4.1.1 writes PKCS#8. RSA-PSS keys are PKCS#8 in both. The `keys/RSA-*/priv.der` fixtures of 3.5.10 are PKCS#1; oxi-ssl's PKCS#8 reader refuses them and its PKCS#1 reader reads them (`keys_rsa.rs`).
7. `pkey -traditional` of an EC key with a compressed point: 3.5.10 writes the SEC1 point uncompressed, 4.1.1 keeps it compressed, as oxi-ssl does. `pkey -traditional -outform DER` in 3.5.10 warns "The -traditional is ignored since there is no PEM output" and writes its usual DER.
8. An RSAPrivateKey with e = −1 and an RSAPublicKey with a negative modulus: 3.5.10 reads them, 4.1.1 refuses them, as oxi-ssl does.

Every key byte both versions write is otherwise the same: the same seed gives the same post-quantum files, and the classical keys have the same structure.

## Speed

Measured on an AMD Ryzen 7 6800H (16 threads, with SHA-NI), the test pinned to one core with `taskset -c 3`, under a load average of 31 to 37 from other work on the machine, so each figure may be off by half; the median of five one-second runs (`keys_encrypted.rs`, `keys_rsa.rs`, `--ignored`, release). The oracle's figure is `openssl storeutl -noout` on a file of 200 copies of the key, less one copy, per key, which leaves out its start-up.

| Read, per key | oxi-ssl | 4.1.1 | 3.5.10 |
|---|---|---|---|
| ML-DSA-65, PEM, AES-256-CBC, 2,048 PBKDF2-HMAC-SHA-256 iterations | 3,681 µs | 948 µs | 1,142 µs |
| the same key unencrypted | 919 µs | 434 µs | 393 µs |
| RSA-2048, PKCS#8 PEM | 1,601 µs, of which the RSA module's import checks 1,057 µs | 370 µs | 595 µs |

The passphrase costs oxi-ssl about 2.7 ms and OpenSSL about 0.5 to 0.75 ms: 4,096 SHA-256 compressions, which OpenSSL runs with the SHA-NI instructions (`openssl speed -bytes 64 sha256`: 298 MB/s on the same core) and `oxi-ssl-hash` runs in portable code, since the instructions need `unsafe` (inferred from the ratio; a measured gap with that cause). The RSA gap is the import checks: oxi-ssl derives and compares d e mod lcm(p − 1, q − 1), dP, dQ and qInv and builds three Montgomery contexts on every load, as `openssl rsa -check` does, where `openssl pkey` loads without them.

## Not covered

- Whether 3.5.10 agrees with 4.1.1 on the rows marked `[4.1.1]`.
- RSA keys above 4,096 bits and RSA-PSS keys of other sizes, beyond what the RSA module's own tests cover.
