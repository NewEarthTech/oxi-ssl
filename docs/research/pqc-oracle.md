# How OpenSSL 4.1.1 and 3.5.10 handle the post-quantum algorithms and the tier 1 CLI

This is a black-box record of how the `openssl` binary behaves, for the people who build oxi-ssl's key encodings (PKCS#8, SPKI, PEM) and its CLI. Everything here comes from running the two oracle binaries, from their installed man pages, NEWS.md and CHANGES.md, and from the IETF and NIST documents named in [Standards](#standards). No OpenSSL source code or header was read (ADR 0001).

## Oracles, conventions, fixtures

| Label | Binary | `openssl version` |
|---|---|---|
| `[4.1.1]` | `/home/linuxbrew/.linuxbrew/Cellar/openssl@4/4.1.1/bin/openssl` | `OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1 1 Dec 2026)` |
| `[3.5.10]` | `/home/linuxbrew/.linuxbrew/Cellar/openssl@3/3.5.10/bin/openssl` | `OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)` |

`[both]` marks output that the two oracles print byte for byte the same. Each block names the oracle it came from. Long hex dumps are cut with `...`; the full output is in the fixture file the block names.

The fixtures live in `crates/oxi-ssl-conformance/vectors/oracle/4.1.1/` and `crates/oxi-ssl-conformance/vectors/oracle/3.5.10/`. `scripts/oracle-fixtures.sh ORACLE OUTDIR` regenerates one folder from one binary. It runs the oracle with `OPENSSL_CONF=/dev/null` so no local `openssl.cnf` can change the output (the stock Homebrew config gives the same `list` and key bytes), and from inside OUTDIR, so every path in a command or message is relative. Each folder's `MANIFEST.tsv` lists every file and the command that made it. Two things are rewritten so the files are the same on every run: the per-thread number that starts each OpenSSL error-stack line becomes `<thread>`, and the CPUINFO value of `version -c` and `version -a` becomes `<cpuinfo>`. Running the script twice against each binary changed no file.

Fixed inputs used throughout:

- Seeds count up from `00`: ML-KEM `000102...3f` (64 bytes), ML-DSA `000102...1f` (32 bytes), SLH-DSA `000102...` of 3n bytes (48, 72 or 96).
- Message `inputs/msg.txt` is `The quick brown fox jumps over the lazy dog` with no newline (43 bytes).
- ML-KEM encapsulation entropy (`hexikme`) is `808182...9f`. ML-DSA test entropy is `202122...3f`. The external mu input `inputs/mu.bin` is the 64 bytes `00..3f`.

Every key, signature, ciphertext, shared secret and digest the script saves is byte-identical between 4.1.1 and 3.5.10. The two oracles differ in text layout, listings, error messages and a few options; [Differences](#differences-between-3510-and-411) lists them all.

## Names, aliases and OIDs

### Listing format

`openssl list -kem-algorithms`, `-signature-algorithms`, `-key-exchange-algorithms` and the `Provided:` part of `-digest-algorithms` print one algorithm per line, indented two spaces. An algorithm with one name prints as `  NAME @ provider`. An algorithm with several names prints them in braces, comma and space separated, OID first when it has one: `  { OID, name, name } @ default`. The order of the lines is not alphabetical but is stable from run to run (three runs gave the same bytes).

```
$ openssl list -kem-algorithms                                    [4.1.1]
  { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default
  { 1.2.840.10045.2.1, EC, id-ecPublicKey } @ default
  { 1.3.101.110, X25519 } @ default
  { 1.3.101.111, X448 } @ default
  { 2.16.840.1.101.3.4.4.1, id-alg-ml-kem-512, ML-KEM-512, MLKEM512 } @ default
  { 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default
  { 2.16.840.1.101.3.4.4.3, id-alg-ml-kem-1024, ML-KEM-1024, MLKEM1024 } @ default
  X25519MLKEM768 @ default
  X448MLKEM1024 @ default
  SecP256r1MLKEM768 @ default
  SecP384r1MLKEM1024 @ default
  curveSM2MLKEM768 @ default
```

`[3.5.10]` prints the same lines without `curveSM2MLKEM768`.

`-key-managers` prints three lines per algorithm, indented 2, 4 and 4 spaces:

```
$ openssl list -key-managers                                      [both, excerpt]
  Name: OpenSSL ML-DSA-44 implementation
    Type: Provider Algorithm
    IDs: { 2.16.840.1.101.3.4.3.17, id-ml-dsa-44, ML-DSA-44, MLDSA44 } @ default
...
  Name: X25519+ML-KEM-768 TLS hybrid implementation
    Type: Provider Algorithm
    IDs: X25519MLKEM768 @ default
...
  Name: OpenSSL SLH-DSA-SHA2-128s implementation
    Type: Provider Algorithm
    IDs: { 2.16.840.1.101.3.4.3.20, id-slh-dsa-sha2-128s, SLH-DSA-SHA2-128s } @ default
```

`-public-key-algorithms` prints `Provided:`, then ` Key Managers:` (one space), then the same three-line blocks. `[3.5.10]` first prints a `Legacy:` section of built-in methods (`Name: OpenSSL RSA method`, tab-indented `Type: Builtin Algorithm`, `OID:` and `PEM string:` lines); `[4.1.1]` has no `Legacy:` section. In `[4.1.1]` the RSA-PSS block moved to the top of `-key-managers` and `-public-key-algorithms`, and `curveSM2` and `curveSM2MLKEM768` blocks are new. Full listings: `list/*.txt` in each fixture folder.

### Post-quantum names and OIDs

From `list -key-managers` and `list -signature-algorithms` `[both]`, and confirmed against the OID in the DER of each generated key (`keys/*/pub.asn1parse.txt`, which prints the OID by its short name, and the raw bytes in `keys/*/pub.der`):

| Parameter set | OID | Names `list` prints | Hybrid TLS groups (KEM only) |
|---|---|---|---|
| ML-KEM-512 | 2.16.840.1.101.3.4.4.1 | id-alg-ml-kem-512, ML-KEM-512, MLKEM512 | |
| ML-KEM-768 | 2.16.840.1.101.3.4.4.2 | id-alg-ml-kem-768, ML-KEM-768, MLKEM768 | X25519MLKEM768, SecP256r1MLKEM768, curveSM2MLKEM768 (4.1.1 only) |
| ML-KEM-1024 | 2.16.840.1.101.3.4.4.3 | id-alg-ml-kem-1024, ML-KEM-1024, MLKEM1024 | X448MLKEM1024, SecP384r1MLKEM1024 |
| ML-DSA-44 | 2.16.840.1.101.3.4.3.17 | id-ml-dsa-44, ML-DSA-44, MLDSA44 | |
| ML-DSA-65 | 2.16.840.1.101.3.4.3.18 | id-ml-dsa-65, ML-DSA-65, MLDSA65 | |
| ML-DSA-87 | 2.16.840.1.101.3.4.3.19 | id-ml-dsa-87, ML-DSA-87, MLDSA87 | |
| SLH-DSA-SHA2-128s | 2.16.840.1.101.3.4.3.20 | id-slh-dsa-sha2-128s, SLH-DSA-SHA2-128s | |
| SLH-DSA-SHA2-128f | 2.16.840.1.101.3.4.3.21 | id-slh-dsa-sha2-128f, SLH-DSA-SHA2-128f | |
| SLH-DSA-SHA2-192s | 2.16.840.1.101.3.4.3.22 | id-slh-dsa-sha2-192s, SLH-DSA-SHA2-192s | |
| SLH-DSA-SHA2-192f | 2.16.840.1.101.3.4.3.23 | id-slh-dsa-sha2-192f, SLH-DSA-SHA2-192f | |
| SLH-DSA-SHA2-256s | 2.16.840.1.101.3.4.3.24 | id-slh-dsa-sha2-256s, SLH-DSA-SHA2-256s | |
| SLH-DSA-SHA2-256f | 2.16.840.1.101.3.4.3.25 | id-slh-dsa-sha2-256f, SLH-DSA-SHA2-256f | |
| SLH-DSA-SHAKE-128s | 2.16.840.1.101.3.4.3.26 | id-slh-dsa-shake-128s, SLH-DSA-SHAKE-128s | |
| SLH-DSA-SHAKE-128f | 2.16.840.1.101.3.4.3.27 | id-slh-dsa-shake-128f, SLH-DSA-SHAKE-128f | |
| SLH-DSA-SHAKE-192s | 2.16.840.1.101.3.4.3.28 | id-slh-dsa-shake-192s, SLH-DSA-SHAKE-192s | |
| SLH-DSA-SHAKE-192f | 2.16.840.1.101.3.4.3.29 | id-slh-dsa-shake-192f, SLH-DSA-SHAKE-192f | |
| SLH-DSA-SHAKE-256s | 2.16.840.1.101.3.4.3.30 | id-slh-dsa-shake-256s, SLH-DSA-SHAKE-256s | |
| SLH-DSA-SHAKE-256f | 2.16.840.1.101.3.4.3.31 | id-slh-dsa-shake-256f, SLH-DSA-SHAKE-256f | |

The hybrid groups have no OID; they appear in `-kem-algorithms` and `-key-managers` as bare names (`X25519MLKEM768 @ default`). The key-manager `Name:` lines for them are `X25519+ML-KEM-768 TLS hybrid implementation`, `X448+ML-KEM-1024 TLS hybrid implementation`, `P-256+ML-KEM-768 TLS hybrid implementation`, `P-384+ML-KEM-1024 TLS hybrid implementation`, and `[4.1.1]` only `curveSM2+ML-KEM-768 TLS hybrid implementation`.

`asn1parse` prints the parameter-set name (for example `:ML-KEM-512`, `:SLH-DSA-SHA2-128s`) as the OBJECT short name. Algorithm names are case-insensitive on input: `openssl genpkey -algorithm ml-dsa-44` succeeds `[both]` (`errors/` has no case for it; checked by hand, exit 0).

### Digest names and OIDs

```
$ openssl list -digest-algorithms                                 [4.1.1, Provided: excerpt]
Provided:
  { 2.16.840.1.101.3.4.2.10, SHA3-512 } @ default
  { 2.16.840.1.101.3.4.2.6, SHA-512/256, SHA2-512/256, SHA512-256 } @ default
  { 2.16.840.1.101.3.4.2.4, SHA-224, SHA2-224, SHA224 } @ default
  { 1.3.14.3.2.26, SHA-1, SHA1, SSL3-SHA1 } @ default
  { 2.16.840.1.101.3.4.2.7, SHA3-224 } @ default
  { 2.16.840.1.101.3.4.2.9, SHA3-384 } @ default
  ...
  { 2.16.840.1.101.3.4.2.3, SHA-512, SHA2-512, SHA512 } @ default
  { 2.16.840.1.101.3.4.2.5, SHA-512/224, SHA2-512/224, SHA512-224 } @ default
  { 2.16.840.1.101.3.4.2.12, SHAKE-256, SHAKE256 } @ default
  { 2.16.840.1.101.3.4.2.2, SHA-384, SHA2-384, SHA384 } @ default
  ...
  { 2.16.840.1.101.3.4.2.8, SHA3-256 } @ default
  ...
  { 2.16.840.1.101.3.4.2.1, SHA-256, SHA2-256, SHA256 } @ default
  ...
  { 2.16.840.1.101.3.4.2.11, SHAKE-128, SHAKE128 } @ default
  { SHA-256/192, SHA2-256/192, SHA256-192 } @ default
  ...
  { CSHAKE-128, CSHAKE128 } @ default
  { CSHAKE-256, CSHAKE256 } @ default
  NULL @ default
  ML-DSA-MU @ default
```

The listing starts with a `Legacy:` section of names and aliases (`  RSA-SHA256 => SHA256`, `  SHA256`, `  SHAKE128`, ...) `[both]`. `[4.1.1]` adds `{ CSHAKE-128, CSHAKE128 }`, `{ CSHAKE-256, CSHAKE256 }`, `ML-DSA-MU`, and the alias `CSHAKE-KECCAK-128`/`CSHAKE-KECCAK-256` in front of the `KECCAK-KMAC` entries. Full listing: `list/digest-algorithms.txt`.

One oddity in `list -signature-algorithms` `[both]`: `{ 1.2.840.1.101.3.4.3.3, DSA-SHA2-384, ... }` and `{ 1.2.840.1.101.3.4.3.4, DSA-SHA2-512, ... }` print `1.2.840.1...` where the other DSA-SHA2 entries print `2.16.840.1...`. A byte-for-byte `list` clone has to reproduce it.

## Key generation from a seed

`genpkey` takes the FIPS keygen seed through `-pkeyopt hexseed:<hex>` (hex, no separators) or `-pkeyopt seed:<string>` (the bytes of the string). The man pages document `hexseed` for ML-DSA and ML-KEM (openssl-genpkey(1), "ML-DSA Key Generation Options" and "ML-KEM Key Generation Options"); it also works for SLH-DSA, whose EVP_PKEY-SLH-DSA(7) documents the underlying `seed` parameter.

| Family | Seed | Length | Spec |
|---|---|---|---|
| ML-KEM | d \|\| z | 64 bytes | FIPS 203 ML-KEM.KeyGen_internal(d, z) |
| ML-DSA | xi | 32 bytes | FIPS 204 ML-DSA.KeyGen_internal(xi) |
| SLH-DSA | SK.seed \|\| SK.prf \|\| PK.seed | 3n bytes: 48, 72, 96 for 128, 192, 256 | FIPS 205 slh_keygen_internal |

```
$ openssl genpkey -algorithm ML-DSA-44 -pkeyopt hexseed:000102...1f -out keys/ML-DSA-44/priv.pem     [both, exit 0]
$ openssl genpkey -algorithm ML-DSA-44 -pkeyopt seed:abcdefghijklmnopqrstuvwxyz012345 -out k.pem    [both, exit 0]
```

The same seed gives the same file in both oracles (`cmp` of every `keys/*/priv.*` across the two fixture folders). The SLH-DSA private key is the seed followed by PK.root, as FIPS 205 lays it out:

```
$ openssl pkey -in keys/SLH-DSA-SHA2-128s/priv.pem -text -noout                         [4.1.1]
SLH-DSA-SHA2-128s Private-Key:
priv:
    00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:
    10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f:
    20:21:22:23:24:25:26:27:28:29:2a:2b:2c:2d:2e:2f:
    99:0c:e6:29:87:92:b1:28:84:6a:8e:4a:3a:68:95:4c
pub:
    20:21:22:23:24:25:26:27:28:29:2a:2b:2c:2d:2e:2f:
    99:0c:e6:29:87:92:b1:28:84:6a:8e:4a:3a:68:95:4c
```

A wrong seed length fails with exit 1. ML-KEM rejects it when the option is set; ML-DSA and SLH-DSA only when the key is generated. Thread numbers are masked; the source-file and line suffixes are as printed.

```
$ openssl genpkey -algorithm ML-KEM-512 -pkeyopt hexseed:00                             [4.1.1] errors/genpkey-seed-length-ml-kem.txt
exit: 1
genpkey: Error setting hexseed:00 parameter:
<thread>:error:1C80009A:Provider routines:ml_kem_gen_set_params:invalid seed length:providers/implementations/keymgmt/ml_kem_kmgmt.c:726:

$ openssl genpkey -algorithm ML-DSA-44 -pkeyopt hexseed:00                              [4.1.1] errors/genpkey-seed-length-ml-dsa.txt
exit: 1
genpkey: Error generating ML-DSA-44 key
<thread>:error:030000E9:digital envelope routines:evp_keymgmt_gen:provider keymgmt failure:crypto/evp/keymgmt_meth.c:486:ML-DSA-44 key generation:OpenSSL ML-DSA-44 implementation

$ openssl genpkey -algorithm SLH-DSA-SHAKE-128f -pkeyopt hexseed:00                     [4.1.1] errors/genpkey-seed-length-slh-dsa.txt
exit: 1
genpkey: Error generating SLH-DSA-SHAKE-128f key
<thread>:error:030000E9:digital envelope routines:evp_keymgmt_gen:provider keymgmt failure:crypto/evp/keymgmt_meth.c:486:SLH-DSA-SHAKE-128f key generation:OpenSSL SLH-DSA-SHAKE-128f implementation

$ openssl genpkey -algorithm ML-DSA-44 -pkeyopt hexseed:zz                              [4.1.1] errors/genpkey-seed-not-hex.txt
exit: 1
genpkey: Error setting hexseed:zz parameter:
<thread>:error:07800066:common libcrypto routines:hexstr2buf_sep:illegal hex digit:crypto/o_str.c:281:
```

`[3.5.10]` prints the same first lines; only the source line numbers in the stack differ (`ml_kem_kmgmt.c:716`, `keymgmt_meth.c:458`, `o_str.c:232`).

## Encodings

### Public keys: SPKI

All three families write a SubjectPublicKeyInfo whose AlgorithmIdentifier holds only the OID, with the parameters field absent (not NULL), and whose BIT STRING holds the raw FIPS public key (ML-KEM `ek`, ML-DSA `pk`, SLH-DSA `PK.seed || PK.root`) after the zero unused-bits octet. This matches RFC 9935 section 4, RFC 9881 and RFC 9909.

```
$ openssl asn1parse -inform DER -in keys/ML-KEM-512/pub.der -i                          [both]
    0:d=0  hl=4 l= 818 cons: SEQUENCE
    4:d=1  hl=2 l=  11 cons:  SEQUENCE
    6:d=2  hl=2 l=   9 prim:   OBJECT            :ML-KEM-512
   17:d=1  hl=4 l= 801 prim:  BIT STRING
```

The leading bytes of each structure, from `head -c 36 <file> | xxd -p` on the fixtures `[both]`:

```
ML-KEM-768 pub.der             308204b2 300b 0609608648016503040402 038204a1 00 298aa10d...
ML-DSA-65 pub.der              308207b2 300b 0609608648016503040312 038207a1 00 48683d91...
SLH-DSA-SHA2-128s pub.der      3030     300b 0609608648016503040314 0321     00 20212223...
```

PEM label: `-----BEGIN PUBLIC KEY-----` / `-----END PUBLIC KEY-----`, base64 in 64-character lines (RFC 7468 strict), `[both]`.

### Private keys: PKCS#8

Every private key is a PKCS#8 PrivateKeyInfo version 0 (RFC 5208, RFC 5958 v1): `SEQUENCE { INTEGER 0, AlgorithmIdentifier { OID } with parameters absent, OCTET STRING privateKey }`, with no attributes and no public key field. The PEM label is `-----BEGIN PRIVATE KEY-----` / `-----END PRIVATE KEY-----`.

```
$ openssl asn1parse -inform DER -in keys/ML-KEM-512/priv.der -i                         [both]
    0:d=0  hl=4 l=1726 cons: SEQUENCE
    4:d=1  hl=2 l=   1 prim:  INTEGER           :00
    7:d=1  hl=2 l=  11 cons:  SEQUENCE
    9:d=2  hl=2 l=   9 prim:   OBJECT            :ML-KEM-512
   20:d=1  hl=4 l=1706 prim:  OCTET STRING      [HEX DUMP]:308206A60440000102030405060708090A0B0C0D0E0F1011121...
```

**SLH-DSA** has one form: privateKey holds the raw 4n-byte key `SK.seed || SK.prf || PK.seed || PK.root`, with no inner tag, as RFC 9909 section 7 specifies.

```
$ openssl asn1parse -inform DER -in keys/SLH-DSA-SHA2-128s/priv.der -i                  [both]
    0:d=0  hl=2 l=  82 cons: SEQUENCE
    2:d=1  hl=2 l=   1 prim:  INTEGER           :00
    5:d=1  hl=2 l=  11 cons:  SEQUENCE
    7:d=2  hl=2 l=   9 prim:   OBJECT            :SLH-DSA-SHA2-128s
   18:d=1  hl=2 l=  64 prim:  OCTET STRING      [HEX DUMP]:000102030405060708090A0B0C0D0E0F1011121314151617181...
```

**ML-KEM and ML-DSA** can write six forms of privateKey. The first three are the CHOICE of RFC 9935 section 6 (ML-KEM) and RFC 9881 (ML-DSA), which EVP_PKEY-ML-KEM(7) and EVP_PKEY-ML-DSA(7) also quote:

```
ML-KEM-PrivateKey ::= CHOICE {
  seed [0] IMPLICIT OCTET STRING (SIZE (64)),
  expandedKey OCTET STRING (SIZE (1632 | 2400 | 3168)),
  both SEQUENCE {
    seed OCTET STRING (SIZE (64)),
    expandedKey OCTET STRING (SIZE (1632 | 2400 | 3168)) } }

ML-DSA-PrivateKey ::= CHOICE {
  seed [0] IMPLICIT OCTET STRING (SIZE (32)),
  expandedKey OCTET STRING (SIZE (2560 | 4032 | 4896)),
  both SEQUENCE {
    seed OCTET STRING (SIZE (32)),
    expandedKey OCTET STRING (SIZE (2560 | 4032 | 4896)) } }
```

| OpenSSL format name | Content of the PKCS#8 privateKey OCTET STRING | Leading bytes, ML-KEM-768 | Leading bytes, ML-DSA-65 |
|---|---|---|---|
| `seed-priv` | `both`: `30 len { 04 len seed, 04 len expandedKey }` | `308209a6 0440 0001...` | `30820fe6 0420 0001...` |
| `seed-only` | `seed`: `80 len seed` (context tag [0], primitive) | `8040 0001...` | `8020 0001...` |
| `priv-only` | `expandedKey`: `04 len expandedKey` | `04820960 27d2a77f...` | `04820fc0 48683d91...` |
| `oqskeypair` | `04 len (expandedKey \|\| public key)` (oqsprovider legacy) | `04820e00 27d2a77f...` | `04821760 48683d91...` |
| `bare-seed` | the seed bytes, no tag | `0001 0203...` | `0001 0203...` |
| `bare-priv` | the expandedKey bytes, no tag | `27d2a77f...` | `48683d91...` |

The leading bytes come from `head -c 36 keys/<set>/priv-<format>.der | xxd -p`, after the 22- or 24-byte PKCS#8 header (`30 len 020100 300b 0609 <oid> 04 len`). `expandedKey` is FIPS 203 `dk` (which ends with `z`, so `seed-priv` for ML-KEM ends with seed bytes 32..63) or FIPS 204 `sk`.

DER sizes in bytes, from `wc -c` on the fixtures `[both]`; the last column is the signature from `sig-det.bin` or the ciphertext from `ct.bin`:

| Parameter set | SPKI | seed-priv | seed-only | priv-only | oqskeypair | bare-seed | bare-priv | Signature or ciphertext |
|---|---|---|---|---|---|---|---|---|
| ML-KEM-512 | 822 | 1730 | 86 | 1660 | 2460 | 84 | 1656 | 768 |
| ML-KEM-768 | 1206 | 2498 | 86 | 2428 | 3612 | 84 | 2424 | 1088 |
| ML-KEM-1024 | 1590 | 3266 | 86 | 3196 | 4764 | 84 | 3192 | 1568 |
| ML-DSA-44 | 1334 | 2626 | 54 | 2588 | 3900 | 52 | 2584 | 2420 |
| ML-DSA-65 | 1974 | 4098 | 54 | 4060 | 6012 | 52 | 4056 | 3309 |
| ML-DSA-87 | 2614 | 4962 | 54 | 4924 | 7516 | 52 | 4920 | 4627 |
| SLH-DSA-*-128s/f | 50 | 84 (only form) | | | | | | 7856 / 17088 |
| SLH-DSA-*-192s/f | 66 | 116 (only form) | | | | | | 16224 / 35664 |
| SLH-DSA-*-256s/f | 82 | 150 (only form) | | | | | | 29792 / 49856 |

#### Default output form

The default in both versions is `seed-priv` when the key knows its seed, and `priv-only` when it does not (EVP_PKEY-ML-KEM(7): "The default order is equivalent to "seed-priv" first and "priv-only" second"). A key generated by `genpkey` knows its seed; a key read from a form that has no seed does not.

```
$ cmp keys/ML-DSA-44/priv.der keys/ML-DSA-44/priv-seed-priv.der                         [both] exit 0
```

Reading each form back with defaults and writing it again (`formats/<set>-read-<form>.der`, compared by `cmp`) `[both]`:

| Form read | Form written by default |
|---|---|
| seed-priv | seed-priv |
| seed-only | seed-priv |
| priv-only | priv-only |
| oqskeypair | priv-only |
| bare-seed | seed-priv |
| bare-priv | priv-only |

When a `seed-priv` input holds a seed and an expanded key that disagree, both oracles regenerate from the seed, compare, and refuse the key:

```
$ openssl pkey -inform DER -in errors/input-seed-mismatch.der -noout                   [4.1.1] errors/pkey-seed-mismatch.txt
exit: 1
Could not find or decode private key of key from errors/input-seed-mismatch.der
<thread>:error:1C80009E:Provider routines:ossl_ml_dsa_generate_key:invalid key:crypto/ml_dsa/ml_dsa_key.c:518:explicit ML-DSA-44 private key does not match seed
```

`[3.5.10]` says `Could not find private key of key from ...` and `ml_dsa_key.c:494`.

#### Selecting the output form

Three controls, all observed working:

1. Provider parameter `ml-kem.output_formats` / `ml-dsa.output_formats`, `[both]`, an ordered list separated by commas, spaces or tabs. The first form that can be written wins; a form that needs the seed is skipped when the seed is unknown. On the command line it goes through `-provparam`:

   ```
   $ openssl pkey -provparam ml-dsa.output_formats=seed-only -in keys/ML-DSA-44/priv.pem -out keys/ML-DSA-44/priv-seed-only.pem   [both, exit 0]
   $ openssl pkey -provparam ml-dsa.output_formats=seed-only,priv-only -in keys/ML-DSA-44/priv-priv-only.pem -outform DER -out formats/ml-dsa-44-seed-only-then-priv-only.der   [both, exit 0, writes priv-only]
   ```

   A list with no writable form fails, which the man page does not say. `seed-only` alone on a key without a seed:

   ```
   $ openssl pkey -provparam ml-dsa.output_formats=seed-only -in keys/ML-DSA-44/priv-priv-only.pem -outform DER -out .tmp/x.der   [4.1.1] formats/ml-dsa-44-seed-only-without-seed.txt
   exit: 1
   <thread>:error:1C8000F5:Provider routines:ossl_ml_dsa_i2d_prvkey:ml dsa no format:providers/implementations/encode_decode/ml_dsa_codecs.c:333:no matching enabled ML-DSA-44 private key output formats
   <thread>:error:1C88000D:Provider routines:key_to_p8info:ASN1 lib:providers/implementations/encode_decode/encode_key2any.c:109:
   ```

   An unknown name fails the same way with `ossl_ml_common_pkcs8_fmt_order:ml dsa no format:...:no ML-DSA-44 private key output formats are enabled` (`formats/ml-dsa-44-unknown-output-format.txt`). `[3.5.10]` adds a third stack line `asn1 encoding routines:i2d_provided:unsupported type`.

2. Provider parameter `ml-kem.retain_seed` / `ml-dsa.retain_seed` set to a false value (`no`) `[both]`: the seed is not written, so the default writes `priv-only`.

   ```
   $ openssl genpkey -provparam ml-dsa.retain_seed=no -algorithm ML-DSA-44 -pkeyopt hexseed:0001...1f -outform DER -out formats/ml-dsa-44-retain-seed-no.der   [both]
   $ cmp formats/ml-dsa-44-retain-seed-no.der keys/ML-DSA-44/priv-priv-only.der                                  exit 0
   ```

   With `retain_seed=no`, `output_formats=seed-only` (no fallback) fails with `Error writing key(s)` in both versions, and `output_formats=seed-only,priv-only` writes `priv-only` in both (`formats/ml-dsa-44-retain-seed-no-list.der`): the provider-parameter list never brings the seed back.

   The versions differ in what `retain_seed=no` does to the key itself. `[3.5.10]` drops the seed when the key is loaded, so `-text` shows no `seed:` block; `[4.1.1]` keeps the seed in the key and only leaves it out of the PKCS#8 output, so `-text` still shows it:

   ```
   $ openssl pkey -provparam ml-dsa.retain_seed=no -in keys/ML-DSA-44/priv.pem -text -noout | head -2   [4.1.1] formats/ml-dsa-44-retain-seed-no-text.txt
   ML-DSA-44 Private-Key:
   seed:
                                                                                                          [3.5.10]
   ML-DSA-44 Private-Key:
   priv:
   ```

3. `-encopt output_formats:<list>` on `genpkey` and `pkey`, `[4.1.1]` only (added in 4.0). It overrides `retain_seed=no` (EVP_PKEY-ML-KEM(7), "Encoder Parameters"):

   ```
   $ openssl genpkey -provparam ml-dsa.retain_seed=no -encopt output_formats:seed-only -algorithm ML-DSA-44 -pkeyopt hexseed:0001...1f -outform DER -out .tmp/encopt.der   [4.1.1] formats/ml-dsa-44-encopt.txt
   exit: 0
   $ cmp formats/ml-dsa-44-encopt-seed-only.der keys/ML-DSA-44/priv-seed-only.der                                exit 0

   same command                                                                                                  [3.5.10]
   exit: 1
   genpkey: Extra (unknown) options: "encopt" "output_formats:seed-only"
   genpkey: Use -help for summary.
   ```

The same parameters can sit in a configuration file under a provider section (`ml-kem = ml_kem_sect`, then `retain_seed`, `prefer_seed`, `input_formats`, `output_formats`); EVP_PKEY-ML-KEM(7) "EXAMPLES" shows the layout. Values given with `-provparam` override the file. The fixtures use `-provparam` only.

#### Input forms

Both versions read all six forms by default (the table above). `ml-kem.input_formats` / `ml-dsa.input_formats` restrict them; a disabled form fails as if the file held no key:

```
$ openssl pkey -provparam ml-dsa.input_formats=seed-only -in keys/ML-DSA-44/priv-priv-only.pem -noout          [4.1.1] formats/ml-dsa-44-input-format-disabled.txt
exit: 1
Could not find or decode private key of key from keys/ML-DSA-44/priv-priv-only.pem
<thread>:error:1E08010C:DECODER routines:OSSL_DECODER_from_bio:unsupported:crypto/encode_decode/decoder_lib.c:104:No supported data to decode.  Input type: DER, Input structure: EncryptedPrivateKeyInfo
```

`[3.5.10]` prints `Could not find private key of key from keys/ML-DSA-44/priv-priv-only.pem` and a `STORE routines:ossl_store_handle_load_result:unsupported:crypto/store/store_result.c:160:provider=default` line.

`ml-kem.prefer_seed` / `ml-dsa.prefer_seed` set to `no` makes a `seed-priv` input load from the expanded key and drop the seed, so the key is written back as `priv-only` `[both]` (`formats/ml-dsa-44-prefer-seed-no.der` equals `keys/ML-DSA-44/priv-priv-only.der`).

`ml-kem.import_pct_type` (`random`, `fixed`, anything else skips the test) controls the pairwise test on loading an ML-KEM expanded key, per EVP_PKEY-ML-KEM(7). Not exercised here.

Inconsistent private keys `[both]`, probed live by `ml_dsa_oracle.rs` and `slh_dsa_oracle.rs`. An expanded ML-DSA key fails to load when its tr or t0 does not match its ρ, s1 and s2, or when its s1 is corrupted; it loads when only K changed. It also fails when one coefficient of s2 lies outside [−η, η] (−5 for ML-DSA-44 and -87, −11 for ML-DSA-65) even with t0 recomputed from that s2, so tr and t0 match (`ml_dsa_load:invalid key` ... `error parsing ML-DSA-65 private key`); the same change kept within [−η, η] loads. oxi-ssl refuses and loads the same two keys. An SLH-DSA private key whose PK.root does not match its seeds loads and signs, and its signatures fail under the true public key; only `pkey -check` reports it (`Key is invalid`, exit 1). oxi-ssl refuses that SLH-DSA key when it loads (`Error::RootMismatch`).

### Encrypted PKCS#8

`genpkey -aes-256-cbc -pass pass:X` (any cipher option) writes an EncryptedPrivateKeyInfo under PEM label `-----BEGIN ENCRYPTED PRIVATE KEY-----` with PBES2, PBKDF2 with HMAC-SHA256, 2048 iterations (`INTEGER :0800`), a 16-byte salt, AES-256-CBC with a 16-byte IV `[both]`. Salt and IV are random, so the fixture keeps only the structure with hex dumps masked.

```
$ openssl asn1parse -in enc.pem -i                                         [both] encrypted/pem.asn1parse.txt
    0:d=0  hl=4 l=2741 cons: SEQUENCE
    4:d=1  hl=2 l=  95 cons:  SEQUENCE
    6:d=2  hl=2 l=   9 prim:   OBJECT            :PBES2
   17:d=2  hl=2 l=  82 cons:   SEQUENCE
   19:d=3  hl=2 l=  49 cons:    SEQUENCE
   21:d=4  hl=2 l=   9 prim:     OBJECT            :PBKDF2
   32:d=4  hl=2 l=  36 cons:     SEQUENCE
   34:d=5  hl=2 l=  16 prim:      OCTET STRING      [HEX DUMP]:<masked>
   52:d=5  hl=2 l=   2 prim:      INTEGER           :0800
   56:d=5  hl=2 l=  12 cons:      SEQUENCE
   58:d=6  hl=2 l=   8 prim:       OBJECT            :hmacWithSHA256
   68:d=6  hl=2 l=   0 prim:       NULL
   70:d=3  hl=2 l=  29 cons:    SEQUENCE
   72:d=4  hl=2 l=   9 prim:     OBJECT            :aes-256-cbc
   83:d=4  hl=2 l=  16 prim:     OCTET STRING      [HEX DUMP]:<masked>
  101:d=1  hl=4 l=2640 prim:  OCTET STRING      [HEX DUMP]:<masked>
```

The plaintext inside is the default form: decrypting gives `keys/ML-DSA-44/priv.der` exactly (`encrypted/decrypted.der`). In DER output the versions differ:

- `genpkey -aes-256-cbc -outform DER`: `[4.1.1]` writes the encrypted structure; `[3.5.10]` silently writes the unencrypted PrivateKeyInfo (`encrypted/der.asn1parse.txt` starts `INTEGER :00`, `OBJECT :ML-DSA-44`). openssl-genpkey(1) 4.1.1: "As of OpenSSL 4.0 the -pass and -cipher options apply when private keys are output in either DER or PEM form."
- `pkey -aes-256-cbc -outform DER`: `[4.1.1]` exit 0; `[3.5.10]` exit 1 with `Error: Cipher options are supported only for PEM output` (`encrypted/pkey-der-cipher.txt`).

A wrong passphrase gives exit 1, `Could not find or decode private key of key from .tmp/enc.pem` `[4.1.1]` (`Could not find private key of key from ...` `[3.5.10]`), then `Provider routines:ossl_cipher_unpadblock:bad decrypt` (`encrypted/wrong-pass.txt`).

### Hybrid KEM keys

`genpkey -algorithm X25519MLKEM768` generates a key but cannot write it, in either version, so the CLI cannot make hybrid key files and `pkeyutl -encap` cannot be run on one. openssl-pkeyutl(1) says the same: "There are in any case no standard public and private key formats for the hybrid algorithms".

```
$ openssl genpkey -algorithm X25519MLKEM768                                [4.1.1] errors/genpkey-hybrid.txt
exit: 1
Error writing key(s)
<thread>:error:1D800065:ENCODER routines:OSSL_ENCODER_to_bio:reason(101):crypto/encode_decode/encoder_lib.c:79:No encoders were found. For standard encoders you need at least one of the default or base providers available. Did you forget to load them?
```

`[3.5.10]` adds `PEM routines:do_pk8pkey:error converting private key`.

## Text output

`pkey -text -noout` prints a header line `<SET> Private-Key:`, then one block per component: a label line with no indent, then hex lines indented four spaces, bytes as two lowercase hex digits joined by `:`, every line but the last of a block ending with `:`, the last line ending without one. No `(N bit)` size and no leading `00:` byte.

| Family | Private-key labels, in order | Public-key labels |
|---|---|---|
| ML-KEM | `seed:` (only if the seed is known), `dk:`, `ek:` | `ek:` |
| ML-DSA | `seed:` (only if the seed is known), `priv:`, `pub:` | `pub:` |
| SLH-DSA | `priv:`, `pub:` | `pub:` |

The public header is `<SET> Public-Key:`. Bytes per hex line: `[4.1.1]` 16 (lines are 52 characters), `[3.5.10]` 15 (49 characters).

```
$ openssl pkey -in keys/ML-DSA-44/priv.pem -text -noout                    [4.1.1] keys/ML-DSA-44/text.txt (248 lines)
ML-DSA-44 Private-Key:
seed:
    00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:
    10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f
priv:
    d7:b2:b4:72:54:aa:e0:db:45:e7:93:0d:4a:98:d2:c9:
    7d:8f:13:97:d1:78:9d:af:a1:70:24:b3:16:e9:be:c9:
...
pub:
    d7:b2:b4:72:54:aa:e0:db:45:e7:93:0d:4a:98:d2:c9:
...
    b5:58:69:e4:db:97:84:cf:05:c8:30:b3:24:2c:83:12

$ openssl pkey -in keys/ML-DSA-44/priv.pem -text -noout                    [3.5.10] keys/ML-DSA-44/text.txt (266 lines)
ML-DSA-44 Private-Key:
seed:
    00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:
    0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:
    1e:1f
priv:
    d7:b2:b4:72:54:aa:e0:db:45:e7:93:0d:4a:98:d2:
    c9:7d:8f:13:97:d1:78:9d:af:a1:70:24:b3:16:e9:
...
```

```
$ openssl pkey -in keys/ML-KEM-512/priv.pem -text -noout                   [4.1.1] keys/ML-KEM-512/text.txt
ML-KEM-512 Private-Key:
seed:
    00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:
...
dk:
...
ek:
...
```

A key without its seed (`text-priv-only.txt`) has the same output minus the `seed:` block.

Variants, all in the fixtures for every parameter set:

- `pkey -text_pub -noout` (`text_pub.txt`) and `pkey -pubin -in pub.pem -text -noout` (`pub-text.txt`) print the same thing: `<SET> Public-Key:` and the public block.
- `pkey -pubout -text` (`pubout-text.txt`) prints the PEM public key first, then the public-key text.
- `genpkey ... -text` with no `-out` (`genpkey-text.txt`) prints the PEM private key, then the private-key text.
- `pkey -text` without `-noout` prints the PEM private key, then the text.

The 4.0 change from NEWS.md: "Removed extra leading '00:' when printing key data such as an RSA modulus in hexadecimal format where the first (most significant) byte is >= 0x80" and "Standardized the width of hexadecimal dumps to 24 bytes for signatures (to stay within the 80 characters limit) and 16 bytes for everything else." The post-quantum key components are octet strings, which `[3.5.10]` already printed without a leading `00:` (its ML-DSA-44 `priv:` starts `d7:`), so for them only the width changes. An RSA key and an ML-DSA-signed certificate show both parts (scratch, not fixtures):

```
$ openssl pkey -in rsa.pem -text_pub -noout | sed -n 1,3p                  [4.1.1]
Public-Key: (1024 bit)
Modulus:
    bb:b5:fb:c0:b4:84:af:34:8f:17:3b:27:c6:17:ad:8c:
                                                                           [3.5.10]
Public-Key: (1024 bit)
Modulus:
    00:bb:b5:fb:c0:b4:84:af:34:8f:17:3b:27:c6:17:

$ openssl x509 -in c.pem -noout -text | grep -A1 'Signature Value'         [4.1.1]
    Signature Value:
        a9:a9:8a:79:d4:cc:bb:e7:a2:bb:42:0d:13:a7:11:ff:cb:ce:71:a9:e6:af:5b:37:
                                                                           [3.5.10]
    Signature Value:
        a9:a9:8a:79:d4:cc:bb:e7:a2:bb:42:0d:13:a7:11:ff:cb:ce:
```

## pkeyutl

### ML-KEM encapsulation and decapsulation

```
$ openssl pkeyutl -encap -pubin -inkey keys/ML-KEM-768/pub.pem -pkeyopt hexikme:8081...9f -out keys/ML-KEM-768/ct.bin -secret keys/ML-KEM-768/ss.bin   [both]
exit 0, nothing on stdout or stderr; ct.bin 1088 bytes, ss.bin 32 bytes
$ openssl pkeyutl -decap -inkey keys/ML-KEM-768/priv.pem -in keys/ML-KEM-768/ct.bin -secret keys/ML-KEM-768/ss-decap.bin                          [both]
exit 0, nothing printed; ss-decap.bin equals ss.bin
```

- `-out` is the ciphertext; without `-out` the ciphertext goes to stdout as raw bytes. `-secret` is required for both `-encap` and `-decap`; without it: `KEM-based shared-secret derivation requires the '-secret <file>' option`, exit 1 (`errors/pkeyutl-encap-no-secret.txt`).
- `-decap` reads the ciphertext from `-in` or stdin (checked by hand with `< ct.bin -secret /dev/stdout`, same secret).
- `-encap` accepts a private key too (no `-pubin`) and gives the same ciphertext for the same `hexikme`. `-decap` with `-pubin` fails: `pkeyutl: Error initializing context` then `ml_kem_decapsulate_init:missing key`, exit 1.
- `-rawin` is not involved. `-kemop` is not needed for ML-KEM.
- Reproducible encapsulation: `-pkeyopt hexikme:<64 hex digits>` supplies the 32-byte FIPS 203 `m` (EVP_KEM-ML-KEM(7) parameter `ikme`; openssl-pkeyutl(1) "ML-KEM-512, ML-KEM-768 AND ML-KEM-1024 ALGORITHMS"). Without it each run differs. Any other length fails with `pkeyutl: Can't set parameter "hexikme:0011":` then `ml_kem_set_ctx_params:invalid seed length` (`errors/pkeyutl-encap-short-ikme.txt`).
- `-hexdump` prints the ciphertext as `offset - 16 bytes with a dash after the 8th   ascii` (`keys/*/encap-hexdump.txt`); the secret file is still raw bytes:

  ```
  0000 - 9b 68 cf c1 25 79 24 0a-18 e8 b5 f2 b9 8f 78 e6   .h..%y$.......x.
  0010 - 1f fd 67 ec 94 c7 e9 23-df c6 16 5c 17 d3 62 03   ..g....#...\..b.
  ...
  02f0 - dc ff 1b 32 3d f3 44 bc-79 54 63 2c b5 16 26 77   ...2=.D.yTc,..&w
  ```

**Implicit rejection.** A ciphertext of the right length with one bit flipped decapsulates with exit 0 and a 32-byte secret different from the real one, and nothing on stderr (`keys/*/ct-corrupt.bin`, `keys/*/ss-reject.bin`) `[both]`. That secret is FIPS 203's `J(z || c) = SHAKE256(z || c, 32)`: checked with Python's `hashlib.shake_256` for all three parameter sets, with `z` the second 32 bytes of the seed. A ciphertext of the wrong length fails: `Public Key operation error`, exit 1 (`errors/pkeyutl-decap-short-ciphertext.txt`).

### ML-DSA and SLH-DSA signing and verification

```
$ openssl pkeyutl -sign -inkey keys/ML-DSA-44/priv.pem -in inputs/msg.txt -pkeyopt deterministic:1 -out keys/ML-DSA-44/sig-det.bin   [both]
exit 0, nothing printed, 2420 bytes
$ openssl pkeyutl -verify -pubin -inkey keys/ML-DSA-44/pub.pem -in inputs/msg.txt -sigfile keys/ML-DSA-44/sig-det.bin                 [both] keys/ML-DSA-44/verify-det.txt
exit: 0
--- stdout
Signature Verified Successfully
--- stderr
```

- The input is the message itself; there is no prehash. `-rawin` is accepted and changes nothing (same bytes with and without it). `-digest sha256` fails: `pkeyutl: -digest (prehash) is not supported with ML-DSA-44`, exit 1.
- Signing reads the whole input in one shot and needs `-in FILE`. From stdin it fails, exit 1: `[4.1.1]` `Error: unable to determine size of file '(null)' for oneshot operation`, `[3.5.10]` `Error: unable to determine file size for oneshot operation`, then `Public Key operation error` (`errors/pkeyutl-sign-stdin.txt`).
- Verification prints `Signature Verified Successfully` on success (exit 0) and `Signature Verification Failure` on failure (exit 1), on stdout or to the `-out` file; the failure also leaves an error stack on stderr:

  ```
  $ openssl pkeyutl -verify -pubin -inkey keys/ML-DSA-44/pub.pem -in inputs/msg.txt -sigfile keys/ML-DSA-44/sig-det-ctx.bin   [4.1.1] verify-ctx-missing.txt
  exit: 1
  --- stdout
  Signature Verification Failure
  --- stderr
  <thread>:error:030000EA:digital envelope routines:EVP_DigestVerify:provider signature failure:crypto/evp/m_sigver.c:570:ML-DSA-44 digest_verify:
  ```

  `[3.5.10]` prints `m_sigver.c:781`. A private key works for `-verify` too.

`-pkeyopt` options for ML-DSA (openssl-pkeyutl(1), EVP_SIGNATURE-ML-DSA(7)), all observed `[both]`:

| Option | Effect | Observed |
|---|---|---|
| `deterministic:1` | rnd = 32 zero bytes (FIPS 204 deterministic variant) | Same signature on every run; equal to `hextest-entropy:` 32 zero bytes. Default signing differs run to run. |
| `hextest-entropy:<64 hex>` / `test-entropy:<32 chars>` | rnd = the given 32 bytes | `sig-entropy.bin`. Other lengths: `pkeyutl: Can't set parameter "hextest-entropy:0011":` exit 1. |
| `context-string:<text>` / `hexcontext-string:<hex>` | FIPS 204 context ctx, 0 to 255 bytes; needed again to verify | `context-string:abc` and `hexcontext-string:616263` give the same signature. 256 bytes: `Can't set parameter` then `get_string_internal:too small buffer`, exit 1. |
| `message-encoding:0` | sign the input as M' directly, skipping `0 \|\| len(ctx) \|\| ctx \|\|` | `sig-msgenc0.bin`, differs from `sig-det.bin`. Default is 1. |
| `mu:1` | the input is the 64-byte mu of FIPS 204 Algorithm 7 step 6; context ignored | `sig-mu.bin`, verified with `-pkeyopt mu:1`. A 43-byte input fails: `Public Key operation error` exit 1, then `[4.1.1]` `ml_dsa_sign_internal:bad length`, `[3.5.10]` `EVP_DigestSign:provider signature failure`. |

SLH-DSA takes `deterministic:1` (EVP_SIGNATURE-SLH-DSA(7): "causes the private key seed to be used instead" of fresh randomness; observed: the same signature on every run, and default signing differs run to run), `hextest-entropy:<n bytes>` (16 bytes accepted for a 128 set, 2 bytes rejected), and `context-string` (observed). `message-encoding` is documented in EVP_SIGNATURE-SLH-DSA(7) but was not exercised. The fixtures keep one deterministic signature per SLH-DSA set (`keys/SLH-DSA-*/sig-det.bin`) and its verification.

Using a key of the wrong type, exit 1 `[both]`:

```
$ openssl pkeyutl -encap -inkey keys/ML-DSA-44/priv.pem -secret .tmp/ss -out .tmp/ct          errors/pkeyutl-encap-with-ml-dsa.txt
pkeyutl: Error initializing context
<thread>:error:0308010C:digital envelope routines:inner_evp_generic_fetch:unsupported:...Algorithm (ML-DSA-44 : 135), Properties (<null>)
$ openssl pkeyutl -sign -inkey keys/ML-KEM-768/priv.pem -in inputs/msg.txt -out .tmp/s         errors/pkeyutl-sign-with-ml-kem.txt
pkeyutl: Error initializing context
<thread>:error:03000096:digital envelope routines:evp_pkey_signature_init:operation not supported for this keytype:crypto/evp/signature.c:880:
$ openssl pkeyutl -verify -inkey keys/SLH-DSA-SHA2-128s/priv.pem -in inputs/msg.txt -sigfile keys/ML-DSA-44/sig-det.bin   errors/pkeyutl-verify-wrong-key.txt
stdout: Signature Verification Failure
```

## dgst

```
$ openssl dgst -sha256 inputs/empty.bin inputs/abc.txt inputs/msg.txt      [both] dgst/sha256.txt
SHA2-256(inputs/empty.bin)= e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
SHA2-256(inputs/abc.txt)= ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
SHA2-256(inputs/msg.txt)= d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592
$ openssl dgst -sha256 -r inputs/abc.txt                                   [both] dgst/sha256-r.txt
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad *inputs/abc.txt
$ openssl dgst -sha256 -c inputs/abc.txt                                   [both] dgst/sha256-c.txt
SHA2-256(inputs/abc.txt)= ba:78:16:bf:8f:01:cf:ea:41:41:40:de:5d:ae:22:23:b0:03:61:a3:96:17:7a:9c:b4:10:ff:61:f2:00:15:ad
$ openssl dgst -sha256 < inputs/abc.txt                                    [both] dgst/sha256-stdin.txt
SHA2-256(stdin)= ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
$ openssl dgst -sha256 -r < inputs/abc.txt                                 [both] dgst/sha256-stdin-r.txt
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad *stdin
$ openssl dgst inputs/abc.txt                                              [both] dgst/default.txt
SHA256(inputs/abc.txt)= ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
$ openssl dgst -sha1 -c -r inputs/abc.txt                                  [both] dgst/c-and-r.txt
a9993e364706816aba3e25717850c26c9cd0d89d *inputs/abc.txt
$ openssl dgst -shake256 -xoflen 32 inputs/empty.bin inputs/abc.txt inputs/msg.txt   [both] dgst/shake256-xoflen32.txt, second line
SHAKE-256(inputs/abc.txt)= 483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739
```

- Line format: `NAME(path)= hex` with one space after `=`, lowercase hex, newline. `-hex` is the default and prints the same. `-c` puts `:` between bytes. `-r` prints `hex *path`; `-r` wins over `-c`. On stdin the path is `stdin`. `-binary` writes the raw digest with no newline (`dgst/*-binary.bin`).
- NAME is the provider's canonical name, not what was typed: `-sha1` SHA1, `-sha224` SHA2-224, `-sha256` and `-SHA256` and `-sha2-256` SHA2-256, `-sha384` SHA2-384, `-sha512` SHA2-512, `-sha512-224` SHA2-512/224, `-sha512-256` SHA2-512/256, `-sha3-224` to `-sha3-512` SHA3-224 to SHA3-512, `-shake128` SHAKE-128, `-shake256` SHAKE-256. With no digest option the default is SHA-256 printed as `SHA256`.
- `-xoflen N` gives N bytes of SHAKE output. Without it SHAKE fails with exit 1 and nothing on stdout: `[3.5.10]` prints nothing at all, `[4.1.1]` prints only `<thread>:error:0308010C:digital envelope routines:inner_evp_generic_fetch:unsupported:crypto/evp/evp_fetch.c:476:Global default library context, Algorithm (dgst : 0), Properties (<null>)` (`dgst/shake128-no-xoflen.txt`). CHANGES.md (both): "SHAKE-128 and SHAKE-256 implementations have no default digest length anymore." `-xoflen` on SHA-256: `Length can only be specified for XOF`, exit 1. `-xoflen 0`: `dgst: Non-positive number "0" for option -xoflen`, then `dgst: Use -help for summary.`, exit 1.
- Options stop at the first file name; `dgst -sha256 abc.txt -out o.txt` digests `abc.txt`, then reports `-out: No such file or directory` and `o.txt: No such file or directory`.
- A missing file among several: the others are digested, stderr says `missing.txt: No such file or directory`, exit 1 (`errors/dgst-one-file-missing.txt`).
- Spot check against Python's `hashlib`: the `inputs/msg.txt` lines of `dgst/sha256.txt`, `dgst/sha3-256.txt` and `dgst/sha512-224.txt`, and the `inputs/abc.txt` line of `dgst/shake256-xoflen64.txt`, all matched.

## rand

Not deterministic, so there are no fixtures beyond the error cases; checked by hand `[both]` unless marked.

- `rand -hex N` prints 2N lowercase hex digits on one line however large N is (N = 10000 gave one 20000-character line), then `\n`. `[4.1.1]` `-n` drops the newline; `[3.5.10]` rejects it: `rand: Unknown option: -n`.
- `rand -base64 N` prints base64 in 64-character lines, each ending `\n` (N = 48 gives one 64-character line; N = 64 gives 64 then 24 with `==`). `-n` does not remove that newline.
- `rand N` writes N raw bytes. `N` takes suffixes `K`, `M`, `G`, `T` (binary, case-sensitive) and `max`; `4k` gives `Invalid size suffix k`, exit 1. `-hex 0` prints only `rand: Use -help for summary.` and exits 1.
- Options must come before N: `rand -hex 4 -out r.bin` gives `rand: Extra option: "4"`, `rand: Use -help for summary.`, exit 1.

## version

```
$ openssl version                                                          [4.1.1]
OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1 1 Dec 2026)
$ openssl version -a                                                       [4.1.1] version/version-a.txt
OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1 1 Dec 2026)
built on: Tue Dec  1 14:08:34 2026 UTC
platform: linux-x86_64
options:  bn(64,64)
compiler: gcc -fPIC -pthread -m64 -Wa,--noexecstack -Wall -O3 -DL_ENDIAN -DOPENSSL_PIC -DNDEBUG
OPENSSLDIR: "/home/linuxbrew/.linuxbrew/etc/openssl@4"
MODULESDIR: "/home/linuxbrew/.linuxbrew/Cellar/openssl@4/4.1.1/lib/ossl-modules"
Seeding source: os-specific
CPUINFO: <cpuinfo>
```

`-v -b -o -f -p -d -m -r -c` each print one of those lines (`version/version-<flag>.txt`); `options:` has two spaces after the colon. `[3.5.10]` adds an `ENGINESDIR: "..."` line after `OPENSSLDIR` in `-a` and accepts `-e` for it; `[4.1.1]` rejects `-e` with `version: Unknown option: -e`.

## Error behavior

The general shape, `[both]`: a failing command exits 1 (never another nonzero code in these cases). stderr carries zero or more human lines from the command, then the OpenSSL error stack, one entry per line as `<thread>:error:<8 hex code>:<library>:<function>:<reason>:<source file>:<line>:<extra>`. The thread number changes per process and the source line changes per release, so a CLI clone should match the exit code and the human lines, and treat the stack as informative. Unknown command: `Invalid command 'bogus'; type "help" for a list.`, exit 1.

First stderr line and exit code for each case in `errors/` (same in both unless marked):

| Case | Fixture | Exit | First stderr line |
|---|---|---|---|
| Missing key file for `pkey` | pkey-missing-file.txt | 1 | `Could not open file or uri for loading private key of key from missing.pem: No such file or directory` |
| Missing key file for `pkeyutl` | pkeyutl-missing-key.txt | 1 | `Could not open file or uri for loading private key from missing.pem: No such file or directory` (then `pkeyutl: Error loading key`) |
| Missing `-in` file for `pkeyutl` | pkeyutl-missing-input.txt | 1 | `Can't open "missing.txt" for reading, No such file or directory` |
| Missing file for `dgst` | dgst-missing-file.txt | 1 | `missing.txt: No such file or directory` |
| Truncated PEM key | pkey-truncated-pem.txt | 1 | 4.1.1 `Could not find or decode private key of key from errors/input-truncated.pem`; 3.5.10 `Could not find private key of key from errors/input-truncated.pem` |
| Truncated DER key | pkey-truncated-der.txt | 1 | same two wordings, no stack |
| Bad base64 in PEM | pkey-bad-base64.txt | 1 | same two wordings |
| Seed and key disagree | pkey-seed-mismatch.txt | 1 | same two wordings, then `explicit ML-DSA-44 private key does not match seed` |
| Public key where a private key is expected | pkey-public-as-private.txt | 1 | same two wordings |
| Private key with `-pubin` | (by hand) | 0 | none; the public half is used |
| Key of the wrong type for `-encap`, `-decap`, `-sign` | pkeyutl-encap-with-ml-dsa.txt, pkeyutl-decap-with-ml-dsa.txt, pkeyutl-sign-with-ml-kem.txt | 1 | `pkeyutl: Error initializing context` |
| Wrong seed length | genpkey-seed-length-*.txt | 1 | ML-KEM `genpkey: Error setting hexseed:00 parameter:`; ML-DSA `genpkey: Error generating ML-DSA-44 key`; SLH-DSA `genpkey: Error generating SLH-DSA-SHAKE-128f key` |
| Seed not hex | genpkey-seed-not-hex.txt | 1 | `genpkey: Error setting hexseed:zz parameter:` |
| Unknown `-pkeyopt` | genpkey-unknown-pkeyopt.txt | 1 | `genpkey: Error setting bogus:1 parameter:` |
| Unknown algorithm | genpkey-unknown-algorithm.txt | 1 | `Error initializing FOO context` |
| Unknown digest | dgst-unknown-digest.txt | 1 | `dgst: Unknown option or message digest: foo` |
| Unknown option, `pkey` | pkey-unknown-option.txt | 1 | `pkey: Unknown option or cipher: bogus` |
| Unknown option, `genpkey` alone | genpkey-unknown-option.txt | 1 | `genpkey: Use -help for summary.` (the only line) |
| Unknown option, `genpkey` with `-algorithm` | genpkey-unknown-option-with-algorithm.txt | 1 | `genpkey: Unknown option or cipher: bogus` |
| Unknown option, `pkeyutl`, `rand`, `list` | pkeyutl-, rand-, list-unknown-option.txt | 1 | `pkeyutl: Unknown option: -bogus` (likewise `rand:`, `list:`) |
| Unknown option, `dgst` | dgst-unknown-option.txt | 1 | `dgst: Unknown option or message digest: bogus` |

An unknown option is followed by `<cmd>: Use -help for summary.` in every command. `pkey`, `genpkey` and `dgst` treat an unknown option as a possible cipher or digest name, so a fetch error follows in their stacks. In `[4.1.1]` many `dgst` failures also carry a stray `inner_evp_generic_fetch ... Algorithm (dgst : 0)` stack line that `[3.5.10]` does not print.

## Differences between 3.5.10 and 4.1.1

All key, signature, ciphertext, shared-secret and digest bytes in the fixtures are identical, including the keys written under `retain_seed=no`. `diff -rq` of the two fixture folders lists only text, listing, error and version files. The differences:

1. Text dumps of key components: 16 bytes per line in 4.1.1, 15 in 3.5.10. Signature dumps (x509) 24 per line in 4.1.1, 18 in 3.5.10. Leading `00:` on integers with the top bit set (RSA modulus) dropped in 4.1.1; post-quantum octet strings never had it.
2. `-encopt output_formats:<list>` on `genpkey` and `pkey` exists only in 4.1.1, and there it overrides `retain_seed=no`. `retain_seed=no` drops the seed from the key in 3.5.10 (no `seed:` in `-text`) but keeps it in the key in 4.1.1 and only leaves it out of PKCS#8 output (`formats/ml-dsa-44-retain-seed-no-text.txt`).
3. Cipher options with DER output: 4.1.1 encrypts; 3.5.10 `genpkey` writes plaintext DER without warning, and 3.5.10 `pkey` refuses with `Error: Cipher options are supported only for PEM output`.
4. Load-failure wording: `Could not find or decode private key of key from X` (4.1.1) versus `Could not find private key of key from X` (3.5.10), with DECODER versus STORE error stacks.
5. Signing from stdin: `Error: unable to determine size of file '(null)' for oneshot operation` (4.1.1) versus `Error: unable to determine file size for oneshot operation` (3.5.10). 4.1.1 reads `-in` files through mmap for one-shot signing (openssl-pkeyutl(1) HISTORY).
6. `mu:1` with a wrong-length input: same first line, different stack (`ml_dsa_sign_internal:bad length` versus `EVP_DigestSign:provider signature failure`).
7. SHAKE without `-xoflen`: both exit 1 with no stdout; 3.5.10 prints nothing on stderr, 4.1.1 prints one fetch-error stack line. 4.1.1 adds that stray `(dgst : 0)` line to other `dgst` failures as well.
8. Listings: 4.1.1 adds `curveSM2MLKEM768` (KEM), `curveSM2` and `curveSM2MLKEM768` key managers, `CSHAKE-128`, `CSHAKE-256`, `ML-DSA-MU`, the `CSHAKE-KECCAK-*` aliases; moves RSA-PSS to the top of the key-manager list; drops the `Legacy:` section of `-public-key-algorithms`.
9. Options removed in 4.x: `-engine` everywhere, `-engine_impl` in `pkeyutl` and `dgst`, `ENGINE` as a `-keyform`/`-inform`, `version -e`. Added in 4.x: `-encopt`, `rand -n`, `dgst -hmac-env` and `-hmac-stdin`, `-macopt keyenv:`/`keyenvhex:`/`keyfile:`/`keystdin`.
10. `version -a`: 3.5.10 has an `ENGINESDIR` line.
11. Error-stack source line numbers differ throughout; 3.5.10 often adds an `i2d_provided:unsupported type` line on encoder failures.

## What could not be determined

- Whether `ml-kem.import_pct_type=fixed` changes anything visible from the CLI; a correct expanded key loads either way, and building an inconsistent `dk` that only the test catches was not tried.
- The exact rule behind `genpkey -bogus` printing only `Use -help for summary.` while `genpkey -algorithm ML-DSA-44 -bogus` names the option. Observed, not explained.
- Hybrid KEM `-encap`/`-decap`: the CLI cannot write or read hybrid key files, so their encapsulation output could not be recorded.
- Encrypted PKCS#8 bytes: salt and IV are always random and no option to fix them was found in the man pages, so only the structure is recorded.
- `rand` output bytes, by design.
- How `version -a` prints `-w` (Windows only) and the CPUINFO value on other machines (masked in the fixtures).

## Standards

- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST, August 2024.
- RFC 9881, Algorithm Identifiers for the Module-Lattice-Based Digital Signature Algorithm (ML-DSA), October 2025 (draft-ietf-lamps-dilithium-certificates-13).
- RFC 9909, Algorithm Identifiers for the Stateless Hash-Based Digital Signature Algorithm (SLH-DSA), December 2025 (draft-ietf-lamps-x509-slhdsa-09). Section 7: the PKCS#8 privateKey holds the raw 4n-byte key.
- RFC 9935, Algorithm Identifiers for the Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM), March 2026 (draft-ietf-lamps-kyber-certificates-11). Section 6: the private-key CHOICE; seed-only RECOMMENDED; section 4: raw `ek` in the BIT STRING, parameters absent.
- RFC 5208 and RFC 5958 (PKCS#8 and OneAsymmetricKey), RFC 5280 (SubjectPublicKeyInfo), RFC 7468 (PEM labels), RFC 8018 (PBES2, PBKDF2).
- RFC numbers, dates and final draft revisions were read from the IETF datatracker pages for each RFC; the RFC 9909 and RFC 9935 statements above were read from their RFC Editor text.
