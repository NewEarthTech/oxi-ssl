# `genpkey`, `pkey`, `pkeyutl`, and `dgst -sign` as the oracles run them

Black-box behavior of `openssl` 4.1.1 for the key commands, found by running the binary, and where 3.5.10 differs. `oxi-ssl` follows 4.1.1 (ADR 0005). `docs/research/key-formats.md` covers the key files themselves and `docs/research/cli-dgst-rand.md` the rest of `dgst`; this file adds what the key commands needed. Commands ran with `OPENSSL_CONF=/dev/null` in a copy of the corpus fixtures (`rust/app-cases/files/keys/`, made by `key_fixtures` in `scripts/cli-cases.sh`), so `keys/ML-DSA-44.pem` and the like below are those files. Every 4.1.1 behavior below has a case in `rust/app-cases/` unless it says otherwise, and every refusal of oxi-ssl's that differs from the oracle has a line in `rust/app-cases/pending.jsonl` with its reason.

## Differences between 3.5.10 and 4.1.1

Replaying the corpus with the 3.5.10 binary passes 798 of 964 cases (`rust-anything app replay . --build /home/linuxbrew/.linuxbrew/Cellar/openssl@3/3.5.10/bin/openssl`). Of the 548 key cases, 130 fail, in the groups below and in three more since the fix round: 3.5.10 lists an `engine` format (`must be one of:  pem der b64 pkcs12 smime engine msblob nss text http pvk`, and `pem der engine` for `pkeyutl -peerform`), takes `-e` in `version`, and refuses `pkeyutl -keyform TEXT`.

| 4.1.1 | 3.5.10 | Cases | Command |
|---|---|---|---|
| A `-text` dump prints 16 bytes a line | 15 bytes a line | 95 | `openssl pkey -in keys/ED25519.pem -text_pub -noout` |
| An EC dump starts `Public-Key: (256 bit field, 128 bit security level)` | `Public-Key: (256 bit)` | 9 of those 95 | `openssl pkey -in keys/P-256.pem -text_pub -noout` |
| `Could not find or decode private key of key from F` | `Could not find private key of key from F` | 10 | `openssl pkey -in keys/garbage.pem` |
| `-encopt` sets encoder parameters | Unknown: `genpkey: Extra (unknown) options: "encopt" "output_formats:seed-only"` | 8 | `openssl genpkey -algorithm ML-DSA-44 -encopt output_formats:seed-only` |
| `pkey -outform DER` writes an EC key as PKCS #8 | As a SEC 1 ECPrivateKey | 3 | `openssl pkey -in keys/P-256.pem -outform DER -out key.der` |
| `genpkey -verbose` prints `Generating ML-KEM-512 key` | Prints nothing | 1 | `openssl genpkey -algorithm ML-KEM-512 -verbose -out key.pem` |
| `pkey -traditional` with no private key output warns `Warning: -traditional is ignored with no private key output` | Silent | 1 | `openssl pkey -in keys/ED25519.pem -traditional -pubout` |
| A one-shot signature over stdin: `Error: unable to determine size of file '(null)' for oneshot operation` | `Error: unable to determine file size for oneshot operation` | 1 | `openssl pkeyutl -sign -inkey keys/ML-DSA-44.pem < keys/msg.txt` |
| `-provparam ml-dsa.retain_seed=no` drops the seed from the key file but `-text` still dumps it | The dump leaves it out too | 1 | `openssl genpkey -algorithm ML-DSA-44 -pkeyopt hexseed:00...1f -provparam ml-dsa.retain_seed=no -text` |

The PEM and DER encodings of every key, ciphertext, and deterministic signature are the same in both. `crates/oxi-ssl-conformance/tests/cli_keys.rs` passes against both, reading back the SEC 1 DER 3.5.10 writes for EC keys.

## genpkey

- `-algorithm` takes a name, an alias, or an OID from `openssl list -public-key-algorithms`, in any case: `ML-DSA-65`, `ml-dsa-65`, `MLDSA65`, `id-ml-dsa-65`, `2.16.840.1.101.3.4.3.18`. An unknown one gives `Error initializing ML-KEM-999 context`, exit 1, with no command prefix. No `-algorithm` prints only `genpkey: Use -help for summary.`.
- The command line is read whole first. The one option the table does not list is held as a cipher name; a second gives `genpkey: Multiple cipher or unknown options: -bogus and -other`, a parameter gives `genpkey: Extra option: "extra"`, or `genpkey: Extra (unknown) options: "bogus" "extra"` when an unlisted option came too. A held name that is not a cipher fails after the `-pkeyopt`s: `genpkey: Unknown option or cipher: bogus`. A malformed `-provparam` fails as it is read: `genpkey: malformed '-provparam' option value: 'x'`.
- Each `-pkeyopt NAME:VALUE` is set in order, and the first the key type refuses gives `genpkey: Error setting OPT parameter:` quoting the whole option, exit 1. A value with no colon is refused.
- Seeds, `hexseed:` or `seed:` (the text's bytes): ML-KEM takes exactly 64 bytes when it is set. ML-DSA takes at most 32 and SLH-DSA at most 96 when set, and fail at generation unless the length is the set's (32; 3n): `genpkey: Error generating ML-DSA-44 key`. An empty ML-DSA or SLH-DSA seed makes a random key; an empty ML-KEM seed is refused. Bad hex (`zz`, an odd digit) is refused when set. Classical keys take no seed.
- EC: `group:` or `ec_paramgen_curve:` names the curve, `prime256v1`, `secp384r1`, or `secp521r1` in any case, or `P-256`, `P-384`, `P-521` as written (`p-256` is unknown). An unknown name is taken and fails at generation with `genpkey: Error generating EC key`, as does no curve; the last one wins. `ec_param_enc:` and `encoding:` take `named_curve`; `explicit` writes explicit parameters (pending: not implemented); anything else fails at generation. `point-format:` takes `uncompressed`, `compressed`, or `hybrid` and changes nothing for a new key, which is written uncompressed; anything else fails at generation. `ec_point_format:` is refused when set.
- Then, in order: `-verbose` prints `Generating NAME key` with the name as typed; a key that cannot be made gives `genpkey: Error generating NAME key`; an encoder parameter with no value gives `Missing encoder option value: output_formats` and `Error writing key(s)`, exit 1.
- `-outpubkey` is written in the `-outform` format, mode 0600 like `-out`. A file that cannot be opened gives `genpkey: Can't open "missing/pub.pem" for writing, No such file or directory` and `Error writing to outpubkey: 'missing/pub.pem'. Error: No such file or directory`, and the exit code stays 0; `-out` behaves the same, the key going nowhere.
- `-text` appends the dump to the key, in the file with `-out`, after the DER with `-outform DER`.

## pkey

- Read first, as in `genpkey`: an unlisted option, a parameter, `-text` with `-text_pub` (`Warning: The -text option is ignored with -text_pub`), and `-traditional` with no private key written (`Warning: -traditional is ignored with no private key output`). `-pubin` implies `-pubout`.
- Then the key is read. A missing file gives `Could not open file or uri for loading private key of key from F: No such file or directory`, and so does any file that does not open, with its reason, except one the user may not read, which gets no reason: `Could not open file or uri for loading private key of key from F`. A folder, and a file holding no private key, give `Could not find or decode private key of key from F`; with `-pubin`, `... of Public Key from F`. From stdin with `-pubin`, only public keys are read. A private key file read with `-pubin` gives its public key. `-in -` names a file called `-`, not stdin.
- Key files may be BER, as RFC 5958 asks readers to allow: both oracles read a PrivateKeyInfo or SubjectPublicKeyInfo with long-form or indefinite lengths and constructed strings (`docs/research/key-formats.md`, "BER key files"), and so does every command here, which rewrites a key as DER before it reads it. The fixtures `keys/ber-c14.der` to `ber-c25.der` and `ber-c19.pem` are one such key each way.
- An EC key may also be a SEC 1 ECPrivateKey (RFC 5915): a PEM block labelled `EC PRIVATE KEY`, which `ec` writes, or its DER, which `ec -outform DER` and 3.5.10's `pkey -outform DER` write. Every command reads it, through `PrivateKey::from_sec1_der`, wherever it reads a PKCS#8 key: PEM only with `-inform PEM`, DER only with `-inform DER`, either with no format. `pkey` writes it back as PKCS#8, as the oracle does; writing SEC 1 (`-traditional`) is pending.
- Reading an ML-KEM key held only in its expanded form runs a pairwise test that draws a random message. When the generator fails there, every key command reports the key as unreadable, `Could not find or decode private key of key from F` (`pkeyutl`: `Could not find or decode private key from F` and `pkeyutl: Error loading key`), exit 1, and oxi-ssl does the same. Checked by running both binaries under `strace -e inject=getrandom:error=EIO` on a key written with `genpkey -algorithm ML-KEM-512 -encopt output_formats:priv-only`; no case, since the corpus cannot make the generator fail.
- Then `-out` is opened, mode 0600 when a private key or its private text is written. `-check` and `-pubcheck` print `Key is valid`; oxi-ssl refuses an inconsistent key when it reads it, so every key it reads is valid (pending: the oracle reads an SLH-DSA key whose root does not match its seeds and says `Key is invalid` only under `-check`).
- `-text` or `-text_pub` with `-outform DER` and no `-noout` gives `Error: Text output cannot be combined with DER output`, exit 1.
- `-traditional` with a private key written fails with exit 1 and no message for the post-quantum keys; for EC it writes SEC 1 (pending).
- Dumps: a `NAME Private-Key:` or `NAME Public-Key:` header, then each component as a label line and four-space-indented lines of 16 colon-separated hex bytes, the last line without its colon. ML-KEM: `seed`, `dk`, `ek`. ML-DSA: `seed`, `priv`, `pub`. SLH-DSA: `priv`, `pub`. X25519, X448, ED25519, ED448: `priv`, `pub`. EC: `Private-Key: (256 bit field, 128 bit security level)` (384/192, 521/256), `priv` at the order's length, `pub` as the key's point in the form it was read in, then `ASN1 OID: prime256v1` and `NIST CURVE: P-256`.

## pkeyutl

- Usage, in order: no `-inkey` (`pkeyutl: no private key given (-inkey parameter).`), `-peerkey` without `-derive`, `-derive` without `-peerkey` (`pkeyutl: missing -peerkey option for -derive operation.`), `-rawin` or `-digest` outside `-sign` and `-verify`, each with the usage hint. `-verify` without `-sigfile` gives `pkeyutl: No signature file specified for verify`. The last operation named wins; `-sign` is the default.
- `-sign` or `-derive` with `-pubin` gives `A private key is needed for this operation` before the key is read. A key that does not load ends with `pkeyutl: Error loading key`, after the error stack. A key type that cannot do the operation, or `-decap` with a public key, gives `pkeyutl: Error initializing context`. `-digest` with a key that signs the message itself gives `pkeyutl: -digest (prehash) is not supported with ED25519`.
- Each `-pkeyopt` the operation refuses gives `pkeyutl: Can't set parameter "OPT":`. Integers are decimal or `0x` hex with an optional `-`, and anything after the digits is ignored (`1x` is 1, `010` is 10). ML-DSA and SLH-DSA take `context-string`/`hexcontext-string` (at most 255 bytes), `message-encoding` (0 signs M′ as given), `deterministic`, and `test-entropy`/`hextest-entropy` (exactly 32 bytes for ML-DSA, n for SLH-DSA; it wins over `deterministic`); ML-DSA also takes `mu` (the input is a 64-byte μ; another length fails at the operation with `Public Key operation error`). ML-DSA signs deterministically only for `deterministic:1`; the other switches are on for every value but 0 and -1. `-verify` takes the same parameters, the entropy length check included.
- EdDSA takes `instance` and the context string. The instance names `Ed25519`, `Ed25519ctx`, `Ed25519ph`, `Ed448`, and `Ed448ph`, in any case, are all accepted for both curves; the other curve's names sign as the pure variant. Ed25519 with a context string, and Ed25519ctx without one, fail at the operation with `Public Key operation error`; a signature verified that way gives `Signature Verification Failure`. Ed448 takes a context in the pure variant. Every other parameter is refused.
- Signing and verifying read the input in one shot: stdin gives `Error: unable to determine size of file '(null)' for oneshot operation`, or `'-'` for `-in -`, and anything but a regular file (`/dev/null`, a folder) `Error: failed to use memory-mapped file`. An empty file signs. `-verify` prints `Signature Verified Successfully`, or `Signature Verification Failure` with exit 1.
- ECDSA signs a digest. Without `-rawin` or `-digest` the input is that digest. With either, the input is the message: it streams from a file of any kind or from stdin, so no one-shot rule applies, through SHA-256 or the digest `-digest` names (any name, alias, or OID `dgst` takes), and the key signs or verifies that digest. An unknown digest or an XOF gives `pkeyutl: Error initializing context` before any `-pkeyopt` is set. Input that cannot be read (a folder) gives `Error reading raw input data`, then `Public Key operation error` for `-sign`, or `Signature Verification Failure` and exit 1 for `-verify`. `-pkeyopt nonce-type:1`, deterministic ECDSA, and `-digest md5` are pending.
- KEM: `-encap` writes the ciphertext to `-out` and needs `-secret` (`KEM-based shared-secret derivation requires the '-secret <file>' option`, after `-out` is created). `-decap` writes the secret to `-secret`, or to `-out` alone; both give `pkeyutl: Decapsulation produces only a shared secret and no output. The '-out' option is not applicable.`. The secret file is mode 0600, and so is `-out` for `-decap`. `hexikme` must be 32 bytes for `-encap`; `-decap` takes any length. A ciphertext of the wrong length gives `Public Key operation error`. `-in -` reads the ciphertext from stdin.
- `-derive`: the peer key is read before any `-pkeyopt`, and `-in` is not opened. A peer of another type gives `Type of peer public key: X448 does not match type of private key: X25519` and `pkeyutl: Error setting up peer key`; an EC peer on another curve gives only the second line; a missing peer file gives `Error reading peer key F` before it.
- `-hexdump` prints `%04x - `, sixteen bytes with a `-` after the eighth whenever the eighth is printed, three spaces for each missing byte, two spaces, and the printable ASCII.

## dgst -sign, -verify, -prverify

- Checked in order: `-verify` without `-signature` (`No signature to verify: use the -signature option`), the `-out` file, a MAC too (`MAC and signing key cannot both be specified`), the key, a digest named or a key that cannot sign (`Error setting context`), each `-sigopt` (`Signature parameter error "OPT"`), `-xoflen`, the signature file (`Error opening signature file F`; empty: `Error reading signature file F`), and the input, which must be stdin or a regular file. More than one file gives `dgst: Can only sign or verify one file.` before anything else.
- ML-DSA, SLH-DSA, and EdDSA keys sign the message itself, so naming a digest fails. A signature prints raw, or with `-hex` as `ML-DSA-44(keys/msg.txt)= hex`, `(stdin)= hex` for stdin; `-c` and `-r` as for digests. `-verify` prints `Verified OK`, or `Verification failure` with exit 1. `-signature` without `-verify` gives `Error verifying data`.

## `-` for stdin and stdout

Every output option but `-writerand` takes `-` for stdout: `-out` of every command, `genpkey -outpubkey`, and `pkeyutl -secret`. `genpkey -out - -outpubkey -` prints the public key, then the private key. Of the input options only `pkeyutl -in` takes `-` for stdin. `pkey -in -`, `-inkey -`, `-peerkey -`, `-sigfile -`, `dgst -sign -`, `-signature -`, `-macopt keyfile:-`, `-rand -`, and a `dgst` file named `-` after `--` all name a file called `-`, and `-writerand -` writes one, mode 0600. Each has a case.

## Format names

A format option's value is read by its first letter, as the oracle reads it. Any word starting with `d` or `D` is DER. A word starting with `s`, `t`, `h`, `m`, or `1` names S/MIME, text, HTTP, MSBLOB, or a format the oracle does not name in its lists. `p` and `pem`, `p12` and `pkcs12`, `pvk`, `b`, `b64` and `base64`, and `nss` are spelled exactly, all in lower or all in upper case: `Pem`, `Pkcs12`, and `Pvk` are refused. A refused value gives `X: Invalid format "V" for option -O` and the usage hint, after a first line that depends on the value: `X: Bad format "V"` for most words, `X: Bad format "V"; must be one of:  ...` for a word starting with `n` and for a format the option does not take, and no first line for a word starting with `b`. `-inform`, `-keyform`, and `-peerform` take every format and list `pem der b64 pkcs12 smime msblob nss text http pvk`; `-outform` takes PEM and DER and lists `pem der`. Reading a key, S/MIME, base64, text, HTTP, NSS, PKCS#12, and the `1` format read PEM or DER, as with no format, and MSBLOB and PVK, which oxi-ssl does not read, decode nothing, as the oracle decodes nothing from a PEM or DER file in them.

## Write failures, a deliberate difference

The oracle exits 0 when it cannot write its output: `genpkey -out /dev/full` says nothing and loses a newly generated private key, and `pkey -out /dev/full`, `dgst -out /dev/full`, `pkeyutl -out` and `-secret /dev/full`, and output to a full stdout do the same. Only `rand` exits 1, with its error stack alone. oxi-ssl does not copy that. When a write fails, every command prints `COMMAND: Can't write to "FILE", REASON` (or `to stdout`) and exits 1; `genpkey` still writes `-out` when `-outpubkey` fails. A file that does not open is reported as the oracle reports it, and `genpkey` still exits 0 then, as the oracle does: the oracle says why there, and the corpus records it. `pending.jsonl` holds the `/dev/full` lines with this reason, and `crates/oxi-ssl-cli/tests/files.rs` checks them on Linux.

## Integer options

- `dgst -xoflen`, the only integer option in these commands, reads its value as C's `strtol` does in base 0 on a 64-bit `long`: leading white space (space, tab, newline, vertical tab, form feed, carriage return), an optional `+` or `-`, then `0x` or `0X` and hex digits, a `0` and octal digits, or decimal digits, which must run to the end of the value. So ` 5`, `+5`, and `  +7` are 5 and 7, `010` is 8, `0x10` and ` 0x10` are 16, and `0x00000000000000000010` is 16. `5 `, `5` followed by a newline, `-`, `+`, an empty value, `1e3`, and a non-ASCII digit do not parse.
- A value that does not parse, or does not fit in 64 bits, gives `Can't parse "V" as a hexadecimal number` when the value itself starts with `0x` or `0X`, `as an octal number` when it starts with `0`, and `as a number` otherwise, so ` 0x1g`, `-0x1g`, and `+08` say `as a number`. A value that fits in 64 bits but not in 32 gives `Value "V" outside integer range` (`2147483648`, `0x80000000`, `9223372036854775807`, `-9223372036854775808`); `9223372036854775808` and `0x8000000000000000` do not parse. A value of zero or less, `-0`, `00`, `0x0`, and `-0x10` included, gives `Non-positive number "V" for option -xoflen`.
- 3.5.10 reads `010` and `000000000000000000000000010` as 10, and exits 1 with no message on `0x10`, `0X0F`, `+0x0a`, ` 0x10`, and `0x00000000000000000010`; its refusals match 4.1.1's. Seven `dgst-xoflen-*` cases fail against it for this.

## list

- `-public-key-algorithms`, `-signature-algorithms`, and `-kem-algorithms` with `-select` name one algorithm by any of its names. A selection that matches nothing prints ` -`. Several sections are separated by a blank line, and so are `-commands` and `-digest-commands`. `-signature-algorithms` lists EdDSA first, then `ECDSA @ default`, then the rest. The full tables, and `-kem-algorithms` for X25519, X448, and EC (DHKEM), list algorithms oxi-ssl does not implement and stay pending.

## Where oxi-ssl differs on purpose or for now

Each has a line in `rust/app-cases/pending.jsonl`.

- Encrypted keys and ciphers (`-aes256`, `-pass`, `-passin`, `-passout`) and RSA wait for M3b part 2. So do `-encrypt` and `-decrypt`.
- `dgst -sign` with an EC key, which the oracle signs over the digest it computes, is refused with `Error setting context`.
- Deterministic ECDSA through `-pkeyopt nonce-type:1`, and `-digest md5`: the library signs by RFC 6979, but `pkeyutl` does not take the parameter yet, and MD5 is not implemented.
- Elliptic curves other than P-256, P-384, and P-521 (`group:secp256k1`, `P-224`, `brainpoolP256r1`).
- An EC private key whose public point does not match its scalar is refused when it is read; the oracle reads it and only `-check` calls it invalid, as for the SLH-DSA key whose root does not match its seeds.
- `dgst -passin`, `-d`, and `-propquery` are refused as unknown digests; the oracle ignores `-passin` without a key.
- DHKEM (`-encap` with X25519, X448, or EC; `-kemop`), `-kdf`, `-rev`, `-asn1parse`, `-certin`, parameter generation, explicit EC parameters, `-ec_conv_form`, `-ec_param_enc`, `-traditional` for EC, property queries, and the provider options are not implemented.
- The oracle reads `0x-1`, `--1`, and `-0x-1` as integers; oxi-ssl refuses them.

## Speed

Wall time of one command, the median of 21 runs pinned to one core (`taskset -c 5`), load average 7.4 of 16 threads, with oxi-ssl's release build and the 4.1.1 binary over the corpus fixtures. Starting the process alone (`version`) takes 3.6 ms for oxi-ssl and 5.2 ms for openssl.

| Set | Command | oxi-ssl ms | openssl ms |
|---|---|---|---|
| ML-KEM-768 | genpkey | 2.89 | 8.12 |
| ML-KEM-768 | pkeyutl -encap | 3.35 | 7.82 |
| ML-KEM-768 | pkeyutl -decap | 3.10 | 6.92 |
| ML-DSA-65 | genpkey | 2.80 | 5.42 |
| ML-DSA-65 | pkeyutl -sign | 3.00 | 7.64 |
| ML-DSA-65 | pkeyutl -verify | 3.45 | 5.56 |
| SLH-DSA-SHA2-128f | genpkey | 3.50 | 5.45 |
| SLH-DSA-SHA2-128f | pkeyutl -sign | 31.41 | 12.51 |
| SLH-DSA-SHA2-128f | pkeyutl -verify | 4.67 | 6.46 |

`openssl speed -seconds 2` on the same core gives the operations alone: ML-KEM-768 keygen 0.038 ms, encaps 0.031 ms, decaps 0.045 ms; ML-DSA-65 keygen 0.098 ms, sign 0.238 ms, verify 0.071 ms; SLH-DSA-SHA2-128f keygen 0.254 ms, sign 5.75 ms, verify 0.356 ms. oxi-ssl's library signs SLH-DSA-SHA2-128f in 27.3 ms on one core (`crates/oxi-ssl-conformance/tests/slh_dsa_speed.rs`, run next to `openssl speed` at 5.9 ms), so the slow SLH-DSA signature is the algorithm crate's, not the command's.
