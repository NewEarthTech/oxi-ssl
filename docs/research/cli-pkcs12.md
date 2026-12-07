# `pkcs12` as the oracles run it

Black-box behavior of `openssl pkcs12` in OpenSSL 4.1.1 that openssl-pkcs12(1) does not spell out, found by running the binary, and where oxi-ssl differs. `oxi-ssl` follows 4.1.1 (ADR 0005). Commands ran with `OPENSSL_CONF=/dev/null` and stdin from `/dev/null` in a copy of the corpus fixtures (`rust/app-cases/files/pkcs12/`, made by `pkcs12_fixtures` in `scripts/cli-cases.sh`). No OpenSSL source was read. How the files themselves are read and written, and where the PKCS #12 library differs, is `docs/research/pkcs12-oracle.md`; this note is the command layer, `crates/oxi-ssl-cli/src/commands/pkcs12.rs` and its `import`, `export` and `text` modules.

## The command line

- Options are read in order. `-keypbe` and `-certpbe` are looked up as they are read: `NONE`, or a short name, long name or dotted identifier with case significant (`AES-128-CBC` and `aes-128-cbc` work, `Aes-128-cbc`, `aes128` and `none` do not); anything else is `Unknown PBE algorithm X` and the usage hint, exit 1, even before a later `-help`. An unlisted option names the cipher keys are written with; a second one is `pkcs12: Multiple cipher or unknown options: -A and -B` at once. Once the options are read: a parameter is `Extra option: "P"` (`Extra (unknown) options: "A" "P"` after an unlisted one), then the `-rand` files load (`Can't load F into RNG`), then the cipher is looked up (`pkcs12: Unknown option or cipher: X`).
- `-iter` and `-macsaltlen` take a positive 32-bit integer. `-iter N` sets the encryption's and the MAC's count; `-noiter` sets the encryption's to 1, `-nomaciter` the MAC's; `-maciter` does nothing. `-nomac` drops the MAC and, where it stands, writes certificates in the clear as `-certpbe NONE` does, so `-descert -nomac` writes them in the clear and `-nomac -descert` with Triple DES; a later `-iter` or `-nomaciter` brings the MAC back.
- `-password` is `-passin` when reading and `-passout` with `-export`, and wins over either whatever the order.
- Warnings come next, in this order. Reading: `Warning: -X option ignored without -export` for `-inkey`, `-certfile`, `-passcerts`, `-chain`, `-untrusted`, the six trust options, `-name`, `-caname`, `-CSP`, `-LMK`, the last of `-keyex` and `-keysig`, any `-keypbe`, `-certpbe and -descert` when the certificates' encryption ends set to a scheme (not `NONE`), `-macalg`, `-iter and -noiter`, `-nomaciter` when the MAC count ends at 1 (so `-iter 1` says it too), `-nomac` when the MAC ends dropped and the certificates in the clear, and `-macsaltlen` when it ends other than 16. `-pbmac1_pbkdf2`, its digest, `-maciter`, `-jdktrust` and `-legacy` say nothing. Writing: `Warning: -X option ignored with -export` for `-info`, `-nomacver`, `-clcerts` and `-cacerts`, and `Warning: output encryption option -X ignored with -export` for a cipher option.
- Then `-twopass` with `-passin` or `-password` when reading (`-passout` or `-password` when writing) is `Option -twopass cannot be used with -passin or -password`, exit 1; then the passphrases (`Error getting passwords`), and when writing `-passcerts` (`Error getting certificate file password`).

## Reading

1. The file is read whole from `-in` or stdin (`Can't open "F" for reading, REASON`). DER and BER only: PEM, a certificate, a truncated or empty file, and on Unix a folder, get nothing but the error stack, exit 1, before any prompt.
2. The password is `-passin`, else `Enter Import Password:` asked once; with `-twopass`, `Enter MAC Password:` then `Enter Import Password:`. No answer is `Can't read Password`, exit 1.
3. With `-info`, the MAC: `MAC: DIGEST, Iteration N` and `MAC length: L, salt length: S`, the digest by OpenSSL's long name; for PBMAC1, `MAC: PBMAC1 using PBKDF2, Iteration N`, `Key length: K, Salt length: S` and `PBKDF2 PRF: NAME`, all from PBKDF2's parameters (RFC 9579 A.1 holds MacData iterations 1 and PBKDF2 iterations 2048; the oracle prints 2048). These print with `-nomacver` too.
4. Unless `-nomacver`, the MAC is checked: `Mac verify error: invalid password?`, exit 1. The password is tried as given, then for an empty one as absent, then for one outside ASCII in its legacy Latin-1 form, which prints `Warning: using broken algorithm` when it verifies (`-nomacver` tries no other form); the form that verifies decrypts the rest. With `-twopass` the import password decrypts, as given. A file with no MAC prints `Warning: MAC is absent!` (not with `-nomacver`) and is read anyway. A `-propquery` that leaves no algorithm to fetch fails an HMAC MAC with `Error verifying PKCS12 MAC; no PKCS12KDF support.` and `Use -nomacver if MAC verification is not required.`, and any encrypted part under `-nomacver`.
5. `-out` opens (`pkcs12: Can't open "F" for writing, REASON`), readable by its owner only whatever it holds; then the safes are walked in order. Any failure there is `Error outputting keys and certificates`, exit 1, after what came before it was written.

The walk. With `-info`, each safe is named on stderr as it is reached (`PKCS7 Data`, or `PKCS7 Encrypted data: SCHEME`) and each bag as it is met (`Key bag`, `Shrouded Keybag: SCHEME`, `Certificate bag`, `Secret bag`, `Safe Contents bag`). A scheme is `PBES2, PBKDF2, CIPHER, Iteration N, PRF NAME` (cipher and PRF by short name) or `LONG NAME, Iteration N` (`pbeWithSHA1And3-KeyTripleDES-CBC`); it is named before it is decrypted, so a scheme oxi-ssl does not decrypt is named too. `-noout` stands for `-nokeys -nocerts`.

- A key bag, unless `-nokeys`: its `Bag Attributes`, then for a shrouded one the key is decrypted (so a wrong `-nomacver` password fails after the attributes), then `Key Attributes` (the PrivateKeyInfo's own), then the key as PKCS #8 PEM: in the clear with `-noenc` or `-nodes`, else encrypted under `-passout` with the cipher option or AES-256-CBC (PBES2, HMAC-SHA-256, 2,048 iterations), else under `Enter PEM pass phrase:`, which refuses fewer than four bytes before asking `Verifying - Enter PEM pass phrase:` (`Verify failure` when they differ).
- A certificate bag, unless `-nocerts`: one with a `localKeyID` attribute (of any value) is a client certificate, shown unless `-cacerts`; one without is a CA certificate, shown unless `-clcerts`; with both neither shows. Its `Bag Attributes`, then for an X.509 certificate `subject=` and `issuer=` lines and the PEM. A certificate of another type (sdsiCertificate) prints its attributes alone.
- A secret bag, even with `-noout`: its `Bag Attributes` on stdout, `Bag Type: NAME` and `Bag Value: ` (no newline) on stderr, and the value on stdout as an attribute value prints.
- A safeContentsBag, even with `-noout`: its `Bag Attributes`, then its bags in place.
- A crlBag or a bag of unknown type: `Warning unsupported bag type: NAME` on stderr, nothing on stdout.

Attributes print as `HEADER: <No Attributes>`, or the header and each attribute four spaces in as `NAME: ` (long name, else dotted) and its values, one to a line with no indent after the first, or `<No Values>`. A BMPString prints the low byte of each character up to the first NUL byte (`clé ✓ ключ` prints `cl\xe9 \x13 :;NG`); a UTF8String its bytes up to a NUL; an OCTET STRING and a BIT STRING two upper-case hex digits and a space per octet (a BIT STRING's unused bits cleared, trailing zero octets kept, an empty OCTET STRING nothing); an OBJECT IDENTIFIER `LONG NAME (dotted)` or `undefined (dotted)`; any other universal type `<Unsupported tag N>`, and any other class `<Unsupported tag -3>`.

## Writing

In this order: `Nothing to export due to -noout or -nocerts and -nokeys` (exit 1; `-jdktrust` implies `-nokeys`); `Warning: -chain option ignored with -nocerts` whenever `-nocerts` is given, `-chain` or not; the key from `-inkey`, else `-in`, else stdin, in PEM only (`Could not find or decode private key from -inkey file from F`; a DER key fails so), its passphrase `-passin` or `Enter pass phrase for F:`; the certificates of `-in` (PEM, or one DER certificate; `Could not find or decode certificates from -in file from F`, `<stdin>` for stdin, which the key already read to its end); the first of them whose public key is the key's (`No cert in -in file 'F' matches private key`); `-untrusted` (`untrusted certificates`); with `-chain`, the trust store (`Error loading file F`) and the chain (`Error getting chain: TEXT`, the verify error's text), built from `-untrusted` alone, not from `-in` or `-certfile`; `-certfile` (`extra certificates from -certfile`), read even with `-nocerts`; the password, `-passout` or `Enter Export Password:` twice (`Verify failure`, then `Can't read Password`), after `Enter MAC Password:` twice with `-twopass`, any length; `-macalg` (`pkcs12: Unknown option or message digest: X` and the hint); the safes (`Error creating PKCS12 structure for F`, `(null)` with no `-out`, for a name that is not UTF-8 or leaves the Basic Multilingual Plane); the MAC (`Error creating PKCS12 MAC; no PKCS12KDF support?` and `Use -nomac or -pbmac1_pbkdf2 if PKCS12KDF support not available` for SHAKE; `Error creating PBMAC1` for a PBKDF2 digest it has no name for); and last `-out`, readable by its owner only.

The certificate that matches the key is the key's own: both get `-name` and a `localKeyID` of its SHA-1. Every other certificate follows in order: the rest of `-in`, then the chain's beyond the key's own that are not already among them, then `-certfile`'s, duplicates kept; `-caname` names them in that order. With `-nokeys`, or `-jdktrust`, there is no key: every certificate of `-in` is one of the others, `-name` names nothing, and `-chain` builds from the first of them. With `-nocerts`, `-in`'s certificates are not read. `-jdktrust` marks every certificate with the object a name or dotted identifier gives, and nothing for a name it does not know. Without `-keypbe`, the key is encrypted with PBES2 over AES-256-CBC, or Triple DES under `-legacy`; without `-certpbe` or `-descert`, the certificates with AES-256-CBC, or RC2-40 under `-legacy`; the MAC is HMAC over SHA-256, or SHA-1 under `-legacy`, with a 16-byte salt and `-iter`'s count. With `-nomac -keypbe NONE -certpbe NONE` nothing is drawn at random, which is how the corpus records exports.

## Agreement

| What | 4.1.1 | 3.5.10 |
| --- | --- | --- |
| corpus cases (`rust/app-cases/pkcs12-*`), recorded from 4.1.1 and replayed by `corpus.rs` | 346/346 | 330/346; 16 where the oracles differ (the `-help` text, 3.5.10's default MAC salt of 8 bytes, and its wording for a key or certificate file that does not load) |
| oxi-ssl writes, the oracle reads, against 4.1.1's file of the same command line (`cli_pkcs12.rs`) | 65/67, 2 limits | 65/67, 2 limits |
| the oracle writes, oxi-ssl reads, against the oracle's own reading | 65/67, 2 limits | 65/67, 2 limits |
| keys written encrypted (`-passout`, default cipher and `-aes128`), decrypted by the other side's `pkey` | 76/76 | 76/76 |
| a file on stdin reads as from `-in` | 1/1 | 1/1 |

The round trips cover all 19 key types at the defaults, and P-256 and ML-DSA-44 under each of 24 command lines: `-legacy` (alone, with `-descert`, with `-nomac`), `-keypbe NONE -certpbe NONE`, `-nomac`, `-pbmac1_pbkdf2` (and over SHA-512 with `-macalg sha384`), `-macalg` SHA-512, SHA3-256 and SHA-1, `-iter 4096`, `-noiter -nomaciter`, `-macsaltlen 8`, `-descert`, the Triple DES schemes, AES-128 and AES-192, `-chain`, `-name` and `-caname`, `-CSP`, `-LMK`, `-keyex`, `-keysig`, `-jdktrust` and `-twopass`. The limits are `-legacy` alone, whose RC2-40 certificates oxi-ssl neither writes nor reads. 32 lines of `pending.jsonl` are the places oxi-ssl differs, below.

## Mutations

80 one-line mutants of the command, each run against `cargo test -p oxi-ssl-cli --test corpus` in a copy of the tree whose corpus holds the 346 pkcs12 cases (the others cannot reach this code), then, when it survived, the module's unit tests and `cli_pkcs12.rs` with both oracles. All 80 are killed.

| Group | Mutants | Killed by |
| --- | --- | --- |
| each option the command reads | 27 | corpus 25; `cli_pkcs12.rs` 2 (`-legacy`, `-noiter`, whose effects are random) |
| the command line's rules: PBE names, warnings, `-rand`, `-twopass`, `-password` | 10 | corpus |
| reading: decoding, prompts, the MAC and its warnings, the password form, the walk, each bag kind, the exit | 17 | corpus |
| printing: attribute values, the MAC and scheme lines | 10 | corpus 9; unit test 1 (a BIT STRING's unused bits) |
| writing: load order, the key's certificate, the chain, `-certfile`, `-jdktrust`, prompts, the MAC and scheme defaults, `-legacy` | 16 | corpus 8; `cli_pkcs12.rs` 7; unit test 1 |

The first run left two survivors: the legacy password form deciding the decryption (now `pkcs12-legacy-password`, which found the oracle's `Warning: using broken algorithm`), and a friendly name that is not UTF-8 (a unit test, since an argument that is not UTF-8 cannot be a case).

## Speed

`cli_pkcs12.rs`'s ignored `export_and_parse_speed`, on the release build, with a load average of 34 to 42: the least of 20 interleaved runs of exporting a P-256 key with its two-certificate chain at the defaults, of parsing that file with `-noenc`, and of `version` alone, which is process start-up.

| | export | parse | start-up |
| --- | --- | --- | --- |
| oxi-ssl | 10.7 ms | 8.0 ms | 5.5 ms |
| 4.1.1 | 10.8 ms | 10.8 ms | 5.6 ms |
| 3.5.10 | 10.7 ms | 10.7 ms | 5.6 ms |

Past start-up, both an export and a parse are three key derivations of 2,048 iterations (the MAC's through appendix B, the key's and the certificates' through PBKDF2) and the key's encoding, the same work in each binary: 5.2 ms of export in all three, and 2.5 ms of parse in oxi-ssl to the oracles' 5.1 to 5.2 ms. Why the oracles' parse takes longer was not traced.

## Differences, each with its rule

Each has a line in `rust/app-cases/pending.jsonl` with its reason, except where it says the corpus cannot hold it.

| Where | oxi-ssl | 4.1.1 | Rule |
| --- | --- | --- | --- |
| `-keyex`, `-keysig` | key usage `03 02 04 10`, `03 02 07 80` | `03 02 00 10`, `03 02 00 80` | KeyUsage is a named bit list, which DER writes without its trailing zero bits (X.690 11.2.2); both print and read either as `X509v3 Key Usage: 10` and `80` |
| an attribute SET out of DER order | printed in DER order | printed in the file's order | the library reads a safe's BER through `ber_to_der`, which sorts each SET OF (X.690 11.6); asn1parse -genconf sorts too, so no fixture holds one |
| an attribute value malformed for its type (an odd-length BMPString, an empty BIT STRING) | printed | the safe fails, `Error outputting keys and certificates` | the library keeps attribute values as read; seen by hand, not in the corpus |
| the SM3 MAC | refused when the file is read, even with `-nomacver` | read | oxi-ssl-hash has no SM3 |
| PBES2 over Triple DES, Camellia or ARIA | the info line, then `Error outputting keys and certificates` | read | the library's PBES2 decrypts AES-CBC only |
| RC2, RC4, DES and PBES1, with `-legacy` | `Error outputting keys and certificates`, as 4.1.1 without `-legacy` | read | the legacy provider's ciphers are not implemented |
| RFC 9579 A.6, a PBMAC1 key length of 0 | refused with no `-info` lines | the MAC lines, then the error stack | `Pfx::from_der` refuses the MacData before anything prints |
| `-export -legacy` | `pkcs12: -legacy encrypts certificates with RC2-40-CBC, ...`, exit 1 | certificates under RC2-40 | as above; `-legacy -descert` and `-legacy -nomac` work |
| `-keypbe`, `-certpbe` other than `NONE`, the Triple DES schemes and AES-CBC | `Unknown PBE algorithm X` | written | the library writes no other scheme |
| an output cipher other than AES-CBC (`-des3`, `-camellia256`, `-aes-256-gcm`) | `Unknown option or cipher` | keys written under it | `keys::write::cipher`, as in `pkey` |
| `-macalg sm3`; PBMAC1 over HMAC-MD5, RIPEMD-160 or BLAKE2 | unknown digest; `Error creating PBMAC1` | written | no SM3; the PBKDF2 PRFs are SHA-1, SHA-2 and SHA-3 |
| a `-certfile` that is PKCS #12, opened with `-passcerts` | `Could not find or decode extra certificates` | its certificates, with their friendly names | PEM and DER certificates only |
| `-provider legacy` | cannot load | loads | no legacy provider |
| `-propquery` matching no provider, with a PBMAC1 file | fails at the first encrypted safe | the MAC lines, then exit 0 with nothing more | seen by hand; not recorded |
| `-writerand` | writes random bytes | writes random bytes | no recording can hold them |
| iterations, size, bags, nesting | refused past the library's `Limits` | no limit | `docs/research/pkcs12-oracle.md` |

## Not here

- `-legacy`'s RC2 certificate encryption and the legacy schemes on reading (above).
- `-passcerts` is read and checked (`Error getting certificate file password`) but opens nothing, as oxi-ssl reads no PKCS #12 certificate files.
- `-provider` other than `default` and `base`, and `-provider-path`, which oxi-ssl takes and ignores.
- A public-key integrity or privacy mode file (signed or enveloped authSafe or safes): the library refuses it; not compared.
- A file on stdin in the corpus: a case's stdin holds text, so `cli_pkcs12.rs` reads one from stdin with both binaries instead.
