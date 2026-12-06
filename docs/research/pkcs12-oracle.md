# PKCS #12 against the oracles

What OpenSSL 4.1.1 and 3.5.10 write and read as PKCS #12 (RFC 7292, RFC 9579 for PBMAC1), found by running the binaries with `OPENSSL_CONF=/dev/null` and `</dev/null`, and what `oxi_ssl_pkcs::pkcs12` does about each. `[both]` marks behavior the two versions share. The fixtures are `crates/oxi-ssl-conformance/vectors/oracle/<version>/pkcs12/` (`scripts/pkcs12-fixtures.sh`), checked by `pkcs12_fixtures.rs`, `pkcs12_oracle.rs`, and `pkcs12_robustness.rs`.

## What `pkcs12 -export` writes

- The authenticated safe holds the certificates first, in one `encryptedData` (or `data` with `-certpbe NONE`), then the key in a `data` safe of its own, as a `pkcs8ShroudedKeyBag` (or a `keyBag` with `-keypbe NONE`) `[both]`.
- 4.1.1's defaults: PBES2 with PBKDF2, HMAC-SHA-256, 2,048 iterations, a 16-byte salt, and AES-256-CBC with a 16-byte IV, for the certificates and the key alike; a MAC of HMAC-SHA-256 keyed through appendix B, 2,048 iterations, and a 16-byte salt. 3.5.10 draws an 8-byte MAC salt (the man page: the default changed from 8 to 16 in 3.6). `-descert` and `PBE-SHA1-3DES` or `PBE-SHA1-2DES` draw an 8-byte salt `[both]`.
- The leaf certificate gets the `-name` friendlyName and a localKeyID holding the SHA-1 of its DER; each other certificate gets the next `-caname` and no localKeyID; the key gets the same name and localKeyID, the `-CSP` name, the `-LMK` attribute with an empty SET of values, and under `-keyex` or `-keysig` a key usage attribute (BIT STRING 0x10 or 0x80) among its PKCS #8 attributes `[both]`.
- `-name` and `-caname` are read as UTF-8 and written as a BMPString; a character outside the BMP is refused ("ASN1_mbstring_ncopy:illegal characters"), and bytes that are not UTF-8 too ("invalid utf8string") `[both]`. `-CSP` is written one byte per character (`é` becomes `00 C3 00 A9`) `[both]`. `-info` prints a BMPString one low byte per character.
- `-jdktrust anyExtendedKeyUsage` implies `-nokeys` and puts Java's trusted key usage attribute (2.16.840.1.113894.746875.1.1, the usage OIDs) on every certificate, with no localKeyID `[both]`.
- `-iter N` sets the encryption and MAC counts; `-noiter` sets only the encryption count to 1; `-nomaciter` only the MAC count. A MAC count of 1 is left out of the MacData, its DEFAULT `[both]`.
- `-nomac` also turns certificate encryption off, unless `-descert` or `-certpbe` comes after it on the command line `[both]`. A CLI matter for the `pkcs12` command.
- `-pbmac1_pbkdf2` writes PBMAC1 with PBKDF2: the PRF from `-pbmac1_pbkdf2_md` (default SHA-256, left out for SHA-1, the DEFAULT), the HMAC from `-macalg`, a key length equal to the HMAC's output, and the MacData's salt and iteration count copied from PBKDF2's `[both]`.
- `-macalg` takes SHA-1, the SHA-2 and SHA-3 digests, MD5, RIPEMD-160, BLAKE2b-512, BLAKE2s-256, and SM3, each written with NULL parameters; SHAKE, KECCAK, and SHA-256/192 fail to fetch. 3.5.10 also takes MD5-SHA1.
- `-legacy` writes a SHA-1 MAC, RC2-40 certificates, and a Triple DES key; with `-descert`, Triple DES for both, which the default provider reads `[both]`.

## Passwords

- Appendix B (the PKCS #12 schemes and the HMAC MAC) takes the password as UTF-16BE with a two-byte zero terminator when its bytes are strict UTF-8 (no overlong form, no surrogate, nothing above U+10FFFF, as Rust's `str::from_utf8` decides), a character outside the BMP as a surrogate pair; otherwise each byte is one code unit (ISO 8859-1). 20 edge cases (surrogates, overlongs, truncated and five-byte sequences) agree `[both]`. `oxi_ssl_pkcs` forms it in constant time over the bytes: two slots per byte and an oblivious compaction (`password.rs`).
- PBES2 and PBMAC1 take the password's bytes as given. RFC 9579, section 6, asks for a BMPString, but OpenSSL and the RFC's own appendix A vectors (which verify with the UTF-8 bytes of "1234") use the bytes `[both]`.
- `-passout pass:` writes the empty password as the BMPString `00 00` `[both]`. Reading, a MAC that fails under it is tried again under the absent password (no bytes); the form that verifies is the one the safes decrypt with: a Triple DES safe under `00 00` with a MAC under the absent password fails to decrypt ("bad decrypt") `[both]`. With `-nomacver`, or a file with no MAC ("Warning: MAC is absent!"), the password is used as given `[both]`.
- A non-ASCII password whose MAC fails is tried in its legacy form, each byte read as ISO 8859-1 and written as UTF-8 (what OpenSSL before 1.1.0 wrote), with "Warning: using broken algorithm"; that form then decrypts PBES2 and appendix B alike `[both]`. `Pfx::resolve_password` runs this sequence and says which form opened the file.

## Reading

- Any PFX version is read, and bytes after a PFX of definite length are ignored `[both]`; oxi-ssl does the same.
- BER (indefinite lengths, OCTET STRINGs and `[0] IMPLICIT` encryptedContent in segments, as Java and Windows write) reads as its DER `[both]`; oxi-ssl normalizes each layer (`ber_to_der`), and the MAC covers the joined octets.
- A crlBag gets "Warning unsupported bag type: crlBag" and is not printed; a bag of unknown type "Warning unsupported bag type: OID"; a secretBag is printed ("Bag Type", "Bag Value"); nested safeContentsBags are walked `[both]`. oxi-ssl keeps every bag, typed where it knows the type.
- PBMAC1 needs PBKDF2-params with a key length; 4.1.1 reads 20 to 64 bytes ("Invalid Key length (0 is not in the range 20..64)") `[both]`, as oxi-ssl does.
- `pkcs12 -info` names the SHA-3 PBKDF2 PRFs `id-hmacWithSHA3-N` and the digests by their short names (`sha512-224`, `blake2s256`). Every fixture's `-info` text follows from what oxi-ssl reads (`pkcs12_oracle.rs`).
- The default provider refuses the PKCS #12 schemes over RC2 and RC4, the PBES1 schemes, and PBES2 over DES-CBC, after verifying the MAC: `inner_evp_generic_fetch:unsupported ... Algorithm (NAME : N)`, NAME being RC2-40-CBC, RC2-CBC, RC4, RC4-40, DES-CBC, RC2-64-CBC, or des-cbc; 3.5.10 names PBKDF1 for PBES1. oxi-ssl refuses each with `Error::LegacyAlgorithm(NAME)`.
- A wrong password, a changed MAC, salt, iteration count, or ciphertext under a MAC give "Mac verify error: invalid password?"; a wrong password or changed ciphertext without a MAC "Error outputting keys and certificates" (bad decrypt); a truncated file "asn1_d2i_read_bio:not enough data" `[both]`. oxi-ssl gives `MacMismatch`, `DecryptionFailed`, and `Der(Truncated)` (13 cases, `refusals_match_the_oracles`).

## Where oxi-ssl differs

| What | 4.1.1 | oxi-ssl | Why |
|---|---|---|---|
| PBES2 over DES-EDE3-CBC, Camellia, or ARIA (the fixtures), or any other cipher but AES-CBC | reads and writes | `UnsupportedEncryption` | `Pbes2Cipher` holds AES-CBC only, as for PKCS #8 keys (`key-formats.md`); adding them changes that module |
| `-macalg sm3` | reads and writes | `UnsupportedMac` | oxi-ssl-hash has no SM3 |
| An iteration count above 500,000 for one derivation, or 1,000,000 over the file | reads, however long it takes: 2^31 − 1 MAC iterations were still deriving after 10 s `[both]` | `TooManyIterations`, `WorkLimit`, in microseconds | `Limits`, which a caller raises; the file sets the work |
| More than 10,000 safes and bags, nesting past 8, 16 MiB | reads | `TooManyBags`, `NestingTooDeep`, `TooLarge` | `Limits` |
| A crlBag or a bag of unknown type | warns and skips | keeps it (`BagValue::Crl`, `BagValue::Other`) | the CLI prints the warnings |

## Bounds and timings

Measured by `every_bound_holds_before_its_work` (`pkcs12_robustness.rs`) on a Ryzen 7 6800H under other builds: 16 MiB + 1 byte refused in 9 µs; 9,999 bags read in 26 ms and 10,000 refused in 19 ms; 9.9 MB of bags refused in 0.31 s; nesting 8 read in 60 µs and 9 refused in 17 µs; a MAC, a safe, and a key at 2^31 − 1 iterations refused in 6 to 30 µs; two derivations of 400,000 PBKDF2-HMAC-SHA-256 iterations read in 0.94 s, and refused at the second against a budget of 799,999 in 0.37 s.

## Secrets

- The password's BMPString is formed without a branch, loop bound, or index on its bytes: each byte fills two slots, an oblivious network compacts them, and the result is cut to its length in `cut_units`, the one function the length decides and which reads no unit. The length is the one thing the characters decide, and the derivation's work shows it anyway. `scripts/ct-scans/pkcs12.scan` (with `strict-calls`) roots this, the legacy form, the appendix B derivation and its block addition, the MAC compare, and the Triple DES padding check.
- The derivation's input, chaining value, and output, the MAC and cipher keys, and every decrypted SafeContents and PrivateKeyInfo live in buffers wiped on drop; the Triple DES schemes run under a 32 KiB stack wipe, which a debug build needs past the DES key schedule's own.
- A residue harness kept outside the repository (it needs `unsafe` for its allocator and stack probe) watched 28 secrets (passwords in their three forms, every derived key and IV, the decrypted keys) over writing, reading, key parsing, dropping, and a wrong password for four files: nothing remains in release or debug builds in any operation's frees or dead stack once fresh blocks are allocated zeroed, and all five controls fire. Without zeroed allocation, two writes and the reads show password bytes in the unwritten tail of blocks they allocated, bytes that predate the operation. Parsing an Ed25519 key in a debug build leaves seed words on the stack, as `PrivateKey::from_der_with` does alone.

## Speed

Reading 4.1.1's default file (three derivations of 2,048 iterations) takes 3.9 ms and writing one 7.6 ms; `openssl pkcs12 -noout` reads it in 9.0 ms (4.1.1) and 7.8 ms (3.5.10), of which 4.0 and 3.9 ms are the process's start-up (`openssl version`): minimums of 20 runs at a load average of 46 (`speed_next_to_the_oracle`, ignored by default). The default iteration budget at its slowest, 1,000,000 PBKDF2-HMAC-SHA3-224 iterations, took 3.8 to 5.5 s at that load (`the_default_budget_at_its_slowest`).
