# `mac`, `kdf`, `ciphers`, `crl` and `dhparam` as the oracles run them

Black-box behavior of the five tier 3 commands of `openssl` 4.1.1 that openssl-mac(1), openssl-kdf(1), openssl-ciphers(1), openssl-crl(1), openssl-dhparam(1), OSSL_PARAM_allocate_from_text(3) and the EVP_MAC-* and EVP_KDF-* pages do not spell out, found by running the binaries, and where oxi-ssl differs. `oxi-ssl` follows 4.1.1 (ADR 0005). Commands ran with `OPENSSL_CONF=/dev/null` and stdin from `/dev/null` in a copy of the corpus fixtures (`rust/app-cases/files/`). Every behavior below has a case in `rust/app-cases/` (`mac-*`, `kdf-*`, `ciphers-*`, `crl-*`, `dhparam-*`) unless it says otherwise, and every command line oxi-ssl answers otherwise is in `rust/app-cases/pending.jsonl` with its reason. No OpenSSL source was read.

The code is in `crates/oxi-ssl-cli/src/commands/`: `mac.rs`, `kdf.rs` and `params.rs` (the `name:value` parameters both read), `ciphers.rs` with `ciphers/table.rs`, `crl.rs`, and `dhparam.rs`. `certtext.rs` now prints CRLs and the CRL and entry extensions, and `opts.rs` has a help line under no option (`Entry::Note`). `crates/oxi-ssl-conformance/tests/cli_tier3.rs` compares all five with both oracles.

## Parameters as text (`mac -macopt`, `kdf -kdfopt`)

- A name that starts with `hex` names the parameter after it, with the value in hex. Names are case-sensitive (`KEY:k` is `Parameter unknown 'KEY:k'`); text with no `:` is `Parameter error 'TEXT'`.
- An algorithm takes only the parameters it can set, found by trying each name: HMAC `key digest properties tls-data-size`; CMAC `key cipher properties`; GMAC those and `iv`; KMAC `key size custom xof`; Poly1305 `key`; SipHash `key size c-rounds d-rounds`; the BLAKE2 MACs `key size custom salt`. The KDFs' lists are in `kdf.rs` (`settable`). HMAC's `size`, which EVP_MAC-HMAC(7) lists, is gettable only.
- Octets: the bytes as given, or two hex digits a byte with no separator (`hexkey:01:02` is a parameter error, unlike `dgst -macopt`). A name (`digest`, `cipher`, `mode`) with `hex` before it is a parameter error.
- Numbers: decimal, or hex after `0x` or `0X` or after a `hex` name, read up to the first character that is not a digit: `size:16x` is 16, `size:010` is 10. A leading space, `+`, an empty value and `0x` alone are errors; `-` is an error for an unsigned parameter and allowed for a signed one (`pkcs5:-1`). A value too wide for its parameter is an error; `iter` is 64 bits wide.
- `-cipher`, `-digest` and `kdf -mac` become `cipher:`, `digest:` and `mac:` parameters among the `-macopt`s or `-kdfopt`s in the order given, so `-digest SHA256 -macopt digest:SHA1` repeats one and `-digest SHA256 -macopt bogus:1` on SipHash names `digest:SHA256` first. A second `-digest` takes the place of the first with its value. A repeated parameter fails as the algorithm sets it, except HKDF's `info` and TLS1-PRF's `seed`, which join, and a name and its alias (`key` and `secret`, `ukm` and `partyu-info`) count as one. `mac -digest A -digest B` makes the 4.1.1 oracle abort (`free(): double free detected`); oxi-ssl takes the last.
- `keyfile:F` reads at most 2,048 bytes, 4.1.1's own bound: a longer file, `/dev/zero` among them, is `File F is too long` (`mac-keyfile-2049`, `mac-keyfile-dev-zero`); 3.5.10 has no `keyfile:`.

## `mac`

The steps, each error ending the run: the options (`mac: Missing argument: MAC name`, `mac: Extra argument after MAC name: "X"`); the key sources among the `-macopt`s, before anything else (`keyfile:` gives `Can't open file F`, `File F is empty`, `Empty key file name`; `keyenv:` and `keyenvhex:` give `No environment variable V`, `Empty environment variable name`; `keystdin` reads the first line of stdin, a NUL ending it too, and leaves the rest as the data); the MAC by name, in any case or by object identifier (`Invalid MAC name X` and the usage hint); the parameters as text; setting them (`MAC parameter error`: a repeated name, an unknown digest or cipher, an XOF digest, a key of the wrong length, a CMAC cipher that is not CBC, a GMAC cipher that is not GCM, an empty IV, an IV or key before its cipher, a SipHash size other than 0, 8 and 16); the input and the output open; the MAC starts, which without a key fails as `EVP_MAC_Init failed` for HMAC, CMAC, KMAC and BLAKE2, at the first data as `EVP_MAC_update failed` for GMAC and Poly1305, and at the end as `EVP_MAC_final failed` for SipHash and for GMAC and Poly1305 on empty input. HMAC's `tls-data-size` sets, then the update fails. A size over 8,192 is `output len is too large` after the data is read.

The MAC prints as upper-case hex and a newline on stdout, and without the newline into `-out`; `-binary` writes the bytes. GMAC with no IV draws a random 12-byte one, so its tag cannot be checked; oxi-ssl draws one too. `-provider base` alone loads no MAC (`Invalid MAC name HMAC`); `-propquery` is matched against the default provider's properties, `provider=default` and `fips=no`.

Pending: HMAC over SM3. CMAC over Triple DES (`DES-EDE3-CBC`, `DES-EDE-CBC`) runs since `docs/research/kdf-mac-gaps.md`.

## `kdf`

The steps: the options (`-keylen` is a positive number; a missing or extra name gives only the usage hint); the KDF by name (`Invalid KDF name X`); the parameters as text; setting them (`KDF parameter error`); the output opens; `Derived key length is mandatory!` without `-keylen`; the derivation (`EVP_KDF_derive failed`). The key prints as upper-case hex pairs joined by colons, then two newlines; `-binary` writes the bytes.

What fails as the parameters are set rather than when deriving: an unknown or XOF digest; HKDF and KBKDF mode names (EXTRACT_AND_EXPAND, EXTRACT_ONLY, EXPAND_ONLY; COUNTER, FEEDBACK, any case); PBKDF2 `iter:0`, and with `pkcs5` 0 or less (SP 800-132's lower bounds) a salt under 16 bytes or fewer than 1,000 iterations, the key under 14 bytes failing when deriving; scrypt `n` not a power of two from 2, `r:0`, `p:0`, `maxmem_bytes:0`; SSKDF `maclen:0` and an unknown MAC; SSHKDF a `type` other than one letter A to F; KBKDF `r` other than 8, 16, 24 and 32, a MAC it does not take, and, once both a MAC and a key are set, HMAC with no digest or a KMAC key outside 4 to 512 bytes; X9.42 an unknown `cekalg`; Argon2 `iter:0`, `lanes:0`, `threads:0`, `memcost` under 8, `size` under 4, a salt under 8 bytes, a `version` other than 16 and 19. Missing inputs fail when deriving, as do KBKDF's counter mode with a `seed` and Argon2 with more than one thread, since `kdf` sets no thread pool. HKDF-SHA256, -SHA384 and -SHA512 fix the digest and take no `digest`.

Differences: KBKDF with `r:8` derives 256 blocks in the oracle, where NIST SP 800-108 Rev. 1 section 4 allows 2^r − 1, and oxi-ssl-hash refuses it. TLS13-KDF, PKCS12KDF, IKEV2KDF, SNMPKDF, SRTPKDF, KRB5KDF, HMAC-DRBG-KDF and KBKDF over CMAC run since, as `docs/research/kdf-mac-gaps.md` describes, and so does scrypt past 2^24 blocks of work, bounded by `maxmem_bytes` alone as in the oracle.

## `ciphers`

The list is the TLS 1.3 suites of `-ciphersuites` (names split at `:` in any case, each once, unknown ones passed over, `Error setting TLSv1.3 ciphersuites` when none is known), then the TLS 1.2 suites the cipher string leaves (`Error in cipher list` when none). Without `-s`, the protocol flags and `-psk` change nothing.

The cipher string, found by running it: words split at `:`, `,`, spaces and `;`; each is a suite's OpenSSL or IANA name, or an alias, in any case (4.0 on), joined by `+` for the suites every part names; a word with any part that names nothing is passed over. The list behaves as a linked list of every suite, active or not: adding moves the inactive suites selected to the end in list order; `-` moves the active ones to the front, inactive, in their order, so adding them again puts them back in that order; `+` moves active ones to the end; `!` removes suites for good. `@STRENGTH` moves the 256-bit suites to the end, then the 128-bit, then the CCM suites with an 8-byte tag, which the oracle rates below 128. `@SECLEVEL=` must have digits after it, and any other `@` word fails the whole string. `DEFAULT` counts only first, as `ALL:!COMPLEMENTOFDEFAULT:!eNULL`, with whatever follows it taken as the next word (`DEFAULT+AES` moves the AES suites to the end).

`-v` lines are `NAME VERSION Kx= Au= Enc= Mac=` padded to 30, 7, 8, 5, 22 and 4; `-V` puts the code point first (`          0xC0,0x2C - `); `-stdname` the IANA name padded to 45 and ` - `, and turns `-v` on. `-convert NAME` prints `OpenSSL cipher name: X`, or `(NONE)`, and nothing else. `-s` keeps the suites usable at the security level and protocols: the PSK suites with `-psk`; nothing for `-tls1` and `-tls1_1`, which level 2 refuses.

The rules that set oxi-ssl apart, each checked by `cipher_lists_agree_under_the_rules`:
- SUITES: the list holds only the 73 TLS 1.2 and 5 TLS 1.3 suites oxi-ssl-tls runs; the aliases for ARIA, Camellia, DSS, anonymous, SRP and NULL suites select nothing.
- CHACHA_FIRST: the base order is OpenSSL's with the ChaCha20-Poly1305 suites first, and they lead the default TLS 1.3 suites, as the TLS library prefers them (no AES-NI without `unsafe`, ADR 0011). The oracle gives the same order given `CHACHA20:-CHACHA20:` before the string, which moves those suites to the front of its list, so every comparison is exact.
- SECURITY_LEVELS: no security levels; `@SECLEVEL=n` is read and changes nothing, and `-s` keeps the CCM suites with an 8-byte tag (and `TLS_AES_128_CCM_8_SHA256`) that the oracle's default level 2 drops.
- SUITE_B: no Suite B mode, so `SUITEB128`, `SUITEB128ONLY` and `SUITEB192` are no aliases.

## `crl`

The steps: the CRL from `-in` or stdin (`Could not open file or uri for loading CRL from F: REASON`, `Could not find or decode CRL from F`, `<stdin>` for stdin), PEM or DER as the bytes are unless `-inform` says, the first `X509 CRL` block of a PEM file; with `-verify` or any of `-CAfile`, `-CApath`, `-CAstore`, the store (`Error loading file F`, `Error loading store URI U`), the issuer's certificate by name (`Error getting CRL issuer certificate`), and `verify OK` or `verify failure` (exit 1) on stderr; `-gendelta` (`Missing CRL signing key`, the key as `private key of CRL signing key`, the other CRL as `other CRL`, `Error creating delta CRL`); `-badsig` flips the low bit of the signature's last octet; the printing options on stdout, whatever `-out` says, in the order of their last occurrence; the output opens; `-text`, then the CRL unless `-noout`, into it.

`-in` and stdin stop at 16 MiB, past which, as in a folder, they hold no CRL, `Could not find or decode CRL from F`: 4.1.1's line for a long file of zeros, which it reads to the end, where it reads `/dev/zero` without end; `-CAfile /dev/zero` is `Error loading file /dev/zero` in both (`crl-cafile-dev-zero`). A file past 16 MiB that starts with a CRL is the difference: 4.1.1 uses it; oxi-ssl refuses it.

- `-hash` and `-hash_old` print the bare value when they are the only printing option, and `issuer name hash=` and `issuer name old hash=` before it when more than one printing option was given, repeats counted.
- `-crlnumber` prints `0x` and the number's octets in hex (`crlNumber=0x01`), `0x-` and the magnitude's for a negative one, or `<NONE>`; `-nextupdate` prints `NONE` for none.
- A CRL is written with its TBSCertList as read, so a CRL read in BER (indefinite lengths, a segmented signature) is written with the signed bytes unchanged and the signature algorithm and value in DER, and still verifies; the SHA-1 fingerprint is of what is written.
- `-fingerprint` hashes the CRL as read, not as `-badsig` changed it, with SHA-1 or the digest option (`SHA2-256 Fingerprint=`); a delta `-gendelta` made has no encoding kept, so its fingerprint is of the corrupted delta.
- `-dateopt` changes the printing options' dates, not `-text`'s, and takes either value in any case; a bad one gives only the usage hint, as does a bad `-nameopt`.
- `-text`: CRL and entry extensions at 8 and 12 columns; a CRL number prints in decimal up to 128 bits and as `0x` and hex past that; the issuing distribution point prints its name as a distribution point does, a line for each flag, `Only Some Reasons:` and its reasons, a blank line after, and `<EMPTY>` with no field.
- `-gendelta` takes two complete CRLs of one issuer with CRL numbers, the second larger, both verified with `-key`'s public key, and signs the delta with SHA-1 unless a digest option is given; EdDSA keys fail. The delta has the newer CRL's issuer and dates, a critical delta CRL indicator holding the base's number, the newer CRL's number, and its entries the base lacks with their extensions.

Difference: BER. Five revocation fixtures hold extension values in BER (indefinite or long-form lengths, a segmented key identifier); RFC 5280 and X.690 make them DER, and `-text` prints them as octets where the oracle reads the BER. Their other printing options and their written forms agree.

## `dhparam`

The steps: the options and `numbits`, read as an `int` option (`Value "X" outside integer range`; zero or less gives only the usage hint; more than one parameter is `Extra option` naming the first); the `-rand` files; then the parameters are made (`Warning, input file F ignored` with `-in`, `Generating DH parameters, N bit long safe prime` unless `-quiet`, the last of `-quiet` and `-verbose` winning, `dhparam: Generating DH key parameters failed`) or read (`Error, unable to load parameters`; with `-dsaparam`, `Error, unable to load DSA parameters`) from the first PEM block, or DER with `-inform DER`; the output opens; `-check` prints `DH parameters appear to be ok.` or `Error, invalid parameters generated` (exit 1) on stderr; `-text` (the `pkeyparam` dump indented by four), then the parameters unless `-noout`.

Differences:
- Generation: `dhparam` generates a new random safe prime of `numbits` bits with the generator asked for, as the oracle does, since `docs/research/kdf-mac-gaps.md`; it prints none of the oracle's random progress characters.
- DH_LOAD: the DH library refuses at load parameters the oracle loads and only `-check` calls invalid (`docs/research/dh-oracle.md`).
- DSA: no DSA, so `-dsaparam` reads and generates nothing.
- `-in` and stdin stop at 16 MiB, past which, as in a folder, they hold no parameters, `Error, unable to load parameters`, which is 4.1.1's answer to `/dev/zero` and to a long file of zeros (`dhparam-in-dev-zero`). A file past 16 MiB that starts with parameters is the difference: 4.1.1 uses them; oxi-ssl refuses it (`long_inputs_hold_no_parameters`, which covers `pkeyparam` too).

## Agreement

`crates/oxi-ssl-conformance/tests/cli_tier3.rs`, against 4.1.1, where every run agrees or is listed with its rule, and 3.5.10, counted:

| Comparison | Runs | 4.1.1 | 3.5.10 |
|---|---|---|---|
| corpus cases of the five commands, live | 790 | 790 | 685 |
| pending lines, live | 38 | 38 listed | 2 |
| `mac` and `kdf` over random keys, inputs and parameters | 183 | 183 | 183 |
| `ciphers` lists, 68 strings under 7 `-s` and protocol settings | 476 | 476 under the rules | 462 |
| `crl` `-text`, printing options and PEM over every CRL fixture of both oracles | 3,744 | 3,734 and 10 listed (BER) | 2,496 |
| CRLs written by one side in PEM and DER and read by the other, and the delta CRL | 562 | all | all |
| DH parameters written by one side in PEM and DER and read and checked by the other | 44 | all | all |


## Mutations

149 one-line mutants over `params.rs` (21), `mac.rs` (24), `kdf.rs` (29), `dhparam.rs` (14), `crl.rs` (20), the CRL printer in `certtext.rs` (14), `ciphers.rs` (19) and `ciphers/table.rs` (8), each applied alone, `cargo test -p oxi-ssl-cli` run on the corpus and the new modules' unit tests. 122 were killed on the first pass, and one did not compile and was killed once rewritten. Of the other 26, 23 are killed by the cases and unit tests added for what the corpus did not see: a 32-byte MAC prints as 64 hex digits, which the corpus's `rand` normalizer takes for a base64 line, so those cases have `-binary` twins; the order of `-cipher`, `-digest` and `-macopt` (which found that the oracle keeps them in the order given); CMAC and GMAC keys too long; KMAC's `xof:0`; `kdf` opening its output before it asks for `-keylen`; a one-bit `dhparam` size and the generator 3; a repeated `-hash`; `-dateopt RFC_822`; CRL numbers between 64 and 128 bits; a zero serial; the empty IDP; the default TLS 1.3 order; `DEFAULT`'s `!`; deleting and adding suites again; `@STRENGTH` with CCM8; and every alias's selection, counted against the oracle. Two mutated code that went: a length check `hkdf::extract_dyn` makes itself, and the difference between an unknown alias and one that selects nothing, which the oracle passes over alike. One is equivalent: over oxi-ssl's suites, CBC and not AEAD select the same rows.
