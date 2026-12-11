# `pkeyutl`: encryption, recovery, KDFs, and the options around them in OpenSSL 4.1.1

Every rule below was found by running the oracle (`O`, OpenSSL 4.1.1, `OPENSSL_CONF=/dev/null`, stdin from `/dev/null`) with the corpus's key fixtures, and the corpus records each (`pkeyutl-rsa-*`, `pkeyutl-verifyrecover-*`, `pkeyutl-kdf-*`, `pkeyutl-dh-derive-*`, `pkeyutl-pkeyopt-passin-*`, `pkeyutl-rev-*`, `pkeyutl-asn1parse-*`, `pkeyutl-certin-*`). What changes each run, OAEP and PKCS#1 v1.5 ciphertexts and RSASVE encapsulations, `crates/oxi-ssl-conformance/tests/cli_pkeyutl_genpkey.rs` passes between oxi-ssl and both oracles. The library side of RSA encryption is in `docs/research/rsa-oracle.md`.

## Order

The usage checks come first, in this order: `-kdf` without `-kdflen`, no `-inkey` (unless `-kdf`), `-peerkey` without `-derive`, `-derive` without `-peerkey` (unless `-kdf`), and `-rawin` or `-digest` outside `-sign` and `-verify`. `-kdf` names `-derive` where it stands, so a later `-sign` or `-verify` overrides it, and the oracle then crashes (pending `pkeyutl-kdf-then-sign`). Then: `-sign`, `-derive`, and `-decrypt` refuse `-pubin` and `-certin` (`A private key is needed for this operation`); the key is read; `-verifyrecover` refuses any key but RSA (`pkeyutl: -verifyrecover can be used only with RSA`, before any `-pkeyopt`); the key must take the operation (`pkeyutl: Error initializing context`); `-digest` with a key that signs the message; `-rev` with input read raw, that is `-rawin`, `-digest`, or a key that signs the message (`pkeyutl: -rev cannot be used with raw input` and the usage hint); the peer key; every `-pkeyopt`, then every `-pkeyopt_passin`; the signature file; the input, then the output file, which is created before the operation runs and fails.

## Keys

`-pubin` and `-certin` override each other, the last winning. `-certin` reads the first certificate, PEM or DER, `-keyform` limiting it, with `Could not open file or uri for loading certificate of Certificate from F` or `Could not find or decode certificate of Certificate from F`. `-verifyrecover` with no `-pubin` reads a private key and uses its public half. Only RSA keys encrypt and decrypt; RSA-PSS keys refuse both and RSASVE.

## Output

`-asn1parse` prints the output as `asn1parse -i -dump` does, wins over `-hexdump`, and exits 0 when the DER does not parse (`Error in encoding`). Neither touches a decapsulated secret, which is written as it is. `-rev` reverses the input of a digest signature or verification, a decryption, a recovery, and a decapsulation; it does nothing to a derivation.

## RSA encryption and decryption

- `rsa_padding_mode` takes any value when it is set; only `pkcs1`, `oaep`, and `none` run, and any other fails at the operation with `Public Key operation error`. `rsa_oaep_md` and `digest` (another name for it), and `rsa_mgf1_md`, take any digest the oracle knows, SHAKE included, which then fails in OAEP; an unknown name is refused when set. `rsa_oaep_label` is hex, even length. `rsa_pkcs1_implicit_rejection` is an integer, 0 turning implicit rejection off. Any other name is refused (`rsa_pss_saltlen` included). The OAEP settings are taken under PKCS#1 v1.5 and change nothing there.
- With no padding, encryption needs exactly the modulus length below `n`, and decryption gives the whole block, leading zeros kept.
- Every failure of the operation prints the one line `Public Key operation error`, so no failure is told from another, and the library decodes each padding in time that depends on the lengths only. With implicit rejection, the default, a bad PKCS#1 v1.5 padding decrypts to the oracle's synthetic message. `crates/oxi-ssl-cli/src/commands/pkeyutl/rsa.rs` tests that every padding failure gives that line and takes the time a good padding does.
- `-secret` is ignored, and the output file is created before the operation.

## RSASVE

`-encap` and `-decap` with an RSA key run RSASVE. `-kemop` must name `RSASVE` in any case (`pkeyutl: Error initializing context` otherwise), and `-pkeyopt operation:RSASVE` is taken the same way; ML-KEM ignores `-kemop` and refuses `operation`. A public key decapsulates as far as the operation, which fails after the secret file is created; the ciphertext must be exactly the modulus length.

## -verifyrecover

The settings are those of RSA verification, with PSS refused when set and the paddings the oracle does not sign with taken and ignored. PKCS#1 v1.5 gives the data after `00 01`, at least 8 bytes of `ff`, and `00`; with `digest` set the data must be exactly that digest's DigestInfo, and the digest alone is given. No padding gives the whole block, and reads a signature shorter than the modulus as the number it spells, an empty one as zero (`pkeyutl-verifyrecover-none-short-*`). ANSI X9.31 needs `digest` set first and gives the digest; a signature shorter than the modulus is read as the number it spells.

## -pkeyopt_passin

`OPT:SOURCE` reads the value from a passphrase source as `-passin` does; a source that gives nothing says why, then `failed to get 'OPT'`. `OPT` alone asks for it: `Enter OPT: ` and a newline on stderr, the answer a line of stdin of up to 4,095 bytes, all of them used, `entry failed` when there is none or it is longer (found by bisection in both oracles; `pkeyutl-pkeyopt-passin-prompt-4095` and `-4096`). A value refused prints `pkeyutl: Can't set parameter "OPT":`, naming the option alone. Two `stdin` sources read two lines.

## -kdf

The name is looked up as an object, by short name then long name, case significant: `HKDF` or `hkdf`, `TLS1-PRF` or `tls1-prf`, `id-scrypt` or `scrypt` derive. X25519, X448, `dhKeyAgreement`, and `dhpublicnumber` or `X9.42 DH` make a key context with no key, which fails at the derivation (`Key derivation failed`); any other object in the oracle's table, OID-less ones included (`openssl list -objects` lists them as `None-OID object`), gives `pkeyutl: Error initializing context`; a name that is no object gives `The given KDF "NAME" is unknown.` first. A `-peerkey` of another type gives `Type of peer public key: X25519 does not match type of private key: HKDF` (`TLS1-PRF`, `SCRYPT`, `DH`, `DHX`, ...). `-in` and `-rev` are ignored, `-inkey` is not read, `-pubin`, `-certin`, and `-encap` read the key and `-encap` then fails.

- HKDF: `md` or `digest`, any digest but an XOF; `key`/`hexkey`, `salt`/`hexsalt`, `info`/`hexinfo`, each replacing the last (the `kdf` command joins `info`); `mode`, the three names in any case; `properties`. Extract-only gives the hash's length and fails below it; the output is at most 255 hash lengths, and a longer `-kdflen` fails at once, before anything is allocated (`-kdflen 2147483647` takes neither oracle any time or memory).
- TLS1-PRF: `md`, `secret`/`hexsecret`, and `seed`/`hexseed`, which joins; all three must be set.
- scrypt: `pass`/`hexpass`, `salt`/`hexsalt`, `N` or `n` (a power of two above 1), `r` and `p` (above 0), each an integer with `0x` hex taken and checked as it is set, and `maxmem_bytes`. N defaults to 2^20 and r to 8. The memory, `128 r (N + p + 2)` bytes, is bounded by `maxmem_bytes`, 1025 MiB by default; the work, `N r p`, is not (`N:4096 r:1 p:4097` takes both oracles about 6 s, as the `kdf` command takes it). RFC 7914's rules, the memory, and the length are checked before the output is allocated.

## DH with the X9.42 KDF

`kdf-type:X942KDF-ASN1` (exactly; the empty value turns the KDF off) derives `kdf-outlen` bytes of RFC 2631's KDF from the shared secret padded to `p`'s length, whatever `pad` says, with `kdf-digest` (no XOF), the key-wrap algorithm `cekalg` (`AES-128-WRAP` and the other names `list -cipher-algorithms` gives, the `id-` names, or the OID; `cek-alg` is refused), and `kdf-ukm` (its text) or `hexkdf-ukm` (hex) as partyAInfo. Every one of them is taken whether or not the KDF is on. A length of 0, or none, writes nothing and succeeds; otherwise a missing digest or an unknown `cekalg` fails with `Key derivation failed`, and so does a length above 2^30 (found by bisection). `kdf-outlen` reads as the other integers, `0x` hex and trailing text taken, a sign or a space refused. X25519 and EC refuse `kdf-type`.

## Reading the input

`-in` and `-sigfile` are read whole, up to 16 MiB. The oracle reads `-in` for as long as it lasts, so `/dev/zero` runs it out of memory (`Error reading input Data` when an allocation fails), and gives up on a `-sigfile` of `/dev/zero` after 36 MB with `Error reading signature data`. oxi-ssl gives those two lines for a longer input, and the second for a signature file that opens and does not read, a folder included (`pkeyutl-sigfile-dev-zero`, `pkeyutl-sigfile-folder`). A regular `-in` longer than 16 MiB, which no RSA operation or digest takes, fails with `Error reading input Data` where the oracle reads it and fails at the operation. One-shot signing reads a regular file whole, and `-rawin` and `-digest` stream it.

## -config, -rand and -writerand, here and in genpkey

`pkeyutl` and `genpkey` take them as the other commands do (`pkeyutl-config-*`, `pkeyutl-rand-*`, `pkeyutl-writerand-*`, and the same for `genpkey`). `-config FILE` is read where it stands on the line: `Using configuration from FILE`, then `Can't open "FILE" for reading, REASON` or `CMD: Error on line N of config file "FILE"`, exit 1, before any later option is looked at, so `genpkey -config missing.cnf -bogus -bogus2` reports the file and `genpkey -bogus -bogus2 -config missing.cnf` the two unknown options. A folder reads as empty. The `-rand` files load once the line is read and its extra arguments refused, before anything else is checked (`pkeyutl -rand missing.bin` reports the file, not the missing `-inkey`); every file that does not open gets its own `Can't load FILE into RNG`, and the command exits 1 after the last. `-writerand` is written as the command ends, however it ends, `-help` and usage errors after it included; with no default provider loaded (`-provider base` alone, or a provider that failed to load) nothing is written and `Cannot write random bytes:` ends the output, exit 1. `genpkey -help` ends with the line `Order of options may be important!  See the documentation.`

## Deliberate differences

`-derive`, `-kdf`, and `-decrypt` write `-out` for its owner alone (0600), as the key writers and `-decap` do: a decrypted message is usually a key. The oracle writes a shared secret, a derived key, or a decrypted message at its usual mode, 0644 under umask 022. The corpus compares no file modes, so `derived_secrets_are_written_for_the_owner_alone` in `crates/oxi-ssl-cli/src/commands/pkeyutl.rs` holds this on Unix. The other operations keep the oracle's mode.
