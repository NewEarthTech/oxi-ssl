# The key commands: pkcs8, rsa, ec, ecparam, and genrsa

What OpenSSL 4.1.1 does with the five key commands ADR 0012 puts in 1.0, `pkeyparam`'s EC parameters, and the traditional PEM encryption they write, found by running the oracle (`OPENSSL_CONF=/dev/null`, stdin from `/dev/null`) and recorded in `rust/app-cases/` as the `pkcs8-*`, `rsa-*`, `ec-*`, `ecparam-*`, `genrsa-*`, `pkeyparam-ec-*`, and `pkey-trad-*` cases. The fixtures they read are `key_command_fixtures` in `scripts/cli-cases.sh`. Every behavior below has a recorded case unless it says otherwise; the pending lines name the rest, each with its reason.

## The traditional PEM encryption

`ec` always, and `rsa`, `genrsa`, and `pkey` with `-traditional`, write a private key under a cipher option as SEC 1 or PKCS#1 in a PEM block with two RFC 1421 headers: `Proc-Type: 4,ENCRYPTED` and `DEK-Info: <cipher>,<IV in upper-case hex>`, then a blank line, then the base64 in 64-character lines. The key is `EVP_BytesToKey` over MD5 with one round, keyed from the passphrase with the IV's first 8 bytes as the salt; the cipher runs over the DER from the IV, CBC with PKCS #7 padding. The fixtures are built from those rules with the oracle's own `enc` (`enc -P -md md5 -S <salt>` for the key, `enc -K -iv` for the ciphertext), and the oracle reads every one, which settles the derivation: `openssl ec -in keys/P-256.trad.aes-128-cbc.pem -passin pass:secret`.

- The oracle writes under every cipher with an IV that is neither authenticated nor XTS: AES, ARIA, and Camellia in CBC, CTR, OFB, CFB, CFB8, and CFB1, AES and Camellia in CBC-CTS, Triple DES with three keys in CBC, CFB, OFB, CFB8, and CFB1 and with two in CBC, CFB, and OFB, ChaCha20, SM4, and the AES key wraps with padding. ECB has no IV and the wraps without padding refuse the length: `unable to write EC key`. `keys_traditional.rs` checks that oxi-ssl writes every cipher it runs byte for byte as both oracles do from the same IV, and that each side reads the other's files.
- The oracle writes CBC-CTS under `AES-128-CBC-CTS` and cannot read it back (`PEM_get_EVP_CIPHER_INFO:unsupported encryption`): the PEM reader looks names up where CTS is not listed. oxi-ssl writes it the same and refuses to read it too.
- The wraps with padding take a 4-byte IV, and the salt is read as 8 bytes, past the IV, so the key the oracle derives is not fixed by the file; oxi-ssl writes no key under them (pending `ec-cipher-wrap-pad-write`). SM4 is not in oxi-ssl (pending `ec-cipher-sm4-write`).
- Reading, the headers must be `Proc-Type:` first, with `4,ENCRYPTED`, then `DEK-Info:`; anything else fails (`not proc type`, `not encrypted`). Spaces and tabs may follow each colon, trailing spaces and CRLF line endings are taken, the cipher name may be a short name (`aes128`) in any case, the IV in either case, and hex past the IV's length is ignored; a space before the IV is `bad iv chars`. A header after `DEK-Info` is ignored. After the blank line the base64 must be in 64-character lines, as after a blank line right after BEGIN (`docs/research/pem-leniency.md`); 40-character lines fail. `oxi_ssl_pem::decode_all_with_headers` reads that layout.
- A `PRIVATE KEY` block with the headers is not read.

### One error, in constant time

A wrong passphrase, padding that does not check, and a ciphertext of part of a block give the same lines in the oracle (`Could not find or decode private key ...` and, from `ec`, `unable to load Key`); only its error stack tells them apart. oxi-ssl follows the PKCS fix round's rule for PKCS#8: the plaintext is decrypted whole, read as far as its own DER goes (`ber_to_der_prefix`), the key inside read whatever the padding says, and the padding's verdict folded with where the DER ends (`Padding::ends_at`) in constant time, so every failure after decryption is `DecryptionFailed` and takes the time a good key takes. A stream mode's padding says the plaintext ends where the ciphertext does.

`scripts/ct-scans/pkcs8.scan` roots the CBC decryption and encryption (`traditional::open_cbc` and `seal_cbc`), where the padding is: EVP_BytesToKey over MD5 (its closure rooted in `hash.scan`), the cipher keyed with an array of its length, oxi-ssl-symm's CBC core, and the padding check; plants K12 to K15 are caught on riscv64 and x86_64. The modes with no padding (`open_stream`, `seal_stream`) and PBES2 with scrypt (`ScryptParameters::decrypt` and `seal`) are rooted too, and plants K10, K11, K16 and K17 are caught. Their calls into oxi-ssl-symm's streams and `oxi_ssl_hash::scrypt::derive` once passed state through stack-wiping closures by reference, which the scan counted as secret where those crates' own scans hold it public; the modes and scrypt now hand their positions, counters, IVs and lengths to their cores by value, the cores' roots hold the cipher secret beside the data, ChaCha20 runs through the one-shot `chacha20_xor`, and `scrypt.scan` roots `derive` (K18).

The oracle differs in one place on purpose: a key whose padding checks and ends after bytes the DER does not hold (`keys/P-256.trad.pad1.pem`, a valid 1-byte padding after 6 extra bytes) loads in the oracle, which drops the extra bytes. oxi-ssl refuses it, as it refuses the PKCS#8 equivalent (pending `pkey-trad-pad1`, `ec-trad-pad1`).

## pkcs8

- Without `-topk8` the input must be an EncryptedPrivateKeyInfo, PEM under `ENCRYPTED PRIVATE KEY` unless `-inform DER`; with `-nocrypt`, a PrivateKeyInfo. A file that does not parse as the first is `Error reading key`; as the second, and any decryption failure, `Error decrypting key`. A folder reads as nothing. The key is written as PKCS#8, or with `-traditional` as SEC 1 or PKCS#1, and nothing at all for a key with no traditional form (exit 0). DER output is `i2d_PrivateKey`'s: the traditional form of a key that has one.
- With `-topk8` any private key the store reads is read (an unspecified `-inform` takes every form, MSBLOB and PVK included); a missing file is `Can't open "F" for reading`, a key that does not decode `Could not find or decode private key of key from F`.
- `-v1` takes any object name: the PKCS #12 Triple DES schemes encrypt, every other known name (`PBE-MD5-DES`, `aes-128-cbc`, a dotted OID) fails with `Error encrypting key`, and an unknown one is `Unknown PBE algorithm` with the usage line. `-v2prf` takes the HMAC-SHA-1 and SHA-2 PRFs, MD5 and SM3; SHA-3 is `Unknown PRF algorithm`.
- `-v1` and `-v2prf` set one value, so the last wins: `-v1 PBE-SHA1-3DES -v2prf hmacWithSHA512` writes PBES2 with AES-256-CBC and HMAC-SHA-512, and `-v2prf hmacWithSHA512 -v1 PBE-SHA1-3DES` or `-v2 aes-128-cbc -v1 PBE-SHA1-3DES` fails (`PKCS5_v2_PBKDF2_keyivgen_ex:unsupported prf`). `-v2` or `-v2prf` asks for PBES2 with AES-256-CBC by default.
- `-scrypt` sets N 16,384, r 8, and p 1, overriding any `-scrypt_N` before it; scrypt runs when all three are set, so `-scrypt_N 1024 -scrypt_r 8 -scrypt_p 1` alone uses it, and wins over `-v1`. A value of 0 or below gives the usage line alone. An N that is not a power of two, or one whose memory passes the limit, is `Error setting PBE algorithm`, as is a `-v2` cipher with no object identifier (CTR, ChaCha20, `des-ede-cbc`, CBC-CTS). `-iter` is ignored under scrypt; `-saltlen` sets scrypt's salt too.
- The oracle writes PBES2 under ECB, OFB, CFB, and SM4, which have identifiers; oxi-ssl's PBES2 is CBC only (pending).

## rsa

- The key is any form the store reads; `-pubin` and `-RSAPublicKey_in` read a SubjectPublicKeyInfo or a PKCS#1 RSAPublicKey alike, or the public half of a private key file. An EC or Ed25519 key is `Not an RSA key`; an RSA-PSS key is taken.
- The output opens before anything is written; then the text, `Modulus=` with the modulus in upper-case hex, `RSA key ok` for `-check` (a public key is `Only private keys can be checked`, exit 1), and, unless `-noout`, `writing RSA key` on stderr and the key.
- A private key is PKCS#8 by default, encrypted under a cipher with PBES2; `-traditional` writes PKCS#1, under a cipher with the PEM encryption, and in DER unencrypted. A cipher with no PBES2 identifier fails at the write (`unable to write key`). `-outform MSBLOB` writes Microsoft's blobs, unencrypted whatever the cipher; `-outform PVK` writes the PVK file only under `-pvk-none`, since its encryption derives an RC4 key the default provider lacks (`unable to write key`, the file created empty), and a public key not at all. `-outform P12` is `bad output format specified for outfile`.
- An RSA-PSS key with `-traditional` is written under `RSA-PSS PRIVATE KEY`, a label no reader takes (pending).

## ec

- The key is any form the store reads, and not only EC: an RSA key is written as PKCS#1, and a key with no traditional form fails at the write (`unable to write EC key`). A key that does not load adds `unable to load Key`, after the oracle's error stack when it has one, which the corpus's `stack-inner` normalizer takes out (`ec-folder`, `ec-trad-badpad` and the other `ec-trad-*` refusals, recorded through `pkey` too).
- A private key is written with its public key unless `-no_public`, even when it was read without one. `-conv_form` sets the point form of the private and public keys and their text. `-param_out` writes the named-curve parameters instead of the key. `-check` says `EC Key valid.` on stderr for a private key and `EC Key Invalid!` for a public one, exit 0 both.
- A cipher option encrypts PEM output with the PEM encryption; DER output is never encrypted.
- `-provider base` loads no text encoder, so `-text` fails with `unable to enable public key encoding` (pending; oxi-ssl prints the text).

## ecparam and pkeyparam

- `-name` takes `prime256v1`, `P-256`, `secp384r1`, `P-384`, `secp521r1`, `P-521`, case as written: `p-256`, an OID, or `ED25519` is `unable to generate key`, as is any name under `-provider base`, `legacy`, or `-propquery fips=yes`. With `-name` and `-in`, `-name` wins. Without `-name` the parameters are read from `-in` or stdin, PEM unless `-inform DER`; a file that does not open or decode is `Unable to load parameters from F`, `(null)` for stdin.
- `-check` and `-check_named` print `checking elliptic curve parameters: ok` on stderr for a named curve. `-conv_form` changes a named curve's parameters not at all and `-genkey`'s point. `-noout` leaves out the parameters, not `-genkey`'s key, which follows them. The output file's error has no `ecparam:` prefix.
- `-text` prints `EC-Parameters: (256 bit field, 128 bit security level)`, `ASN1 OID: prime256v1`, and `NIST CURVE: P-256`; `pkeyparam` prints the same, and `Parameters are valid` for `-check`.
- `-list_curves` lists 88 curves; oxi-ssl lists its three in the oracle's layout (ADR 0012). Explicit parameters and the other curves are ADR 0012's (pending).

## genrsa

- The size is read as an `int` without the usage line: `genrsa: Invalid number of bits: 0`, `Can't parse "x" as a number`, `Value "2147483648" outside integer range`. A second size is `Extra option` naming the first, with the usage line. An unknown option and an AEAD cipher are refused without the usage line; two ciphers and XTS with it.
- Then the passphrase (`Error getting password`), the output, the provider (`Error initializing RSA context` under `-provider base`), and the size: below 512 bits is `Error setting RSA length`. `-primes` other than 2 fails at generation for 512 bits in the oracle as in oxi-ssl (`genrsa: Error generating RSA key`); the oracle makes three-prime keys at 2,048 bits, which oxi-ssl's RSA library does not (pending).
- `-verbose` prints `Generating RSA key with N bits`, progress characters the prime search draws at random, and `e is 65537 (0x010001)`; oxi-ssl prints the two lines (pending).

## Key files the store reads

With no `-inform`, every command that loads a private key through the store reads DER, PEM (the PEM encryption included), Microsoft's PRIVATEKEYBLOB and PVK files, and the first key of a PKCS #12 file under `-passin`: `openssl pkey -in keys/RSA.msblob`, `-in keys/RSA.pvk`, `-in pkcs12/files/P-256.p12 -passin ...`. `-inform DER` does not read a blob. An encrypted PVK file fails to read in the default provider. oxi-ssl's key reader (`keys/file.rs`) now reads them all, so `pkey`, `rsa`, `ec`, and `pkcs8 -topk8` agree.

## Round trips

`crates/oxi-ssl-conformance/tests/keys_traditional.rs` checks the library against both oracles: the PEM encryption byte for byte under every cipher for an EC and an RSA key, `pkcs8 -v1` and `-scrypt` files both ways (a non-ASCII passphrase included), Microsoft's forms and EC parameters byte for byte. `cli_keys2.rs` passes what the commands write with fresh randomness between oxi-ssl and each oracle in both directions: `rsa` and `ec` under every cipher, `ec`'s point forms, `genrsa` and `ecparam -genkey` keys, and `pkcs8 -topk8` under every scheme, PRF, and PBES2 cipher, in PEM and DER.
