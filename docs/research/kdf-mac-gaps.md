# The tier 3 KDFs, CMAC over Triple DES and DH parameter generation as the oracles run them

Black-box behavior of `openssl` 4.1.1's `kdf` for TLS13-KDF, PKCS12KDF, IKEV2KDF, SNMPKDF, SRTPKDF, KRB5KDF, HMAC-DRBG-KDF and KBKDF over CMAC, of `mac CMAC` over Triple DES, and of `dhparam NUMBITS`, beyond what EVP_KDF-TLS13_KDF(7), EVP_KDF-PKCS12KDF(7), EVP_KDF-IKEV2KDF(7), EVP_KDF-SNMPKDF(7), EVP_KDF-SRTPKDF(7), EVP_KDF-KRB5KDF(7), EVP_KDF-HMAC-DRBG(7), EVP_KDF-KB(7), EVP_MAC-CMAC(7) and openssl-dhparam(1) say, found by running the binaries with `OPENSSL_CONF=/dev/null` and stdin from `/dev/null`. No OpenSSL source was read. The commands in `crates/oxi-ssl-cli/src/commands/kdf.rs`, `mac.rs` and `dhparam.rs` follow it, every case below has a corpus case in `rust/app-cases/` (`kdf-tls13-kdf-*`, `kdf-pkcs12kdf-*`, `kdf-ikev2kdf-*`, `kdf-snmpkdf-*`, `kdf-srtpkdf-*`, `kdf-krb5kdf-*`, `kdf-hmac-drbg-kdf-*`, `kdf-kbkdf-cmac-*`, `mac-cmac-des-*`, `dhparam-generate-*`) unless it says otherwise, and `crates/oxi-ssl-conformance/tests/cli_tier3.rs` runs them and random inputs against both oracles. OpenSSL 3.5.10 has no IKEV2KDF, SNMPKDF or SRTPKDF.

## Parameters as text

Every parameter of a signed integer type reads `-1`, however it is written (`-1`, `-0x1`, `-01`, `hexNAME:-1`, `-1x`), as 0: `kdf -kdfopt use-l:-1 KBKDF` leaves `[L]_32` out as `use-l:0` does, and `mac -macopt xof:-1 KMAC128` is no XOF. Any other negative number keeps its value (`PKCS12KDF id:-2` is the purpose byte 0xfe). `params.rs` reads it so for every command.

The parameters each KDF takes, by trying each name: TLS13-KDF `properties digest key salt prefix label data mode` (`mode` is text); PKCS12KDF `properties digest salt pass iter id` (`iter` 64 bits, `id` a signed 32-bit number); IKEV2KDF `properties digest key secret seed mode ni nr spii spir` (`mode` a signed 32-bit number, and SKEYSEED is `seed`, not the `seedkey` the page names); SNMPKDF `properties digest pass eid`; SRTPKDF `properties cipher key salt label kdr index` (`label` and `kdr` unsigned 32-bit numbers); KRB5KDF `properties cipher key constant`; HMAC-DRBG-KDF `properties digest entropy nonce`. A repeated name fails as it is set (`KDF parameter error`), and `properties` with a `digest`, `mac` or `cipher` does too.

## TLS13-KDF

The mode is `EXTRACT_ONLY` or `EXPAND_ONLY`, in any case; with any parameter set, a missing mode, `EXTRACT_AND_EXPAND`, or a number fails as it is set, and with none set the derivation fails. An XOF digest fails as it is set; a missing digest or key (for expand) when deriving.

- Expand: `HKDF-Expand(key, HkdfLabel)`, HkdfLabel being the output length in two bytes, then `prefix || label` and `data`, each after its length in one byte (RFC 8446 section 7.1). `prefix || label` over 255 bytes, `data` over 255, or an output over 255 hash lengths fails when deriving. An empty key is a key.
- Extract: the output must be one hash length. With a salt, the salt is first replaced by the expand of the salt with `prefix || label` and the hash of the empty string (`Derive-Secret(salt, label, "")`, the `"derived"` step); with none it stays empty. A missing key is a hash length of zeros; an empty one is empty (`kdf-tls13-kdf-extract-no-key`, `-empty-key`).

## PKCS12KDF

It is RFC 7292 appendix B over the bytes of `pass` as given, the same derivation as PKCS #12 files (`oxi_ssl::pkcs::pkcs12::derive_key`). `iter` 0 or missing counts as 1; `id` missing is 0, and any other value is taken by its low byte. A digest is needed, an XOF fails when deriving, and so do a missing `pass` or `salt` and an empty `pass` with an empty `salt`. `iter` of 2^32 or more runs on for hours in the oracle; oxi-ssl refuses it as it derives.

## IKEV2KDF

The digest is SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512, `mode` 0 to 2, and `ni` and `nr` 8 to 256 bytes; anything else fails as it is set. When deriving:

- The shared secret (`secret`) is 28 to 1,024 bytes, and the oracle pads it with zeros in front to the next of 32, 48, 66, 128, 256, 384, 512, 768 and 1,024 bytes, the lengths of the ECDH and MODP groups' secrets, before it uses it (`kdf-ikev2kdf-gen-padded`, `-padded-66`). NIST's ACVP vectors, which `kdf_kat.rs` checks the library with, use a 28-byte secret unpadded; the library takes the secret as given, and `kdf` pads it.
- Mode 0 (the default) is `SKEYSEED = prf(Ni | Nr, g^ir)`, one hash length.
- Mode 1 gives a hash length to 2,048 bytes of `prf+`. When `spii` or `spir` is given, even empty, it is the IKE SA's keying material from SKEYSEED (`seed`, one hash length) and `Ni | Nr | SPIi | SPIr`, which needs both SPIs not empty and no `secret`. Otherwise it is a child SA's, from SK_d (`key`, any length but empty) and `[g^ir (new) |] Ni | Nr`.
- Mode 2 is `SKEYSEED = prf(SK_d, g^ir (new) | Ni | Nr)` with SK_d one hash length.

## SNMPKDF

RFC 3414 appendix A.2's password-to-key over any digest: `pass` of fewer than 8 bytes fails as it is set, as section 11.2 requires, and `oxi_ssl::hash::snmpkdf::derive` refuses one too, the output is one hash length, an XOF fails when deriving, and an empty `eid` is allowed but a missing one is not.

## SRTPKDF

The cipher is AES-128-CTR, AES-192-CTR or AES-256-CTR, by any of its names; another cipher, a key of a length other than the cipher's when both are set, a salt under 14 bytes, a `kdr` that is not 0 or a power of 2 up to 2^24, and a label over 7 fail as they are set. The output is RFC 3711 section 4.3's AES-CM keystream from the first 14 bytes of the salt, as long as the label names: the key's length for labels 0, 3 and 6, 20 bytes for 1 and 4, and 14 for 2, 5 and 7. A shorter `-keylen` fails. A longer one gets the key and then whatever the oracle's output buffer held, which it never writes: zeros in a fresh allocation, other bytes in a reused one (`-keylen 33` after a 20-byte key ended in `35`, once). oxi-ssl writes zeros there, so the corpus and `cli_tier3.rs` compare SRTPKDF only at the label's length. With `kdr` and a non-empty `index`, `r` is the index's first 6 bytes (labels 0 to 2, 6 and 7) or first 4 (the SRTCP labels 3 to 5) divided by `kdr`, and a shorter index fails; otherwise `r` is 0. The label goes before `r` in the salt, so `r`'s width moves it even when `r` is 0. ACVP's SRTCP vectors use a 48-bit index, which the library takes (`r` is given in bytes) and `kdf` does not.

## KRB5KDF

RFC 3961 section 5.1's DR: the constant, 1 to a block of bytes, n-folded to a block, encrypted, and each output block encrypted again from the cipher's initial state, so CBC and ECB agree. The key must be the cipher's length and so must the output, except that DES-EDE3-CBC takes 21 bytes, which give DR, and 24, which give RFC 3961 section 6.3.1's random-to-key of its first 21 (DK); DES-EDE3-ECB's 24 bytes are DR (`kdf-krb5kdf-des3-*`). An unknown cipher fails as it is set. The oracle also derives over ChaCha20 and over modes RFC 3961 does not define: CFB, CFB1, CFB8, OFB, CTR, GCM, CBC with ciphertext stealing, and AES key wrap with padding, where a stream mode's block is a byte and so takes a 1-byte constant; CCM, OCB, key wrap without padding and XTS fail as it derives. oxi-ssl refuses them all: as it derives over a cipher its `enc` runs (CTR, ChaCha20, and Triple DES, ARIA and Camellia in CFB and OFB), and as it is set over one `enc` does not run (AES in CFB and OFB, GCM, CCM, OCB, CBC-CTS, key wrap and XTS), as any cipher it does not know fails (`pending.jsonl`, `kdf-krb5kdf-*`, one line for each mode the oracle derives over).

## HMAC-DRBG-KDF

SP 800-90A's HMAC_DRBG instantiated with `entropy || nonce` and no personalization string, then one request of the whole output, of any length. An XOF digest fails as it is set; a missing or empty `entropy` or `nonce`, or a missing digest, when deriving.

## KBKDF over CMAC and `mac CMAC`

With `mac:CMAC`, the cipher is a CBC cipher: AES, ARIA, Camellia, or Triple DES with three keys or two. Another mode, an unknown name, a key of the wrong length, and a key with no cipher fail as they are set. An empty key counts as none, with CMAC as with HMAC and KMAC, and fails as the key derives (`kdf-kbkdf-cmac-empty-key`). The PRF's output, and so a feedback-mode IV, is the cipher's block. DES-EDE-CBC with keys K1 and K2 derives what DES-EDE3-CBC does with K1, K2, K1. `mac -cipher DES-EDE3-CBC` and `DES-EDE-CBC` give an 8-byte tag (SP 800-38B with R64).

## scrypt

The oracle bounds scrypt by its memory alone, `maxmem_bytes` (1025 MiB by default), and runs any `N r p` within it; `cli_tier3.rs` runs one just past 2^24 blocks, which takes seconds, too long for a corpus case. oxi-ssl-hash's own default also bounds the work at 2^24 blocks for its library callers; `kdf` lifts that bound to follow the oracle.

## `dhparam NUMBITS`

512 to 10,000 bits, the generator 2 by default or `-2`, `-3`, `-5`; outside that range it fails as `dhparam: Generating DH key parameters failed`. The oracle's parameters are a safe prime with only its top bit set, in the class 23 modulo 24 for 2, 11 modulo 12 for 3 and 59 modulo 60 for 5, and they carry a privateValueLength: 125 bits to 565, 150 from 566, 175 from 920, 200 from 1137, 225 from 1657, 250 from 2301, 275 from 2671, 300 from 3514, 325 from 3991, 350 from 5054, 375 from 5642, 400 from 6947, 425 from 8418 and 450 from 9216 (`oxi_ssl::pkey::dh::generated_private_bits`). Those are twice the oracle's strength estimate for the modulus, NIST's formula rounded to a multiple of 8, rounded up to a multiple of 25, as RFC 7919's groups have it. To 2671 bits the steps come from `dhparam -quiet N` and `asn1parse` on each side of each step. Past that a safe prime takes the oracle minutes to an hour (3514 bits took 32 minutes), so the steps come from the same estimate as the oracle reports it for an RSA key: a certificate for an N-bit RSA public key, signed by any CA (the modulus need not be a product of two primes), given to `s_server -security_debug_verbose` with any other private key, prints `Certificate chain EE key=RSA, bits=N, security bits=S` before the server refuses the key. Read at every length from 512 to 10,000 bits, S never falls as N grows, and the length it gives steps where generated parameters do at all 15 lengths generated to 2671 bits and at 3513 (275), 3514 (300), 3990 (300) and 4096 (325). NIST's formula in double precision steps one to four bits early at 3513, 3989, 5052, 6944, 8414 and 9215, where the oracle's own arithmetic falls just short of the next multiple of 8. Without `-quiet` the oracle prints random progress characters, and oxi-ssl prints none; neither that nor the random parameters can be recorded, so they are no corpus case or pending line. `cli_tier3.rs`'s `dh_generation_agrees` has each side check the other's parameters with `-check` and compares their text forms but for `p`.
