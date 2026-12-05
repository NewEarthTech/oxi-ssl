# Symmetric ciphers and KDFs: what OpenSSL 4.1.1 and 3.5.10 do that no document says

Every behavior below was found by running the two oracle binaries, by the AEAD unit and its two reviews, and both releases agree on all of them unless a line says otherwise. `crates/oxi-ssl-conformance/tests/{cbc,ctr,hkdf,pbkdf2}_oracle.rs` check most of them on every run, against each oracle in `OXI_SSL_ORACLES`. In the commands, `O` is the oracle binary, `K` is any 16-byte key in hex, and `IV` any 16-byte IV in hex.

## The `kdf` command

- **An empty output is refused.** `O kdf -keylen 0 ...` fails for HKDF and PBKDF2 alike, before any derivation: 4.1.1 says `Non-positive number "0" for option -keylen`, 3.5.10 says `Invalid derived key length.`, and both exit 1. Shown with `O kdf -keylen 0 -kdfopt digest:SHA256 -kdfopt key:secret -kdfopt salt:salt -kdfopt info:info HKDF` and `O kdf -keylen 0 -kdfopt digest:SHA256 -kdfopt pass:password -kdfopt salt:saltsalt -kdfopt iter:1 PBKDF2`; `-keylen 1` works. RFC 5869 and RFC 8018 allow an empty output, and `oxi_ssl::hash::hkdf` and `oxi_ssl::hash::pbkdf2` return one. This is a recorded difference, left in the library: the CLI's `kdf` command (tier 3) must refuse `-keylen 0` itself, with 4.1.1's message.
- **HKDF's limit.** More than 255 hash lengths fails with `EVP_KDF_derive failed` and exit 1, in every mode, `EXPAND_ONLY` included (`-keylen 8161` with SHA-256). The library returns `Error::OutputTooLong` and writes nothing.
- **HKDF refuses an XOF.** `-kdfopt digest:SHAKE256` fails with "xof digests not allowed". The library's `hkdf::*_dyn` return `Error::NotFixedLength` for SHAKE128 and SHAKE256.
- **PBKDF2 refuses zero iterations.** `-kdfopt iter:0` fails with "invalid iteration count". The library returns `Error::ZeroIterations`.

## `enc` with CBC

`O enc -d` writes each block as soon as it knows the block is not the padded last one, and then fails, so a failed decryption still writes output. `oxi_ssl::symm::CbcDecryptor` emits the same bytes before it fails; `cbc_decrypt` returns no plaintext on error.

- 48 bytes of ciphertext whose last block has invalid padding: writes 32 bytes, then fails ("bad decrypt"), exit 1. (`head -c 48 /dev/zero | tr '\0' x | O enc -d -aes-128-cbc -K K -iv IV -nosalt | wc -c`.)
- 40 bytes, not a whole number of blocks, with padding: writes 32 bytes, then fails ("bad decrypt"), exit 1.
- An empty input with padding: writes nothing and fails ("bad decrypt"), exit 1, since there is no block to hold the padding.
- `-nopad` encryption of 40 bytes: writes 32 bytes, then fails ("bad encrypt"), exit 1.
- The oracle test also decrypts ciphertexts of 17 to 40 blocks, past the 16 blocks the library decrypts per batch, padded and with `-nopad`; both releases match the library byte for byte.

## `enc` with CTR

- **The counter is the whole IV.** `O enc -aes-128-ctr` adds one to the IV as a 128-bit big-endian integer and wraps from all ones to zero: with IV `ff…ff`, the second keystream block is `E_K(00…00)`. Shown with `head -c 32 /dev/zero | O enc -aes-128-ctr -K K -iv ffffffffffffffffffffffffffffffff -nosalt` next to `head -c 16 /dev/zero | O enc -aes-128-ecb -K K -nosalt -nopad`. SP 800-38A leaves the counter function to the application.

## AEADs

- **`enc` does no AEAD.** `O enc -aes-128-gcm` and `-chacha20-poly1305` fail with "AEAD ciphers not supported", so no oracle test runs AES-GCM or ChaCha20-Poly1305; their known answers come from NIST ACVP, Wycheproof, and RFC 8439.
- **GCM tags of 1 to 16 bytes.** EVP_EncryptInit(3) documents that `EVP_CTRL_AEAD_SET_TAG` takes any tag length from 1 to 16 bytes for GCM decryption; it is recorded here because SP 800-38D allows only 4, 8, and 12 to 16. `oxi_ssl::symm::AesGcm::decrypt_in_place_detached` does as OpenSSL does, checking the leading bytes of the full tag. Through the `Aead` trait, as TLS uses it, the tag is always 16 bytes.
