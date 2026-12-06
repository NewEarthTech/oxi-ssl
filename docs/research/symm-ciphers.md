# Triple DES, Camellia, and ARIA: what OpenSSL 4.1.1 and 3.5.10 do that no document says

This note covers the default provider's remaining block ciphers: Triple DES (DES-EDE3 and DES-EDE), Camellia, and ARIA. Every behavior below was found by running the two oracle binaries, or read from EVP_CIPHER-DES(7), EVP_CIPHER-CAMELLIA(7), EVP_CIPHER-ARIA(7), EVP_EncryptInit(3), and openssl-enc(1); both releases agree unless a line says otherwise. `crates/oxi-ssl-conformance/tests/symm_ciphers_oracle.rs` checks the `enc` behaviors on every run, against each oracle in `OXI_SSL_ORACLES`. In the commands, `O` is the oracle binary. The CLI's `enc` unit takes these names later; the library leaves each `enc` quirk below to it.

## Which ciphers and modes the default provider has

- **Triple DES.** `O list -cipher-algorithms` shows `DES-EDE3` (ECB), `DES-EDE3-CBC` (`DES3`), `DES-EDE3-CFB`, `DES-EDE3-CFB1`, `DES-EDE3-CFB8`, `DES-EDE3-OFB`, `DES-EDE` (ECB), `DES-EDE-CBC`, `DES-EDE-CFB`, `DES-EDE-OFB`, and `DES3-WRAP`, each `@ default`. EVP_CIPHER-DES(7) leaves `DES-EDE3-CFB` and `DES-EDE3-OFB` out of its default-provider list, but both run. Two-key Triple DES has no CFB1 or CFB8. `enc` runs every one of these by name; `-des-ede3-ecb` and `-des-ede-ecb` are aliases of the ECB names.
- **Single DES is not in the default provider.** `O enc -des-cbc` fails in 4.1.1 with "Unknown option or cipher: des-cbc" and in 3.5.10 with "Error setting cipher DES-CBC" (`unsupported`, it needs the legacy provider). oxi-ssl has single DES only inside Triple DES.
- **Camellia** runs in ECB, CBC, CFB, CFB1, CFB8, OFB, and CTR, and in CBC with ciphertext stealing: `enc -list` does not list `-camellia-128-cbc-cts`, but `O enc -camellia-128-cbc-cts` runs it, CS1 as for AES (docs/research/symm-modes.md), with the same refusals: 1 to 15 bytes fail with no output, and an empty input succeeds with none.
- **ARIA** runs in ECB, CBC, CFB, CFB1, CFB8, OFB, and CTR through `enc`. `O enc -aria-128-gcm` and `-aria-128-ccm` fail with "AEAD ciphers not supported", as AES-GCM does; ARIA-GCM and ARIA-CCM are checked against Wycheproof alone. EVP_CIPHER-ARIA(7) also lists "AES-192-OCB", "AES-128-OCB" and "AES-256-OCB" among ARIA's names, a slip in the page.

## Triple DES keys

- **Parity bits are ignored.** `printf abcdefgh | O enc -des-ede3 -K 000000000000000000000000000000000000000000000000 -nosalt -nopad` and the same with every byte `01` write the same block: permuted choice 1 drops the low bit of each key byte, and nothing checks it. A key with every parity bit flipped encrypts as the key itself.
- **Weak keys are accepted.** The weak keys of SP 800-67 Rev. 2 §3.3.2 (`0101010101010101`, `FEFEFEFEFEFEFEFE`, `E0E0E0E0F1F1F1F1`, `1F1F1F1F0E0E0E0E`), the semi-weak pair `011F011F010E010E` and `1F011F010E010E01`, and bundles whose keys repeat (K1 = K2, which makes DES-EDE3 single DES) all encrypt without a warning. `DesEde3::new` and `DesEde::new` take any key, so neither returns an error; the oracle test runs twelve such keys against both oracles.
- **Short keys.** `O enc -des-ede3 -K 0123` warns "hex string is too short, padding with zero bytes to length" and pads the key with zeros; a longer one is cut. The library takes a key of exactly 24 or 16 bytes, so the CLI must pad or cut as the oracle does.
- **Two-key Triple DES encrypts.** SP 800-67 Rev. 2 allows two-key TDEA for decryption only, and NIST CAVP's two-key multi-block tests decrypt only, but `O enc -des-ede` and `-des-ede-cbc` encrypt as well as decrypt. `DesEde` encrypts too.

## DES3-WRAP is not implemented here

`DES3-WRAP` (`id-smime-alg-CMS3DESwrap`, RFC 3217) is in the default provider but is not part of this unit. `O enc -des3-wrap` fails on standard input with "Unstreamable cipher mode"; from `-in FILE` it warns "iv not used by this cipher" and draws a random IV, so the same 24-byte key wraps to a different 40 bytes on each run, and only unwrapping can be compared. RFC 3217 needs SHA-1 for its checksum and a random IV, so the library would take the IV as a parameter beside a wrapper that draws it.

## Lengths and pieces

- Every stream mode (CFB, CFB1, CFB8, OFB, CTR) takes any length and matches at every length from 0 to three blocks and at 1000 to 20,000 bytes, in both directions and however the library's calls split the data.
- ECB and CBC with padding and with `-nopad` fail exactly where AES does: a partial block without padding, a decryption whose last block's padding is bad, or an empty padded decryption, after writing the same bytes (docs/research/symm-oracle.md). For Triple DES the padding is 1 to 8 bytes.
- CBC-CTS for Camellia is compared up to 4096 bytes: OpenSSL runs ciphertext stealing on each piece enc reads (8192 bytes in 4.1.1, 4096 in 3.5.10), as for AES.
