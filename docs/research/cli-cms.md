# `cms`, `smime`, `pkcs7` and `crl2pkcs7` as the oracles run them

Black-box behavior of the four commands in OpenSSL 4.1.1 that openssl-cms(1), openssl-smime(1), openssl-pkcs7(1) and openssl-crl2pkcs7(1) do not spell out, found by running the binary, and where oxi-ssl differs. `oxi-ssl` follows 4.1.1 (ADR 0005). Commands ran with `OPENSSL_CONF=/dev/null` and stdin from `/dev/null` in a copy of the corpus fixtures (`rust/app-cases/files/cms/`, made by `cms_fixtures` in `scripts/cli-cases.sh`). No OpenSSL source was read. What the messages hold, and how the CMS library builds, verifies and decrypts them, is `docs/research/cms-oracle.md`; this note is the command layer.

## One engine, two commands

`cms` and `smime` are one engine (`crates/oxi-ssl-cli/src/commands/cms.rs`) over `oxi_ssl::cms`. `smime` differs where the oracle does:

| | `cms` | `smime` |
| --- | --- | --- |
| messages | CMS | PKCS #7 v1.5 (`SignedDataBuilder::pkcs7`, `EnvelopedDataBuilder::pkcs7`) |
| MIME types | `application/pkcs7-mime`, `application/pkcs7-signature` | `application/x-pkcs7-mime`, `application/x-pkcs7-signature` |
| PEM label | `CMS` (reads `CMS` and `PKCS7`) | `PKCS7` |
| exit after a usage error | 1 | 0, for every usage error |
| no operation | `No operation option (-encrypt\|-decrypt\|-sign\|-verify\|...) specified.` | `No operation (-encrypt\|-sign\|...) specified` |
| verify lines | `CMS Verification successful` / `failure` (`CAdES Verification ...` with `-cades`) | `Verification successful` / `failure` |
| a message that does not read | `Error reading SMIME Content Info`, exit 2 | `Error reading S/MIME message`, exit 2 |
| a decryption that fails | `Error decrypting CMS using private key`, `... using secret key`, `... using password` when no recipient opens, `Error decrypting CMS structure` when the content fails | `Error decrypting PKCS#7 structure`, whatever failed |
| signers | any key; a signer that does not load exits 2 | RSA and ECDSA only (EdDSA, ML-DSA, SLH-DSA and RSA-PSS keys fail with the error stack alone); a signer that does not load exits 3 |
| recipients | every kind; a parameter is a `recipient certificate` | RSA only (`Error creating PKCS#7 structure`); a parameter is a `recipient certificate file` |
| signing time | unless `-no_signing_time` | always |

## The command line

- Options are read in order and stop at the first argument that is not one; what follows are recipient certificates. `-cert...` (the line `cms -help` shows) takes a value and ends the options too. An unknown option names a cipher: `cms: Unknown option or cipher: X` with no usage hint, exit 1 (`smime` adds the hint and exits 0); a second one is `Multiple cipher or unknown options: -A and -B` with the hint. `-md bogus` is `cms: Unknown option or message digest: bogus`.
- The last operation option wins (`-sign -encrypt` encrypts). `-inform`/`-outform` take `parm`: a word starting with `s` is S/MIME, PEM and DER as `FileFormat` reads them, others `Bad format "X"; must be one of:  pem der smime` (`opts::MailFormat`).
- Pairs act where they stand: `-signer` opens a signer, `-inkey` gives the open signer its key (a second `-inkey` without a `-signer` between is `Illegal -inkey without -signer`, exit 1), a signer without `-inkey` reads its key from its certificate file; `-keyopt` applies to the open signer, or when encrypting to the last `-recip` (`No key specified` and the hint otherwise); `-recip` loads its certificate at once when `-encrypt` came before it (`recipient certificate file`, exit 1); `-recip_kdf` and `-recip_ukm` need a `-recip` before them (`No recipient specified`).
- Only the last `-certfile` counts, for signing and verifying alike (`cms-sign-ed25519-certfile-twice`); `crl2pkcs7`'s are all read.
- Values checked as read: `-secretkey` (`Invalid key X`, no hint), `-secretkeyid` (`Invalid id X` and the hint), `-econtent_type` (`Invalid OID X` and the hint, a dotted form or a name), `-nameopt` (the hint alone), the validation options as `verify` checks them.
- Then, in order: no operation; `-sign` with no signer (`No signer certificate specified`); `-decrypt` with no key (`No recipient certificate or key specified`); `-encrypt` with no recipient (`No recipient(s) certificate(s) specified`); a parameter beside another operation (`Warning: recipient certificate file parameters ignored for operation other than -encrypt`, and the command goes on). `-config F` prints `Using configuration from F` and loads it as config(5), its errors as `x509`'s.
- Exit codes: 1 for the command line, 2 for an input that does not read (a file, a key, a certificate, `-content`: `Can't read content file F`, `-CAfile`: `Error loading file F`), 3 for a message that cannot be made (`Error creating CMS structure`), 4 for one that does not verify or decrypt, 5 for signers or certificates that cannot be written (`Error writing signers to F`, `Error writing certs to F`). `-verify_retcode` makes a failed verification exit 32, plus the path validation error's number when that failed (52 for error 20).

## S/MIME

Written (`crates/oxi-ssl-cli/src/mime.rs`):

- `-to`, `-from`, `-subject` lines first, then `MIME-Version: 1.0`. Header lines end in LF, or CRLF with `-crlfeol`; base64 lines always end in LF, 64 symbols to a line.
- A detached signature is `multipart/signed; protocol="...signature"; micalg="..."; boundary="----HEX"`, a blank line, `This is an S/MIME signed message`, the content part, the signature part with `name="smime.p7s"` and its disposition, and the closing boundary. The boundary is 16 random bytes in upper-case hex. `micalg` names each digest of the message: `sha1`, `sha-256`, `sha-384`, `sha-512`, `shake-128`, `shake-256`, `md5`, and `unknown` for the others (SHA-224, SHA-3, SHA-512/256), comma-joined in the digestAlgorithms' order.
- Anything else is one part: `Content-Disposition: attachment; filename="smime.p7m"`, `Content-Type: application/pkcs7-mime; smime-type=TYPE; name="smime.p7m"` with `signed-data`, `certs-only` (no signer), `enveloped-data`, `authEnveloped-data` or `compressed-data`, and no `smime-type` for data, DigestedData and EncryptedData.

Read, as both oracles read it (`mime_messages_read_as_the_oracles_read_them`, 40 messages): the header block ends at the first empty line, a line of white space being no end; a header's value runs from its colon to the first `;`, without the white space and quotes around it, and the parameters follow; a line that starts with white space continues the header before it with more parameters, never more of its value, so a value on a folded line is no value; a parameter is `name=value`, its name running to the `=`, so a `;` before it is part of the name, a name or a quoted value left open at a line's end is dropped, and the first parameter of a name counts; names, types and parameter names are matched without regard to case; the first `Content-Type` counts, and an empty one is no type; lines without a colon and other headers are ignored. A `multipart/signed` body splits at lines that start `--BOUNDARY`, and its first part is the content, each line's ending stripped and the lines joined by CRLF, the line end before the next boundary dropped. A `pkcs7-mime` body is base64 by EVP_DecodeUpdate(3)'s rules: spaces, tabs, CRs and LFs skipped, a `-` where a group of four would start ends it, `=` pads only the last group, and any other byte, padding elsewhere or a short last group fails it ("decode error"). No `Content-Type` is `no content type`, another type `invalid mime type`.

Text: what is signed or encrypted is read in S/MIME's canonical form unless `-binary`: the oracle reads it a line at a time into a 1,024-byte buffer, so in pieces of at most 1,023 bytes, and strips the CRs before each piece's end and the newline, then writes CRLF where there was a newline. A CR that a piece boundary lands after is lost (`cms-sign-long-line`). `-asciicrlf` also strips the spaces before a newline (not tabs) and the blank lines at the end, and declares id-ct-asciiTextWithCRLF; a detached content of that type is verified in the same form. `-text` puts `Content-Type: text/plain` and a blank line before the canonical text, and nothing with `-binary`; on `-verify` and `-decrypt` it takes off MIME headers that say `text/plain` (any case, parameters allowed) and fails otherwise ("invalid mime type", "mime parse error").

## Streaming

`-stream` and `-indef` write BER (`commands/cms/stream.rs`): an indefinite length on every constructed element from the ContentInfo down to the content, the content a constructed OCTET STRING of 4,096-byte segments, everything else DER. The oracle reads content 4,096 bytes at a time, so encrypted content comes out per 4,096 bytes of plaintext: for CBC, 4,096-byte segments, the whole blocks of the rest, then the padded last block alone; for GCM as much as it takes (`streamed_ciphertext_is_cut_as_the_oracle_cuts_it`). With `-outform DER` or `PEM`, `-stream` carries the signed content even without `-nodetach`; with S/MIME a detached signature stays DER in its multipart. `-noindef` turns it off. `-sign` and `-encrypt` stream as the oracle does: the input is read 64 KiB at a time and canonicalized as it comes, each 4,096-byte segment is digested or encrypted and written as it is made, and PEM and S/MIME are written in base64 lines as the bytes come, so the command holds about 6 MB whatever the size of the content (`SignedDataStream` and `EnvelopedDataStream` in the CMS library). AES-GCM and ChaCha20-Poly1305 content streams the same way: oxi-ssl-symm seals them in pieces (`GcmSealer`, `ChaCha20Poly1305Sealer`), every byte of each segment encrypted as it is read, to the ciphertext and tag one call over the whole would give, and the tag goes after the last segment. AES-CCM content is the exception, and keeps the plaintext until the end: CCM's first block, B_0, holds the length of the whole plaintext (NIST SP 800-38C, appendix A.2.1), and the tag's CBC-MAC starts from it, so nothing can be encrypted before the last byte is read. (Neither oracle writes AES-CCM or ChaCha20-Poly1305 content at all; both decrypt every streamed AES-GCM message oxi-ssl writes, `cms_stream_aead.rs`, and check its ChaCha20-Poly1305 ones part by part with their own key unwrap, ChaCha20 and Poly1305.) Decryption is not streamed under any authenticated cipher: no plaintext is released before the tag checks. Measured on 2026-12-07 at load 9 to 10, fastest of three interleaved runs at 100 MB and one at 1 GB, output to /dev/null: `-stream` under AES-256-GCM, AES-128-GCM and ChaCha20-Poly1305 peaks at 5 to 6 MB resident at both sizes, against 7 MB for both oracles and 291 MB and 2.9 GB for oxi-ssl before; 1 GB takes 10.8 s under AES-256-GCM (the oracles 0.8 to 0.9 s), 8.4 s under AES-128-GCM and 1.2 s under ChaCha20-Poly1305. Each is no more than the bench harness's one-shot seal of the same bytes, so the time is AES's and GHASH's without AES-NI and carry-less multiplication, `docs/PERFORMANCE.md`'s gap. Without `-stream` the whole input is read, as the oracle reads it, and the content is written into the message's DER on the way out rather than copied into it. Measured on 2026-12-07 at load 12 to 24, fastest of three interleaved runs at 100 MB and one at 1 GB: `-stream` signing and encryption peak at 6 MB against the oracles' 7 to 8 MB at both sizes; without `-stream`, signing peaks at 0.96 GB for 1 GB of content against 1.9 GB, and verifying and decrypting at 1.9 GB against 2.2 to 2.6 GB. The time of streamed signing is SHA-256's (`dgst -sha256` of 1 GB takes 5.2 s here against 0.9 s, the SHA-NI gap of `docs/PERFORMANCE.md`), and of encryption and decryption AES's (`enc -aes-256-cbc` 37 s against 2 to 5 s); with those two gaps taken out, by subtraction, every operation takes less time than the oracle's.

## Verifying and decrypting

- Reading: the commands hold the whole input before they parse it, so its length is the only bound on its size: the CMS library reads it under its default `Limits` but with `max_len` set to the input's length (`Limits::with_max_len`), keeping the bounds on nesting and counts. A message past the library's 64 MiB default verifies and decrypts as the oracle's do (1 GB from either oracle).
- Verifying: the trust store as `verify` loads it (`-CAfile`, `-CApath`, `-CAstore`, their defaults and `-no-*`), purpose `smimesign` unless `-purpose`, and the validation options; the CMS library's `SignedData::verify` checks the rest. A detached content (`-content`, or the multipart's first part) is read in canonical form unless `-binary`. A failure in the content check comes after the oracle has written the content, so the content is written then too; any other failure writes nothing. `-signer F` writes the signers' certificates, `-certsout F` the message's.
- Decrypting: `-secretkey` (with `-secretkeyid` or without), then `-inkey` (or `-recip`'s file), then `-pwri_password`. `-recip` picks the recipient but is not checked against the key. The CMS library opens the recipients and the content in one call, so the line is chosen by the failure: one about a recipient (no match, an unwrap, key agreement, an RSA failure under `-debug_decrypt`) names the key, one about the content does not.
- Reason lines: where the oracle explains a failure only in its error stack, oxi-ssl prints one line shaped as a stack line, `00000000:error:00000000:CMS routines::REASON:::DATA`, with the oracle's reason (the cause of a content failure on a line before it), so scripts that look for `bad decrypt` or `unable to get local issuer certificate` find them, and the corpus's `stack` normalizer takes them as it takes the oracle's.

## The other content types

`-data_create` and `-data_out`; `-digest_create` (SHA-1 unless `-md`; `-econtent_type` does not reach it) and `-digest_verify` (`Verification successful`); `-EncryptedData_encrypt` needs a cipher (`no cipher`, exit 3) and `-secretkey` of its length, and writes a random IV as the parameters; the CMS library builds EncryptedData around a ciphertext the caller makes and does not decrypt it, so the command encrypts and decrypts with `enc`'s engine, any of its ciphers that has an object identifier (Camellia CBC passes both oracles). `-cmsout` writes the message again in `-outform` (DER re-encoded), `-print` writes `ContentInfo::print`, `-noout` nothing. `-compress` fails as 4.1.1 does, which has no zlib.

`pkcs7` reads the `PKCS7` label or DER and writes DER again; `-print_certs` prints each certificate's `subject=` and `issuer=` lines (not with `-quiet` or `-text`), its text with `-text`, its PEM (not with `-noout`), and a blank line, then each CRL's `crl -text` and PEM. `crl2pkcs7` writes version 1, an empty digest set, `data` with no content, the certificates of every `-certfile` in file order (a field, empty if need be, once any `-certfile` is given), the CRL unless `-nocrl`, and no signer.

## Agreement

`crates/oxi-ssl-conformance/tests/cli_cms.rs`, run with both oracles:

| Comparison | Oracle | Runs | Agree | Differ by rule | Oracle limits |
| --- | --- | ---: | ---: | ---: | ---: |
| recorded `cms -verify` verdicts through the binary | 4.1.1 | 1,465 | 1,408 | 57 | |
| | 3.5.10 | 1,321 | 1,315 | 6 | |
| recorded `cms`/`smime -decrypt` runs through the binary | 4.1.1 | 900 | 896 | 4 | |
| | 3.5.10 | 529 | 525 | 4 | |
| oxi-ssl signs (`cms` and `smime`, 15 families, 6 forms), oracle verifies | 4.1.1 | 105 | 101 | | 4 |
| | 3.5.10 | 105 | 99 | | 6 |
| oracle signs, oxi-ssl verifies | 4.1.1 | 105 | 96 | | 9 |
| | 3.5.10 | 105 | 44 | | 61 |
| oxi-ssl encrypts (11 recipient kinds, 4 ciphers, 4 forms, and `smime`), oracle decrypts | 4.1.1 | 185 | 185 | | 0 |
| | 3.5.10 | 185 | 137 | | 48 |
| oracle encrypts, oxi-ssl decrypts | 4.1.1 | 185 | 172 | | 13 |
| | 3.5.10 | 185 | 124 | | 61 |
| EncryptedData (5 ciphers), data and DigestedData (3 forms), both ways | 4.1.1 | 22 | 22 | | |
| | 3.5.10 | 22 | 22 | | |
| the key wrap of ECDH and ML-KEM recipients (`-aes128-wrap`, `-aes192-wrap`, `-aes256-wrap`): oracle prints the one asked for and decrypts | 4.1.1 | 6 | 6 | | |
| | 3.5.10 (ECDH) | 3 | 3 | | |
| X25519, X448, ECDH and ML-KEM recipients with CBC, GCM, CCM and ChaCha20-Poly1305 content, oxi-ssl both ways | none | 32 | 32 | | |

Limits: what an oracle cannot make or read at all (3.5.10 has no ML-KEM and no default digest for EdDSA, ML-DSA and SLH-DSA; 4.1.1 signs Ed448 only without attributes and cannot verify those attached; both label an RSA-PSS key's signature rsaEncryption and refuse it). The corpus holds 411 cases recorded from 4.1.1; both replays pass them all.

## Differences, each with its rule

| Case | 4.1.1 | oxi-ssl | Rule |
| --- | --- | --- | --- |
| attached EdDSA, ML-DSA or SLH-DSA without attributes | "no content" | verifies | RFC 5652 section 5.4, RFC 8419 section 3 |
| Ed448 with attributes | no digest, fails | SHAKE256 | RFC 8419 section 3.1 |
| `smime -verify` of an EdDSA message | no EdDSA in its PKCS #7 code | verifies | RFC 8419 |
| a ciphertext that fails its padding check, an EncryptedData under a wrong key | writes the blocks before the last | writes nothing | no unauthenticated plaintext is released |
| AES-CCM, ChaCha20-Poly1305 content | refused | encrypted and decrypted | RFC 5084, RFC 8103 |
| `-stream` after a `-keyopt`, or on empty input | fails | streams | an oracle defect |
| an S/MIME body with bytes that are not base64 a few lines past the message's end | reads ahead a fixed amount and never sees them | "decode error", exit 2 | EVP_DecodeUpdate(3): the body is decoded whole by the rules the oracle documents |
| `-stream` with AES-CCM content | refused, as all AES-CCM content | holds the plaintext until it encrypts it | NIST SP 800-38C appendix A.2.1: CCM's first block holds the plaintext's length |
| error 43 under `-explicit_policy` | prints the policy lines | the error alone | the CMS library reports the error, not the policy sets |
| the library's own differences | | | `docs/research/cms-oracle.md` |

## Not here

Each in `rust/app-cases/pending.jsonl` with its reason: signed receipts (`-sign_receipt`, `-verify_receipt`, `-receipt_request_*`, `-rctform`), `-resign`, `-digest`, `-verify_partial` and `-originator`, which need what the CMS library does not have (adding a signer to a message, signing a given digest, a per-signer report, an originator certificate); `-nochain`, since the library always takes the message's certificates as intermediates; `-x509_strict`, the Suite B modes and proxy certificates; `-print` under a `-nameopt` other than the default, since the library's printer takes no flags; `pkcs7 -print`, whose template the library does not print; content ciphers other than the library's (Camellia, ARIA, other modes), cofactor ECDH and PSS salt lengths; `-uncompress`; `-writerand`'s random file. The provider options change nothing.
