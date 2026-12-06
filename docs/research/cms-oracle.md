# CMS and PKCS #7 in OpenSSL 4.1.1 and 3.5.10

What `openssl cms`, `openssl smime`, `openssl pkcs7` and `openssl crl2pkcs7` write and accept for SignedData signed with RSA, RSASSA-PSS, ECDSA, Ed25519, Ed448, ML-DSA and SLH-DSA, for the certs-only form, and for the other content types read as structure, and where `oxi-ssl-cms` writes, reads or verifies differently. Certificate path validation is `x509-oracle.md`'s.

## Method

Clean room: behavior comes from the man pages (openssl-cms(1), openssl-smime(1), openssl-pkcs7(1), openssl-crl2pkcs7(1), openssl-verification-options(1)) and from running the binaries with `OPENSSL_CONF=/dev/null`, `LC_ALL=C` and `</dev/null`. No OpenSSL source was read. The rules cited are RFC 5652 (CMS), RFC 2315 (PKCS #7 v1.5), RFC 3370 and RFC 5754 (digest and RSA identifiers), RFC 4056 (RSASSA-PSS), RFC 5753 (ECDSA), RFC 8419 (EdDSA), RFC 9882 (ML-DSA), RFC 9814 (SLH-DSA), RFC 8702 (SHAKE), RFC 6211 (algorithm protection), RFC 5035 and RFC 2634 (ESS signing certificate) and X.690 (BER and DER).

- Fixtures: `scripts/cms-fixtures.sh ORACLE OUTDIR` writes `vectors/oracle/<version>/cms/`: keys from fixed seeds (RSA new each run), an Ed25519 root and intermediate, one signer certificate per family, `cms -sign` messages for 23 signing families (RSA, RSA with `-keyopt rsa_padding_mode:pss`, an RSA-PSS key, P-256, P-384, P-521, Ed25519, Ed448, ML-DSA-44/65/87 and the twelve SLH-DSA sets) detached, attached, without attributes, without certificates and with only content type and digest, five core families also with `-keyid`, `-cades`, PEM, `-stream`, `-md sha384` and detached without attributes; four signers in one message; `smime -sign` messages; `crl2pkcs7` and `pkcs7` messages and the `-print_certs` text; data, DigestedData, EncryptedData and EnvelopedData for every recipient kind; crafted messages re-signed with `pkeyutl -rawin`; and `verdicts.tsv`, the oracle's `cms -verify` outcome on every message under nine option sets.
- Tests in `crates/oxi-ssl-conformance/tests/`: `cms_fixtures.rs` (every message read and written back byte for byte, its shape checked against its options, and the forms built without a signature compared with the oracle's bytes), `cms_verify.rs` (every verdict replayed), `cms_sign.rs` (oxi-ssl's messages compared with 4.1.1's byte for byte, and verified by both oracles), `cms_robustness.rs` (truncations, random changes, the limits and their timings).
- Marks: `[both]` was seen on both binaries, `[4.1.1]` or `[3.5.10]` on that one only.

## What `cms -sign` writes

Structure `[both]`: DER with every SET OF sorted, digestAlgorithms, certificates and signerInfos included, so several signers appear in the order of their encodings, not the order given. `-stream` writes BER with an indefinite length on every constructed element down to the eContent, which is a constructed OCTET STRING of 4,096-byte segments, and does so even for a detached signature, where the man page says the encoding stays DER. Detached is the default; `-nodetach` carries the content. The SignedData version is 1, and 3 with `-keyid` (SignerInfo version 3, subjectKeyIdentifier `[0]`) or with `-econtent_type`; `oxi-ssl-cms` computes RFC 5652 section 5.1's rule and agrees on every fixture. The certificates field holds the signers' certificates and `-certfile`'s, without duplicates, and is left out when there are none (`-nocerts` and no `-certfile`).

Digests `[both]`: `-md` applies to every signer of the command. Without it, 4.1.1 picks SHA-256 for RSA, RSA-PSS and ECDSA on every curve, SHA-512 for Ed25519, SHAKE256 for ML-DSA with signed attributes and SHA-512 without (RFC 9882 section 3.3), and RFC 9814's digest for SLH-DSA: SHA-256 for SHA2 at 128 bits, SHA-512 for the other SHA2 sets, SHAKE128 for SHAKE at 128 bits and SHAKE256 for the others `[4.1.1]`. 3.5.10 has no default for Ed25519, Ed448, ML-DSA or SLH-DSA and fails "no default digest" `[3.5.10]`. SHAKE128 and SHAKE256 digests are 32 and 64 bytes (RFC 8702) and their identifiers carry no parameters, nor do the SHA-2 ones; `smime -sign` gives the digest identifiers NULL parameters instead (`SignedDataBuilder::pkcs7`). Ed448 cannot sign with attributes in 4.1.1 whatever `-md` says ("Error adding SignerInfo"), and signs without them with SHAKE256 `[4.1.1]`; 3.5.10 signs Ed448 with attributes under `-md shake256` and 4.1.1 verifies that `[both]`. EdDSA keeps its scheme's digest whatever `-md` says, with attributes or without: Ed25519 with `-md sha256` writes SHA-512 `[4.1.1]`, where the man page says this only of signing without attributes; ML-DSA without attributes takes `-md sha256` as given. `default_digest` gives 4.1.1's choice and SHAKE256 for Ed448, and `Signer::digest` is ignored for EdDSA as 4.1.1 ignores `-md`.

signatureAlgorithm `[both]`: rsaEncryption with NULL parameters for RSASSA-PKCS1-v1_5 (RFC 3370 section 3.2); rsassaPss with SHA-256, MGF1 with SHA-256 (each NULL-parametered) and a 32-byte salt under `-keyopt rsa_padding_mode:pss`; ecdsa-with-SHA256 and the like over the signer's digest; the key's own identifier, parameters absent, for Ed25519, Ed448, ML-DSA and SLH-DSA, which sign the DER of the signed attributes, or the content when there are none, in their pure form with an empty context. A key that is itself RSA-PSS (rsassaPss SubjectPublicKeyInfo) is signed with PSS but labeled rsaEncryption, and both oracles then refuse their own message with "illegal or unsupported padding mode" `[both]`; `oxi-ssl-cms` writes rsassaPss with the key's parameters, or the digest's when it has none (RFC 4056 section 3), and both oracles verify that.

Signed attributes `[both]`: content type, signing time (UTCTime, unless `-no_signing_time`), S/MIME capabilities (unless `-nosmimecap`) and message digest, sorted as DER sorts a SET OF. The capabilities are AES-256-CBC, AES-192-CBC, AES-128-CBC and DES-EDE3-CBC `[4.1.1]`, with RC2-CBC at 128, 64 and 40 bits and DES-CBC after them `[3.5.10]`; `oxi-ssl-cms` writes 4.1.1's. `-cades` adds signingCertificateV2 whose ESSCertIDv2 hashes the signer's certificate with the signer's digest, leaves the hash algorithm out when it is SHA-256 (its DEFAULT), and names the issuer as a directoryName and the serial number; 4.1.1 fails `-cades` for ML-DSA ("X509 lib"), whose digest is SHAKE256, while `oxi-ssl-cms` writes the attribute with SHAKE256 and both oracles verify it. Neither oracle writes RFC 6211's CMS algorithm protection; `Signer::algorithm_protection` adds it, and both oracles verify such messages.

Determinism: `-keyopt nonce-type:1` gives RFC 6979 ECDSA `[both]`. `-keyopt deterministic:1` fails for ML-DSA and SLH-DSA ("Explicit digest not supported"), so their `cms -sign` signatures are hedged, as are RSASSA-PSS salts. Any `-keyopt` makes `-stream` fail with "illegal zero content" `[4.1.1]`. `smime` takes no `-keyopt`, and after an unknown option it prints its usage and exits 0 `[both]`, so the fixture script checks for the file it asked for.

`smime -sign` `[both]` signs with RSA and ECDSA only: EdDSA fails "signing not supported for this key type", ML-DSA "pkcs7 add signature error", and an RSA-PSS key fails too.

## oxi-ssl writes what the oracle writes

With the same key, certificate, content, options and signing time (read back from the oracle's message, which is the test seam: `Signer::signing_time` takes the time and nothing reads a clock), `SignedDataBuilder` writes 4.1.1's bytes for every RSA, ECDSA (`-keyopt nonce-type:1`), Ed25519 and Ed448 message of `sign/` and every RSA one of `smime/`; every byte but the signature's for ML-DSA, SLH-DSA and RSASSA-PSS, whose oracle signatures are hedged; and every field but the signature for `smime`'s ECDSA messages and the four-signer message, whose nonces the oracle draws. Certs-only messages equal `crl2pkcs7`'s, and data, DigestedData and EncryptedData built from the same parts equal `cms -data_create`, `-digest_create` and `-EncryptedData_encrypt`'s. `ContentInfo::to_der` of a streamed message equals `cms -cmsout -outform DER`'s. `SignedData::print_certificates` equals `pkcs7 -print_certs` for certificates; the CRLs it prints after them are `crl -text`'s, left to the command.

## What `cms -verify` checks

Order `[both]`: the content must be present, the message's or `-content`'s, and `-content` replaces content the message carries; every signer's certificate must be found, among `-certfile`'s first and then, unless `-nointern`, the message's; each signer's path is validated for the `smimesign` purpose unless `-noverify`, with the message's and `-certfile`'s certificates as intermediates; with `-cades`, each signer's signingCertificate(V2) must name its certificate; then, unless `-nosigs`, each signer's attributes are checked and their signature verified (skipped by `-no_attr_verify`), and after that the content is checked against each signer (skipped by `-no_content_verify`). The first failure ends the run.

| Failure | Reasons the oracle prints, last first | `oxi_ssl_cms::Error` |
| --- | --- | --- |
| no content, even with `-nosigs` | no content | `NoContent` |
| a signer's certificate is in neither place | signer certificate not found | `SignerCertificateNotFound` |
| path validation fails | certificate verify error, "Verify error: " and `openssl verify`'s text | `CertificateVerify` with the `VerifyError` |
| `-cades` and no signing-certificate attribute | missing signing certificate attribute | `MissingSigningCertificate` |
| `-cades` and its hash or issuer and serial differ | ess cert id not found ("CAdES Verification failure") | `EssCertIdNotFound` |
| the attributes break the rules below | attribute error | `AttributeError` |
| the signature over the attributes fails | verification failure | `SignatureFailure` |
| an rsaEncryption signature by an RSA-PSS key | illegal or unsupported padding mode | `UnsupportedPadding` |
| the message digest is missing or not an OCTET STRING | content verify error, error reading messagedigest attribute | `ContentVerify` / `MessageDigestUnreadable` |
| the message digest has another length | content verify error, messagedigest attribute wrong length | `ContentVerify` / `MessageDigestWrongLength` |
| the digest or a signature over the content differs | content verify error, verification failure | `ContentVerify` / `Mismatch` |

Attribute rules `[both]`, read from crafted messages: signed attributes need exactly one content type and one message digest, each with one value; at most one signing time, with one value (a GeneralizedTime in 2026 passes); and no countersignature. Unsigned attributes may hold no content type, and may hold an empty countersignature; `oxi-ssl-cms` also refuses a message digest or signing time among them, which RFC 5652 sections 11.2 and 11.3 make signed attributes, and which no fixture tries. Both oracles give every crafted message the same verdict. Unknown attributes, repeated or empty, and a repeated S/MIME capabilities attribute pass. A content type that differs from eContentType passes, against RFC 5652 section 11.1; `oxi-ssl-cms` passes it too. `-cades` checks the attribute only when given. RFC 6211's algorithm protection is not checked: a message whose attribute names another digest verifies `[4.1.1]`, and `oxi-ssl-cms` verifies it too.

The content type, message digest and signing time are read only from a single attribute with a single value: with `-no_attr_verify`, a message digest attribute sent twice fails "error reading messagedigest attribute" `[both]`, as a missing one does.

The signature over the attributes is checked against their DER re-encoding, not the bytes sent: attributes sent in reverse order, or with an indefinite length, but signed sorted, verify `[both]`. `Attributes::to_der` re-encodes the same way, through `ber_to_der` for each value.

## Differences

| Case | Oracle | oxi-ssl | Rule |
| --- | --- | --- | --- |
| an attached message signed without attributes by EdDSA, ML-DSA or SLH-DSA | "no content", "content verify error" `[4.1.1]`, though the same signature over detached content verifies | verifies | RFC 5652 section 5.4, RFC 8419 section 3, RFC 9882 section 3.3, RFC 9814 section 4: without signed attributes the signature covers the eContent the message carries |
| the same signed detached or attached | "invalid eddsa instance for attempted operation" or "provider signature not supported" `[3.5.10]` | verifies | as above |
| bytes after the message in a DER file | ignored | `Error::Der(TrailingData)` | X.690 section 8.1.1: one element; the commands read the first element of a file |
| an RSA-PSS key's message | signs PSS under rsaEncryption and refuses it | signs rsassaPss with parameters, which both oracles verify | RFC 4056 section 3 |

## Bounds

`Limits` caps what a parser reads, and `cms_robustness.rs` shows each cap refusing the input one step past it. Times are the fastest of three parses, measured on 2026-12-06 on the 16-thread development machine under other load, release-optimized test profile:

| Bound (default) | Largest input inside it | Time |
| --- | --- | --- |
| `max_len`, 64 MiB | 64 MiB of one-byte OCTET STRING segments, one level deep | 1.0 s |
| `max_depth`, 16 | the same segments under 14 nested indefinite lengths | 5.4 s |
| `max_depth`, 16 | 200,000 nested indefinite lengths | refused in 4 µs |
| `max_signers`, 64 | 64 SignerInfos of 125 attributes each | 4 ms |
| `max_attributes`, 128 | (the row above) | |
| `max_certificates`, 1,024 | 1,024 certificates | 8 ms |
| `max_len` + 1 | 64 MiB + 1 byte | refused in 0.3 µs |

An indefinite length is found by walking the elements it holds, so input nested that way costs up to the depth times its length: the 5.4 s row against the 1.0 s one. Verifying costs what the signatures cost: one SLH-DSA-SHAKE-256s signer takes 2.7 ms, so 64 take about 0.17 s.
