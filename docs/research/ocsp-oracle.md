# OCSP in OpenSSL 4.1.1 and 3.5.10

What `openssl ocsp` writes as a client and as an `-index` responder, what it accepts when it reads and verifies a response, and where `oxi-ssl-ocsp` differs. Certificate path validation is `x509-oracle.md`'s.

## Method

Clean room: behavior comes from openssl-ocsp(1), openssl-verification-options(1), and running the binaries with `OPENSSL_CONF=/dev/null`, `LC_ALL=C` and `</dev/null`. No OpenSSL source was read. The rules cited are RFC 6960 (OCSP), RFC 8954 (the nonce), RFC 5280 (CRL reasons, extensions) and X.690 (BER and DER).

- Fixtures: `scripts/ocsp-fixtures.sh ORACLE OUTDIR` writes `vectors/oracle/<version>/ocsp/` (its header lists every file): an Ed25519 root and a second root, an intermediate, leaves, one delegated responder per signing family (22: RSA, RSA-PSS, ECDSA on P-256, P-384 and P-521, Ed25519, Ed448, ML-DSA-44/65/87, the twelve SLH-DSA sets), responders without OCSPSigning, with anyExtendedKeyUsage only, with nocheck, of the other root, under the intermediate, and with the root's key under another name; 14 requests; 85 responses (54 from `-index`, the family set, and statuses alone, and 31 crafted ones re-signed with `pkeyutl -rawin`); CRLs; and `verdicts.tsv`, the oracle's standard output and error on 254 `ocsp -respin` runs.
- Tests in `crates/oxi-ssl-conformance/tests/`: `ocsp_fixtures.rs` (every request and response read, written back byte for byte, and printed; CertIDs; requests built and signed to the oracle's bytes), `ocsp_verify.rs` (every verdict replayed with the clock now and 400 days on, the command's flow included), `ocsp_sign.rs` (every `-index` response answered again by `Responder`, and oxi-ssl's responses verified by both oracles), `ocsp_robustness.rs` (truncations, random changes, the limits and their timings).
- Marks: `[both]` was seen on both binaries, `[4.1.1]` or `[3.5.10]` on that one only.

## Requests

`-issuer` then `-cert` or `-serial` adds a CertID `[both]`: SHA-1 unless a digest option (`-sha256`, `-sha512`, any `dgst` name) comes before it, the algorithm with NULL parameters, the SHA-1 of the issuer's subject Name DER and of its subjectPublicKey BIT STRING value, and the serial number. A nonce is added unless `-no_nonce`: 16 random bytes as an OCTET STRING inside the extnValue (RFC 8954), not critical. `-signer` signs the TBSRequest with the key's default algorithm, sets requestorName to the signer's subject as a directoryName, and carries the signer's certificate and `-sign_other`'s unless `-no_certs`. ECDSA request signatures take a random nonce. `RequestBuilder` writes the same bytes, signatures included for Ed25519 (`ocsp_fixtures.rs`).

## The responder (`-index`)

Fields `[both]`: version left out, responderID by name (the signer's subject) or with `-resp_key_id` by key (SHA-1 of the signer's subjectPublicKey bits), producedAt and every thisUpdate the time of the run, nextUpdate only with `-nmin` or `-ndays`, the request's nonce extension copied whole, and certs holding the signer's certificate then `-rother`'s, or none with `-resp_no_certs`. Default signature algorithms `[both]`: sha256WithRSAEncryption, rsassaPss (SHA-256, MGF1 over SHA-256, 32-byte salt) for an RSA-PSS key, ecdsa-with-SHA256 on every curve, and the key's own algorithm for Ed25519, Ed448, ML-DSA and SLH-DSA. `-rsigopt nonce-type:1` (RFC 6979) and `-rsigopt deterministic:1` (ML-DSA, SLH-DSA) both work here, unlike `cms -sign`, so every family but RSA-PSS signs deterministically.

Index lines `[both]`: `V` is good, `R` revoked with its time and reason, `E` leaves the certificate out of the response, a serial the index lacks and a CertID whose issuer is none of `-CA`'s are unknown. `privilegeWithdrawn` and `AACompromise` print "invalid reason code" and give no reason; `CAkeyTime,TIME` gives cACompromise and an invalidity date singleExtension; `keyCompromise,TIME` gives keyCompromise alone; a hold instruction is dropped. `Responder` with a `StatusSource` answers every `-index` fixture to the oracle's bytes (86 responses), RSA-PSS's but for its salt.

## Reading

BER is read `[both]`: indefinite lengths, non-minimal lengths, and a response OCTET STRING in segments. The signature is checked over the DER each oracle writes back from what it parsed, which is not always the DER rewriting of the bytes as read (`crafted/`):

| tbsResponseData sent | Signed over | Verifies `[both]` |
| --- | --- | --- |
| a five-octet or indefinite length | the DER | yes |
| the same | the bytes as sent | no |
| the responder Name in a long-form length | the bytes as sent | yes |
| the same | the DER | no |
| an extension's critical FALSE written out | the DER without it | yes |
| critical TRUE as `01` | the bytes as sent | yes |
| critical TRUE as `01` | the DER (`FF`) | no |
| version `[0]` INTEGER 0 written out | the bytes as sent | yes |

So a Name keeps its bytes as read, a critical BOOLEAN keeps a non-zero contents octet and is left out when zero, and everything else becomes DER. `BasicResponse::signed_data` computes the same bytes from the input (the module `ber`), and `to_der` gives back the input. Both oracles also read an empty extension list, a nonce twice, an unknown critical response extension, version v2, a revocation reason of 7 (printed "(UNKNOWN)"), and a CertID whose SHA-1 has no NULL parameters; `oxi-ssl-ocsp` reads them all.

## Verification

Order `[both]`, the first failure ending it, each with the error `openssl ocsp` prints and `oxi_ssl_ocsp::Error`:

| Step | Failure | Oracle reason | Error |
| --- | --- | --- | --- |
| find the signer by responderID: `-verify_other` first, then the response's certificates unless `-no_intern` | none matches | signer certificate not found | `SignerNotFound` |
| the signature, unless `-no_signature_verify` | it does not verify | signature failure | `SignatureFailure` |
| the signer's path, unless `-no_cert_verify` or `-trust_other` with the signer found in `-verify_other`: intermediates the response's certificates and `-verify_other`'s, none at all with `-no_chain`, purpose `ocsphelper` unless `-purpose` | path validation fails | certificate verify error, "Verify error: " and `verify`'s text | `CertificateVerify` |
| unless `-no_cert_checks`: at least one SingleResponse | none | response contains no revocation data | `NoRevocationData` |
| every CertID names one issuer, and the signer is it, or the signer's issuer is it and the signer has id-kp-OCSPSigning (anyExtendedKeyUsage does not count), or else the path's root is trusted for OCSPSigning (`x509 -addtrust OCSPSigning`, anyExtendedKeyUsage does not count) unless `-no_explicit` | none holds | (missing ocspsigning usage,) root ca not trusted; nothing at all under `-no_explicit` | `RootCaNotTrusted` |

A responder with id-pkix-ocsp-nocheck has its whole path validated without CRL checks under `-crl_check` and `-crl_check_all` `[both]`: a nocheck responder under an intermediate verifies with no CRL for the intermediate, and a revoked nocheck responder verifies, where a responder without it fails "certificate revoked". RFC 6960 section 4.2.2.2.1 exempts the responder's own certificate; `oxi-ssl-ocsp` does as the oracles do. `ocsp_signing_anchors` reads the trust settings `-CAfile` carries, since `oxi-ssl-x509` keeps them private.

The command `[both]`: when verification fails and `-issuer` was given, it verifies again with the `-issuer` certificates in place of `-verify_other`'s and passes if either try does, printing both tries' errors. The nonce is checked before verification unless `-noverify`: different nonces print "Nonce Verify error" and stop; a nonce in the request alone prints "WARNING: no nonce in response" and goes on; a nonce in the response alone, or none, passes (`check_nonce`, `NonceCheck`). `-noverify` skips verification and the nonce. The statuses print after verification, failed or not.

## Status

A status is found by the first SingleResponse with the same hash algorithm (its parameters ignored), hashes and serial number `[both]` (`CertId::matches`); a response with `-rcid sha256` answers a SHA-1 request with SHA-256 CertIDs, which a SHA-1 request then does not find. The window is checked against the clock, not `-attime`, in this order, 4.1.1 stopping at the first failure and 3.5.10 printing every one: thisUpdate later than now plus `-validity_period` (300 s) "status not yet valid"; with `-status_age`, thisUpdate older than that "status too old", with or without a nextUpdate, though the man page speaks only of responses without one; nextUpdate earlier than now less the period "status expired"; nextUpdate before thisUpdate "nextupdate before thisupdate" `[both]`. `-status_age` past 2^31 - 1 is refused as an option. `SingleResponse::check_validity` returns the first failure; `Verified::status` gives a `Status` only for a found SingleResponse inside the window.

## Printing

`print_request` and `print_response` write `-req_text` and `-resp_text` up to the certificates, which the command prints after them as `x509 -text` does with their PEM, byte for byte for every fixture of 4.1.1 `[4.1.1]`. 3.5.10 prints signature dumps 18 octets to a line, not 24 `[3.5.10]`.

## Differences

| Case | Oracle | oxi-ssl | Rule |
| --- | --- | --- | --- |
| `-rcid` CertIDs | serial number 0 in each `[both]` | the request's serial number | RFC 6960 section 4.1.1: serialNumber is the certificate's |
| a successful response without responseBytes | reads it, then "Error parsing response", "no response data" | reads it; `basic()` fails `NoResponseData` | same outcome, at a different step |

Verification verdicts: 254 runs per oracle, every one agreeing in verdict, reasons and status lines, no false accept (`ocsp_verify.rs`).

## Mutations

48 mutants, each a one-line change run against the crate's unit tests and the four `ocsp_*.rs` tests with both oracles after a control run of the unchanged tree passed: 28 on verification (the signer's lookup, the signature and its padding bits, each of `-no_intern`, `-trust_other`, `-no_cert_verify`, `-no_chain`, `-no_cert_checks`, `-no_explicit`, nocheck, the intermediates, each authorization rule, the purpose, the nonce, and each validity check and its period), 4 on the limits, 5 on CertID matching, 4 on the re-encoding the signature covers, 3 on the responder, 1 on finding the responder by name, 2 on the default signature algorithms and 1 on printing. All 48 are killed. A first run left two alive, which the tests then gained: a missing response nonce taken for a match (the replay now checks the oracle's warning both ways) and a CertID compared without its hash algorithm (`crafted/certid-other-algorithm.der`, SHA-1 hashes labeled SHA-256).

## Bounds

`Limits` caps what a reader reads, and `ocsp_robustness.rs` shows each cap refusing the input one step past it. Times are the fastest of three parses, measured on 2026-12-06 on the 16-thread development machine under other load, release-optimized test profile:

| Bound (default) | Largest input inside it | Time |
| --- | --- | --- |
| `max_len`, 1 MiB | a 1,048,442-byte response | 1.1 ms |
| `max_len` | the same in BER, the OCTET STRING in 1-byte segments | 4.7 ms |
| `max_len` | 1 MiB of elements under 30 nested indefinite lengths | 33 ms |
| `max_responses`, 1,024 | 1,024 SingleResponses | 1.1 ms |
| `max_certificates`, 64 | 64 certificates | 0.13 ms |
| `max_extensions`, 64 | 64 response extensions | 0.03 ms |
| `max_len` + 1 | 1 MiB + 1 byte | refused in 30 ns |
| the BER walker's depth, 32 | 200,000 nested indefinite lengths | refused in 1.5 µs |

Verifying costs what the signature and the path cost; an SLH-DSA-SHAKE-256s signature is the slowest at a few milliseconds.

## For part 2

The `ocsp` command needs: the index file parsed into a `StatusSource` (the reason mapping above), `-CA` read as the `Responder`'s CAs, `-nmin`/`-ndays` as `next_update_after`, `-resp_key_id` as `by_key`, `-rother` and `-resp_no_certs` as `certificates`, `-rmd`/`-rsigopt` as `algorithm`; the client flow above (nonce first, the second try with `-issuer`'s certificates, the status lines); `-CAfile` read with `TrustStore::add_pem` and `ocsp_signing_anchors`; HTTP for `-url`, `-host`, `-port`; and for TLS, `status_request` (RFC 6066 section 8, RFC 8446 section 4.4.2.1) carrying an `OcspResponse` in the server's Certificate entry, checked with `BasicResponse::verify` and `Verified::status`, and a `Revocation` for `oxi_ssl_x509::verify_with`.
