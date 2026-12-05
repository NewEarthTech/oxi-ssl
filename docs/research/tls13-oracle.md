# TLS 1.3 handshakes with OpenSSL 4.1.1 and 3.5.10

What `openssl s_server` and `openssl s_client` do in a TLS 1.3 handshake with the post-quantum groups and signature schemes, how `oxi-ssl-tls` interoperates with them in both roles, and where the oracles print, log, or behave in ways a test has to know about. The record layer and key schedule underneath are in the M8 part 1 tests (`tls13_oracle.rs`, `tls13_key_schedule_oracle.rs`, `tls13_rfc8448.rs`).

## Sources

Clean room: no OpenSSL source was read. Behavior comes from the man pages (openssl-s_client(1), openssl-s_server(1), openssl-ciphers(1), SSL_CONF_cmd(3), SSL_CTX_set_keylog_callback(3), openssl-speed(1)) and from running the binaries with `OPENSSL_CONF=/dev/null` and `LC_ALL=C`.

| Document | Version used | What it settles |
|---|---|---|
| RFC 9846, TLS 1.3 | July 2026 (obsoletes RFC 8446 and RFC 8422) | The handshake, extensions, alerts, the HelloRetryRequest rules (§4.2.4), the ECDHE share format (§4.3.8.2), the all-zero X25519 and X448 check (§7.4.2), KeyUpdate and its 2^48 − 1 epoch limit (§4.7.3), `general_error` |
| RFC 8446 | August 2018 | Section numbers the brief cites; RFC 9846 renumbered them (8446 §4.1.3 is 9846 §4.2.3, 8446 §4.2.8.2 is 9846 §4.3.8.2) |
| RFC 10024 (was draft-ietf-tls-ecdhe-mlkem) | August 2026 | X25519MLKEM768 (0x11EC), SecP256r1MLKEM768 (0x11EB), SecP384r1MLKEM1024 (0x11ED): share order, lengths, the encapsulation key check and ciphertext length check with `illegal_parameter`, `internal_error` for any other decapsulation failure |
| RFC 9954 (was draft-ietf-tls-hybrid-design) | July 2026 | Concatenation of hybrid shares and secrets, fixed lengths |
| draft-ietf-tls-mlkem-11 | 17 September 2026 (IANA cites -10) | MLKEM512 (0x0200), MLKEM768 (0x0201), MLKEM1024 (0x0202); the same checks as RFC 10024 |
| draft-ietf-tls-mldsa-06 | 11 September 2026 | mldsa44 (0x0904), mldsa65 (0x0905), mldsa87 (0x0906): pure ML-DSA, empty context |
| draft-reddy-tls-slhdsa-02 | November 2025, expires 22 May 2026; the newest SLH-DSA TLS draft on datatracker on 4 December 2026 (IANA cites -01) | slhdsa_sha2_128s (0x0911) to slhdsa_shake_256f (0x091C): pure SLH-DSA, empty context |
| RFC 7748 | January 2016 | X25519 and X448 |
| RFC 8701 | January 2020 | GREASE values |
| RFC 6066 §3, RFC 7301 | 2011, 2014 | `server_name`, ALPN |
| IANA TLS Parameters | last updated 2026-11-05 | Supported Groups and SignatureScheme registries |
| IANA TLS ExtensionType Values | last updated 2026-11-30 | The "TLS 1.3" column: which messages may carry each extension |

## Tests

- `crates/oxi-ssl-tls/src/` unit tests (198): registries, codec, the extension table, the record layer and its readers, the alert of every error, both state machines over memory (every supported group, every suite, HelloRetryRequest for a missing share and for a cookie, client authentication required and optional, ALPN, SNI, KeyUpdate, close_notify, exporter, GREASE, early data, the record version of every record), and under `tests/`: `refusals.rs`, where a peer built from the crate's own codec sends each broken message; `hello_retry.rs`, every check on a HelloRetryRequest and on the hellos after it; `records.rs`, the records and post-handshake messages a connection takes or refuses; `signatures.rs`, a CertificateVerify in a scheme its receiver did not offer, both roles; `verifier.rs`, `PathVerifier` in whole handshakes over chains a test authority issues, so its name, purpose, trust, security level, and time checks are tested with no oracle; and `cost.rs`, the time bound on a hostile ClientHello.
- `crates/oxi-ssl-conformance/tests/tls13_handshake_oracle.rs` (13 tests, both roles against every oracle, among them the record probes, the ClientHello variants, and the refused chains below): each session checks the suite, group, and scheme in the oracle's own output and compares oxi-ssl's key log with the oracle's `-keylogfile` line for line after sorting. Certificates are the fixtures of `scripts/tls-fixtures.sh`.
- `tls13_handshake_robustness.rs`: every truncation and 2,000 random changes of each flight of three recorded handshakes, fed to the receiving state machine: 50,687 inputs, no panic.
- Residue, outside the repository because it needs `unsafe`: both record-layer reviews' harnesses, rerun on this branch after the AEAD fix round merged, find no copy of a traffic key, IV, or GHASH key on the dead stack or in freed heap after `Sealer::new`, `Opener::new`, sealing, or opening under any suite, and no decrypted plaintext left by the reader. The only residue left is the HMAC midstate of a Finished key, two copies on the dead stack, which belongs to `oxi-ssl-hash`.
- `tls13_handshake_speed.rs` (ignored by default): timings, below.

## What the oracles do

Marks: `[both]` seen on both binaries, `[4.1.1]` or `[3.5.10]` on that one only.

- Groups `[both]`: `-groups` and `list -tls-groups` use the IANA names. 4.1.1 adds `curveSM2` and `curveSM2MLKEM768`. Both list brainpool and FFDHE groups for TLS 1.3, which oxi-ssl names and never offers.
- Signature schemes: 4.1.1 lists the twelve `slhdsa_*` schemes; 3.5.10 lists none of them, so the SLH-DSA sessions run against 4.1.1 only and print SKIP lines on 3.5.10 `[3.5.10]`. Both list mldsa44, mldsa65, mldsa87 and offer them first in `signature_algorithms`, and both sign and verify the six RSASSA-PSS schemes with RSA-2048 keys under rsaEncryption and RSASSA-PSS.
- `s_client -brief` prints `Ciphersuite:`, `Signature type:` (the IANA scheme name), and `Verification: OK` to stderr `[both]`. It prints `Negotiated TLS1.3 group:` only for the ML-KEM and hybrid groups; for the ECDHE groups it prints `Peer Temp Key: ECDH, prime256v1, 256 bits`, `ECDH, secp384r1, 384 bits`, `ECDH, secp521r1, 521 bits`, `X25519, 253 bits`, or `X448, 448 bits` instead `[both]`. It does not print the ALPN protocol.
- `s_server -trace` prints the ServerHello's `cipher_suite {0x13, 0x02} TLS_AES_256_GCM_SHA384`, its key share as `NamedGroup: <name> (<code>)` with the names `ecdh_x25519` and `secp256r1 (P-256)` for two of the groups, and each CertificateVerify as `Signature Algorithm: mldsa65 (0x0905)` `[both]`. The test reads the group by its code point.
- Key logs `[both]`: the same five lines as oxi-ssl's for a handshake, in another order (client: SERVER_HANDSHAKE, EXPORTER, SERVER_TRAFFIC_0, CLIENT_HANDSHAKE, CLIENT_TRAFFIC_0; server: SERVER_HANDSHAKE, CLIENT_HANDSHAKE, EXPORTER, SERVER_TRAFFIC_0, CLIENT_TRAFFIC_0). Each KeyUpdate adds `CLIENT_TRAFFIC_SECRET_N` or `SERVER_TRAFFIC_SECRET_N` with the new secret, on both sides of the update. oxi-ssl writes the same labels at the same events, so the sorted logs agree in every session, KeyUpdate in both directions included.
- `s_server` sends two NewSessionTickets after every full handshake `[both]`; oxi-ssl's client checks that they parse and ignores them.
- `s_server -stateless` answers the first ClientHello with a HelloRetryRequest carrying a cookie (120 bytes of cookie data), then closes the TCP connection, so no client can finish over TCP; `s_client` fails against it with "unexpected eof while reading" `[both]`. The test checks that oxi-ssl's second ClientHello echoes the oracle's cookie byte for byte, and checks a full cookie exchange against oxi-ssl's own server (`hello_retry_cookie`), which `s_client` completes.
- `s_server -servername localhost -cert2 ... -key2 ...` moves a connection whose SNI matches to its second context; 3.5.10 then writes no key log lines for it, while 4.1.1 does `[3.5.10]`. The SNI session against 3.5.10 runs without `-servername` and still checks that the oracle traced oxi-ssl's `server_name`.
- `s_server -rev` echoes each line reversed `[both]`, which carries the mebibyte each way in the client-role test.
- When oxi-ssl's server sends a broken Finished or a broken CertificateVerify, `s_client` refuses with `decrypt_error` sent in the clear, before it has switched its write key: "tls_process_finished: digest check failed" and "EVP_DigestVerify: provider signature failure ... ML-DSA-65 digest_verify" `[both]`. oxi-ssl's record reader therefore takes an alert in the clear while its handshake is in progress (the record layer review's S3) and reports it as `PeerAlert(DecryptError)`.
- Record versions: every record oxi-ssl sends carries 0x0303 but its client's first ClientHello, which carries 0x0301, as §5.1 asks. Until the handshake's fix round its server sent the ServerHello and the HelloRetryRequest as 0x0301 too, and neither oracle's `s_client` refused them.

## Records the oracles answer differently

`s_server_answers_broken_records` in `tls13_handshake_oracle.rs` sends each record below to `s_server -tls1_3 -groups x25519 -ciphersuites TLS_AES_128_GCM_SHA256` in place of oxi-ssl's client's own, and checks each oracle's answer on every run (`OXI_SSL_ORACLES=... cargo test -p oxi-ssl-conformance --test tls13_handshake_oracle s_server_answers_broken_records -- --nocapture`). Both oracles answer alike `[both]`.

| Record | Both oracles | oxi-ssl | Why |
|---|---|---|---|
| application_data in the clear, header claiming 2^14 + 1 bytes, first record | record_overflow at the header | record_overflow at the header | §5.1 caps TLSPlaintext at 2^14; oxi-ssl matches the oracles |
| handshake_failure alert in the clear in place of the client's Finished | closes without an alert | takes it as the peer's alert (`PeerAlert`) and closes without one | a peer that fails before it has keys sends its alert in the clear; `s_client` does (above) |
| the same alert after the handshake | unexpected_message, protected | unexpected_message | §5: a record in the clear after protection starts |
| protected record of the tag alone (empty inner plaintext) | bad_record_mac | unexpected_message (`MissingContentType`) | §5.4 asks for unexpected_message when no non-zero byte is found; the oracles refuse a record this short before decrypting it |
| the client's protected Finished with record version 0x0301 | decode_error | bad_record_mac | §5.1 says the version is ignored, and the header is the record's additional data, so a changed version fails to decrypt; the oracles check the version first |

The two reviews of the record layer (M8 part 1) found more, which oxi-ssl now matches: both oracles drop at most 32 compatibility `change_cipher_spec` records in a row and refuse the 33rd with unexpected_message; both ignore an unknown alert level (`[7, 0]` is `close_notify`, `[7, 40]` a fatal `handshake_failure`), as §6 says; and both refuse a `change_cipher_spec` or an alert between two fragments of one handshake message with unexpected_message (§5.1), which `MessageReader` refuses too.

## ClientHellos the oracles answer

`s_server_and_oxi_ssl_answer_client_hello_variants` in `tls13_handshake_oracle.rs` sends each ClientHello below, made from oxi-ssl's client's own, to `s_server -tls1_3` and hands the same bytes to oxi-ssl's server, on every run. Both oracles answer alike `[both]`.

| ClientHello | Both oracles | oxi-ssl | Why |
|---|---|---|---|
| legacy_version 0x0301, 0x0302, or 0x0304, with supported_versions offering TLS 1.3 | ServerHello | ServerHello | §4.3.1: with supported_versions present, a server does not use legacy_version to negotiate, and a client ignores ServerHello.legacy_version. oxi-ssl refused all three with protocol_version until the fix round |
| pre_shared_key without psk_key_exchange_modes | missing_extension | missing_extension | §4.3.9. oxi-ssl took it until the fix round |
| pre_shared_key with the modes, for a ticket no server knows | ServerHello | ServerHello | a full handshake; oxi-ssl passes over every PSK offer until part 3 |
| early_data without pre_shared_key | ServerHello | ServerHello | without a PSK the client has no key for 0-RTT records (§4.3.10). oxi-ssl answered with a HelloRetryRequest until the fix round; with a PSK it still does, which §4.3.10 allows |
| a host_name that is not UTF-8 | ServerHello | illegal_parameter | RFC 6066 §3 makes a host name ASCII, and `Connection::server_name` gives it as `&str`; bytes that are not even UTF-8 name no host |
| one GREASE extension type twice | ServerHello | illegal_parameter | §4.3: a type appears at most once in a block. Both oracles refuse a repeated `server_name` with illegal_parameter, so they appear to check repeats of the types they know only (inferred) |

## Certificate chains the verifier refuses

`PathVerifier` runs X.509 part 2's RFC 5280 path validation with purpose `sslserver` for a server's chain and `sslclient` for a client's, the server name as a DNS or IP reference identity, and security level 2, both oracles' TLS default. `path_validation_failures_both_roles` serves each leaf of `tls/bad/` both ways: oxi-ssl's client against `s_server` presenting it, and `s_client -verify_return_error -CAfile chain/root.pem -verify_hostname localhost` against oxi-ssl's server presenting it. Both oracles' clients send the same alert as oxi-ssl's `[both]`, in the clear:

| Leaf | `openssl verify` error | Alert (oracle and oxi-ssl) |
|---|---|---|
| expired in 2021 | 10, certificate has expired | certificate_expired |
| issued for DNS:wrong.example | 62, hostname mismatch | bad_certificate |
| issued by a root no one trusts | 20, unable to get local issuer certificate | unknown_ca |

The other failures map by RFC 9846 §6.2: not yet valid to certificate_expired; the other missing-issuer and self-signed cases to unknown_ca; a wrong purpose, an issuer key that does not decode, or an unsupported signature algorithm to unsupported_certificate; and every other failure, a bad signature included, to bad_certificate.

`PathVerifier::for_servers` needs a name to check: a client whose configuration names no server refuses every server with bad_certificate, where `s_client` checks no name without `-verify_hostname` (openssl-s_client(1)). `PathVerifier::for_servers_without_identity_check` is the explicit way to check none, and its documentation says what that gives up: anyone with a certificate for any name from a trusted authority can stand in for the server.

`crates/oxi-ssl-tls/src/tests/verifier.rs` runs each check through whole handshakes, with no oracle: the name (`localhost` passes; `wrong.example` and no name are bad_certificate), the purpose (a clientAuth-only leaf as a server's chain and a serverAuth-only leaf as a client's are unsupported_certificate), trust (a client chain from an authority the server does not trust is unknown_ca), security level 2 (a SHA-1 signature and an RSA-1024 key are bad_certificate, and both pass with no level), and time (before and after the validity period, certificate_expired).

## Refusals

What oxi-ssl answers each broken message with, from `crates/oxi-ssl-tls/src/tests/` (`refusals.rs`, `hello_retry.rs`, `records.rs`, `signatures.rs`, `verifier.rs`). Most rows also check the alert on the wire; the rest check the error, whose alert `error::tests` pins.

| Broken message | Receiver | Error | Alert |
|---|---|---|---|
| Finished with one byte flipped (server's, client's) | client, server | `BadFinished` | decrypt_error |
| CertificateVerify missing | client | `UnexpectedMessage` | unexpected_message |
| CertificateVerify over another transcript | client | `BadSignature` | decrypt_error |
| ServerHello with a suite not offered | client | `UnofferedCipherSuite` | illegal_parameter |
| ServerHello with a group not offered | client | `UnofferedGroup` | illegal_parameter |
| Key share for a group outside `supported_groups` | server | `UnofferedGroup` | illegal_parameter |
| Two key shares for one group | server | `DuplicateKeyShare` | illegal_parameter |
| X25519 share giving the all-zero secret | client, server | `InvalidKeyShare` | illegal_parameter |
| P-256 point off the curve | client, server | `InvalidKeyShare` | illegal_parameter |
| ML-KEM ciphertext one byte short (MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024) | client | `InvalidKeyShare` | illegal_parameter |
| ML-KEM encapsulation key failing the modulus check | server | `InvalidKeyShare` | illegal_parameter |
| Duplicate extension (ClientHello, ServerHello) | server, client | `DuplicateExtension` | illegal_parameter |
| Known extension in the wrong message (key_share in EncryptedExtensions) | client | `MisplacedExtension` | illegal_parameter |
| Server extension not offered (ALPN in EncryptedExtensions, pre_shared_key in ServerHello) | client | `UnsolicitedExtension` | unsupported_extension |
| ServerHello.random ending in either downgrade sentinel, no supported_versions | client | `Downgrade` | illegal_parameter |
| ServerHello without supported_versions and no sentinel | client | `NoCommonVersion` | protocol_version |
| Second HelloRetryRequest | client | `UnexpectedMessage` | unexpected_message |
| HelloRetryRequest naming a group already shared | client | `HelloRetryUnchanged` | illegal_parameter |
| ClientHello without TLS 1.3 in supported_versions | server | `NoCommonVersion` | protocol_version |
| ClientHello compression methods other than null | server | `InvalidLegacyField` | illegal_parameter |
| ClientHello without signature_algorithms | server | `MissingExtension` | missing_extension |
| No group in common | server | `NoCommonGroup` | handshake_failure |
| No ALPN protocol in common | server | `NoApplicationProtocol` | no_application_protocol |
| Client sends no certificate when one is required | server | `CertificateRequired` | certificate_required |
| Certificate chain to no trust anchor | client | `UnknownCa` | unknown_ca |
| ServerHello selecting TLS 1.2 in supported_versions | client | `IllegalParameter` | illegal_parameter |
| ServerHello echoing another session id | client | `InvalidLegacyField` | illegal_parameter |
| HelloRetryRequest asking for neither a group nor a cookie | client | `HelloRetryUnchanged` | illegal_parameter |
| ServerHello after a HelloRetryRequest with another suite, or another group | client | `IllegalParameter`, `UnofferedGroup` | illegal_parameter |
| Second ClientHello: cookie dropped, changed, or added; random or session id changed; an extra share or another group's; early_data; the chosen suite left out | server | `IllegalParameter` | illegal_parameter |
| EncryptedExtensions naming an ALPN protocol the client did not offer | client | `IllegalParameter` | illegal_parameter |
| EncryptedExtensions with a non-empty server_name | client | `DecodeError` | decode_error |
| Certificate with a context (server's, client's) | client, server | `IllegalParameter` | illegal_parameter |
| Server Certificate with no entries | client | `DecodeError` | decode_error |
| Certificate entry extension the client did not offer (status_request) | client | `UnsolicitedExtension` | unsupported_extension |
| CertificateRequest with a context | client | `IllegalParameter` | illegal_parameter |
| CertificateVerify in a scheme the key makes but the receiver did not offer (rsa_pss_rsae_sha384 when only rsa_pss_rsae_sha256 was) | client, server | `UnofferedSignatureScheme` | illegal_parameter |
| pre_shared_key not the last extension | server | `IllegalParameter` | illegal_parameter |
| pre_shared_key without psk_key_exchange_modes | server | `MissingExtension` | missing_extension |
| Client chain from an authority the server does not trust | server | `UnknownCa` | unknown_ca |
| Application data before the handshake ends | client, server | `UnexpectedMessage` | unexpected_message |
| change_cipher_spec after the handshake | client, server | `InvalidChangeCipherSpec` | unexpected_message |
| NewSessionTicket sent to a server | server | `UnexpectedMessage` | unexpected_message |
| close_notify before the handshake ends | client | `PeerAlert(CloseNotify)` | none: the peer's |
| KeyUpdate split by an application data record | client | `IncompleteHandshakeMessage` | unexpected_message |

Against the oracle (`s_client_refuses_a_broken_finished_or_certificate_verify`): a flipped Finished byte and a flipped CertificateVerify byte from oxi-ssl's server each draw `decrypt_error` from both 4.1.1 and 3.5.10, in the clear.

## What a hostile ClientHello costs

A ClientHello at the size limit, with each list as long as it can be, costs a server about what a normal one does. Every list a peer sends is read in one pass with constant work per entry: duplicate extensions and key shares, and the lookup of each share's group and of the suite and scheme, go through a 65,536-bit set of the peer's codes, built once, and the entries of one Certificate share one set. `tests/cost.rs` bounds the review's two hostile ClientHellos at three times a normal one, the fastest of seven alternated runs of each. Fastest-of-seven times of a server's `receive` over memory:

| Input | Before the fix round (load 11) | After (load 1 to 6, four runs) |
|---|---|---|
| ClientHello, 16,383 empty unknown extensions, 65,639 bytes | 66 to 67 ms | 633 to 640 us |
| ClientHello, 6,000 one-byte shares over 16,000 groups, 62,218 bytes | 43 ms | 552 to 560 us |
| ClientHello as oxi-ssl's client sends it, 203 bytes | 0.44 to 0.63 ms | 423 to 428 us |
| EncryptedExtensions or CertificateRequest of 16,383 unknown extensions, decoded | 37.8 and 36.9 ms | 56 us |
| Certificate of 18,723 one-byte entries with two extensions each, 262 KB, decoded | 3.7 ms | 2.3 ms |

A timing split outside the repository (load 1, each phase timed alone, fastest of nine) puts the work any 64 KB ClientHello pays at 148 us of transcript hashing and 20 us of reassembly, and the work per entry at 150 us to decode the 16,383 entries (about 9 ns each) and 73 us for twelve extension lookups that pass over them. The Certificate is bound by one small allocation per entry, linear in its length. No list has a count limit beyond its length field and the message limits.

## Timings

`tls13_handshake_speed.rs` in release, with path validation and the faster P-curves merged, pinned with `taskset -c 5`, median of five one-second runs, at a load average of 16 to 18 on 16 threads (the path-validation lines come from a second run at 17 to 21). `openssl speed -elapsed -seconds 1` ran on the same core in the same run.

| Operation | oxi-ssl | OpenSSL 4.1.1 |
|---|---|---|
| Handshake, X25519MLKEM768, ML-DSA-65 certificate, 11,629 bytes | 1,820 us (549/s) | |
| Handshake, x25519, ECDSA P-256 certificate, 992 bytes | 692 us (1,445/s) | |
| ML-KEM-768 keygen, encaps, decaps | 43.2, 26.3, 43.9 us | 50, 36, 56 us |
| X25519 keygen, agreement | 79.8, 83.7 us | 35.6 us per agreement |
| ML-DSA-65 sign (hedged), verify | 506, 58 us | 273, 93 us |
| ECDSA P-256 sign, verify | 57.5, 127 us | 20.6, 69.9 us |
| ML-DSA-65 certificate read and key decoded, path validation | 114, 153 us | |
| P-256 certificate read and key decoded, path validation | 3.3, 6.5 us | |

The hybrid handshake runs one ML-KEM-768 keygen, encaps, and decaps (113 us), two X25519 key generations and agreements (327 us), one ML-DSA-65 signature and verification (564 us), a certificate read (114 us), and path validation (153 us): 1,271 us of the 1,820. The x25519 handshake runs the same X25519 work, one ECDSA signature and verification (185 us), and a certificate read and path validation (10 us): 522 of 692. The rest, about 550 and 170 us, is the server's ML-KEM encapsulation-key check, the transcript hashing, the 15 HKDF derivations, record protection of the flights, and allocations (inferred, not measured one by one). The gaps to OpenSSL sit in the primitives (X25519, ML-DSA signing, and P-256), not in the handshake around them.

The path validation rows were measured with no server name; `tls13_handshake_speed.rs` now times it with `localhost`, which a server verifier needs, and was not rerun for the fix round.

Opening a full ChaCha20-Poly1305 record no longer depends on where the padding starts (the record layer review's padding timer, minimum over 60 batches, same load): 150.4, 150.4, and 151.0 us for 16,384 bytes of content, 1 byte and 16,383 of padding, and 8,192 of each, against 71.3, 74.9, and 78.1 us rising with the padding before the fix at a lower load. `scripts/ct-scans/tls-record.scan` scans the content type finder on both targets with no finding, and a version that branches on the byte it reads gets one.

## Not verified here

- RSA certificate chains: the six RSASSA-PSS schemes sign and verify CertificateVerify and interoperate in both roles with self-signed RSA-2048 certificates under rsaEncryption and under RSASSA-PSS; no RSA chain with an intermediate takes part in a handshake here (X.509 part 2 checks those). `rsa_pkcs1_*` stays certificate-only, as §4.3.3 says.
- PSK resumption, tickets, 0-RTT, and post-handshake authentication (part 3): refused as the brief asks, and the early-data skip is checked against oxi-ssl's own codec only, since `s_client` sends 0-RTT only with a session.
- Brainpool, FFDHE, and SM2 groups and schemes: named in the registries, never offered or accepted.
- A server's choice of certificate by SNI: the server picks by `signature_algorithms` only.
