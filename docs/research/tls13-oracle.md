# TLS 1.3 handshakes with OpenSSL 4.1.1 and 3.5.10

What `openssl s_server` and `openssl s_client` do in a TLS 1.3 handshake with the post-quantum groups and signature schemes, and in resumption, 0-RTT data, post-handshake authentication, certificate choice by server name, and `record_size_limit` (M8 part 3); how `oxi-ssl-tls` interoperates with them in both roles; and where the oracles print, log, or behave in ways a test has to know about. The record layer and key schedule underneath are in the M8 part 1 tests (`tls13_oracle.rs`, `tls13_key_schedule_oracle.rs`, `tls13_rfc8448.rs`).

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
| RFC 8449 | August 2018 | `record_size_limit`: the limit counts the whole TLSInnerPlaintext, 64 to 2^14 + 1, `illegal_parameter` under 64, `record_overflow` past it |
| RFC 9846 §2.2, §2.3, §4.3.6, §4.3.9 to §4.3.11, §4.4.2, §4.6, §4.7.1, §4.7.2, §7.5, §8 | July 2026 | Tickets, PSK binders and ticket age, 0-RTT data and EndOfEarlyData, the early exporter, post-handshake authentication, anti-replay |
| IANA TLS Parameters | last updated 2026-11-05 | Supported Groups and SignatureScheme registries |
| IANA TLS ExtensionType Values | last updated 2026-11-30 | The "TLS 1.3" column: which messages may carry each extension |

## Tests

- `crates/oxi-ssl-tls/src/` unit tests (258): registries, codec, the extension table, the record layer and its readers, the alert of every error, both state machines over memory (every supported group, every suite, HelloRetryRequest for a missing share and for a cookie, client authentication required and optional, ALPN, SNI, KeyUpdate, close_notify, exporter, GREASE, early data, the record version of every record), and under `tests/`: `refusals.rs`, where a peer built from the crate's own codec sends each broken message; `hello_retry.rs`, every check on a HelloRetryRequest and on the hellos after it; `records.rs`, the records and post-handshake messages a connection takes or refuses; `signatures.rs`, a CertificateVerify in a scheme its receiver did not offer, both roles; `verifier.rs`, `PathVerifier` in whole handshakes over chains a test authority issues; `cost.rs`, the time bound on hostile ClientHellos, PSK identities included; and for part 3 `resumption.rs` (21), `early_data.rs` (17), `post_handshake.rs` (11), `server_name.rs` (4), and `record_limit.rs` (6).
- `crates/oxi-ssl-conformance/tests/tls13_handshake_oracle.rs` (19 tests, both roles against every oracle, among them the record probes, the ClientHello variants, and the refused chains below): each session checks the suite, group, and scheme in the oracle's own output and compares oxi-ssl's key log with the oracle's `-keylogfile` line for line after sorting. Certificates are the fixtures of `scripts/tls-fixtures.sh`. Its `sessions` module (5 tests) runs part 3 against both oracles, below.
- `tls13_handshake_robustness.rs`: every truncation and 2,000 random changes of each flight of three recorded handshakes, fed to the receiving state machine: 50,687 inputs, no panic.
- Residue: the residue test (`crates/oxi-ssl-conformance/tests/residue.rs`, `docs/research/residue.md`) runs TLS 1.3 under TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_CCM_SHA256 and TLS_AES_128_CCM_8_SHA256 in a child process, with application data each way and a close, drops both connections and configurations, and reads the child's memory from outside. In the release build, `cargo test`'s build and the x86-64-v3 build it finds no copy of a logged secret, a traffic key, IV, or GHASH key, a Finished key or its HMAC keying with SHA-256's midstates, or the data, the decrypted plaintext included. With the stack wipes emptied it finds 11 bytes of the client's application traffic IV on the dead stack under both AES-CCM suites, so the wipe in the CCM code is at work there. Decision row 413 withdrew the earlier evidence, both record-layer reviews' harnesses outside the repository, which used `unsafe`, and with it their finding of a Finished key's HMAC midstate on the dead stack.
- `tls13_handshake_speed.rs` (ignored by default): timings, below.

## What the oracles do

Marks: `[both]` seen on both binaries, `[4.1.1]` or `[3.5.10]` on that one only.

- Groups `[both]`: `-groups` and `list -tls-groups` use the IANA names. 4.1.1 adds `curveSM2` and `curveSM2MLKEM768`. Both list brainpool groups for TLS 1.3, which oxi-ssl names and never offers, and the FFDHE groups, which oxi-ssl runs since the FFDHE unit (below).
- Signature schemes: 4.1.1 lists the twelve `slhdsa_*` schemes; 3.5.10 lists none of them, so the SLH-DSA sessions run against 4.1.1 only and print SKIP lines on 3.5.10 `[3.5.10]`. Both list mldsa44, mldsa65, mldsa87 and offer them first in `signature_algorithms`, and both sign and verify the six RSASSA-PSS schemes with RSA-2048 keys under rsaEncryption and RSASSA-PSS.
- Key log of the client `[both]`: `s_client -keylogfile` writes `SERVER_HANDSHAKE_TRAFFIC_SECRET` at the ServerHello, then `EXPORTER_SECRET`, `SERVER_TRAFFIC_SECRET_0`, `CLIENT_HANDSHAKE_TRAFFIC_SECRET`, and `CLIENT_TRAFFIC_SECRET_0` after the server's Finished, so a client that refuses the server's chain has logged one line. With 0-RTT, 4.1.1's client first writes `EARLY_EXPORTER_SECRET` and `CLIENT_EARLY_TRAFFIC_SECRET`. oxi-ssl's client logs at the same points in the same order; until the s_client unit found it, it logged its own handshake secret at the ServerHello, one line more than OpenSSL's for a refused chain. `path_validation_failures_both_roles` compares the two clients' key logs for each refused chain, and `a_client_logs_its_secrets_when_and_in_the_order_openssls_does` the order.
- `s_client -brief` prints `Ciphersuite:`, `Signature type:` (the IANA scheme name), and `Verification: OK` to stderr `[both]`. It prints `Negotiated TLS1.3 group:` only for the ML-KEM and hybrid groups; for the ECDHE groups it prints `Peer Temp Key: ECDH, prime256v1, 256 bits`, `ECDH, secp384r1, 384 bits`, `ECDH, secp521r1, 521 bits`, `X25519, 253 bits`, or `X448, 448 bits` instead `[both]`. It does not print the ALPN protocol.
- `s_server -trace` prints the ServerHello's `cipher_suite {0x13, 0x02} TLS_AES_256_GCM_SHA384`, its key share as `NamedGroup: <name> (<code>)` with the names `ecdh_x25519` and `secp256r1 (P-256)` for two of the groups, and each CertificateVerify as `Signature Algorithm: mldsa65 (0x0905)` `[both]`. The test reads the group by its code point.
- Key logs `[both]`: the same five lines as oxi-ssl's for a handshake, in another order (client: SERVER_HANDSHAKE, EXPORTER, SERVER_TRAFFIC_0, CLIENT_HANDSHAKE, CLIENT_TRAFFIC_0; server: SERVER_HANDSHAKE, CLIENT_HANDSHAKE, EXPORTER, SERVER_TRAFFIC_0, CLIENT_TRAFFIC_0). Each KeyUpdate adds `CLIENT_TRAFFIC_SECRET_N` or `SERVER_TRAFFIC_SECRET_N` with the new secret, on both sides of the update. oxi-ssl writes the same labels at the same events, so the sorted logs agree in every session, KeyUpdate in both directions included.
- `s_server` sends two NewSessionTickets after every full handshake `[both]`; oxi-ssl's client keeps them in its session store when it has one, and otherwise checks that they parse and drops them.
- `s_server -stateless` answers the first ClientHello with a HelloRetryRequest carrying a cookie (120 bytes of cookie data), then closes the TCP connection, so no client can finish over TCP; `s_client` fails against it with "unexpected eof while reading" `[both]`. The test checks that oxi-ssl's second ClientHello echoes the oracle's cookie byte for byte, and checks a full cookie exchange against oxi-ssl's own server (`hello_retry_cookie`), which `s_client` completes.
- `s_server -servername localhost -cert2 ... -key2 ...` moves a connection whose SNI matches to its second context; 3.5.10 then writes no key log lines for it, while 4.1.1 does `[3.5.10]`. The SNI session against 3.5.10 runs without `-servername` and still checks that the oracle traced oxi-ssl's `server_name`.
- `s_server -rev` echoes each line reversed `[both]`, which carries the mebibyte each way in the client-role test.
- When oxi-ssl's server sends a broken Finished or a broken CertificateVerify, `s_client` refuses with `decrypt_error` sent in the clear, before it has switched its write key: "tls_process_finished: digest check failed" and "EVP_DigestVerify: provider signature failure ... ML-DSA-65 digest_verify" `[both]`. oxi-ssl's server therefore takes an alert in the clear while its handshake is in progress (the record layer review's S3) and reports it as `PeerAlert(DecryptError)`. Its client takes none once the ServerHello is in: both oracles' clients answer an alert in the clear after the ServerHello, of either level, with unexpected_message, sent in the clear and refused at the record's header (`bad record type`, the five header bytes counted in `SSL handshake has read`), since a handshake under encryption has the record type application_data only (§5, §5.2). oxi-ssl's client refuses it with unexpected_message too (`UnexpectedRecord`), protected under its handshake key as all its records after the ServerHello are (`cli_s_client_server.rs`, `not-tls/clear-alert-after-server-hello-to-client`; `records.rs`).
- Record versions: every record oxi-ssl sends carries 0x0303 but its client's first ClientHello, which carries 0x0301, as §5.1 asks. Until the handshake's fix round its server sent the ServerHello and the HelloRetryRequest as 0x0301 too, and neither oracle's `s_client` refused them.

## Records the oracles answer differently

`s_server_answers_broken_records` in `tls13_handshake_oracle.rs` sends each record below to `s_server -tls1_3 -groups x25519 -ciphersuites TLS_AES_128_GCM_SHA256` in place of oxi-ssl's client's own, and checks each oracle's answer on every run (`OXI_SSL_ORACLES=... cargo test -p oxi-ssl-conformance --test tls13_handshake_oracle s_server_answers_broken_records -- --nocapture`). Both oracles answer alike `[both]`.

| Record | Both oracles | oxi-ssl | Why |
|---|---|---|---|
| application_data in the clear, header claiming 2^14 + 1 bytes, first record | record_overflow at the header | record_overflow at the header | §5.1 caps TLSPlaintext at 2^14; oxi-ssl matches the oracles |
| handshake_failure alert in the clear in place of the client's Finished | closes without an alert | takes it as the peer's alert (`PeerAlert`) and closes without one | a peer that fails before it has keys sends its alert in the clear; `s_client` does (above) |
| the same alert after the handshake | unexpected_message, protected | unexpected_message | §5: a record in the clear after protection starts |
| protected record of the tag alone (empty inner plaintext) | bad_record_mac | unexpected_message (`MissingContentType`) | §5.4 asks for unexpected_message when no non-zero byte is found; the oracles refuse a record this short before decrypting it |
| the client's protected Finished with record version 0x0301 | decode_error | decode_error, before opening it, since the TLS polish unit (bad_record_mac until then) | "Record versions" below |
| a `change_cipher_spec` with record version 0x0301 after the ClientHello | refused (`wrong version number`), alert sent protected, connection closed | decode_error, since the TLS polish unit (dropped until then, as RFC 9846 §5.1 says the version "MUST be ignored for all purposes") | "Record versions" below |

The two reviews of the record layer (M8 part 1) found more, which oxi-ssl now matches: both oracles drop at most 32 compatibility `change_cipher_spec` records in a row and refuse the 33rd with unexpected_message; both ignore an unknown alert level (`[7, 0]` is `close_notify`, `[7, 40]` a fatal `handshake_failure`), as §6 says; and both refuse a `change_cipher_spec` or an alert between two fragments of one handshake message with unexpected_message (§5.1), which `MessageReader` refuses too.

## Record versions

Measured in the TLS polish unit with `record_versions_and_types_both_roles` in `tls13_handshake_oracle.rs`, which sends both oracles and oxi-ssl's own side in memory, in each role, a record of each kind under each version: the sender's protected record (its Finished, or application data after the handshake), a compatibility `change_cipher_spec`, a fatal alert in the clear, an empty Finished in the clear, and a record of type 24; as the first record, in the handshake, and after it; under 0x0303, 0x0301, 0x0300, 0x0304, 4.3 and 0xfefd (the measurement also ran 0x0302, 2.0 and 0x0000, alike). Both oracles answer alike `[both]`:

- The first record may carry any version starting with 3; another starts no TLS record and gets no alert (`NotTls`).
- Once TLS 1.3 is settled (from the first key the reader opens with), each record is judged at its header, before its fragment is read: a record of a type the receiver does not take at that point is unexpected_message whatever its version (a handshake record or an alert in the clear once records are protected, a server's alert in the clear after the handshake, a `change_cipher_spec` after the handshake to a server, type 24); one it takes (a protected record, a compatibility `change_cipher_spec` in the handshake, a server's alert in the clear in the handshake) with a version other than 0x0303, 4.3 and 2.0 included, is decode_error, before it is opened or dropped. The application data record of version 4.3 of punch list item 28 is one of these.
- oxi-ssl answers each alike since the TLS polish unit (`HeaderRules::check_tls13` in `deframer.rs`, `Error::LegacyRecordVersion`); until then it ignored a version starting with 3, as RFC 9846 §5.1 asks ("MUST be ignored for all purposes"), so a changed protected record failed with bad_record_mac and a compatibility `change_cipher_spec` of 0x0301 was dropped, and it refused one not starting with 3 with unexpected_message. A protected record whose version changed never opens, since its header is its additional data, so only the alert changes for it; a peer that writes 0x0303, as §5.1 requires, never meets the check.
- One difference stays: both oracles' clients pass over a `change_cipher_spec` of 0x0303 after the handshake, and answer one of another version with decode_error, where oxi-ssl's client refuses either with unexpected_message, as RFC 9846 §5 requires of a `change_cipher_spec` after the peer's Finished.
- Not measured: a second ClientHello after a HelloRetryRequest; the reader holds records to 0x0303 from its first key, so it takes such a ClientHello under any version starting with 3, as it does the first.

## ClientHellos the oracles answer

`s_server_and_oxi_ssl_answer_client_hello_variants` in `tls13_handshake_oracle.rs` sends each ClientHello below, made from oxi-ssl's client's own, to `s_server -tls1_3` and hands the same bytes to oxi-ssl's server, on every run. Both oracles answer alike `[both]`.

| ClientHello | Both oracles | oxi-ssl | Why |
|---|---|---|---|
| legacy_version 0x0301, 0x0302, or 0x0304, with supported_versions offering TLS 1.3 | ServerHello | ServerHello | §4.3.1: with supported_versions present, a server does not use legacy_version to negotiate, and a client ignores ServerHello.legacy_version. oxi-ssl refused all three with protocol_version until the fix round |
| pre_shared_key without psk_key_exchange_modes | missing_extension | missing_extension | §4.3.9. oxi-ssl took it until the fix round |
| pre_shared_key with the modes, for a ticket no server knows | ServerHello | ServerHello | a full handshake; a ticket the server cannot open is passed over (§4.3.11) |
| early_data without pre_shared_key | ServerHello | ServerHello | without a PSK the client has no key for 0-RTT records (§4.3.10). oxi-ssl answered with a HelloRetryRequest until the fix round; since part 3 a refused 0-RTT offer gets a ServerHello and its records are skipped by trial decryption (§4.3.10) |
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
| ServerHello without supported_versions and no sentinel, to a client of TLS 1.3 alone (a client that offers TLS 1.2 too reads it as TLS 1.2: `tls12-oracle.md`) | client | `NoCommonVersion` | protocol_version |
| Second HelloRetryRequest | client | `UnexpectedMessage` | unexpected_message |
| HelloRetryRequest naming a group already shared | client | `HelloRetryUnchanged` | illegal_parameter |
| ClientHello without TLS 1.3 in supported_versions, to a server of TLS 1.3 alone (a server that takes TLS 1.2 answers it in TLS 1.2) | server | `NoCommonVersion` | protocol_version |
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
| Certificate entry `status_request` of a type other than OCSP, or with no response | client | `DecodeError` | decode_error |
| A stapled response too long for its extension (over 65,527 bytes) | server | `InvalidConfig` | internal_error, as 4.1.1's server fails it (`tls_construct_stoc_status_request`) |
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

A ClientHello at the size limit, with each list as long as it can be, costs a server about what a normal one does. Every list a peer sends is read in one pass with constant work per entry: duplicate extensions and key shares, and the lookup of each share's group and of the suite and scheme, go through a 65,536-bit set of the peer's codes, built once, and the entries of one Certificate share one set. `tests/cost.rs` bounds how each hostile list's cost grows: at four times its entries it may cost at most six times as much, the fastest of 15 interleaved runs of each, round after round. Linear work costs at most four times as much, less with the handshake's fixed cost in both (1.3 to 3.4 times here at a load of 20, 30 runs of the four tests, all passing in their first round), and quadratic work sixteen times once it outweighs that cost: a vectorized scan of the codes seen, planted in the set of codes, costs 7.7 times for 16,000 extensions and 12.8 for 30,000 TLS 1.2 groups, and both tests fail on it. Until the TLS review's fix round the tests bounded each hostile ClientHello at ten times a normal one, which on a macOS runner with fast signatures failed a linear parser (30,000 TLS 1.2 groups at 10.6 times); before that, three times over seven runs, until a shared macOS runner measured 3.1 times; quadratic parsing cost 150. The servers there sign with P-256: an ML-DSA signature's rejection loop runs a number of times that depends on the message, so two ClientHellos' handshakes differed by more than the parsing measured (2,000 extensions cost more than 8,000). Fastest-of-seven times, measured with the fix round, of a server's `receive` over memory:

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

## Part 3: resumption, 0-RTT data, post-handshake authentication, server names, record_size_limit

`sessions.rs` in `tls13_handshake_oracle` runs each of these against both oracles in both roles, on every run, and compares the key logs of every session, the early and resumed ones included:

| Test | Sessions per oracle | What it checks |
|---|---|---|
| `resumption_with_default_tickets_both_roles` | 36 | oxi-ssl's client against `s_server -www` and `s_client -sess_out`/`-sess_in` against oxi-ssl's server, under X25519MLKEM768, SecP256r1MLKEM768, and SecP384r1MLKEM1024 with each suite: a full handshake, then a resumption with a fresh hybrid share |
| `zero_rtt_taken_and_refused_both_roles` | 6 | `s_server -early_data` takes oxi-ssl's 0-RTT data and refuses it when the ticket age is 30 s off; oxi-ssl's server takes `s_client -early_data`'s and refuses it when it takes none |
| `post_handshake_authentication_both_roles` | 2 | `s_client -enable_pha` answers oxi-ssl's CertificateRequest, checked with `PathVerifier`; oxi-ssl's client answers `s_server -verify 1`'s request after the handshake (the `c` command) |
| `certificate_choice_by_server_name_both_roles` | 4 | oxi-ssl's client gets `-cert2` for `-servername wrong.example` and the first certificate for `localhost`; `s_client -servername` gets oxi-ssl's named and default sets, and `unrecognized_name` from a server with no default |
| `record_size_limit_both_roles` | 2 | a limit from oxi-ssl's client is passed over by `s_server`, and oxi-ssl's server holds a limit of its own back when `s_client` sends none |

What the oracles do `[both]`:

- Tickets: `s_server` sends two NewSessionTickets after a full handshake and one after a resumption, each with `ticket_lifetime_hint=7200`, an 8-byte nonce counting from 0, and no extension; with `-early_data` each carries `early_data` with `max_early_data=16384`, and the tickets are session-cache keys (the `pre_shared_key` extension shrinks from 267 to 91 bytes), which anti-replay makes single use (SSL_read_early_data(3)). The resumed ServerHello carries `supported_versions`, `key_share`, and `pre_shared_key` in that order. Both oracles send `psk_key_exchange_modes` (psk_dhe_ke) in every ClientHello.
- 0-RTT: `s_client -early_data` puts `early_data` before `pre_shared_key`; a server that takes the data answers `early_data` in EncryptedExtensions, and the client sends EndOfEarlyData. `s_server -early_data` refuses 0-RTT data whose ticket age is 30 s off and still resumes. Key logs: a client offering 0-RTT data logs `CLIENT_EARLY_TRAFFIC_SECRET` and `EARLY_EXPORTER_SECRET`; a server logs them only when it takes the data, so in a refused session the client's log holds those two lines more. oxi-ssl does the same in both roles.
- Post-handshake authentication: `s_server -verify 1` asks for a certificate in the handshake and, at its `c` command, again after it, with a non-empty context; once the answer verifies it sends two new tickets, as SSL_verify_client_post_handshake(3) says. oxi-ssl's server sends `num_tickets` new tickets after one too.
- Server names: `s_server -servername wrong.example -cert2` acknowledges the name with an empty `server_name` in EncryptedExtensions only when the name matched; for any other name, and with no `-servername` at all, it sends none. oxi-ssl's server acknowledges only a name that chose a named set (it acknowledged every name before part 3).
- `record_size_limit`: neither oracle implements RFC 8449; `-trace` prints extension 28 as `UNKNOWN(28)` and EncryptedExtensions never carries it, so oxi-ssl's client applies no limit, as RFC 8449 §4 says of a limit not negotiated.

Where oxi-ssl differs, and why:

| Behavior | Oracles | oxi-ssl | Why |
|---|---|---|---|
| Ticket format | OpenSSL's own; session-cache keys under `-early_data` | stateless: the ticket's PSK, suite, issue time, lifetime, `ticket_age_add`, `max_early_data`, the group of the full handshake, ALPN, and the client's chain sealed with AES-256-GCM under a `TicketKey`, name and nonce in the clear | the brief's stateless tickets; the PSK rather than the resumption secret is sealed, so one ticket opens no other |
| Anti-replay | single-use tickets: a second use of a ticket gets a full handshake | a `StrikeRegister` of the `ClientHello.random` of each ClientHello whose 0-RTT data it took, for the 10 s freshness window, at most 4,096 records by default; a second ClientHello with the same ticket resumes, and may send 0-RTT data | RFC 9846 §8.2 (ClientHello recording); a full register refuses all 0-RTT data until records expire |
| `psk_key_exchange_modes` | always sent | sent only by a client with a session store | without a store the client keeps no ticket, so it asks for none (§4.3.9) |
| Identities tried | not documented | the first 8; a ClientHello can carry 788 | keeps a hostile ClientHello near the cost of a normal one, below |
| Ticket of a hybrid session resumed with a classical group | not documented | refused by both sides: the server passes over the ticket, the client answers `illegal_parameter` | the brief's group rule: a post-quantum session resumes only with a fresh post-quantum share |
| `record_size_limit` | ignored | sent when configured; a server answers every client that sends it, with its own limit or 2^14 + 1 | RFC 8449 §4 |

Refusals added in part 3 (unit tests, each shown to fail without its check by the mutation run below):

| Broken message or state | Receiver | Error | Alert or outcome |
|---|---|---|---|
| PSK binder with a byte flipped | server | `BadFinished` | decrypt_error |
| Binders not one to one with identities | server | `IllegalParameter` | illegal_parameter |
| Ticket past its lifetime, from the server's future (> 10 s), of another hash, under an unknown key, with a changed byte, or without the client certificate a server requires | server | none | full handshake |
| Ticket of a hybrid session, server offering only a classical group | server | none | full handshake |
| ServerHello selecting identity 1, or a suite of another hash | client | `IllegalParameter` | illegal_parameter |
| Resumed ServerHello with a classical share for a hybrid ticket, or without a key share when psk_ke was not offered | client | `IllegalParameter` | illegal_parameter |
| EncryptedExtensions with early_data in a handshake that did not resume | client | `IllegalParameter` | illegal_parameter |
| 0-RTT data with the second identity, a ticket that allows none, a server taking none, another suite of the same hash, another ALPN protocol, a ticket age 11 s off, a replayed ClientHello, or after a HelloRetryRequest | server | none | resumed, 0-RTT data refused and skipped |
| 0-RTT data past the server's limit | server | `TooMuchEarlyData` | unexpected_message |
| Refused 0-RTT data past the skip budget, or a 0-RTT record that fails to open once taken | server | `BadRecordMac` | bad_record_mac |
| A handshake message other than EndOfEarlyData under the 0-RTT key; EndOfEarlyData with a body | server | `UnexpectedMessage`, `DecodeError` | unexpected_message, decode_error |
| Post-handshake Certificate with another context | server | `IllegalParameter` | illegal_parameter |
| Empty post-handshake Certificate when one is required; untrusted chain | server | `CertificateRequired`, `UnknownCa` | certificate_required, unknown_ca |
| Post-handshake CertificateVerify or Finished with a byte flipped; CertificateVerify missing; application data inside the answer | server | `BadSignature`, `BadFinished`, `UnexpectedMessage` | decrypt_error, unexpected_message |
| CertificateRequest after the handshake to a client that did not offer; one with an empty context | client | `UnexpectedMessage`, `IllegalParameter` | unexpected_message, illegal_parameter |
| `server_name` matching no set, server with no default; no `server_name` | server | `UnrecognizedName`, `MissingExtension` | unrecognized_name, missing_extension |
| `record_size_limit` under 64 | server, client | `IllegalParameter` | illegal_parameter |
| Protected record over the limit this side sent | server | `RecordOverflow` | record_overflow |
| NewSessionTicket with lifetime 0; lifetime over seven days | client | none | dropped; capped at 604,800 s |

Robustness, timing, secrets:

- Mutation: 54 mutants of the part 3 checks (the first review's method, `p3_mut.py` outside the repository): 51 killed by the unit suite, 3 equivalent: the ticket's tag check (the cipher zeroes a buffer that fails its tag, and a zero format byte refuses it), 0-RTT after a HelloRetryRequest (early_data in a second ClientHello is refused first), and a client answering a request it did not offer (it kept no transcript to answer with).
- Fuzzing: the first review's resealing fuzzer extended to a resumption ClientHello with its 0-RTT data, the 0-RTT records and EndOfEarlyData, a resumed server flight, NewSessionTickets and other post-handshake messages to a client, and a client's answer to a post-handshake CertificateRequest: 300,000 inputs, no panic, no changed flight accepted; the slowest input took 22.3 ms (a 0-RTT flight, load 20).
- NewSessionTickets from a server whose Certificate is padded with copies of its certificate, which the verifier passes over and the connection keeps (the TLS review's S2): each ticket copied the whole chain into the client's store, so 1,000 tickets cost the client 2.7 us each under one certificate, 96.5 us under 101 and 463 us under 501 (release, at the review's base, load about 20). The peer's chain is now one `Arc<[Certificate]>` that the connection, every TLS 1.3 ticket, and every TLS 1.2 session share, server side included: 1.6, 1.5 and 1.5 us. `cost.rs` times 200 tickets under 401 certificates against one, interleaved, fastest of each, bound three times; the copying code measured 77 times (26.8 ms against 0.35 ms) and fails it.
- A hostile ClientHello whose `pre_shared_key` fills the extension block (`cost.rs`, fastest of seven, load 20): 788 identities of 44 bytes, each naming the server's ticket key, 0.54 to 0.72 ms; 273 of 200 bytes, 0.62 to 0.72 ms; 16 of 4,000 bytes, 1.41 to 1.57 ms; one of 65,000 bytes, 1.78 ms; a normal ClientHello 0.33 to 0.45 ms. The server tries 8 identities, which a test pins without timing; the long ones cost the AES-GCM check of their bytes, 16 to 21 ns a byte over a normal ClientHello, linear in its length. Unoptimized, the ratios are the same (1.2 to 4.9 times). After a shared macOS runner measured 3.1 times for 16,383 extensions, the cost tests keep the fastest of 15 interleaved runs and bound each hostile ClientHello at 10 times a normal one, far under the 150 times of the quadratic parser they guard against. After a done bar at a load of 18 to 24 measured 47-byte identities at 20.2 times (8.71 ms against 432 us), once, each cost test runs rounds of 15 interleaved runs, after one untimed answer of each ClientHello, keeps each ClientHello's fastest time over every round, and stops at the first round in which every hostile ClientHello is within its bound, failing only after eight rounds and twenty seconds; the cost tests also take a lock while they time, so that they do not slow one another. Eight rounds alone were not enough: at a load of about 30, with the fuzzer and three other copies of the suite running, the TLS 1.2 ClientHello with 30,000 groups needed 22, 42, and 119 rounds in three of 32 runs, and twice failed its eight in a mutation run. Thirty runs of the whole TLS unit suite, three at a time at a load of 30, all passed in their first round, the largest ratio 6.5 times (the TLS 1.2 ClientHello with 30,000 groups); thirty-two, four at a time beside the fuzzer, all passed, 226 hostile ClientHellos in their first round and the rest within 119. With the 65,536-bit set replaced by a scan of the entries seen, the quadratic parser of before the fix round, 16,383 extensions cost 295 and 414 times a normal ClientHello and 30,000 groups 1,722 and 2,692 times in every one of the eight rounds, and both tests fail; with the identity cap lifted, the PSK test fails on its count (760 tickets tried against 8), where time alone (3.3 times) would not catch it. The long identities are no longer timed: their AES-GCM checks are a large share of the time, which load stretches more than a normal ClientHello's (24 times a normal one at a load of 29, against 4 to 6 on a quiet machine), so the test counts their work instead: for 47-, 200-, 4,000- and 65,000-byte identities the server tries 8 tickets, or as many as there are, and its tag checks cover no more bytes than the ClientHello holds. The 47- and 200-byte identities are still timed under the bound of ten.
- Residue: the residue test (`crates/oxi-ssl-conformance/tests/residue.rs`, `docs/research/residue.md`) runs a full handshake that issues tickets and a resumption with 0-RTT data, each with application data each way, an export, and a close, then drops both connections, both configurations, and the session store. In the release build, `cargo test`'s build and the x86-64-v3 build it finds no copy of the early traffic and early exporter secrets, every other logged secret, each traffic secret's key, IV, and GHASH key, each Finished key with its HMAC keying, the X25519 shared secrets, any value either generator drew that neither the wire nor a handshake message shows, the ticket key, the exporter's output, the 0-RTT data, or the application data. It does not compute the resumption secrets, a ticket's PSK, or the resumed early secret, binder key, and binder Finished key, which no log names; decision row 413 withdrew the earlier evidence for those, a harness outside the repository that used `unsafe`.
- Constant time: `scripts/ct-scans/tls-resumption.scan` roots the binder and Finished comparison (`tags_match`) and the ticket open (`open_sealed`): 0 findings on riscv64 and x86_64; a version of each that branches on its secret gets one.

## Suite order

A default `s_client` offers TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, and TLS_AES_128_GCM_SHA256, in that order, and `s_server` takes the client's first suite it supports `[both]`: `-ciphersuites TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384` got TLS_AES_128_GCM_SHA256, and with TLS_CHACHA20_POLY1305_SHA256 first, that suite. oxi-ssl's server has always picked the first suite of its own `cipher_suites` that the client offers.

| Behavior | Oracles | oxi-ssl | Why |
|---|---|---|---|
| Default suites | AES-256-GCM, ChaCha20-Poly1305, AES-128-GCM | ChaCha20-Poly1305, AES-256-GCM, AES-128-GCM, for a client's offer and a server's choice | oxi-ssl has no AES-NI, which needs `unsafe`, so its AES-256-GCM protects 16 KiB records 36.4 times slower than OpenSSL's sending and 48.8 times receiving (`docs/PERFORMANCE.md`), while ChaCha20-Poly1305 gives up nothing in security; ADR 0011 rule 3 names this way around the gap |
| A client's order with a ticket | its configured order | the ticket's suite first, the others of its hash next, then the rest in the configured order; a HelloRetryRequest's second ClientHello keeps the first's list | a server that follows the client's order then picks a suite the ticket's PSK resumes and its 0-RTT data was sent under; with ChaCha20-Poly1305 first, a ticket of AES-256-GCM, such as one in a file `s_client` wrote, would otherwise be passed over and its 0-RTT data refused |
| A server's choice of suite | the client's first that it supports | its own first that the client offers | so a server takes ChaCha20-Poly1305 from a client that lists AES-256-GCM first; `cipher_suites` sets the order on either side |

`default_suites_put_chacha20_poly1305_first_both_roles` checks both roles against both oracles: oxi-ssl's client gets TLS_CHACHA20_POLY1305_SHA256 from either `s_server`, and a default `s_client` gets it from oxi-ssl's server. Every other interop test names its suites or follows whichever suite was negotiated, so none assumed AES-256-GCM; the unit tests that rewrote protected flights under AES-256-GCM now take the default suite and the binder length of its hash.

## Session files

`s_client -sess_out` writes a session as PEM under `SSL SESSION PARAMETERS`, and `-sess_in` and `sess_id` read it. The DER inside is not documented; OpenSSL 4.1.1's and 3.5.10's own files, read with `asn1parse` and `sess_id -text`, show the same form `[both]`: a SEQUENCE of a format version (1), the protocol version, the suite's two code bytes, the session ID, and the master secret (in TLS 1.3 the resumption PSK, which `sess_id` prints as `Resumption PSK`), then fields under explicit context tags, each left out without a value. `crates/oxi-ssl-tls/src/session_file.rs` lists them: [1] start time in seconds, [2] timeout, [3] the server's certificate without its chain, [4] the session ID context (empty), [5] the verification result when not 0, [6] the server name the server acknowledged, [7] the PSK identity hint, [8] the PSK identity, [9] the ticket lifetime hint, [10] the ticket, [13] flags (1 for the extended master secret), [14] `ticket_age_add`, [15] `max_early_data`, [16] the ALPN protocol, and [19] the group's code point (0 for none). The session ID of a TLS 1.3 session, and of a TLS 1.2 ticket session, is 32 random bytes.

oxi-ssl writes and reads that form: `Ticket::to_der`, `to_pem`, `from_der`, and `from_pem`, the same on `Tls12Session`, and `SavedSession::from_der` and `from_pem` for a file of either version. The DER and PEM written come back in buffers wiped on drop, and the secrets read go straight into the zeroed homes a `Ticket` and a `Tls12Session` keep them in. Where it differs:

| Behavior | Oracles | oxi-ssl | Why |
|---|---|---|---|
| Session ID written | 32 random bytes | the SHA-256 of the ticket (RFC 5077 §3.4 leaves it to the client) | the session keeps no session ID of its own and writing needs no random source |
| Certificate chain | the server's end-entity certificate alone | the same: written so, and read as a chain of one | the form has no field for the rest |
| A session whose certificate failed verification (`[5]` not 0) | resumed by `-sess_in` | refused (`InvalidSession`) | a resumption would trust a server no one checked |
| A TLS 1.2 session without the extended master secret | resumed | refused (`InvalidSession`) | RFC 7627 §5.3; such a session is never offered here |
| Fields read | all | the ones above; [7] and unknown tags are passed over | they change nothing a resumption does |

Checks: `session_files.rs` in `tls13_handshake_oracle/` runs both ways against both oracles, TLS 1.3 and TLS 1.2 by ticket and by session ID. oxi-ssl's client writes the session of a handshake with oxi-ssl's server; `sess_id -text` reads it and prints its protocol, suite, master secret or PSK, `Verify return code: 0 (ok)`, and the extended master secret flag or `Max Early Data: 16384`; `s_client -sess_in` then resumes against the same server, with its 0-RTT data taken in TLS 1.3 (6 handshakes). The other way, `s_client -sess_out` writes a session from `s_server -www -early_data`, and oxi-ssl's client reads the file and resumes against the same server, sending its request as 0-RTT data that the server answers in TLS 1.3 (12). A known answer reads a TLS 1.2 PSK session 4.1.1 wrote field by field, as `sess_id -text` printed it; unit tests round-trip both versions and resume with what they read, 0-RTT included, and refuse a session with a certificate that failed verification, an unknown suite or group, a PSK of the wrong length, no ticket, no extended master secret, tags out of order or repeated, trailing data, or another PEM label.

## AES-CCM suites

`TLS_AES_128_CCM_SHA256` (0x1304) and `TLS_AES_128_CCM_8_SHA256` (0x1305), RFC 9846 Appendix B.4, are off by default in both oracles: `openssl ciphers -s -tls1_3` lists the three GCM and ChaCha20-Poly1305 suites alone, and `-ciphersuites` enables the CCM ones. `TLS_AES_128_CCM_SHA256` stays at security levels 0 to 3; `TLS_AES_128_CCM_8_SHA256`, with its 64-bit tag, only at level 0 (`-cipher DEFAULT:@SECLEVEL=0`), the same rule as the TLS 1.2 CCM_8 suites.

oxi-ssl leaves them out of `DEFAULT_SUITES` and runs them when `cipher_suites` lists them, over the AES-CCM of `oxi-ssl-symm` that TLS 1.2 uses, with a 16-byte tag, or 8 for CCM_8; their hash is SHA-256. A sealer stops at 2^23 records per key and reports `KeyUpdateNeeded` from 2^20 before, as TLS 1.2's CCM suites do (RFC 9147 §4.5.3); an opener enforces no limit (§5.5).

| Case | Oracles | oxi-ssl | Why |
|---|---|---|---|
| CCM_8 | taken only at security level 0 | taken whenever configured, never by default | there is no security level here; listing it is the choice, as for TLS 1.2's CCM_8 |
| Records per key under AES-CCM | no limit | 2^23, then `KeyExhausted` | RFC 9147 §4.5.3's confidentiality limit for AEAD_AES_128_CCM |

Checks: the group and suite matrices run both CCM suites with every group in both roles against both oracles, and `hello_retry_requests_both_roles` runs each through a HelloRetryRequest in both roles; `resumption_with_default_tickets_both_roles` resumes with each, both roles, over every hybrid group; `tls13_oracle` opens every record of oracle-to-oracle sessions under each with the logged secrets, and `tls13_key_schedule_oracle` derives their key schedules against `openssl kdf`. Unit tests check each record's tag length, refuse a flipped tag, ciphertext, or header byte and a record cut by a byte or shorter than the tag, and stop the sealer at 2^23 records.

## External pre-shared keys

What `s_client -psk KEY -psk_identity ID` and `s_server -psk KEY -psk_identity ID` do in TLS 1.3, probed with `-trace` between the oracles (both versions behave alike unless marked):

- The client offers one identity, `ID`, with an `obfuscated_ticket_age` of 0 and a 32-byte binder: the hash is SHA-256, as SSL_CTX_set_psk_client_callback(3) says for a key from the TLS 1.2 callback, and the binder label is "ext binder" (RFC 9846 §4.3.11, §7.1). It offers `psk_dhe_ke`, and with `-allow_no_dhe_kex` `psk_dhe_ke` then `psk_ke`. No `early_data`: 0-RTT needs the session callback, which `-psk` does not use.
- With `-sess_in` too, the ClientHello carries the ticket first and the external identity second; a server that can open the ticket takes index 0.
- The server chooses its suite first, by the client's order, then looks for a PSK of that suite's hash. With a certificate and a client listing TLS_AES_256_GCM_SHA384 first (the oracles' default), it runs a full handshake and passes the SHA-256 key over; with a SHA-256 suite first it takes the key. Without a certificate (`-nocert`) it chooses a SHA-256 suite (ChaCha20-Poly1305 from the default list).
- `-allow_no_dhe_kex` alone still takes `psk_dhe_ke` from a client offering both; with `-prefer_no_dhe_kex` the ServerHello carries no key share.
- A wrong key fails the binder: `decrypt_error` (`binder does not verify`), with or without a certificate.
- An identity the server does not hold: without a certificate 4.1.1 answers `decrypt_error` (`tls_parse_ctos_psk: bad extension`), as for a wrong key, and 3.5 `handshake_failure` (no certificate to sign with); with a certificate both run a full handshake.
- After the handshake the server sends one NewSessionTicket, as after a resumption, and `s_client` reports `Reused` and `PSK identity: None` in the session it saves.

oxi-ssl does the same: `ClientConfigBuilder::psk` offers the key in TLS 1.3 too when a SHA-256 suite is offered, after any ticket; `ServerConfigBuilder::psk` takes it when the chosen suite is SHA-256, and `prefer_psk_ke` is `-prefer_no_dhe_kex`. `Connection::psk_identity` names the identity on both sides and `is_resumed` is true, as `Reused`. A server without a certificate serves TLS 1.3 among the SHA-256 suites, and treats an unknown identity as a wrong key, drawing a stand-in through the same `psk_or_stand_in` as TLS 1.2, so a known and an unknown identity cost the same and fail the same way; a server with a certificate passes it over, since it may be a ticket from before a key rotation. The binder is compared with `tags_match` in constant time, and the key goes only to HKDF-Extract, both scanned (`tls-key-schedule`, `tls-resumption`). No 0-RTT data goes under an external key.

| Case | Oracles | oxi-ssl | Why |
|---|---|---|---|
| Unknown identity, server without a certificate | 4.1.1 `decrypt_error`; 3.5 `handshake_failure` | `decrypt_error` | as a wrong key, so whether an identity exists does not show (RFC 4279 §2's rule for TLS 1.2, which oxi-ssl keeps) |
| Server with a certificate, client listing a SHA-384 suite first | full handshake | the server's own order decides: ChaCha20-Poly1305 first, so the key is taken | oxi-ssl's server chooses by its own order, as for every suite |

Checks: `psk.rs` in `tls13_handshake_oracle/`, both roles against both oracles: with a key exchange on a server with and without a certificate, `psk_ke` with `-allow_no_dhe_kex -prefer_no_dhe_kex` (and DHE without `-prefer_no_dhe_kex`), a HelloRetryRequest, a wrong key on both kinds of server, an unknown identity on both, and a ticket beside the key in one ClientHello; the key logs match (8 handshakes with each oracle as client, 7 as server, 6 refusals). `tests/psk13.rs` covers the same rules between oxi-ssl's own sides, and a flipped binder, the age and binder on the wire, 0-RTT refused under the external key, and the suite-hash rules.

## The message callback

What both oracles' message callback reports (SSL_CTX_set_msg_callback(3)), read from `s_client -msg` and `s_server -msg` between the oracles and against a peer that sends crafted records; the two versions agree everywhere below.

- Each record gives a `RecordHeader` of its five bytes, under the header's legacy version (0x0301 for a client's first ClientHello, 0x0303 otherwise, or whatever a peer put there); then, for a protected TLS 1.3 record, an `InnerContent` of its one-byte inner type, labelled TLS 1.2 when sent and TLS 1.3 when received; then each handshake, alert, or `change_cipher_spec` message the record completes. A message that spans records follows the header (and inner type) of each of them: an SLH-DSA-SHA2-256f Certificate over four records gives four header pairs, then the message.
- Application data gives its header and inner type, and no message.
- A TLS 1.2 `change_cipher_spec` is reported by its sender, and by its receiver only as a header. TLS 1.3's compatibility `change_cipher_spec` is reported both ways.
- A message is labelled with the version the side has settled on. Before that, a client labels with its highest version (TLS 1.2 under `-tls1_2`), and so labels the ServerHello, which it reports before reading it; a server labels with TLS 1.3 whatever versions it takes, so `s_server -tls1_2` labels the ClientHello TLS 1.3; and a server that reads a ClientHello it cannot agree a version with labels its alert with that ClientHello's `legacy_version` (TLS 1.2 for a TLS 1.2 client against `-tls1_3`, TLS 1.0 for `s_client -tls1`). Once it has chosen the version, a refusal for another reason (no common suite) carries the version chosen.
- A protected record dropped unopened, the 0-RTT data a server refuses, gives its header alone. An alert in the clear while records are protected gives its header, an inner type of 0x15, and the alert: OpenSSL's client refuses a certificate before it has a write key, in the clear, and both oracles' servers report it so.
- A handshake message of a type the receiver does not expect in its state is refused at its header and not reported; an alert record of three bytes gives its header alone.

oxi-ssl's `MessageCallback`, set with `message_callback` on either configuration builder, reports a `Message` (direction, version, kind, bytes) for the same events in the same order under the same versions. The record layer logs each record as it seals or opens it, and the connection reports the log between the steps of the handshake, so a message received comes before what answering it writes, and a refused record before the alert it draws. What a side reports sending is the records it wrote, so the peer, the library or OpenSSL, reports the same headers and messages received. In this unit the client's compatibility `change_cipher_spec` moved from right after the ServerHello to immediately before its encrypted flight, where both oracles send it and Appendix D.4 puts it, and a server records the version it chose as soon as it chooses it.

| Case | Oracles | oxi-ssl | Why |
|---|---|---|---|
| A TLS 1.3 flight of several messages: the server's EncryptedExtensions to Finished, a client's Certificate, CertificateVerify and Finished, a server's two tickets | one record each | one header and inner type, then the messages that record ends | the library seals what is queued under one key into as few records as fit; the peer reports the same records |
| A client's alert between the ServerHello and its second flight | in the clear: header, alert | protected: header, inner type, alert | the library's client writes under its handshake key from the ServerHello on |
| A handshake message of a type the state does not expect | refused at its header, not reported | reported, then refused | the library reads the whole message before its state machine checks the type |

Checks: `tests/message_callback.rs` in `crates/oxi-ssl-tls`: the exact reports of both sides of a TLS 1.3 conversation and of a TLS 1.2 handshake; every header a side reports equal to the headers of the records it wrote; each side's received reports equal to the other's sent reports, with the inner type's version and the TLS 1.2 `change_cipher_spec` rules applied, over a HelloRetryRequest for a group and for a cookie, a client of TLS 1.2, no middlebox compatibility, 64-byte records, client authentication, resumption, 0-RTT data, and KeyUpdates both ways; a Certificate over many records reported after the last of them; refused 0-RTT records; the refusal labels; an alert in the clear under protection; and a record that fails to open, reported before the alert.

## FFDHE groups

ffdhe2048, 3072, 4096, 6144, and 8192 (RFC 7919) run in TLS 1.3 in both roles since the FFDHE unit (`pqc-slice-tls13-ffdhe`). A share is `Y = g^X mod p`, big-endian and left-padded to the length of `p` (RFC 9846 §4.3.8.1), and the shared secret `Z` is left-padded the same way (§7.4.1). Both go through `oxi_ssl_pkey::dh`, whose keys and agreements are `pow_bounded`'s fixed-window exponentiation, with the private length TLS 1.2's DHE draws, RFC 7919 appendix A's: 225, 275, 325, 375, and 400 bits. `group.rs` adds no arithmetic of its own.

What the oracles do, `[both]` unless marked, from 53 oracle-to-oracle probes (`-trace` on both sides) and 24 malformed shares sent to each:

- Default ClientHello `[4.1.1]`: `supported_groups` X25519MLKEM768, SecP256r1MLKEM768, curveSM2MLKEM768, x25519, secp256r1, x448, secp384r1, secp521r1, curveSM2, ffdhe2048, ffdhe3072, with and without `-tls1_3`, and shares for X25519MLKEM768 and x25519. `[3.5.10]`: X25519MLKEM768, x25519, secp256r1, x448, secp384r1, secp521r1, ffdhe2048, ffdhe3072, with the same shares.
- A default server takes ffdhe2048 and ffdhe3072. `s_client -groups ffdhe4096`, 6144, or 8192 gets handshake_failure from it, and so does a default client from `s_server -groups ffdhe4096`.
- A server picks its group as SSL_CTX_set1_groups_list(3) says. Its groups form tuples of comparable strength, which `/` ends in `-groups`, and it goes through them in order. In the first tuple that holds a group the client lists, the client's first share in that tuple wins; with none there, a HelloRetryRequest asks for the client's first listed group in it. The probes put the default groups in these tuples: X25519MLKEM768, SecP256r1MLKEM768 (4.1.1 only), and curveSM2MLKEM768 (4.1.1 only) / x25519 and secp256r1 / x448, secp384r1, and secp521r1 / ffdhe2048 and ffdhe3072.
- So an FFDHE share loses to a stronger group the client lists without a share, at the cost of a HelloRetryRequest: x25519, secp521r1, or, on 4.1.1, SecP256r1MLKEM768. 3.5.10, whose first tuple has X25519MLKEM768 alone, takes the ffdhe2048 share over a listed SecP256r1MLKEM768.
- `s_client -brief` prints `Peer Temp Key: DH, 2048 bits` for ffdhe2048 and so on. When the client refuses the server's share, its full output prints `Negotiated TLS1.3 group: ffdhe2048` instead.
- A malformed share gets illegal_parameter, in the clear, both ways: `Y` of 0, 1, `p - 1`, `p`, or `2^2048 - 1`, and a share a byte short or a byte long. So does a share for a group the ClientHello does not list (to a server), and a ServerHello in a group the client did not offer (to a client). `Y = 2` and `Y = p - 2` are taken: the oracles check the range alone, and `p - 2` lies outside the subgroup of order `q`.

| Server `-groups` | Client `-groups` (a share for the first, or each `*`) | Both oracles' server | oxi-ssl's server |
|---|---|---|---|
| default | ffdhe2048, ffdhe3072, or ffdhe3072:ffdhe2048 | that group, or ffdhe3072 | the same |
| default | ffdhe4096 | handshake_failure | the same |
| default | ffdhe2048:x25519, ffdhe2048:secp521r1 | HelloRetryRequest, x25519 or secp521r1 | the same |
| default | ffdhe2048:SecP256r1MLKEM768 | 4.1.1: HelloRetryRequest, SecP256r1MLKEM768; 3.5.10: ffdhe2048 | as 4.1.1 |
| default | x25519:ffdhe2048, \*ffdhe2048:\*x25519 | x25519 | the same |
| default | x25519:X25519MLKEM768 | HelloRetryRequest, X25519MLKEM768 | the same; x25519 before the unit |
| default | x448:x25519, x448:secp256r1 | HelloRetryRequest, x25519 or secp256r1 | the same; x448 before the unit |
| default | secp256r1:x25519, secp521r1:x448 | secp256r1, secp521r1 | the same |
| default | x25519:\*secp256r1, ffdhe2048:\*ffdhe3072 | secp256r1, ffdhe3072 | the same |
| default | x25519:SecP384r1MLKEM1024 | x25519 | HelloRetryRequest, SecP384r1MLKEM1024 |
| ffdhe2048 | default | HelloRetryRequest, ffdhe2048 | the same |
| ffdhe4096 | default | handshake_failure | the same |
| x25519:ffdhe2048 | ffdhe2048:x25519 | ffdhe2048 | the same |
| x25519/ffdhe2048 | ffdhe2048:x25519 | HelloRetryRequest, x25519 | the same |
| ffdhe2048:ffdhe3072 | \*ffdhe3072:\*ffdhe2048 | ffdhe3072 | the same |
| ffdhe2048:ffdhe3072 | x448:ffdhe3072 | HelloRetryRequest, ffdhe3072 | the same |
| ffdhe2048:ffdhe3072 | x448:ffdhe3072:\*ffdhe2048 | ffdhe2048 | the same |
| ffdhe4096, 6144, or 8192 | the same group | that group | the same |

oxi-ssl does the same. One `groups` list serves TLS 1.3 and TLS 1.2's DHE suites, as `-groups` does for OpenSSL, so `dhe_groups` is gone. The default is X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, x25519, secp256r1, x448, secp384r1, secp521r1, ffdhe2048, and ffdhe3072, with shares for X25519MLKEM768 and x25519. A server's default tuples are 4.1.1's, with SecP384r1MLKEM1024 in the first. `ServerConfigBuilder::group_tuples` sets tuples, `groups` sets one tuple, and `s_server -groups` reads `/`. A server draws one key and runs one agreement for a ClientHello, in the group it picked, whatever shares the ClientHello carries, and none for a ClientHello it answers with a HelloRetryRequest; it allows one HelloRetryRequest, as for every group.

| Behavior | Oracles | oxi-ssl | Why |
|---|---|---|---|
| A share `Y` outside the subgroup of order `q`, such as `p - 2` | taken | illegal_parameter | SP 800-56A Rev. 3 full validation, as TLS 1.2's DHE and `oxi_ssl_pkey::dh` already do; in a safe-prime group it is a Jacobi symbol, no exponentiation |
| SecP384r1MLKEM1024 | not in 4.1.1's defaults | in the default list and the first tuple | oxi-ssl offered every hybrid by default before this unit; a client that lists it gets it |
| curveSM2MLKEM768 and curveSM2 | in 4.1.1's defaults | not offered | tier 4 |
| Before the unit, the server's choice | tuples, client preference within one | its own order, a shared group before a HelloRetryRequest | 4.1.1's rule keeps an FFDHE or classical share from winning over a stronger group the client lists |

Checks:

- Unit tests: `group.rs` (shares and secrets of private values 2 and 1, `Y = 4` and `Z = 4`, keep their 255 to 1023 leading zeros; `Y` of 0, 1, `p - 2`, `p - 1`, `p`, `p + 1`, and `2^8n - 1`, and shares a byte short and long, refused by both roles in all five groups); `tests/ffdhe13.rs` (the default ClientHello's groups and shares, every FFDHE share's length on the wire in both directions, the 16 cases of the table that use the default server and 5 that set it, a HelloRetryRequest for ffdhe2048, the group kept when a share is refused, and tuples refused when one is empty or a group is in two); `hello_retry.rs` (a second ClientHello after an FFDHE HelloRetryRequest must carry its share, and is never asked again); `cost.rs` (exponentiations counted, above).
- `tls13_handshake_oracle.rs`, both roles against both oracles: every group and suite (80 handshakes per oracle and role, the five FFDHE groups among them), a HelloRetryRequest for ffdhe2048 and ffdhe3072, and `ffdhe_among_other_groups_both_roles` (13 handshakes per oracle), each group and HelloRetryRequest as the oracle's server answers its own client.
- `cli_s_client_server.rs`: `group/ffdhe2048` to `group/ffdhe8192` and 7 `groups/*` cases of the table run oxi-ssl's `s_client` and `s_server` against each oracle; `not-tls/ffdhe-share-*` sends the 7 malformed shares each way, 28 runs per oracle, each answered with the oracle's alert.
- Constant time: `tls-key-schedule.scan` reaches the FFDHE agreement from both roots (`KeyShare::complete`, `respond_with`) with no finding on riscv64 or x86_64, and `dh.scan` the key generation and the padded agreement in `oxi-ssl-pkey`. The agreement's lengths come from the registry row and its group from the layout, never from the private key's memory or a call into `oxi-ssl-pkey`: the first version read `p`'s length through `Group::p`, whose returned length the scan cannot tell from a pointer, so every share became secret to it and the P-256 share check drew 2 findings that the base had not. `ffdhe_agree`, named declassify, releases whether `Z` was taken and moves it into the shared secret's heap allocation. Plants T14 (a branch on `Z` in the TLS agreement) and DH3 (on the padded `Z` that `shared_secret` writes) are caught on both targets, with the 9 other plants of the two scans.
- Fuzzing: the TLS 1.3 handshake targets' client lists every group the library runs, a server of ffdhe2048 alone answers it with a HelloRetryRequest, so the client role reads FFDHE ServerHellos, and the server role gets a ClientHello sharing ffdhe2048. 600 CPU seconds each, no crash: tls-server 380,116 inputs, tls-client 362,474, tls12-server 85,191, tls12-client 132,335.
- Mutation: 21 mutants of the share lengths, the range and subgroup checks, the padding of shares and secrets, the group choice, the defaults and tuples, the client's group on a refused share, and TLS 1.2's DHE groups (`mutate.py`, outside the repository): 20 killed by `cargo test -p oxi-ssl-tls`, and one equivalent there, `oxi_ssl_pkey::dh` taking `y = p - 1` in range, which its subgroup check refuses all the same (`p = 3 mod 4`, so `p - 1` is no square). The first run left alive a server that asks for the client's first listed group of a tuple rather than taking its share there; the cases of a share listed after another group of its tuple kill it.

What an FFDHE handshake costs each side, from `scripts/perf.py tls`: CPU time per handshake over loopback, the server and the client pinned to cores of their own, the fastest of 3 runs of 3 seconds. Each server, oxi-ssl's and 4.1.1's `s_server`, answers 4.1.1's `s_time`, which offers the group through an `OPENSSL_CONF` with `Groups` set; each client, oxi-ssl's and `s_time`, connects to 4.1.1's `s_server`. The FFDHE configurations were added to `oxi-ssl-bench` for this run only, so the gate counts none of them. A P-256 certificate signs in every row. Load average 11 to 16 on 16 threads; spread is (slowest - fastest) / fastest of the 3 runs.

| Group | Server, oxi-ssl (x86-64-v3) | Server, OpenSSL | Ratio | Client, oxi-ssl | Client, OpenSSL | Ratio | Spread |
|---|---|---|---|---|---|---|---|
| x25519, for reference | 314 us (287) | 529 us | 0.59 | 432 us | 787 us | 0.55 | up to 0.13 |
| ffdhe2048 | 1.28 ms (1.03) | 0.89 ms | 1.44 | 1.23 ms | 1.00 ms | 1.23 | 0.30 to 0.63 |
| ffdhe3072 | 3.63 ms (3.31) | 2.37 ms | 1.53 | 3.72 ms | 2.50 ms | 1.49 | up to 0.08 |
| ffdhe4096 | 6.39 ms (5.76) | 4.15 ms | 1.54 | 6.67 ms | 4.24 ms | 1.57 | up to 0.06 |
| ffdhe6144 | 13.2 ms (12.7) | 8.14 ms | 1.62 | 14.5 ms | 8.33 ms | 1.74 | up to 0.09 |
| ffdhe8192 | 25.7 ms (24.0) | 15.8 ms | 1.63 | 25.0 ms | 15.7 ms | 1.59 | up to 0.08 |

Each side draws one key and runs one agreement, so the handshake costs two exponentiations modulo `p` beside what an x25519 handshake costs, where oxi-ssl spends less than OpenSSL. Taking the x25519 row away, an ffdhe8192 exponentiation costs oxi-ssl's server about 12.7 ms and OpenSSL's 7.6 ms, 1.66 times, and the ratio grows with `p` from 1.44 to 1.63: the gap is the Montgomery product, as for RSA (`docs/PERFORMANCE.md`: ffdhe2048 agreement 1.29 times, RSA-2048 signing 1.60), portable code against OpenSSL's `mulx`/`adx` assembly, which the repository's no-`unsafe` rule leaves out. The ffdhe2048 rows are the noisiest, their runs 30 to 63% apart at the run's highest load.

## Since TLS 1.2

A `Connection` negotiates TLS 1.2 too since tier 3's TLS 1.2 part 1 (`tls12-oracle.md`). With the default configuration a client's ClientHello offers both versions, as the oracles' does: `supported_versions` lists 1.3 then 1.2, the TLS 1.2 suites follow the TLS 1.3 ones, and `renegotiation_info`, `ec_point_formats`, `encrypt_then_mac`, and `extended_master_secret` join the extensions, which a TLS 1.3 server passes over; since TLS 1.2 part 2, so does an empty `session_ticket` (RFC 5077) from a client with a `SessionStore`, and the TLS 1.2 suites include RSA and DHE key exchange, as the oracles' do, and the PSK suites when the client has a pre-shared key. Its `supported_groups` lists every group, ffdhe2048 and ffdhe3072 last, which TLS 1.3 and TLS 1.2's DHE suites share, as the oracles' does; a ClientHello of TLS 1.2 alone lists its ECDHE groups with an ECC suite and its FFDHE groups with a DHE suite. A TLS 1.2 ticket and a TLS 1.3 ticket are sealed under the same `TicketKey` with their version in the authenticated header, so neither opens as the other. `signature_algorithms` lists `rsa_pkcs1_sha256`, `_sha384`, and `_sha512` after the RSASSA-PSS schemes, as the oracles' does; in TLS 1.3 they stand for certificate signatures only, and a CertificateVerify in one is still `illegal_parameter`. Until the ServerHello settles the version, such a client reads an alert by TLS 1.2's rules and passes over a warning, as the oracles' servers send `unrecognized_name` before a TLS 1.2 ServerHello (`tls12-oracle.md`); after a TLS 1.3 ServerHello or a HelloRetryRequest, and in a client of TLS 1.3 alone, every alert but close_notify and user_canceled ends the connection (§6). A configuration of TLS 1.3 alone (`protocol_versions`) sends the ClientHello of part 3. Every test above ran again with these defaults on both oracles.

## Not verified here

- RSA certificate chains: the six RSASSA-PSS schemes sign and verify CertificateVerify and interoperate in both roles with self-signed RSA-2048 certificates under rsaEncryption and under RSASSA-PSS; no RSA chain with an intermediate takes part in a handshake here (X.509 part 2 checks those). `rsa_pkcs1_*` stays certificate-only, as §4.3.3 says.
- `-psk_session` (an external PSK from a session file, with its own suite and 0-RTT allowance): not implemented; `-psk` keys are.
- `record_size_limit` against an implementation that sends it: neither oracle does, so the limits are checked between oxi-ssl's own client and server only.
- psk_ke-only offers against an oracle: neither oracle's client sends one; psk_ke itself runs against both with `-prefer_no_dhe_kex` and `prefer_psk_ke`.
- Brainpool and SM2 groups and schemes: named in the registries, never offered or accepted.
- Scattered residue in TLS 1.3 records: TLS part 5 found TLS 1.2's salt in a record protection's unused last word (`tls12-oracle.md`) and noted that `record::RecordAead` had the same shape: its ChaCha20-Poly1305 and AES-CCM variants filled 8 of its 16 bytes, and `record::Protection::new` filled the other 8 from a stack slot nothing wrote. Since the TLS review's fix round each variant is one box behind a pointer-wide tag (`repr(usize)`, asserted at two words), so every constructor writes the whole value. The residue test finds no traffic key or IV under AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305, AES-128-CCM, and AES-128-CCM_8, but it matches 8-byte windows, so it would miss a value scattered in smaller pieces; decision row 413 withdrew the scattered matcher's results, which came from a harness outside the repository that used `unsafe`. The perf gate's TLS 1.3 record operations moved by +2 to +26 instructions of 16,568 to 2,475,647 (the box's pointer), and a handshake by +235 to +1,110 of 1.7 to 13.7 million (one allocation per key).
