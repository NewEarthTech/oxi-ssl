# TLS 1.2 handshakes with OpenSSL 4.1.1 and 3.5.10

What `openssl s_server` and `openssl s_client` do in a TLS 1.2 handshake (tier 3: part 1, ECDHE; part 2, RSA and pre-shared-key key exchange, the AES-CCM suites, and session resumption), how `oxi-ssl-tls` interoperates with them in both roles, and where oxi-ssl differs and why. TLS 1.3 is in `tls13-oracle.md`; one `Connection` runs either.

## Sources

Clean room: no OpenSSL source was read. Behavior comes from the man pages (openssl-ciphers(1), openssl-s_client(1), openssl-s_server(1), SSL_CTX_set_options(3), SSL_CTX_set_security_level(3)) and from running both binaries with `OPENSSL_CONF=/dev/null` and `LC_ALL=C`, one process pair at a time.

| Document | What it settles |
|---|---|
| RFC 5246, TLS 1.2 | The handshake, the PRF (§5), the key block (§6.3), the record ciphers (§6.2.3), Finished (§7.4.9), CertificateRequest and CertificateVerify (§7.4.4, §7.4.8), HelloRequest (§7.4.1.1) |
| RFC 8422 | ECDHE_ECDSA and ECDHE_RSA, `supported_groups` and `ec_point_formats` (§5.1), the certificate's curve (§5.3), ServerKeyExchange (§5.4), EdDSA in TLS 1.2 (§5.1.3) |
| RFC 5289, RFC 7905, RFC 5288 | The SHA-256 and SHA-384 ECDHE suites, ChaCha20-Poly1305 and its nonce, AES-GCM's explicit nonce |
| RFC 7627 | The extended master secret and its session hash (§3, §4), what a full handshake does without it (§5.2) |
| RFC 5746 | `renegotiation_info` and the signaling suite (§3.3 to §3.6) |
| RFC 7366 | Encrypt-then-MAC (§3) |
| RFC 7507 | `TLS_FALLBACK_SCSV` |
| RFC 9846 §4.2.3, §4.3.1, Appendix D | The downgrade sentinels, version negotiation through `supported_versions`, and a client that sent 0-RTT data meeting TLS 1.2 |
| RFC 5705 | Exported keying material |
| AlFardan and Paterson, "Lucky Thirteen" (IEEE S&P 2013), §7 | The timing countermeasure for MAC-then-encrypt CBC records |
| RFC 5246 §7.4.7.1 | RSA key exchange: the pre-master secret, its encryption, and the countermeasure to Bleichenbacher's attack (a random pre-master secret, no alert, and the version check without an oracle) |
| draft-irtf-cfrg-rsa-guidance §7 | Implicit rejection, which `oxi-ssl-pkey`'s RSAES-PKCS1-v1_5 decryption runs |
| RFC 4279, RFC 5487, RFC 5489 | PSK, RSA_PSK (§4), ECDHE_PSK, their suites, ClientKeyExchange, ServerKeyExchange, and pre-master secrets; the identity hint; an unknown identity (§2) |
| RFC 6655, RFC 7251 | The AES-CCM and AES-CCM_8 suites, their nonce (§3) and tag lengths |
| RFC 9147 §4.5.3 | The 2^23 records AES-CCM may protect under one key |
| RFC 5077 | Session tickets: the `session_ticket` extension, NewSessionTicket and its place (§3.3), the session ID beside a ticket (§3.4) |
| RFC 7627 §5.3 | The extended master secret in an abbreviated handshake |
| RFC 6066 §3 | A resumption keeps the session's server name, and its ServerHello carries no `server_name` |

## Suites

`openssl ciphers -v -tls1_2 DEFAULT` lists 57 TLS 1.2 suites on both oracles, in the same order. oxi-ssl implements 39 of them, in that order (`Tls12CipherSuite::DEFAULT`): the 14 ECDHE suites (part 1); RSA key exchange with AES-256-GCM, AES-128-GCM, AES-256-CBC-SHA256, AES-128-CBC-SHA256, AES-256-CBC-SHA, and AES-128-CBC-SHA; 7 PSK suites, 5 ECDHE_PSK suites, and 7 RSA_PSK suites. `Tls12CipherSuite::ALL` adds the 12 AES-CCM suites of the ALL list that need no DHE: ECDHE-ECDSA, RSA, and PSK, each with AES-128 and AES-256, with a 16-byte tag and with the 8-byte tag of the `CCM8` forms. A client offers the PSK suites only with a pre-shared key, as `s_client` does; a server chooses one only with a key.

| Pending | Suites | Why |
|---|---|---|
| DHE-RSA, DHE-PSK | 14 in DEFAULT, 8 CCM in ALL | Finite-field Diffie-Hellman comes with the DH unit in `oxi-ssl-pkey`, which has not landed |
| SRP | 4 in DEFAULT | No SRP verifier store; SRP is deprecated in OpenSSL 3.0 (openssl-s_server(1) marks `-srpvfile` deprecated) |

## What the oracles do

Marks: `[both]` seen on both binaries, `[4.1.1]` on that one only.

- ClientHello of TLS 1.2 alone (`s_client -tls1_2`) `[4.1.1]`: an empty session id; the TLS 1.2 suites of DEFAULT; extensions `renegotiation_info` (empty), `ec_point_formats` (uncompressed), `supported_groups` (x25519, P-256, x448, P-384, P-521, ffdhe2048, ffdhe3072), `session_ticket`, `encrypt_then_mac`, `extended_master_secret`, and `signature_algorithms` without the post-quantum, brainpool, and SM2 schemes and without SHA-1, but with `rsa_pkcs1_sha256/384/512`, `ecdsa_sha224`, `rsa_pkcs1_sha224`, and the DSA schemes.
- ClientHello offering both versions `[4.1.1]`: a 32-byte session id, the TLS 1.3 suites then the TLS 1.2 ones, the same TLS 1.2 extensions, `supported_versions` (1.3, 1.2), `psk_key_exchange_modes`, and `key_share`.
- ServerHello `[both]`: an empty session id when the server issues a ticket; extensions in the order `renegotiation_info`, `ec_point_formats`, `session_ticket`, `encrypt_then_mac` (CBC suites only), `extended_master_secret`. A server that also takes TLS 1.3 ends its random with `DOWNGRD\x01`; one of TLS 1.2 alone (`-tls1_2`) does not.
- Choice `[both]`: the server follows the client's preference for the suite and, with `-groups`, the group, as SSL_CTX_set_options(3) says of `SSL_OP_SERVER_PREFERENCE` unset (`-cipher ECDHE-ECDSA-AES128-SHA:ECDHE-ECDSA-AES256-GCM-SHA384 -groups secp384r1:x25519:prime256v1` got AES128-SHA over P-384).
- The ECDSA certificate's curve must be in the client's `supported_groups` `[both]`: a P-256 certificate and a client listing only P-384 and x25519 get "no shared cipher" and `handshake_failure` (RFC 8422 §5.3). An Ed25519 certificate has no such rule: it serves a client that lists only P-384.
- Signature schemes in TLS 1.2 are not tied to a curve `[4.1.1]`: `s_client` with a P-384 client key signs its CertificateVerify with `ecdsa_secp256r1_sha256`, the first ECDSA scheme of the server's CertificateRequest. The signer takes the peer's first scheme it can sign with.
- CertificateRequest `[both]`: types `rsa_sign`, `dss_sign`, `ecdsa_sign`; the TLS 1.2 schemes; no authorities. A server that requires a certificate (`-Verify 1`) and gets an empty Certificate sends `handshake_failure` ("peer did not return a certificate").
- Extended master secret `[both]`: without it on either side (`-no_ems`) the handshake goes on with the standard master secret (RFC 7627 §5.2's choice to continue).
- Encrypt-then-MAC `[both]`: answered only for a CBC suite; a Finished under AES-128-CBC-SHA is 68 bytes with it (IV, two blocks, MAC) and 64 without.
- Renegotiation `[both]`: `s_server` answers a client's renegotiating ClientHello (`s_client`'s `R`) with a warning `no_renegotiation`, and `s_client` then gives up with `handshake_failure`. `s_client -no_renegotiation` answers `s_server`'s HelloRequest (`r`) with a warning `no_renegotiation`, and `s_server` then gives up with `handshake_failure`.
- Downgrade `[both]`: a TLS 1.3 `s_client` refuses a TLS 1.2 ServerHello carrying `DOWNGRD\x01` with `illegal_parameter` ("ssl_choose_client_version: inappropriate fallback").
- Key log `[both]`: one line per connection, `CLIENT_RANDOM <client random> <master secret>`. A client of RSA or RSA_PSK key exchange adds the NSS `RSA` line, `RSA <first 8 bytes of the encrypted pre-master secret> <pre-master secret>`; a server writes none.
- RSA key exchange `[both]`: Certificate, no ServerKeyExchange, ServerHelloDone; the ClientKeyExchange carries the encrypted pre-master secret with a two-byte length. A server whose only key is RSASSA-PSS cannot decrypt: a client offering only RSA key exchange gets `handshake_failure` ("no shared cipher"). EVP_PKEY_CTX_set_rsa_padding(3) documents the server's side, `RSA_PKCS1_WITH_TLS_PADDING`: the length and the client's version are checked, and a random pre-master secret replaces a bad one without an error.
- PSK `[both]`: `s_client -psk` sends the identity `Client_identity` unless told otherwise; `s_server -psk` takes any identity with that one key, warning when it is not `-psk_identity`'s (openssl-s_server(1)). With `-psk_hint`, PSK and RSA_PSK send a ServerKeyExchange of the hint alone, and without one none; ECDHE_PSK always sends one, its hint possibly empty, before the unsigned ECDHE parameters. A client offering only PSK suites sends no `supported_groups` or `ec_point_formats`. The server asks for a client certificate (`-Verify`) in RSA_PSK, not in PSK and ECDHE_PSK.
- CCM_8 `[both]`: both oracles take the CCM_8 suites only at security level 0 (`-cipher ...:@SECLEVEL=0`): at the default level a client offering only them fails with "no ciphers available", as a 64-bit tag gives 64 bits of security, under level 1's 80.
- Tickets `[both]`: a server issues a ticket to a client that sends an empty `session_ticket`: an empty session ID and `session_ticket` in the ServerHello, then, after the client's Finished, a NewSessionTicket (lifetime hint 7200, a 176-byte ticket for AES-128-GCM) in the clear before its `change_cipher_spec`. `s_client` keeps a 32-byte session ID with the ticket and sends both to resume. The resumed ServerHello echoes the session ID and carries `renegotiation_info`, `encrypt_then_mac` for a CBC suite, and `extended_master_secret`, no `ec_point_formats` and no `session_ticket`: the ticket is not renewed. `s_client -sess_out` prints `Timeout : 7200 (sec)`.
- Session IDs `[both]`: to a client without `session_ticket` (`-no_ticket`) the server gives a 32-byte session ID and keeps the session in its cache; `s_client -sess_in` resumes it. `s_server` sets a cache of 128 sessions ("cache full overflows (128 allowed)").
- The extended master secret on resumption `[4.1.1]`: a session made without it and a ClientHello with it get a full handshake; a session made with it and a ClientHello without it (`-no_ems -sess_in`) get `handshake_failure`; a session made without it and a ClientHello without it resume, which RFC 7627 §5.3 says a server SHOULD refuse.

## How oxi-ssl runs TLS 1.2

- Versions: `ClientConfigBuilder::protocol_versions` and `ServerConfigBuilder::protocol_versions` (TLS 1.3 and 1.2 by default). A client of both sends the ClientHello the oracle does, the TLS 1.2 extensions included; one of TLS 1.2 alone sends no `supported_versions`, no key shares, an empty session id, only ECDHE groups, and only TLS 1.2 schemes. The server takes the highest version both allow from `supported_versions`, or TLS 1.2 from a `legacy_version` of 0x0303 or more without it; a server that also takes TLS 1.3 sets `DOWNGRD\x01`; a client that offered TLS 1.3 refuses either sentinel in a TLS 1.2 ServerHello (`Downgrade`, `illegal_parameter`); a client of TLS 1.2 alone does not check it.
- Key exchange: ECDHE over x25519, x448, P-256, P-384, and P-521 (the post-quantum groups are TLS 1.3 only: a server never picks one for TLS 1.2, and a client refuses one in a ServerKeyExchange); RSA; and PSK, ECDHE_PSK, and RSA_PSK with an `ExternalPsk` on either configuration (`ClientConfigBuilder::psk`, `ServerConfigBuilder::psk`, which takes several identities, and `psk_identity_hint`). `Connection::psk_identity` names the identity used.
- RSA key exchange: the client encrypts its pre-master secret, its ClientHello's version and 46 random bytes, to the server's key, which must be under rsaEncryption (an RSASSA-PSS certificate is `unsupported_certificate` in these suites), and logs the NSS `RSA` line. The server draws 48 random bytes first, decrypts with implicit rejection (`RsaPrivateKey::decrypt_pkcs1v15_block`, which returns the whole block and the message's length so that neither shows), and `select_premaster` takes the decrypted secret only when it is 48 bytes with the offered version, choosing in constant time. A bad padding, a wrong length, and a wrong version all go on to the Finished messages, which fail with `bad_record_mac` as for a pre-master secret that is not the client's; only a ciphertext not as long as the modulus, which anyone can see, is `decode_error`.
- PSK: a server that does not have the client's identity goes on with a random key, so the client's Finished fails with `bad_record_mac`, as with a wrong key (RFC 4279 §2); whether an identity exists does not show. A client passes over the server's hint. A server asks for a client certificate in RSA_PSK, not in PSK and ECDHE_PSK.
- Authentication: ECDSA (any curve, as the scheme's digest says), Ed25519, Ed448, RSASSA-PSS, and `rsa_pkcs1_sha256/384/512` sign ServerKeyExchange and CertificateVerify; `rsa_pkcs1_sha1` and `ecdsa_sha1` are refused, as security level 2 refuses SHA-1 signatures (SSL_CTX_set_security_level(3)), and no configuration takes them. The same `PathVerifier` checks the chain and fails closed without a server name.
- Records: AES-GCM and AES-CCM with the sequence number as the explicit nonce, ChaCha20-Poly1305, and AES-CBC with HMAC, MAC then encrypt or, when both offer it, encrypt then MAC. Each CBC record's IV is the sequence number encrypted under a random AES-128 key the sealer draws when it starts. AES-GCM stops at 2^24.5 records and AES-CCM at 2^23, then `KeyExhausted`.
- Resumption: a client with a `SessionStore` sends `session_ticket` (on unless `tls12_session_tickets(false)`), keeps a `Tls12Session` after each handshake with the extended master secret, under the server's session ID or its ticket, and offers one for the same server name in a later ClientHello: its ID, or its ticket with a fresh 32-byte ID. It puts a session it resumed back, with a new ticket if one came, as TLS 1.2 sessions may be resumed again. A server seals a session in a ticket under the TLS 1.3 ticket key for a client that asks, and otherwise keeps it under a new session ID in a cache of `session_cache_size` sessions, 1,024 by default: when full, the oldest session goes, and a session met after its ticket lifetime (7,200 seconds unless set) is dropped. It resumes a session that is still valid, whose suite the client offers and the server allows, whose server name is the ClientHello's, and that holds a client certificate when the server requires one; the resumed ServerHello carries what OpenSSL's does. Only sessions with the extended master secret are kept or resumed: a ClientHello offering one without the extension, or a ServerHello resuming one without it, is `handshake_failure` (`ExtendedMasterSecretRequired`).
- Renegotiation: refused both ways with a warning `no_renegotiation`, as the oracles do; the connection goes on. Up to five TLS 1.2 warning alerts in a row are passed over (some servers send `unrecognized_name` as a warning); the sixth is `unexpected_message`.

## Interop

`crates/oxi-ssl-conformance/tests/tls12_handshake_oracle.rs` runs every case against both oracles in both roles on every run, and checks the suite, group, and scheme against the oracle's trace (`s_server -trace`) or its summary (`s_client -brief`), and the key logs line for line:

| Test | Handshakes per oracle | What it checks |
|---|---|---|
| `every_suite_with_each_certificate_both_roles` | 160 | the 51 suites of `Tls12CipherSuite::ALL`, 80 pairs of a suite and a certificate: ECDSA P-256, Ed25519, and Ed448 for the 11 ECDHE_ECDSA suites, CCM included; RSA-2048 under rsaEncryption and under RSASSA-PSS for the 7 ECDHE_RSA suites, and under rsaEncryption alone for the 10 RSA and 7 RSA_PSK suites; the 11 PSK and 5 ECDHE_PSK suites against `s_server -nocert`; CCM_8 with `@SECLEVEL=0` on the oracle's side; EMS on, ETM on for CBC |
| `every_group_both_roles` | 10 | x25519, x448, P-256, P-384, P-521, as `-groups` names them |
| `extended_master_secret_and_encrypt_then_mac_on_and_off_both_roles` | 12 | EMS and ETM off on either side (`-no_ems`, `-no_etm`, or oxi-ssl's setting), under ECDHE-ECDSA-AES128-SHA256 |
| `client_authentication_both_roles` | 10 | P-384, Ed25519, and RSA client certificates both ways, and an RSA one under AES128-GCM-SHA256 and RSA-PSK-AES256-CBC-SHA384; a required certificate not sent is `handshake_failure` from oxi-ssl's server |
| `versions_and_downgrade_protection_both_roles` | 5 | each side of TLS 1.2 alone against one of both, the sentinel set and taken, TLS 1.3 when both offer it, and a ClientHello stripped of `supported_versions` refused by the side that offered TLS 1.3 |
| `a_mebibyte_each_way_both_roles` | 4 | 1 MiB each way and close_notify, under AES-256-CBC-SHA384 and ChaCha20-Poly1305 |
| `renegotiation_is_refused_with_no_renegotiation_both_roles` | 2 | `s_client`'s `R` and `s_server`'s `r` |
| `resumption_by_ticket_and_by_session_id_both_roles` | 24 | a full handshake and a resumption, by ticket and by session ID (`-no_ticket` and oxi-ssl's `tls12_session_tickets(false)`), under ECDHE-RSA-AES128-GCM-SHA256, AES256-SHA256, and PSK-AES128-GCM-SHA256, both ways; then `s_client -no_ems -sess_in`, refused with `handshake_failure` |
| `psk_identity_hints_and_an_unknown_identity_both_roles` | 6 | PSK, ECDHE_PSK, and RSA_PSK with a hint each way, and an identity oxi-ssl's server does not have, `bad_record_mac` |

That is 233 handshakes per oracle, 466 in all (part 1 ran 109 per oracle), each with its `CLIENT_RANDOM` lines equal line for line; for RSA and RSA_PSK the client's `RSA` line holds a 48-byte pre-master secret that starts with the client's version, and its 8 bytes start the encrypted pre-master secret that `s_server -trace` shows.

## Where oxi-ssl differs

| Behavior | Oracles | oxi-ssl | Why |
|---|---|---|---|
| Suites | 57 in DEFAULT | 39, and 12 AES-CCM | DHE and SRP pending (the table above) |
| CCM_8 | taken only at security level 0 | taken when configured, never by default | the configuration names the suite explicitly; a 64-bit tag is RFC 6655's |
| Resumption without the extended master secret on either side | resumed | not resumed: no such session is kept | RFC 7627 §5.3 (SHOULD abort) |
| A ticket after a full handshake without the extended master secret | issued | none, and no session ID | the same rule |
| Session cache | 128 sessions in `s_server`, 20,480 by default (SSL_CTX_sess_set_cache_size(3)) | 1,024 by default, `session_cache_size` | a bound and an eviction documented for a server under load |
| An unknown PSK identity | taken with the server's one key, with a warning | answered as a wrong key: `bad_record_mac` at Finished | RFC 4279 §2; identities name keys |
| External PSK in TLS 1.3 | `s_client -psk` offers it in TLS 1.3 too | TLS 1.2 suites only | not in this part |
| `session_ticket` in the ClientHello | always sent | sent only by a client with a `SessionStore`, as it could not keep a ticket otherwise | a ticket is useless to a client with nowhere to keep it |
| `supported_groups` and `ec_point_formats` in a ClientHello offering no ECC suite (`-psk` with PSK suites only) | omitted | sent | harmless (RFC 8422 §4 lets a client send them); the TLS 1.3 offer needs `supported_groups` anyway |
| AES-CCM records per key | not limited | 2^23, then `KeyExhausted` | the limit RFC 9147 §4.5.3 sets for AES-CCM |
| A server without `renegotiation_info` | OpenSSL's client refuses it (SSL_CTX_set_options(3), `SSL_OP_LEGACY_SERVER_CONNECT` unset) | refused too, `handshake_failure` | RFC 5746 §4.1 leaves it to the client; the same choice |
| A legacy client without the extension or the signaling suite | served | served, without the extension | RFC 5746 §3.6 |
| Warning alerts | passed over | five in a row passed over, the sixth refused | a peer cannot keep a connection busy with them |
| CertificateRequest types | `rsa_sign`, `dss_sign`, `ecdsa_sign` | `rsa_sign`, `ecdsa_sign` | no DSA |
| AES-GCM records per key | not limited | 2^24.5, then `KeyExhausted` | the AE bound RFC 9846 §5.5 sets for the same AEAD; TLS 1.2 has no key update, so such a connection has to close |
| Exporter | `SSL_export_keying_material` with or without a context | always with the context, empty or not | the one `export_keying_material` call both versions share |

## Refusals

From `crates/oxi-ssl-tls/src/tests/tls12_refusals.rs`, `tls12.rs`, and, for part 2, `tls12_exchange.rs` and `tls12_resumption.rs`; each was shown to fail without its check by the mutation runs below.

| Broken message or record | Receiver | Error | Alert |
|---|---|---|---|
| Finished with a byte flipped (server's, client's) | client, server | `BadFinished` | decrypt_error |
| ServerKeyExchange signature with a byte flipped (ECDSA, RSA) | client | `BadSignature` | decrypt_error |
| ServerHello with a suite not offered, or a pending one | client | `UnofferedCipherSuite` | illegal_parameter |
| ServerKeyExchange with a group not offered, or a post-quantum one | client | `UnofferedGroup` | illegal_parameter |
| ServerKeyExchange in a scheme not offered, or `rsa_pkcs1_sha1` | client | `UnofferedSignatureScheme` | illegal_parameter |
| ServerHello without `renegotiation_info`, or with a non-empty one; ClientHello with a non-empty one | client, server | `InsecureRenegotiation` | handshake_failure |
| HelloRequest after the handshake; renegotiating ClientHello | client, server | none | warning no_renegotiation, connection goes on |
| HelloRequest to a server | server | `UnexpectedMessage` | unexpected_message |
| Six warning alerts in a row | client | `UnexpectedMessage` | unexpected_message |
| `change_cipher_spec` after the ServerHello, before the flight ends, before ClientKeyExchange, after the handshake; Finished without one | client, server | `UnexpectedMessage`, `InvalidChangeCipherSpec` | unexpected_message |
| `change_cipher_spec` that is not the byte 1 | server | `InvalidChangeCipherSpec` | unexpected_message |
| ServerKeyExchange or Certificate missing; application data in the handshake | client | `UnexpectedMessage`, `UnexpectedRecord` | unexpected_message |
| ServerHello with `encrypt_then_mac` for an AEAD suite, or `ec_point_formats` without uncompressed | client | `IllegalParameter` | illegal_parameter |
| ServerHello with `extended_master_secret` not offered | client | `UnsolicitedExtension` | unsupported_extension |
| ServerHello echoing the client's session id | client | `IllegalParameter` | illegal_parameter |
| ServerHello of version 0x0302, or of another compression method | client | `NoCommonVersion`, `InvalidLegacyField` | protocol_version, illegal_parameter |
| ServerHello with the sentinel to a client that offered TLS 1.3 | client | `Downgrade` | illegal_parameter |
| TLS 1.2 ServerHello to a client that sent 0-RTT data | client | `NoCommonVersion` | protocol_version |
| ClientHello with `TLS_FALLBACK_SCSV` below the server's version | server | `InappropriateFallback` | inappropriate_fallback |
| ClientHello without null compression | server | `InvalidLegacyField` | illegal_parameter |
| ServerHello with an ALPN protocol not offered, or a non-empty `server_name` | client | `IllegalParameter`, `DecodeError` | illegal_parameter, decode_error |
| ServerHelloDone with a body | client | `DecodeError` | decode_error |
| Server certificate of the wrong kind for the suite; server chain untrusted | client | `UnsupportedCertificate`, `UnknownCa` | unsupported_certificate, unknown_ca |
| Required client certificate missing | server | `NoCertificate` | handshake_failure |
| CBC record: a padding byte wrong (padding 1, 15, 255), a MAC or content byte wrong, padding longer than the record | server | `BadRecordMac` | bad_record_mac |
| CBC record with encrypt-then-MAC: MAC wrong, or too short | server | `BadRecordMac` | bad_record_mac |
| Record of 2^14 + 1 bytes of plaintext | server | `RecordOverflow` | record_overflow |
| RSA key exchange: a certificate under RSASSA-PSS, or an ECDSA one | client | `UnsupportedCertificate` | unsupported_certificate |
| RSA key exchange: a ServerKeyExchange | client | `UnexpectedMessage` | unexpected_message |
| RSA pre-master secret: wrong block type, no separator, padding under 8 bytes, a message of 47 or 49 bytes, an older version, random bytes | server | none at the ClientKeyExchange; `BadRecordMac` at the client's Finished | bad_record_mac |
| RSA pre-master secret not as long as the modulus | server | `DecodeError` | decode_error |
| PSK suite with no key at the server | server | `NoCommonCipherSuite` | handshake_failure |
| PSK: a wrong key, or an identity the server does not have | server | `BadRecordMac` at the client's Finished | bad_record_mac |
| PSK ClientKeyExchange without its identity | server | `DecodeError` | decode_error |
| ECDHE_PSK: ServerKeyExchange missing; a group not offered; an explicit curve | client | `UnexpectedMessage`, `UnofferedGroup`, `IllegalParameter` | unexpected_message, illegal_parameter |
| CertificateRequest in PSK or ECDHE_PSK | client | `UnexpectedMessage` | unexpected_message |
| CCM and CCM_8 record with a byte flipped or cut short | server | `BadRecordMac` | bad_record_mac |
| ServerHello with `session_ticket` not asked for, or not empty | client | `UnsolicitedExtension`, `DecodeError` | unsupported_extension, decode_error |
| NewSessionTicket not announced, or in the server's first flight; announced and not sent | client | `UnexpectedMessage` | unexpected_message |
| ClientHello offering a session with the extended master secret, without the extension; ServerHello resuming without it | server, client | `ExtendedMasterSecretRequired` | handshake_failure |
| ServerHello resuming in another suite than the session's, or echoing a session ID the client keeps no session under | client | `IllegalParameter` | illegal_parameter |
| Ticket of the other TLS version, with its clear header changed, under another key, expired, or for another server name | server | none | full handshake |
| Configuration with one PSK identity twice, or an empty key | builder | `InvalidConfig` | none |

Every padding length from 0 to 255 opens (`every_cbc_padding_length_opens`).

## Robustness, timing, and secrets

- Mutation (the first review's method, `tls12_mut.py` outside the repository, as `p3_mut.py` ran it): 76 mutants of the new checks, in the TLS 1.2 client and server, version negotiation, the record ciphers, the constant-time CBC check, the reader, the connection's renegotiation and warning rules, the signature schemes, and Finished. The first run's unit suite killed 49; each of the 27 that survived had no test, and the refusals above were added for them; the second run killed all 27, so every mutant falls to the unit suite, with no oracle needed.
- Cost of a hostile ClientHello (`tests/cost.rs`, fastest of 15 interleaved runs): a TLS 1.2 ClientHello with 30,000 unknown suites, 30,000 copies of a suite the server has no certificate for, 30,000 signature schemes, or 30,000 groups, each list ahead of the client's own, costs 1.8 to 4.7 times a normal one (60 us), within the bound of ten. The server reads each list once in the client's order: suites against a 65,536-bit set and its own short list, schemes against the few its key signs with.
- Fuzzing (the resealing fuzzer extended to TLS 1.2, outside the repository): the ClientHello, the server's first flight, the client's flight with its Finished, the server's Finished, post-handshake messages to either side, and protected application records with their bytes changed, over AES-128-GCM with client authentication, ChaCha20-Poly1305, AES-256-CBC-SHA384 MAC then encrypt with client authentication, and AES-128-CBC-SHA encrypt then MAC: 300,000 inputs, no panic, no changed flight or record accepted. A HelloRequest added during the handshake, or a renegotiating ClientHello after the Finished, is passed over or answered with a warning, as RFC 5246 says, and changes no transcript. The slowest input took 37.2 ms at a load of 30; replayed alone it takes 0.20 to 0.23 ms.
- Lucky Thirteen (`tests/cbc_timing.rs`, ignored by default, pinned to one core at a load of about 30 on 16 threads): opening 320-byte MAC-then-encrypt records, 516 classes (every padding length from 0 to 255 with a right MAC and with a wrong one, four wrong padding bytes, and 32 classes one block longer as the control), interleaved in a shuffled order for 400 rounds. Welch's t, with the difference of the means:

  | MAC | Mean open | Padding 0 against 255 | Padding 0 to 127 against 128 to 255 | Right MAC against wrong | Largest \|t\| of a class against all | Control, one block longer |
  |---|---|---|---|---|---|---|
  | HMAC-SHA1 | 94.8 us | 0.33 (+355 ± 1,082 ns) | -0.77 (-52 ± 67 ns) | -0.57 (-38 ± 66 ns) | 1.91 | 5.0 (+693 ± 140 ns) |
  | HMAC-SHA256 | 118.4 us | -1.22 (-1,654 ± 1,351 ns) | 1.28 (+107 ± 83 ns) | 0.62 (+52 ± 83 ns) | 2.99 | 3.3 (+565 ± 171 ns) |
  | HMAC-SHA384 | 139.0 us | 0.48 (+415 ± 856 ns) | 0.23 (+12 ± 53 ns) | -1.26 (-67 ± 53 ns) | 2.91 | 5.9 (+647 ± 109 ns) |

  The pooled comparisons resolve about 60 to 80 ns, under the one compression a naive check spends per 64 bytes of padding (Lucky Thirteen's signal), and the control's 0.6 us shows at |t| of 3.3 to 5.9; no comparison of padding or MAC goes past |t| = 1.3, and no single class past 3, under the 4.5 at which dudect calls a leak and the spread 516 classes of one distribution give. Two earlier runs, of 300 and 400 rounds, agreed.
- Constant time: `scripts/ct-scans/tls-cbc.scan` roots the MAC-then-encrypt check: 0 findings on riscv64 and x86_64; a version that returns early on a padding length too long gets three, one per hash.
- Residue (outside the repository, it needs `unsafe`): after a TLS 1.2 handshake, 3,000 bytes and a reply, an export, and dropping both connections and configurations, no copy of the X25519 scalars, the pre-master secret, the master secret, the key block, either side's MAC key, encryption key, or ChaCha20-Poly1305 IV, the HMAC midstates of the pre-master secret, the master secret, and both MAC keys, or any secret draw of either side's generator, is left on the dead stack or in freed heap, under AES-256-GCM, ChaCha20-Poly1305, AES-256-CBC-SHA384 and AES-128-CBC-SHA256 MAC then encrypt, and AES-128-CBC-SHA encrypt then MAC; a copy the control makes of the master secret is found (stack 2, heap 4). Before the CBC MAC ran under a stack wipe, the SHA-384 suite left three copies of a MAC key's outer midstate on the stack: SHA-512's compression in `oxi-ssl-hash` does not wipe its frame, and `Hmac` wraps it, where the CBC check calls the hash directly.

### Part 2

- Mutation (`p2_mut.py` outside the repository, part 1's method): 56 mutants of part 2's checks, in the TLS 1.2 client's and server's resumption and key exchanges, the pre-master secrets, the CCM records, tickets and the session cache, the configuration, the ClientHello, and the new messages. The first run's unit suite killed 40; two mutants did not compile and were written again; 14 survived, each a check no test reached, most of them hidden behind another check (a client that keeps no session without the extended master secret behind a server that issues none, a ticket's kind behind its tag, a client's own expiry behind the server's). The tests added for them killed all 16 in the second run, so every mutant falls to the unit suite, with no oracle needed. Two of those tests make flights no server here sends, a session ID issued without the extended master secret and a ticket renewed on resumption, with the server's Finished computed again from the key log.
- Cost: the PSK-identity cost test (`tls13-oracle.md`) counts the long identities' work instead of timing it: at most 8 tickets tried and no more bytes opened than the ClientHello holds. Every cost test times in rounds of 15 interleaved runs until the machine is quiet, up to eight, against the same bound of ten (`tls13-oracle.md`, part 3). The TLS 1.2 ClientHello with 30,000 suites stays under its bound of ten because `Tls12CipherSuite::from_code` is a match: a walk of the 51-suite table made it about 20 times a normal one.
- Fuzzing (the resealing fuzzer extended again, outside the repository): six recorded sessions, ECDHE-ECDSA-AES128-GCM-SHA256 with client authentication and tickets, AES128-SHA (RSA key exchange) with client authentication and session IDs, AES256-CCM8 (RSA) with client authentication, PSK-AES128-CCM, ECDHE-PSK-AES256-CBC-SHA384, and RSA-PSK-CHACHA20-POLY1305, so the ClientKeyExchange comes in each of its five forms (ECDHE, RSA, PSK, ECDHE_PSK, RSA_PSK); nine classes: the ClientHello, the server's first flight, the client's flight with its Finished, the server's NewSessionTicket or Finished, post-handshake messages, protected records, a resuming ClientHello, the server's resumed ServerHello or Finished, and a NewSessionTicket in the middle of a handshake, each changed at the byte and message level, cut into records at random, and sealed again under the keys the receiver expects. 300,000 inputs: no panic, no changed flight or record accepted. The first run counted 67 accepted inputs, all the harness's own mistakes: a HelloRequest added beside a NewSessionTicket or a resumed ServerHello, which a client passes over and leaves out of the transcript (RFC 5246 §7.4.1.1), and a NewSessionTicket added to the end of the server's first flight, which the client reads after sending its own Finished, where one belongs, and which the server's Finished then refuses. Once the harness compared transcripts and finished each handshake, it counted none. The slowest input took 21.7 ms at a load of about 25, a post-handshake message after a whole RSA_PSK handshake; replayed alone it takes 2.1 to 5.4 ms.
- RSA pre-master secrets (`tests/rsa_timing.rs`, ignored by default, pinned to one core at a load of about 25 on 16 threads): `decrypt_premaster` on RSA-2048 ciphertexts of ten classes, all as long as the modulus and below it: a well-formed pre-master secret, the same with an older version, messages of 47 and 49 bytes, a wrong first or second byte, no separator, seven bytes of padding, a random number, and the control, the well-formed one plus 64 SHA-256 compressions (about 20 us). Each round reads one of each in a shuffled order. Welch's t against the well-formed class, for the fastest 10%, 50%, and 90% of each class, as dudect crops:

  | Run, crop | Mean | Well-formed against the rejected pooled | Largest \|t\| of a rejected class | Control |
  |---|---|---|---|---|
  | 2, fastest 10% | 1.32 ms | -1.75 (-1,922 ± 1,101 ns) | 2.69 (wrong first byte, +4,273 ± 1,589 ns) | 11.9 (+19,067 ± 1,608 ns) |
  | 2, fastest 50% | 1.81 ms | -0.06 (-181 ± 2,851 ns) | 0.59 (wrong first byte) | 5.6 (+21,307 ± 3,812 ns) |
  | 2, fastest 90% | 2.02 ms | -0.01 (-17 ± 2,525 ns) | 0.34 (wrong first byte) | 6.9 (+23,265 ± 3,381 ns) |
  | 3, fastest 10% | 1.28 ms | 0.38 (+269 ± 705 ns) | 1.05 (older version, -978 ± 932 ns) | 13.8 (+12,975 ± 939 ns) |
  | 3, fastest 50% | 1.75 ms | 0.71 (+2,267 ± 3,213 ns) | 0.95 (older version) | 3.5 (+15,269 ± 4,313 ns) |
  | 3, fastest 90% | 2.06 ms | 0.18 (+666 ± 3,637 ns) | 2.51 (wrong second byte, -11,788 ± 4,705 ns) | 5.4 (+26,808 ± 4,953 ns) |

  Each run took 20,000 rounds. No rejected class reaches the 4.5 at which dudect calls a leak, the class with the largest |t| and its sign change from run to run (the wrong first byte, at +2.69 in run 2's fastest 10%, is -0.78 in run 3's), and the control shows at every crop; the fastest 10% resolves about 1 us, against the 20 us of the control. A first run of 20,000 rounds, by a 10% trimmed mean, agreed: pooled t = 0.79 (+1,681 ± 2,120 ns), largest |t| of a rejected class 1.49. Whatever the class, the server draws its 48 random bytes before decrypting, decrypts the whole block with implicit rejection, and chooses between the block's front and the random bytes with `subtle`'s selects, so the pre-master secret a bad ciphertext gets costs what a good one does. On the same core, `openssl speed -elapsed -seconds 3 rsa2048` decrypts in 0.57 ms (1,757 a second); oxi-ssl's fastest 10% take 1.28 to 1.32 ms, implicit rejection's key derivation included.
- Lucky Thirteen, rerun with AES-256-CBC and HMAC-SHA-256, the pairing RSA key exchange added (`AES256-SHA256`), 400 rounds: padding 0 against 255, t = -0.13 (-202 ± 1,562 ns); padding 0 to 127 against 128 to 255, t = -0.01 (-1 ± 101 ns); right MAC against wrong, t = -0.62 (-63 ± 101 ns); largest |t| of a class against all 2.58; the control, one block longer, t = 3.5 (+740 ± 210 ns). The three suites of part 1 ran again beside it: no comparison of padding or MAC past |t| = 1.2, no class past 2.8, and controls at 2.6 to 11.7. The PSK and RSA_PSK CBC suites use the same pairings.
- Constant time: `tls-key-schedule.scan` roots `Secret::next_stage`, `expand_secret`, `FinishedKey::verify_data`, `KeyShare::complete` and `respond_with` (both sides of a hybrid's shared secret), `TicketKey::generate`, and the two `write_body` that seal a session; `tls-ticket.scan` roots both `decode` with the ticket's body named; `tls-record.scan` roots `read_inner_plaintext`, `open_in_place`'s checks after the AEAD opens, as a seam of their own; `tls-tls12.scan` roots the TLS 1.2 PRF, now `oxi_ssl_hash::tls1_prf` behind one seam, with its secret named, `MasterSecret::key_block`, `select_premaster`, and `psk_premaster`. Every TLS scan reports 0 findings on riscv64 and x86_64. Each of the audit's eight TLS plants (T1, T2, T4 to T9), and ten more for what part 2 added, is caught on both targets:

  | Plant | A branch on | Caught in |
  |---|---|---|
  | T1 | the shared secret entering HKDF-Extract | `next_stage` |
  | T2 | a secret just expanded | `expand_secret` |
  | T9 | a Finished value | `verify_data` |
  | T4 | the decrypted record's first byte | `read_inner_plaintext` |
  | T5, P6 | a TLS 1.3 or TLS 1.2 ticket's opened body | each `decode` |
  | T6, P5 | the PSK or master secret written into a ticket | each `write_body` |
  | T7, T7b | a hybrid's shared secret, client and server side | `complete`, `respond_with` |
  | T8 | a new ticket key | `TicketKey::generate` |
  | P1 | the secret entering the TLS 1.2 PRF | `prf` |
  | P2 | the master secret entering the key block | `key_block` |
  | P3, P3b, P3c | the decrypted block, the random bytes, the decrypted length | `select_premaster` |
  | P4, P4b | the PSK and the other secret | `psk_premaster` |

- Residue (outside the repository, it needs `unsafe`): after a TLS 1.2 handshake (and, for resumption, a second one that resumes), 3,000 bytes and a reply, an export, and dropping both connections, both configurations with the server's session cache, PSKs, and ticket key, and the client's session store, no copy of the RSA pre-master secret, the PSK, the PSK pre-master secret, the ECDHE shared secret, the master secret (which a cache entry and a ticket's plaintext hold), the key block, the ticket key, the HMAC midstates of the pre-master secrets, the master secret, and the MAC keys, or any secret draw of either side's generator is left on the dead stack or in freed heap, under AES128-GCM-SHA256 and AES256-SHA with RSA key exchange, PSK-AES128-CCM8, ECDHE-PSK-CHACHA20-POLY1305, RSA-PSK-AES256-CBC-SHA384, resumption by ticket under ECDHE-ECDSA-AES256-GCM-SHA384, and by session ID under AES128-SHA256; the control's copy of the master secret is found (stack 2, heap 4).

## Throughput

Single core, 16 KiB records, best of five (`tests/cbc_timing.rs`, `tls12_record_throughput`), at a load of about 30 on 16 threads, beside `openssl speed -elapsed -seconds 1 -bytes 16384` on the same core:

| Suite | Seal | Open | OpenSSL 4.1.1 |
|---|---|---|---|
| ECDHE-RSA-AES128-GCM-SHA256 | 83 MB/s | 82 MB/s | AES-128-GCM 2,741 MB/s |
| ECDHE-RSA-AES256-GCM-SHA384 | 49 MB/s | 67 MB/s | AES-256-GCM 2,046 MB/s |
| ECDHE-RSA-CHACHA20-POLY1305 | 273 MB/s | 282 MB/s | ChaCha20-Poly1305 2,048 MB/s |
| ECDHE-RSA-AES128-SHA | 23 MB/s | 55 MB/s | AES-128-CBC 958 MB/s, HMAC-SHA1 1,194 MB/s |
| ECDHE-RSA-AES128-SHA, encrypt then MAC | 24 MB/s | 65 MB/s | |
| ECDHE-RSA-AES128-SHA256 | 22 MB/s | 55 MB/s | HMAC-SHA256 692 MB/s |
| ECDHE-RSA-AES256-SHA384 | 19 MB/s | 39 MB/s | AES-256-CBC 793 MB/s, HMAC-SHA384 369 MB/s |
| AES128-CCM (part 2) | 23 MB/s | 22 MB/s | AES-128-CCM 1,283 MB/s (`-aead -evp aes-128-ccm`) |
| AES256-CCM (part 2) | 15 MB/s | 15 MB/s | AES-256-CCM 1,014 MB/s |
| AES128-CCM8 (part 2) | 20 MB/s | 22 MB/s | |

The CCM rows come from part 2's run, at a load of about 23; the same run measured AES128-GCM at 87 and 84 MB/s. CCM runs AES twice per block, once for the CBC-MAC and once for CTR, and the CBC-MAC is serial, so it is slower than GCM here as in OpenSSL.

The gaps to OpenSSL are in the primitives: AES runs bitsliced in constant time without AES-NI, which needs `unsafe` and so is never used here. CBC encryption is serial, one block per pass of the bitsliced cipher instead of four, so sealing a CBC record is slower than opening one. Opening a MAC-then-encrypt record pays the constant-time check, 256 hash finalizations whatever the record's length (94 to 140 us at 320 bytes, a third of a 16 KiB record's open).
