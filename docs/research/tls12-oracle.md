# TLS 1.2 handshakes with OpenSSL 4.1.1 and 3.5.10

What `openssl s_server` and `openssl s_client` do in a TLS 1.2 handshake with ECDHE (tier 3, part 1), how `oxi-ssl-tls` interoperates with them in both roles, and where oxi-ssl differs and why. TLS 1.3 is in `tls13-oracle.md`; one `Connection` runs either.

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

## Suites

`openssl ciphers -v -tls1_2 DEFAULT` lists 57 TLS 1.2 suites on both oracles, in the same order. oxi-ssl implements the 14 ECDHE suites among them, in that order: ECDHE-ECDSA and ECDHE-RSA with AES-256-GCM, ChaCha20-Poly1305, AES-128-GCM, AES-256-CBC-SHA384, AES-128-CBC-SHA256, AES-256-CBC-SHA, and AES-128-CBC-SHA. The other 43 are pending, and a client never offers them nor a server picks them; a ServerHello that names one is refused as an unoffered suite.

| Pending | Suites in DEFAULT | Why not in this part |
|---|---|---|
| DHE-RSA | 6 (AES-GCM, ChaCha20-Poly1305, AES-CBC) | Finite-field Diffie-Hellman with server-chosen parameters (RFC 7919 groups or explicit primes) needs its own group code and parameter checks; ECDHE covers the same peers |
| RSA key exchange | 6 (AES256-GCM-SHA384 to AES128-SHA) | No forward secrecy, and RSA decryption of the pre-master secret needs the Bleichenbacher countermeasure (RFC 5246 §7.4.7.1), a constant-time PKCS #1 v1.5 decryption this part does not take on |
| PSK, DHE-PSK, ECDHE-PSK, RSA-PSK | 27 | External pre-shared keys are not configured anywhere yet, in TLS 1.3 either |
| SRP | 4 | No SRP verifier store; deprecated in OpenSSL 3.0 |
| CCM | 0 in DEFAULT | Not in DEFAULT; AES-CCM reached `oxi-ssl-symm` with the AES modes, after this part was built, so the CCM suites go with part 2 |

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
- Key log `[both]`: one line per connection, `CLIENT_RANDOM <client random> <master secret>`.

## How oxi-ssl runs TLS 1.2

- Versions: `ClientConfigBuilder::protocol_versions` and `ServerConfigBuilder::protocol_versions` (TLS 1.3 and 1.2 by default). A client of both sends the ClientHello the oracle does, the TLS 1.2 extensions included; one of TLS 1.2 alone sends no `supported_versions`, no key shares, an empty session id, only ECDHE groups, and only TLS 1.2 schemes. The server takes the highest version both allow from `supported_versions`, or TLS 1.2 from a `legacy_version` of 0x0303 or more without it; a server that also takes TLS 1.3 sets `DOWNGRD\x01`; a client that offered TLS 1.3 refuses either sentinel in a TLS 1.2 ServerHello (`Downgrade`, `illegal_parameter`); a client of TLS 1.2 alone does not check it.
- Key exchange: x25519, x448, P-256, P-384, P-521. The post-quantum groups are TLS 1.3 only: a server never picks one for TLS 1.2, and a client refuses one in a ServerKeyExchange.
- Authentication: ECDSA (any curve, as the scheme's digest says), Ed25519, Ed448, RSASSA-PSS, and `rsa_pkcs1_sha256/384/512` sign ServerKeyExchange and CertificateVerify; `rsa_pkcs1_sha1` and `ecdsa_sha1` are refused, as security level 2 refuses SHA-1 signatures (SSL_CTX_set_security_level(3)), and no configuration takes them. The same `PathVerifier` checks the chain and fails closed without a server name.
- Records: AES-GCM with the sequence number as the explicit nonce, ChaCha20-Poly1305, and AES-CBC with HMAC, MAC then encrypt or, when both offer it, encrypt then MAC. Each CBC record's IV is the sequence number encrypted under a random AES-128 key the sealer draws when it starts.
- No resumption (part 2): the client sends no `session_ticket` and an unknown or no session id, refuses a ServerHello that echoes its session id, and the server issues no session id and no ticket.
- Renegotiation: refused both ways with a warning `no_renegotiation`, as the oracles do; the connection goes on. Up to five TLS 1.2 warning alerts in a row are passed over (some servers send `unrecognized_name` as a warning); the sixth is `unexpected_message`.

## Interop

`crates/oxi-ssl-conformance/tests/tls12_handshake_oracle.rs` runs every case against both oracles in both roles on every run, and checks the suite, group, and scheme against the oracle's trace (`s_server -trace`) or its summary (`s_client -brief`), and the key logs line for line:

| Test | Handshakes per oracle | What it checks |
|---|---|---|
| `every_suite_with_each_certificate_both_roles` | 70 | the 14 suites, with ECDSA P-256, Ed25519, and Ed448 certificates for the ECDSA suites and RSA-2048 under rsaEncryption and under RSASSA-PSS for the RSA ones; EMS on, ETM on for CBC |
| `every_group_both_roles` | 10 | x25519, x448, P-256, P-384, P-521, as `-groups` names them |
| `extended_master_secret_and_encrypt_then_mac_on_and_off_both_roles` | 12 | EMS and ETM off on either side (`-no_ems`, `-no_etm`, or oxi-ssl's setting), under ECDHE-ECDSA-AES128-SHA256 |
| `client_authentication_both_roles` | 6 | P-384, Ed25519, and RSA client certificates both ways; a required certificate not sent is `handshake_failure` from oxi-ssl's server |
| `versions_and_downgrade_protection_both_roles` | 5 | each side of TLS 1.2 alone against one of both, the sentinel set and taken, TLS 1.3 when both offer it, and a ClientHello stripped of `supported_versions` refused by the side that offered TLS 1.3 |
| `a_mebibyte_each_way_both_roles` | 4 | 1 MiB each way and close_notify, under AES-256-CBC-SHA384 and ChaCha20-Poly1305 |
| `renegotiation_is_refused_with_no_renegotiation_both_roles` | 2 | `s_client`'s `R` and `s_server`'s `r` |

That is 109 handshakes per oracle, 218 in all, each with its key logs equal line for line.

## Where oxi-ssl differs

| Behavior | Oracles | oxi-ssl | Why |
|---|---|---|---|
| Suites | 57, DHE, RSA, PSK, SRP among them | the 14 ECDHE ones | the table above |
| `session_ticket` | sent and answered | neither | resumption is part 2 |
| A server without `renegotiation_info` | OpenSSL's client refuses it (SSL_CTX_set_options(3), `SSL_OP_LEGACY_SERVER_CONNECT` unset) | refused too, `handshake_failure` | RFC 5746 §4.1 leaves it to the client; the same choice |
| A legacy client without the extension or the signaling suite | served | served, without the extension | RFC 5746 §3.6 |
| Warning alerts | passed over | five in a row passed over, the sixth refused | a peer cannot keep a connection busy with them |
| CertificateRequest types | `rsa_sign`, `dss_sign`, `ecdsa_sign` | `rsa_sign`, `ecdsa_sign` | no DSA |
| AES-GCM records per key | not limited | 2^24.5, then `KeyExhausted` | the AE bound RFC 9846 §5.5 sets for the same AEAD; TLS 1.2 has no key update, so such a connection has to close |
| Exporter | `SSL_export_keying_material` with or without a context | always with the context, empty or not | the one `export_keying_material` call both versions share |

## Refusals

From `crates/oxi-ssl-tls/src/tests/tls12_refusals.rs` and `tls12.rs`; each was shown to fail without its check by the mutation run below.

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

The gaps to OpenSSL are in the primitives: AES runs bitsliced in constant time without AES-NI, which needs `unsafe` and so is never used here. CBC encryption is serial, one block per pass of the bitsliced cipher instead of four, so sealing a CBC record is slower than opening one. Opening a MAC-then-encrypt record pays the constant-time check, 256 hash finalizations whatever the record's length (94 to 140 us at 320 bytes, a third of a 16 KiB record's open).
