# `s_client`, `s_server` and `sess_id` as the oracles run them

Black-box behavior of `openssl s_client`, `openssl s_server` and `openssl sess_id` 4.1.1 that openssl-s_client(1), openssl-s_server(1), openssl-sess_id(1) and openssl-verification-options(1) do not spell out, found by running the binaries with `OPENSSL_CONF=/dev/null` and `LC_ALL=C`, and where oxi-ssl differs. No OpenSSL source was read. `oxi-ssl` follows 4.1.1 (ADR 0005); 3.5.10 must agree on exit codes and key logs, and its other output is reported. The certificates are the fixtures of `scripts/tls-fixtures.sh` (`vectors/oracle/4.1.1/tls/`).

Both commands are thin layers over the TLS library's sans-I/O `Connection` (ADR 0009) on `std::net`: `verification.rs` holds the validation options and trust store `verify` shares, and `net/` the socket and stdin events, the TLS options, the certificate check, the key log, the session files, and the names they print.

## Tests

- `crates/oxi-ssl-conformance/tests/cli_s_client_server.rs` runs each case three times per oracle: the oracle on both sides as the reference, then oxi-ssl as the client, then oxi-ssl as the server. The side oxi-ssl plays must give the oracle's exit code, the same stderr (the oracle's error-stack lines dropped) and stdout, and the two sides' `-keylogfile`s must hold the same lines, or, where the reference's two logs differ too, the same labels on each side. Every place oxi-ssl differs is in its `DIFFERENCES` with the rule below. The `Ciphersuite:` lines are compared apart from the rest of stderr, so a case that pins no suite can differ in that line alone.
- Stdout is compared with its random values masked: session IDs, master secrets and resumption PSKs, start times, ticket dumps, and ports. The client's stdout is split four ways, each compared alone: the `SSL handshake has read` line, the `-www` page it received, the ticket blocks (sorted, fields only), and the rest. The oracle's client prints a ticket when it reads one, before or after the page, and as its two writes go out apart, a ticket and the page can break each other's lines; so the TLS 1.3 page cases run with `-num_tickets 0`, and the tickets are compared in the `early/` cases, which have no page.
- A case's client can be the oracle's in every run, so that a session file one binary writes is resumed by the other. Every session file any client writes is read with both binaries' `sess_id -text -noout` and `-outform DER`, which must agree byte for byte.
- `rust/app-cases/` records every option error and start-up refusal that ends before a socket opens (the `s_client-*` and `s_server-*` cases), and `pending.jsonl` lists what oxi-ssl leaves out.
- `crates/oxi-ssl-cli/src/commands/s_server.rs` runs both commands against each other in process, one test per group of options, so each option the TLS configuration takes is tied to a line it changes; those tests need no oracle.

## Start-up

Each command reads its options in order; options acting where they stand (`-purpose`, `-policy`, `-verify_name`, `-nameopt`, `-CApath`, the numbers) fail as in `verify`, with the command's name (`s_client: Invalid purpose bogus`). Then, in this order, the first failure ends the command with exit 1:

| Step | `s_client` | `s_server` |
|---|---|---|
| protocol flags | `Cannot supply multiple protocol flags`; `Cannot supply both a protocol flag and '-no_<prot>'` | the same |
| names | `s_client: Can't use -servername and -noservername together` and the usage hint | none |
| `-psk` | `Not a hex number 'KEY'` | the same |
| `-early_data` with `-rev` | none | `Can't use -early_data in combination with -rev` |
| `-pass` | the source's line, then `Error getting private key password` | the source's line, then `Error getting password` |
| key | `-key`, else `-cert`: `... loading client certificate private key from F` | `-key`, else `-cert`, else `server.pem`, unless `-nocert`: `... server certificate private key ...` |
| certificate, chain | `client certificate`, `certificates of client certificate chain` | `server certificate`, `certificates of server certificate chain`; with `-servername`, `-key2`/`-cert2` (default `server2.pem`) as `second server certificate` |
| `-CRL` | `... loading CRL from F` | the same |
| `SSL_CONF` lists, in command-line order | `Call to SSL_CONF_cmd(-cipher, VALUE) failed` | the same |
| `-alpn` | `Error parsing -alpn argument` | exit 1, no line |
| trust store | `Error setting default locations for trusted certificates` | exit 1, no line |
| `-keylogfile` | `Error writing keylog file F` | `Using default temp DH parameters` first (not with `-brief` or `-quiet`), then the same |
| `-sess_in` | `Can't open session file F`, for a file that does not open or holds no session `sess_id` would read | none |
| `-servername ''` | `Unable to set TLS servername extension.` | none |

`-cipher` reads openssl-ciphers(1) strings: names, `DEFAULT`, `ALL`, `HIGH`, `PSK`, `@SECLEVEL=N`, and `!`, `-`, `+`; a word naming nothing is passed over, and a string that leaves no suite fails. `-ciphersuites ''` leaves TLS 1.3 without suites and is taken; an unknown name fails. `-groups` takes `:` and `/`, `?` (pass over an unknown name) and `*` (key share; with none, the first group gets one); the FFDHE names set the groups of TLS 1.2's DHE suites. `-sigalgs` takes IANA names and `RSA+SHA256` pairs. `-psk` must be hex digits; an odd count or none gives no line and exit 1 (oxi-ssl) where the oracle fails the handshake later.

`-psk` serves TLS 1.3 too, as an external PSK under the SHA-256 suites, beside TLS 1.2's PSK suites; a resumption by it prints `Reused`. `-allow_no_dhe_kex` on both sides lets TLS 1.3 key exchange go by the key alone (`psk_ke`), which the server picks only with `-prefer_no_dhe_kex` too; `-prefer_no_dhe_kex` alone changes nothing, and on a client nothing at all. Such a handshake has no group: both commands print `Negotiated TLS1.3 group NID: 0` where the group's line goes. `-ciphersuites` takes `TLS_AES_128_CCM_SHA256` and `TLS_AES_128_CCM_8_SHA256`, which neither side offers by default; OpenSSL takes CCM_8 at security level 0 alone (`-cipher DEFAULT:@SECLEVEL=0`), and the library whenever it is listed, as it has no security levels.

`s_server` says `verify depth is N` for `-verify N` and `verify depth is N, must return a certificate` for `-Verify N` on stderr as it reads the option, unless `-brief` or `-quiet` came before it. With `-nocert`, the TLS library serves TLS 1.3's external PSK and the TLS 1.2 PSK, ECDHE_PSK and DHE_PSK suites under `-psk`; without a key it can serve nothing, and the server listens and fails each handshake, as the oracle's fails one with no suite it can use.

A failed connect prints `connect:errno=N` after the error stack and exits 1; a name that does not resolve prints `connect:errno=22`. `s_server` that cannot bind prints its counters and exits 0. After connecting, `s_client -early_data F` says `Cannot open early data file` and exits 1 when F does not open.

## Output

`s_client -brief` prints on stderr: `Can't use SSL_get_servername` when it sent no name and the server answered; the verify lines; `CONNECTION ESTABLISHED`, `Protocol version`, `Ciphersuite`, `Own signature type` (a client certificate signed), then `Peer certificate`, `Hash used` and `Signature type` (not on a resumption), `Verification: OK` or `Verification error: TEXT`, `Verified peername` with `-verify_hostname`, or `No peer certificate or raw public key`; `Supported Elliptic Curve Point Formats: uncompressed` in a full TLS 1.2 ECDHE or ECDSA handshake (not ECDHE_PSK); `Negotiated TLS1.3 group: NAME` for ML-KEM and hybrids, `Peer Temp Key: X25519, 253 bits` or `ECDH, prime256v1, 256 bits` for ECDHE, `Peer Temp Key: DH, 2048 bits` for DHE and DHE_PSK; then `DONE` when stdin ends. `Hash used` is `UNDEF` for ML-DSA, SLH-DSA and EdDSA.

The verify lines are the callback's: `depth=D NAME`, `verify error:num=N:TEXT`, `verify return:1` (full output only, not under `-verify_return_error`), and, while the check's error is 9 or 10, `notBefore=DATE` or `notAfter=DATE` for the failure and again for each later step, as the error stays the check's; `-brief`, `-quiet` and `-verify_quiet` print the failures and those date lines only. Without `-verify_return_error` the chain never stops the handshake (`Continuation::Always`); with it, the first failure sends the alert `PathVerifier` sends.

`s_server -brief` prints on stderr per connection: `Protocol version`, `Client cipher list`, `Ciphersuite`, `Signature Algorithms` (not on a resumption), `Own signature type` (in TLS 1.2 RSA key exchange too, the first client scheme the key fits), the peer certificate lines and the check's verdict, the client's point formats (full TLS 1.2), `Supported groups` (not on a TLS 1.2 resumption), and in TLS 1.3 `Peer Temp Key` (`ML-KEM-768` for a pure ML-KEM group). The client lists come from its ClientHello, read by `net/hello.rs`; the `tls-server` fuzz target feeds it the ClientHellos it fuzzes. With `-rev` or `-www`, `CONNECTION ESTABLISHED` comes first and `CONNECTION CLOSED` last. `-brief` and `-quiet` print no `ACCEPT`; otherwise `ACCEPT` alone, or `ACCEPT HOST:PORT` for port 0. A handshake that fails prints `ERROR` on stderr and, in full output, `shutting down SSL` and `CONNECTION CLOSED`.

`s_client -brief` prints `Requested Signature Algorithms: LIST` after `Ciphersuite` when the server asks for a certificate: the server's schemes in its order, by OpenSSL's names. The full output prints, after `No client certificate CA names sent`, `Client Certificate Types: RSA sign, DSA sign, ECDSA sign` (TLS 1.2 only), `Requested Signature Algorithms` and `Shared Requested Signature Algorithms`, the requested schemes the client signs with (`-sigalgs`, or every scheme it has).

`-reconnect` makes five more connections; in TLS 1.3 none resumes, as the oracle reconnects before its tickets arrive, and in TLS 1.2 each resumes. The full output prints `drop connection and then reconnect` and a short summary for each.

## Sessions

`s_client -sess_out F` writes each session the server gives as it arrives, a TLS 1.2 session when its handshake ends (after the verify lines, before the summary) and each TLS 1.3 ticket as the client reads it, overwriting F, readable by its owner alone; a write that fails says `Error writing session file F` each time and changes nothing else. `-sess_in F` reads F as PEM before connecting and offers the session to the server under the name the client sends. A resumption prints `Reused` where a full handshake prints `New`, and the full output then lists no `Certificate chain`, as none was sent, only the session's certificate. A session the TLS library will not resume (a failed verification, no extended master secret, a TLS 1.3 external PSK) makes a full handshake where the oracle resumes.

`-early_data F` reads F after connecting and sends it whole as 0-RTT data when the session allows it, and none otherwise. The full output says `Early data was accepted`, `Early data was rejected`, or `Early data was not sent`. Data the server refused is not sent again, by the oracle or by oxi-ssl, though the TLS library would allow it. OpenSSL's server takes a ticket once when 0-RTT is on, so a session file used twice is refused the second time; `s_server -www` answers a `GET` sent as 0-RTT data and prints no early data.

The full output prints the TLS 1.2 session in the summary as `sess_id -text` prints it, and each TLS 1.3 ticket after the summary as `---`, `Post-Handshake New Session Ticket arrived:`, the session, `---` and `read R BLOCK`. Its session ID is random: the oracle draws 32 bytes, the TLS library writes the SHA-256 of the ticket.

`sess_id` reads OpenSSL's session form (the TLS library's `session_file.rs` has the field table) from `-in` or stdin, PEM by default, and in this order: `-outform` is checked as it is read (`Bad format "V"; must be one of:  pem der nss` and the usage hint for a format other than those three); the input opens (`Can't open "F" for reading, REASON`) and holds a session (`unable to load SSL_SESSION`); `-context` sets the session ID context, of at most 32 bytes (`Context too long`); the output opens; then `-text` prints the `SSL-Session:` block, and, with `-cert`, the certificate's text or `No certificate present`; and unless `-noout`, the session (or with `-cert` the certificate, nothing when there is none) goes out as PEM, DER, or NSS's `RSA Session-ID:HEX Master-Key:HEX` line, which `-cert` refuses with `bad output format specified for outfile` and exit 1. It writes a session as 4.1.1 does: the start time, the timeout, the session ID context and the group always (an absent time is now, an absent timeout 3), the verify result, lifetime hint, flags, `ticket_age_add` and `max_early_data` only when they are not 0. The block prints `Resumption PSK` for TLS 1.3 and `Master-Key` otherwise, the lifetime hint when not 0, the ticket as a hex dump and an empty line, and `Max Early Data` for TLS 1.3. The corpus records it over files both oracles' `s_client -sess_out` wrote (`rust/app-cases/files/sessions/`).

## Differences

| Where | Rule |
|---|---|
| full output: `SSL handshake has read N bytes and written M bytes` | counted record by record as the oracle counts, but the library's ClientHello differs from OpenSSL's (its groups, key shares, schemes and suites) |
| full `s_client` output: `Acceptable client certificate CA names` and the names | the library hands out no CA names from the CertificateRequest, so the client prints `No client certificate CA names sent` |
| full `s_client` output: `Shared Requested Signature Algorithms` | the request against the schemes the library signs with, which leaves out the SHA-224, DSA, Brainpool and SM2 schemes OpenSSL keeps |
| the `-www` page the client receives | it describes the client's ClientHello: the suites, schemes and groups the library offers |
| full `s_server` output: the server's session block, and the `-www` page | the library keeps the server's session ID and master secret inside: the session ID prints empty and the master secret not at all; the page leaves out the ciphers in the binary |
| full `s_server` output: `Shared Signature Algorithms`, `Shared groups` | the client's offer against what the library signs with and takes, which leaves out the SHA-224, DSA, Brainpool and SM2 schemes and groups OpenSSL keeps |
| a TLS 1.3 session file used twice for 0-RTT (`early/replayed`) | OpenSSL's server takes a ticket once with 0-RTT on and makes a full handshake; the library's server resumes the ticket again and refuses only a replayed ClientHello, whose random its strike register keeps |
| `sess_id` on a session OpenSSL's clients never write | the reader takes the tags `s_client` writes (1 to 10, 13 to 16, 19); 4.1.1's also takes 11 (`Compression`), 12 (`SRP username`) and 17, prints an empty PSK identity or ticket and stops, and reads negative numbers; a suite the library has no name for is refused, as 4.1.1 refuses one it lacks |
| `sess_id -cert -text` with a certificate | refused with `sess_id: printing the certificate as text is not supported` and exit 1: the certificate's text form is the `x509` command's printer, not on this branch yet |
| client against a TLS 1.3 server that requires a certificate | the server's alert comes after the client's handshake; the oracle's client reads it before stdin's end (exit 1), oxi-ssl's reads stdin's end first (exit 0, `DONE`) |
| `Ciphersuite:` where no `-cipher` or `-ciphersuites` pins the suite | the TLS library prefers ChaCha20-Poly1305 by default (AES-GCM without AES-NI is 36 to 49 times slower than OpenSSL's): its client offers it first, and its TLS 1.2 server picks from its own order, ChaCha20 first, OpenSSL's relative order otherwise |
| DHE_PSK with CCM8 at `@SECLEVEL=0`, oxi-ssl's client against 3.5.10 | 3.5.10's server sends 1024-bit DH parameters there; the library takes FFDHE and MODP groups of 2048 bits or more only (RFC 7919 §3); 4.1.1 sends 2048 bits |
| stdin commands | `Q`, `k`, `K` (client); `q`, `Q`, `k`, `K`, `c`, `P` (server). Renegotiation (`R`, `r`) and the client's `C` are pending |

## Pending, with reasons

- SRP; TLS 1.1 and older (`-tls1`, `-tls1_1` are taken and fail after connecting, as the oracle's do, with no readable line).
- `-msg`, `-trace`, `-debug`, `-state`, `-keymatexport`: the library exposes no messages. `-no_ticket` on a server, `-servername_fatal`, `-status`, `-starttls`, `-proxy`, `-unix`, ECH, DANE, raw public keys, `-help` (the tables list only what oxi-ssl takes).
- `sess_id -cert -text`, until the `x509` command's certificate printer merges.
