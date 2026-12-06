# `s_client` and `s_server` as the oracles run them

Black-box behavior of `openssl s_client` and `openssl s_server` 4.1.1 that openssl-s_client(1), openssl-s_server(1) and openssl-verification-options(1) do not spell out, found by running the binaries with `OPENSSL_CONF=/dev/null` and `LC_ALL=C`, and where oxi-ssl differs. No OpenSSL source was read. `oxi-ssl` follows 4.1.1 (ADR 0005); 3.5.10 must agree on exit codes and key logs, and its other output is reported. The certificates are the fixtures of `scripts/tls-fixtures.sh` (`vectors/oracle/4.1.1/tls/`).

Both commands are thin layers over the TLS library's sans-I/O `Connection` (ADR 0009) on `std::net`: `verification.rs` holds the validation options and trust store `verify` shares, and `net/` the socket and stdin events, the TLS options, the certificate check, the key log, and the names they print.

## Tests

- `crates/oxi-ssl-conformance/tests/cli_s_client_server.rs` runs each case three times per oracle: the oracle on both sides as the reference, then oxi-ssl as the client, then oxi-ssl as the server. The side oxi-ssl plays must give the oracle's exit code, the same stderr (the oracle's error-stack lines dropped) and stdout, and the two sides' `-keylogfile`s must hold the same lines, or, where the reference's two logs differ too, the same labels on each side. Every place oxi-ssl differs is in its `DIFFERENCES` with the rule below. The `Ciphersuite:` lines are compared apart from the rest of stderr, so a case that pins no suite can differ in that line alone.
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
| `-servername ''` | `Unable to set TLS servername extension.` | none |
| trust store | `Error setting default locations for trusted certificates` | exit 1, no line |
| `-keylogfile` | `Error writing keylog file F` | `Using default temp DH parameters` first (not with `-brief` or `-quiet`), then the same |

`-cipher` reads openssl-ciphers(1) strings: names, `DEFAULT`, `ALL`, `HIGH`, `PSK`, `@SECLEVEL=N`, and `!`, `-`, `+`; a word naming nothing is passed over, and a string that leaves no suite fails. `-ciphersuites ''` leaves TLS 1.3 without suites and is taken; an unknown name fails. `-groups` takes `:` and `/`, `?` (pass over an unknown name) and `*` (key share; with none, the first group gets one); the FFDHE names set the groups of TLS 1.2's DHE suites. `-sigalgs` takes IANA names and `RSA+SHA256` pairs. `-psk` must be hex digits; an odd count or none gives no line and exit 1 (oxi-ssl) where the oracle fails the handshake later.

A failed connect prints `connect:errno=N` after the error stack and exits 1; a name that does not resolve prints `connect:errno=22`. `s_server` that cannot bind prints its counters and exits 0.

## Output

`s_client -brief` prints on stderr: `Can't use SSL_get_servername` when it sent no name and the server answered; the verify lines; `CONNECTION ESTABLISHED`, `Protocol version`, `Ciphersuite`, `Own signature type` (a client certificate signed), then `Peer certificate`, `Hash used` and `Signature type` (not on a resumption), `Verification: OK` or `Verification error: TEXT`, `Verified peername` with `-verify_hostname`, or `No peer certificate or raw public key`; `Supported Elliptic Curve Point Formats: uncompressed` in a full TLS 1.2 ECDHE or ECDSA handshake (not ECDHE_PSK); `Negotiated TLS1.3 group: NAME` for ML-KEM and hybrids, `Peer Temp Key: X25519, 253 bits` or `ECDH, prime256v1, 256 bits` for ECDHE, `Peer Temp Key: DH, 2048 bits` for DHE and DHE_PSK; then `DONE` when stdin ends. `Hash used` is `UNDEF` for ML-DSA, SLH-DSA and EdDSA.

The verify lines are the callback's: `depth=D NAME`, `verify error:num=N:TEXT`, `verify return:1` (full output only, not under `-verify_return_error`), and, while the check's error is 9 or 10, `notBefore=DATE` or `notAfter=DATE` for the failure and again for each later step, as the error stays the check's; `-brief`, `-quiet` and `-verify_quiet` print the failures and those date lines only. Without `-verify_return_error` the chain never stops the handshake (`Continuation::Always`); with it, the first failure sends the alert `PathVerifier` sends.

`s_server -brief` prints on stderr per connection: `Protocol version`, `Client cipher list`, `Ciphersuite`, `Signature Algorithms` (not on a resumption), `Own signature type` (in TLS 1.2 RSA key exchange too, the first client scheme the key fits), the peer certificate lines and the check's verdict, the client's point formats (full TLS 1.2), `Supported groups` (not on a TLS 1.2 resumption), and in TLS 1.3 `Peer Temp Key` (`ML-KEM-768` for a pure ML-KEM group). The client lists come from its ClientHello, read by `net/hello.rs`; the `tls-server` fuzz target feeds it the ClientHellos it fuzzes. With `-rev` or `-www`, `CONNECTION ESTABLISHED` comes first and `CONNECTION CLOSED` last. `-brief` and `-quiet` print no `ACCEPT`; otherwise `ACCEPT` alone, or `ACCEPT HOST:PORT` for port 0. A handshake that fails prints `ERROR` on stderr and, in full output, `shutting down SSL` and `CONNECTION CLOSED`.

`-reconnect` makes five more connections; in TLS 1.3 none resumes, as the oracle reconnects before its tickets arrive, and in TLS 1.2 each resumes. The full output prints `drop connection and then reconnect` and a short summary for each.

## Differences

| Where | Rule |
|---|---|
| full output: `Session-ID`, `Resumption PSK`, `Master-Key`, the ticket dump, `Start Time`, `Post-Handshake New Session Ticket arrived`, `read R BLOCK`, `-----BEGIN SSL SESSION PARAMETERS-----` | random, or kept inside the library; the deterministic fields print |
| full output: `SSL handshake has read N bytes and written M bytes` | counted record by record as the oracle counts, but the ClientHello and server flight differ |
| `Requested Signature Algorithms:` (client, when the server asks for a certificate) and `Acceptable client certificate CA names` | the library does not hand out the CertificateRequest |
| `-www` page | carries the fields the library has; ciphers in the binary, the session ID and secrets are left out |
| full `s_server` output: `Shared Signature Algorithms`, `Shared groups` | the client's offer against what the library signs with and takes, which leaves out the SHA-224, DSA, Brainpool and SM2 schemes and groups OpenSSL keeps |
| client against a TLS 1.3 server that requires a certificate | the server's alert comes after the client's handshake; the oracle's client reads it before stdin's end (exit 1), oxi-ssl's reads stdin's end first (exit 0, `DONE`) |
| `Ciphersuite:` where no `-cipher` or `-ciphersuites` pins the suite | the TLS library prefers ChaCha20-Poly1305 by default (AES-GCM without AES-NI is 36 to 49 times slower than OpenSSL's): its client offers it first, and its TLS 1.2 server picks from its own order, ChaCha20 first, OpenSSL's relative order otherwise |
| DHE_PSK with CCM8 at `@SECLEVEL=0`, oxi-ssl's client against 3.5.10 | 3.5.10's server sends 1024-bit DH parameters there; the library takes FFDHE and MODP groups of 2048 bits or more only (RFC 7919 §3); 4.1.1 sends 2048 bits |
| key log of a chain refused under `-verify_return_error` | the library logs CLIENT_HANDSHAKE_TRAFFIC_SECRET at the ServerHello, OpenSSL's client after the server's Finished |
| stdin commands | `Q`, `k`, `K` (client); `q`, `Q`, `k`, `K`, `c`, `P` (server). Renegotiation (`R`, `r`) and the client's `C` are pending |

## Pending, with reasons

- `-sess_out`, `-sess_in`, and so the client's `-early_data`: the TLS library has no way to save or load a `Ticket` or `Tls12Session`. `openssl s_client -sess_out/-sess_in/-early_data` against oxi-ssl's `s_server` is in the matrix.
- `-nocert`: the library's server needs a certificate.
- TLS 1.3 external PSKs and the AES-CCM TLS 1.3 suites; SRP; TLS 1.1 and older (`-tls1`, `-tls1_1` are taken and fail after connecting, as the oracle's do, with no readable line).
- `-msg`, `-trace`, `-debug`, `-state`, `-keymatexport`: the library exposes no messages. `-no_ticket` on a server, `-servername_fatal`, `-status`, `-starttls`, `-proxy`, `-unix`, ECH, DANE, raw public keys, `-help` (the tables list only what oxi-ssl takes).
