# The fourth leftovers bundle as 4.1.1 runs it

Black-box behavior of `openssl` 4.1.1, found by running the binary, behind the fourth leftovers bundle: `enc`'s provider options (roadmap row 23), property queries in every command, CMS content under ARIA in CFB, OFB, CTR and GCM mode (row 27), OCSP over HTTPS through a proxy (row 16), and the bytes after a DER request, response or signature. `oxi-ssl` follows 4.1.1 (ADR 0005); 3.5.10 agrees wherever it was run, and where it does not, this says so.

## `enc`'s provider options

`enc` takes `-provider-path`, `-provider`, `-provparam` and `-propquery` as the other commands do (`leftovers-b.md`), and fetches three things under them:

- The cipher, once the line is read: under `-provider base` alone, or a query the default provider does not match, every name is `enc: Unknown option or cipher: NAME` with the usage hint, exit 1, AEAD and XTS names included, which otherwise have messages of their own.
- The `-md` digest, when one is named: `Unknown option or message digest: NAME`, even with no cipher. Without `-md`, base64 alone (`-a`, `base64`) fetches nothing and works.
- `-list` and `-ciphers`, where they stand on the line: `Supported ciphers:` and an empty row, `\n`, after the options that leave nothing to fetch; the whole list before them.

Without the default provider, which a `-provider` given keeps from loading even when it fails to load, there is no generator: `-rand FILE` fails at the first file, open or not, with `Can't load FILE into RNG`, and `-writerand` writes no file and says `Cannot write random bytes:`, exit 1, even after `-help`. A `-propquery` does not touch the generator.

## Property queries

Both oracles read `-propquery`, and the `properties` parameter of `kdf` and `mac`, by property(7)'s grammar, alike in `dgst`, `enc`, `ciphers`, `genpkey`, `genrsa`, `ecparam`, `mac` and `kdf` (163 forms in `dgst`, 19 in each of the others, all alike in both oracles):

- A clause is `name`, `name=value`, `name!=value`, `?clause` (a preference, which cannot fail) or `-name` (dropped, which cannot fail). White space is allowed around names, operators and values. A bare name means `name=yes`.
- Names are identifiers of letters, digits and `_` that start with a letter, joined by dots, and are matched in any case.
- A value is a quoted string, `'…'` or `"…"`, kept as written; an unquoted string, which starts with a letter and runs to white space or a comma, lowercased; nothing at all before a comma or the end, the empty string; or a number: decimal, octal after `0`, hex after `0x` (not `0X`), `-` and decimal digits, within 2^63 − 1 in size.
- A query that does not parse is no query: the fetch goes on as if none were given. That covers an unterminated quote, bytes after a value (`'default'x`, `1default`, `08`), an empty clause (`a,,b`, a trailing comma), a bad name (`_a`, `a..b`, `1=2`), `==`, `! =`, a prefix doubled or mixed (`??x`, `?-x`, `-x=1`), a number out of range, and a name in two clauses, in any case (`fips=yes,FIPS=no`).
- The default provider has one property, `provider`, the string `default`. Any other name it lacks reads as the string `no`, so `fips=no` and `foo=no` hold and `fips!=no` fails. A test of a number against a name it lacks fails, `=` and `!=` alike, so `fips=1` and `fips!=1` both fail, while `provider!=1` holds.
- So `provider='default'`, `"default"` and `DEFAULT` hold; `'DEFAULT'`, `''` and `""` fail.

## CMS content under ARIA's other modes

`cms -encrypt` takes ARIA in CFB (128-bit segments), OFB, CTR and GCM mode at 128, 192 and 256 bits, under RFC 5794's identifiers (1.2.410.200046.1.1.3 to .5, .8 to .10 and .13 to .15 for CFB, OFB and CTR; .34 to .36 for GCM). CFB, OFB and CTR are stream modes, with no padding, the IV a 16-byte OCTET STRING as for CBC, in EnvelopedData. GCM goes in AuthEnvelopedData with RFC 5084's GCMParameters, a 12-byte nonce and the ICV length 16, and a 16-byte tag: the same form as AES-GCM, not a bare nonce, as an earlier note said. `smime -encrypt` takes the three stream modes and refuses GCM with `Error creating PKCS#7 structure`, exit 3; `smime -decrypt` refuses AuthEnvelopedData with `Error decrypting PKCS#7 structure`, exit 4, whatever the key. CFB1, CFB8 and CCM are refused.

To a password recipient the oracle wraps the content key under the content cipher, and under a stream mode writes a recipient it cannot unwrap itself (`Error decrypting CMS using password`, unwrap failure). `oxi-ssl` refuses to write one (`cms-encrypt-aria-cfb-pwri`, deliberate) and reads one as an unwrap failure, as the oracle does; `-kekcipher aria-128-cbc`, which 3.5.10 lacks, gives a recipient both read.

## OCSP through a proxy

An `https` responder behind a proxy (`-proxy`, else `https_proxy`, else `HTTPS_PROXY`, unless `-no_proxy` or `no_proxy` names the host exactly) is reached through a tunnel, alike in both oracles:

- The request is `CONNECT HOST:PORT HTTP/1.0`, `Proxy-Connection: Keep-Alive` and a blank line, an IPv6 host in brackets, with no `Proxy-Authorization`, even when the proxy's URL holds user information. Inside the tunnel the TLS handshake names the host as without a proxy, and the request line names the path alone.
- The status line is the first line of 13 bytes or more, its line end included (`HTTP/1.x NNN` and a `\n`); shorter lines before it are skipped, `ab\r\nHTTP/1.0 403 Forbidden` refusing as `reason=403 Forbidden`. It is checked as `s_client -proxy` checks it (`net/proxy.rs`): one that is not `HTTP/1.x 2xx` is `ocsp: HTTP CONNECT failed, ` and `non-HTTP response`, `bad HTTP version V` or `reason=STATUS`, a line the stream ends without a line end included. Header lines follow, LF or CRLF, up to a blank one or the end of the stream, which the handshake then finds. `s_client -proxy` reads its proxy's answer by the same rule, measured since against both oracles (`cli-s-client-server.md`).
- A proxy that sends no status line, nothing at all or only short lines (`garbage\r\n\r\n`), is `ocsp: HTTP CONNECT timed out` at `-timeout`, whether it keeps the connection open or closes it, and without `-timeout` the oracles wait for ever. `oxi-ssl` says it as soon as the stream ends.
- A status line or headers that do not end fail at `-timeout` with `Error querying OCSP responder` alone. A flood of header lines, sent at once, gives lines that depend on the flood's size and how its bytes arrive: `HTTP CONNECT timed out`, `The server does not support (a suitable version of) TLS`, or the plain error, each at `-timeout`; `oxi-ssl` stops reading at 100 KiB, as `s_client -proxy` does, and says `Error querying OCSP responder` at once.
- `-timeout` bounds connecting to the proxy and the tunnel's answer, and then, from when the tunnel opens, the handshake and the exchange in it: a proxy that opens the tunnel after 1.8 seconds and then passes nothing on fails a `-timeout 2` client after 3.8 seconds.
- A proxy that sends its answer a byte at a time makes both oracles time out, 4.1.1 past its deadline, presumably as each piece they read is a line shorter than 13 bytes; `oxi-ssl` reads the answer whole, however it arrives. The rule above holds for an answer sent in one piece.
- Headers still coming at `-timeout` fail with `Error querying OCSP responder` alone, at the deadline, with no fresh `-timeout` for a handshake.

Every line above, and the `CONNECT` requests, are compared in `cli_ocsp.rs` (`https_through_a_proxy_matches_the_oracles`, `a_tunnel_and_what_runs_in_it_each_get_the_timeout`) against a proxy and a TLS responder the test runs on loopback.

## Bytes after a DER object

- `ocsp -reqin` and `-respin` read one element and leave what follows it unread: a request or response followed by other bytes, a second copy, or a NUL prints, verifies and is written by `-reqout` and `-respout` as the element alone. No signature covers the bytes after it, so taking them changes no verdict.
- `dgst -verify` and `-prverify` read a `-signature` file no further than the key's longest signature: the modulus's length for RSA, 64 and 114 bytes for Ed25519 and Ed448, the parameter set's length for ML-DSA and SLH-DSA, and for ECDSA the longest DER ECDSA-Sig-Value, 72, 104 and 139 bytes on P-256, P-384 and P-521 (a P-256 signature of 72 bytes with a byte after it verifies). The bytes read are the bytes verified, so nothing verifies that the oracle refuses.
- An ECDSA signature must be exactly one DER SEQUENCE of two non-negative INTEGERs: anything else, a shorter signature with a byte after it among them, is `Error verifying data` on stderr, exit 1; values out of range (zero, the order, past it) in a well-formed one are `Verification failure`.
