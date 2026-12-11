# `ocsp` as the oracles run it

Black-box behavior of `openssl ocsp` 4.1.1 and 3.5.10 that openssl-ocsp(1) does not spell out, found by running both binaries, and where oxi-ssl differs. `oxi-ssl` follows 4.1.1 (ADR 0005). The library behind the command, its verification order, its printing and its index responder, is `ocsp-oracle.md`'s; this note is about the command, its HTTP, its index file and its server. Commands ran with `OPENSSL_CONF=/dev/null`, `LC_ALL=C` and stdin from `/dev/null` in a copy of OCSP part 1's fixtures (`crates/oxi-ssl-conformance/vectors/oracle/4.1.1/ocsp/`), so `certs/ca.pem` and the like below are those files. No OpenSSL source was read.

Where it is checked:

- `rust/app-cases/`, the `ocsp-*` cases: every output that holds no time, recorded from 4.1.1, and `pending.jsonl`'s `ocsp-*` lines for what oxi-ssl leaves out.
- `crates/oxi-ssl-conformance/tests/cli_ocsp.rs`: every verdict of part 1's `verdicts.tsv` and 108 more command lines run by both binaries, the responder's dates masked but for revocation times; eight live scenarios in both pairings against each oracle; hostile clients against oxi-ssl's server.
- `crates/oxi-ssl-cli/src/commands/ocsp/tests.rs` and `src/http.rs`: the same rules in process, the server on a listener the test binds.
- The fuzz targets `ocsp-responder` (what the server reads from a client), `http-response` (what the client reads from a responder) and `ocsp-index` (the index file and each line's revocation field).

## The order of the steps

1. The option loop, in command-line order. These act where they stand, the first failure ending the command with exit 1:
   - `-issuer F` loads F's first certificate and makes it the issuer of the CertIDs after it (`Could not open file or uri for loading issuer certificate from F: REASON`, or `Could not find or decode issuer certificate from F`).
   - `-cert F` and `-serial N` add a CertID under the last `-issuer` (`No issuer certificate specified` without one) and the last digest option before them (SHA-1 by default). `-cert` loads F as `certificate`. `-serial` reads a decimal number, or hex after `0x`, either after `-`, of any length (`Error converting serial number N` otherwise, an empty one included). A digest with no CertID, such as SHAKE256, gives `Error Creating OCSP request`.
   - Any option the table does not list is tried as a digest name: `ocsp: Unknown option or message digest: X`, then the usage hint. A digest serves the `-cert` and `-serial` after it, so while one waits for them a second option the table does not list, digest or not, is `ocsp: Multiple digest or unknown options: -A and -B`, then the hint, each name as typed after a single `-` (`--SHA256` is `-SHA256`).
   - `-url U`: `ocsp Error parsing -url argument` (no colon after `ocsp`, no hint) for a scheme other than `http://` or `https://` in lower case, an empty or non-decimal port, a port past 65,535, or an unclosed `[`. No scheme reads as `http`; user information and a fragment are dropped; a query stays in the path, `http://h?q` asking for `/?q`.
   - `-header K=V`: `Missing = in header key=value`, then the usage hint, for one without `=`.
   - `-rmd D` is kept, and only the last one is fetched, once the options are read (below). `-rcid D`: `ocsp: Unknown option or message digest: D` where it stands, with the hint.
   - `-validity_period` takes a `ulong`, read as `strtoul` in base 0: `-1` is 2^64 - 1, and `Can't parse "X" as a number` refuses the rest. `-status_age`, `-timeout`, `-nmin`, `-ndays`, `-nrequest` and `-multi` take positive 32-bit numbers, `-port` one from 0.
   - Once the options are read: a parameter is `Extra option: "P"`, or `Extra (unknown) options: "D" "P"` while the digest option `D` waits (`D` as typed, without its `-`); a digest still waiting is `ocsp: Digest must be before -cert or -serial`, then the hint, so `-serial 16 -sha256` and `-sha256 -respin F` both stop here (`ocsp-digest-after-serial`, `ocsp-digest-no-certid`); then the last `-rmd`, `ocsp: Unknown option or message digest: D`, exit 1, no hint, after `-issuer` has loaded and every other check here (`ocsp-rmd-bogus-then-issuer-missing`).
2. Nothing to do: no CertID, no `-reqin`, no `-respin`, and not a server (`-index` with `-port` or `-url`): the usage hint, exit 1. So `-url` or `-host` alone, `-port` alone, and `-index` with only its files all stop here.
3. A responder (`-index`) loads `-rsigner` (`responder certificate`, then `Error loading responder certificate`), `-rother` (`responder other certificates`), `-rkey` or the `-rsigner` file (`responder private key`), `-CA` (`CA certificates`; without one, `No filename or uri specified for loading` and ` CA certificates` on two lines), then the index (`Problem with index file: F (could not load/parse file)`).
4. A client's `-signer` loads (`signer certificate`, then `Error loading signer certificate`), `-sign_other` (`signer certificates`), and `-signkey` or the `-signer` file (`signer private key`).
5. With `-port`, or `-url` and `-index`, the command serves (below). Otherwise one request: built from the CertIDs, with a fresh 16-byte nonce unless `-no_nonce`; or `-reqin`'s (`Can't open "F" for reading, REASON`, `Error reading OCSP request`), a nonce added only with `-nonce`. CertIDs win over `-reqin`. `-signer` signs it, `-reqin`'s too, under the key's default algorithm (`Error signing OCSP request` for a key not the signer's). Only then does `-out` open (`Can't open "F" for writing, REASON`), so a file, key or request that fails before leaves none (`ocsp-signkey-missing-out`, `ocsp-reqin-garbage-out`). `-req_text` prints it, `-reqout` writes it.
6. The response: answered by the index, posted to `-url` or `-host` (which win over `-respin`), or read with `-respin` (`Error reading OCSP response`). A reply to `-url` or `-host` that is no OCSPResponse is `Error querying OCSP responder`, since both oracles read the response as part of the exchange. Either way only the OCSPResponse is read here, not the BasicOCSPResponse inside it. With none, exit 0. `-respout` writes it.
7. A response whose status is not successful: `Responder Error: NAME (CODE)` on stdout (`(UNKNOWN)` for codes RFC 6960 does not name), exit 1, after `Error parsing response` on stderr under `-ignore_err`. `-resp_text` prints a successful one; a responder stops here, exit 0.
8. A successful status without a BasicOCSPResponse, with one of another type, or with one that does not read: `Error parsing response`, exit 1. By then `-respout` has written the response and `-resp_text` has printed its status and type, the type's line left without its line end when the basic response does not read (`crafted/basic-not-der.der`, `crafted/padded-serial.der`).
9. The trust store loads (`Error loading file F` for a `-CAfile` that holds nothing, even with `-noverify`), then `-verify_other` or `-VAfile` (`validator certificates`).
10. Unless `-noverify`: the nonce (`Nonce Verify error` and exit 1 for different nonces; `WARNING: no nonce in response` when only the request has one), then verification and the second try with the `-issuer` certificates (`ocsp-oracle.md`, "Verification"): `Response verify OK`, or `Response Verify Failure` and exit 1. All of it on stderr.
11. One status per CertID on stdout or `-out`, named by its `-cert` file or `-serial` text: `NAME: good`, `revoked` or `unknown`, `WARNING: Status times invalid.` on its own line before the word when the window check fails (the reason only in the error stack), then `\tThis Update: DATE`, `\tNext Update: DATE`, and for a revoked one `\tReason: NAME` and `\tRevocation Time: DATE`. A CertID the response lacks prints `NAME: ERROR: No Status found.` and makes the exit 1.

## HTTP, the client

The request both oracles send, which `oxi-ssl` sends byte for byte:

```
POST PATH HTTP/1.0
<each -header K=V as "K: V", in order>
Host: HOST
Content-Type: application/ocsp-request
Content-Length: N

<DER>
```

`HOST` is `-url`'s host alone, an IPv6 address in brackets, or `-host`'s value as given, port and all. A `-header Host=X` replaces it. `-path` (default `/`) goes with `-host`. Through a proxy (`-proxy`, else `http_proxy` or `HTTP_PROXY`) the request line names the responder in full, `POST http://HOST:PORT/PATH`; `-no_proxy` (else `no_proxy` or `NO_PROXY`), a list split at commas and white space, names hosts that go direct, each matched exactly, case and all (`no_proxy=LOCALHOST` leaves `localhost` on the proxy in both oracles). A proxy's scheme, user information and path are dropped, its port 80 by default.

The response both oracles take: a status line `HTTP/1.x 200`, reason optional; header names in any case; a line, status line or header, of at most 8,190 bytes, its line end included (8,191 is refused, found by bisection on both); every `Content-Type` must name `application/ocsp-response` (any case, parameters allowed) and one must be there, so two right ones pass and a wrong one before or after a right one fails; every `Content-Length` must equal the DER element's length; then one DER element with a definite length of at most 102,400 bytes in all, what follows it ignored. A redirect, a 404, a missing type, a short body, a stream that ends in the headers, or anything else is `Error querying OCSP responder`, exit 1, and so is a refused connection. `-timeout` bounds connecting, which is retried until then while refused, and the whole exchange. Without `-timeout` a responder that never answers holds the client for ever, in both oracles and in oxi-ssl alike. `-ignore_err` does not retry.


`s_server -status` asks its responder through this client (`net/status.rs`): one POST of a request holding the certificate's SHA-1 CertID alone, with no nonce and no headers but `Host`, under `-status_timeout` (for ever without it, as in both oracles), the response taken by the rules above and then stapled unread; any failure prints the same `Error querying OCSP responder` (docs/research/cli-s-client-server.md, "OCSP stapling").

## HTTPS

An `https` URL posts the same request over TLS, with the same bounds and `-timeout`. 4.1.1 offers TLS 1.3 and 1.2 with its default suites and groups, names the host by SNI unless it is an IP address (3.5.10 names none), and does not check the responder's certificate: an untrusted chain, one `-CAfile` does not reach, and a self-signed certificate long expired all connect and answer, with nothing said, since the OCSP response carries a signature of its own, which the command verifies against `-CAfile` and `-VAfile` as over HTTP. oxi-ssl's client does the same over oxi-ssl-tls (`http::Post::send_tls`). A responder that is not there, a failed handshake, or an answer that breaks the rules above is `Error querying OCSP responder`, exit 1. A server that does not speak TLS, whose first bytes start no TLS record (an HTTP answer, zeros), is named first in both oracles and in oxi-ssl: `The server does not support (a suitable version of) TLS` (`cli_ocsp.rs`, `a_responder_that_does_not_speak_tls_is_named`). The proxy of an `https` responder is `-proxy`, else `https_proxy` or `HTTPS_PROXY` (`http_proxy` is not read for it); through it both oracles and oxi-ssl open a tunnel, `CONNECT HOST:PORT HTTP/1.0` with `Proxy-Connection: Keep-Alive` and no credentials, which neither oracle takes from the proxy's URL, read the answer as `s_client -proxy` reads it, and post inside it as to the responder itself; `ocsp: HTTP CONNECT failed, REASON` and `ocsp: HTTP CONNECT timed out` come before `Error querying OCSP responder` (`leftovers-b3.md`, "OCSP through a proxy"; `cli_ocsp.rs`, `https_through_a_proxy_matches_the_oracles`). `cli_ocsp.rs` (`https_requests_match_the_oracles`) runs both clients against a TLS responder on loopback whose certificate neither trusts, and compares the requests, the SNI and the output; one client has `http_proxy` alone set, to a port nothing listens on, and connects direct in all three.

## Certificate files

Every certificate option (`-issuer`, `-cert`, `-signer`, `-VAfile`, `-verify_other`, `-sign_other`, `-rother`, `-CA`) reads a PKCS #12 file as the oracle's store opens one (`docs/research/cli-pkcs12.md`, "Writing"): with no MAC under the absent password, with a MAC under the empty password if that verifies, else under a password asked for with `Enter pass phrase for PKCS12 import pass phrase:` (`ocsp` has no option that gives it); its certificates in the file's order, the first of them for an option that takes one. `-issuer pkcs12/attrs.p12` takes the certificate of a file with no MAC; `-issuer pkcs12/files/P-256.p12` asks for its password and, with stdin empty, fails with `Could not find or decode issuer certificate from F`.

## HTTP, the server

- It listens on `0.0.0.0` only, `-port 0` on a port the system picks, and prints `ACCEPT 0.0.0.0:PORT PID=N` on stdout, then `ocsp: waiting for OCSP client connections...` on stderr. A number past 65,535 is taken modulo 65,536. A port in use: `ocsp: error setting accept on port P`, exit 1.
- For each request, on stderr: `ocsp: received request, 1st line: LINE`, any reason, then `ocsp: sending response, 1st line: HTTP/1.0 200 OK`. With `-req_text`, `-resp_text`, `-reqout` and `-respout` each request and response is printed or written, the files written over.
- A line, its end included, holds at most 2,047 bytes; a longer first line is `cannot parse HTTP header: missing end of line`, a longer header line or one the stream ends inside `error parsing HTTP header: missing end of line`, and a stream that ends where a header line would start `error reading HTTP header`. Header lines may end in `\n` alone and may be as many as the client likes (600,000 were read).
- `POST`: the path and `Content-Length` are ignored; the body is one BER element, a definite length read by itself and an indefinite one, nested or not, read up to its end-of-contents octets, so a short `Content-Length` and trailing bytes do not matter. A body that ends inside the element or is not an OCSPRequest is `error parsing DER-encoded request content`. oxi-ssl reads indefinite lengths nested at most 32 deep, as deep as its library reads them.
- `GET /B`: B is base64, `%`-escapes (either case) decoded (RFC 6960 appendix A.1), and the request is the first BER element of what it decodes to, bytes after it ignored; a bad escape is `invalid GET request -- bad URL encoding: B`, a path with more segments decodes to garbage, and a line without ` HTTP/` is `invalid GET -- bad HTTP/version string: ` followed by a line `ocsp: ` alone. `GET /` alone is answered `HTTP/1.0 200 OK` and counts as malformed.
- Any other method, `post` in lower case included: `HTTP request does not begin with GET or POST: LINE`.
- A malformed request gets `STATUS\r\n\r\n\r\n` (`HTTP/1.0 400 Bad Request`, or 200 for `GET /`) and then a whole HTTP response carrying the 5-byte malformedRequest OCSP response.
- The server opens `-out` for each request it reads whole, afresh, so the file holds the last one's text, and writes there until the next; a malformed request opens nothing, and an `-out` that cannot open ends the server at its first request (`Can't open "F" for writing, REASON`, exit 1).
- After every response that is not successful, malformed or answered, the server prints `Responder Error: NAME (CODE)` on stdout as a client would, once some request has been read whole (so not after a malformed first request), and then ends with exit 1 unless `-ignore_err` says to go on. `-nrequest N` ends it with exit 0 after N requests, malformed ones counted. Under `-multi` neither ends it (below).
- An index line whose revocation date does not read answers the whole request `internalError`, and so does a CertID under a hash the oracle cannot compute, SHAKE and MD4 among them, wherever it stands in the request; a request with no CertID is answered `malformedRequest`. A CertID under MD5, RIPEMD-160, BLAKE2b-512, BLAKE2s-256 or SM3 is answered like a SHA one, and `-md5`, `-ripemd160`, `-blake2b512`, `-blake2s256` and `-sm3` build such CertIDs. A `-rmd` the key cannot take (any digest with EdDSA, ML-DSA or SLH-DSA, SHAKE with ECDSA) or an `-rsigopt` its algorithm does not take (`parameter error "X"` with each answer) answers every request `internalError`. A `-rkey` that is not the signer's ends the command with exit 1 and only the error stack when the first request is answered, after `-out` opens and `-req_text` and `-reqout` are done (`ocsp-index-wrong-key-out`); a server starts and listens first. `-badsig` flips the lowest bit of the signature's last octet.

## The index file

`openssl ca`'s text database, one line per certificate, six fields split by tabs: status, expiry, revocation, serial number in hex, file, subject.

- A line ends in `\n`; a last line without one is not read. `\r` before it stays in the subject. A line starting with `#` is a comment; a blank line, ` #` and any line of another field count keep the file from loading.
- The status is the first letter: `V` good, `R` revoked, anything else (`E` among them) leaves the certificate out of the response. The expiry is not read.
- A serial number written in upper-case hex digits is read as its value, so `0010`, `010` and `10` are one number and an empty field is 0; anything else, lower-case hex included, is kept as text and only a request for a negative number written the oracle's way (`-10`) can find it. Two lines with one number, whatever their status, or two `V` lines with one subject, keep the file from loading.
- The revocation field is `TIME[,REASON[,MORE]]`. TIME must be a UTCTime that names a real date (50 to 99 in the 1900s): `YYMMDDHHMMSSZ`, or the time in a zone `+hhmm` or `-hhmm` from UTC in place of the `Z`, with or without its seconds, which the answer gives in UTC (`250101000000+0100` is Dec 31 23:00:00 2024, `491231230000-0200` Jan 1 01:00:00 2050). A zone holds at most 12 hours and 59 minutes either way. Anything else, `YYMMDDHHMMZ` without seconds, a GeneralizedTime, a fraction, a two-digit zone, a zone after `Z` or a space included, prints `invalid revocation date TIME` and answers `internalError` (35 forms run through both, `idxprobe.sh` with the unit's scratch files). REASON, in any case: `unspecified`, `keyCompromise`, `CACompromise`, `affiliationChanged`, `superseded`, `cessationOfOperation`, `certificateHold` and `removeFromCRL` give that reason (a third field after them is ignored); `holdInstruction,OID` gives certificateHold and a holdInstructionCode singleExtension (OID a short or long name or dotted digits; `invalid object identifier X` and no reason otherwise; `missing hold instruction` and no reason without it), which `-resp_text` prints by the OID's long name or its digits (`Hold Instruction Reject`, `1.2.3.4`); `keyTime,TIME` and `CAkeyTime,TIME` give keyCompromise and cACompromise with an invalidityDate, TIME a GeneralizedTime (`invalid compromised time X` and no reason otherwise; `missing compromised time` and no reason without it). Any other word, `privilegeWithdrawn`, `AACompromise` and the empty one included, prints `invalid reason code X` and gives no reason. The notes go to stderr, once per answer.
- `-multi` children read the file again when it changes; oxi-ssl's server does too under `-multi`.
- Two lines with one serial number print `Error creating serial number index:(2,FIRST,SECOND)` before the refusal, the two lines' numbers counted from 0 without comments; two valid lines with one subject print `Error creating name index:(...)`. A file that does not open prints the error stack first, which no case can record.

## The bounds oxi-ssl holds

Both oracles read requests one at a time with no deadline: a client that connects and sends nothing, or half a request, holds the server for ever, and a client that sent nothing and closed its sending side held 4.1.1's server past the next client in a probe. oxi-ssl's server:

- accepts connections on one thread and reads each on a thread of its own, at most 32 at once, or `-multi`'s count up to 64 (`READERS`, `MOST_READERS`); past that, connections wait in the listen queue; the answers are made and printed one at a time, as the oracles print them;
- drops a client that sends nothing within two seconds of connecting (`FIRST_BYTE`, or `-timeout` when shorter), and one that has not sent a whole request within `-timeout` or 30 seconds, without an answer and without counting it; so a socket that sends nothing holds a reader for two seconds, and only as many clients as there are readers, each sending a little at a time for the whole deadline, hold the server until the deadline;
- keeps at most one request per reader in memory, of at most 1 MiB (`MAX_REQUEST`): lines are capped at 2,047 bytes, headers are dropped as they are read, a length past the cap is refused before anything is read into it, indefinite lengths nest at most 32 deep, and a reader hands its request over a channel that holds none;
- passes over an error accepting a connection after a 10 ms pause, and prints a line when the bind fails.

Measured on 2026-12-07 on the 16-thread development machine under other load, release build, each scenario against a fresh `-index -port 0 -ignore_err` server under `/usr/bin/time`, one good request sent after it (`hostile.py`, kept with the unit's scratch files). Peak is the server's maximum resident set, CPU its user and system time over the scenario:

| Scenario | oxi-ssl | 4.1.1 | 3.5.10 |
| --- | --- | --- | --- |
| 32 MiB with no line end | refused at 2,047 bytes; 6 MiB, 0.00 s | 8 MiB, 0.00 s | 7 MiB, 0.00 s |
| 300,000 header lines (4 MiB), then a request | answered; 7 MiB, 0.01 s | 7 MiB, 0.01 s | 7 MiB, 0.02 s |
| a request claiming 1 GiB, 32 MiB of it sent | refused at its header; 6 MiB, 0.00 s | read all 32 MiB: 93 MiB, 0.18 s | 93 MiB, 0.18 s |
| 200 clients at once, each a good request | 200 answered; 6 MiB, 0.01 s | 200; 8 MiB, 0.04 s | 200; 7 MiB, 0.05 s |
| 10 clients dripping half a request for 5 s | the good one answered at 4.5 s, when they close; 6 MiB | 4.5 s; 7 MiB | 4.5 s; 7 MiB |
| 10 silent clients held open, a good one given 15 s | not answered (8 readers held to the 30 s deadline), answered once they leave; 6 MiB, 0.00 s CPU | not answered, nor after they leave; 15.00 s CPU in 15.5 s, a core spun | the same as 4.1.1 |
| the same with `-timeout 1` | answered at 0.5 s | no effect | no effect |
| the same with `-multi 16` | answered at 0.002 s | — | — |

Every good request after a scenario was answered by oxi-ssl; the oracles' were too except after the silent clients, which left them spinning.

The reading model changed on 2026-12-07 (one accepting thread, a reader per connection, the first-byte deadline). Measured that day under a load average of 22 on the 16 threads, release builds, a fresh `-index -port -ignore_err` server per row: K clients connect and send nothing (idle) or one byte (drip) and stay, then the time a good request takes, cut off at 40 s (`idle.py`, kept with the unit's scratch files). "Before" is the eight fixed readers of the previous build.

| K | idle: before | idle: after | drip: before | drip: after |
| --- | --- | --- | --- | --- |
| 0 | 0.01 s | 0.00 s | 0.01 s | 0.00 s |
| 8 | 30.31 s | 0.01 s | 30.45 s | 0.01 s |
| 16 | none in 40 s | 0.01 s | none in 40 s | 0.01 s |
| 32 | none in 40 s | 2.06 s | none in 40 s | 30.39 s |
| 40 | none in 40 s | 2.04 s | none in 40 s | 30.05 s |
| 64 | none in 40 s | 4.07 s | none in 40 s | none in 40 s |
| 128 | none in 40 s | 8.15 s | none in 40 s | none in 40 s |

Both oracles answer K = 0 at once and nothing in 40 s from K = 1, idle or drip. What is left: clients that each keep a request open, as many as there are readers, hold the server until the deadline, and a fresh batch every deadline keeps it held; only waiting on many sockets at once would close that, and std has no call for it (poll and epoll need `unsafe` or a dependency).

## Differences

| Case | Oracles | oxi-ssl | Rule |
| --- | --- | --- | --- |
| `-rcid` CertIDs | serial number 0 in each | the request's serial number | RFC 6960 section 4.1.1: serialNumber is the certificate's (`ocsp-oracle.md`) |
| a request read but never finished, or a silent connection | waits for ever | dropped at the deadline, not counted | a server facing any client must not stop for one |
| a connection that sends nothing for two seconds | waits for ever | dropped, not counted | a client sends its request as it connects, so a silent socket only holds a reader from the rest |
| `-timeout` on the server | no effect seen | the request deadline | the man page says it limits the wait for a request |
| `-multi N` | N processes, a line on stderr as each ends | N requests read at once, at most 64, on threads; no such lines | std has no fork; threads give the same concurrency, and the cap bounds threads and memory |
| a CertID under SM3 | answered and built like SHA's | `-index` answers `internalError`, `-sm3` is an unknown digest | `oxi-ssl-hash` has no SM3 |
| a request of more than 1 MiB or 1,024 CertIDs | answered (1,259,888 bytes, 20,000 CertIDs: a 1.6 MB answer) | malformed | the library's `Limits`: memory per request stays bounded |
| `-url https://` to a server that answers with a handshake_failure alert | `TLS handshake failure. Possibly the server requires our TLS certificate but did not receive it`, then `Error querying OCSP responder` | the second line alone | which alerts the oracles name is not worked out; seen by hand, not recorded |
| `-cert` with an `-issuer` that did not issue it | issuerNameHash over the certificate's issuer field | over the issuer certificate's subject | `CertId::for_certificate` hashes the issuer's subject; equal for every pair one issued |
| `-validity_period 18446744073709551615` | `Can't parse` line, then goes on | no line | the largest `ulong` is a number (pending) |
| 3.5.10's wording | `Could not find X`, an EC key's size without its security level, signatures 18 octets to a line | 4.1.1's | the parity target is 4.1 |
- `-reqin`, `-respin`, `-index` and `-CAfile` stop at 16 MiB, past which, as in a folder, they hold nothing: `Error reading OCSP request` or `response`, an empty index, and `Error loading file F`, 4.1.1's own answers to `/dev/zero`, a folder and a long file of zeros (`ocsp-reqin-dev-zero`, `ocsp-respin-dev-zero`, `ocsp-index-dev-zero`, `ocsp-cafile-dev-zero`, and `-folder` twins). An index past 16 MiB that starts with entries is the difference: 4.1.1 uses them; oxi-ssl answers from an empty index (`long_files_hold_nothing`). Seen, not changed: 4.1.1 reads one DER object from `-reqin` and `-respin` and ignores bytes after it, where oxi-ssl refuses them.

## Interop

Offline, `cli_ocsp.rs` runs 379 command lines through each oracle and oxi-ssl: the fixtures' 271 verdicts and 108 lines of printing, building, signing, refusals and the index responder. 378 of 379 match 4.1.1 and 378 of 379 match 3.5.10 in exit code, stdout and stderr (the error stack dropped, a responder's dates and every signature dump masked, 3.5.10 in its own wording); the one left is `-rcid`, below. The 104 `ocsp-*` corpus cases replay at 100%.

Live, over loopback, each scenario run with the oracle on both sides, then each side swapped for oxi-ssl; clients' output with dates masked, and for servers ending by `-nrequest` their stderr and exit code, must match:

| Scenario | 4.1.1 responder, oxi-ssl client | oxi-ssl responder, 4.1.1 client | 3.5.10 responder, oxi-ssl client | oxi-ssl responder, 3.5.10 client |
| --- | --- | --- | --- | --- |
| `-index`, request with a nonce, `-url` | alike | alike | alike | alike |
| `-index`, `-no_nonce`, good, revoked with invalidity date, expired (left out), unknown | alike | alike | alike | alike |
| responder ID by key (`-resp_key_id`), `-resp_text` | alike | alike | alike | alike |
| delegated signer (Ed25519 with OCSPSigning) | alike | alike | alike | alike |
| `-multi 2`, three clients by `-url` and `-host` with `-path` | alike | alike | alike | alike |
| `-nrequest 3`, `-ndays 1`, `-header`, a SHA-256 CertID | alike | alike | alike | alike |
| `-ignore_err -nrequest 3`: an unknown hash, an empty request, a good one | alike | alike | alike | alike |
| no `-nrequest`: a request with an unknown hash ends the server | alike | alike | alike | alike |

The oracles' `-multi` runs until stopped: each child ends after its `-nrequest` requests or a malformed one, and the parent starts another (`ocsp: child process: PID, exit status: N` on stderr), so a `-multi` server is stopped with its process group and only its clients are compared.

## Mutations

50 one-line mutants of the new code (`mutants.py`, kept with the unit's scratch files), each run against the CLI's unit tests (the x509 ones against x509's) after the unchanged tree passed. All 50 are killed; a first run left four alive, and the tests gained what kills them.

| Area | Mutants | Killed by |
| --- | --- | --- |
| HTTP (`http.rs`): line limit, schemes, query path, `Host`, status, type, length, indefinite DER, the DER cap, `GET /`, `%`-decoding, the error prefix, the deadline, the method | 14 | `http::tests` and the server tests; the deadline only by `a_client_gives_up_on_a_silent_responder` hanging, stopped by hand after ten minutes |
| server (`serve.rs`): `-nrequest`, the Responder Error line, `-ignore_err`, `-multi`, the readers, a body that is DER but no request | 6 | the in-process server tests |
| command (`mod.rs`): missing status, window, nonce warning, second try, `-no_nonce`, `-ignore_err`'s line, `-rsigopt`, `-rmd`, `-badsig`, `-resp_no_certs`, `-resp_key_id`, `-nmin`, `-rcid`, negative serials, the status check's place, the verify exit code | 16 | the command tests |
| index (`index.rs`): odd hex digits, comments, subject clashes, clash rows, invalidity date, reason case, the 1950 pivot, bad dates, expired lines, an unterminated last line | 10 | the index and command tests |
| `ulong`, `-badsig`'s bit (OCSP crate), x509's `decode_list` duplicates and limit | 4 | `opts`, command and `extension` tests |

The four first left alive: the line limit (the test used the constant), the method check (`PUT` failed later for another reason), a body that is DER but no request, and the 1950 pivot; each now has a test with the oracle's literal values.

The review's fix round (2026-12-07) ran 38 more (`mut/mutants.py`, kept with the unit's scratch files): the 11 its mutation log left alive, on today's code, and 27 of this round's fixes. Each ran against the OCSP crate's tests, the CLI's `ocsp` and `http` tests and the five OCSP conformance tests with both oracles, the likeliest first, stopping at the first failure. 37 are killed. The one left lets a `GET` request's element run past `MAX_REQUEST`, which the 2,047-byte line already bounds (its base64 decodes to 1,535 bytes at most), so it is equivalent. A first run left two of the fixes' mutants alive, a 13-hour zone and a time without seconds before `Z`; `utc_times_in_a_zone_move_to_utc` now kills them.

| Mutants | Killed by |
| --- | --- |
| the twin's key hash, the last matching SingleResponse, the responder's name compared raw, the rejected OCSPSigning trust, each window edge one second out | the new fixtures' verdicts (`int-twin`, `duplicate-*`, `responder-name-other-form`, `ca2-rejected`) and `status_windows_end_where_4_1_1_ends_them` |
| `-multi` unclamped, readers not counted, no first-byte deadline, the response write without a deadline | `multi_reads_at_most_the_most_readers_at_once`, `idle_clients_hold_the_server_only_until_their_first_bytes_are_due`, `a_response_nobody_reads_is_dropped_at_its_deadline` |
| the client's header loop going on at the end, its line limit, each `Content-Type` and `Content-Length`, a reply that is no response | `http::tests` and `a_reply_that_is_no_response_is_an_error_querying_the_responder` |
| BER bodies, the depth bound, the `GET` element, the header-end message | `http::tests` |
| the basic response read eagerly, its error, its type line, the hold instruction and empty nonce printers, the MD5 row | the offline lines, the fixtures' texts and the command tests |
| an unknown hash answered unknown, an empty request answered, a failed answer that prints nothing or does not end the server | the offline lines, the live scenarios and `an_answer_that_is_not_successful_ends_the_server` |
| the zone's bounds, sign and direction, `Z` after ten digits, the two missing-value notes | `utc_times_in_a_zone_move_to_utc` and `index_lines_that_do_not_read_are_reported` |
