# `ocsp` as the oracles run it

Black-box behavior of `openssl ocsp` 4.1.1 and 3.5.10 that openssl-ocsp(1) does not spell out, found by running both binaries, and where oxi-ssl differs. `oxi-ssl` follows 4.1.1 (ADR 0005). The library behind the command, its verification order, its printing and its index responder, is `ocsp-oracle.md`'s; this note is about the command, its HTTP, its index file and its server. Commands ran with `OPENSSL_CONF=/dev/null`, `LC_ALL=C` and stdin from `/dev/null` in a copy of OCSP part 1's fixtures (`crates/oxi-ssl-conformance/vectors/oracle/4.1.1/ocsp/`), so `certs/ca.pem` and the like below are those files. No OpenSSL source was read.

Where it is checked:

- `rust/app-cases/`, the `ocsp-*` cases: every output that holds no time, recorded from 4.1.1, and `pending.jsonl`'s `ocsp-*` lines for what oxi-ssl leaves out.
- `crates/oxi-ssl-conformance/tests/cli_ocsp.rs`: every verdict of part 1's `verdicts.tsv` and 90 more command lines run by both binaries, the responder's dates masked; six live scenarios in both pairings against each oracle; hostile clients against oxi-ssl's server.
- `crates/oxi-ssl-cli/src/commands/ocsp/tests.rs` and `src/http.rs`: the same rules in process, the server on a listener the test binds.
- The `ocsp-responder` fuzz target: what the server reads from a client.

## The order of the steps

1. The option loop, in command-line order. These act where they stand, the first failure ending the command with exit 1:
   - `-issuer F` loads F's first certificate and makes it the issuer of the CertIDs after it (`Could not open file or uri for loading issuer certificate from F: REASON`, or `Could not find or decode issuer certificate from F`).
   - `-cert F` and `-serial N` add a CertID under the last `-issuer` (`No issuer certificate specified` without one) and the last digest option before them (SHA-1 by default). `-cert` loads F as `certificate`. `-serial` reads a decimal number, or hex after `0x`, either after `-`, of any length (`Error converting serial number N` otherwise, an empty one included). A digest with no CertID, such as SHAKE256, gives `Error Creating OCSP request`.
   - Any option the table does not list is tried as a digest name: `ocsp: Unknown option or message digest: X`, then the usage hint.
   - `-url U`: `ocsp Error parsing -url argument` (no colon after `ocsp`, no hint) for a scheme other than `http://` or `https://` in lower case, an empty or non-decimal port, a port past 65,535, or an unclosed `[`. No scheme reads as `http`; user information and a fragment are dropped; a query stays in the path, `http://h?q` asking for `/?q`.
   - `-header K=V`: `Missing = in header key=value`, then the usage hint, for one without `=`.
   - `-rmd D`: `ocsp: Unknown option or message digest: D`, exit 1, no hint. `-rcid D`: the same line with the hint.
   - `-validity_period` takes a `ulong`, read as `strtoul` in base 0: `-1` is 2^64 - 1, and `Can't parse "X" as a number` refuses the rest. `-status_age`, `-timeout`, `-nmin`, `-ndays`, `-nrequest` and `-multi` take positive 32-bit numbers, `-port` one from 0.
2. Nothing to do: no CertID, no `-reqin`, no `-respin`, and not a server (`-index` with `-port` or `-url`): the usage hint, exit 1. So `-url` or `-host` alone, `-port` alone, and `-index` with only its files all stop here.
3. `-out` opens (`Can't open "F" for writing, REASON`).
4. A responder (`-index`) loads `-rsigner` (`responder certificate`, then `Error loading responder certificate`), `-rother` (`responder other certificates`), `-rkey` or the `-rsigner` file (`responder private key`), `-CA` (`CA certificates`; without one, `No filename or uri specified for loading` and ` CA certificates` on two lines), then the index (`Problem with index file: F (could not load/parse file)`).
5. A client's `-signer` loads (`signer certificate`, then `Error loading signer certificate`), `-sign_other` (`signer certificates`), and `-signkey` or the `-signer` file (`signer private key`).
6. With `-port`, or `-url` and `-index`, the command serves (below). Otherwise one request: built from the CertIDs, with a fresh 16-byte nonce unless `-no_nonce`; or `-reqin`'s (`Can't open "F" for reading, REASON`, `Error reading OCSP request`), a nonce added only with `-nonce`. CertIDs win over `-reqin`. `-signer` signs it, `-reqin`'s too, under the key's default algorithm (`Error signing OCSP request` for a key not the signer's). `-req_text` prints it, `-reqout` writes it.
7. The response: answered by the index, posted to `-url` or `-host` (which win over `-respin`), or read with `-respin` (`Error reading OCSP response`). With none, exit 0. `-respout` writes it.
8. A response whose status is not successful: `Responder Error: NAME (CODE)` on stdout (`(UNKNOWN)` for codes RFC 6960 does not name), exit 1, after `Error parsing response` on stderr under `-ignore_err`. `-resp_text` prints a successful one; a responder stops here, exit 0.
9. A successful status without a BasicOCSPResponse: `Error parsing response`, exit 1.
10. The trust store loads (`Error loading file F` for a `-CAfile` that holds nothing, even with `-noverify`), then `-verify_other` or `-VAfile` (`validator certificates`).
11. Unless `-noverify`: the nonce (`Nonce Verify error` and exit 1 for different nonces; `WARNING: no nonce in response` when only the request has one), then verification and the second try with the `-issuer` certificates (`ocsp-oracle.md`, "Verification"): `Response verify OK`, or `Response Verify Failure` and exit 1. All of it on stderr.
12. One status per CertID on stdout or `-out`, named by its `-cert` file or `-serial` text: `NAME: good`, `revoked` or `unknown`, `WARNING: Status times invalid.` on its own line before the word when the window check fails (the reason only in the error stack), then `\tThis Update: DATE`, `\tNext Update: DATE`, and for a revoked one `\tReason: NAME` and `\tRevocation Time: DATE`. A CertID the response lacks prints `NAME: ERROR: No Status found.` and makes the exit 1.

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

`HOST` is `-url`'s host alone, an IPv6 address in brackets, or `-host`'s value as given, port and all. A `-header Host=X` replaces it. `-path` (default `/`) goes with `-host`. Through a proxy (`-proxy`, else `http_proxy` or `HTTP_PROXY`) the request line names the responder in full, `POST http://HOST:PORT/PATH`; `-no_proxy` (else `no_proxy` or `NO_PROXY`), a list split at commas and white space, names hosts that go direct. A proxy's scheme, user information and path are dropped, its port 80 by default.

The response both oracles take: a status line `HTTP/1.x 200`, reason optional; header names in any case, among which `Content-Type` must name `application/ocsp-response` (any case, parameters allowed); a header line of 20,000 bytes is refused; a `Content-Length`, if any, must equal the DER element's length; then one DER element with a definite length of at most 102,400 bytes in all, what follows it ignored. A redirect, a 404, a missing type, a short body, or anything else is `Error querying OCSP responder`, exit 1, and so is a refused connection. `-timeout` bounds connecting, which is retried until then while refused, and the whole exchange. `-ignore_err` does not retry.


`s_server -status` asks its responder through this client (`net/status.rs`): one POST of a request holding the certificate's SHA-1 CertID alone, with no nonce and no headers but `Host`, under `-status_timeout` (for ever without it, as in both oracles), the response taken by the rules above and then stapled unread; any failure prints the same `Error querying OCSP responder` (docs/research/cli-s-client-server.md, "OCSP stapling").

## HTTP, the server

- It listens on `0.0.0.0` only, `-port 0` on a port the system picks, and prints `ACCEPT 0.0.0.0:PORT PID=N` on stdout, then `ocsp: waiting for OCSP client connections...` on stderr. A number past 65,535 is taken modulo 65,536. A port in use: `ocsp: error setting accept on port P`, exit 1.
- For each request, on stderr: `ocsp: received request, 1st line: LINE`, any reason, then `ocsp: sending response, 1st line: HTTP/1.0 200 OK`. With `-req_text`, `-resp_text`, `-reqout` and `-respout` each request and response is printed or written, the files written over.
- A line, its end included, holds at most 2,047 bytes; a longer first line is `cannot parse HTTP header: missing end of line`, a longer header line `error parsing HTTP header: missing end of line`. Header lines may end in `\n` alone and may be as many as the client likes (600,000 were read).
- `POST`: the path and `Content-Length` are ignored; the body is one DER element, read by its own length, so a short `Content-Length` and trailing bytes do not matter, and an indefinite length or a body that is not an OCSPRequest is `error parsing DER-encoded request content`.
- `GET /B`: B is the base64 of the DER, `%`-escapes (either case) decoded (RFC 6960 appendix A.1); a bad escape is `invalid GET request -- bad URL encoding: B`, a path with more segments decodes to garbage, and a line without ` HTTP/` is `invalid GET -- bad HTTP/version string: ` followed by a line `ocsp: ` alone. `GET /` alone is answered `HTTP/1.0 200 OK` and counts as malformed.
- Any other method, `post` in lower case included: `HTTP request does not begin with GET or POST: LINE`.
- A malformed request gets `STATUS\r\n\r\n\r\n` (`HTTP/1.0 400 Bad Request`, or 200 for `GET /`) and then a whole HTTP response carrying the 5-byte malformedRequest OCSP response. Without `-ignore_err` the server then ends with exit 1; with it, it goes on.
- `-nrequest N` ends it with exit 0 after N requests, malformed ones counted. Under `-multi` neither ends it (below). When the server ends after a response that was not successful and some request had been read whole before, it prints `Responder Error: NAME (CODE)` on stdout, as a client would; after a malformed first request it prints nothing.
- An index line whose revocation date does not read answers the whole request `internalError`, and a `-rmd` the key cannot take (any digest with EdDSA, ML-DSA or SLH-DSA, SHAKE with ECDSA) or an `-rsigopt` its algorithm does not take (`parameter error "X"` with each answer) answers every request so. A `-rkey` that is not the signer's ends the command with exit 1 and only the error stack. `-badsig` flips the lowest bit of the signature's last octet.

## The index file

`openssl ca`'s text database, one line per certificate, six fields split by tabs: status, expiry, revocation, serial number in hex, file, subject.

- A line ends in `\n`; a last line without one is not read. `\r` before it stays in the subject. A line starting with `#` is a comment; a blank line, ` #` and any line of another field count keep the file from loading.
- The status is the first letter: `V` good, `R` revoked, anything else (`E` among them) leaves the certificate out of the response. The expiry is not read.
- A serial number written in upper-case hex digits is read as its value, so `0010`, `010` and `10` are one number and an empty field is 0; anything else, lower-case hex included, is kept as text and only a request for a negative number written the oracle's way (`-10`) can find it. Two lines with one number, whatever their status, or two `V` lines with one subject, keep the file from loading.
- The revocation field is `TIME[,REASON[,MORE]]`. TIME must be a UTCTime `YYMMDDHHMMSSZ` that names a real date (50 to 99 in the 1900s); anything else, a GeneralizedTime or a space included, prints `invalid revocation date TIME` and answers `internalError`. REASON, in any case: `unspecified`, `keyCompromise`, `CACompromise`, `affiliationChanged`, `superseded`, `cessationOfOperation`, `certificateHold` and `removeFromCRL` give that reason (a third field after them is ignored); `holdInstruction,OID` gives certificateHold and a holdInstructionCode singleExtension (OID a short or long name or dotted digits; `invalid object identifier X` and no reason otherwise; no reason without it); `keyTime,TIME` and `CAkeyTime,TIME` give keyCompromise and cACompromise with an invalidityDate, TIME a GeneralizedTime (`invalid compromised time X` and no reason otherwise; no reason without it). Any other word, `privilegeWithdrawn`, `AACompromise` and the empty one included, prints `invalid reason code X` and gives no reason. The notes go to stderr, once per answer.
- `-multi` children read the file again when it changes; oxi-ssl's server does too under `-multi`.
- Two lines with one serial number print `Error creating serial number index:(2,FIRST,SECOND)` before the refusal, the two lines' numbers counted from 0 without comments; two valid lines with one subject print `Error creating name index:(...)`. A file that does not open prints the error stack first, which no case can record.

## The bounds oxi-ssl holds

Both oracles read requests one at a time with no deadline: a client that connects and sends nothing, or half a request, holds the server for ever, and a client that sent nothing and closed its sending side held 4.1.1's server past the next client in a probe. oxi-ssl's server:

- reads each request under a deadline, `-timeout` or 30 seconds, and drops a client that has not sent a whole request by then without an answer and without counting it;
- reads requests on threads of their own, eight or `-multi`'s count up to 64, so a slow client holds up only its own reader; the answers are made and printed one at a time, as the oracles print them;
- keeps at most one request per reader in memory, of at most 1 MiB (`MAX_REQUEST`): lines are capped at 2,047 bytes, headers are dropped as they are read, a DER length past the cap is refused before anything is read into it, and a reader hands its request over a channel that holds none;
- passes over an error accepting a connection after a 20 ms pause, and prints a line when the bind fails.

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

## Differences

| Case | Oracles | oxi-ssl | Rule |
| --- | --- | --- | --- |
| `-rcid` CertIDs | serial number 0 in each | the request's serial number | RFC 6960 section 4.1.1: serialNumber is the certificate's (`ocsp-oracle.md`) |
| a request read but never finished, or a silent connection | waits for ever | dropped at the deadline, not counted | a server facing any client must not stop for one |
| `-timeout` on the server | no effect seen | the request deadline | the man page says it limits the wait for a request |
| `-multi N` | N processes, a line on stderr as each ends | N reader threads, no such lines | std has no fork; threads give the same concurrency |
| a request of more than 1 MiB or 1,024 CertIDs | answered (1,259,888 bytes, 20,000 CertIDs: a 1.6 MB answer) | malformed | the library's `Limits`: memory per request stays bounded |
| `-url https://` | TLS to the responder | `Error querying OCSP responder` | TLS in this command waits for the TLS unit (pending) |
| `-validity_period 18446744073709551615` | `Can't parse` line, then goes on | no line | the largest `ulong` is a number (pending) |
| a `-rkey` that is not the signer's, as a server | starts, then fails at the first request | exit 1 before listening | the same refusal, earlier |
| 3.5.10's wording | `Could not find X`, an EC key's size without its security level, signatures 18 octets to a line | 4.1.1's | the parity target is 4.1 |

## Interop

Offline, `cli_ocsp.rs` runs 344 command lines through each oracle and oxi-ssl: part 1's 254 verdicts and 90 lines of printing, building, signing, refusals and the index responder. 343 of 344 match 4.1.1 and 343 of 344 match 3.5.10 in exit code, stdout and stderr (the error stack dropped, a responder's dates and every signature dump masked, 3.5.10 in its own wording); the one left is `-rcid`, below. The 104 `ocsp-*` corpus cases replay at 100%.

Live, over loopback, each scenario run with the oracle on both sides, then each side swapped for oxi-ssl; clients' output with dates masked, and for servers ending by `-nrequest` their stderr and exit code, must match:

| Scenario | 4.1.1 responder, oxi-ssl client | oxi-ssl responder, 4.1.1 client | 3.5.10 responder, oxi-ssl client | oxi-ssl responder, 3.5.10 client |
| --- | --- | --- | --- | --- |
| `-index`, request with a nonce, `-url` | alike | alike | alike | alike |
| `-index`, `-no_nonce`, good, revoked with invalidity date, expired (left out), unknown | alike | alike | alike | alike |
| responder ID by key (`-resp_key_id`), `-resp_text` | alike | alike | alike | alike |
| delegated signer (Ed25519 with OCSPSigning) | alike | alike | alike | alike |
| `-multi 2`, three clients by `-url` and `-host` with `-path` | alike | alike | alike | alike |
| `-nrequest 3`, `-ndays 1`, `-header`, a SHA-256 CertID | alike | alike | alike | alike |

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
