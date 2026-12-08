# `verify` as the oracles run it

Black-box behavior of `openssl verify` 4.1.1 that openssl-verify(1) and openssl-verification-options(1) do not spell out, found by running the binary, and where oxi-ssl differs. `oxi-ssl` follows 4.1.1 (ADR 0005). Commands ran with `OPENSSL_CONF=/dev/null` and stdin from `/dev/null` in a copy of the corpus fixtures (`rust/app-cases/files/verify/`, made by `verify_fixtures` in `scripts/cli-cases.sh`), so `verify/leaf.pem` and the like below are those files. Every 4.1.1 behavior below has a case in `rust/app-cases/` (the `verify-*` cases) unless it says otherwise, and every option or behavior oxi-ssl leaves out has a line in `rust/app-cases/pending.jsonl` with its reason. `crates/oxi-ssl-conformance/tests/cli_verify.rs` runs every x509-path fixture, every CRL revocation fixture, and one x509-limbo case in 20 through `oxi-ssl verify` and both oracles.

The command is a thin layer over the X.509 library: `verify_report` under `Continuation::Verify` gives the errors in OpenSSL's order with its continue-or-stop rules, `Name::print` the names under `-nameopt`, `ChainCertificate::origin` the `(untrusted)` marks, `PolicySets` the policy lines, and `VerifyOptions::crl_check` with the store's CRLs revocation (`docs/research/x509-oracle.md`, "Reporting every error and every callback" and "Names under `-nameopt`"). Every difference `cli_verify.rs` finds is one of the library's verdicts; the command prints what the report says.

## The order of the steps

1. The option loop, in command-line order; the first option that fails ends the command, so `-untrusted missing.pem -purpose bogus` reports the file and `-purpose bogus -untrusted missing.pem` the purpose (`verify-untrusted-loads-where-it-stands`, `verify-purpose-checked-where-it-stands`). These act where they stand:
   - `-untrusted F` and `-trusted F` load F: `Could not open file or uri for loading untrusted certificates from F: REASON` (`trusted certificates` for `-trusted`), or `Could not find or decode untrusted certificates from F` for a file with no certificate, an empty one, or a folder; exit 1.
   - `-CRLfile F` loads F the same way, as `other CRLs`: `Could not open file or uri for loading other CRLs from F: REASON`, or `Could not find or decode other CRLs from F` for a file with no CRL, a certificate file included; a PEM file of CRLs or one DER CRL loads (`verify-crl-file-loads-where-it-stands`, `verify-crl-file-der`).
   - `-CApath D` must name a folder: `verify: Not a directory: D`, then the usage hint, exit 1.
   - `-purpose X`: `verify: Invalid purpose X`; `-policy X`: `verify: Invalid Policy X`; `-verify_name X`: `verify: Invalid verify name X`; each exit 1 with no usage hint. `-policy` takes dotted digits or any object name of 4.1.1's table, short or long, case significant (`anyPolicy`, `X509v3 Any Policy`, even `commonName`; `cn` is refused), which `object_by_name` holds (`verify-policy-by-*`). 4.1.1 also reads dotted digits OpenSSL's parser bends (`1.2.3.` as 1.2.3, `1..2` as 1.0.2, `1.2.03`), which oxi-ssl's `ObjectIdentifier` refuses; no case records them.
   - `-nameopt`, `-verify_hostname`, `-verify_email` and `-verify_ip` refuse a value they cannot use with exit 1 and nothing on stderr at all.
   - Numbers: `-verify_depth` and `-auth_level` take `nonneg`, a 32-bit integer from 0 (`verify: Negative number "-1" for option -verify_depth`, `Value "2147483648" outside integer range`); `-attime` takes `intmax`, any 64-bit integer. All read as C's `strtol` in base 0, so `0x10` is 16, `010` is 8, `08` is `Can't parse "08" as an octal number`, a leading space or sign is taken and a trailing space is not, and 2^63 is `Can't parse` rather than out of range.
   - An option the table does not list is `verify: Unknown option: -X` and the usage hint, so is a lone `-`. The first argument that does not start with `-`, or `--`, ends the options; what follows are files, `-show_chain` included (`verify-options-after-a-file-are-files`).
2. `-trusted` beside `-CAfile`, `-CApath` or `-CAstore`, in either order: `verify: Cannot use -trusted with -CAfile, -CApath or -CAstore`, exit 1, before `-CAfile` is read.
3. The trust store. First the `-CRLfile` CRLs, which are searched before the store's (`-CAfile`, `-CApath`) and alone when one of them is a candidate in scope (`docs/research/x509-oracle.md`, "Revocation checking"; `verify-crl-sources-crlfile-before-cafile-*`). With `-trusted`, its certificates alone, every `-trusted` adding to them; a CRL in a `-trusted` file is not read (`verify-crl-trusted-reads-no-crls`). Otherwise:
   - `-CAfile F`, the last one given: a PEM file of certificates and CRLs (other blocks skipped, trust settings kept) or one DER certificate. A file that does not open, holds neither a certificate nor a CRL, is empty, a DER CRL, or a folder gives `Error loading file F`, then the error stack, exit 1; a PEM file of CRLs alone loads (`verify-crl-cafile-only-crls`). A `file:` URI is a file name here (`verify-cafile-uri-is-a-name`).
   - `-CApath D`, the last one given: a folder of `HHHHHHHH.N` certificate files and `HHHHHHHH.rN` CRL files, as `docs/research/x509-oracle.md` "The subject-name hash" describes; files named otherwise are not read.
   - `-CAstore U`, the last one given, read after `-CAfile`: a folder is read as `-CApath` reads one; a file that holds certificates or CRLs, PEM or DER, adds them (`verify-crl-castore-reads-crls`); a file that holds none adds nothing, silently; a missing file gives `Error loading store URI U`, then the error stack, exit 1.
   - With no `-CAfile`, the default file is read unless `-no-CAfile`; with no `-CApath`, the default folder unless `-no-CApath`. `-no-CAfile` beside `-CAfile` changes nothing. A default that is missing or holds nothing adds nothing, silently. Both oracles read `SSL_CERT_FILE` and `SSL_CERT_DIR` for them (`verify-default-file`, `verify-default-dir`); their compiled-in defaults are their own install folders. oxi-ssl reads the same two variables, `SSL_CERT_DIR` as a list in the platform's `PATH` form, and otherwise, on Unix, the first of `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/ca-bundle.pem` and `/etc/ssl/cert.pem` that exists, and the folder `/etc/ssl/certs`; on other platforms nothing. `SSL_CERT_URI` does nothing in 4.1.1, and oxi-ssl has no default store, so `-no-CAstore` turns nothing off.
4. Each file named, in order, or stdin when there is none, read whole: a target that does not open gives `Could not open file or uri for loading certificate file from F: REASON`, and one that holds no certificate, an empty file or a folder, `Could not find or decode certificate file from F` (`<stdin>` for stdin); the next file is still checked. The target is the first certificate in a PEM file, other blocks such as a key skipped (`verify-key-before-certificate`, `verify-first-certificate-counts`), or a DER certificate.
5. The verdict of each target, below. The exit status is 2 when any target failed to load or verify, and 0 otherwise.

`-untrusted`, `-trusted`, `-CRLfile`, `-CAstore` and the target files take a `file:` URI as well as a name: `file:verify/leaf.pem`, `FILE:...`, `file:///abs/path` and `file://localhost/abs/path` all name the file, and the messages and the `OK` line print the argument as given (`verify-file-uri: file:verify/leaf.pem: OK`). Another scheme, such as `http:`, makes the oracle say it cannot open the URI with no reason after it; oxi-ssl takes it for a file name and gives the system's reason. No case records that.

## What each target prints

- A chain that verifies: `F: OK` on stdout (`stdin: OK` for stdin). With `-show_chain`, `Chain:` and one `depth=N: NAME` line per certificate, from the target up, ` (untrusted)` after every certificate the trust store did not supply: the target, unless the store holds it and it ends the chain, and the `-untrusted` ones. A failure prints no chain.
- A chain that fails, on stderr: for each error the report gives, the subject of the certificate at its depth, then `error N at D depth lookup: TEXT`; then `error F: verification failed`. `verify` goes on past 10, 18, 25, 26, 34 and 79 and stops at the first other error (`verify-all-expired` prints three 10s, `verify-int-no-cert-sign-leaf-expired` stops at 32 before the leaf's 10, `verify-hostname-mismatch-expired` stops at 62 before any date is checked).
- Error 43 prints no subject; after its error line come `Require explicit Policy: True`, `Authority Policies: <empty>` and `User Policies: <empty>`, whether or not `-policy_print` was given, then `error F: verification failed` (`verify-explicit-policy-expired`: 10, then 43 and its lines).
- Names print under `-nameopt` with the commands' `verify` context: multiline forms with no indent and no newline before the first line, so a `-show_chain` line runs over several lines, and `compat` as `C=US, O=..., CN=...`. One `-nameopt` replaces the default and later ones add to it (`verify-nameopt-accumulates`, `verify-nameopt-set-replaces`); `-nameopt ''` is compat.

### `-policy_print`

`-policy_print` prints the policy sets on stderr only for a chain that verified with no error at all, and only when a policy option turned policy processing on (`-policy`, `-policy_check`, `-explicit_policy`, `-inhibit_any` or `-inhibit_map`): `-policy_print` alone prints nothing (`verify-policy-print-without-policy-option`), and of `leaf-old.pem leaf.pem` only the second gets the lines (`verify-policy-print-only-without-errors`). What `verify-policy-print-qualifiers` prints, a critical policy with a CPS and a user notice under an intermediate with anyPolicy:

```
Require explicit Policy: False
Authority Policies:
  Policy: 1.2.3.4.5
    Critical
    CPS: https://cps.example/a
    User Notice:
      Organization: Org
      Numbers: 1, 2, 3
      Explicit Text: Explicit text
User Policies:
  Policy: 1.2.3.4.5
    Critical
    CPS: https://cps.example/a
    User Notice:
      Organization: Org
      Numbers: 1, 2, 3
      Explicit Text: Explicit text
```

A policy prints by its long name when OpenSSL knows one (`X509v3 Any Policy`), `Non Critical` when its certificatePolicies extension is not critical, and `No Qualifiers` when it has none. `verify-policy-print-unknown-qualifier` shows the rest: a single notice number prints `Number: 7`; every text, a CPS URI, an organization, an explicit text, prints as C's `%s` prints its octets, up to the first NUL, so a BMPString explicit text, whose first octet is zero for Latin text, prints as `Explicit Text: ` and nothing more in both oracles; and a qualifier of another type prints `      Unknown Qualifier: 1.2.3.4.9`, indented two spaces more than `CPS:`.

## Revocation

`-crl_check` checks the target's revocation and `-crl_check_all` every certificate below the trust anchor; given both, in either order, `-crl_check_all` holds (`verify-crl-check-then-all`, `verify-crl-check-all-then-check`). Without a CRL for a certificate that is checked, error 3. `-use_deltas` lets delta CRLs update complete ones (`verify-crl-delta-base-and-delta-*`), `-extended_crl` lets CRLs limited to some reasons, indirect CRLs and CRL signers other than the issuer count (`verify-crl-reasons-all-listed-*`, `verify-crl-scope-indirect-*`), and `-no_check_time` skips the validity periods of certificates and CRLs both (`verify-no-check-time`, `verify-crl-time-no-check-time-*`). `-ignore_critical` covers critical CRL extensions too (`verify-crl-crit-ignore-critical-*`). Which CRL is used, the order of the CRL errors among the others (3, 8, 11, 12, 23, 35, 36, 44, 54), and that `verify` goes on past 11 and 12 and stops at the rest are the X.509 library's, measured in `docs/research/x509-oracle.md`, "Revocation checking"; the command prints them as it prints any error. The corpus records every run of eighteen of the CRL fixtures, ML-DSA and SLH-DSA CRLs among them, 60 runs, and the loading cases above.

When the CRL's signer is not the issuer and its own path fails (`revocation/issuer/alternate-key-unvalidated`, `revocation/path/first-54-crl-path`, with `-extended_crl`), OpenSSL validates that path through the verify callback, so `verify` prints that path's errors, each error line prefixed `[CRL path] `, before the 54 the certificate gets. The library's report gives those errors (`VerifyReport::crl_paths`, with the place of the 54 each comes before), but the command prints only the 54 (in the differences below).

## `-x509_strict`

openssl-verification-options(1) lists some of the checks `-x509_strict` adds; running 4.1.1 on one certificate per defect (the `verify-x509-strict-*` cases, made by `verify_fixtures`) found these, each a rule of RFC 5280, checked for every certificate of the path, the trust anchor included, after its CA mark (79) and before its purpose (26):

| Error | When |
|---|---|
| 79 invalid CA certificate | keyCertSign without basicConstraints, the target included |
| 80 Path length invalid for non-CA cert | a pathLenConstraint without cA |
| 81 Path length given without key usage keyCertSign | a pathLenConstraint without keyUsage keyCertSign |
| 82 Key usage keyCertSign invalid for non-CA cert | keyCertSign without cA |
| 92 CA cert does not include key usage extension | cA without keyUsage |
| 83 Issuer name empty | an empty issuer |
| 84 Subject name empty | an empty subject in a CA, a certificate with cRLSign, or one without subjectAltName |
| 87 Empty Subject Alternative Name extension | a subjectAltName with no name |
| 78 cert info signature and signature algorithm mismatch | the two signature fields differ (error 7 follows at the signature) |
| 85 Missing Authority Key Identifier | a version 3 certificate below the top of the path, not apparently self-signed, without an authorityKeyIdentifier or with an empty one |
| 103 Authority Key Identifier issuer and serial number must be paired | an issuer or a serial number alone, the top included |
| 86 Missing Subject Key Identifier | a version 3 CA without a subjectKeyIdentifier, or with an empty one |

The table's order is the order 4.1.1 reports them for one certificate, from the target up; `verify` goes on past every one but 103 (`verify-x509-strict-goes-on-past-85`, `verify-x509-strict-stops-at-103`, `verify-x509-strict-many-expired`). 3.5.10's further checks, basicConstraints critical in a CA (89), a critical key identifier (90, 91) and a subject alternative name that must be critical beside an empty subject (88), are gone from 4.1.1; a critical key identifier is error 34 in both. No CRL check changes: a CRL without an authorityKeyIdentifier, a cRLNumber or a nextUpdate verifies in both modes. `VerifyOptions::x509_strict` holds the checks (`crates/oxi-ssl-x509/src/verify/strict.rs`), and `verify`, `cms` and `smime -verify`, `ocsp`, `s_client` and `s_server` take it; an `s_client -verify 5` against both oracles' servers prints the same callbacks for an unfinished path, an intermediate without an authorityKeyIdentifier, and a leaf with six of the defects. The extension views refuse three of the defects whatever the mode (a pathLenConstraint without cA, an empty subjectAltName, and an issuer or serial number alone in an authorityKeyIdentifier, error 41 without `-x509_strict`, where 4.1.1 accepts the certificate); under `-x509_strict` the check reports the defect in place of 41, as 4.1.1 does (pending, `verify-x509-strict-*-without`).

## `-crl_download`

With `-crl_check` or `-crl_check_all`, when revocation checking searches the store for a certificate's CRLs and the store holds none of its issuer's, both oracles fetch one over HTTP, and oxi-ssl does the same through `Revocation::crls` (`Download` in `verify.rs`, `http::fetch`). Found against a local responder that served 64 kinds of answer to both oracles; `crates/oxi-ssl-conformance/tests/cli_crl_download.rs` runs nine of them against both oracles (a clean, a revoking and a stale CRL, PEM, past the cap, a redirection to HTTP and to HTTPS, a missing one, text) and the unreachable one against oxi-ssl alone, and `verify-crl-download-*` record the runs that make no request:

- The URL is the first `http://` URI among the full names of the certificate's CRL distribution points; `ldap://` and `https://` URIs are skipped, and the points after that URI are not tried when it fails. A `-CRLfile` CRL in scope means no search of the store and so no download; a stale one still lets the download happen, and ranks as both oracles rank a `-CRLfile` CRL against the store's. Each target fetches again.
- The request is `GET PATH HTTP/1.0`, then `Host:` with the host alone, no port, then an empty line; the query stays in the path and the fragment and user information go.
- A `200` answer is taken when its `Content-Type`, if any, does not start with `text/` (case ignored), its `Content-Length`, if any, matches, and it holds one DER CRL of at most 32 MiB (X509_CRL_load_http(3)); a 2.2 MB CRL loads in both. A `301` or `302` is followed to its `http://` `Location`, another host included, 49 times at most; an `https://` one, a `303`, `307` or `308`, any other status, PEM, or trailing bytes after the DER fail.
- A download that fails prints `Unable to load CRL via CDP from URI` before the target's errors, and the certificate has no CRL (3). A CRL that loads counts as one of the store's: stale, it is error 12; another issuer's, error 3 with no message.
- Both oracles wait for ever on a distribution point that refuses the connection, retrying it (still trying after 15 minutes); oxi-ssl gives each download 30 seconds, connecting included, then fails it as above. No case records the wait.

## `-vfyopt`

4.1.1 takes no `-vfyopt` name but the SM2 identifiers `distid` and `hexdistid`; every other, with or without a value, makes each target that loads fail with `parameter error "OPT"` and nothing more, the first such option named (`verify-vfyopt`, `verify-vfyopt-each-target`). oxi-ssl's verifiers take no signature parameters, so it refuses every `-vfyopt` the same way, the SM2 ones included: with an identifier set, 4.1.1 fails the target's signature in any other algorithm (error 7), and SM2 is tier 4 (pending, `verify-vfyopt-distid`).

## Options that change nothing here

`-verbose` prints nothing more for any case tried; `-trusted_first` is how paths are always built; `-issuer_checks` and `-no_alt_chains` are deprecated and change nothing (`verify-deprecated-flags`, `verify-verbose`).

## `-verify_name`

`-verify_name` sets a purpose: `pkcs7` and `smime_sign` smimesign, `smime_encrypt` smimeencrypt, `ssl_client` sslclient, `ssl_server` sslserver, `code_sign` codesign, and `default` none, which leaves an earlier `-purpose` in place. A later `-purpose` or `-verify_name` replaces it; `-verify_depth` before it stays (observed with `-verify_depth 0`). No other setting of the named parameter sets showed in any case tried: `ssl_server` does not apply a security level to an RSA-1024 leaf.

## Identities

The last `-verify_hostname`, `-verify_email` and `-verify_ip` each count, and an empty `-verify_hostname` clears the host name (`verify-hostname-last-wins`, `verify-hostname-empty-clears`). They are checked host, then email, then IP, whatever their order on the command line (`verify-identities-host-first`). A value the library refuses exits 1 with no message, as the oracle does for one it refuses; the two sometimes refuse different values (below).

## `-attime` outside the years 0 to 9999

The library's validation time is a date of the years 0 to 9999, so oxi-ssl holds `-attime` to the first and last second of those years: 2^63 − 1 still finds every certificate expired and −2^63 every one not yet valid (`verify-attime-largest`, `verify-attime-smallest`). The one case this changes is a certificate whose notAfter is the last second of 9999, `99991231235959Z`: the oracle finds it expired after that second and oxi-ssl does not. No case records it.

## Differences between 3.5.10 and 4.1.1

`cli_verify.rs` counts the runs where the two oracles print differently (the agreement table below) and prints each where oxi-ssl does not print as 4.1.1. They are 4.1.1's own changes: error 9's text (`certificate is not yet valid or the system clock is incorrect` in 4.1.1, `certificate is not yet valid` in 3.5.10), 3.5.10 checking the CN against DNS name constraints, 4.1.1 refusing a reference host name with a final dot or a U-label, 3.5.10 matching the CN when there is no DNS name, and, under revocation, 3.5.10 still reporting 12 under `-no_check_time`, counting nextUpdate's own second as expired, checking a trust anchor that is not self-signed under `-crl_check_all`, and reporting a missing CRL issuer as 35 (`docs/research/x509-oracle.md`, "Host names, IP addresses and email addresses" and "Revocation checking"). Where the oracles differ and oxi-ssl does not print as 4.1.1, the run is one of the library's rules below: a reference host name with a final dot or a U-label, which 4.1.1 refuses and the library takes; a duplicate extension, which the library refuses to read and 4.1.1 reports as 104; and two `-partial_chain` CRL runs whose chain the library ends at the target.

## Agreement with the oracles

`cli_verify.rs`, against 4.1.1 and 3.5.10, every x509-path fixture run in three variants, every CRL fixture run, and one limbo case in 20 (`OXI_SSL_ORACLES` naming both). A run counts as agreeing when the exit status, stdout and stderr, the oracle's error-stack lines dropped, are the same; "Differs, with its rule" runs differ from both oracles where they agree with each other, each listed below; "Oracles differ" runs are those where 4.1.1 and 3.5.10 print differently, with how many of them oxi-ssl prints as 4.1.1 does.

| Runs | Total | Oracles agree | oxi-ssl agrees | Differs, with its rule | Oracles differ | oxi-ssl as 4.1.1 |
|---|---|---|---|---|---|---|
| x509-path fixtures, as recorded, `-show_chain` | 1111 | 1085 | 1037 | 48 | 26 | 19 |
| x509-path fixtures, all expired (`-attime 4102444800`) | 1111 | 1092 | 1045 | 47 | 19 | 12 |
| x509-path fixtures, unmet `-explicit_policy -policy 1.2.3.999 -policy_print` | 1111 | 1085 | 1048 | 37 | 26 | 19 |
| CRL fixtures, as recorded, `-show_chain` | 549 | 525 | 509 | 16 | 24 | 24 |
| x509-limbo, one case in 20 | 490 | 473 | 466 | 7 | 17 | 17 |
| All | 4372 | 4260 | 4105 | 155 | 112 | 91 |

The `-x509_strict` runs of the fixtures are no longer skipped. Every run that differs from agreeing oracles is in `DIFFERENCES` with its rule; all but one are the X.509 library's verdicts, and that one is the command's (the `[CRL path]` lines):

| Runs | Rule |
|---|---|
| `pqku/*` | RFC 9881 section 5, RFC 9909 section 6 and RFC 9935 section 5: an ML-DSA or SLH-DSA key only signs and an ML-KEM key only enciphers keys, so the keyUsage is inconsistent (41); both oracles accept it |
| `level/p224-*`, `level/p192-int` | oxi-ssl-pkey has P-256, P-384 and P-521 only, so a CA key on another curve does not decode (6) |
| `policy/all-p1`, `require-explicit`, `mapping`, `any-policy-int`, `root-none`, `root-other` | RFC 5280 6.1.1 (c): the user-initial-policy-set is anyPolicy unless `-policy` names others; OpenSSL starts from an empty set |
| `policy/require-explicit-leaf-none`, `review/pol-anymap`, `review/explicit-decrement` | RFC 5280 6.1.1 (c) and 6.1.4: oxi-ssl always processes policies from anyPolicy, so a mapping to anyPolicy (42) or a requireExplicitPolicy (43) fails without a policy option |
| `issuer/leaf-trusted`, `issuer/self-signed-leaf-trusted`, `trust/leaf-trust-server`, `trust/leaf-rej-server`, policy variant | RFC 5280 6.1: a path of the trust anchor alone has no certificate to process, so the valid_policy_tree stays the initial anyPolicy node; the report's sets are anyPolicy and the `-policy` given, with `Require explicit Policy: True`, where both oracles print `False` and two empty sets |
| `trust/int-trust-any`, `trust/int-trust-server`, expired variant | the library checks the validity period of every trust anchor, as both oracles do for a self-signed one; both oracles skip it for a certificate that trust settings make an anchor without its being self-signed, so they print only the leaf's 10. No RFC rule backs either side (RFC 5280 6.1 leaves the anchor out of the path); a finding for the X.509 library |
| `path/cross-one-expired`, `hostile/tangle-6`, `bettertls::pathbuilding::*` | RFC 4158 and RFC 5280 6.1: when the path through one issuer fails, path building tries the others; OpenSSL keeps the first issuer it finds |
| `hostile/loop-ab` | RFC 4158 loop detection: a path never repeats a subject and key; OpenSSL follows distinct certificates of the loop until they or the depth run out |
| `host/wildcard-partial-*` | RFC 9525 6.3: a wildcard is only the whole leftmost label |
| `host/wildcard-leftmost` with `-verify_hostname .example.com` | RFC 9525 6.1: a reference identifier is a DNS domain name, so the library refuses `.example.com` and the command exits 1 with no message; OpenSSL reads a leading dot as any name below it |
| `nc/ipv4-excluded-*-v4-mapped`, `review/v4mapped-excluded` | RFC 5280 4.2.1.10 and RFC 4291 2.5.5.2: an IPv4-mapped IPv6 address names the IPv4 host, so an excluded IPv4 subtree that holds it excludes it (48) |
| `review/uri-trailing-dot`, `review/email-trailing-dot` | RFC 5280 4.2.1.10 and RFC 1034 3.1: a final dot names the same host; both oracles compare the text |
| `review/uri-ip-literal` | RFC 5280 4.2.1.10: a URI whose host is an IP literal cannot be checked against a URI constraint (53); both oracles report it outside the subtree (47) |
| `review/int-eku-any*` | RFC 5280 4.2.1.12: anyExtendedKeyUsage in a CA's extendedKeyUsage allows every purpose |
| `review/ns-trailing` | RFC 5280 4.2 and X.690 10: a Netscape certificate type with an octet after its BIT STRING is malformed, so the certificate does not chain (20); both oracles read the BIT STRING |
| `errors/duplicate-subject-alt-name` | RFC 5280 4.2: no extension twice, so the library refuses to read the certificate and the command says it cannot decode the file; both oracles read it and find no issuer (20) |
| `revocation/issuer/alternate-key-unvalidated`, `revocation/path/first-54-crl-path` | OpenSSL validates a CRL issuer's own path through the verify callback and prints its errors with `[CRL path] ` before the 54; the library's report gives them (`VerifyReport::crl_paths`), but the command prints only the 54; a finding for the command |
| `revocation/indirect/malformed`, `revocation/indirect/newer-ci-undecodable` | RFC 5280 5.3: a certificateIssuer that does not decode leaves its entry's issuer unknown, so the indirect CRL is unusable (36), ranked where both oracles rank it so an older CRL never stands in for it; both oracles let that entry belong to no issuer and use the CRL |
| `revocation/capath/revoking-then-undecodable-block-in-one-file`, `clean-then-undecodable`, `undecodable-then-revoking` | a `-CApath` CRL file that does not read might hold the CRL that revokes, so the library uses no CRL for an issuer whose lookup opens it (3); both oracles use the blocks before the one that does not decode and go on to the next file |
| `revocation/capath/der-clean-then-null-params-both-clean` | RFC 8410 section 3: an Ed25519 AlgorithmIdentifier has no parameters, so the library fails the CRL's signature (8); both oracles verify it whatever its parameters when the identifiers in and outside the TBSCertList match |
| `bettertls::nameconstraints::*` | RFC 5280 4.2.1.6: an iPAddress in a subjectAltName is 4 or 16 octets, so a 23-octet one breaks the profile (41) before the host name is compared; both oracles report the host mismatch (62) |

The command itself prints as both oracles wherever the library's verdict agrees: every run whose error sequence matches prints the same names, error lines, `(untrusted)` marks and policy lines.

## Deliberate differences and what is left out

- The authority set when the target asserts anyPolicy beside other policies under an intermediate with anyPolicy: OpenSSL prints only `X509v3 Any Policy`, the library each policy. Seen while probing, not recorded.
- Identities the two refuse differently: 4.1.1 refuses `-verify_email a@b` and `-verify_hostname b` (a one-letter last label) and accepts `-verify_email @b.example` and `-verify_hostname .a.b`; the library does the opposite. Not recorded; the fixture runs record the host names (`docs/research/x509-oracle.md`).
- A target, `-untrusted` or `-trusted` file the process may not read: the message has no reason after the name, as for the key commands (`docs/research/cli-keys.md`); not recorded, since it depends on who runs it.
- Pending, each with its reason in `pending.jsonl`: `-help` (its table lists options oxi-ssl does not implement); `-allow_proxy_certs` and the Suite B modes, which ADR 0012 places out; `-vfyopt` with an SM2 identifier; the three `-x509_strict` defects the extension views refuse without it; and the provider options. oxi-ssl refuses each option as an unknown option.
- `-show_chain` marks a certificate `(untrusted)` as `ChainCertificate::untrusted` says, below the first certificate the store supplied, the target included even when the store holds it; under `-partial_chain` a target the store holds is the trust anchor and nothing is marked (`verify-partial-chain-target-in-store`, `verify-partial-chain-untrusted-below-store`).

## Mutations

Each mutant is a change of one place in `crates/oxi-ssl-cli/src/commands/verify.rs` or `opts.rs` (one, `CRLfile ranks first`, moves the `-CRLfile` CRLs after `-CAstore`, two edits): an option made to do nothing or something else, a printed form changed, or a load message or exit rule changed. After a control run of the unchanged tree matched all 297 recorded verify cases, each mutant was built and the 297 cases replayed as `corpus.rs` replays them; a mutant counts as killed by the first case whose exit status, stdout or stderr no longer matches the recording. All 112 are killed. Three survived a first run and got a case each: `policy names` (`verify-policy-print-named-policy`), `CAfile must hold a certificate` (`verify-cafile-without-certificate`), and `crl_check keeps -crl_check_all` (the order cases moved to a revoked intermediate, where the two modes differ). `-no-CAstore` does nothing in oxi-ssl, which has no default store, so its mutant removes the option from the table. The harness is a script outside the repository (it builds the tree once per mutant and restores each file); the table below is its output.

| Group | Mutants | Killed |
|---|---|---|
| Options (one or more per option wired) | 46 | 46 |
| Output forms | 28 | 28 |
| Load messages and exit rules | 38 | 38 |

- Options (one or more per option wired): `nameopt` by verify-nameopt-accumulates; `trusted` by verify-crl-trusted-reads-no-crls; `CAfile` by verify-all-expired; `CApath` by verify-capath-last-wins; `CAstore` by verify-castore-der; `no-CAfile` by verify-no-default-file; `no-CApath` by verify-no-default-dir; `untrusted` by verify-all-expired; `show_chain` by verify-crl-basic-good-all; `policy` by verify-explicit-policy-print; `purpose` by verify-purpose-and-critical; `verify_name` by verify-verify-name; `verify_name default` by verify-verify-name-default-keeps-purpose; `verify_depth` by verify-depth-minus-zero; `auth_level` by verify-auth-level-high; `attime` by verify-attime-largest; `verify_hostname` by verify-hostname-mismatch-expired; `verify_hostname empty` by verify-hostname-empty-clears; `verify_email` by verify-email-mismatch; `verify_ip` by verify-ip-mismatch; `identity order` by verify-identities-email-before-ip; `ignore_critical` by verify-crl-crit-ignore-critical-all-ignore-critical; `policy_check` by verify-policy-print-check; `explicit_policy` by verify-explicit-policy-expired; `inhibit_any` by verify-policy-inhibit-any; `inhibit_any turns policies on` by verify-policy-print-inhibit-any; `inhibit_map` by verify-policy-inhibit-map; `policy_print` by verify-explicit-policy-print; `check_ss_sig` by verify-check-ss-sig-root-without-cert-sign; `partial_chain` by verify-show-chain-partial; `verbose` by verify-verbose; `issuer_checks` by verify-deprecated-flags; `trusted_first` by verify-deprecated-flags; `no_alt_chains` by verify-deprecated-flags; `no-CAstore` by verify-cafile-replaces-default-file; `CApath must be a folder` by verify-capath-checked-where-it-stands; `nonneg refuses negatives` by verify-auth-level-negative; `intmax parses` by verify-attime-bad-hex; `Negative message` by verify-auth-level-negative; `CRLfile` by verify-crl-basic-good-all; `crl_check` by verify-crl-basic-leaf-revoked-target; `crl_check keeps -crl_check_all` by verify-crl-check-all-then-check; `crl_check_all` by verify-crl-basic-int-revoked-all; `use_deltas` by verify-crl-delta-base-and-delta-all-use-deltas; `extended_crl` by verify-crl-reasons-all-listed-all-extended-crl; `no_check_time` by verify-crl-time-no-check-time-all-no-check-time.
- Output forms: `OK line` by verify-auth-level-low; `failure line` by verify-all-expired; `subject line` by verify-all-expired; `error line` by verify-all-expired; `43 block` by verify-explicit-policy-expired; `43 has no subject` by verify-explicit-policy-expired; `policy_print needs a policy option` by verify-policy-print-without-policy-option; `policy_print only without errors` by verify-policy-print-only-without-errors; `Require explicit` by verify-explicit-policy-expired; `empty set` by verify-explicit-policy-expired; `policy line` by verify-explicit-policy-print; `criticality` by verify-explicit-policy-print; `no qualifiers` by verify-explicit-policy-print; `CPS` by verify-policy-print-qualifiers; `user notice` by verify-policy-print-qualifiers; `organization` by verify-policy-print-qualifiers; `Numbers` by verify-policy-print-qualifiers; `Number` by verify-policy-print-unknown-qualifier; `explicit text` by verify-policy-print-qualifiers; `C string` by verify-policy-print-unknown-qualifier; `unknown qualifier` by verify-policy-print-unknown-qualifier; `policy names` by verify-policy-print-named-policy; `Chain line` by verify-crl-basic-good-all; `depth line` by verify-crl-basic-good-all; `untrusted mark` by verify-crl-basic-good-all; `origin rule` by verify-crl-basic-good-all; `name context` by verify-nameopt-compat-error; `chain only with -show_chain` by verify-auth-level-low.
- Load messages and exit rules: `exit 2` by verify-all-expired; `stdin without files` by verify-stdin-empty; `next file checked` by verify-explicit-policy-twice; `Continuation::Verify` by verify-all-expired; `certificate file` by verify-empty-name; `stdin name` by verify-stdin-show-chain; `<stdin> name` by verify-stdin-empty; `DER targets` by verify-files-that-do-not-load; `open message` by verify-crl-file-loads-where-it-stands; `decode message` by verify-empty; `folder holds nothing` by verify-crl-file-folder; `untrusted decode check` by verify-untrusted-empty; `untrusted what` by verify-untrusted-before-cafile; `trusted decode check` by verify-trusted-without-certificate; `conflict check` by verify-cafile-with-trusted; `conflict message` by verify-cafile-with-trusted; `CAfile must hold a certificate or CRL` by verify-cafile-before-castore; `CAfile counts its CRLs` by verify-crl-cafile-only-crls; `CAstore reads CRLs` by verify-crl-castore-reads-crls; `trusted reads no CRLs` by verify-crl-trusted-reads-no-crls; `CRLfile message` by verify-crl-file-certificate; `CRLfile must hold a CRL` by verify-crl-file-certificate; `CRLfile reads URIs` by verify-crl-file-uri; `CRLfile ranks first` by verify-crl-sources-crlfile-before-cafile-all; `CAfile message` by verify-cafile-before-castore; `default file` by verify-default-file; `SSL_CERT_FILE` by verify-default-file; `SSL_CERT_DIR` by verify-default-dir; `CAstore message` by verify-castore-missing; `CAstore folder` by verify-castore-folder; `file URI` by verify-castore-file-uri; `untrusted reads URIs` by verify-untrusted-file-uri; `refused identity exits 1` by verify-email-refused; `refused nameopt exits 1` by verify-nameopt-refused-after-good; `Invalid purpose` by verify-crl-file-after-purpose; `Invalid Policy` by verify-policy-refused; `Invalid verify name` by verify-verify-name-refused; `time clamp` by verify-attime-largest.
