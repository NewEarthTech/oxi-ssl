# 0012: Where the commands and options outside the tiers go

Status: accepted (2026-12-07), amended (2026-12-11)

## Context

ADR 0008 put tiers 1 to 3 in 1.0 and tier 4 after it. The tiers name protocols, algorithms, and some commands, but `openssl` 4.1.1 has commands and options they do not name. The release audit of 2026-12-07, at 318689d5, found 25 commands in no tier, DSA's three among them. It also found 135 recorded command lines that differ from 4.1.1 in a way only a ruling can settle:

- 34 on providers;
- 17 on SSL_CONF settings;
- 12 on renegotiation;
- 10 on Suite B;
- 10 on cipher suites oxi-ssl lacks;
- 9 on compression;
- 7 each on debug dumps and SRP;
- 6 each on raw public keys and asynchronous I/O;
- 17 on smaller topics.

The definition of done asks that everything in scope pass conformance, so each item needs a place: in 1.0, after 1.0, or out.

Three tests place an item:

- **Out:** it is insecure, withdrawn, or replaced by a later standard, or it configures, describes, or tests OpenSSL's own machinery rather than doing cryptography.
- **After 1.0:** it is current and useful but large, or it needs a dependency that ADR 0003 does not admit.
- **In 1.0:** it is small, common in scripts, and built on libraries oxi-ssl already has.

## Decision

### Commands

1. **In 1.0:** `asn1parse`, `ec`, `ecparam`, `genrsa`, `passwd`, `pkcs8`, `prime`, `rehash`, and `rsa`. `pkeyparam` reads and writes EC parameters along with `ecparam`.
2. **After 1.0:** `ca`, `speed`, and `s_time`.
3. **Out:**
   - `dsa`, `dsaparam`, and `gendsa`, with DSA itself. FIPS 186-5 no longer approves DSA for signing.
   - `rsautl`, which OpenSSL 3.0 deprecated in favor of `pkeyutl`.
   - `nseq` and `spkac`, Netscape formats that no current software produces.
   - `srp`, with SRP below.
   - `configutl`, `errstr`, `fipsinstall`, `info`, `skeyutl`, and `storeutl`. They work on OpenSSL's own machinery: its configuration files, error codes, FIPS module, build directories, opaque key objects, and stores.

### Protocols and options

4. **Out, as insecure, withdrawn, or replaced:**
   - TLS 1.0 and 1.1 (RFC 8996).
   - TLS compression (RFC 7457 §2.6). TLS 1.3 removed it.
   - Renegotiation (RFC 7457 §2.10). oxi-ssl never renegotiates. `-no_renegotiation`, `-no_resumption_on_reneg`, and `-no_legacy_server_connect` only forbid what oxi-ssl never does, so they are accepted and change nothing. `-legacy_renegotiation`, `-client_renegotiation`, and `-legacy_server_connect` are refused.
   - SRP (RFC 5054) and its cipher suites.
   - Suite B, whose RFCs RFC 8423 moved to Historic, with its `-suiteB_*` options.
   - NPN, replaced by ALPN (RFC 7301).
   - The NULL, DSS, ARIA, and Camellia TLS cipher suites. The ARIA and Camellia block ciphers stay in tier 3 for `enc` and CMS.
   - Explicit EC parameters, which RFC 5480 §2.1.1 forbids in certificates.
   - Custom DH parameters in TLS (`s_server -dhparam`). The RFC 7919 groups serve DHE.
   - Proxy certificates (RFC 3820).
   - `-debug_broken_protocol` and `-nbio_test`, which exist to test OpenSSL.
   - `-async`, which drives OpenSSL's asynchronous engines.
   - The `-debug` of `s_client`, `s_server`, `dgst`, and `enc`, and `-state`. They print OpenSSL's buffer addresses and state-machine names.
   - The `ssl_conf` module of `openssl.cnf`, and `-ssl_config`, which names one of its sections. The command line sets the same things.
5. **After 1.0:**
   - DANE.
   - Raw public keys (RFC 7250).
   - Certificate compression (RFC 8879) and CMS CompressedData. Both need a compressor that ADR 0003 does not provide. `-no_tx_cert_comp` and `-no_rx_cert_comp` turn off what oxi-ssl lacks, so they are accepted and change nothing.
   - Curves beyond P-256, P-384, P-521, X25519, and X448, as one unit for keys, ECDSA, ECDH, and TLS: secp256k1, P-224, the brainpool curves with their TLS 1.3 groups, and the rest of OpenSSL's list.
   - `-trace` and `-tlsextdebug`, which print protocol messages and extensions.
6. **In 1.0, beside the commands:**
   - The SSL_CONF settings with a meaning on the wire:
     - `-serverpref`, `-prioritize_chacha`, and `-client_sigalgs`;
     - `-no_ca_names`, `-no_dhe`, `-no_resume_ephemeral`, and `-strict`.
   - `-bugs`, accepted and changing nothing. In 4.1.1 it sets SSL_OP_ALL, whose workarounds serve an early CryptoPro (GOST) draft, a TLS 1.0 countermeasure, and Safari on OS X 10.8. None of those applies to oxi-ssl's TLS.
   - `-named_curve`, accepted and changing nothing. Its man page limits it to TLS 1.0 and 1.1.
   - `-nbio`. The sans-I/O core (ADR 0009) runs over a non-blocking socket as it does over a blocking one.
   - `enc -null`, which copies its input.
   - `-x509_strict` in `cms -verify`, with the same option of `verify`.
   - Providers. oxi-ssl has one fixed set of algorithms, those of OpenSSL's default provider.
     - `-provider default`, `-provider base`, and `-provider-path` are accepted and change nothing.
     - Refused: any other provider (the legacy provider is tier 4), `-provparam`, and a `-propquery` other than the empty query.
     - Refused: `enc`'s opaque-key options (`-skeyopt`, `-skeymgmt`, `-skeyuri`) and `-storepass`, with `skeyutl`.

## Consequences

- Each pending corpus line that this ADR places out or after 1.0 takes a reason naming this ADR. Each line it places in 1.0 joins the punch list in `docs/ROADMAP.md`, and stays a gap until the work lands.
- `ciphers`, `list`, `ecparam -list_curves`, and `help` list what oxi-ssl has, so their output differs from 4.1.1's by design.
- An option that is "accepted and changes nothing" must leave the recorded output identical to 4.1.1's. If it does not, it gets a pending line with its reason.
- As with the tiers (ADR 0008), moving an item needs a new ADR.

## Amendment, 2026-12-11

The release audit of 2026-12-10, at eb9ad333, found that the providers bullet of item 6 had been read another way since the second leftovers bundle (decision row 342 in `docs/audit/decisions.tsv`), and that 13 recorded lines differed from 4.1.1 under either reading. This amendment states the reading. It supersedes the line of item 6 that refuses `-provparam` and every `-propquery` but the empty query.

### Providers

- `-provider default`, `-provider base`, and `-provider-path` are accepted. Named without `-provider default`, `-provider base` makes a command fail where 4.1.1 fails with its base provider alone. That provider reads only unencrypted PKCS#8 keys of RSA, RSA-PSS, EC, X25519, X448, DH, and DHX, loads no certificate's public key, and fetches no algorithm, SHA-1 and MD5 included. Every command that takes `-provider` follows it, and `crates/oxi-ssl-conformance/tests/cli_base_provider.rs` runs each one under it against 4.1.1.
- Any other provider is refused.
- A valid `-provparam` is accepted. One without `=`, or one that names a provider other than `default`, is refused with 4.1.1's line.
- A `-propquery` is read by property(7)'s grammar against the default provider's properties. Its algorithms carry `provider=default`; its decoders, encoders, and file store carry `fips=yes` beside it, as `list -decoders -verbose` shows. A command refuses the query exactly where 4.1.1 fails its fetch, with 4.1.1's lines and exit code, and accepts it where 4.1.1 goes on, warnings included:
  - a query that matches no decoder keeps the key, certificate, and CRL files a command reads through its store from opening, with 4.1.1's `Could not open file or uri` line and no reason after it;
  - a query that matches no algorithm keeps a digest, cipher, MAC, KDF, signature, or key exchange from starting, so `verify` fails the first signature of a chain with error 7, `cms -verify` and `smime -verify` fail, and `req` warns that a request's self-signature does not match and goes on;
  - a `properties` key or MAC parameter is read the same way.
- Lists show what oxi-ssl has.
- Still refused: `enc`'s opaque-key options (`-skeyopt`, `-skeymgmt`, `-skeyuri`) and `-storepass`, with `skeyutl`.

### `list`

- **Out:** `-decoders`, `-encoders`, `-key-managers`, `-providers`, `-random-instances`, `-random-generators`, `-skey-managers`, `-store-loaders`, `-public-key-methods`, and `-disabled`. They describe OpenSSL's provider machinery and build configuration, which oxi-ssl does not have.
- **In 1.0:** `-objects`, `-cipher-commands`, `-tls-signature-algorithms`, `-verbose`, `-all-algorithms`, `-asymcipher-algorithms`, and `-options`, as lists of what oxi-ssl has.
