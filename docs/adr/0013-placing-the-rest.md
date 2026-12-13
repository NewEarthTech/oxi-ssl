# 0013: Where the pending lines no ADR places go

Status: Accepted (2026-12-09), amended (2026-12-11, 2026-12-16)

## Context

ADR 0012 placed the commands and options outside the tiers that the release audit of 2026-12-07 found. Since then the units for enc's modes, PKCS #12's ciphers, OCSP over HTTPS, `pkeyutl` and `genpkey`, and `s_client` and `s_server` parts A and B have landed, and `rust/app-cases/pending.jsonl` holds 466 lines. 223 of them give a reason that names no ADR, no tier, and no work in progress. Most of those fall under a decision their reason does not cite; the rest no decision covers. Four items were also raised by name: the stitched AES-CBC-HMAC ciphers, `-security_debug`, `s_client -bind`, and `-crl_download` in `s_client` and `s_server`.

ADR 0012's three tests apply: out if insecure, withdrawn, replaced, or OpenSSL's own machinery; after 1.0 if current and useful but large or in need of a dependency ADR 0003 does not admit; in 1.0 if small, common in scripts, and built on libraries oxi-ssl already has.

## Decision

### The four items raised by name

1. **AES-CBC-HMAC-SHA1 and -SHA256**, at 128 and 256 bits. What 4.1.1 does with them:
   - `list -cipher-algorithms` lists all four under the default provider;
   - `enc`, `pkey`, and `pkcs8` refuse them as AEAD ciphers, as oxi-ssl does (`enc-aead-aes-128-cbc-hmac-sha1`);
   - `cms -encrypt`, `smime -encrypt`, `pkcs12 -keypbe`, and `req -cipher` fail: they have no object identifier and no PBES2 parameters;
   - `mac -cipher NAME CMAC` and `kdf -kdfopt cipher:NAME KRB5KDF` take them and give exactly AES-CBC's output: CMAC `97DD6E5A882CBD564C39AE7D1C5A31AA` under the key `00 01 ... 0f` for AES-128-CBC and both stitched names, and the same KRB5KDF key. oxi-ssl answers `MAC parameter error` and `KDF parameter error`;
   - `speed -evp` times them, and TLS 1.2's CBC suites use them inside the record layer, where the bytes are AES-CBC and HMAC, which oxi-ssl's TLS library writes already.

   Placed: **in 1.0, as names.** CMAC and KRB5KDF take the four names as their AES-CBC cipher, and `list -cipher-algorithms` lists them. No stitched implementation: no command shows one apart from `speed`, which ADR 0012 places after 1.0. Roadmap row 24 becomes this.
2. **`-security_debug` and `-security_debug_verbose`** of `s_client` and `s_server`. In one handshake between 4.1.1's own client and server, `-security_debug` prints 27 callback lines, each a refusal at the default level 2 of something oxi-ssl does not have: TLS 1.0 (13 lines), TLS 1.1 (11), and the SHA-1 signature schemes (3). `-security_debug_verbose` prints 238, its checks of OpenSSL's own lists. oxi-ssl has no security levels (`ciphers-s-all`).

   Placed: **out**, as OpenSSL's own machinery: the lines report a policy oxi-ssl does not have. Refused.
3. **`s_client -bind`.** Binding a TCP socket to a local address before it connects takes a socket call `std::net` does not offer: `TcpStream` has `connect` and `connect_timeout` only. The crates that offer it, such as socket2, call the operating system through `unsafe` code and are not in ADR 0003's list.

   Placed: **out while ADR 0003 stands.** Refused, as now.
4. **`-crl_download` in `s_client` and `s_server`.** `verify -crl_download` landed (56e13d95, 435f1f98) through `Revocation::crls` in oxi-ssl-x509 and the CLI's `http::fetch`. `s_client` and `s_server` verify their peer through the same CLI verification, and take `-CRL` and `-crl_check` already.

   Placed: **in 1.0.** It is small and built on what oxi-ssl has: hand the peer verification the downloading `Revocation` that `verify` uses.

### Lines an earlier decision already places

Their reasons should cite it. No new decision is needed.

| Lines | Count | Placed by |
|---|---|---|
| SM3 and SM4: digests, MACs, KDF digests, PBKDF2 PRFs, PBES2 and PEM ciphers | 11 | tier 4 (ADR 0008) |
| DTLS, QUIC, and DTLS-SRTP | 16 | tier 4 (ADR 0008) |
| Encrypted ClientHello | 14 | tier 4 (ADR 0008) |
| Certificate Transparency | 3 | tier 4 (ADR 0008) |
| The legacy provider's RC2, RC4, and DES, and `pkcs12 -legacy` | 11 | tier 4 (ADR 0008); ADR 0012 refuses every provider but default and base |
| Provider options and property queries | 29 | ADR 0012: `-provider default`, `base`, and `-provider-path` accepted, the rest refused; open as roadmap row 23 |
| Suite B | 7 | out (ADR 0012) |
| DSA | 2 | out (ADR 0012) |
| Explicit EC parameters | 2 | out (ADR 0012) |
| Curves beyond P-256, P-384, and P-521, the brainpool TLS groups among them | 7 | after 1.0 (ADR 0012) |
| CMS CompressedData | 1 | after 1.0 (ADR 0012) |
| `dgst -d` and `-debug` | 1 | out (ADR 0012) |
| `help`, the command lists of `-help`, `-h`, and `--help`, and the algorithm and cipher lists | 34 | ADR 0012's consequence: lists show what oxi-ssl has |
| Multi-prime RSA | 1 | in progress |

With them, the option tables (`CMD -help`, `help CMD`, and `list -options CMD`, 24 lines) join the lists. Each prints the options oxi-ssl has, so it differs from 4.1.1's while any option of the command is out or after 1.0.

### `s_client` and `s_server` lines that roadmap row 13 holds open

36 lines: the `-xcert` family (12), the separate chain and verify stores (14), the session cache options (4), `-serverinfo` (2), `-psk_session` with a SHA-384 suite (2), `-requestCAfile`, `-recv_max_early_data`, and stateful TLS 1.3 tickets (1 each). They are in 1.0 under the tiers, and open.

Changes among them:

- **Out:** `s_server -ext_cache`. It prints the lookups of an external session cache through a callback API only OpenSSL has.
- **After 1.0:** `-serverinfo`. It needs a custom-extension interface in the TLS library, and its file format of SERVERINFO blocks is OpenSSL's own.
- The rest stay in 1.0.

### Deliberate differences

oxi-ssl's behavior is chosen and stays. Each reason already gives its ground and takes the word "deliberate":

- CMS: no unauthenticated plaintext when a padding check or a key fails (`cms-decrypt-crafted-padding`, `cms-encrypteddata-decrypt-wrong-key`), and a stream written where 4.1.1 fails (`cms-sign-keyopt-stream`, `cms-sign-stream-empty`).
- Input refused that 4.1.1 misreads: integers such as `0x-1` (`pkeyutl-pkeyopt-odd-integer`), a blank line inside PEM base64 (`asn1parse-pem-blank-line`), ML-DSA-MU as an ECDSA digest (`dgst-ml-dsa-mu-sign-ec`), and the largest ulong `-validity_period` read without 4.1.1's spurious line (`ocsp-validity-period-ulong-max`).
- Bounds: RSA keys up to 16,384 bits (`genpkey-rsa-bits-16385`), the X9.42 KDF's 2^30-byte limit (`pkeyutl-dh-derive-x942-outlen-unallocatable`), and identifiers up to 127 contents octets (`asn1parse-genstr-oid-past-127-octets`), so a `const` can declare one.
- What the TLS library does: ChaCha20-Poly1305 first among the default TLS 1.3 suites (`ciphers-default`, `-default-s`, `-default-v`), no security levels (`ciphers-s-all`), and TLS1-PRF, HKDF, and SCRYPT as KDFs rather than key exchanges (`list-key-exchange-algorithms`).
- Files 4.1.1 writes that no reader takes: an RSA-PSS key under `RSA-PSS PRIVATE KEY` (`rsa-pss-key-traditional`), and AES-128-WRAP-PAD keyed from a salt read past its IV (`ec-cipher-wrap-pad-write`).
- `pkey-prompt-key-and-answer-on-stdin`: oxi-ssl reads a key from stdin to its end.

### Lines no decision places

- **DHKEM** (RFC 9180), the KEM of HPKE: `pkeyutl -encap` on X25519, X448, and EC keys, and the DHKEM rows of `list -kem-algorithms` (4 lines). Placed: **after 1.0 with HPKE**, tier 4 (ADR 0008).
- **PBES2 under OFB, CFB, CTR, and the AES key wraps** (`pkcs8-v2-aes-128-ofb`, `rsa-cipher-wrap-write`). enc's modes and the key wraps are in oxi-ssl-symm now, so PBES2 needs only their parameters. Placed: **in 1.0**, for reading and writing the files 4.1.1 writes.
- **CMS content under ARIA** (`cms-encrypt-aria`). ARIA-CBC is in oxi-ssl-symm. Placed: **in 1.0.**
- **`asn1parse -item` beyond `X509`, `X509_CRL`, and `CMS_ContentInfo`** (`asn1parse-item-unknown`, `asn1parse-item-integer`). The other names are OpenSSL's C type names, one printer each. Placed: **out**, as OpenSSL's own machinery.

## Consequences

- Each line this ADR places takes a reason naming it, and each line an earlier decision places takes a reason naming that decision.
- The items placed in 1.0 join `docs/ROADMAP.md`'s punch list: the stitched cipher names (row 24), `-crl_download` in `s_client` and `s_server` (row 25), PBES2 under the other modes and the key wraps (row 26), and CMS ARIA content (row 27).
- `-security_debug`, `-security_debug_verbose`, `-bind`, `-ext_cache`, and `asn1parse -item`'s other types stay refused, with this ADR as their reason.
- As with ADR 0008 and ADR 0012, moving an item needs a new ADR.

## Amendment, 2026-12-11

The release audit of 2026-12-10, at eb9ad333, checked this list against what both oracles do.

### Removed

- `dgst-mac-cmac`. Its sides were reversed: 4.1.1's `dgst -mac` computes CMAC, SipHash, and Poly1305, and oxi-ssl refused them. `dgst -mac` computes all three now, and the line is a recorded case.

### Ratified

Twenty lines added since this ADR extend its deliberate list. Each takes a reason naming this ADR.

- **DH parameters a key would be weak or meaningless on**, which `genpkey` refuses where 4.1.1 makes a key or spends minutes making parameters (8 lines, `docs/research/genpkey-params.md`): a generator `g` of 0, 1, or p−1 (`genpkey-paramfile-dh-g0`, `-g1`, `-gpm1`), `g` at or above `p` (`genpkey-paramfile-dh-g-above-p`), a negative private length (`genpkey-paramfile-dh-privlen-neg`), an invalid DHX `j` (`genpkey-paramfile-dhx-bad-j`), a `qbits` past 32 bits, which 4.1.1 cuts to its low 32 (`genpkey-genparam-dhx-qbits-4294967456`), and a `pbits` past 10,000, the largest prime a key is made on (`genpkey-genparam-dhx-pbits-10000`).
- **The read bound** (2 lines, `docs/research/cli-cms.md`): a stream that is not a regular file is read to 16 MiB and refused past it, where 4.1.1 reads `/dev/zero` as text, stops at its first zero byte, and goes on with no content (`cms-data-create-in-dev-zero`, `cms-verify-content-dev-zero`).
- **A recipient RFC 3211's block wrap cannot open** (`cms-encrypt-aria-cfb-pwri`): 4.1.1 writes a password recipient under ARIA in CFB, OFB, or CTR mode that it cannot unwrap itself; oxi-ssl refuses to write one.
- **Files 4.1.1 writes that no reader takes, and no plaintext after a failed check** (9 lines): AES content in CFB1 and CFB8 mode under identifiers that name 128-bit segments (`cms-encrypt-aes-cfb1`, `cms-encrypt-aes-cfb8`); a password recipient under AES or Camellia in CFB, OFB, or CTR mode (`cms-encrypt-aes-cfb-pwri`); content under the AES key wraps with an initial value written nowhere (`cms-encrypt-aes-wrap-pad`, `smime-encrypt-aes-wrap-pad`, `cms-encrypt-aes-wrap-whole-blocks`); content under RFC 3217's Triple-DES wrap that 4.1.1 writes as several wraps or reads as none (`cms-decrypt-des3-wrap-8192`, `cms-decrypt-des3-wrap-4080`); and a wrapped message whose checksum fails, which 4.1.1 decrypts to nothing and exit 0 (`cms-decrypt-des3-wrap-bad-checksum`).

### Added

- **The DSTU object identifiers in `list -objects`**: 4.1.1 prints the identifiers of `dstu4145be` and the ten DSTU curves, `uacurve0` to `uacurve9`, without their last arc, ending in a dot (`1.2.804.2.1.1.1.1.3.1.1.1.` and `1.2.804.2.1.1.1.1.3.1.1.2.`); oxi-ssl prints them whole. Deliberate: 4.1.1's identifiers are truncated, and oxi-ssl's are the full ones.

## Amendment, 2026-12-16

The work on `-provider base` found a difference no case or line recorded.

### Placed after 1.0

- **A key or certificate read from a PKCS #12 file outside the `pkcs12` command.** 4.1.1 loads keys and certificates through its store loader, which opens a PKCS #12 file with the `-passin` password, so `pkey -in`, `rsa -in`, and `pkeyutl -inkey` read the private key inside `keys/RSA-3P.p12`. oxi-ssl reads PKCS #12 in the `pkcs12` command, as 4.1.1 does, and its other commands report that they found no key (`pkey-in-p12`, `rsa-in-p12`, `pkeyutl-inkey-p12`). Matching it means the store loader's choice of key and certificate, its prompts, and its errors in every command that loads one. Placed: **after 1.0.**
