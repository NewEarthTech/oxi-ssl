# Fuzz coverage: every parser and the target that calls it

The roadmap calls oxi-ssl stable only when every parser has a fuzz target that runs for one CPU hour with no panic, hang, or out-of-memory (docs/adr/0010-fuzzing-in-safe-rust.md). This note lists every parser of input a user or a peer controls, names the targets whose replay calls it, and records each target's CPU hour with the commit it ran at.

## What counts as a parser

A parser here is code that reads an encoded form a user or a peer chose into a value: DER, BER, PEM, base64, TLS's wire format, a text grammar (configuration files, `-subj` names, cipher strings, option values), a signature's encoding, or the padding a decryption leaves. The table names each by the function where its reading starts. Four kinds of code are left out, each with what covers it:

- A function that only picks a PEM block, or passes default options, and calls a reader the table lists, such as `PrivateKey::from_sec1_pem`, `from_pkcs1_pem`, `from_encrypted_der`, and `Config::load`: it reads nothing itself, so its row is the reader's.
- Code that moves bytes and parses none: `oxi_ssl_tls::Stream`, `Connection::read`, the CLI's `Stdin`, and the readers of password sources once `Source::parse` has named them.
- Printers: `certtext`, `net::msg`, and the `-text` output print what a parser already read.
- Fixed-length conversions with no structure: `TrafficSecret::from_bytes` and `MasterSecret::from_bytes`, which check a length, `Uint::from_be_bytes`, and KEM ciphertexts, whose only check is their length.

Name lookups (`from_name` on each registry) compare text with a table, but the text comes from command lines, so they are one family in the table, and `values` reads every one back.

There are no index files: oxi-ssl has no `ca` command. The serial file `x509 -CAserial` reads is the one CLI input no target can feed fuzzed bytes to, since a target's files are fixtures; its reader takes leading hex digits and pairs them, and `cli-commands` runs it on `x509/ca.srl`.

## How reach was measured

`scripts/fuzz-reach.py` builds the fuzzer as `scripts/fuzz.sh` does, with coverage instrumentation, replays each target's seed files, its committed corpus, and the corpus its CPU hour kept, merges the raw profiles, and counts the calls of every function from `llvm-cov export`. A target reaches a parser when that replay calls the parser's function at least once; linking the parser is not enough. `scripts/fuzz-parsers.tsv` names each parser's file and a piece of its function's name, and the script prints the table below from it:

```
scripts/fuzz-reach.py --runs ~/.cache/oxi-ssl-fuzz-cpu-hours ... > table.md
```

A count is calls over that replay, not over the hour: it shows that the target reaches the parser, and roughly how often, not how hard the hour pressed on it.

## The parsers

Of the 103 parsers, 67 were called by targets that existed at 5700aec4, and the other 36 by this unit's new targets and seeds; every one is called by at least one target. The section "Still uncovered" lists the input-reading code outside the table that no target feeds.

| Crate | Parser | Input | Targets that call it (calls) |
|---|---|---|---|
| asn1 | DER reader, every primitive | DER from a file or a peer | `crl` (1,084,676), `cli-commands` (386,914), `certificate` (53,458), `request` (38,553), `cms` (33,265), `revocation` (21,273), `cli-verify` (11,337), `pkcs12` (9,543), `ocsp` (9,034), `tls12-server` (8,736), `tls12-client` (8,236), `tls-server` (6,983), `tls-client` (3,921), `saved-session` (3,007), `session-file` (1,760), `private-key` (1,503), `encrypted-key` (1,472), `public-key` (1,317), `values` (860), `config` (460), `cli-opts` (259), `der` (138), `ber` (137), `dh-params` (131) |
| asn1 | BER to DER | BER from a file | `cli-commands` (9,111), `cms` (8,304), `ocsp` (4,269), `request` (1,575), `cli-opts` (951), `revocation` (883), `crl` (878), `pkcs12` (837), `tls12-client` (789), `tls12-server` (781), `private-key` (726), `public-key` (602), `encrypted-key` (581), `dh-params` (484), `tls-server` (437), `certificate` (293), `cli-verify` (209), `tls-client` (171), `ber` (114) |
| asn1 | dotted object identifiers | text of options and configuration files | `values` (136,404), `config` (560), `cli-commands` (267), `cli-opts` (39), `cli-verify` (33) |
| pem | PEM blocks (decode, decode_all) | PEM text | `cli-commands` (20,904), `crl` (924), `cli-verify` (917), `certificate` (445), `cli-opts` (163), `pem` (28) |
| pem | PEM by label (decode_labeled) | PEM text | `crl` (2,735), `request` (1,547), `cms` (1,108), `certificate` (840), `private-key` (809), `cli-commands` (622), `dh-params` (562), `public-key` (527), `saved-session` (475), `encrypted-key` (434), `session-file` (337), `cli-verify` (326), `pem` (200), `revocation` (20), `ocsp` (8) |
| pem | base64 | PEM bodies | `cli-commands` (22,732), `crl` (1,957), `cli-verify` (1,080), `request` (765), `cms` (554), `certificate` (533), `encrypted-key` (174), `private-key` (163), `cli-opts` (151), `pem` (103), `dh-params` (96), `saved-session` (93), `public-key` (62), `session-file` (46), `revocation` (10), `ocsp` (4) |
| bignum | decimal and hexadecimal numbers | text | `values` (68,333) |
| x509 | Certificate (DER, PEM, PEM bundles) | files, peers' Certificate messages | `cli-commands` (20,704), `cms` (1,935), `certificate` (964), `tls12-server` (687), `tls-server` (657), `cli-verify` (639), `tls12-client` (624), `ocsp` (412), `tls-client` (405), `saved-session` (214), `session-file` (182), `crl` (36), `revocation` (10) |
| x509 | Name | certificates, requests, CRLs | `cli-commands` (43,033), `certificate` (15,060), `cms` (7,256), `crl` (3,685), `request` (2,355), `cli-verify` (1,409), `ocsp` (1,297), `tls12-server` (1,189), `tls-server` (1,108), `revocation` (1,107), `tls12-client` (1,071), `values` (732), `tls-client` (597), `saved-session` (250), `session-file` (196) |
| x509 | extension values | certificates, requests, CRLs | `revocation` (12,782), `cli-commands` (11,804), `request` (5,572), `crl` (4,593), `certificate` (2,086), `cli-verify` (2,066), `ocsp` (640), `cms` (27) |
| x509 | GeneralName | extensions | `cli-commands` (8,096), `request` (2,726), `revocation` (961), `certificate` (900), `crl` (328), `ocsp` (316), `cli-verify` (138) |
| x509 | Time | certificates, CRLs | `cli-commands` (41,554), `crl` (30,410), `cms` (3,847), `revocation` (2,793), `cli-verify` (1,621), `certificate` (1,475), `tls12-server` (1,188), `tls-server` (1,095), `tls12-client` (1,070), `ocsp` (693), `tls-client` (578), `saved-session` (234), `session-file` (189) |
| x509 | AlgorithmIdentifier | signatures and keys | `cli-commands` (83,705), `crl` (20,199), `certificate` (18,766), `cms` (8,110), `revocation` (6,809), `request` (5,596), `cli-verify` (3,400), `tls12-server` (2,576), `tls-server` (2,450), `tls12-client` (2,332), `ocsp` (2,127), `tls-client` (1,438), `saved-session` (731), `session-file` (590) |
| x509 | CertificateRequest | files | `request` (1,877), `cli-commands` (125) |
| x509 | CertificateRevocationList | files | `crl` (9,151), `revocation` (3,588), `cli-verify` (439), `cli-commands` (202), `cms` (150) |
| x509 | -nameopt (NameFlags, NameOptions) | command lines | `values` (1,969,532), `cli-commands` (745), `cli-verify` (82) |
| x509 | IP addresses | command lines, certificates | `values` (34,085), `cli-verify` (12), `cli-commands` (8) |
| x509 | attribute names (object_by_name) | configuration files, -subj | `values` (91,553,776), `config` (436,342), `cli-commands` (318,403) |
| x509 | purpose names | command lines | `values` (374,717), `cli-verify` (183), `cli-commands` (95) |
| pkcs | PrivateKey (PKCS #8, SEC1, PKCS #1) | key files | `private-key` (726), `tls12-client` (140), `tls12-server` (132), `encrypted-key` (61), `ocsp` (2) |
| pkcs | SEC1 ECPrivateKey | key files | `cli-commands` (1,235), `cli-opts` (163) |
| pkcs | PKCS #1 RSAPrivateKey | key files | `cli-commands` (1,224), `cli-opts` (163) |
| pkcs | encrypted PrivateKey | key files | `encrypted-key` (514), `cli-commands` (68) |
| pkcs | PublicKey (SPKI, PKCS #1) | key files, certificates | `request` (1,575), `cli-commands` (1,176), `revocation` (687), `tls12-server` (649), `tls12-client` (649), `public-key` (602), `tls-server` (437), `crl` (320), `certificate` (293), `cms` (262), `cli-verify` (209), `tls-client` (171), `ocsp` (142), `cli-opts` (102) |
| pkcs | PrivateKeyInfo | key files | `cli-commands` (2,090), `private-key` (1,629), `cli-opts` (292), `pkcs12` (178), `encrypted-key` (172), `tls12-client` (140), `tls12-server` (132), `ocsp` (2) |
| pkcs | SubjectPublicKeyInfo | key files, certificates | `cli-commands` (46,753), `revocation` (13,227), `request` (4,733), `cms` (4,021), `cli-verify` (3,705), `tls12-server` (1,735), `certificate` (1,691), `tls12-client` (1,627), `tls-server` (1,443), `public-key` (1,319), `ocsp` (1,311), `tls-client` (659), `crl` (392), `saved-session` (176), `session-file` (126), `cli-opts` (55) |
| pkcs | EncryptedPrivateKeyInfo, PBES2 parameters | key files | `encrypted-key` (651), `pkcs12` (388), `cli-commands` (184), `cli-opts` (4) |
| pkcs | EncryptedPrivateKeyInfo::ber_to_der, OpenSSL's key wrap parameters | key files, PKCS #12 files | `cli-commands` (2,499), `encrypted-key` (670), `pkcs12` (377), `cli-opts` (324), `traditional-pem` (252), `wrap-ber` (165), `ms-blob` (12) |
| pkcs | DhParameters (PKCS #3, X9.42) | parameter files | `dh-params` (484), `cli-commands` (99) |
| pkcs | PKCS #12 PFX | files | `pkcs12` (369) |
| pkcs | PKCS #12 bags | files | `pkcs12` (94) |
| pkcs | ML key format lists | -provparam values | `values` (34,072), `cli-opts` (10), `cli-commands` (9) |
| pkey | ML-KEM encapsulation key | peers' key shares, keys | `private-key` (35), `public-key` (18), `cli-commands` (16), `request` (10), `cli-opts` (10), `certificate` (5), `ocsp` (2), `cms` (2) |
| pkey | ML-DSA public key | certificates, keys | `request` (141), `certificate` (50), `cli-commands` (41), `cms` (31), `public-key` (20), `cli-verify` (17), `crl` (14), `cli-opts` (14), `ocsp` (3) |
| pkey | SLH-DSA public key | certificates, keys | `request` (215), `cli-commands` (79), `cms` (60), `public-key` (53), `cli-opts` (30), `certificate` (30), `private-key` (17), `crl` (10), `ocsp` (5) |
| pkey | X25519 public key | peers' key shares, keys | `tls-client` (814), `tls-server` (702), `tls12-server` (281), `tls12-client` (219), `request` (8), `public-key` (8), `cli-commands` (5), `cli-opts` (2), `ocsp` (1), `cms` (1), `certificate` (1) |
| pkey | X448 public key | peers' key shares, keys | `public-key` (4), `cli-opts` (4), `cli-commands` (1), `certificate` (1) |
| pkey | Ed25519 public key | certificates, keys | `revocation` (687), `tls-server` (428), `cli-commands` (427), `request` (413), `tls12-server` (245), `tls12-client` (192), `cli-verify` (192), `tls-client` (160), `crl` (154), `cms` (36), `ocsp` (27), `certificate` (14), `public-key` (8), `cli-opts` (6) |
| pkey | Ed448 public key | certificates, keys | `cli-commands` (177), `request` (40), `crl` (16), `public-key` (8), `certificate` (8), `cms` (4), `cli-opts` (2) |
| pkey | EC points (SEC1) | peers' key shares, certificates | `tls12-client` (465), `tls12-server` (438), `request` (378), `cli-commands` (329), `cms` (204), `certificate` (157), `crl` (104), `public-key` (99), `ocsp` (74), `cli-opts` (58), `encrypted-key` (50), `private-key` (49), `tls-client` (3) |
| pkey | ECDSA signature | signatures | `tls12-server` (89), `tls12-client` (74), `certificate` (70), `request` (63), `crl` (52), `cms` (50), `cli-commands` (37), `ocsp` (25), `cli-opts` (3) |
| pkey | DH public value | peers' key exchange, keys | `tls12-server` (54), `tls12-client` (35), `public-key` (18), `cli-commands` (16) |
| pkey | RSA OAEP decoding | ciphertexts | `cli-commands` (2) |
| pkey | RSA PKCS #1 v1.5 decryption block | ciphertexts | `tls12-client` (130), `tls12-server` (123), `cli-commands` (50) |
| symm | AES key unwrap (KW, KWP) | wrapped keys | `cms` (420), `key-wrap` (162), `cli-commands` (24) |
| cms | ContentInfo (CMS, PKCS #7) | messages | `cms` (2,226), `cli-commands` (659) |
| cms | attributes | messages | `cms` (91), `cli-commands` (2) |
| ocsp | OCSPRequest | requests | `ocsp` (882) |
| ocsp | OCSPResponse, BasicOCSPResponse | responses | `ocsp` (1,377) |
| tls | record deframer | peers | `tls-server` (65,545), `tls12-client` (44,394), `tls-client` (39,720), `tls12-server` (22,470), `tls-records` (1,944) |
| tls | record protection (open) | peers | `tls-server` (761), `tls-client` (558), `tls-records` (104) |
| tls | handshake messages, TLS 1.3 | peers | `tls-server` (2,764), `tls-client` (2,314), `tls12-server` (1,204), `tls12-client` (1,178) |
| tls | extensions | peers | `tls-server` (5,222), `tls-client` (4,889), `tls12-server` (3,414), `tls12-client` (2,365) |
| tls | HelloRetryRequest key_share and cookie | servers | `tls-client` (20) |
| tls | alerts | peers | `tls12-server` (137), `tls12-client` (88), `tls-server` (71), `tls-client` (61), `tls-records` (44) |
| tls | TLS 1.2 messages | peers | `tls12-client` (1,505), `tls12-server` (1,451) |
| tls | TLS 1.2 DHE ServerKeyExchange | servers | `tls12-server` (29), `tls12-client` (17) |
| tls | TLS 1.2 DHE public value | peers | `tls12-server` (54), `tls12-client` (35) |
| tls | tickets a server reads back | clients | `tls-server` (142), `tls12-server` (134), `tls-client` (114) |
| tls | session files (SavedSession, Ticket, Tls12Session) | files | `saved-session` (504) |
| cli | option parser | command lines | `cli-commands` (155,748), `cli-verify` (17,798), `cli-opts` (15,096) |
| cli | configuration files | files | `config` (710), `cli-commands` (33) |
| cli | extension sections (x509v3_config) | configuration files | `config` (6,739), `cli-commands` (945) |
| cli | distinguished names from sections | configuration files | `config` (368), `cli-commands` (30) |
| cli | -subj and -set_issuer | command lines | `values` (141,332), `cli-commands` (670) |
| cli | string_mask | configuration files | `values` (34,092) |
| cli | password sources | command lines | `values` (182,436), `cli-commands` (604), `cli-opts` (20) |
| cli | -pkeyopt values (split, hex, integers) | command lines | `values` (875,139), `cli-commands` (9,029), `cli-opts` (4,492) |
| cli | -kdfopt, -macopt, -pkeyopt parameters | command lines | `cli-commands` (12,112) |
| cli | key files (format detection, PEM and DER) | files, standard input | `cli-commands` (38,124), `cli-opts` (4,261) |
| cli | cipher strings (ciphers) | command lines | `cli-commands` (405) |
| cli | cipher strings, groups, sigalgs (s_client, s_server) | command lines | `values` (5,681,304) |
| cli | s_client and s_server shared options | command lines | `values` (14,138) |
| cli | host:port | command lines | `values` (34,083) |
| cli | s_server's ClientHello reader | peers | `tls-server` (484) |
| cli | session files (sess_id, -sess_in) | files | `session-file` (331), `cli-commands` (204) |
| cli | enc base64 | standard input, files | `cli-commands` (55,885) |
| cli | enc salt header and hex values | standard input, files | `cli-commands` (766) |
| cli | kdf options | command lines | `cli-commands` (252) |
| cli | mac options | command lines | `cli-commands` (266) |
| cli | req options and inputs | command lines, files | `cli-commands` (356) |
| cli | x509 options and inputs | command lines, files | `cli-commands` (5,577) |
| cli | x509 dates (-not_before, -not_after) | command lines | `cli-commands` (5,021) |
| cli | trust settings (TRUSTED CERTIFICATE) | files | `cli-commands` (41) |
| cli | crl options and inputs | command lines, files | `cli-commands` (283) |
| cli | cms and smime options | command lines | `cli-commands` (923) |
| cli | cms inputs (read_input, first_message) | files, standard input | `cli-commands` (886) |
| cli | pkcs7 and crl2pkcs7 inputs | files, standard input | `cli-commands` (77) |
| cli | dhparam options and inputs | command lines, files | `cli-commands` (136) |
| cli | pkeyparam options and inputs | command lines, files | `cli-commands` (51) |
| cli | sess_id options | command lines | `cli-commands` (230) |
| cli | rand count | command lines | `cli-commands` (102) |
| cli | verify inputs (CA files, CA paths, CRLs, purposes) | command lines, files | `cli-commands` (16,270), `cli-verify` (9,473) |
| cli | MIME (S/MIME messages) | files, standard input | `cli-commands` (228) |
| names | digest names | command lines | `values` (2,989,859), `cli-commands` (16,089), `cli-opts` (6,688) |
| names | MAC and KDF names | command lines | `values` (1,666,931), `cli-commands` (5,786) |
| names | PBES2 cipher and PRF names | command lines | `values` (1,362,707) |
| names | PKCS #12 PBE names | command lines | `values` (102,220) |
| names | DH group names | command lines | `values` (511,078) |
| names | TLS group, scheme, and suite names | command lines | `values` (749,642) |
| names | CMS cipher and key-wrap names | command lines | `values` (681,337), `cli-commands` (16) |
| pkey | ML-DSA signature hints | signatures | `request` (2,474), `cms` (1,684), `cli-commands` (1,255), `certificate` (979), `crl` (782), `cli-verify` (624), `cli-opts` (216) |
| pkey | RSA-PSS encoded message | signatures | `tls12-server` (15,520), `tls12-client` (11,868), `cli-commands` (8,814), `crl` (3,146), `request` (2,771), `certificate` (1,180), `cms` (984) |
| symm | CBC padding (PKCS #7) | decrypted messages | `cli-commands` (33), `cms` (6) |
| tls | TLS 1.2 CBC record padding and MAC | peers | `tls12-client` (156), `tls12-server` (147) |

## The hours

Every target's latest CPU hour, through `scripts/fuzz.sh <target> 3600`, with the commit it ran at. Loop 1's log is `~/.cache/oxi-ssl-fuzz-cpu-hours/run.log`, loops 2 and 3's `~/.cache/oxi-ssl-fuzz-cpu-hours-2/run.log`, and this unit's `~/.cache/oxi-ssl-fuzz-coverage-hours/run.log`, `run-a.log`, and `run-b.log`. Corpus and counters go from the seeds' to the hour's end; the counters' total is the build's, so counts compare only within a row.

| Target | Commit | CPU s | Wall s | Executions | Corpus | Counters | Crashes |
|---|---|---|---|---|---|---|---|
| `der` | f8bfbe03 | 3,600 | 4,914 | 123,272,310 | 116 to 178 | 301 to 401 of 20,160 | 0 |
| `ber` | f8bfbe03 | 3,600 | 5,051 | 466,381,680 | 26 to 78 | 301 to 381 of 20,160 | 0 |
| `pem` | f8bfbe03 | 3,601 | 4,811 | 2,022,143 | 19 to 28 | 133 to 148 of 20,160 | 0 |
| `certificate` | f8bfbe03 | 3,601 | 6,347 | 1,427,822 | 110 to 445 | 3,310 to 3,926 of 20,160 | 0 |
| `key-wrap` | f8bfbe03 | 3,600 | 5,625 | 35,041,305 | 21 to 25 | 279 to 284 of 20,160 | 0 |
| `encrypted-key` | f8bfbe03 | 3,601 | 3,911 | 4,064,279 | 79 to 241 | 2,568 to 2,939 of 20,160 | 0 |
| `cli-opts` | f8bfbe03 | 3,600 | 4,727 | 15,128,380 | 226 to 521 | 3,415 to 6,025 of 20,160 | 0 |
| `crl` | a3e52f3e | 3,601 | 4,074 | 1,626,059 | 291 to 589 | 3,527 to 4,174 of 30,641 | 0 |
| `revocation` | a3e52f3e | 3,601 | 4,803 | 8,568,920 | 396 to 666 | 1,615 to 2,175 of 30,641 | 0 |
| `dh-params` | 8bcebce7 | 3,606 | 3,757 | 2,086,981 | 153 to 163 | 2,077 to 2,104 of 34,913 | 0 |
| `cli-verify` | 8bcebce7 | 3,600 | 4,276 | 5,579,198 | 106 to 211 | 2,246 to 2,475 of 34,913 | 0 |
| `cms` | 8bcebce7 | 3,600 | 3,902 | 2,961,388 | 308 to 873 | 5,268 to 6,260 of 34,913 | 0 |
| `config` | 8bcebce7 | 3,600 | 4,193 | 337,686,312 | 556 to 638 | 672 to 790 of 34,913 | 0 |
| `pkcs12` | 8bcebce7 | 3,600 | 3,738 | 79,460,046 | 98 to 348 | 1,540 to 2,763 of 34,913 | 0 |
| `session-file` | 8bcebce7 | 3,600 | 4,097 | 97,276,946 | 14 to 265 | 530 to 901 of 34,913 | 0 |
| `private-key` | 8bcebce7 | 3,600 | 3,896 | 6,571,814 | 126 to 352 | 4,235 to 5,170 of 34,913 | 0 |
| `public-key` | 8bcebce7 | 3,600 | 3,705 | 52,884,962 | 72 to 279 | 2,273 to 3,092 of 34,913 | 0 |
| `ocsp` | 5700aec4 | 3,600 | 3,882 | 87,508,521 | 79 to 581 | 2,149 to 3,335 of 41,274 | 0 |
| `values` (new) | e1979513 | 3,600 | 3,956 | 28,820,666 | 4,682 to 4,714 | 882 to 1,000 of 41,714 | 0 |
| `cli-commands` (new) | e1979513 | 3,601 | 3,779 | 2,313,754 | 5,110 to 5,812 | 15,907 to 17,503 of 41,714 | 0 |
| `saved-session` (new) | e1979513 | 3,600 | 4,096 | 101,687,186 | 24 to 304 | 634 to 1,089 of 41,714 | 0 |
| `request` | e1979513 | 3,601 | 4,124 | 1,604,144 | 122 to 501 | 3,893 to 4,831 of 41,714 | 0 |
| `tls-client` (HelloRetryRequest seeds) | e1979513 | 3,600 | 3,707 | 2,262,832 | 12 to 241 | 2,869 to 3,778 of 41,714 | 0 |
| `tls12-client` (DHE suites) | e1979513 | 3,601 | 4,141 | 874,407 | 61 to 346 | 5,095 to 5,652 of 41,714 | 0 |
| `tls12-server` (DHE suites) | e1979513 | 3,601 | 4,047 | 522,313 | 61 to 303 | 5,143 to 6,040 of 41,714 | 0 |
| `tls-server` | 8bcebce7 | 3,600 | 4,253 | 2,431,519 | 9 to 304 | 2,561 to 4,111 of 34,913 | 0 |
| `tls-records` | f8bfbe03 | 3,600 | 6,463 | 45,585,532 | 30 to 75 | 417 to 478 of 20,160 | 0 |

`verifyrecover` and `dh-keygen` came with the pkeyutl and genpkey fix round, for `-verifyrecover`'s readers of a recovered block and for keys made on read DH parameters, and have run 600 CPU seconds each at 402148b7, not yet their hour: `verifyrecover` 56,086 executions in 655 s of wall time, its corpus 10 to 16 and 1,544 to 1,561 of 51,043 counters, every input signed with the RSA private operation; `dh-keygen` 143,540 executions in 612 s, its corpus 58 to 151 and 2,239 to 2,472 counters. Neither found a crash, a hang, or a mismatch.

Loop 3 was still running `tls-client` and `tls-records` at 8bcebce7 when this was written. The `tls-client` hour above, at e1979513, is the one with the HelloRetryRequest seeds, so it stands for that target either way.

The hours ran at five commits, and the parsers changed between them: loop 1's targets ran at f8bfbe03, and `certificate` has gained eleven extension views since. The roadmap's claim holds for a release only when every target runs its hour at that release's commit, in one loop.

## What the inventory changed

The first measurement, over the targets as they stood at 5700aec4 and the corpora of their last hours, found 36 of the 103 parsers in the table that no target called. Three new targets and two seed changes cover all 36:

- `values` (new) reads each argument of its input with the text parsers that options use, called directly: `-subj` names under both string masks and encodings, each written as DER and read back; `string_mask`; password sources; `host:port`; `s_client`'s and `s_server`'s `-cipher`, `-ciphersuites`, `-groups`, `-sigalgs`, and `-alpn` lists, each suite or scheme list written as names and read again, and their other shared options; `-nameopt`; IP addresses; dotted identifiers, printed and read again; decimal and hexadecimal numbers, accepted exactly when they are digits of the radix and read as `u128` reads them; `-pkeyopt` splits, hex, and integers; ML key format lists; and every registry of names, each name read back as the same value. Its seeds are the arguments of every recorded CLI case in `rust/app-cases/cases.jsonl` and 30 command lines for what no case gives.
- `cli-commands` (new) runs the 17 commands no other target runs (`ciphers`, `cms`, `crl`, `crl2pkcs7`, `dhparam`, `enc`, `kdf`, `mac`, `pkcs7`, `pkey`, `pkeyparam`, `pkeyutl`, `rand`, `req`, `sess_id`, `smime`, `x509`) in a sandbox of key, x509, session, enc, and CMS fixtures, with standard input from the input: arguments separated by NUL bytes, then four NUL bytes and the bytes standard input holds. Its seeds are the recorded cases of those commands, and each case that reads `-in` a fixture again with the fixture on standard input, 5,116 in all. It runs no command line whose cost the input sets beyond a fuzzing deadline: no key or parameter generation, no file a password protects (its iteration count is the file's), no `-pwri_password`, and no iteration count, Argon2 or scrypt cost, output length, or `rand` count above 2^16.
- `saved-session` (new) reads the library's session files, `SavedSession`, `Ticket`, and `Tls12Session`, from DER and PEM: the reader of the session's version agrees with `SavedSession`, and what it writes reads back and writes the same DER. `session-file` fuzzes the CLI's own reader of the same form, a separate parser.
- `tls-client` never read a HelloRetryRequest: its seeds came from a server that takes the client's X25519 share, so `read_selected_group`, `read_cookie`, and the client's second ClientHello never ran. Its seeds now hold the retries of a server that takes only P-256 and of one that starts every handshake with a cookie, each alone and followed by the server's reply to the second ClientHello (98ee3be8).
- `tls12-server` and `tls12-client` offered no DHE suite, so the DHE ServerKeyExchange reader and the check of the peer's DH value never ran. Their `SUITES` now hold DHE-RSA-AES128-GCM-SHA256 and DHE-PSK-AES256-CBC-SHA384 beside the ten others (98ee3be8).

Two existing targets had no clean hour: `ocsp` had never run one, and `request`'s hour at a3e52f3e found a round-trip mismatch (`CertificateRequestBuilder: read 134 bytes, wrote 136`) that 1942d7d5 fixed in the target.

## Planted defects

Each new or changed target was run with a defect planted in the parser it covers, in a build of the working tree, and the plant was taken out before anything was committed. The plant panics, or gives a wrong value, on input its target's seeds do not hold:

| Plant | Parser | Target | First found | Executions |
|---|---|---|---|---|
| 17 hexadecimal digits read as their first 16 | `Uint::from_str_radix_vartime` | `values` | 0.2 s, as text that is not digits accepted; 1.1 s, as a wrong value against `u128` | 512; 6,943 |
| panic on a `=` in a group's second place | `enc`'s base64 decoder, input on standard input | `cli-commands` | 139.5 s | 22,600 |
| panic on a 31-byte session ID | the session file reader | `saved-session` | 14.5 s | 120,348 |
| panic on an FFDHE prime whose top or bottom 64 bits are not all ones | the DHE ServerKeyExchange reader | `tls12-client` | 278.2 s | 47,369 |
| panic on a HelloRetryRequest group other than P-256 and X25519 | `read_selected_group` | `tls-client` | 19.8 s | 5,964 |

Two first plants found nothing in their runs, for reasons outside the targets: a panic on padding before a symbol in a base64 group sat on a path the decoder's state machine never takes, since it refuses a symbol after a pad before it decodes the group; and a panic on a DHE generator other than 2 keyed on one byte of a 1.5 KB flight, which 45,000 executions did not reach. The smoke runs found one hang, `rand -hex 2T`, which writes two terabytes as asked; the guard now reads `rand`'s size suffixes and `max` (de38ad64).

## Still uncovered

- `s_client`'s and `s_server`'s own option handling, and `s_server -www`'s reading of a request line: running either command opens sockets, which no target does. Their shared option values go through `net::options` and `net::names`, which `values` reads, and `s_server`'s ClientHello reader is `tls-server`'s.
- The serial file `x509 -CAserial` reads: `cli-commands` runs its reader, but only on fixtures, since a sandbox's files are not the input.
- A TLS 1.3 client's answer to a CertificateRequest after the handshake: its reader is the one `tls-client` calls in the handshake, but the targets' client does not offer post-handshake authentication, so the client refuses the message before reading it.
- Two units in flight add targets of their own: the CMS fix round's `mime` target for `mime::read`, which `cli-commands` already calls through `cms -smime` and `smime`, and OCSP part 2's for its HTTP request reading, which is not in this tree yet.
