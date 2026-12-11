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

`scripts/fuzz-reach.py` builds the fuzzer as `scripts/fuzz.sh` does, with coverage instrumentation, replays each target's seed files, the seeds it makes itself (`oxi-ssl-fuzz seeds <target> --generated DIR` writes them out), its committed corpus, and with `--runs` the corpus a CPU hour kept, merges the raw profiles, and counts the calls of every function from `llvm-cov export`. A target reaches a parser when that replay calls the parser's function at least once; linking the parser is not enough. `scripts/fuzz-parsers.tsv` names each parser's file and a piece of its function's name, and the script prints the table below from it:

```
scripts/fuzz-reach.py --keep ~/.cache/oxi-ssl-fuzz-seeds-keep > table.md
```

The table below replays the seeds alone, with no `--runs`: it is what every release hour starts from. A count is calls over that replay, not over the hour: it shows that the target reaches the parser, and roughly how often, not how hard the hour pressed on it. A target with nothing to replay is reported as reaching nothing; before the generated seeds were replayed, the targets whose seeds are all generated (`tls-server`, `tls-client`, `tls12-server`, `tls12-client`, `key-wrap`, `cli-verify`, `revocation`, `verifyrecover`, `values`, `cli-commands`, `passwd`, and `asn1parse-oid`) crashed the script or showed only what an hour's corpus reached.

## The parsers

The table has 133 parsers, and the seeds alone reach every one, measured at a385772e. The first inventory, at 5700aec4, had 103, of which 36 no target called ("What the inventory changed"); the section "Seeds for every target" says what the seeds lacked at 1ae90ef3. The section "Still uncovered" lists the input-reading code outside the table that no target feeds.

| Crate | Parser | Input | Targets that call it (calls) |
|---|---|---|---|
| asn1 | DER reader, every primitive | DER from a file or a peer | `crl` (1,081,938), `cli-commands` (528,264), `cms` (24,790), `revocation` (17,947), `certificate` (16,778), `request` (7,803), `cli-verify` (7,577), `pkcs12` (5,409), `tls12-server` (3,902), `values` (3,700), `tls12-client` (3,439), `wrap-ber` (2,600), `ocsp` (1,955), `rehash` (1,794), `ocsp-responder` (1,774), `asn1parse` (1,502), `encrypted-key` (1,227), `saved-session` (962), `crl-answer` (680), `tls-server` (664), `tls-client` (565), `http-response` (510), `config` (454), `dh-keygen` (347), `session-file` (344), `private-key` (310), `traditional-pem` (286), `public-key` (272), `cli-opts` (239), `ber` (121), `der` (110), `dh-params` (99), `ms-blob` (20), `ocsp-index` (18), `verifyrecover` (2) |
| asn1 | BER to DER | BER from a file | `cli-commands` (13,744), `cms` (5,592), `revocation` (2,123), `crl` (1,986), `ocsp` (1,605), `traditional-pem` (816), `ocsp-responder` (800), `tls12-client` (584), `cli-opts` (552), `tls12-server` (546), `request` (359), `http-response` (300), `pkcs12` (298), `wrap-ber` (288), `encrypted-key` (287), `dh-params` (281), `private-key` (253), `dh-keygen` (249), `cli-verify` (239), `public-key` (178), `asn1parse` (171), `certificate` (110), `tls-server` (89), `tls-client` (75), `crl-answer` (65), `ber` (52), `ms-blob` (36), `rehash` (13), `verifyrecover` (1) |
| asn1 | dotted object identifiers | text of options and configuration files | `values` (302,809), `config` (538), `cli-commands` (242), `der` (159), `cli-verify` (19), `cli-opts` (5), `ocsp-index` (3) |
| pem | PEM blocks (decode, decode_all) | PEM text | `cli-commands` (27,108), `crl` (712), `cli-verify` (593), `rehash` (296), `traditional-pem` (168), `certificate` (110), `cli-opts` (99), `pem` (19), `ms-blob` (8) |
| pem | PEM by label (decode_labeled) | PEM text | `crl` (2,754), `cms` (746), `cli-commands` (574), `request` (358), `certificate` (350), `dh-params` (344), `private-key` (329), `cli-verify` (200), `encrypted-key` (162), `dh-keygen` (158), `pem` (150), `public-key` (106), `saved-session` (102), `session-file` (54), `revocation` (20), `ocsp-responder` (4), `ocsp` (4), `ocsp-index` (2) |
| pem | base64 | PEM bodies | `cli-commands` (32,912), `crl` (2,018), `cli-verify` (693), `cms` (373), `rehash` (304), `certificate` (240), `request` (179), `traditional-pem` (168), `private-key` (124), `dh-params` (95), `cli-opts` (93), `pem` (91), `encrypted-key` (67), `saved-session` (44), `public-key` (34), `dh-keygen` (33), `session-file` (26), `ocsp-responder` (24), `revocation` (10), `ocsp` (2), `ocsp-index` (1) |
| bignum | decimal and hexadecimal numbers | text | `values` (151,564) |
| x509 | Certificate (DER, PEM, PEM bundles) | files, peers' Certificate messages | `cli-commands` (28,333), `cms` (1,053), `cli-verify` (397), `certificate` (348), `tls12-server` (162), `tls12-client` (130), `rehash` (113), `asn1parse` (113), `ocsp-responder` (85), `ocsp` (67), `saved-session` (56), `tls-server` (32), `tls-client` (31), `http-response` (28), `session-file` (24), `crl` (24), `revocation` (10), `ocsp-index` (1) |
| x509 | Name | certificates, requests, CRLs | `cli-commands` (58,334), `certificate` (6,461), `cms` (6,326), `values` (3,568), `crl` (3,542), `cli-verify` (893), `revocation` (880), `request` (481), `tls12-server` (400), `tls12-client` (354), `asn1parse` (331), `rehash` (265), `ocsp` (263), `ocsp-responder` (254), `saved-session` (112), `tls-server` (100), `tls-client` (88), `http-response` (80), `crl-answer` (72), `session-file` (48), `ocsp-index` (2) |
| x509 | extension values | certificates, requests, CRLs | `cli-commands` (10,004), `revocation` (8,977), `crl` (2,759), `cli-verify` (1,358), `request` (892), `certificate` (684), `ocsp` (251), `cms` (20) |
| x509 | GeneralName | extensions | `cli-commands` (5,941), `revocation` (717), `request` (460), `crl` (287), `cli-verify` (92), `certificate` (92), `cms` (23), `ocsp-responder` (8), `ocsp` (4), `crl-answer` (2) |
| x509 | Time | certificates, CRLs | `cli-commands` (56,881), `crl` (29,053), `revocation` (2,427), `cms` (2,118), `crl-answer` (1,282), `cli-verify` (1,044), `certificate` (570), `tls12-server` (336), `rehash` (310), `tls12-client` (272), `ocsp-responder` (170), `asn1parse` (135), `ocsp` (134), `saved-session` (112), `tls-server` (94), `tls-client` (80), `http-response` (56), `session-file` (48), `ocsp-index` (2) |
| x509 | AlgorithmIdentifier | signatures and keys | `cli-commands` (114,276), `crl` (19,339), `certificate` (7,416), `revocation` (5,173), `cms` (4,546), `cli-verify` (2,176), `request` (1,002), `tls12-server` (672), `rehash` (670), `tls12-client` (544), `crl-answer` (428), `ocsp-responder` (424), `ocsp` (392), `asn1parse` (296), `saved-session` (224), `tls-server` (188), `tls-client` (160), `http-response` (138), `session-file` (96), `ocsp-index` (4) |
| x509 | CertificateRequest | files | `request` (416), `cli-commands` (119) |
| x509 | CertificateRevocationList | files | `crl` (8,756), `revocation` (2,562), `cli-verify` (294), `crl-answer` (210), `asn1parse` (151), `rehash` (105), `cli-commands` (103), `cms` (18) |
| x509 | -nameopt (NameFlags, NameOptions) | command lines | `values` (4,393,437), `cli-commands` (997), `cli-verify` (4) |
| x509 | IP addresses | command lines, certificates | `values` (75,691), `cli-verify` (5), `cli-commands` (3) |
| x509 | attribute names (object_by_name) | configuration files, -subj | `values` (205,619,366), `cli-commands` (353,040), `config` (321,097), `asn1parse-oid` (51,504), `cli-verify` (51,148), `ocsp-index` (10,749) |
| x509 | purpose names | command lines | `values` (832,297), `cli-verify` (150), `cli-commands` (92) |
| pkcs | PrivateKey (PKCS #8, SEC1, PKCS #1) | key files | `private-key` (253), `tls12-server` (82), `tls12-client` (82), `encrypted-key` (67), `dh-keygen` (46), `verifyrecover` (1), `ocsp-responder` (1), `ocsp` (1) |
| pkcs | SEC1 ECPrivateKey | key files | `cli-commands` (1,884), `traditional-pem` (262), `cli-opts` (98), `ms-blob` (8) |
| pkcs | PKCS #1 RSAPrivateKey | key files | `cli-commands` (1,874), `traditional-pem` (134), `cli-opts` (98), `ms-blob` (8) |
| pkcs | encrypted PrivateKey | key files | `encrypted-key` (287), `cli-commands` (105) |
| pkcs | PublicKey (SPKI, PKCS #1) | key files, certificates | `cli-commands` (1,863), `revocation` (681), `request` (359), `cms` (325), `tls12-server` (272), `tls12-client` (256), `crl` (192), `public-key` (178), `cli-verify` (167), `certificate` (110), `cli-opts` (49), `dh-keygen` (46), `ocsp-responder` (44), `tls-server` (41), `tls-client` (36), `ocsp` (18) |
| pkcs | PrivateKeyInfo | key files | `cli-commands` (2,832), `private-key` (465), `cli-opts` (166), `encrypted-key` (134), `pkcs12` (96), `tls12-server` (82), `tls12-client` (82), `dh-keygen` (46), `verifyrecover` (1), `ocsp-responder` (1), `ocsp` (1) |
| pkcs | SubjectPublicKeyInfo | key files, certificates | `cli-commands` (62,800), `revocation` (11,007), `cli-verify` (2,625), `cms` (2,431), `tls12-server` (1,608), `tls12-client` (1,346), `request` (1,077), `certificate` (680), `ocsp` (382), `public-key` (288), `crl` (240), `rehash` (230), `ocsp-responder` (214), `tls-server` (165), `tls-client` (144), `asn1parse` (132), `saved-session` (112), `http-response` (56), `session-file` (48), `dh-keygen` (46), `cli-opts` (28), `ocsp-index` (2) |
| pkcs | EncryptedPrivateKeyInfo, PBES2 parameters | key files | `encrypted-key` (249), `cli-commands` (149), `wrap-ber` (144), `pkcs12` (136) |
| pkcs | EncryptedPrivateKeyInfo::ber_to_der, OpenSSL's key wrap parameters | key files, PKCS #12 files | `cli-commands` (3,815), `traditional-pem` (252), `encrypted-key` (229), `cli-opts` (196), `wrap-ber` (165), `pkcs12` (149), `ms-blob` (16) |
| pkcs | DhParameters (PKCS #3, X9.42) | parameter files | `dh-params` (281), `dh-keygen` (157), `cli-commands` (90) |
| pkcs | PKCS #12 PFX | files | `pkcs12` (117), `cli-commands` (59), `traditional-pem` (24), `cli-opts` (7), `ms-blob` (4) |
| pkcs | PKCS #12 bags | files | `pkcs12` (34) |
| pkcs | ML key format lists | -provparam values | `values` (75,671), `cli-commands` (6), `cli-opts` (5) |
| pkcs | MSBLOB PRIVATEKEYBLOB | key files | `cli-commands` (67), `ms-blob` (34), `traditional-pem` (24), `cli-opts` (7) |
| pkcs | MSBLOB PUBLICKEYBLOB | key files | `ms-blob` (19), `cli-commands` (9), `cli-opts` (1) |
| pkcs | PVK files | key files | `cli-commands` (68), `ms-blob` (28), `traditional-pem` (24), `cli-opts` (8) |
| pkcs | traditional PEM headers (Proc-Type, DEK-Info) | key files | `traditional-pem` (3,060), `cli-commands` (244) |
| pkcs | traditional PEM decryption and the key inside | key files | `traditional-pem` (168), `cli-commands` (16) |
| pkey | ML-KEM encapsulation key | peers' key shares, keys | `private-key` (30), `cli-commands` (16), `public-key` (14), `cli-opts` (6), `tls-server` (4), `certificate` (3) |
| pkey | ML-DSA public key | certificates, keys | `request` (42), `cli-commands` (38), `cms` (36), `cli-verify` (17), `public-key` (14), `certificate` (13), `crl` (8), `cli-opts` (7) |
| pkey | SLH-DSA public key | certificates, keys | `request` (147), `cms` (106), `cli-commands` (77), `public-key` (50), `certificate` (24), `cli-opts` (14), `private-key` (13), `crl` (8) |
| pkey | X25519 public key | peers' key shares, keys | `tls12-server` (92), `tls12-client` (82), `tls-server` (46), `tls-client` (36), `cli-commands` (14), `public-key` (6), `cli-opts` (2), `certificate` (1) |
| pkey | X448 public key | peers' key shares, keys | `public-key` (4), `cli-opts` (2), `cli-commands` (1), `certificate` (1) |
| pkey | Ed25519 public key | certificates, keys | `revocation` (681), `cli-commands` (527), `cli-verify` (150), `tls12-server` (130), `tls12-client` (96), `crl` (96), `request` (76), `cms` (66), `ocsp-responder` (44), `tls-server` (41), `tls-client` (36), `ocsp` (17), `certificate` (11), `public-key` (6), `cli-opts` (4) |
| pkey | Ed448 public key | certificates, keys | `cli-commands` (183), `request` (12), `crl` (8), `public-key` (4), `cms` (2), `certificate` (2) |
| pkey | EC points (SEC1) | peers' key shares, certificates | `cli-commands` (444), `traditional-pem` (272), `tls12-client` (204), `cms` (196), `tls12-server` (192), `certificate` (98), `request` (88), `crl` (64), `public-key` (40), `encrypted-key` (36), `cli-opts` (24), `private-key` (18), `tls-client` (8), `ocsp` (2) |
| pkey | ECDSA signature | signatures | `cms` (60), `certificate` (49), `cli-commands` (39), `crl` (32), `tls12-client` (22), `tls12-server` (16), `request` (15), `cli-opts` (2), `ocsp` (1) |
| pkey | DH public value | peers' key exchange, keys | `cli-commands` (73), `dh-keygen` (46), `tls12-server` (36), `tls12-client` (32), `public-key` (8), `tls-server` (2), `tls-client` (2) |
| pkey | DH key generation on read parameters | parameter files (genpkey -paramfile) | `dh-keygen` (138), `tls12-server` (108), `tls12-client` (108), `tls-client` (12), `tls-server` (6) |
| pkey | RSA OAEP decoding | ciphertexts | `cli-commands` (34) |
| pkey | RSA PKCS #1 v1.5 decryption block | ciphertexts | `cli-commands` (143), `tls12-server` (60), `tls12-client` (36) |
| symm | AES key unwrap (KW, KWP) | wrapped keys | `cms` (316), `key-wrap` (228), `cli-commands` (65) |
| symm | Triple-DES key unwrap (RFC 3217) | wrapped keys | `key-wrap` (57), `cli-commands` (9), `cms` (4) |
| cms | ContentInfo (CMS, PKCS #7) | messages | `cms` (1,316), `asn1parse` (51) |
| cms | attributes | messages | `cms` (52), `cli-commands` (2) |
| cms | receipt requests (RFC 2634) | messages | `cms` (14), `cli-commands` (13) |
| cms | receipts (RFC 2634) | messages, receipt files | `cms` (4) |
| ocsp | OCSPRequest | requests | `ocsp` (119), `ocsp-responder` (89) |
| ocsp | OCSPResponse, BasicOCSPResponse | responses | `ocsp` (340), `ocsp-responder` (192), `tls12-server` (146), `tls12-client` (146), `http-response` (81), `tls-server` (28), `tls-client` (27) |
| tls | record deframer | peers | `tls12-client` (10,950), `tls12-server` (9,266), `tls-client` (3,590), `tls-server` (3,416), `tls-records` (2,117) |
| tls | record protection (open) | peers | `tls-server` (48), `tls-client` (44), `tls-records` (27) |
| tls | handshake messages, TLS 1.3 | peers | `tls12-server` (348), `tls12-client` (314), `tls-client` (172), `tls-server` (154) |
| tls | extensions | peers | `tls12-server` (1,678), `tls12-client` (1,484), `tls-server` (569), `tls-client` (402) |
| tls | HelloRetryRequest key_share and cookie | servers | `tls-client` (12) |
| tls | alerts | peers | `tls12-server` (72), `tls12-client` (24), `tls-records` (10) |
| tls | TLS 1.2 messages | peers | `tls12-client` (536), `tls12-server` (476) |
| tls | TLS 1.2 DHE ServerKeyExchange | servers | `tls12-client` (10), `tls12-server` (8) |
| tls | TLS 1.2 DHE public value | peers | `tls12-server` (36), `tls12-client` (32) |
| tls | tickets a server reads back | clients | `tls12-server` (48), `tls-server` (12), `tls-client` (8) |
| tls | stateful tickets a server looks up | clients | `tls-server` (12), `tls-client` (4) |
| tls | session files (SavedSession, Ticket, Tls12Session) | files | `saved-session` (104) |
| cli | option parser | command lines | `cli-commands` (272,565), `cli-verify` (9,745), `cli-opts` (6,370), `asn1parse` (5,814), `passwd` (2,871), `traditional-pem` (2,142), `ms-blob` (656) |
| cli | configuration files | files | `config` (780), `cli-commands` (30) |
| cli | extension sections (x509v3_config) | configuration files | `config` (7,128), `cli-commands` (784) |
| cli | distinguished names from sections | configuration files | `config` (96), `cli-commands` (20) |
| cli | -subj and -set_issuer | command lines | `values` (321,496), `cli-commands` (729) |
| cli | string_mask | configuration files | `values` (75,671) |
| cli | password sources | command lines | `values` (408,435), `cli-commands` (1,115), `traditional-pem` (756) |
| cli | -pkeyopt values (split, hex, integers) | command lines | `values` (1,863,596), `cli-commands` (19,131), `cli-opts` (3,224) |
| cli | -kdfopt, -macopt, -pkeyopt parameters | command lines | `cli-commands` (18,690) |
| cli | key files (format detection, PEM and DER) | files, standard input | `cli-commands` (63,843), `cli-opts` (2,530), `traditional-pem` (2,506), `cli-verify` (1,995), `asn1parse` (765), `ms-blob` (402) |
| cli | URLs (-url, CRL distribution points, AIA, Location) | command lines, certificates, servers | `url` (8) |
| cli | CRL download answers (status, headers, Location, DER) | CRL distribution points | `crl-answer` (2,418) |
| cli | OCSP responses over HTTP | OCSP responders | `http-response` (2,226) |
| cli | OCSP requests over HTTP (ocsp -port) | OCSP clients | `ocsp-responder` (48) |
| cli | cipher strings (ciphers) | command lines | `cli-commands` (267) |
| cli | cipher strings, groups, sigalgs (s_client, s_server) | command lines | `values` (12,509,914) |
| cli | s_client and s_server shared options | command lines | `values` (27,262) |
| cli | host:port | command lines | `values` (75,671) |
| cli | s_server's ClientHello reader | peers | `tls-server` (16) |
| cli | session files (sess_id, -sess_in) | files | `cli-commands` (181), `session-file` (54) |
| cli | enc base64 | standard input, files | `cli-commands` (60,805), `asn1parse` (46,925) |
| cli | enc salt header and hex values | standard input, files | `cli-commands` (781) |
| cli | kdf options | command lines | `cli-commands` (394) |
| cli | mac options | command lines | `cli-commands` (286) |
| cli | req options and inputs | command lines, files | `cli-commands` (589) |
| cli | x509 options and inputs | command lines, files | `cli-commands` (7,169) |
| cli | x509 dates (-not_before, -not_after) | command lines | `cli-commands` (6,090) |
| cli | trust settings (TRUSTED CERTIFICATE) | files | `cli-commands` (28) |
| cli | crl options and inputs | command lines, files | `cli-commands` (270) |
| cli | cms and smime options | command lines | `cli-commands` (1,257) |
| cli | cms inputs (read_input, first_message) | files, standard input | `cli-commands` (267) |
| cli | pkcs7 and crl2pkcs7 inputs | files, standard input | `cli-commands` (93) |
| cli | dhparam options and inputs | command lines, files | `cli-commands` (126) |
| cli | pkeyparam options and inputs | command lines, files | `cli-commands` (89) |
| cli | sess_id options | command lines | `cli-commands` (205) |
| cli | rand count | command lines | `cli-commands` (117) |
| cli | verify inputs (CA files, CA paths, CRLs, purposes) | command lines, files | `cli-commands` (20,278), `cli-verify` (6,126) |
| cli | MIME (S/MIME messages) | files, standard input | `cli-commands` (285), `mime` (21) |
| cli | asn1parse BER headers and printer | files, standard input | `asn1parse` (12,490), `cli-commands` (22), `asn1parse-oid` (9) |
| cli | asn1parse -strparse values | files, standard input | `asn1parse` (56) |
| cli | passwd salts and SHA-crypt rounds | command lines | `passwd` (26) |
| cli | passwd password lines | files, standard input | `passwd` (1,833) |
| cli | lines and reads before TLS (STARTTLS, a proxy's answer) | servers and proxies before TLS | `starttls` (114), `proxy-answer` (29) |
| cli | s_client -starttls dialogues | servers before TLS | `starttls` (482) |
| cli | s_client -proxy's CONNECT answer | proxies | `proxy-answer` (73) |
| cli | s_server -WWW and -HTTP requests | clients | `www-request` (780) |
| cli | asn1parse -oid files | files | `asn1parse-oid` (258) |
| cli | asn1parse -oid identifiers | files | `asn1parse-oid` (13) |
| cli | rehash link names | folder listings | `rehash` (148) |
| cli | rehash certificate and CRL files | files in a folder | `rehash` (452) |
| cli | -verifyrecover's recovered block (PKCS#1 v1.5 payload and DigestInfo, X9.31, none) | signatures | `cli-commands` (97), `verifyrecover` (21) |
| names | digest names | command lines | `values` (6,648,488), `cli-commands` (22,603), `cli-opts` (694), `verifyrecover` (315) |
| names | MAC and KDF names | command lines | `values` (4,609,490), `cli-commands` (11,012), `cli-opts` (51) |
| names | PBES2 cipher and PRF names | command lines | `values` (12,478,846), `cli-commands` (3,236) |
| names | PKCS #12 PBE names | command lines | `values` (227,022) |
| names | DH group names | command lines | `values` (1,135,041) |
| names | TLS group, scheme, and suite names | command lines | `values` (1,664,832) |
| names | CMS cipher and key-wrap names | command lines | `values` (4,839,623), `cli-commands` (5,912) |
| pkey | ML-DSA signature hints | signatures | `cms` (2,520), `cli-commands` (1,056), `request` (990), `certificate` (678), `crl` (624), `cli-verify` (624) |
| pkey | RSA-PSS encoded message | signatures | `cli-commands` (8,828), `tls12-client` (5,820), `tls12-server` (4,656), `crl` (3,132), `cms` (2,360), `request` (1,552), `certificate` (776) |
| symm | CBC padding (PKCS #7) | decrypted messages | `cli-commands` (120), `encrypted-key` (67), `traditional-pem` (56), `pkcs12` (32), `cms` (27) |
| tls | TLS 1.2 CBC record padding and MAC | peers | `tls12-server` (64), `tls12-client` (52) |
| tls | certificate_authorities (ClientHello, CertificateRequest) | peers | `tls-server` (42), `tls-client` (31) |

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

## Seeds for every target

At 1ae90ef3 the reach table, made from the seeds and the hours' corpora, showed seven parsers no target called. None of them was a target without seeds: every target starts its run from seeds, and `tests/seeds.rs` fails on one that has none. Twelve targets make all their seeds themselves, and fuzz-reach.py replayed only seed files, so it saw those targets only through an hour's corpus, and crashed on a target with neither. Three readers of a target's seeds had that blind spot, and all three now replay what a run starts from: fuzz-reach.py, `fuzz.sh coverage`, which also stopped on a target with no run folder, and `cmin`, which kept inputs the generated seeds already reach. Of the seven rows, two named functions that had been renamed (`cbc::pkcs7_unpadded_len`, and the plain reader's `fill`), and the other five were reached once the generated seeds were replayed.

Coverage of each seed set under `fuzz.sh coverage` then found two parsers the targets never reached:

- `passwd` gave a salt that names SHA-crypt rounds to the MD5 schemes only, so the rounds reader and its `strtoul` never ran. It now gives such a salt to `-5` and `-6` too when it names at most 5,000 rounds, the default's cost.
- `verifyrecover` set the padding before the digest, and `rsa_padding_mode:x931` takes only a digest already set, so every X9.31 input was refused; and the block's first byte was always zero, which no X9.31 block has. The target sets the digest first, option bit 7 has the input fill the whole block, and the seeds add a whole X9.31 block and SHA-256's block read with no digest and with no padding: X9.31 recovery, the payload with no DigestInfo, and the raw block now run.

The thinly seeded targets gained seeds from what a real run reads, each set cut by `fuzz.sh cmin` to the inputs that reach counters the seeds did not:

| Target | Seeds before | Added | From |
|---|---|---|---|
| `passwd` | 7 made | 4 | the salts and password lines of the recorded `passwd` cases |
| `asn1parse-oid` | 5 made | 4 | the `-oid` files of the recorded `asn1parse` cases |
| `ocsp-index` | 4 | 4 | the index files of the recorded `ocsp -index` cases, and lines no case has: bad revocation dates, hold instructions, compromise times, and unknown reasons, and negative, zero, lower-case, and odd-length serials |
| `url` | 6 | 2 | the recorded cases' `-url` values |
| `ms-blob` | 6 | 2 | a DSA PRIVATEKEYBLOB and an RSA PVK under a password, written by OpenSSL 4.1.1 |
| `verifyrecover` | 10 made | 2 made, 1 fixed | as above |

Each ran 120 CPU seconds at 1d99ed05 with no crash, hang, or mismatch (`~/.cache/oxi-ssl-fuzz-seeds-smoke/`):

| Target | Executions | Corpus | Counters |
|---|---|---|---|
| `passwd` | 4,405 | 11 to 14 | 418 to 422 of 53,618 |
| `asn1parse-oid` | 8,179,125 | 9 to 61 | 174 to 269 |
| `verifyrecover` | 13,658 | 12 to 24 | 1,603 to 1,624 |
| `ocsp-index` | 2,776,604 | 8 to 39 | 458 to 495 |
| `url` | 17,451,710 | 8 to 13 | 56 to 64 |
| `ms-blob` | 489,940 | 8 to 126 | 1,418 to 1,929 |

`passwd` runs 28 inputs a second: each input hashes up to eight lines with five schemes, and SHA-crypt's default is 5,000 rounds, so an hour gives it about 100,000 inputs.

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

- `s_client`'s and `s_server`'s own option handling: running either command opens sockets, which no target does; `starttls`, `proxy-answer`, and `www-request` feed their readers of what comes before TLS and of `-WWW` requests. Their shared option values go through `net::options` and `net::names`, which `values` reads, and `s_server`'s ClientHello reader is `tls-server`'s.
- The serial file `x509 -CAserial` reads: `cli-commands` runs its reader, but only on fixtures, since a sandbox's files are not the input.
- A TLS 1.3 client's answer to a CertificateRequest after the handshake: its reader is the one `tls-client` calls in the handshake, but the targets' client does not offer post-handshake authentication, so the client refuses the message before reading it.
