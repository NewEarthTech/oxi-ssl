# X.509 certificates in OpenSSL 4.1.1 and 3.5.10

What `openssl req -x509`, `openssl x509` and `openssl verify` write and accept for certificates signed with ML-DSA, SLH-DSA, Ed25519, Ed448, ECDSA and RSA, and where `oxi-ssl-x509` reads, writes or verifies differently. Key encodings inside the SubjectPublicKeyInfo are in `key-formats.md` and `pqc-oracle.md`; the PEM reader's leniency is in `pem-leniency.md`.

## Method

Clean room: behavior comes from the man pages (openssl-req(1), openssl-x509(1), openssl-verify(1), openssl-verification-options(1), x509v3_config(5)) and from running the binaries with `OPENSSL_CONF=/dev/null` and `LC_ALL=C`. No OpenSSL source was read. The rules cited are RFC 5280 (the profile), X.690 (DER), RFC 8410 (EdDSA), RFC 9881 (ML-DSA), RFC 9909 (SLH-DSA), RFC 5758 (ECDSA), RFC 4055 (RSA and RSASSA-PSS) and RFC 9935 (ML-KEM in certificates).

- Fixtures: `scripts/x509-fixtures.sh ORACLE OUTDIR` writes `vectors/oracle/<version>/x509/`: self-signed certificates for every signature algorithm (PEM and DER), six three-level chains, two certificates carrying every extension (all critical, none critical), ML-KEM, X25519 and X448 leaves, version 1 certificates, validity dates at the UTCTime and GeneralizedTime switch, and the three PEM labels. Keys come from fixed seeds or fixed private key bytes, so every certificate but the six RSA ones regenerates byte for byte, and the two versions write the same bytes (`x509_fixtures.rs` checks the 123 equal files).
- Tests in `crates/oxi-ssl-conformance/tests/`: `x509_fixtures.rs` (every fixture read, written back, rebuilt from its typed fields, and verified against its issuer, the RSA ones included), `x509_oracle.rs` (certificates oxi-ssl builds, checked live by each oracle, and the same fields built by the oracle), `x509_strictness.rs` (the table below, checked live), `x509_truststore.rs` (`/etc/ssl/certs/ca-certificates.crt`), `x509_robustness.rs` (truncations and random changes; every certificate that still reads has its TBSCertificate, both signature algorithm fields, issuer, validity, subject, key and each extension re-encoded and compared with the bytes read), `x509_speed.rs` (timings).
- Marks: `[both]` was seen on both binaries, `[4.1.1]` or `[3.5.10]` on that one only. `[live]` rows are checked on every run against every oracle in `OXI_SSL_ORACLES`.

## What the oracles write

Signature AlgorithmIdentifiers `[both]`. Parameters are absent for ML-DSA-44/65/87 (2.16.840.1.101.3.4.3.17 to .19), the twelve SLH-DSA sets (.20 to .31), Ed25519 (1.3.101.112), Ed448 (1.3.101.113), ecdsa-with-SHA1 (1.2.840.10045.4.1), ecdsa-with-SHA224 to SHA512 (1.2.840.10045.4.3.1 to .4) and ecdsa-with-SHA3-224 to SHA3-512 (2.16.840.1.101.3.4.3.9 to .12). They are NULL for the RSA PKCS#1 v1.5 identifiers. RSASSA-PSS (1.2.840.113549.1.1.10) with SHA-256 is written `3034a00f300d06096086480165030402010500a11c301a06092a864886f70d010108300d06096086480165030402010500a203020120`: the hash and the MGF1 hash each with NULL parameters, salt length 32, trailerField left out; a certificate whose key is itself RSA-PSS carries the same parameters in its SPKI. `req -x509` signs ECDSA with SHA-1, SHA-2 (224 to 512) and SHA-3 (224 to 512), and refuses SHA-512/224, SHA-512/256, SM3, MD5, SHAKE128 and SHAKE256.

Printed names `[both, live]`: `x509 -text` prints ML-DSA-44, SLH-DSA-SHA2-128s and the like, ED25519, ED448, ecdsa-with-SHA256, `ecdsa_with_SHA3-256` (underscores), sha256WithRSAEncryption, `RSA-SHA3-256`, sha512-224WithRSAEncryption and `rsassaPss`. The oxi-ssl registry uses these names, and `x509_oracle.rs` checks every one against the oracle's text.

Serial numbers `[both]`: with no `-set_serial`, `req -x509` draws 159 random bits, a positive INTEGER whose magnitude is at most 20 octets. In 1000 draws per binary, about 994 have 20 content octets, about 4 have 19 (a zero first octet), and about 2 have 20 with a 00 pad (a zero first octet and a high second one). `SerialNumber::generate` draws 20 random octets and clears the top bit, which gives the same distribution; `serials_are_drawn_like_the_oracle` checks both sides keep within 20 octets.

Validity `[both]`: with no dates, notBefore is now and notAfter 30 days on, both UTCTime. Years 1950 through 2049 are UTCTime and other years GeneralizedTime (RFC 5280 section 4.1.2.5): `-not_after 20491231235959Z` gives UTCTime `491231235959Z`, `20500101000000Z` gives GeneralizedTime, `99991231235959Z` stays GeneralizedTime, and `19491231235959Z` is GeneralizedTime. A two-digit year passed to `-not_after` follows the UTCTime rule, so `500101000000Z` means 1950. `Time::new` makes the same choice, and `Validity` keeps the type it read.

Extensions: `-addext` and `-extfile` sections are written in the order given `[both]`. `req -x509` with no extension options adds a subjectKeyIdentifier `[3.5.10]` and adds nothing `[4.1.1]`. `req -x509v1 -addext subjectKeyIdentifier=none` writes a version 3 certificate whose SKID is empty (extnValue `0400`) `[3.5.10]`, and version 1 `[4.1.1]`. AKID `issuer:always` writes the issuer's issuer name and serial; the text dump shows the serial as `serial:1` `[4.1.1]` and `serial:01` `[3.5.10]` over the same DER. Both oracles accept `critical` on all ten extensions the ext/ fixtures carry.

PEM labels `[both]`: `x509 -in`, `verify -CAfile` and the certificate under test in `verify` read `CERTIFICATE`, `TRUSTED CERTIFICATE` and `X509 CERTIFICATE`; no command writes `X509 CERTIFICATE`. A `TRUSTED CERTIFICATE` body is the certificate DER followed by the trust settings, here 14 bytes, `300c300a06082b06010505070301` for serverAuth. `x509 -in trusted.pem` writes a plain `CERTIFICATE` block of the same certificate bytes, and with `-trustout` the trusted block again. When the input carries trust settings, 4.1.1 writes "Certificate may not verify: error certificate rejected" and "Ignoring certificate rejection error" into the output file ahead of the PEM block, and ahead of the DER bytes with `-outform DER` `[4.1.1]`; 3.5.10 writes neither. A trusted certificate for serverAuth as the CA file fails the default `verify` purpose with error 28 "certificate rejected" and passes with `-purpose sslserver` `[both]`. oxi-ssl reads all three labels and checks that the trust settings, when present, are one DER element; `Certificate` does not keep them, and `TrustStore` reads and applies them (see "Trust settings" under Path validation). `x509 -trustout` with no `-addtrust` writes the trusted label over the certificate alone, which both oracles and oxi-ssl read. `Certificate::from_pem` decodes the first certificate block alone, as `x509 -in` does, so a broken block after it does not matter; `from_pem_all` reads every block.

## Verification policy

`verify` applies a security level only when `-auth_level` is given `[both]`. Without it, and at level 0, it accepts ecdsa-with-SHA1 and sha1WithRSAEncryption chains, a SHA-256 root over a SHA-1 leaf, RSA 1024 and RSA 512, and secp112r1. At level 1 a SHA-1 leaf fails with error 68 "CA signature digest algorithm too weak", and RSA 512 and secp112r1 with error 66 "EE certificate key too weak", while RSA 1024 passes; at level 2 RSA 1024 fails with error 66 too. The self-signature of a trust anchor is checked only with `-check_ss_sig`, and a SHA-1 one passes it. oxi-ssl verifies ecdsa-with-SHA1 as the registry lists it, and `VerifyOptions::security_level` applies the levels (see "Security levels" below). RSA PKCS#1 v1.5 and RSASSA-PSS signatures verify through oxi-ssl-pkey's RSA module: a PSS signature by an rsaEncryption key or by an RSASSA-PSS key, whose parameters, when present, bind the signature's digests and set its least salt length (RFC 4055 section 3.3); the salt length a signature names must be the one it used. The RSA SHA-1 and SHA-2 identifiers read with NULL or absent parameters (RFC 4055 section 5) and write back as read; the RSA SHA-3 ones need NULL (RFC 9688 section 3.1), as both oracles write.

Critical extensions `[both]`: `verify` fails ext/critical.pem with error 34 "unhandled critical extension". Marking one extension critical at a time shows that it processes basicConstraints, keyUsage, extendedKeyUsage, subjectAltName, nameConstraints and certificatePolicies when critical, and fails on a critical issuerAltName, subjectKeyIdentifier, authorityKeyIdentifier or authorityInfoAccess; `-policy_check` does not change that.

## oxi-ssl and the oracle build the same certificates

`x509_oracle.rs` `[live]` builds, from the 4.1.1 fixture keys, a self-signed CA certificate for each of 41 signature algorithms (ML-DSA-44/65/87, the twelve SLH-DSA sets, Ed25519, Ed448, and ECDSA on P-256, P-384 and P-521 with eight digests each), and each oracle builds the same fields with `req -x509` (`-sigopt deterministic:1` for ML-DSA and SLH-DSA, `-sigopt nonce-type:1` for ECDSA). All 41 are equal byte for byte on both oracles, signatures included, so oxi-ssl's deterministic ML-DSA, its SLH-DSA with PK.seed as opt_rand, and its RFC 6979 ECDSA match OpenSSL's. Eleven CA-and-leaf pairs built with `x509 -new -extfile` and the sections of `x509/inputs/chain.cnf` are equal too: ML-DSA, SLH-DSA, ML-DSA over P-256 and Ed25519, Ed448 over Ed25519, P-384 over P-256, and an ML-DSA-65 CA over ML-KEM-512/768/1024, X25519 and X448 leaves. Each oracle prints oxi-ssl's certificates with `x509 -text`, passes them with `verify -check_ss_sig`, and fails them with error 7 "certificate signature failure" when the last signature byte or the last serial byte is changed; oxi-ssl refuses the same changes with `InvalidSignature`. Hedged ML-DSA-65, SLH-DSA-SHA2-128f and P-256 signatures, which differ from call to call, verify in both oracles.

## Strictness survey

`x509_strictness.rs` `[live]` builds a leaf certificate from one Ed25519 CA with one field broken, signs it again over the broken TBSCertificate so a refusal comes from the field and not from the signature, and records oxi-ssl's verdict (`Certificate::from_der`, then `verify_issued_by` with the CA) next to each oracle's (`x509 -inform DER -noout -text`, then `verify -CAfile ca.pem` on the PEM form). "refuses (verify ...)" means `x509` refused to read the file and `verify` gave the verdict in brackets.

| control: unchanged | - | reads, verifies | reads, verifies | reads, verifies |
| Certificate length not minimal | X.690 10.1: DER lengths are minimal | refuses: Der(NonMinimalLength) | reads, verifies | reads, verifies |
| TBSCertificate length not minimal | X.690 10.1 | refuses: Der(NonMinimalLength) | reads, verifies | reads, verifies |
| subject length not minimal | X.690 10.1 | refuses: Der(NonMinimalLength) | reads, verifies | reads, verifies |
| Certificate length indefinite | X.690 10.1: DER uses the definite form | refuses: Der(IndefiniteLength) | reads, verifies | reads, verifies |
| TBSCertificate length indefinite | X.690 10.1 | refuses: Der(IndefiniteLength) | reads, verifies | reads, verifies |
| serial negative (-1) | RFC 5280 4.1.2.2: CAs MUST use a positive serial; users SHOULD handle negative ones gracefully | reads, verifies | reads, verifies | reads, verifies |
| serial zero | RFC 5280 4.1.2.2: positive | reads, verifies | reads, verifies | reads, verifies |
| serial 21 octets | RFC 5280 4.1.2.2: CAs MUST NOT use more than 20 octets; users SHOULD handle 20 | reads, verifies | reads, verifies | reads, verifies |
| serial INTEGER not minimal | X.690 8.3.2: INTEGER contents are minimal | refuses: Der(InvalidInteger) | refuses (verify cannot load) | refuses (verify cannot load) |
| multi-valued RDN, sorted | X.690 11.6: SET OF in ascending order | reads, verifies | reads, verifies | reads, verifies |
| multi-valued RDN, unsorted | X.690 11.6 | refuses: Der(UnsortedSetOf) | reads, verifies | reads, verifies |
| empty subject, no SAN | RFC 5280 4.1.2.6: an empty subject needs a critical SAN (a CA requirement) | reads, verifies | reads, verifies | reads, verifies |
| empty subject, critical SAN | RFC 5280 4.1.2.6 | reads, verifies | reads, verifies | reads, verifies |
| empty subject, non-critical SAN | RFC 5280 4.2.1.6: the SAN MUST be critical when the subject is empty (a CA requirement) | reads, verifies | reads, verifies | reads, verifies |
| v1 with extensions | RFC 5280 4.1.2.9: extensions only in v3 | refuses: FieldNotInVersion | reads, verifies | reads, verifies |
| v2 with extensions | RFC 5280 4.1.2.9 | refuses: FieldNotInVersion | reads, verifies | reads, verifies |
| v1 with a unique identifier | RFC 5280 4.1.2.8: unique identifiers only in v2 and v3 | refuses: FieldNotInVersion | reads, verifies | reads, verifies |
| v2 with a unique identifier | RFC 5280 4.1.2.8 | reads, verifies | reads, verifies | reads, verifies |
| version v1 written out | X.690 11.5: a DEFAULT value is left out | refuses: ExplicitDefault | reads, verifies | reads, verifies |
| version 4 | RFC 5280 4.1.2.1: v1, v2 or v3 | refuses: UnsupportedVersion | reads, verifies | reads, verifies |
| duplicate extension | RFC 5280 4.2: no more than one instance of an extension | refuses: DuplicateExtension | refuses (verify error 20 unable to get local issuer certificate) | reads, verify error 20 unable to get local issuer certificate |
| unknown critical extension | RFC 5280 4.2: a certificate-using system MUST reject an unrecognized critical extension | reads, verifies | reads, verify error 34 unhandled critical extension | reads, verify error 34 unhandled critical extension |
| unknown non-critical extension | RFC 5280 4.2: an unrecognized non-critical extension MAY be ignored | reads, verifies | reads, verifies | reads, verifies |
| critical FALSE written out | X.690 11.5 | refuses: ExplicitDefault | reads, verifies | reads, verifies |
| extensions present but empty | RFC 5280 4.1: Extensions ::= SEQUENCE SIZE (1..MAX) | refuses: InvalidValue | reads, verifies | reads, verifies |
| signatureAlgorithm differs from the TBS signature | RFC 5280 4.1.1.2: MUST be the same identifier | reads, refuses signature: SignatureAlgorithmMismatch | reads, verify error 7 certificate signature failure | reads, verify error 7 certificate signature failure |
| NULL parameters on Ed25519, both identifiers | RFC 8410 3: parameters MUST be absent | refuses: InvalidAlgorithmParameters | reads, verifies | reads, verifies |
| NULL parameters on the outer Ed25519 only | RFC 8410 3, and RFC 5280 4.1.1.2 | refuses: InvalidAlgorithmParameters | reads, verify error 7 certificate signature failure | reads, verify error 7 certificate signature failure |
| trailing byte after the Certificate | X.690: one Certificate is the whole encoding | refuses: Der(TrailingData) | reads, verifies | reads, verifies |
| trailing element inside the Certificate | RFC 5280 4.1: Certificate has three fields | refuses: Der(TrailingData) | refuses (verify cannot load) | refuses (verify cannot load) |
| trailing element inside the TBSCertificate | RFC 5280 4.1: no field follows extensions | refuses: Der(TrailingData) | refuses (verify cannot load) | refuses (verify cannot load) |
| signature BIT STRING with an unused bit | RFC 8410 6: the signature is whole octets; X.690 11.2.1: unused bits are zero | refuses: Der(InvalidBitString) | reads, verify error 7 certificate signature failure | reads, verify error 7 certificate signature failure |
| notAfter UTCTime 491231235959Z (2049) | RFC 5280 4.1.2.5.1: YY below 50 is 20YY | reads, verifies | reads, verifies | reads, verifies |
| notAfter GeneralizedTime 2049 | RFC 5280 4.1.2.5: CAs MUST use UTCTime through 2049; applications MUST process either | reads, verifies | reads, verifies | reads, verifies |
| notAfter GeneralizedTime 2050 | RFC 5280 4.1.2.5: GeneralizedTime from 2050 | reads, verifies | reads, verifies | reads, verifies |
| notBefore UTCTime 500101000000Z (1950) | RFC 5280 4.1.2.5.1: YY of 50 or more is 19YY | reads, verifies | reads, verifies | reads, verifies |
| notBefore GeneralizedTime 1949 | RFC 5280 4.1.2.5 | reads, verifies | reads, verifies | reads, verifies |
| UTCTime without seconds | RFC 5280 4.1.2.5.1: MUST include seconds | refuses: Der(InvalidTime) | refuses (verify cannot load) | refuses (verify cannot load) |
| UTCTime with an offset | RFC 5280 4.1.2.5.1: MUST be Zulu | refuses: Der(InvalidTime) | reads, verify error 14 format error in certificate's notAfter field | reads, verify error 14 format error in certificate's notAfter field |
| GeneralizedTime with a fraction | RFC 5280 4.1.2.5.2: MUST NOT include fractional seconds | refuses: Der(InvalidTime) | reads, verify error 14 format error in certificate's notAfter field | reads, verify error 14 format error in certificate's notAfter field |
| GeneralizedTime without Z | RFC 5280 4.1.2.5.2: MUST be Zulu | refuses: Der(InvalidTime) | refuses (verify cannot load) | refuses (verify cannot load) |

oxi-ssl refuses what both oracles read in these cases, each a rule the RFC or DER sets:

- Non-minimal and indefinite lengths, inside the TBSCertificate or on the outer Certificate. RFC 5280 section 4.1.1.3 signs the DER of the TBSCertificate, and X.690 section 10.1 makes DER lengths definite and minimal. The outer wrapper is not signed, so refusing a long or indefinite length there is oxi-ssl's choice of one DER reader for the whole certificate rather than a requirement.
- A multi-valued RDN whose values are not in DER order (X.690 section 11.6).
- Extensions in a version 1 or 2 certificate and a unique identifier in version 1 (RFC 5280 sections 4.1.2.8 and 4.1.2.9), version 1 written out (X.690 section 11.5), and version 4 (section 4.1.2.1).
- critical FALSE written out (X.690 section 11.5) and an empty Extensions SEQUENCE (SIZE (1..MAX) in section 4.1).
- NULL parameters on an Ed25519 identifier in both places (RFC 8410 section 3: absent). With NULL on the outer identifier only, both oracles read the certificate and fail `verify` with error 7.
- A byte after the Certificate in a DER file.
- A duplicate extension (RFC 5280 section 4.2), which 3.5.10 reads and 4.1.1 refuses to print; both fail `verify` with error 20, since the certificate no longer finds its issuer.
- A UTCTime with an offset and a GeneralizedTime with a fraction (RFC 5280 sections 4.1.2.5.1 and 4.1.2.5.2), which both oracles read and fail `verify` with error 14.

oxi-ssl follows the oracles where the RFC asks readers to cope: serials that are negative, zero or 21 octets read and verify (section 4.1.2.2 asks users to handle them gracefully), and `CertificateBuilder` refuses to write them (`InvalidSerialNumber`, tested on 0, `80 01` and 21 octets). The builder also refuses an empty issuer (section 4.1.2.4), a known extension whose value its own view refuses (an empty subjectAltName or EKU, a non-ASCII dNSName), and writes each validity date as UTCTime through 2049 and GeneralizedTime from 2050 whatever `Time` it is given. A GeneralizedTime in 2049 reads (section 4.1.2.5: applications MUST process either type). An empty subject with no SAN or a non-critical SAN reads: section 4.1.2.6 binds the CA that issues it. An unknown critical extension reads and its signature verifies in oxi-ssl, and `verify` fails it with error 34 as both oracles do (RFC 5280 section 4.2 makes rejecting it the certificate-using system's job). An unknown extension's value is kept as opaque octets, so a certificate whose unknown extension holds no DER element (limbo's `unknown-critical-extension-unrelated-*`, an empty OCTET STRING) still reads, as in OpenSSL. The empty-subject rule binds the CA, and `verify` does not check it, as 4.1.1 does not. A signatureAlgorithm that differs from the TBSCertificate's signature field reads in all three and fails verification in all three (`SignatureAlgorithmMismatch` in oxi-ssl, error 7 in the oracles).

Key usage bits 9 to 15, which RFC 5280 does not define, are refused. The extension views refuse what RFC 5280 forbids before path validation reads it: an iPAddress of other than 4 or 16 octets in a name (section 4.2.1.6) or other than 8 or 32 in a name constraint (4.2.1.10), the same policy twice (4.2.1.4), a subtree with a minimum or a maximum (4.2.1.10; `verify` reports it as error 49, and both oracles fail it at verify), and pathLenConstraint without cA (4.2.1.9). Duplicate extensions are found with a set, so 60,000 extensions read in milliseconds, where comparing each with every earlier one took 26 s for 64,000.

## The system trust store

`x509_truststore.rs` reads `/etc/ssl/certs/ca-certificates.crt` block by block. On the machine these tests ran on (4 Dec 2026) it holds 112 certificates: all 112 read, write back to the same base64 body, and decode their 370 extensions that have a typed view, each writing back the same value, and all 112 self-signatures verify, 39 ECDSA and 73 RSA. None is refused.

## Speed

`x509_speed.rs`, release build, pinned with `taskset -c 13` on a machine with 16 threads and a load average of 33 to 36 from other work, so the numbers are noisy; each is the median of five one-second runs, next to `openssl speed -elapsed -seconds 1` on the same core:

| Operation | oxi-ssl | OpenSSL 4.1.1 |
|---|---|---|
| read the trust store from PEM, 112 certificates | 27.1 ms (37/s) | - |
| read the same 112 certificates from DER | 1.05 ms (950/s) | - |
| read self/ML-DSA-65.der | 9.4 us | - |
| verify ML-DSA-65, key decoded once | 157 us (6374/s) | 299 us (3348/s) |
| verify ML-DSA-65, issuer key decoded each call | 875 us (1143/s) | - |
| read self/P-256-SHA256.der | 7.7 us | - |
| verify ECDSA P-256 SHA-256, key decoded once | 978 us (1023/s) | 179 us (5575/s) |
| verify ECDSA P-256, issuer key decoded each call | 1131 us (884/s) | - |

Reading PEM costs 25 times what reading the DER inside it costs, which is the PEM decoder's base64; decoding an ML-DSA-65 SubjectPublicKeyInfo costs about 700 us, more than the verification; and P-256 verification is about five times slower than OpenSSL's. All three belong to the crates below this one (`oxi-ssl-pem`, `oxi-ssl-pkcs` and `oxi-ssl-pkey`).

## Path validation

`verify` builds a path from a target certificate through a pool of untrusted intermediates to a `TrustStore` and validates it under RFC 5280 section 6.1, with the RFC 9618 policy graph, name constraints, a purpose, RFC 9525 identities and a security level. A failure is a `VerifyError` with the depth and the number and text `openssl verify` prints.

- Fixtures: `scripts/x509-path-fixtures.sh ORACLE OUTDIR` writes `vectors/oracle/<version>/x509-path/`: 437 case folders and 1106 `verify` runs in 18 groups (chain 28 runs, time 16, issuer 13, ca 17, nc 168, policy 132, critical 8, path 16, purpose 242, host 77, level 120, errors 20, pqku 8, anchor 48, trust 102, order 24, review 62, hostile 5), each run's verdict in `verdicts.tsv`. The chains cover every signature family, RSA PKCS#1 v1.5 and RSASSA-PSS (signed by rsaEncryption keys and by RSASSA-PSS keys) included. Both versions write the same certificates but the RSA ones, which use new keys each run. The last five groups come from the two reviews of this part: the CA marks a trust anchor needs, trust settings, pairs of failures to show which one each oracle reports first, the reviews' chains rebuilt with fixed keys, and the reviews' slow chains.
- Tests in `crates/oxi-ssl-conformance/tests/`: `x509_path_fixtures.rs` (every run through oxi-ssl, compared with both oracles), `x509_path_building.rs` (which issuer path building tries first, cross-certificate loops, a 30,000-certificate pool, and a time bound on the slow chains), `x509_path_limbo.rs` (C2SP x509-limbo, live), `x509_path_truststore.rs` (the subject-name hash and `-CApath`, live), `x509_path_policy.rs` (RFC 9618's exponential chain, live), `x509_path_robustness.rs`, `x509_path_speed.rs`.

### The subject-name hash

`x509 -subject_hash`, and the `HHHHHHHH.D` names `openssl rehash` gives files, are the first four octets of a SHA-1, read little-endian, over a canonical name `[both, live]`: each RDN's SET OF, with no enclosing SEQUENCE; each UTF8String, PrintableString, IA5String, BMPString, UniversalString and TeletexString value (Teletex read as Latin-1) rewritten as a UTF8String with leading and trailing white space (space, tab, newline, carriage return, vertical tab, form feed) removed, inner runs of it made one space, and ASCII letters lowercased; a NumericString as read; the SET re-sorted after the rewrite. Non-ASCII capitals and a no-break space stay as they are. This gives the oracle's hash on all 112 certificates of `/etc/ssl/certs/ca-certificates.crt` and on 15 crafted subjects; the two others, a VisibleString commonName and an INTEGER value, make both oracles refuse to load the certificate. Name chaining compares the same canonical form, and a leaf whose issuer differs from its CA's subject only in case, spaces and string type verifies in all three. `-CApath` reads `H.0`, `H.1`, ... until a number is missing, keeps the certificates whose hash is `H`, and skips other files.

### Error numbers

What each oracle printed, by fixture `[both]` unless marked: 1 unspecified certificate verification error (a name constraints extension past OpenSSL's limit, below), 2 unable to get issuer certificate (a trusted intermediate with no issuer and no `-partial_chain`), 7 certificate signature failure, 9 "certificate is not yet valid or the system clock is incorrect" `[4.1.1]` and "certificate is not yet valid" `[3.5.10]`, 10 certificate has expired, 18 self-signed certificate, 19 self-signed certificate in certificate chain, 20 unable to get local issuer certificate, 22 certificate chain too long, 25 path length constraint exceeded, 26 unsuitable certificate purpose, 28 certificate rejected (trust settings), 32 key usage does not include certificate signing, 34 unhandled critical extension, 43 no explicit policy, 47 permitted subtree violation, 48 excluded subtree violation, 51 unsupported name constraint type, 62 hostname mismatch, 63 email address mismatch, 64 IP address mismatch, 66 EE certificate key too weak, 67 CA certificate key too weak, 68 CA signature digest algorithm too weak, 79 invalid CA certificate (error 24 never appears), and, outside oxi-ssl's options, 3 (`-crl_check`), 78, 85, 86 and 92 (`-x509_strict`) and 104 (a duplicate unknown extension) `[4.1.1]`. `VerifyErrorKind` carries 4.1.1's number and text for each kind. Six kinds no fixture made the oracle print, 6 "unable to decode issuer public key", 41, 42, 49, 52 and 53, take their number from their place in X509_STORE_CTX_get_error(3)'s list, which counts from X509_V_OK at 0 and matches every number observed from 2 to 51 (an issuer key the oracle cannot decode makes it look for another issuer and print 20, so 6 never shows).

`verify` prints every error it can continue past, and the verdict the tests compare is the first line. Which failure comes first was measured on pairs of defects in one chain, every pair of 19 defects at the three depths of a P-384 chain under `-auth_level 4` and on both binaries (the `order/` fixtures keep 24 of the pairs) `[both]`:

1. 66, the target's key too weak, before anything else, and alone.
2. 28, the trust anchor's trust settings, before anything but 66, and alone.
3. The extension, CA and purpose checks (41, 34, 79, 25, 26) from the target up, and at one certificate in that order. 32 follows 79 for the same certificate in the signature pass, so it is never first; oxi-ssl reports 79 and never returns 32.
4. 67 and 68, key and digest strength, from the target up, the key before the digest at one depth; then nothing more prints.
5. 62, 64 and 63, the reference identities; then nothing more prints.
6. Signatures and dates from the anchor down: at each certificate its signature, then its dates; the first signature failure ends the run.
7. Name constraints (47, 48, 51, 52, 53 and 1), from the anchor down.
8. Policies: 42 before 43.

oxi-ssl's validator runs its checks in this order and stops at the first stage that fails, so a path costs no more work than the failure it reports needs (`crates/oxi-ssl-x509/src/verify/validate.rs`).

### Path building and trust anchors

Candidate issuers match the certificate's issuer name, its authority key identifier, and the key algorithm its signature needs, as openssl-verification-options(1) lists; oxi-ssl tries trusted candidates first, then, when there is more than one, those whose key verifies the signature, then those valid at the validation time, the later notAfter, and the order given, and backtracks when a path fails, where OpenSSL keeps the first issuer it finds (`path/cross-one-expired`: error 10 at 2 in both oracles, OK in oxi-ssl; `hostile/tangle-6`, six CAs each issued by every other with the root's link last: error 20 at 30 in both, OK in oxi-ssl). A path never holds two certificates with the same subject and key, so cross-certificates of the same CAs cannot loop. The search stops after 1024 expansions or 16 complete paths, or when the verification's budget runs out (below). A store certificate ends a path when it is apparently self-signed (self-issued, and its authority key identifier, where present, names itself), or with `-partial_chain` whatever it is, or when its trust settings speak for the purpose (below); the target in the store but not self-signed gives 20, any deeper store certificate with no issuer gives 2.

A certificate with a known extension other than a policy extension whose DER does not decode (a BOOLEAN where a BIT STRING or SEQUENCE belongs, for nsCertType, keyUsage, extendedKeyUsage, subjectAltName, nameConstraints, basicConstraints, and the key identifiers) is used in no path `[both]`: neither oracle chains it to an issuer or uses it as one, so a malformed target or intermediate gives 20 at 0 and a malformed root 20 at 1; oxi-ssl does the same (`review/ns-*`, `review/malformed-*`). An extension that decodes but breaks RFC 5280's profile (a pathLenConstraint without cA, keyUsage bits 9 to 15, an empty subjectAltName or extendedKeyUsage or subtree list, an iPAddress of the wrong length) is a different matter: both oracles accept the certificates the probes made, and oxi-ssl fails them with 41. A malformed policy extension is accepted by both oracles without a policy option and gives 42 with `-policy_check` `[both]`; oxi-ssl always gives 42.

Both oracles check the trust anchor's validity dates, keyUsage, pathLenConstraint, name constraints and key strength, and skip its signature (unless `-check_ss_sig`), its signature digest, and its policies; oxi-ssl does the same. Above a path of more than the anchor, the anchor must count as a CA `[both]`, by openssl-verification-options(1)'s marks: basicConstraints with cA when present (CA:FALSE gives 79); without it, a keyUsage, which must then hold keyCertSign; a Netscape certificate type with the SSL CA, S/MIME CA or object-signing CA bit; or version 1. A version 3 root with none of these (no extension at all, only a subjectKeyIdentifier, only an extendedKeyUsage, or an nsCertType without a CA bit) gives 79 at the anchor, with or without `-purpose` (`anchor/`, 48 runs). Part 2 first recorded that any root without basicConstraints anchors; that holds only for one with keyUsage keyCertSign or a Netscape CA bit. An intermediate needs basicConstraints with cA whatever else it has (79). A self-issued intermediate does not count against a pathLenConstraint, and an exceeded one is reported at the certificate that set it. `-verify_depth N` allows N intermediates, self-issued ones included.

### Trust settings

`openssl x509 -trustout` writes a TRUSTED CERTIFICATE block: the certificate, then a SEQUENCE holding the uses it is trusted for (a SEQUENCE OF OBJECT IDENTIFIER, from `-addtrust`), the uses it is rejected for (`[0]` holding object identifiers, from `-addreject`), then an alias (`-setalias`), as `asn1parse` shows. `TrustStore::add_pem`, `add_ca_file` and `add_ca_path` keep the two lists, and verification applies them as openssl-verification-options(1)'s "Trust Anchors" says and both oracles do on the `trust/` fixtures (102 runs) and 214 probe runs `[both]`:

- Each purpose reads one usage: serverAuth for `sslserver` and `nssslserver`, clientAuth for `sslclient`, emailProtection for `smimesign` and `smimeencrypt`, timeStamping for `timestampsign`, codeSigning for `codesign`, and anyExtendedKeyUsage with no purpose or `any`. `crlsign` and `ocsphelper` read none, so their anchors ignore the settings.
- A store certificate whose reject list holds the usage or anyExtendedKeyUsage, or whose trust list is not empty and holds neither, fails with 28 "certificate rejected" at its depth. One whose trust list holds either is a trust anchor even when it is not self-signed (`trust/int-trust-server` verifies under `sslserver` without `-partial_chain`); one with neither list, or an alias alone, behaves as a plain certificate. 27 "certificate not trusted" never appears.
- A store certificate above the target that the settings reject ends the path there with 28, even when it is not self-signed. The target itself anchors only when it is self-signed or with `-partial_chain`, settings or not, and then its settings apply (`trust/leaf-*`).
- 28 comes after 66 and before every other failure, and nothing prints after it.

### Policies

With no policy option the oracles do not process policies at all, and with `-policy_check`, `-explicit_policy` or `-policy` they start from an empty user-initial-policy-set, so `-explicit_policy` alone fails a chain where every certificate holds the same policy (error 43); `-policy 2.5.29.32.0` restores RFC 5280's start. On the fixture chains, mappings, inhibitPolicyMapping, anyPolicy, inhibitAnyPolicy and the `-inhibit_*` options then give RFC 5280's answers `[both]`; on 1,800 random policy chains of the second review, 8 verdicts differ from 4.1.1, and in the 7 checked by hand against RFC 5280 section 6.1 oxi-ssl follows the RFC and the oracles accept chains it refuses. A mapping to anyPolicy gives 42 in both oracles only under a policy option (`review/pol-anymap`). oxi-ssl always processes policies from anyPolicy (RFC 5280 section 6.1.1 (c)) with the RFC 9618 graph, so a certificate's requireExplicitPolicy counts without any option. On RFC 9618's exponential chain (16 policies, each mapped to all 16, in 10 intermediates: 1.8e13 leaves in an RFC 5280 tree) oxi-ssl returns the 16 valid policies in 2.5 ms at load 7, and both oracles fail in `check_policy` with an internal error after 20 ms.

### Key usage on post-quantum keys

RFC 9881 section 5 and RFC 9909 section 6 let an ML-DSA or SLH-DSA key's keyUsage hold only signing bits (digitalSignature, nonRepudiation, keyCertSign, cRLSign, at least one), and RFC 9935 section 5 lets an ML-KEM key's hold keyEncipherment alone. `verify` fails a certificate that breaks either with error 41 at its depth, anchor included. Both oracles accept every such certificate the `pqku/` fixtures hold (ML-DSA and SLH-DSA leaves with keyEncipherment or keyAgreement, ML-KEM leaves with digitalSignature, an ML-DSA CA with keyEncipherment), and so do limbo's two `rfc9881` cases, which expect the failure.

### Purposes

oxi-ssl applies the man page's checks: the extendedKeyUsage of the target and of every CA, the anchor included, must list the purpose's usage when present, anyExtendedKeyUsage passing on a CA but not on the target; the target's keyUsage, when present, must allow the purpose's bits (crlsign needs cRLSign only when keyUsage is present `[both]`); Netscape's certificate type, when present on the target, must name the purpose; timestampsign and codesign need their critical extensions. Every CA, the anchor included, must count as a CA by the marks above for any purpose but `any` (26 at that CA). The man page says a Netscape certificate type must have the purpose's CA bit "as a workaround if the basicConstraints extension is absent", and both oracles read it only then: a CA with basicConstraints cA, or with keyUsage keyCertSign, passes `sslserver` whatever its nsCertType says, and one whose only mark is nsCertType needs the SSL CA bit for `sslclient`, `sslserver` and `nssslserver` and the S/MIME CA bit for `smimesign` and `smimeencrypt` `[both]` (`anchor/`, `review/int-ns-objca`). The man page also says `crlsign` needs basicConstraints on every CA; neither oracle requires it, of an anchor or an intermediate, and oxi-ssl follows them (`anchor/ku-certsign` with `-purpose crlsign`).

One difference: a CA whose extendedKeyUsage lists anyExtendedKeyUsage beside other usages, or alone, passes every purpose in oxi-ssl, as RFC 5280 section 4.2.1.12 lets it, and fails `sslserver`, `sslclient` and `smimesign` with 26 at that CA in both oracles (`review/int-eku-any`, `review/int-eku-any-codesign`). Part 2 first recorded that anyExtendedKeyUsage passes on a CA in both oracles; it does not.

### Host names, IP addresses and email addresses

`ReferenceIdentity` follows RFC 9525: subjectAltName entries only, a wildcard only as the whole leftmost label and over at least two labels, A-labels compared ASCII case-insensitively, U-labels in the reference converted to A-labels with Punycode, IP-IDs octet for octet. All 77 host runs agree with an oracle or carry a rule:

| Case | 4.1.1 | 3.5.10 | oxi-ssl | Rule |
|---|---|---|---|---|
| exact, case in reference or certificate, other name, extra label | as oxi-ssl | as oxi-ssl | match, match, 62, 62 | RFC 9525 6.3 |
| reference with a final dot | refuses the option | 62 | match | an absolute DNS name; oxi-ssl drops the dot |
| SAN with a final dot | 62 | 62 (OK with a dotted reference) | 62 | RFC 5280 4.2.1.6 preferred name syntax |
| `*.example.com` against one label, two labels, the bare domain | match, 62, 62 | same | same | RFC 9525 6.3 |
| `f*.example.com`, `*o.example.com` | match | match | 62 | RFC 9525 6.3: the wildcard is the whole label |
| `a*b`, `a.*.`, `*.*.`, `*`, `*.com`, `xn--*` | 62 | 62 | 62 | RFC 9525 6.3, and 7.1 on public suffixes |
| reference `.example.com` against `*.example.com` | match | match | refused | RFC 9525 6.1: a reference is a domain name |
| reference `bücher.example` | refuses the option | 62 | match (`xn--bcher-kva`) | RFC 9525 6.3: U-labels to A-labels |
| IPv4 and IPv6 in every text form, v4-mapped against v4 | as oxi-ssl | as oxi-ssl | octet equality | RFC 9525 6.4 |
| `127.1` | refused | refused | refused | RFC 3986 IPv4address |
| `::1` as a host name | refuses the option | 62 | refused | RFC 9525 6.1 |
| CN only, no DNS SAN | 62 | match | 62 | RFC 9525 removed the CN-ID |
| email in the SAN, case of local part and domain | as oxi-ssl | as oxi-ssl | local exact, domain folded | RFC 5321, RFC 8398 |
| emailAddress in the subject only | 63 | match | 63 | RFC 5280 4.2.1.6 |

### Name constraints

DNS (labels added on the left; a leading dot admits only names below), email (mailbox, host and `.domain` forms, the local part exact, and SmtpUTF8Mailbox under RFC 9598), IPv4 and IPv6 with masks, directory names (RDN prefix in canonical form), URIs (host or `.domain`) and the subject's emailAddress attributes, from every CA above and the anchor. A wildcard SAN under an excluded subtree it could reach (`*.example.com` over `bar.example.com`) violates it; an empty or NULL subtree list does not decode (41); a malformed name gives 53, and a constraint form oxi-ssl does not process gives 51 only when a name of that form is present `[both]`. 4.1.1 no longer checks the CN against DNS constraints, as oxi-ssl never did; 3.5.10 does (47 and 48). Each certificate's names and each CA's subtrees are prepared once, so a comparison allocates nothing, and every comparison is paid from the verification's budget. A violation higher in the path is reported first (`order/nc-depth`: 47 at 1 before 47 at 0) `[both]`.

- A subject emailAddress that is not an IA5String (UTF8String or TeletexString in the probes) gives 53 under any name constraint, of any form, in both oracles, whatever the address; oxi-ssl does the same (`review/email-*`). A PrintableString one cannot hold `@`, and oxi-ssl refuses to read such a certificate, where both oracles give 53.
- Both oracles stop at 2^20 pairs of a name (each subjectAltName entry, and the subject) and a subtree of one name constraints extension, and fail with error 1 "unspecified certificate verification error" at the certificate: 1024 subtrees against 1023 names pass, against 1024 fail; two extensions of 600 subtrees each against 1001 names pass `[both]`. oxi-ssl applies the same limit with `VerifyErrorKind::WorkLimitExceeded` (`review/nc-work-*`).
- Three deliberate differences: an IPv4-mapped IPv6 name (`::ffff:10.0.0.1`) is inside an excluded IPv4 subtree that holds its IPv4 address (RFC 4291 section 2.5.5.2: it names that host), where both oracles compare it as IPv6 only and accept it; under a permitted IPv4 subtree it is still compared as IPv6, as in both oracles. A URI host with a final dot (`https://evil.example.com./x`) is compared without it, as DNS names are, so an excluded `evil.example.com` holds it, and so does an email domain with one (`x@evil.example.com.`); both oracles compare the text and accept both. A URI whose host is an IP literal has no host name to compare with a URI subtree (53), where both oracles report it outside the subtree (47).

### Security levels

`-auth_level` (`VerifyOptions::security_level`) asks 80, 112, 128, 192 or 256 bits at levels 1 to 5. Keys rate by curve or set: P-256, Ed25519, ML-DSA-44 and SLH-DSA-128 128 bits, P-384 and ML-DSA-65 192, Ed448 224, P-521 and ML-DSA-87 256; a key oxi-ssl cannot decode rates from its SubjectPublicKeyInfo (an EC point's field size halved, an RSA modulus by NIST SP 800-57); a signature rates by its digest (SHA-1 0, SHA-224 112) or, for ML-DSA, SLH-DSA and EdDSA, by its signer's key. First failing level `[both]`: SHA-1 signature 1 (68), SHA-224 signature 3 (68), secp112r1 1, P-192 2, P-224 3, RSA-2048, ML-DSA-44, SLH-DSA-128f, Ed25519 and P-256 4, ML-DSA-65, Ed448 and P-384 5 (66 for the target, 67 for a CA), ML-DSA-87 and P-521 never; the anchor's key counts and its self-signature does not. `openssl verify` applies no level by default; TLS in both oracles applies level 2 by default (s_server and s_client: a SHA-1-signed leaf fails with 68, s_server refuses a P-192 leaf at load), so the TLS unit should pass `Some(2)`.

### Differences

`x509_path_fixtures.rs` runs 1098 of the 1106 runs (the 8 with `-x509_strict` or `-crl_check` are skipped): 1045 agree with 4.1.1 and 1032 with 3.5.10, and every other one sits in its `DIFFERENCES` table with the rule behind oxi-ssl's answer: the RFC 5280 policy start and processing above (a requireExplicitPolicy or a mapping to anyPolicy without a policy option included), backtracking and loops (`path/cross-one-expired`, `hostile/tangle-6`, `hostile/loop-ab`: a path never repeats a subject and key, where both oracles follow ten distinct certificates of an A and B loop to 20 at 10, or to 22 under `-verify_depth 4`), the host-name rows above, a duplicate extension (oxi-ssl refuses to read the certificate, RFC 5280 4.2), the post-quantum key usages both oracles accept, P-224 or P-192 CA keys (error 6, as oxi-ssl-pkey has P-256, P-384 and P-521 only), anyExtendedKeyUsage on a CA, the IPv4-mapped, final-dot (URI and email) and IP-literal name-constraint rows above, an nsCertType with an octet after its BIT STRING (malformed, so 20, where both oracles read the BIT STRING and give 26), and, for 3.5.10 only, the CN rows, the notAfter second (RFC 5280 4.1.2.5 includes it, as 4.1.1 does) and CN under name constraints. The RSA chains, RSASSA-PSS ones included, agree with both.

x509-limbo at commit b12423782a88abead01141fa6582254e3eb49e74 (9785 cases, every one but the `crl` namespace), each case verified for its EKU or else `sslserver` or `sslclient` by its validation kind: oxi-ssl agrees with limbo's expected result on 9732, OpenSSL 4.1.1 on 9696 and 3.5.10 on 9536. The 53 cases where oxi-ssl and limbo differ are 20 rules RFC 5280 sets for the issuing CA, which section 6 does not check (missing key identifiers, non-critical name or policy constraints, name constraints in an end-entity certificate, serial numbers, empty subjects, keyCertSign on a leaf, a leading period in a dNSName constraint, an underscore in a dNSName, a root without basicConstraints but with keyUsage keyCertSign), 25 CA/Browser Forum rules in `webpki` (CN contents, EKU presence, public-suffix wildcards, key sizes and types), six bettertls paths whose only valid path has a SHA-1 signature (no security level by default, as `openssl verify`), a CA as target under `sslserver`, and `-verify_depth` counting a self-issued intermediate; 4.1.1 accepts or rejects as oxi-ssl does on all of them but three of the SHA-1 cases, where it stops at its first issuer (error 20) and oxi-ssl backtracks to the SHA-1 path. The 42 cases where oxi-ssl and 4.1.1 differ on accepting: 27 bettertls path-building cases and two name-constraint chains where backtracking finds the path limbo expects (RFC 4158), two wildcard SANs under an excluded subtree, four empty subtree lists (41), a dNSName with an empty label and a mailbox with an unquoted `@` under constraints (53), a partial wildcard, the two ML-DSA keys with keyEncipherment or keyAgreement (41, RFC 9881 section 5), and the P-192 and DSA roots oxi-ssl does not decode. `x509_path_limbo.rs` holds both lists, each case by its id where a wildcard row would hide a new accept in its namespace, and fails on any change; every RSA case, the 14 `online` chains included, now agrees with limbo.

### Work bounds

One budget bounds each `verify` call: about a quarter of a second of signature checks, public-key decodes, issuer lookups and name comparisons, each priced by its measured cost (an Ed25519 or ML-DSA check 150 us, SLH-DSA 4 ms, RSA by the size of its modulus and exponent, one comparison 20 ns). When it runs out, `verify` fails with `VerifyErrorKind::WorkLimitExceeded` (error 1). Signature verdicts are kept per certificate and issuer key, so a link is checked once however many paths and cross-certificates share it; path building checks signatures to rank candidates only when there is more than one, and only while a share of the budget lasts and the check is cheap (an RSA key with a huge public exponent is never checked to rank); validation checks from the anchor down, so a link that is not real costs one check with a key the anchor vouches for. The pool is deduplicated with a set.

The first review's slow chains, release build on one core at a load average of 11 to 14, before and after this round; OpenSSL 4.1.1 as measured by the review:

| Chain | Before | After | OpenSSL 4.1.1 |
|---|---|---|---|
| `dos-deep`: 100 intermediates with RSA-3072 keys whose public exponent is about 2^3071, 16 alternate tops, root without CA marks | 22.3 s, error 7 at 100 | 0.45 ms, error 79 at 101 | 13 ms, 79 at 101 |
| `dos-nc`: 100 intermediates with 100 excluded subtrees and 99 names each, 16 alternate tops | 57.9 s, error 7 at 100 | 6.2 ms, error 7 at 100 | 39 ms, 7 at 100 |

The `hostile/` fixtures rebuild both with fixed keys and a root with CA marks (so `deep-rsa` fails on its top signature); a debug build verifies `deep-rsa` in 4.5 ms and `deep-nc` in 25 ms, and `x509_path_building.rs` bounds each at 2 s. A pool of 30,001 certificates takes 0.12 s in a debug build, where the old pairwise deduplication took 2.4 s in a release one.

The second review's name-constraint chains (a root with 1000 excluded subtrees over intermediates and a leaf with 1000 names each, every signature valid), release build at a load average of 27: directory names under one intermediate 32 ms (2.9 s before), under five 135 ms (10.4 s before); DNS names under 20 intermediates fail with error 1 at depth 7 after 205 ms (4.6 s before, then accepted), as the budget runs out; 100 intermediates of directory names (3.4 MB) fail the same way in 468 ms. Each certificate is within OpenSSL's per-extension limit, so OpenSSL accepts chains that oxi-ssl refuses on the budget; such a chain is hundreds of kilobytes. Preparing names, linear in the input, is not counted.

### Speed

`x509_path_speed.rs`, release build, pinned with `taskset -c 13`, load average 21 to 22 (this round's mutation and fuzz runs on other cores); each line the median of five one-second runs, against the system store with the chain's root added (113 anchors). The OpenSSL column is part 2's measurement:

| Operation | oxi-ssl | OpenSSL 4.1.1 `speed` |
|---|---|---|
| verify a 3-certificate ML-DSA-65 chain | 485 us (2062/s) | 2 verifications: 414 us |
| its two ML-DSA-65 signature checks alone | 144 us | 207 us each |
| verify a 3-certificate ECDSA P-256 chain | 427 us (2344/s) | 2 verifications: 284 us |
| its two P-256 signature checks alone | 374 us | 142 us each |
| load the system store, 112 anchors, from PEM | 11.8 ms | - |

A chain with one candidate issuer at each step has its signatures checked once, by validation, from the anchor down. The ML-DSA chain's time above its signatures is decoding the two issuer keys (inferred from part 1's measurement of `PublicKey::from_der`); the P-256 chain now runs on the faster P-256 of `oxi-ssl-pkey` merged from pqc-slice, 2.6 times OpenSSL's per check.

### Not done here

CRLs and OCSP (the `Revocation` hook is for part 3, and where revocation errors rank against name constraints is not measured), `-x509_strict`, `-no_check_time`, DANE and proxy certificates, NIST PKITS (RSA keys now verify, but about a third of its cases need CRLs, so it is the follow-up with part 3), and Unicode normalization or the IDNA2008 tables in U-label conversion.

