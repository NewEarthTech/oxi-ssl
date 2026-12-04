# X.509 certificates in OpenSSL 4.1.1 and 3.5.10

What `openssl req -x509`, `openssl x509` and `openssl verify` write and accept for certificates signed with ML-DSA, SLH-DSA, Ed25519, Ed448, ECDSA and RSA, and where `oxi-ssl-x509` reads, writes or verifies differently. Key encodings inside the SubjectPublicKeyInfo are in `key-formats.md` and `pqc-oracle.md`; the PEM reader's leniency is in `pem-leniency.md`.

## Method

Clean room: behavior comes from the man pages (openssl-req(1), openssl-x509(1), openssl-verify(1), openssl-verification-options(1), x509v3_config(5)) and from running the binaries with `OPENSSL_CONF=/dev/null` and `LC_ALL=C`. No OpenSSL source was read. The rules cited are RFC 5280 (the profile), X.690 (DER), RFC 8410 (EdDSA), RFC 9881 (ML-DSA), RFC 9909 (SLH-DSA), RFC 5758 (ECDSA), RFC 4055 (RSA and RSASSA-PSS) and RFC 9935 (ML-KEM in certificates).

- Fixtures: `scripts/x509-fixtures.sh ORACLE OUTDIR` writes `vectors/oracle/<version>/x509/`: self-signed certificates for every signature algorithm (PEM and DER), six three-level chains, two certificates carrying every extension (all critical, none critical), ML-KEM, X25519 and X448 leaves, version 1 certificates, validity dates at the UTCTime and GeneralizedTime switch, and the three PEM labels. Keys come from fixed seeds or fixed private key bytes, so every certificate but the six RSA ones regenerates byte for byte, and the two versions write the same bytes (`x509_fixtures.rs` checks the 123 equal files).
- Tests in `crates/oxi-ssl-conformance/tests/`: `x509_fixtures.rs` (every fixture read, written back, rebuilt from its typed fields, and verified against its issuer), `x509_oracle.rs` (certificates oxi-ssl builds, checked live by each oracle, and the same fields built by the oracle), `x509_strictness.rs` (the table below, checked live), `x509_truststore.rs` (`/etc/ssl/certs/ca-certificates.crt`), `x509_robustness.rs` (truncations and random changes), `x509_speed.rs` (timings).
- Marks: `[both]` was seen on both binaries, `[4.1.1]` or `[3.5.10]` on that one only. `[live]` rows are checked on every run against every oracle in `OXI_SSL_ORACLES`.

## What the oracles write

Signature AlgorithmIdentifiers `[both]`. Parameters are absent for ML-DSA-44/65/87 (2.16.840.1.101.3.4.3.17 to .19), the twelve SLH-DSA sets (.20 to .31), Ed25519 (1.3.101.112), Ed448 (1.3.101.113), ecdsa-with-SHA1 (1.2.840.10045.4.1), ecdsa-with-SHA224 to SHA512 (1.2.840.10045.4.3.1 to .4) and ecdsa-with-SHA3-224 to SHA3-512 (2.16.840.1.101.3.4.3.9 to .12). They are NULL for the RSA PKCS#1 v1.5 identifiers. RSASSA-PSS (1.2.840.113549.1.1.10) with SHA-256 is written `3034a00f300d06096086480165030402010500a11c301a06092a864886f70d010108300d06096086480165030402010500a203020120`: the hash and the MGF1 hash each with NULL parameters, salt length 32, trailerField left out; a certificate whose key is itself RSA-PSS carries the same parameters in its SPKI. `req -x509` signs ECDSA with SHA-1, SHA-2 (224 to 512) and SHA-3 (224 to 512), and refuses SHA-512/224, SHA-512/256, SM3, MD5, SHAKE128 and SHAKE256.

Printed names `[both, live]`: `x509 -text` prints ML-DSA-44, SLH-DSA-SHA2-128s and the like, ED25519, ED448, ecdsa-with-SHA256, `ecdsa_with_SHA3-256` (underscores), sha256WithRSAEncryption, `RSA-SHA3-256`, sha512-224WithRSAEncryption and `rsassaPss`. The oxi-ssl registry uses these names, and `x509_oracle.rs` checks every one against the oracle's text.

Serial numbers `[both]`: with no `-set_serial`, `req -x509` draws 159 random bits, a positive INTEGER whose magnitude is at most 20 octets. In 1000 draws per binary, about 994 have 20 content octets, about 4 have 19 (a zero first octet), and about 2 have 20 with a 00 pad (a zero first octet and a high second one). `SerialNumber::generate` draws 20 random octets and clears the top bit, which gives the same distribution; `serials_are_drawn_like_the_oracle` checks both sides keep within 20 octets.

Validity `[both]`: with no dates, notBefore is now and notAfter 30 days on, both UTCTime. Years 1950 through 2049 are UTCTime and other years GeneralizedTime (RFC 5280 section 4.1.2.5): `-not_after 20491231235959Z` gives UTCTime `491231235959Z`, `20500101000000Z` gives GeneralizedTime, `99991231235959Z` stays GeneralizedTime, and `19491231235959Z` is GeneralizedTime. A two-digit year passed to `-not_after` follows the UTCTime rule, so `500101000000Z` means 1950. `Time::new` makes the same choice, and `Validity` keeps the type it read.

Extensions: `-addext` and `-extfile` sections are written in the order given `[both]`. `req -x509` with no extension options adds a subjectKeyIdentifier `[3.5.10]` and adds nothing `[4.1.1]`. `req -x509v1 -addext subjectKeyIdentifier=none` writes a version 3 certificate whose SKID is empty (extnValue `0400`) `[3.5.10]`, and version 1 `[4.1.1]`. AKID `issuer:always` writes the issuer's issuer name and serial; the text dump shows the serial as `serial:1` `[4.1.1]` and `serial:01` `[3.5.10]` over the same DER. Both oracles accept `critical` on all ten extensions the ext/ fixtures carry, and on none of them is it refused.

PEM labels `[both]`: `x509 -in`, `verify -CAfile` and the certificate under test in `verify` read `CERTIFICATE`, `TRUSTED CERTIFICATE` and `X509 CERTIFICATE`; no command writes `X509 CERTIFICATE`. A `TRUSTED CERTIFICATE` body is the certificate DER followed by the trust settings, here 14 bytes, `300c300a06082b06010505070301` for serverAuth. `x509 -in trusted.pem` writes a plain `CERTIFICATE` block of the same certificate bytes, and with `-trustout` the trusted block again. When the input carries trust settings, 4.1.1 writes "Certificate may not verify: error certificate rejected" and "Ignoring certificate rejection error" into the output file ahead of the PEM block, and ahead of the DER bytes with `-outform DER` `[4.1.1]`; 3.5.10 writes neither. A trusted certificate for serverAuth as the CA file fails the default `verify` purpose with error 28 "certificate rejected" and passes with `-purpose sslserver` `[both]`. oxi-ssl reads all three labels, checks that the trust settings are one DER element, and drops them.

## Verification policy

`verify` applies a security level only when `-auth_level` is given `[both]`. Without it, and at level 0, it accepts ecdsa-with-SHA1 and sha1WithRSAEncryption chains, a SHA-256 root over a SHA-1 leaf, RSA 1024 and RSA 512, and secp112r1. At level 1 a SHA-1 leaf fails with error 68 "CA signature digest algorithm too weak", and RSA 512 and secp112r1 with error 66 "EE certificate key too weak", while RSA 1024 passes; at level 2 RSA 1024 fails with error 66 too. The self-signature of a trust anchor is checked only with `-check_ss_sig`, and a SHA-1 one passes it. oxi-ssl verifies ecdsa-with-SHA1 as the registry lists it and leaves security levels to the path-validation unit; RSA identifiers parse and verify returns `UnsupportedKey` until RSA keys land in `oxi-ssl-pkcs`.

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

oxi-ssl follows the oracles where the RFC asks readers to cope: serials that are negative, zero or 21 octets read and verify (section 4.1.2.2 asks users to handle them gracefully), and `CertificateBuilder` refuses to write them (`InvalidSerialNumber`). A GeneralizedTime in 2049 reads (section 4.1.2.5: applications MUST process either type). An empty subject with no SAN or a non-critical SAN reads: section 4.1.2.6 binds the CA that issues it. An unknown critical extension reads and its signature verifies in oxi-ssl, where both oracles fail `verify` with error 34; RFC 5280 section 4.2 makes rejecting it the certificate-using system's job, which belongs to the path-validation unit, as do the empty-subject rule and every check on names, validity dates and key usage. A signatureAlgorithm that differs from the TBSCertificate's signature field reads in all three and fails verification in all three (`SignatureAlgorithmMismatch` in oxi-ssl, error 7 in the oracles).

## The system trust store

`x509_truststore.rs` reads `/etc/ssl/certs/ca-certificates.crt` block by block. On the machine these tests ran on (4 Dec 2026) it holds 112 certificates: all 112 read, write back to the same base64 body, and decode their 370 extensions that have a typed view, each writing back the same value. 39 are ECDSA roots whose self-signatures verify; 73 are RSA roots, reported `UnsupportedKey`. None is refused.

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
