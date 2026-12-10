# The second leftovers bundle as 4.1.1 runs it

Black-box behavior of `openssl` 4.1.1, found by running the binary, behind four items that ADR 0012 and ADR 0013 place in 1.0: the stitched AES-CBC-HMAC names in CMAC and KRB5KDF (roadmap row 24), CMS content under ARIA (row 27), the provider options (row 23), and `-oid` names in `asn1parse -genstr`. `oxi-ssl` follows 4.1.1 (ADR 0005); 3.5.10 agrees wherever it was run.

## The stitched names

- `mac -cipher NAME CMAC`, `mac -macopt cipher:NAME CMAC`, `kdf -kdfopt cipher:NAME KRB5KDF` and `kdf -kdfopt mac:CMAC -kdfopt cipher:NAME KBKDF` take AES-128-CBC-HMAC-SHA1, AES-128-CBC-HMAC-SHA256, AES-256-CBC-HMAC-SHA1 and AES-256-CBC-HMAC-SHA256, in any case, and give exactly AES-128-CBC's or AES-256-CBC's output, a key of the wrong length failing as AES-CBC's does. CMAC of `hello` under the key `00 01 ... 0f` is `0B61A813CDA43396CD777F02DE83246B` for AES-128-CBC and both 128-bit names.
- GMAC refuses them (`invalid mode`), SRTPKDF too (`invalid cipher`), and so do names that are not stitched ciphers, such as AES-192-CBC-HMAC-SHA1 and AES-128-CBC-HMAC-SHA384.
- `list -cipher-algorithms` lists the four after AES-128-CBC and AES-256-CBC in its legacy section, and as four provided entries of their own, with no object identifier, after AES-128-WRAP-PAD-INV.

## CMS content under ARIA

- `cms -encrypt` and `smime -encrypt` take ARIA in CBC, ECB, CFB (128-bit), OFB, CTR and GCM mode, at 128, 192 and 256 bits, and refuse CFB1, CFB8 (`unsupported content encryption algorithm`) and CCM. `-aria128`, `-aria192` and `-aria256` name the CBC ciphers.
- The identifiers are RFC 5794's (1.2.410.200046.1.1.1 to .15 for ECB, CBC, CFB, OFB and CTR; .34 to .36 for GCM). CBC, CFB, OFB and CTR take the IV as an OCTET STRING, as for Camellia. `cms` writes ECB's parameters as an empty OCTET STRING and `smime`, through OpenSSL's PKCS #7 code, leaves them out; both read either. GCM goes in AuthEnvelopedData with RFC 5084's GCMParameters, a 12-byte nonce and the ICV length 16, as for AES-GCM (corrected by the fourth leftovers bundle, `leftovers-b3.md`: this line said a bare nonce).
- `oxi-ssl` encrypts and decrypts CBC and ECB, to every recipient kind, and reads both forms of ECB's parameters; each oracle decrypts what it writes, and it decrypts what each oracle writes (`tests/cli_cms_options.rs`). The other modes came with the fourth leftovers bundle (`leftovers-b3.md`).

## The provider options

Every command that lists them takes `-provider-path`, `-provider`, `-provparam` and `-propquery` (ADR 0012), as the oracle loads providers, while it reads its command line:

- `-provider NAME` that does not load prints `CMD: unable to load provider NAME` and the hint `Hint: use -provider-path option or OPENSSL_MODULES environment variable.`, and the command stops with exit 1, except `rehash` and `smime`, which exit 0, as they do on a usage error. The legacy provider is installed beside 4.1.1, so `-provider legacy` loads there, without the default provider, and the command fails later; `oxi-ssl` refuses it as a provider it cannot load (ADR 0008 and ADR 0012).
- `-provparam` without `=` prints `CMD: malformed '-provparam' option value: 'V'`, and one that names a provider not loaded (`name:key=value`) `CMD: No provider named 'name' is loaded`, exit 1 (`rehash` and `smime` 0); any other value is taken.
- `-propquery` changes nothing where the command fetches nothing (`prime`, `passwd`, `rehash`, `rand`, `ocsp -respin`, `crl2pkcs7`, `pkcs7`). Under one that names no property of the default provider (`provider=default`, `fips=no`), `dgst` refuses a digest option as an unknown digest, `ciphers` fails with only its error stack, and `genpkey -algorithm` fails to initialize the context. A digest given as no option reads under the legacy name (`SHA256(...)`), and `verify`, `x509`, `pkey`, `pkeyutl`, `cms`, `smime` and `req` fail to load their files or verify signatures, some under `fips=no` or `fips=yes` too, since the store loaders and decoders have properties of their own; those stay pending.
- `-provider base` alone leaves no algorithm to fetch: `rand` fails with only its error stack, `passwd` says `Error computing password hash`, `genpkey -algorithm` fails to initialize, `ciphers` fails, and `dgst`, `prime`, `x509` and `crl2pkcs7` work. `verify`, `ocsp -resp_text`, `pkey`, `pkeyutl`, `cms`, `smime` and `req` fail in ways `oxi-ssl`, one fixed provider, does not follow; those stay pending.
- A `properties` parameter of `kdf` or `mac` is matched against the default provider when the digest, MAC or cipher is fetched: `properties:provider=default`, `fips=no` or an empty query work, and any other fails as `KDF parameter error` or `MAC parameter error`.

## `-oid` names in the generator

`asn1parse -oid FILE -genstr OID:NAME` (and `-genconf`) looks a name up as the oracle looks one up: by short name, then by long name, each as written and in the built-in table and the file's alike, then as a number. A short name the file adds comes before a long name the table has (`1.2.3.4 commonName bar` makes `OID:commonName` 1.2.3.4), a short name the table has before a long name the file adds (`1.2.3.4 foo CN` leaves `OID:CN` commonName), and a name that reads as a number names the file's object. Names match case and all; a file that stops at a bad line adds nothing after it.
