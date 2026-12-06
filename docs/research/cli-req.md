# `req` as the oracles run it

Black-box behavior of `openssl req` 4.1.1 that openssl-req(1) and config(5) do not spell out, found by running the binaries, and where oxi-ssl differs. `oxi-ssl` follows 4.1.1 (ADR 0005). Commands ran with `OPENSSL_CONF=/dev/null` and stdin from `/dev/null` in a copy of the corpus fixtures (`rust/app-cases/files/`), so `keys/ED25519.pem`, `x509/leaf.csr` and `x509/ca.pem` below are those files. Every behavior below has a case in `rust/app-cases/` (the `req-*` cases) unless it says otherwise, and every command line oxi-ssl answers otherwise is in `rust/app-cases/pending.jsonl` with its reason. No OpenSSL source was read.

The code: `crates/oxi-ssl-cli/src/commands/req.rs` is the command, `req/name.rs` makes the subject and attributes from `-subj` or the configuration, `req/newkey.rs` reads `-newkey` and writes `-keyout`, and `req/spec.rs` is the option table. It shares the configuration reader (`config.rs`), the extension sections (`x509v3.rs`), the name parser (`dn.rs`, which now takes `string_mask` and UTF-8 input) and the text printer (`certtext.rs`, which now prints requests) with `x509`, and `genpkey`'s key generation.

## The order of the steps

1. The options, each checked where it stands: formats, numbers, `-reqopt` and `-nameopt` values, `-set_serial` (`Serial number supplied twice`), `-copy_extensions` (`Invalid extension copy option: "X"`), `-cipher` (`Unknown cipher: X` and the usage hint), and `-addext`, whose key must be there (`Parse error on -addext: missing '='`, `... missing key`) and new (`Duplicate extension name: K`, the key trimmed). A second unlisted option is `Multiple digest or unknown options`.
2. `Warning: Ignoring -days without -x509; not generating a certificate`, and the same for `-not_before` and `-not_after`.
3. The passphrases (`-passin`, `-passout`), before the configuration file: `Error getting passwords`.
4. The configuration: `-config`, else `$OPENSSL_CONF`; `Using configuration from F` under `-verbose`; `Can't open "F" for reading, REASON`; `req: Error on line N of config file "F"`. Its section is `-section`'s or `req`, each setting falling back to the default section. Then `string_mask` (`Invalid global string mask setting X`) and `utf8 = yes`.
5. The `-addext` lines, joined into a configuration of their own and read as one, so quotes, escapes, `$` and `#` work as in a file: `req: Error on line N of config input`, where the oracle runs its error stack on after the message on the same line.
6. The extension section: `-extensions` or `-reqexts`, else `x509_extensions` when a certificate is made and `req_extensions` when a request is, checked without a certificate: `Error checking x509 extension section S` or `... request extension section S`. Then the `-addext` lines: `Error checking x509 extensions defined via -addext`, for a request too.
7. `-key`, with `-passin` or `input_password`: `Could not open file or uri for loading private key from F: REASON`, then `Warning: Not generating key via given -newkey option since -key is given`.
8. A new key, when a request is made without `-key`, written before anything else is made, and `-----` on stderr after it; `-key` with `-keyout` writes that key the same way, even when a request is read.
9. `Warning: Not placing -key in cert or request since request is used`, `Warning: Ignoring -in option since -new or -newkey or -precert is given`, `Warning: Ignoring -CAkey option since no -CA option is given`, `Warning: Ignoring -precert flag since no cert is produced`.
10. The request of `-in`, or stdin, when none is made: its self-signature is checked as it loads, `Warning: CSR self-signature does not match the contents`, and the command goes on.
11. For a certificate with no key and no CA: `Must provide a signature key using -key or provide -CA / -CAkey`. For a certificate from `-in` without `-copy_extensions`: `Warning: No -copy_extensions given; ignoring any extensions in the request`, whether or not it asks for any.
12. The subject and attributes, or `-subj` on a request read, which replaces the subject and keeps the old signature.
13. For a certificate: the CA's key (`Could not open file or uri for loading issuer private key from -CA arg from F` or `-CAkey arg`), its certificate (`Could not find or decode certificate of issuer cert from -CA arg from F`), `Issuer CA certificate and key do not match`, `Warning: Not using -key or -newkey for signing since -CA option is given` (for `-key` only), the dates (`start date is invalid, it should be "today" or have format [CC]YYMMDDHHMMSSZ`, `Error: end date before start date`, `Error setting notAfter certificate field` past year 9999), the extensions, `Warning: Signature key and public key of cert do not match`, and the signature.
14. `-verify`: `Certificate request self-signature verify OK` on stdout; `Certificate request self-signature verify failure` and exit 1 when the signature does not match; exit 1 with nothing but the error stack when it cannot be checked: `-key`'s key is of another type than the signature, or a certificate was made from no request, whose request is never signed.
15. The output opens only now, so a failure before leaves no file; then `-pubkey`, `-text`, `-subject`, `-modulus` (`Wrong Algorithm type` for a key that is not RSA), in that order whatever the order given, and the request or certificate unless `-noout`, under `NEW CERTIFICATE REQUEST` with `-newhdr`.

`-x509`, `-x509v1` and `-CA` make a certificate; a certificate without `-in` makes its request too. `-new`, `-newkey` and `-precert` make a request.

## Names and attributes

`-subj` is read as `x509` reads it (`docs/research/cli-x509.md`), but under `req`'s string settings, and its notes are `req warning:` and `req hint:`. Without it, `distinguished_name` names the section (`Unable to get 'S' section`); a request also takes the `attributes` section, which a certificate, or `-subj`, leaves out.

With `prompt = no` (exactly `no`) each line is a field and its value: a field's name loses its text up to the first `.`, `:` or `,`, and a `+` before it joins the RDN before. An unknown field, an empty value, or a value that does not fit is `Error making certificate request`; an empty or missing section is `Error: No objects specified in config file` first.

Otherwise each line is a field and its prompt, and `F_default`, `F_min`, `F_max` and `F_value` modify it; unknown fields are skipped. Unless `-batch`, the seven lines starting `You are about to be asked to enter information` go to stderr, then each prompt as `PROMPT [DEFAULT]:` with no newline. A line read from stdin (at most 1,023 bytes) is the value; an empty one takes the default or leaves the field out, `.` leaves it out, end of input is `Error making certificate request` right after the prompt, and a last line without its newline is `Missing newline at end of input`. `F_value` is printed after the prompt and taken. The length, in bytes, is checked against `F_min` and `F_max` (`String too short, must be at least N bytes long`, `String too long, must be at most N bytes long`), read as C's `atoi` reads them, so `F_max = abc` is 0; the prompt repeats, but under `-batch` or with `F_value` the command fails. No field at all is `Error: No objects specified in config file`. Attributes follow under `Please enter the following 'extra' attributes` and `to be sent with your certificate request`, after a newline.

Values are Latin-1, a byte a character, unless `-utf8` or `utf8 = yes`, when they must be UTF-8. `string_mask` (`utf8only` by default, `default`, `pkix`, `nombstr`, or `MASK:` and a number in C's notation) is ANDed with the types each attribute's row of OpenSSL's string table allows; C, emailAddress, serialNumber, DC, dnQualifier and jurisdictionC ignore it, and an attribute the table does not list is a DirectoryString. When nothing is left, a DirectoryString's types are. The first type that holds every character wins: PrintableString, IA5String, TeletexString (Latin-1), BMPString, UTF8String.

## Keys

`-newkey` reads as: digits, an RSA key of that many bits; any prefix of `param` (the empty string and `p` included) with a file after its colon, the parameters there (`Parameter file requested but no path given: X` without one); `ALG:BITS`; `ALG:FILE`, the parameters of an EC PARAMETERS block or of a certificate's key (`Cannot open parameter file F`, `Error reading parameter file F`, `Key type does not match parameters`); or `ALG` alone. An unknown algorithm is `Error allocating keygen context`; `-pkeyopt` that the algorithm refuses is `Key parameter error "OPT"`, a size below 512 `Error setting keysize`, and a key that cannot be made (`EC` with no curve) `req: Error generating ALG key`. `-verbose` says `Generating ALG key with N bits`, ALG as typed and N the size given, the parameters' size, or `default_bits` (2,048), whatever the algorithm. Without `-newkey` and `-key` the key is RSA of `default_bits`.

The key goes to `-keyout`, else `default_keyfile` when there is no `-key`, else stdout before the request, created readable by its owner only (`req: Can't open "F" for writing, REASON`). `-verbose` says `Writing private key to 'F'`, or `to stdout`, on stdout. Unless `-noenc`, `-nodes` or `encrypt_key = no`, it is encrypted with `-cipher`, or AES-256-CBC, under `-passout`, `output_password`, or `Enter PEM pass phrase:` asked twice (`Verifying - `), at least four characters; the file is created before the prompt, so a failed prompt leaves it empty. A key that cannot sign (X25519, ML-KEM) is written, and then the request fails with only the error stack.

## Certificates

The serial is `-set_serial` or random, the dates `-not_before` or now and `-not_after` or now plus `-days` (30): `-days` counts from now, not from `-not_before`. Without `-CA` the issuer is the subject, and, from `-in`, the request's own subject even when `-subj` replaces it. 4.1.1 adds no extension of its own: only the section's, then `-addext`'s, replacing them, then the request's under `-copy_extensions`, which `copy` and `copyall` keep behind the section's. The key placed is the request's, or `-key`'s, or the new one.

## The text form

`-text` prints a request as `Certificate Request:`, `Data:`, `Version: 1 (0x0)`, the subject and key as a certificate prints them, `Attributes:`, and `Requested Extensions:` with each extension at width 16, then the signature, 24 octets to a line. Attributes print by long name padded to 25 and `:`, each later value of one attribute on a line of 25 spaces and `:`; a value prints as its octets for PrintableString, NumericString, TeletexString, IA5String and UTF8String and as `unable to print attribute` for any other type. `(none)` prints when the attributes field is there and empty, and nothing when it is missing; `Requested Extensions:` prints even when there are none. A request just made lists its attributes in the order they were made, and the request read back in DER's sorted order. `-reqopt` takes `-certopt`'s words and `no_attributes`, which leaves out the attributes but not the extensions; words are case-insensitive, and a list with an empty item or an empty value after `:` changes nothing and is no error (both now hold for `x509 -certopt` too). The CT precertificate poison prints `NULL` when its value is the DER of NULL.

## Agreement with the oracles

`crates/oxi-ssl-conformance/tests/cli_req.rs` runs each comparison through `oxi-ssl` and both oracles; 4.1.1 must agree on every run but the differences below, and 3.5.10 is counted.

| Comparison | Runs | 4.1.1 | 3.5.10 |
|---|---|---|---|
| `req` corpus cases, live | 256 | 256 | 167 |
| pending `req` lines, live | 20 | 7, and 13 listed differences | 7 |
| `-text -verify` and the printing options on every request of `x509-csr/` from both oracles, PEM and DER | 476 | 476 | 238 |
| a request, a self-signed certificate and a CA-signed certificate of 13 key families made by each side and read, printed and verified by the other | 39 files each way | all checks pass | all checks pass |
| the same files where the signature is deterministic (all but RSA-PSS), byte for byte | 36 | 36 | 36 |
| keys `-newkey` makes at random (RSA, RSA-PSS, Ed25519, Ed448, ML-DSA-65, SLH-DSA-SHA2-128f, P-256), plain and under `-passout`, read by the other side with the requests they sign | 56 | all read | all read |
| corpus replay (`corpus.rs` and `rust-anything app replay`), every command | 4,087 | all pass | |

3.5.10 differs by design: it dumps keys 15 octets to a line and signatures 18, and prints `-verbose`'s and some refusals' lines its own way.

## Differences

- RSA key generation prints no progress dots; the oracle's are random, so `-quiet` output agrees.
- `-x509v1`: the X.509 library writes version 3 certificates only.
- `-precert`: RFC 6962 section 3.1 makes the poison's extnValue the DER of NULL; the oracle writes it empty, and prints its empty value as nothing.
- What RFC 5280 forbids and the library refuses to sign: a zero or negative serial number, and an empty issuer (`-subj /` with `-x509`). The oracle writes them.
- RFC 2985 section 5.4.1 makes challengePassword a DirectoryString: under a mask that allows an IA5String the oracle writes one for a value PrintableString cannot hold, oxi-ssl the TeletexString.
- `-vfyopt`, `-writerand`, DSA, key-file ciphers other than AES-CBC and `-provider` with a provider oxi-ssl cannot load are not implemented.
- Without `OPENSSL_CONF` and `-config`, oxi-ssl reads no configuration and `-verbose` names none; the oracle reads its built-in path.
- The oracle prints its error stack before its own line for a request that does not load and a `-subj` value that does not fit, and within its own line for an `-addext` line that does not parse; `cli_req.rs` compares those live.

## Mutations

93 one-line mutants, applied one at a time with `cargo test -p oxi-ssl-cli` run on each: 52 in `req.rs` (at least one for every option the command acts on, and the order of its warnings, checks and printing), 12 in `req/name.rs` (the header, `prompt = no`, field names, `+`, the four field settings, `.`, the missing newline, `-batch`), 10 in `req/newkey.rs` (the forms of `-newkey`, parameter files, `default_bits`, `default_keyfile`, `-verbose`'s lines, the passphrase's least length), 9 in `dn.rs` (the mask fallback, the rows the mask leaves alone, the order of types, `pkix`, `nombstr`, `MASK:`, the PKCS #9 least lengths) and 10 in `certtext.rs` (the request's text form, `(none)`, the attribute printers, `-reqopt` words and lists, the poison). All 93 are killed. 84 were killed on the first pass by the corpus replay and the unit tests as they stood; the other 9 were killed after unit tests were added for what the corpus cannot see, since the oracle prints its error stack around those lines or the output is random (the load messages under `-inform`, the warnings after a new key, `default_bits`, a request with no attributes field, a second attribute value, a value of a type that does not print, the NumericString, the poison). One of the 9, the refusal of an empty `prompt = no` value, survived because it was wrong: the oracle takes an empty value where its attribute's row allows one (`title =`) and refuses it only through the row's least length, so the refusal went and its mutant became one on the PKCS #9 least lengths.

## Speed

Each run is one process, start included, against 4.1.1 on the same machine, interleaved, median of N; the machine was shared with other builds (measured).

| Operation | Runs | oxi-ssl | openssl 4.1.1 |
|---|---|---|---|
| read an ML-DSA-65 request, `-text -verify` | 100 | 4.1 ms | 8.8 ms |
| read an SLH-DSA-SHA2-128s request, `-text -verify` | 100 | 4.6 ms | 9.0 ms |
| read an RSA request, `-text -verify` | 100 | 3.0 ms | 7.5 ms |
| sign an Ed25519 request | 100 | 2.6 ms | 7.2 ms |
| sign an ML-DSA-65 request | 100 | 4.1 ms | 9.0 ms |
| sign an SLH-DSA-SHA2-128f request | 50 | 24.7 ms | 16.9 ms |
| sign an RSA-2048 request | 100 | 4.8 ms | 10.0 ms |
| a self-signed ML-DSA-65 certificate | 100 | 4.9 ms | 11.2 ms |
| `-newkey ML-DSA-65` | 100 | 3.9 ms | 9.5 ms |
| `-newkey rsa:2048` | 20 | 75.7 ms | 76.2 ms |

Most of each oxi-ssl run is process start and file reading; the oracle's start loads its providers. SLH-DSA-SHA2-128f signing is the one slower operation: its thousands of SHA-256 compressions run in portable code, where the oracle uses the CPU's SHA extensions, which need `unsafe` (inferred from the library's SLH-DSA timings; the CLI adds nothing to it).
