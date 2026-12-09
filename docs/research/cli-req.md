# `req` as the oracles run it

Black-box behavior of `openssl req` 4.1.1 that openssl-req(1) and config(5) do not spell out, found by running the binaries, and where oxi-ssl differs. `oxi-ssl` follows 4.1.1 (ADR 0005). Commands ran with `OPENSSL_CONF=/dev/null` and stdin from `/dev/null` in a copy of the corpus fixtures (`rust/app-cases/files/`), so `keys/ED25519.pem`, `x509/leaf.csr` and `x509/ca.pem` below are those files. Every behavior below has a case in `rust/app-cases/` (the `req-*` cases, and the `x509-config-*` and `x509-*` cases for the configuration and extension code `x509` shares) unless it says otherwise, and every command line oxi-ssl answers otherwise is in `rust/app-cases/pending.jsonl` with its reason. No OpenSSL source was read.

The code: `crates/oxi-ssl-cli/src/commands/req.rs` is the command, `req/name.rs` makes the subject and attributes from `-subj` or the configuration, `req/newkey.rs` reads `-newkey` and writes `-keyout`, and `req/spec.rs` is the option table. It shares the configuration reader (`config.rs`), the extension sections (`x509v3.rs`), the name parser (`dn.rs`, which now takes `string_mask` and UTF-8 input) and the text printer (`certtext.rs`, which now prints requests) with `x509`, and `genpkey`'s key generation.

## The order of the steps

1. The options, each checked where it stands: formats, numbers, `-reqopt` and `-nameopt` values, `-set_serial` (`Serial number supplied twice`), `-copy_extensions` (`Invalid extension copy option: "X"`), `-cipher` (`Unknown cipher: X` and the usage hint), and `-addext`, whose key must be there (`Parse error on -addext: missing '='`, `... missing key`) and new (`Duplicate extension name: K`, the key trimmed). A second unlisted option is `Multiple digest or unknown options`.
2. `Warning: Ignoring -days without -x509; not generating a certificate`, and the same for `-not_before` and `-not_after`.
3. The passphrases (`-passin`, `-passout`), before the configuration file: `Error getting passwords`.
4. The configuration: `-config`, else `$OPENSSL_CONF`; `Using configuration from F` under `-verbose`; `Can't open "F" for reading, REASON`; `req: Error on line N of config file "F"`. Its section is `-section`'s or `req`, each setting falling back to the default section. Then `string_mask` (`Invalid global string mask setting X`) and `utf8 = yes`. How the file is read is below, under "The configuration file".
5. The `-addext` lines, joined into a configuration of their own and read as one, so quotes, escapes, `$` and `#` work as in a file: `req: Error on line N of config input`, where the oracle runs its error stack on after the message on the same line.
6. The extension section: `-extensions` or `-reqexts`, else `x509_extensions` when a certificate is made and `req_extensions` when a request is, checked without a certificate: `Error checking x509 extension section S` or `... request extension section S`. Then the `-addext` lines: `Error checking x509 extensions defined via -addext`, for a request too. When the extensions are built, a line the certificate or request cannot meet is `Error adding x509 extensions from section S` or `Error adding request extensions from section S`, and in `-addext` `Error adding x509 extensions defined via -addext` or `... request ...` (`authorityKeyIdentifier=keyid:always` with no key identifier, `subjectAltName=email:move` with an address in the subject).
7. `-key`, with `-passin` or `input_password`: `Could not open file or uri for loading private key from F: REASON`, then `Warning: Not generating key via given -newkey option since -key is given`.
8. A new key, when a request is made without `-key`, written before anything else is made, and `-----` on stderr after it; `-key` with `-keyout` writes that key the same way, even when a request is read. When the key's file and `-out` are the same string (`-keyout k.pem -out k.pem`, or `default_keyfile`), the request or certificate goes after the key in that file; `./k.pem` against `k.pem` is another name, and the output replaces the key.
9. `Warning: Not placing -key in cert or request since request is used`, `Warning: Ignoring -in option since -new or -newkey or -precert is given`, `Warning: Ignoring -CAkey option since no -CA option is given`, `Warning: Ignoring -precert flag since no cert is produced`.
10. The request of `-in`, or stdin, when none is made: its self-signature is checked as it loads, `Warning: CSR self-signature does not match the contents` when the signature is wrong and `Warning: error while verifying CSR self-signature` when it cannot be checked (a signature algorithm for another key type), and the command goes on.
11. For a certificate with no key and no CA: `Must provide a signature key using -key or provide -CA / -CAkey`.
12. The subject and attributes, or `-subj` on a request read, which replaces the subject and keeps the old signature.
13. For a certificate: the CA's key (`Could not open file or uri for loading issuer private key from -CA arg from F` or `-CAkey arg`), its certificate (`Could not find or decode certificate of issuer cert from -CA arg from F`), `Issuer CA certificate and key do not match`, `Warning: Not using -key or -newkey for signing since -CA option is given` (for `-key` only), the dates (`start date is invalid, it should be "today" or have format [CC]YYMMDDHHMMSSZ`, `Error: end date before start date`, `Error setting notAfter certificate field` past year 9999), then, for a certificate from `-in` without `-copy_extensions`, `Warning: No -copy_extensions given; ignoring any extensions in the request` whether or not it asks for any, `Warning: Signature key and public key of cert do not match`, the extensions, and the signature.
14. `-verify`: `Certificate request self-signature verify OK` on stdout; `Certificate request self-signature verify failure` and exit 1 when the signature does not match; exit 1 with nothing but the error stack when it cannot be checked: `-key`'s key is of another type than the signature, or a certificate was made from no request, whose request is never signed.
15. The output opens only now, so a failure before leaves no file; then `-pubkey`, `-text`, `-subject`, `-modulus` (`Wrong Algorithm type` for a key that is not RSA), in that order whatever the order given, and the request or certificate unless `-noout`, under `NEW CERTIFICATE REQUEST` with `-newhdr`.

`-x509`, `-x509v1` and `-CA` make a certificate; a certificate without `-in` makes its request too. `-new`, `-newkey` and `-precert` make a request.

## Names and attributes

`-subj` is read as `x509` reads it (`docs/research/cli-x509.md`), but under `req`'s string settings, and its notes are `req warning:` and `req hint:`. Without it, `distinguished_name` names the section (`Unable to get 'S' section`); a request also takes the `attributes` section, which a certificate, or `-subj`, leaves out.

With `prompt = no` (exactly `no`) each line is a field and its value: a field's name loses its text up to the first `.`, `:` or `,`, and a `+` before it joins the RDN before. An unknown field, an empty value, or a value that does not fit is `Error making certificate request`; an empty or missing section is `Error: No objects specified in config file` first.

Otherwise each line is a field and its prompt, and `F_default`, `F_min`, `F_max` and `F_value` modify it; unknown fields are skipped. Unless `-batch`, the seven lines starting `You are about to be asked to enter information` go to stderr, then each prompt as `PROMPT [DEFAULT]:` with no newline. A line read from stdin (at most 1,023 bytes) is the value; an empty one takes the default or leaves the field out, `.` leaves it out, end of input is `Error making certificate request` right after the prompt, and a last line without its newline is `Missing newline at end of input`. `F_value` is printed after the prompt and taken. The length, in bytes, is checked against `F_min` and `F_max` (`String too short, must be at least N bytes long`, `String too long, must be at most N bytes long`), each read as white space and then decimal digits with no sign, into a C `long` that stops at its largest and then an `int` that keeps the low 32 bits: `F_max = abc`, `+3` and `-5` are 0, `4294967297` is 1, and `2147483648` and a number past a `long` are negative, so no bound; the prompt repeats, but under `-batch` or with `F_value` the command fails. No field at all is `Error: No objects specified in config file`. Attributes follow under `Please enter the following 'extra' attributes` and `to be sent with your certificate request`, after a newline.

Values are Latin-1, a byte a character, unless `-utf8` or `utf8 = yes`, when they must be UTF-8. `string_mask` (`utf8only` by default, `default`, `pkix`, `nombstr`, or `MASK:` and a number as C's `strtoul` reads one: white space, a sign, `0x` hex or `0` octal or decimal, a minus negating modulo 2^64 and a number too large reading as the largest, nothing after the digits, and only the low 32 bits kept, so `MASK:-1` allows every type) is ANDed with the types each attribute's row of OpenSSL's string table allows; C, emailAddress, serialNumber, DC, dnQualifier and jurisdictionC ignore it, and an attribute the table does not list is a DirectoryString. When nothing is left, a DirectoryString's types are. The first type that holds every character wins: PrintableString, IA5String, TeletexString (Latin-1), BMPString, UTF8String. challengePassword takes a PrintableString, else a UTF8String (RFC 2985 section 5.4.1), where the oracle's table allows any DirectoryString and an IA5String.

A prompt answer is the line without its newline; on Windows, whose stdin the oracle reads as text, a CRLF ends a line as an LF does, and elsewhere the CR is part of the answer (`req-prompt-crlf` is a Unix case, and a unit test runs on every platform).

## Keys

`-newkey` reads as: digits, an RSA key of that many bits; any prefix of `param` (the empty string and `p` included) with a file after its colon, the parameters there (`Parameter file requested but no path given: X` without one); `ALG:BITS`; `ALG:FILE`, the parameters of an EC PARAMETERS block or of a certificate's key (`Cannot open parameter file F`, `Error reading parameter file F`, `Key type does not match parameters`); or `ALG` alone. An unknown algorithm is `Error allocating keygen context`; `-pkeyopt` that the algorithm refuses is `Key parameter error "OPT"`, a size below 512 `Error setting keysize`, and a key that cannot be made (`EC` with no curve) `req: Error generating ALG key`. `-verbose` says `Generating ALG key with N bits`, ALG as typed and N the size given, the parameters' size, or `default_bits` (2,048), whatever the algorithm. Without `-newkey` and `-key` the key is RSA of `default_bits`.

The key goes to `-keyout`, else `default_keyfile` when there is no `-key`, else stdout before the request, created readable by its owner only (`req: Can't open "F" for writing, REASON`). `-verbose` says `Writing private key to 'F'`, or `to stdout`, on stdout. Unless `-noenc`, `-nodes`, or the encryption setting is `no`, it is encrypted with `-cipher`, or AES-256-CBC, under `-passout`, `output_password`, or `Enter PEM pass phrase:` asked twice (`Verifying - `), at least four characters; the file is created before the prompt, so a failed prompt leaves it empty. The setting is `encrypt_rsa_key`, in the section and then the default section, and `encrypt_key` only when that is absent anywhere: `encrypt_rsa_key = yes` in the default section encrypts under `encrypt_key = no` in `[req]`. Only `no` exactly turns encryption off (`NO` and an empty value do not); the `req-encrypt-*` cases pair the two settings every way. A key file, request, certificate or parameter file is read to at most 16 MiB (`MAX_INPUT`), where the oracle reads `-key`, `-CA` and `-CAkey` for as long as they give bytes, so `-key /dev/zero` ends at once with `Could not find or decode private key from /dev/zero`. A key that cannot sign (X25519, ML-KEM) is written, and then the request fails with only the error stack.

## Certificates

The serial is `-set_serial` or random, the dates `-not_before` or now and `-not_after` or now plus `-days` (30): `-days` counts from now, not from `-not_before`. Without `-CA` the issuer is the subject, and, from `-in`, the request's own subject even when `-subj` replaces it. The key placed is the request's, or `-key`'s, or the new one.

4.1.1 adds no extension of its own. It starts from the request's extensions under `-copy_extensions` (`copy` and `copyall` alike), then builds the section's lines onto them, then `-addext`'s onto those: a line replaces any extension of its object, the new one going last, and a line that adds none removes it, whether that is `none` or a key identifier there is none of (`authorityKeyIdentifier=keyid` with no subjectKeyIdentifier drops an `issuer` one). So `-addext subjectKeyIdentifier=none` drops the section's, `-addext authorityKeyIdentifier=keyid` takes the section's key identifier, and `2.5.29.14=DER:...` then `subjectKeyIdentifier=none` in one section leaves none. `x509 -extfile` builds the same way onto the request's extensions under `x509 -req -copy_extensions`, and onto the certificate's when one is signed again.

authorityKeyIdentifier takes what the signer gives: a certificate signed by its own key takes its own subjectKeyIdentifier, as built so far, for `keyid` and its subject and serial for `issuer`; one signed by a CA takes the CA's; one signed by another key with no certificate (`req -x509 -in` with `-key`, `x509 -force_pubkey`) takes that key's identifier (SHA-1 of its public key bits) for `keyid`, and has nothing for `issuer`, which `issuer` leaves out and `issuer:always` refuses (`Error adding x509 extensions from section S`).

## `-sigopt`

Each `-sigopt` is set as a signature parameter of the signing key's type, after the digest for the keys that sign one (RSA, RSA-PSS and EC, `-digest` or SHA-256, or an RSA-PSS key's own), by the table `dgst -sigopt` and `pkeyutl -pkeyopt` use (`crates/oxi-ssl-cli/src/keys/signature.rs`); an option the type does not take, or a value it refuses, is `parameter error "OPT"`, and a value without its colon too. RSA takes `rsa_padding_mode` (`pss`, `pkcs1`; any unknown mode, `PSS` and `oaep` among them, changes nothing; `none` is refused once the digest is set; `x931` fails with only the error stack), and `rsa_pss_saltlen` and `rsa_mgf1_md` after PSS is set, in that order; an RSA-PSS key refuses `pkcs1`, `none` and `x931`, and a restricted one a salt below its minimum and `auto`; a salt length is a number up to 2^31 - 1 or `digest` (-1), `max` (-3), `auto` (-2) or `auto-digestmax` (-4), and `max` and `auto` sign with emLen - hLen - 2 octets of salt. EC takes `nonce-type` (an unsigned number, 1 for RFC 6979) and `digest` naming the digest already set. Ed25519 and Ed448 take `instance` and `context-string`; ML-DSA and SLH-DSA take `deterministic` (a number in C's notation; ML-DSA is deterministic for 1 alone, SLH-DSA for any number but 0 and -1), `context-string`, `message-encoding`, `test-entropy` of the right length, and ML-DSA `mu`. Of the accepted ones, pure Ed25519 with a context, a μ and ANSI X9.31 fail with only the error stack, as in the oracle, and a context, a prehash instance, `message-encoding:0` and test entropy are differences (below).

## The configuration file

`req -config`, `-addext` and `x509 -extfile` share one reader (`crates/oxi-ssl-cli/src/config.rs`); `docs/research/cli-x509.md` has its syntax, and these are the rules this round found and the `x509-config-*` and `req-config-*` cases show:

- One UTF-8 byte-order mark opens the file the command is given; a second one, or one opening a file it includes, is text (`Error on line 1`).
- The file is read in pieces of at most 510 bytes, each ending after its first newline. A piece is cut at its first NUL. An empty piece where a line starts ends the file; an empty piece in a line under way ends that line. A piece that ends in a newline or carriage return, which are stripped, ends its line, and any other piece joins the next to it, so a NUL also takes the newline after it (`nsComment = a<NUL>junk` and `issuerAltName = DNS:b` on the next line make the comment `aissuerAltName=DNS:b`). A line that ends in a backslash not itself escaped loses it and continues; a piece that ends in one without ending its line keeps it, to escape the next piece's first byte.
- `Error on line N` counts the lines read in every file so far, included files among them: an error on the second line of a file included from the second line is on line 4. A line joined by a NUL counts once, one joined by a backslash twice.
- White space is space, tab, carriage return and newline; a vertical tab or form feed is part of a name or value, where C's `isspace` would skip it, and a section name with one is `missing close square bracket`.
- A section name takes the escapes a value takes (`\n`, `\r`, `\t`, `\b`, and any other byte as itself), so `[a\]b]` is `a]b` and `[a\ ]` keeps its space; white space inside a name stays, and after it only when escaped.
- Sections and names are found through hash tables, and a name assigned again leaves a hole rather than shifting the ones after it, so reading takes time in proportion to the file (the timing below).
- A file is read to at most 16 MiB; one the oracle would read past that, where no NUL piece ends it first, is `Error on line N` (`/dev/zero`, whose first piece is a NUL, reads as empty, as in the oracle).
- An `ASN1:` value may do at most a mebibyte of work, the bytes of the strings it reads and of the elements it makes counted at every level, per section built; past that it is `Error checking extension section S`. A section whose lines name another twice over doubles its output at each of the 32 levels the depth bound allows, which the oracle builds until memory runs out.

## The text form

`-text` prints a request as `Certificate Request:`, `Data:`, `Version: 1 (0x0)`, the subject and key as a certificate prints them, `Attributes:`, and `Requested Extensions:` with each extension at width 16, then the signature, 24 octets to a line. Attributes print by long name padded to 25 and `:`, each later value of one attribute on a line of 25 spaces and `:`; a value prints as its octets for PrintableString, NumericString, TeletexString, IA5String and UTF8String and as `unable to print attribute` for any other type. `(none)` prints when the attributes field is there and empty, and nothing when it is missing; `Requested Extensions:` prints even when there are none. A request just made lists its attributes in the order they were made, and the request read back in DER's sorted order. `-reqopt` takes `-certopt`'s words and `no_attributes`, which leaves out the attributes but not the extensions; words are case-insensitive, and a list with an empty item or an empty value after `:` changes nothing and is no error (both now hold for `x509 -certopt` too). The CT precertificate poison prints `NULL` when its value is the DER of NULL.

## Agreement with the oracles

`crates/oxi-ssl-conformance/tests/cli_req.rs` runs each comparison through `oxi-ssl` and both oracles; 4.1.1 must agree on every run but the differences below, and 3.5.10 is counted.

| Comparison | Runs | 4.1.1 | 3.5.10 |
|---|---|---|---|
| `req` corpus cases, live | 434 | 434 | 318 |
| pending `req` lines, live | 44 | 7, and 37 listed differences | 7 |
| `-text -verify` and the printing options on every request of `x509-csr/` from both oracles, PEM and DER | 476 | 476 | 238 |
| a request, a self-signed certificate and a CA-signed certificate of 13 key families made by each side and read, printed and verified by the other | 39 files each way | all checks pass | all checks pass |
| the same files where the signature is deterministic (all but RSA-PSS), byte for byte | 36 | 36 | 36 |
| keys `-newkey` makes at random (RSA, RSA-PSS, Ed25519, Ed448, ML-DSA-65, SLH-DSA-SHA2-128f, P-256), plain and under `-passout`, read by the other side with the requests they sign | 56 | all read | all read |
| the cipher a new key is encrypted with, as `asn1parse` names it | 1 per oracle | AES-256-CBC on both sides | the same |
| `/dev/zero` as `-in`, stdin, `-key`, `-CA` and `-CAkey` (Unix) | 6 | exit 1 with 4.1.1's line where it stops; oxi-ssl alone where it reads on | exit 1 |
| corpus replay (`corpus.rs` and `rust-anything app replay`), every command | 5,997 | all pass | |

3.5.10 differs by design: it dumps keys 15 octets to a line and signatures 18, and prints `-verbose`'s and some refusals' lines its own way.

## Differences

- RSA key generation prints no progress dots; the oracle's are random, so `-quiet` output agrees.
- `-x509v1`: the X.509 library writes version 3 certificates only.
- `-precert`: RFC 6962 section 3.1 makes the poison's extnValue the DER of NULL; the oracle writes it empty, and prints its empty value as nothing.
- What RFC 5280 forbids and the library refuses to sign: a zero or negative serial number, and an empty issuer (`-subj /` with `-x509`). The oracle writes them.
- RFC 2985 section 5.4.1 makes challengePassword a DirectoryString that SHOULD be a PrintableString and else a UTF8String: under a mask that allows an IA5String the oracle writes one, which is no DirectoryString, for a value PrintableString cannot hold, and oxi-ssl the UTF8String; under `nombstr`, which allows no UTF8String, oxi-ssl refuses such a value (`Error making certificate request`).
- What RFC 5280 forbids and the library refuses to sign also includes a serial number longer than 20 octets (section 4.1.2.2), which says `Serial number must be at most 20 octets`; `x509 -set_serial` says the same, prefixed `x509:` (`pending.jsonl`, `x509-serial-long`).
- Requests the oracle reads and the relevant RFC refuses, which the library does not read (`error: unable to load X509 request from file 'F'`): an Ed25519 AlgorithmIdentifier with parameters (RFC 8410 section 3), an attribute with no values (RFC 2986 section 4.1), BER in the signed part (a BOOLEAN of 01, an indefinite or long-form length; RFC 2986 section 4.2 signs the DER), a challengePassword with no value, two values or twice, and two extensionRequest values or attributes (RFC 2985 sections 5.4.1 and 5.4.2), an extensionRequest that is not Extensions, an explicit critical FALSE (X.690 section 11.5), an extension twice (RFC 5280 section 4.2), version 1 (RFC 2986 section 4.1), and bytes after the request. Each is a `req-crafted-*` pending line.
- `-sigopt` values the oracle signs with but no certificate signature algorithm names: a context string for ML-DSA (RFC 9881 section 3), SLH-DSA (RFC 9909 section 1) and Ed448, the Ed25519ph and Ed448ph instances (RFC 8410 section 1), ML-DSA and SLH-DSA with `message-encoding:0`, and test entropy are `parameter error "OPT"`, naming the option that asked for it.
- `-md5` with an RSA key is refused with no message: RFC 6151 section 2 says MD5 is no longer acceptable for digital signatures, and the library has no MD5 signature algorithm. `x509 -md5` is refused the same way (`x509-md5`).
- The oracle reads `-key`, `-CA` and `-CAkey` for as long as the file gives bytes, so `/dev/zero` never ends; oxi-ssl stops at 16 MiB and says the file holds no key.
- `-vfyopt`: 4.1.1 takes no name but the SM2 identifiers, so every other fails the self-signature check: `parameter error "OPT"` and `Warning: error while verifying CSR self-signature` as a request loads, and `parameter error "OPT"` with exit 1 under `-verify`, a new request's included (`req-vfyopt*`). oxi-ssl's verifiers take no parameters and refuse the SM2 ones too (pending, `req-vfyopt-distid`: SM2 is tier 4).
- `-writerand`, DSA, key-file ciphers other than AES-CBC and `-provider` with a provider oxi-ssl cannot load are not implemented.
- Without `OPENSSL_CONF` and `-config`, oxi-ssl reads no configuration and `-verbose` names none; the oracle reads its built-in path.
- The oracle prints its error stack before its own line for a request that does not load and a `-subj` value that does not fit, and within its own line for an `-addext` line that does not parse; `cli_req.rs` compares those live.

## Mutations

93 one-line mutants, applied one at a time with `cargo test -p oxi-ssl-cli` run on each: 52 in `req.rs` (at least one for every option the command acts on, and the order of its warnings, checks and printing), 12 in `req/name.rs` (the header, `prompt = no`, field names, `+`, the four field settings, `.`, the missing newline, `-batch`), 10 in `req/newkey.rs` (the forms of `-newkey`, parameter files, `default_bits`, `default_keyfile`, `-verbose`'s lines, the passphrase's least length), 9 in `dn.rs` (the mask fallback, the rows the mask leaves alone, the order of types, `pkix`, `nombstr`, `MASK:`, the PKCS #9 least lengths) and 10 in `certtext.rs` (the request's text form, `(none)`, the attribute printers, `-reqopt` words and lists, the poison). All 93 are killed. 84 were killed on the first pass by the corpus replay and the unit tests as they stood; the other 9 were killed after unit tests were added for what the corpus cannot see, since the oracle prints its error stack around those lines or the output is random (the load messages under `-inform`, the warnings after a new key, `default_bits`, a request with no attributes field, a second attribute value, a value of a type that does not print, the NumericString, the poison). One of the 9, the refusal of an empty `prompt = no` value, survived because it was wrong: the oracle takes an empty value where its attribute's row allows one (`title =`) and refuses it only through the row's least length, so the refusal went and its mutant became one on the PKCS #9 least lengths.

The first independent review of this round ran 20 one-line mutants over `req` and the configuration and extension code it shares; seven survived both `cargo test -p oxi-ssl-cli` and the oracle tests. Each now has a case, on the code as it stands where the fix moved its line: a backslash taken as it is in a section name (the `x509-config-section-escaped-*` cases), a folder included from a folder (`x509-config-include-folder-in-folder`), `includedir` winning over `OPENSSL_CONF_INCLUDE` (`x509-config-include-env-over-includedir`), a `#` in single quotes starting a comment (`req-cnf-quote-hash`), a sign read in `_min` (`req-prompt-min-*`), a NUL that no longer cuts a piece (`x509-config-nul-*`), and AES-128-CBC as the default key cipher (a unit test reads the cipher's object out of the key, and `cli_req.rs` compares it with the oracles'). Thirty more one-line mutants were run on this round's fixes, one or more per item: the encryption setting's order, `-addext` and `none` against what came before, the signer of an authorityKeyIdentifier, the boolean's spaces, `-sigopt`'s digest, salts, nonce and refusals, the messages, the shared output file, the hash tables, the byte-order mark, the input bound, the generator's work, the warning's place, the load warnings, `MASK:`, challengePassword, section escapes, white space, NUL pieces, the bounds of `_min` and `_max`, and the line count. With the seven above, 31 of the 37 were killed on the first pass; the six that lived showed cases too weak to see them (the PSS cases printed no parameters, the folder case failed before it read the folder, no case gave a restricted key another digest) and two things only a unit test sees (the work bound driven by output rather than text, and the option a refusal names). With those cases and tests all 37 are killed by `cargo test -p oxi-ssl-cli`.

## Configuration size and endless input

Reading a configuration file, `req -new -key keys/ED25519.pem -subj /CN=a -noout -config F`, one process per run, best of three (one run for the base build), on the shared machine (measured). The base build is the code before this round (e990d933); the files are the review's (`k=v` lines in one section, and `[sN]` sections of one line each).

| File | 4.1.1 | 3.5.10 | oxi-ssl before | oxi-ssl |
|---|---|---|---|---|
| 20,000 keys in one section | 0.020 s, 12 MiB | 0.020 s, 12 MiB | 0.49 s, 12 MiB | 0.022 s, 12 MiB |
| 100,000 keys in one section (889 KB) | 0.075 s, 21 MiB | 0.077 s, 20 MiB | 21.4 s, 14 MiB | 0.083 s, 29 MiB |
| 20,000 sections | 0.068 s, 14 MiB | 0.077 s, 13 MiB | 0.62 s, 12 MiB | 0.044 s, 19 MiB |
| 100,000 sections (1.3 MB) | 0.335 s, 40 MiB | 0.336 s, 38 MiB | 115 s, 37 MiB | 0.163 s, 69 MiB |

The time now grows with the file, as the oracle's does; the memory is the hash tables' and the second copy of each name they keep.

Each place `req` reads a file whole, given `/dev/zero`, under a 2 GiB address-space cap and a 10 s deadline (measured):

| Place | 4.1.1 | 3.5.10 | oxi-ssl before | oxi-ssl |
|---|---|---|---|---|
| `-in` | 0.01 s, 8 MiB, exit 1 | 0.01 s, 8 MiB, exit 1 | 0.83 s, 1026 MiB, exit 1 | 0.09 s, 36 MiB, exit 1 |
| stdin | 0.01 s, 8 MiB, exit 1 | 0.01 s, 8 MiB, exit 1 | 2.20 s, 1027 MiB, exit 1 | 0.09 s, 36 MiB, exit 1 |
| `-newkey ec:` | 0.02 s, 8 MiB, exit 1 | 0.02 s, 8 MiB, exit 1 | 0.81 s, 1026 MiB, exit 1 | 0.08 s, 36 MiB, exit 1 |
| `-newkey param:` | 0.02 s, 8 MiB, exit 1 | 0.02 s, 8 MiB, exit 1 | 0.83 s, 1027 MiB, exit 1 | 0.09 s, 36 MiB, exit 1 |
| `-key` | past 10 s, 8 MiB | past 10 s, 8 MiB | 2.34 s, 1027 MiB, abort | 0.09 s, 36 MiB, exit 1 |
| `-CA` | past 10 s, 8 MiB | past 10 s, 8 MiB | 2.10 s, 1027 MiB, abort | 0.08 s, 37 MiB, exit 1 |
| `-CAkey` | past 10 s, 8 MiB | past 10 s, 8 MiB | 1.83 s, 1027 MiB, abort | 0.07 s, 37 MiB, exit 1 |
| `-config` | 0.01 s, 8 MiB, exit 0 | 0.01 s, 8 MiB, exit 0 | 0.74 s, 1026 MiB, exit 0 | 0.02 s, 20 MiB, exit 0 |

Without the cap the base build grows until memory runs out. Now each read stops at 16 MiB (two buffers of it at most while it grows), and the configuration reader stops at the NUL piece that opens `/dev/zero`, as the oracle does. An `ASN1:` section of 30 levels, each naming the next twice (1.1 KB), now fails in 7 ms at 12 MiB; both oracles run until killed.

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
