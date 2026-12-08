# `asn1parse`, `passwd`, `prime`, and `rehash` as the oracles run them

Black-box behavior of `openssl` 4.1.1 that the man pages do not spell out, found by running the binary, and where 3.5.10 differs. `oxi-ssl` follows 4.1.1 (ADR 0005). The corpus in `rust/app-cases/` records 348 command lines of these four commands; `pending.jsonl` holds 16 more with their reasons; `crates/oxi-ssl-conformance/tests/cli_utils.rs` checks against both oracles what no recording can hold: random salts and primes, links made before `rehash` runs, a folder nobody may write, and 400 BER inputs built at random from a fixed seed.

## Differences between 3.5.10 and 4.1.1

Running the first 338 of those lines with the 3.5.10 binary differs on 14, all of them `prime -in`, `prime` values that do not parse, and one `rehash` warning, and `prime -help` differs too:

| 4.1.1 | 3.5.10 | Command |
|---|---|---|
| `prime -in` reads numbers from files | `prime: Unknown option: -in`, exit 1 | `openssl prime -in n.txt` |
| a value that does not parse prints `Failed to process value (V)` and the next is checked, exit 0 | the first such value stops the command, exit 1 | `openssl prime abc 11` |
| `rehash: warning: skipping F, it does not contain exactly one certificate or CRL in PEM format` | the same without ` in PEM format` | `openssl rehash d` with a key file in `d` |
| `prime -help` lists `-in`, and `-hex` as "Enables hex format for output from prime generation or input to primality checking" | no `-in`, `-hex` as "Hex output" | `openssl prime -help` |

`asn1parse` and `passwd` agree on every line, and so do the random cases of `cli_utils.rs`.

## asn1parse

### Input

- The default format is PEM, and 4.1.1 needs the BEGIN and END lines: bare base64 gives `Error reading PEM file` on stderr, exit 1. openssl-asn1parse(1) still says data without them is read as base64. `-strictpem` sets the format to PEM where it stands, so `-strictpem -inform DER` reads DER.
- The first block is read whatever its label, by the rules `docs/research/pem-leniency.md` lists. RFC 1421 headers are read past up to the blank line after them. A blank line inside the base64 makes the oracle take the lines before it for headers and decode other bytes; `oxi_ssl::pem` refuses that on purpose, so that case is pending.
- `-inform` takes a format by its first letter as other commands do, and refuses the rest naming `pem der b64`: `Bad format "s"; must be one of:  pem der b64`.
- `-inform B64` reads base64 as `enc -a -d` does (`docs/research/cli-enc.md`, "Base64"): the BEGIN line is skipped, a junk line before the data decodes as base64 if it can, and data after the padding ends the input with nothing decoded from its block.
- Empty input, in any format but PEM, gives `Error: offset out of range`, exit 1.
- `-in` is opened even when `-genstr` or `-genconf` makes the data, and its absence is an error there too.

### Lines

Each element prints `%5d:d=%-2d hl=%d l=%4d ` (`l=inf  ` for an indefinite length), `cons: ` or `prim: `, with `-i` one space per depth, and the type name padded to 18 columns. A tag outside the universal class prints `cont [ n ]`, `appl [ n ]`, or `priv [ n ] `, the last with a space at the end, which shows when the name fills the column; a universal tag with no name prints `<ASN1 n>` (11, 13 to 15, 29, and past 30).

- BOOLEAN of one byte prints `:` and its value in decimal; of none `:BAD BOOLEAN:[]`; of more `:BAD BOOLEAN:` and the first byte, `:[`, the bytes in hex, `]`.
- INTEGER and ENUMERATED print the sign and the magnitude in upper-case hex, two digits a byte (`:-81` for `ff 7f`, `:80` for `00 80`, `:00` for zero); empty or not in shortest form, `:BAD INTEGER:[hex]`.
- OBJECT prints the long name, else the short name, else the dotted form with arcs of any size, up to 586 contents octets; a valid OBJECT of 587 or more prints `:<INVALID>` and then a hex dump of its contents in `BIO_dump`'s layout, without indent and whatever `-dump` says, and an empty line (`asn1parse-object-586`, `asn1parse-object-587`). Contents that end inside a subidentifier or start one with `0x80` print `:BAD OBJECT:[hex]` at any length. The bound also keeps the decimal arcs cheap: a 512 kB arc took 12.5 s to print before it.
- OCTET STRING prints `:` and the bytes when all are printable ASCII, tab, CR, or LF; otherwise `[HEX DUMP]:` and upper-case hex, or a dump with `-dump` or `-dlimit`.
- UTF8, NUMERIC, PRINTABLE, T61, IA5, VISIBLE strings and both times print `:` and the bytes as they are.
- BMPSTRING prints nothing and is never dumped. NULL, BIT STRING, EOC, a primitive SEQUENCE or SET, and every other universal type print nothing but their dump, `BIO_dump_indent` lines six spaces in, with `-dump`; `-dlimit N` dumps the first N bytes. The later of `-dump` and `-dlimit` wins. Primitives outside the universal class are never dumped.

### The walk

- A header takes a tag number past 30 in base 128, a leading `0x80` octet included (`1f 80 80 01` is BOOLEAN with `hl=5`), up to 2^31 - 1; a length takes any number of leading zero octets, then at most eight more, at most 2^63 - 1 (`04 89 00 00 00 00 00 00 00 00 01` is an OCTET STRING with `hl=11`). The indefinite form is refused on a primitive. A header cut off, or a length past what is left of the enclosing element, prints `Error in encoding` on stdout and exits 1, without the element's line.
- An end-of-contents element (universal 0, primitive, any length) ends the level it is in once printed; at the top level it ends the walk, exit 0 (`00 00 02 01 01` prints one line). Inside a definite length the walk goes on after it.
- An indefinite length runs to its end-of-contents element or the end of the data, which is not an error (`30 80 02 01 01` prints two lines, exit 0).
- More than 128 levels print `BAD RECURSION DEPTH` on stdout, exit 1.

### -strparse, -offset, -length, -out

- Each `-strparse N`, in order, reads the element at N of the current bytes as OpenSSL reads a value of any type (`d2i_ASN1_TYPE`): a SEQUENCE, a SET, or a tag outside the universal class gives its whole encoding, through its end-of-contents octets; INTEGER and ENUMERATED the magnitude; a BIT STRING its bits with the unused ones cleared; any other universal type its contents, a constructed one's segments joined whatever their tags. A UTCTime under 13 bytes, a GeneralizedTime under 15, a BMPString of odd length, and a UniversalString not a multiple of 4 do not read; nor does a BOOLEAN of other than one byte, a NULL with contents, or a constructed INTEGER, BOOLEAN, NULL, or OBJECT: `Error parsing structure`, exit 1. A good BOOLEAN, NULL, or OBJECT gives `Can't parse BOOLEAN type`, exit 1. An offset at or past the end prints `'N' is out of range` with the option as typed and is skipped.
- `-offset` applies to the bytes after every `-strparse`, wherever it stands on the line: `-offset 4 -strparse 3` digs at byte 3 of the whole data and then starts 4 bytes into what it found. An offset at or past the end gives `Error: offset out of range`, exit 1. `-length` past the end means to the end.
- `-out` is opened before anything is read, so it is left empty when the command fails, and receives exactly the bytes the walk starts on, before the walk.

### -oid

The file is read in pieces of 511 bytes, each line's last character dropped as its newline (so a last line without one loses a letter: `1.2.3.4 sn ln` names it `l`). A line is digits and dots, one more character of any kind, white space, a short name, white space, and a long name to the end, tabs and trailing spaces kept. The identifier text takes leading zeros and one final dot (`1.2.03.4.`), as `OBJ_txt2obj` does. The first line that does not start with a letter or digit, has no identifier, or whose identifier, short name (among short names), or long name (among long names) exists already, ends the file; a line with no names adds an identifier that prints dotted. A missing file is `Can't open "F" for reading, REASON`, exit 1. The oracle stops reading at the first line that ends the file, so `-oid /dev/zero` reads one line; oxi-ssl reads the file whole first, up to 16 MiB, and looks each name up in a hash set of the names added, so a 40,000-line file costs no more than reading it.

### -genstr and -genconf

The generator is the one the x509v3 `ASN1:` values use (`crates/oxi-ssl-cli/src/x509v3.rs`), so its failures print nothing but the oracle's error stack, exit 1. With `-genconf` alone the string is `asn1` of the default section; without it, `Can't find 'asn1' in 'F'`, exit 1. A line the configuration reader refuses gives `asn1parse: Error on line N of config file "F"`. Two places differ, both in the shared generator: it does not check a time value (`UTC:20260101` is refused by the oracle) and reads an identifier in strict dotted form (the oracle takes `OID:1.2.03.4` and `OID:1.2.3.4.`). Both are pending.

### -item

`-item NAME` prints the fields of one value of the type, read in the format `-inform` names (the help's "-inform will be ignored" is out of date), after `-strparse`, `-offset`, and `-length`; `-noout` prints nothing. oxi-ssl prints `X509`, `X509_CRL`, and `CMS_ContentInfo` with the CMS crate's walk (`docs/research/cms-oracle.md`), except that a Name follows its field name directly, in `X509_NAME_print`'s old form. Data that is not one gives `Error parsing item NAME`, exit 1. An unknown name prints `Unknown item name NAME`, `Supported types:`, and the types, four spaces in; the oracle lists its 147, so that case and every type but those three are pending.

## passwd

- The default scheme is MD5-crypt. Any two scheme options, the same one twice included, and any two password sources (`-in`, `-stdin`, the command line, each counted once per use) fail with only `passwd: Use -help for summary.`, exit 1.
- Salts are cut to 8 bytes for the MD5 schemes and 16 for SHA-crypt and kept otherwise as given, `$` included (`-salt ab$cd`). An empty salt works for the MD5 schemes (`$1$$...`, AIX `$...`) and fails SHA-crypt with `Error computing password hash`, exit 1, which also stops the passwords after it; so does an empty password under SHA-crypt, from any source, while MD5-crypt hashes it. A random salt is 8 or 16 characters of `./0-9A-Za-z`, drawn anew for each password.
- SHA-crypt's `rounds=` prefix (case-sensitive) takes what `strtoul` reads in base 10 (white space, a sign, digits; nothing at all is 0; a minus wraps; past 64 bits is the largest), which must end at a `$`, then at least one salt byte; the count is clamped to 1,000 to 999,999,999 and always printed (`rounds=+5$x` prints `rounds=1000$x`). `rounds=0x10$x`, `rounds= $x`, and `rounds=1000$` fail.
- Passwords are cut to 256 bytes. On the command line and at the prompt that prints `Warning: truncating password to 256 characters` unless `-quiet`; from `-in` and `-stdin` it is silent.
- Lines from `-in` and `-stdin` are read with `fgets` in a 257-byte buffer: a piece of at most 256 bytes ending at a newline; when the piece holds no newline before a NUL, pieces of 8,191 bytes are dropped until one does, or until a piece that starts with a NUL, or the end, which also ends the input. A piece that starts with a NUL ends the input at once (`\0\nc\n` hashes nothing). A CR stays in the password, and a last line without a newline is hashed.
- Without a source the prompt is `Password: ` on stderr, an answer of at most 258 bytes, then `Verifying - Password: ` unless `-noverify` or `-salt`; a mismatch prints `Verify failure`, and end of input or a longer answer fails silently, exit 1. On a terminal echo is off, as for every prompt (`crates/oxi-ssl-cli/src/keys/pass.rs`).
- `-table` prints the (cut) password, a tab, and the hash; `-reverse` swaps them and does nothing alone. `-in` of a folder reads nothing and exits 0.
- The schemes come from published descriptions: Ulrich Drepper's SHA-crypt specification (<https://www.akkadia.org/drepper/SHA-crypt.txt>, fetched 2026-12-07, SHA-256 `e06bddaf32416914e3b3bd5a155102ab764455a322ea15f5e9eec1fa114b73a8`), whose fourteen vectors are known-answer tests in `crates/oxi-ssl-cli/src/commands/passwd/crypt.rs`, and MD5-crypt as FreeBSD's author described it, pinned by the man page's three examples and 22 hashes the oracle printed. SHA-crypt repeats the salt `16 + A[0]` times, `A[0]` a byte of a digest of the password, so every count from 16 to 271 is digested and the one wanted chosen with `subtle`. The constant-time scan `scripts/ct-scans/passwd.scan` roots the three schemes' digests, `md5_crypt`, `sha256_crypt` and `sha512_crypt`, kept out of line and not generic, with the password secret; it reaches 12 functions on riscv64 and x86_64 with no finding, every call it gives a secret going to a root of `hash.scan`, and the coverage gate's plants W1 to W3 (`scripts/ct-plants.tsv`) show it catches a branch on the first digest of each scheme and on SHA-crypt's chosen salt digest.
- Passwords from `-stdin` and `-in -` are read 8 KiB at a time, so none passes through std's stdin buffer, which is never wiped; a core dump at exit holds no copy of them.

## prime

- A number is decimal, or hex with `-hex`, digits only: `0x11`, `+11`, `-11` after `--`, a space, and the empty string print `Failed to process value (V)` on stderr and the next number is checked, exit 0. A verdict is `HEX (V) is prime` or `is not prime`, the value in upper-case hex without leading zeros (`B (000011)`).
- `-in` makes every parameter a file of numbers, one a line; a line holds the hex digits it starts with, read in the base `-hex` sets (`7x` is 7, `0x7` is 0, `ab` fails in decimal). Lines are read in pieces of 4,097 bytes: one that fills the buffer without a newline prints `Value in F is over the maximum size (4096 digits)` and the pieces after it are dropped while they fill the buffer, newline or not, so a line of 8,193 digits also loses the line after it. A file that does not open prints `Error opening file F`, a folder `Read error in F`, and the next file is read; exit 0 throughout. Options after the first file are file names.
- `-generate` needs `-bits` (`Specify the number of bits.`, exit 1) and refuses parameters (`prime: Extra option: "11"`). A prime has its top two bits set; 1 bit, and a safe prime of 2, 4, or 5 bits, which has none so, give `Failed to generate prime.`, exit 1, and so does any size past 8,388,607 words of 64 bits, at once. With `-hex` it prints two digits a byte (`0D`), unlike the verdicts. `-checks` is read and ignored, as the man page says.
- oxi-ssl checks numbers with `oxi_ssl::bignum::prime::is_probable_prime_vartime` (trial division and 64 rounds of Miller-Rabin) and generates from a random start by a sieve of the odd primes below 32,768 over a window of 2^20 offsets, a Fermat test to base 2, then `miller_rabin` with the rounds FIPS 186-5 Table B.1 gives a random candidate, on `(p - 1) / 2` too for a safe prime.

## rehash

- Without folders it reads `SSL_CERT_DIR`, split as `PATH` is, empty entries skipped (an empty variable does nothing); without that it reads the installation's folder, which oxi-ssl has none of, so it takes `/etc/ssl/certs`; no recording can hold a machine's folder, so that line is no case. A folder that cannot be written, or does not exist, prints `Skipping D, can't write`, and the others are done. A file named as a folder passes that check when its user may write it, and is read as an empty folder; a FIFO named so passes it too (`Doing F`, exit 0), which oxi-ssl judges from the file's metadata rather than by opening it, since opening a FIFO waits for its other end.
- Only `-v` prints: `Doing D`, then `link F -> HASH.N` for every link kept or made and `unlink HASH.N` for every one removed. Warnings go to stderr: `rehash: warning: skipping F, it does not contain exactly one certificate or CRL in PEM format`, `rehash: warning: skipping duplicate certificate in F` (or `CRL`), and `rehash: error: skipping F, cannot open file`. A link that cannot be made prints `rehash: Can't unlink D/HASH.N, REASON` for the name in its way, then `rehash: Can't symlink F, File exists`. The exit code counts the failures: each folder skipped, each file that cannot be opened, and each of those two lines, so one folder in the way of a link exits 2 and two exit 4. A usage error exits 0.
- Files are read in byte order of their names. Every file ending in `.pem`, `.crt`, `.cer`, or `.crl` in any case counts, hidden ones and `.pem` itself included, and a symbolic link to one is read through. A folder or a device under such a name gets the warning of a file that holds no one certificate or CRL; the oracle reads `/dev/zero` for a few MiB before it gives up, and waits forever on a FIFO. oxi-ssl opens nothing but a regular file, and reads at most 16 MiB of it. A file counts when every PEM block decodes and it holds one certificate (`CERTIFICATE`, `X509 CERTIFICATE`, `TRUSTED CERTIFICATE`) or one CRL; a broken PEM block of any label, a certificate or CRL that does not decode, or an unencrypted private key that does not (any label ending in `PRIVATE KEY` but `ENCRYPTED PRIVATE KEY`) skips the file without a word. Headers make a certificate or CRL block break, mark an encrypted key that is not decoded, and are read past in any other block.
- The links are made in the oracle's table order: by `(hash + 1 for a CRL) mod 257`, the hash added last first, each hash's files in the order read. `-compat` adds each file under its old hash, then its new one, and warns of a duplicate under each.
- Existing links: a symbolic link named eight hex digits in any case, a dot, `r` or `R` for a CRL, and anything `strtoul` reads whole in base 10, kept as 16 bits (`.-1` is 65535, `.` is 0), joins its hash by the name it points to; links to one name under one hash merge, keeping the lowest number. A link whose number is below the count of files under its hash keeps it and prints as `link`, even if it points to no file; a file a link points to takes that link's number if it may keep it, and every other file the lowest free number. A link that keeps no number and points to no file is removed, unless `-n`; the oracle prints and removes the name its number makes, in lower case, so `ABCDEF01.0` prints as removed and stays. A file's own link that keeps no number stays untouched. The oracle deletes whatever is in the way of a new link, a regular file included, and removes a stale link by the name its number makes, which need not be the name it was read under: with a regular file `H.0` and a stale link `H.00`, it deletes the file and keeps the link.
- Where the oracle is not safe, oxi-ssl differs on purpose: it removes only symbolic links, so a file in the way of a link stays and counts as a failure (`Can't unlink D/H.0, Not a symbolic link`; a folder there gives the oracle's `Is a directory`); it removes a stale link by the name it was read under, and prints that name, so `ABCDEF01.0` goes; it skips a FIFO among the files with the warning; and its exit code stops at 255, where the oracle's wraps to 0 at 256 failures. `pending.jsonl` holds the first and the last (`rehash-link-name-is-file`, `rehash-256-failures`), and `cli_utils.rs` checks all four.
- Outside Unix oxi-ssl makes no links and says `rehash: symbolic links are not available on this platform`, exit 1, so every corpus case that rehashes a folder runs on Unix only (`platforms.jsonl`). The oracle on such a platform was not available to compare.

## Evidence

- The corpus: 348 lines of the four commands replay against oxi-ssl with the rest of the corpus (`cargo test -p oxi-ssl-cli --test corpus`).
- asn1parse against 4.1.1, run outside the repository while it was built: 1,145 hand-picked lines (every universal type, BER of each odd kind, `-strparse`, `-offset`, `-length`, `-out`, every input format, `-genstr`, `-genconf`, `-oid` files, nesting depth) agree but for the six generator lines now pending; 172 `-item` lines over the fixtures' certificates, CRLs, and CMS messages all agree; 13,500 random BER inputs with random options, mutated fixture DER among them, all agree. `cli_utils.rs` keeps 400 of the random ones, from a fixed seed, against both oracles.
- rehash: 91 scenarios run with both binaries over the same folders, their links compared by name and target, agree but for `-help`; ten of them, the links made before the run, stay in `cli_utils.rs` against both oracles.
- Fuzzing, 60 CPU seconds each: `asn1parse` 120,063 runs, `passwd` 2,307, no crash. 600 CPU seconds each, 2026-12-08: `rehash` 1,504,850 runs and `asn1parse-oid` 49,822,888, no crash; and of the key formats, `ms-blob` 6,605,026 and `traditional-pem` 1,762,544, no crash.

## Measured

Wall time on this machine (AMD Ryzen, 16 threads, shared with other builds), release build against the 4.1.1 binary, `OPENSSL_CONF=/dev/null`; the best of three to five runs for fixed work, the mean of 6 to 20 for random work. `openssl speed` measures none of these commands.

| Work | 4.1.1 | oxi-ssl |
|---|---|---|
| `passwd -6 -salt 'rounds=999999$x'` | 543 ms | 528 ms |
| `passwd -5 -salt 'rounds=999999$x'` | 372 ms | 271 ms |
| `passwd -1`, 2,000 passwords from `-in` | 527 ms | 480 ms |
| `passwd -apr1`, 2,000 passwords | 479 ms | 460 ms |
| `prime` of 2^2203 - 1 (prime) | 645 ms | 462 ms |
| `prime` of 2^4423 - 1 (prime) | 4,961 ms | 3,790 ms |
| `prime` of 2^4423 + 1 (composite) | 11 ms | 10 ms |
| `asn1parse -i -dump`, 921,268 bytes of BER | 73 ms | 39 ms |
| `prime -generate -bits 2048`, mean of 16 | 264 ms | 216 ms |
| `prime -generate -bits 3072`, mean of 6 | 1,795 ms | 1,817 ms |
| `prime -generate -bits 512 -safe`, mean of 20 | 118 ms | 152 ms |
| `prime -generate -bits 1024 -safe`, mean of 12 | 670 ms | 1,310 ms |

What limits them: SHA-crypt and MD5-crypt are the hash compressions, 999,999 rounds of two to three each, so they follow `oxi-ssl-hash`'s speed. A prime check of a prime is 64 rounds of Miller-Rabin, each a modular exponentiation of the number's width. Generation is the search: the first version ran all 64 rounds on every candidate that passed a Fermat test, and took 919 ms for 2,048 bits; Table B.1's rounds for a random candidate (4 from 1,536 bits) and a sieve that marks a window of 2^20 offsets once, instead of updating the residues of every sieve prime at each step, brought it to 216 ms. Random generation varies run to run by a factor of several, so the means above carry wide error; the safe-prime gap at 1,024 bits, about 2x over 12 runs, is not explained yet (a guess: each surviving candidate costs two Fermat tests, of p and of (p - 1) / 2, where the oracle may sieve deeper).
