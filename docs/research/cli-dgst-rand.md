# `dgst`, `rand`, `list`, and `help` as the oracles run them

Black-box behavior of `openssl` 4.1.1 that the man pages do not spell out, found by running the binary, and where 3.5.10 differs. `oxi-ssl` follows 4.1.1 (ADR 0005). `docs/research/pqc-oracle.md` already covers the output line formats, SHAKE without `-xoflen`, and the `rand` encodings; this file adds what the CLI unit needed beyond them. Every 4.1.1 behavior below has a case in `rust/app-cases/` unless it says otherwise. Commands ran with `OPENSSL_CONF=/dev/null`, in a folder holding `abc.txt` (`abc`).

## Differences between 3.5.10 and 4.1.1

Replaying the corpus with the 3.5.10 binary fails 36 of its 416 cases for these commands (`rust-anything app replay . --build <3.5.10>/bin/openssl`; `docs/research/cli-keys.md` counts the key commands). The failures fall into the groups below, the strtol reading of `-xoflen` under "Integer options" in `cli-keys.md`, and `version -help`, whose 3.5.10 table also lists `-e`.

| 4.1.1 | 3.5.10 | Command |
|---|---|---|
| `-hmac-env VAR` and `-hmac-stdin` give HMAC keys | Unknown: `dgst: Multiple digest or unknown options: -sha256 and -hmac-env`, exit 1 | `HK=key openssl dgst -sha256 -hmac-env HK abc.txt` |
| `-macopt keyfile:`, `keyenv:`, `keyenvhex:`, `keystdin` give HMAC keys | `MAC parameter error "keyfile:abc.txt"`, exit 1 | `openssl dgst -sha256 -mac HMAC -macopt keyfile:abc.txt abc.txt` |
| A missing key file: `Can't open file missing.bin` | `MAC parameter error "keyfile:missing.bin"` | `openssl dgst -sha256 -mac HMAC -macopt keyfile:missing.bin abc.txt` |
| `-RSA-SHA256` and `-sha256WithRSAEncryption` are unknown digests | Both digest as SHA-256, labelled `SHA256(abc.txt)=` | `openssl dgst -RSA-SHA256 abc.txt` |
| `rand -n` drops the hex newline | `rand: Unknown option: -n`, exit 1 | `openssl rand -n -hex 4` |

Both lines digest every file the same way: `crates/oxi-ssl-conformance/tests/cli_dgst.rs` passes against both, and `cli_rand.rs` finds the same output shapes, leaving out `-n` on 3.5.10.

## dgst

- `-digest NAME` is not an option. `openssl dgst -digest sha256` gives `dgst: Unknown option or message digest: digest`, exit 1. The digest is the one option the table does not list: `-sha256`, `-SHA-256`, `-2.16.840.1.101.3.4.2.1`. A second such option fails at once with `dgst: Multiple digest or unknown options: -sha1 and -sha256`, names as typed; the first is looked up only after the whole line is read, so `dgst -bogus -list` lists digests and exits 0. `-sha256=1` is `-sha256`.
- The empty option `-` is the table's `-*`, "Any supported digest", and does nothing: `openssl dgst -` digests stdin.
- `-c` and `-r`: the last one wins. `-hex` and `-binary`: the last one wins, and `-hex` leaves `-c` or `-r` alone, so `dgst -sha1 -c -hex -r abc.txt` prints the coreutils line.
- `-r` escapes a file name that holds a newline as coreutils does: the line starts with a backslash and each newline prints as `\n` (`\a9993e36... *a\nb` for the file `a` newline `b`). Nothing else is escaped, a backslash or a carriage return included, and the other layouts print the name as given; `-sign -hex -r` does the same. A name with a newline cannot be a recorded case, since Windows cannot check it out, so `crates/oxi-ssl-conformance/tests/cli_dgst.rs` checks these against both oracles on Unix.
- Every argument is the bytes given, UTF-8 or not: `dgst -sha256 $'f\xff.txt'` digests that file and prints its name as given, `-hmac $'\xff\xfe'` keys with those bytes, and error lines quote the bytes. JSON holds no such argument, so `cli_dgst.rs` checks these against both oracles on Unix too.
- An empty file name gives the reason alone, `No such file or directory`, without the `: ` the oracle puts after a name.
- Started with stdin closed (`dgst -sha256 <&-`), the oracle prints `Read error in stdin` and exits 1. oxi-ssl digests nothing and exits 0: Rust's runtime finds a closed descriptor 0 before `main` and opens `/dev/null` there (`strace` shows `poll` returning `POLLNVAL` for fd 0, then `openat("/dev/null", O_RDWR) = 0`), and std offers no safe way to tell it from a `/dev/null` the caller gave. Telling them apart needs the descriptor's open flags, which only `libc` or `/proc` gives, and a caller's own read-write `/dev/null` (Python's `subprocess.DEVNULL`) has the same flags. Not fixed.
- An HMAC of a file is labelled `HMAC-` and the digest: `HMAC-SHA2-256(abc.txt)=`, `HMAC-SHA256(abc.txt)=` with the default digest. Of stdin it is labelled like a plain digest, `SHA2-256(stdin)=`. `-fips-fingerprint` is HMAC with the key `etaonrishdlcupfm` and the same labels.
- `-hmac-env VAR` reads the variable as the option is read: unset gives `No environment variable VAR`, exit 1; set and empty is an empty key. `-hmac ""` is an empty key too.
- `-hmac-stdin` reads one line of stdin as the option is read: at most 2,046 bytes, ending after a newline, which it drops; a carriage return stays in the key, and a NUL ends it. With no files the rest of stdin is the data (`printf 'key\nabc' | openssl dgst -sha256 -hmac-stdin` is HMAC-SHA256 of `abc` under `key`). Nothing to read, or a NUL first, gives `Error reading from (null)`; a bare newline gives `Empty key`; both exit 1. A 3,000-byte line keys with its first 2,046 bytes.
- `-mac NAME`, after `-out` is opened: with `-hmac` or `-fips-fingerprint` also given, `MAC and signing key cannot both be specified`; a name other than `HMAC` (any case), `Error initializing NAME context`. The `-macopt`s then run in order, the last key winning: `key:VALUE` (split at the first colon, so `key:a:b` is the key `a:b`), `hexkey:HEX` (pairs of hex digits, all run together or all separated by single colons; `6b:6579` and `6b65:79` fail), `keyfile:PATH` (`Can't open file PATH`, `Can't read file PATH` for a folder, `File PATH is empty`), `keyenv:VAR` and `keyenvhex:VAR` (`No environment variable VAR`; the value then goes through `key:` or `hexkey:`, so an empty one gives `MAC parameter error "key:"`), and `keystdin` (as `-hmac-stdin`). `key` and `hexkey` ignore case (`KEY:key` works); the other four do not (`KEYSTDIN` fails). Anything else, an empty `key:` or `hexkey:`, and bad hex give `MAC parameter error "OPT"`, quoting the option. Then no key gives `dgst: Error generating HMAC key`, and no digest option gives `Error setting context`. All exit 1. `-macopt` without `-mac` is ignored.
- HMAC over SHAKE, through `-hmac` or `-mac`, gives `Error setting context`, exit 1, before any `-xoflen` check. `-xoflen` on a fixed digest, the default included, gives `Length can only be specified for XOF`. `-xoflen` takes a 32-bit integer: `2147483648` gives `dgst: Value "2147483648" outside integer range`.
- The order of checks after the line is read: `-rand` files, the digest name, `-out`, the MAC, `-xoflen`, then each file. `openssl dgst -bogus -out nodir/x abc.txt` reports the digest; `openssl dgst -sha1 -out nodir/x -mac FOO abc.txt` reports `Can't open "nodir/x" for writing, No such file or directory`.
- A folder as input gives `Read error in sub` and the next file is still digested; exit 1.
- `dgst -list` writes `Supported digests:` and then `-NAME` padded to 26 columns, three to a row with one space between, on stdout, exit 0. Its names include the ones 4.1.1 implements that oxi-ssl does not (`-md5`, `-blake2b512`, `-sm3`), so this case waits in `pending.jsonl`; oxi-ssl lists its own fourteen in the same layout.
- `-macopt keyfile:F` reads at most 2,048 bytes, 4.1.1's own bound: a longer file, `/dev/zero` among them, is `File F is too long` (`dgst-mac-hmac-keyfile-2048`, `-2049`, `-dev-zero`). Both read a `-signature` file no further than the key's longest signature, so `/dev/zero` gives zeros that are `Verification failure` under RSA and ML-DSA (`dgst-verify-signature-dev-zero`, `dgst-verify-ml-dsa-signature-dev-zero`) and `Error verifying data` under ECDSA, whose signature must be one DER ECDSA-Sig-Value (`dgst-verify-ecdsa-dev-zero`); a folder or an empty file is `Error reading signature file F`. An algorithm that signs the message itself (EdDSA, ML-DSA, SLH-DSA) takes stdin up to 16 MiB, as 4.1.1 does, and past that, or on a read error, ends with exit 1 and only 4.1.1's error stack; a file must be a regular file, read whole, as 4.1.1 maps it. Signing a digest (RSA, ECDSA) hashes stdin or the file in pieces however long it is, as 4.1.1 does. A signature followed by other bytes verifies, as those bytes are not read (`dgst-verify-rsa-trailing` and the rest; `leftovers-b3.md`).

## Digest commands

- Any digest name works as a command and runs `dgst` under that name: `openssl SHA-256`, `openssl shake-128 -xoflen 4`, `openssl 2.16.840.1.101.3.4.2.1`. Usage errors carry that name (`SHA-256: Unknown option or message digest: bogus`). Standard command names are case-sensitive: `openssl DGST` gives `Invalid command 'DGST'; type "help" for a list.`
- A digest option overrides the command's digest without a `Multiple` error (`openssl sha256 -sha1 abc.txt` prints `SHA1(abc.txt)=`); a second one fails as in `dgst`.

## rand

- The count: `max` is 2^61. Otherwise the leading ASCII digits, then a suffix that must be empty, `K`, `M`, `G`, or `T`; any other suffix prints `Invalid size suffix X` with no command prefix (`1X`, `4k`, `0x10`, `+4`, `maxK`). The digits are read as C's `strtol` reads them in base 0 and must fit a signed 64-bit integer: `010` is 8 bytes, `08` and `08K` give `rand: Can't parse "08" as an octal number`, and `K` gives `rand: Can't parse "" as a number`. With a suffix, an unsigned 64-bit overflow gives `16777216 bytes with suffix overflows` and a product of 2^61 or more gives `Request exceeds max allowed output`; without one there is no ceiling. Zero (`0`, `00`, `0K`) prints only `rand: Use -help for summary.`. Every count error ends with that hint and exits 1.
- No count is not an error: `rand` and `rand -base64` print nothing, `rand -hex` prints a newline, and `rand -out r.bin` creates an empty file; exit 0.
- Two parameters give `rand: Extra option: "FIRST"`; an option after the count is a parameter, so `rand -hex 4 -help` fails the same way.
- Checks run in this order: the count, the `-rand` files, then `-out`.

## Random state options (`dgst` and `rand`)

- `-rand FILES` names files separated by `:`; one that does not open gives `Can't load missing.bin into RNG`, exit 1, after the whole line is read.
- `-writerand FILE` writes 1,024 random bytes, mode 0600, when the command ends, even after a usage error or `-help`, as long as the option came before the failure (`cli_rand.rs` checks the size and mode). A file it cannot write gives `Cannot write random bytes:` and exit 1, after the command's own output.
- oxi-ssl reads the operating system's generator for every request (ADR 0007), so `-rand` only checks that each file opens.

## version, and -h and -v before a command

- `version` takes `-a`, `-b`, `-d`, `-m`, `-f`, `-o`, `-p`, `-r`, `-v`, and `-c` and prints one line for each in a fixed order whatever the order of the options, and the version line alone with none; `-a` prints them all. A parameter gives `version: Extra option: "extra"`. oxi-ssl takes the same options and prints its own lines, never the oracle's (`oxi-ssl 0.1.0`, `platform: linux-x86_64`, `Seeding source: os-specific`, and `none` where it has no configuration directory, modules, or CPU-specific code), so only `version -help` and the refusals are recorded.
- Before a command name, `-h` and `-help`, with one dash or two, print the command list as `help` does, and `-v` and `-version` print the version line, whatever follows. Any other name starting with a dash is an invalid command (`Invalid command '-vers'; type "help" for a list.`), as are `-`, `--`, `---help`, and `-v=1`.

## list and help

- `list` with no option prints only `list: Use -help for summary.`, exit 1; `-1` alone is an option and prints nothing, exit 0. `list -- x` gives `list: Extra option: "x"`.
- The listings print in a fixed order whatever the option order: standard commands, then digest commands, then digest algorithms. `-commands` and `-standard-commands` are one listing. Columns are 18 wide, four to a row, each row ending in a newline, then a blank line; `-1` prints one name per line and no blank line, and does not change `-digest-algorithms`.
- `-digest-algorithms` prints a `Legacy:` section and then `Provided:` with one line per digest, `  { OID, names in ASCII order } @ default`. `-select NAME` keeps the one digest that NAME or its OID names, ignoring case, in `Provided:` only; the last `-select` wins (not recorded: the `Legacy:` section lists MD5 and others). oxi-ssl prints only `Provided:`, with the thirteen digests it implements in the oracle's order.
- `help` writes to stderr: `help:`, a blank line, `Standard commands`, the columns, then `Message Digest commands (see the `dgst' command for more details)` and its columns, then the cipher commands. `help NAME` runs `NAME -help`. `help a b` prints `help: Extra option: "a"` and then `Usage: help`, not the usual hint, exit 1.
- In a `-help` table a parameter is sized as if it were an option with a one-letter value: the description column starts two past the longest of those labels.
