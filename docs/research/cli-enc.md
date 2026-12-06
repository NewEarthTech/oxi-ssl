# `enc` as the oracles run it

Black-box behavior of `openssl enc` 4.1.1 that openssl-enc(1) does not spell out, found by running the binary, and where 3.5.10 differs. `oxi-ssl` follows 4.1.1 (ADR 0005). Commands ran with `OPENSSL_CONF=/dev/null` in a copy of the corpus fixtures (`rust/app-cases/files/enc/` and `files/keys/`, made by `enc_fixtures` and `key_fixtures` in `scripts/cli-cases.sh`), so `enc/text.txt` and the like below are those files. Every 4.1.1 behavior below has a case in `rust/app-cases/` unless it says otherwise, and every refusal of oxi-ssl's that differs from the oracle has a line in `rust/app-cases/pending.jsonl` with its reason. What the corpus cannot record (a random salt, the `-kfile` lines around an error stack, a spread of malformed base64) `crates/oxi-ssl-conformance/tests/cli_enc.rs` checks against both oracles.

## Differences between 3.5.10 and 4.1.1

Running the 573 enc command lines (`cases.jsonl` plus the three `-kfile` lines in `cli_enc.rs`) through 3.5.10 and comparing with 4.1.1 gives 16 differences, in three groups. Every key, IV, ciphertext, and plaintext is the same in both; `cli_enc.rs` passes against both.

| 4.1.1 | 3.5.10 | Cases | Command |
|---|---|---|---|
| A legacy cipher name is unknown: `enc: Unknown option or cipher: des` and the usage hint | The name is known and fails later: `iv undefined`, or `Error setting cipher RC4` | 8 | `openssl enc -des -K 00 -in enc/text.txt` |
| `-v` prints `bufsize=8192` on stdout | On stderr | 6 | `openssl enc -v -in enc/text.txt` |
| `-d -v` decrypts | `bad magic number` for a file that has the header | 2 | `openssl enc -d -aes-128-cbc -k secret -v -in enc/aes-128-cbc.legacy` |

## The order of the steps

Each step fails with its own words and exit status 1, and nothing after it runs.

1. The option loop. The cipher is the one option the table does not list (`-aes-128-cbc`, `-AES128`, `-2.16.840.1.101.3.4.1.2`); a second gives `enc: Multiple cipher or unknown options: -aes-128-cbc and -aes-256-cbc` at once. `-list` and `-ciphers` print the list and exit 0 where they stand, even after an unknown option. `-kfile` reads its file and `-bufsize` parses where they stand, so `enc -bogus -kfile missing.txt -bogus2` reports the file. `-iter` and `-saltlen` take positive 32-bit integers (`enc: Non-positive number "0" for option -iter`, `Value "2147483648" outside integer range`).
2. Parameters: `enc: Extra option: "x"`, or `Extra (unknown) options: "bogus" "x"` when an unknown option came too, even one that names a cipher.
3. The `-rand` files (`Can't load missing.bin into RNG`), before the cipher name is looked up.
4. The cipher: `enc: Unknown option or cipher: NAME`; an authenticated cipher (GCM, CCM, OCB, SIV, GCM-SIV, ChaCha20-Poly1305, and AES-CBC-HMAC-SHA1 and -SHA256, by any name or OID) gives `enc: AEAD ciphers not supported`, and AES-XTS and SM4-XTS give `enc XTS ciphers not supported`, with no colon after `enc`; each then prints the usage hint.
5. The `-md` digest: `enc: Unknown option or message digest: NAME`, then the usage hint.
6. `-in`: `Can't open "F" for reading, REASON`. `-in -` is stdin.
7. `-pass`, only when no `-k` or `-kfile` came: `No environment variable NOPE` then `Error getting password`. It is read with no cipher, and with `-K`.
8. `-out`: `Can't open "F" for writing, REASON`. `-out -` is stdout. The file gets the process's usual mode, as a decrypted file does too.
9. With no cipher, the steps below are skipped: `-S`, `-K`, and `-iv` are not even read, `-p` and `-P` print nothing, and the data is copied (or base64 encoded or decoded).
10. With a cipher, no passphrase, and no `-K`: the prompt (see "Passphrases").
11. With a passphrase: the salt, then the key derivation (see "Salts" and "Key derivation").
12. `-iv`: a cipher with no IV (ECB) prints `warning: iv not used by this cipher` and does not read it; otherwise it is read in hex (`invalid hex iv value`). Without `-iv` and without a passphrase, a cipher with an IV fails with `iv undefined`, before `-K` is read.
13. `-K` in hex (`invalid hex key value`). With a passphrase too, `-K` replaces the derived key and `-iv` the derived IV; the derivation still runs, warning and all.
14. `-p` and `-P` print, on stdout whatever `-out` names: `salt=` unless `-nosalt`, then `key=`, then `iv =` when the cipher has an IV, each in uppercase hex. `-P` then exits 0 with the output file created and empty. The last of `-p` and `-P` wins. `-e` and `-d` also: the last wins.
15. The data, read `-bufsize` bytes at a time.

## Passphrases

- `-k` and `-kfile` set the same passphrase, the last one winning, and either wins over `-pass` wherever it stands; then `-pass` is not read at all, so `-k secret -pass env:NOPE` works.
- `-kfile` reads the file's first line as C's `fgets` reads it into 128 bytes: at most 127 bytes, up to a newline or a NUL. It then drops the carriage returns and newlines at the end of the line but never its first byte, and refuses a passphrase of fewer than two bytes with `enc: zero length password` and the usage hint: `a`, `a\n`, `a\r`, and `\n` all fail, `ab` and `\ra` work, and `abc\r\r\n` gives `abc`. An empty file, or a folder, gives `enc Can't read key from F`, with no colon, and the usage hint. A file that does not open gives `Can't open "F" for reading, REASON`, then the error stack, then the usage hint; the stack between two lines is not something the corpus's normalizers cover, so `cli_enc.rs` compares those runs.
- `-pass` takes every source of openssl-passphrase-options(1) with the messages of the key commands (`docs/research/cli-keys.md`): `pass:`, `env:`, `file:`, `fd:`, and `stdin`. `stdin` takes one line and leaves the rest as the data; `fd:0` reads ahead and drops what it read.
- With a cipher and neither a passphrase nor `-K`, the oracle asks on stderr: `enter AES-128-CBC encryption password:`, then `Verifying - enter AES-128-CBC encryption password:`; decrypting asks once, `enter AES-128-CBC decryption password:`. The name is the cipher's canonical one whatever was typed (`-aes256` asks for `AES-256-CBC`, an OID for its cipher, `-chacha20` for `ChaCha20`). Each answer is one line of at most 512 bytes and must end in a newline; a longer one, a missing one, or no newline gives `bad password read` (after only the first prompt when the first answer is at fault). Two answers that differ give `Verify failure` and `bad password read`. An empty answer ends the command with exit 1 and no message.

## Salts

- The salt is 8 bytes. With `-pbkdf2` or `-iter` it is `-saltlen` bytes, at most 16 (a larger value gives 16), 8 without the option; without PBKDF2 `-saltlen` changes nothing. The `-help` text says the default is 16; openssl-enc(1) and the binary say 8.
- `-nosalt` turns the salt off and `-salt` back on, the last winning; with it off, `-S` is not read.
- `-S` is read in hex into the salt's length and is not written to the output; decrypting with `-S` reads no header. Without `-S`, encrypting draws a random salt and writes `Salted__` and the salt first, through the base64 encoder with `-a`, before the derivation, so a derivation that fails leaves the header written. With `-P` the header is not written.
- Decrypting without `-S` reads 8 bytes, then the salt: fewer than 8 bytes gives `error reading input file`; 8 bytes other than `Salted__` give `bad magic number`, even when the input is shorter than the header; a short salt gives `error reading input file`. Both come before the derivation's warning.
- With `-K` and no passphrase there is no salt, yet `-p` and `-P` print a `salt=` line unless `-nosalt`: 4.1.1 and 3.5.10 print whatever is in memory there, a different value each run (`salt=D096CE58FD7F0000`, then `salt=70EB8A02FD7F0000`). oxi-ssl prints a random salt of the same length. No case records it; `-nosalt` cases record the rest.

## Key derivation

- Without `-pbkdf2` or `-iter`, the key and IV come from EVP_BytesToKey(3) with one round over the `-md` digest, SHA-256 by default, the passphrase, and the salt (none with `-nosalt`), after `*** WARNING : deprecated key derivation used.` and `Using -iter or -pbkdf2 would be better.` on stderr. `oxi_ssl::hash::bytes_to_key` implements it; its unit tests hold three of the oracle's keys and IVs, SHA-1's two chained blocks among them.
- `-pbkdf2` derives them with PBKDF2-HMAC over the `-md` digest, 10,000 iterations unless `-iter` gives them, and no warning. `-iter` alone turns PBKDF2 on.
- `-md` takes any digest name `dgst` takes, in any case. SHAKE gives `EVP_BytesToKey failed`, or `PKCS5_PBKDF2_HMAC failed` with PBKDF2, exit 1. MD5 and BLAKE2 work in the oracle and are pending in oxi-ssl, which does not implement them.
- `-K`, `-iv`, and `-S` take hex digits in either case. A string longer than the value prints `hex string is too long, ignoring excess` and is cut; a shorter one prints `hex string is too short, padding with zero bytes to length` and is padded with zero bytes; an odd last digit is the high half of its byte (`-K 1` is `10 00 ...`). Then a byte that is not a hex digit, within what is kept, prints `non-hex digit` and `invalid hex key value` (or `iv`, `salt`). `0x01` fails; an empty string is all zeros. oxi-ssl decodes the digits without branching on them, since `-K` is a key.

## Ciphers

- oxi-ssl runs AES-128, 192, and 256 in CBC, ECB, and CTR; ARIA and Camellia at each key size in CBC, ECB, CTR, CFB, CFB1, CFB8, and OFB; Triple DES with three keys (`des-ede3`) in CBC, ECB, CFB, CFB1, CFB8, and OFB, and with two (`des-ede`) in CBC, ECB, CFB, and OFB; and ChaCha20; by every name the oracle takes for them, in any case: `aes-128-cbc`, `aes128`, `2.16.840.1.101.3.4.1.2`, `aes-256-ecb`, `aria-192-cfb1`, `aria128`, `1.2.410.200046.1.1.3`, `camellia-256-ctr`, `camellia128`, `0.3.4401.5.3.1.9.1`, `des3` and `1.2.840.113549.3.7` (DES-EDE3-CBC), `des-ede3` and `des-ede3-ecb`, `des-ede`, `des-ede-ecb`, and `1.3.14.3.2.17`, `chacha20`. The other ciphers 4.1.1 runs (AES in CFB and OFB, SM4, key wrap, `des3-wrap` included, CBC-CTS, and `NULL`) are pending with the reason "tier 3"; oxi-ssl says they are unknown ciphers. 4.1.1 has no `des-ede-cfb8`, `des-ede-cfb1`, or Triple DES in CTR.
- The prompt and `-p` name a cipher as `openssl list -cipher-algorithms` shows it first, but for ECB Triple DES: `des-ede3` and `des-ede` ask for `DES-EDE3-ECB` and `DES-EDE-ECB`. Triple DES takes an 8-byte IV (`iv =` and 16 hex digits); a 16-byte `-iv` is cut with `hex string is too long, ignoring excess`. CFB, CFB1, CFB8, and OFB, like CTR, ignore `-nopad` and never pad.
- `list -cipher-algorithms` prints a `Legacy:` section, one cipher name a line with each alias as `aes128 => AES-128-CBC`, and a `Provided:` section of entries as `-digest-algorithms` prints them. `-select` keeps a legacy entry it names by its own name, in any case, but never an alias line (`-select des3` prints none there, `-select des-ede3` prints `DES-EDE3`), and a provided entry it names by any of its names or its identifier; a selection that names nothing prints the two headers alone. oxi-ssl prints only the ciphers it runs, in the oracle's order, so the full listing is pending. The ciphers 4.1.1 refuses are refused alike: the AEAD and XTS ones by kind, and the legacy ones (`des`, `bf`, `rc4`, `seed`, `idea`, `cast5-cbc`, `rc2`) as unknown. `-z` is unknown in 4.1.1 as built here (no zlib), and oxi-ssl refuses it the same way.
- A cipher name run as a command (`openssl aes-128-cbc -K ...`) runs `enc` with that cipher, under that name in its messages (`aes-128-cbc: Unknown option or cipher: bogus`); a cipher option then replaces it without a `Multiple` error. `base64` runs `enc -a`. An AEAD or XTS name as a command is refused the same way.
- Block ciphers pad with PKCS#7 unless `-nopad`. Encrypting with `-nopad` input that is not whole blocks gives `bad encrypt`; decrypting a ciphertext that is not whole blocks, or whose padding is wrong, gives `bad decrypt`; both exit 1 after writing every block before the last. With `-a` too, the oracle writes none of them, since its base64 encoder holds them and is not flushed after the failure, where oxi-ssl writes them in base64 (pending, `enc-nopad-base64-bad-encrypt`). Empty input encrypts to one block of padding, and decrypting nothing fails. CTR and ChaCha20 ignore `-nopad`.
- ECB takes no IV. CTR counts over the whole 16-byte IV (`docs/research/symm-oracle.md`).
- ChaCha20's 16-byte IV is a 4-byte little-endian block counter, then the 12-byte nonce of RFC 8439. When the counter passes 2^32 − 1 it carries into the first 4 bytes of the nonce rather than wrapping: with the IV `ffffffff` and the nonce `00 00 ...`, the second block is the first block of counter 0 and nonce `01 00 ...` (`enc-chacha20-counter-carry`). oxi-ssl's ChaCha20 stops at block 2^32 − 1, so the command starts a new keystream there with that nonce.
- `-none` changes nothing: with a cipher named before or after it, the data is still encrypted.

## Base64

- Encoding, 48 bytes make a line of 64 symbols and a newline, and the last bytes a padded line of their own; `-A` writes no newlines at all, so its output does not end in one. Empty input writes nothing.
- Decoding (`-d -a`) follows BIO_f_base64(3), with details only running the binary shows:
  - Without `-A`, decoding starts at the first line of at most 1,024 bytes, newline included, that, decoded alone, gives no error, or gives output before its error, and is not ended by a `-` before its first symbol. So a blank line starts the data (`\n-----BEGIN X-----\naGVsbG8g\n` decodes to nothing: the `-` ends the data), a line with a bad byte is skipped unless 64 symbols come before it, a PEM `-----BEGIN` line is skipped, and an input with no whole line decodes to nothing.
  - White space (space, tab, carriage return, newline) is skipped anywhere. Symbols are decoded 64 at a time; the input is read in blocks of 1,024 bytes, and at the end of a block a run of symbols whose length is a multiple of 4 is decoded too. A run left at the end of the input that is not whole groups is dropped with all the symbols since the last 64, so 87 symbols on one line decode 64 of them.
  - Padding ends the data, and a symbol after it is an error; a `-` at a group boundary ends the data and the rest is ignored. A `-` inside a group, a misplaced `=`, and any other byte (form feed and vertical tab included) are errors. An error drops everything decoded from its 1,024-byte block and ends the data without failing the command, so a bad byte in a small input decodes to nothing, exit 0.
  - Decrypting with `-a`, an input that decodes to too little for the header gives `error reading input file`.
- `cli_enc.rs` checks 300 generated inputs under 1 KiB, with and without `-A`, against both oracles, and the corpus has 54 base64 decoding cases. On 900 generated inputs of up to 30 KB, with lines over 1 KiB and many blocks, oxi-ssl agreed with 4.1.1 on 897; the differences all came after a skipped line longer than 1 KiB or an error in a later block, where the oracle's block boundaries shift in a way not worked out here, so the amount decoded before the error or the dropped tail differs. Well-formed base64, what `enc -a` writes, decodes the same.

## -bufsize, -v

- `-bufsize` takes an integer as the integer options read it, decimal, octal after `0`, or hex after `0x`, with an optional `k` for KiB (`1K` fails): `enc: Can't parse "1x" as a number`. A negative value or one past 2^31 − 1 prints only the usage hint. `-bufsize 0` reads no data at all: a copy writes nothing and a block cipher writes one block of padding.
- `-v` prints `bufsize=N` on stdout before anything else, and at the end `bytes read   : %8d` and `bytes written: %8d` on stderr, counting the bytes of the input and the output files, header and base64 included; a failure prints neither count.
- oxi-ssl reads at most 64 KiB at a time whatever `-bufsize` says; the output does not depend on it.

## Deliberate differences

- A failed write: the oracle buffers its output and finds a failure at its last flush, then reports it as `bad encrypt` or `bad decrypt`, exit 1 (`enc -in enc/text.txt -out /dev/full`). oxi-ssl writes as it goes and says `error writing output file`, exit 1, as the oracle does for a failure it meets before the flush. Pending (`enc-out-full`).
- The `-p` salt after `-K`, above.
- The help table and `-list` name options and ciphers oxi-ssl does not implement, so they are pending; oxi-ssl's `-list` prints its own 74 names in the oracle's layout. `-debug`, the opaque-key options (`-skeyopt`, `-skeymgmt`, `-skeyuri`, `-storepass`), and the provider options are not implemented and are taken as cipher names.
