# `genpkey -genparam` and `-paramfile`: what OpenSSL 4.1.1 does that no document says

Every rule below was found by running the oracle (`O`, OpenSSL 4.1.1, with `OPENSSL_CONF=/dev/null` and stdin from `/dev/null`) and checked against oxi-ssl by the corpus (`genpkey-genparam-*`, `genpkey-paramfile-*`) or by `crates/oxi-ssl-conformance/tests/cli_pkeyutl_genpkey.rs`. 3.5.10 agrees wherever it was run. The generation itself is `oxi_ssl::pkey::dh::Params::generate_fips186` and `generate_safe_prime`.

## The command line

- `-paramfile` is read while the command line is read: a file that does not open gives `Can't open parameter file F`, one with no PEM DH, X9.42 DH, or EC parameters (DER, a key, a folder, `/dev/zero`, `/dev/urandom`) `Error reading parameter file F`, before anything else but the option table's own errors. The oracle gives up on `/dev/zero` after 8 MB; oxi-ssl reads a file up to 16 MiB. The last `-paramfile` read wins. With `-algorithm` as well, a file that reads gives `Algorithm already set!`, either order.
- `-paramfile` after `-genparam` prints only `genpkey: Use -help for summary.`; `-genparam` after `-paramfile` gives `genpkey: Generating asymmetric key parameters failed`.
- `-genparam` with a cipher: the `-pkeyopt` values are set first, an unknown cipher name is refused as for a key, then `Cannot use cipher with -genparam option` and the usage hint. `-pass` and `-encopt` are ignored, `-verbose` prints nothing.
- `-genparam -algorithm RSA` (or RSA-PSS) gives `Error initializing RSA context`; a key type with no parameters (ML-KEM, X25519, Ed25519) sets its `-pkeyopt` values and fails with `Error writing key(s)`.
- Parameters are written as PEM whatever `-outform` says, to files anyone may read (0644 under umask 022), with `-text` appending their dump. `-outpubkey` gets an empty file. A file that does not open is reported as `Can't open "F" for writing, REASON`, with no command name, then the error stack, then `Error writing to outfile: 'F'. Error: REASON`, and the command exits 0. The stack between the two lines keeps those runs out of the corpus; `genpkey.rs` tests them.

## EC

`group:` or `ec_paramgen_curve:` writes the curve's name, `EC PARAMETERS` holding its OID; `-text` adds `EC-Parameters: (256 bit field, 128 bit security level)`, `ASN1 OID:` and `NIST CURVE:`. No curve or an unknown one gives `genpkey: Generating EC key parameters failed`. `ec_param_enc:explicit` writes explicit parameters, which ADR 0012 puts out of oxi-ssl (pending `genpkey-genparam-ec-explicit`).

## DH and DHX settings

Every setting is taken by both the key context and the `-genparam` context, except the older `dh_paramgen_prime_len`, `dh_paramgen_subprime_len`, `dh_paramgen_generator`, and `dh_paramgen_type`, which only `-genparam` takes. A key with a named group ignores them all; a key with no group fails (`genpkey: Error generating DH key`), since key generation makes no parameters.

| Setting | DH | DHX |
|---|---|---|
| `pbits` | non-negative integer up to 2^64 − 1, default 2048 | same |
| `qbits` | refused | as `pbits`; 0 or unset is 224 |
| `safeprime-generator` | any integer; below 2 fails generation | refused |
| `type` | `generator`, `default`, `group` | `fips186_2`, `default`, `fips186_4`, `group` |
| `dh_paramgen_type` | 0, 3 | 1 (186-2), 2 (186-4), 3 |
| `digest` | refused | any text, looked up when generating |
| `gindex`, `pcounter` | refused | any 32-bit integer |
| `seed`, `hexseed` | refused | text or hex |
| `properties` | refused | taken |

A length the generation does not make, 2^31 or 2^64 − 1 among them, fails there with `genpkey: Generating DH key parameters failed` (`DHX`). The oracle keeps only the low 32 bits of `qbits`, so `qbits:4294967456` makes a 160-bit `q` and `4294967296` the default; oxi-ssl refuses both lengths (pending `genpkey-genparam-dhx-qbits-4294967456`).

A named group (`group`, `dh_param`, `dh_rfc5114`) always wins, whatever `type` says; `type:group` with none picks the ffdhe group of `pbits` bits and fails for any other length. `priv_len` changes nothing in written parameters.

## DH safe primes

`p` is a safe prime of exactly `pbits` bits (512 to 10000), in the residue class of the generator: `p = 23 mod 24` for 2, `59 mod 60` for 5, and `11 mod 12` for 3 and every other generator from 4 up, which then need not span the subgroup of order `q` (7 and 6 do not, in some runs). Measured on 24 runs at 512 bits with generators 2 to 7, 11, and 100. The parameters carry privateValueLength as `dhparam` writes it (125 bits at 512).

## DHX by FIPS 186

Each rule was fitted to parameters the oracle generated, then checked by regenerating them from the seed alone: the corpus cases `genpkey-genparam-dhx-fips186-*-seed*` and the unit tests in `crates/oxi-ssl-pkey/src/dh/fips186.rs` match the oracle byte for byte at (1024, 160), (1024, 224), and (2048, 224).

- **FIPS 186-4** (`type:fips186_4`) is Appendix A.1.1.2 as written: `q` from `Hash(seed) mod 2^(N-1)`, `p` with `offset` from 1 moving `n + 1` per counter value, `n = ceil(L / outlen) - 1`. Only (1024, 160), (2048, 224), and (2048, 256) are made (`(L, N)=(3072, 256) should be (1024, 160), (2048, 224), or (2048, 256)`), and the hash must be at least `N` bits. The seed it draws is the hash's length.
- **FIPS 186-2**, the default: `q` is the top `N` bits of `Hash(seed) XOR Hash(seed + 1)` with its top and bottom bits set; `p` as above, but `offset` starts at 2 and moves `(L - 1) / 160 + 1` per counter value, SHA-1's step, whatever the hash (fitted: offset `2 + 7 counter` at 1024 bits with SHA-1 and SHA-224, `2 + 20 counter` at 3072 bits). `L` must be at least 512 and is rounded up to a multiple of 64 (513 gives 576); `N` is 160, 224, or 256. The seed is `N` bits. The oracle sets no upper bound: `pbits:9990` made 10,048-bit parameters in 205 s, on which neither it nor oxi-ssl makes a key, and 10,001 to 1,000,000 bits were all still generating after 5 s. oxi-ssl refuses a rounded `L` over 10,000 bits, so any `pbits` above 9,984, at once (pending `genpkey-genparam-dhx-pbits-10000`).
- **The hash** is SHA-1, SHA-224, or SHA-256 by `N` unless `digest` names one; MD5, SHAKE, and unknown names fail. A hash shorter than `N` (SHA-1 with the default 224-bit `q`) makes parameters under FIPS 186-2 by a rule their output does not show; oxi-ssl refuses it (pending `genpkey-genparam-dhx-short-digest`).
- **A given seed** shorter than `N` bits fails. FIPS 186-2 cuts a longer one to `N` bits, and when it yields no prime `q` draws seeds of its own; FIPS 186-4 takes it whole and fails. `pcounter` changes nothing.
- **`g`** is `2^((p - 1) / q)` (A.2.1 with `h = 2`), or under FIPS 186-4 with `gindex` A.2.3's verifiable generator, `Hash(seed || "ggen" || index || count)^((p - 1) / q)` with `count` from 1. The index is the low byte of `gindex`, and -1 is 0. FIPS 186-2 ignores `gindex`.
- **The file** holds `p`, `g`, `q`, and validationParms (the seed and the counter), no `j`. The dump the oracle prints of parameters it has just made adds `gindex: N` (as given, -1 as 0) before `pcounter:` when an index was set, and `h: 2` after it when `g` came from `h`; neither is in the file, so `pkeyparam -text` shows neither.

**Speed.** From the same seed both sides test the same candidates, so the seed fixes the work. Medians of five interleaved runs on 8 Dec 2026 under a load of 18 to 21, wall time:

| Parameters | Candidates | OpenSSL 4.1.1 | oxi-ssl |
|---|---|---|---|
| FIPS 186-4, 2048/224 (`s3`'s seed) | 355 | 0.27 s | 0.51 s |
| FIPS 186-2, 2048/224 (`s1`'s seed) | 1589 | 0.61 s | 1.18 s |

At first oxi-ssl took 1.5 s on the second row: `oxi_ssl_bignum::prime::is_probable_prime_vartime` builds its table for the odd primes below 4096 on every call, 0.7 ms of each candidate. A remainder by the odd primes below 1024, grouped into 32-bit products, then a Fermat test to base 2 (`pow2_vartime`, squarings and doublings only) before the full test, bring it to 1.18 s. What is left is the Fermat test on the one candidate in six the small primes let through, a 2048-bit exponentiation of about 4.5 ms: 0.16 × 4.5 ms is the 0.72 ms each candidate now costs. That is the Montgomery kernel `docs/PERFORMANCE.md` already names, portable Rust without the `mulx` and `adx` instructions OpenSSL's x86-64 build uses.

## Keys from `-paramfile`

Parameters that read but are not valid make no key, and the oracle says so only when it makes it, after every other check: `genpkey: Error generating asymmetric key` for `p` of more than 10,000 bits or fewer than 512, an even `p`, an X9.42 `g` outside the subgroup (1 and `p − 1` included), a `q` that does not divide `p − 1`, and an X9.42 `q` of any length but 160, 224, or 256 bits, the lengths of FIPS 186-4's parameter sets (200, 226, 255, 300, and 384 bits tried; a named group's parameters need none). Neither oracle tests `p` or `q` for primality, so a composite `q` of those lengths makes a key, as in oxi-ssl (`genpkey-paramfile-dhx-q*`, `-dh-p-*`, `-dhx-g*`). oxi-ssl refuses more, the same way, as deliberate differences: a PKCS #3 `g` of 0, 1, `p − 1`, or above `p`, a negative privateValueLength, and an X9.42 `j` other than `(p − 1) / q`, on each of which the oracle makes a key that is weak or meaningless (pending `genpkey-paramfile-dh-g0`, `-dh-g1`, `-dh-gpm1`, `-dh-g-above-p`, `-dh-privlen-neg`, `-dhx-bad-j`).

A DH key ignores the file's privateValueLength. A DHX key keeps the file's `j` and drops its validationParms from both its files, yet the dump `-text` prints at generation still ends with `pcounter: N` (and no `SEED:`). `-verbose` prints nothing. `-pkeyopt` values are set as for the key type, and a named group among them is ignored. Explicit EC parameters and curves other than the three NIST ones are out (ADR 0012; pending `genpkey-paramfile-ec-explicit`, `genpkey-paramfile-secp256k1`).
