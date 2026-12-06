# Finite-field Diffie-Hellman: what OpenSSL 4.1.1 and 3.5.10 do that no document says

Every behavior below was found by running the two oracle binaries, and both releases agree on all of them unless a line says otherwise. `crates/oxi-ssl-conformance/tests/dh_oracle.rs` checks most of them on every run, against each oracle in `OXI_SSL_ORACLES`; the rest are recorded in `oxi_ssl::pkey::dh`'s documentation and unit tests. In the commands, `O` is the oracle binary, and every command reads its standard input from `/dev/null`. Keys come from `O genpkey -algorithm DH` or `-algorithm DHX` with `-pkeyopt group:NAME`, parameters from the same with `-genparam`, and shared secrets from `O pkeyutl -derive -inkey KEY -peerkey PEER`.

## Groups

- `group:` takes the names EVP_PKEY-DH(7) lists, in any letter case (`FFDHE2048`, `Ffdhe2048`, and `DH_1024_160` work; `modp1536` does not). 4.1.1 still offers RFC 5114's `dh_1024_160`, `dh_2048_224`, and `dh_2048_256` by name, so `oxi_ssl::pkey::dh::Group` has all 14.
- The p, g, and q OpenSSL writes for each group are those of RFC 7919, RFC 3526, and RFC 5114 (`dh_oracle.rs` reads every group's key and parameters files back byte for byte, and `dh_kat.rs` checks the constants against the RFC text).
- A key or parameters file names no group; OpenSSL finds the group from `(p, g)`, and from `q` too in an X9.42 file. `O pkey -text` prints `GROUP: ffdhe2048` for a PKCS #3 key that holds only `p` and `g`. `Params::new` does the same.

## Key files

- **DH** keys use `dhKeyAgreement` (1.2.840.113549.1.3.1) with PKCS #3's `DHParameter { prime, base, privateValueLength OPTIONAL }`; **DHX** keys use `dhpublicnumber` (1.2.840.10046.2.1) with X9.42's `DomainParameters { p, g, q, j OPTIONAL, validationParms OPTIONAL }`. `O list -public-key-algorithms` names them `DH`/`dhKeyAgreement` and `DHX`/`X9.42 DH`/`dhpublicnumber`.
- The private key is an INTEGER in the PKCS#8 OCTET STRING, the public key an INTEGER in the SPKI BIT STRING, both in their fewest octets; PKCS#8 is version 0 without a public key. A DHX key of a named group carries the group's `q`; a DH key never does.
- OpenSSL never writes a DH key whose parameters have a `q` that is no named group's: it makes such parameters only for DHX, and `O genpkey -genparam -algorithm DH -pkeyopt type:fips186_4` fails ("passed invalid argument"). A PKCS #3 file of them would drop `q`, and a key read back would be checked for its range only, so a peer's key of order 61 would pass and its shared secret would show the private value mod 61. oxi-ssl's conversion from a `dh` key picks DHX for such parameters and `Pkcs3::new` refuses them; a named group's key stays DH, since a reader finds `q` from `p` and `g` (`keys_on_parameters_with_an_unnamed_q_keep_it_in_their_files`).
- Parameters files are labeled `DH PARAMETERS` (PKCS #3) and `X9.42 DH PARAMETERS`. `O pkeyparam` reads either; it has no `-inform`.
- `j` and `validationParms` are kept as read: a file with them round-trips through `O pkeyparam`, and a key generated from it carries them into its PKCS#8 and SPKI. That holds for a named group too: ffdhe2048's X9.42 parameters with `j = 2` and a seed come back with both. A `j` that is not `(p - 1) / q` loads and fails only `O pkeyparam -check` ("check invalid j value").
- **privateValueLength.** `-pkeyopt priv_len:N` writes it into the key's parameters, private and public; `O pkey` keeps it when it rewrites a key. A key generated from parameters that carry one does not (`O genpkey -paramfile`), and does not use it either. Values from -2^31 + 1 to 2^31 − 1 load and round-trip, −1 included; 0 loads and is dropped when written; 2^31 and −2^31 fail ("unsupported"). oxi-ssl keeps 1 to 2^31 − 1, drops 0, and refuses negative values.

## Private keys

- **Default lengths.** Measured over 80 keys each, the largest private value OpenSSL makes in a named group has 225, 275, 325, 375, and 400 bits for 2048 to 8192 bits, in the ffdhe and MODP groups alike (RFC 7919 appendix A's recommended exponent lengths); 200 bits in `modp_1536`; 160 in `dh_1024_160`; and 224 in both `dh_2048_224` and `dh_2048_256`, though the last's `q` has 256 bits. Lengths below the largest occur as a uniform draw from `[1, 2^N - 1]` gives them (half the keys one bit short, a quarter two). EVP_PKEY-DH(7) says the default is the length of `q`, which holds only for `dh_1024_160`. Read from the INTEGER in `O genpkey ... -outform DER`.
- **`priv_len`.** For a named group it must lie from `2 s` to the length of `q`, with `s` the security strength: 224 to 2047 in ffdhe2048 (223 and 2048 fail, "Error generating DH key"), 192 up in `modp_1536`, exactly 160 in `dh_1024_160`, 224 to 256 in `dh_2048_256`, and 400 up in ffdhe8192.
- **Explicit parameters with `q`** (an X9.42 file that is no named group): the private value is uniform below `q`, and `priv_len` is ignored (100 to 2048 all give ~224-bit values for a 224-bit `q`).
- **Explicit parameters without `q`** (PKCS #3): every private value has exactly two bits fewer than `p`, top bit set (510, 1022, 1534, 2046, and 3070 bits for 512- to 3072-bit primes, 12 keys each). `priv_len` sets the exact length, from 1 bit (the value 1) up, capped at the length of `p` less 2; 0 means the default. oxi-ssl refuses a length below 160 there.
- **Loading.** A private value of 0, `q`, `p - 1`, `p`, or −1 loads, and so does one longer than the default; `O pkey -check` refuses all but the last. Derivation with 0, `q`, or `p - 1` fails with "invalid secret" (the shared secret is 1), and with `p` or −1 it succeeds. oxi-ssl refuses any value outside `[1, q - 1]` (`[1, p - 2]` without `q`) on load.

## Shared secrets

- `pad` is off by default: the secret loses its leading zero bytes (255 bytes for a 2048-bit secret below 2^2040). `pad:1` gives the length of `p`.
- A shared secret of 1 fails with "invalid secret": shown with FB parameters without `q` (the ACVP KAS-FFC set's, a 2048-bit `p` with 61 dividing `(p - 1) / q`), a private value of 61, and a peer key of order 61. So does a shared secret of `p - 1`, with the same key and the negation of that peer key, of order 122, as SP 800-56A Rev. 3 section 5.7.1.1 step 2 asks; oxi-ssl refuses both (`degenerate_shared_secrets_are_refused_by_both`). Only parameters without `q` let such a key through.
- Keys on different parameters fail with "mismatching domain parameters", other groups and the same `p` with another `g` alike; a DH key against a DHX key of the same group fails with "Type of peer public key: DHX does not match type of private key: DH". The DH module has no key types, so a caller that reads key files compares `KeyAlgorithm`s.

## Public keys

- Loading checks nothing: `O pkey -pubin` loads `y` of 0, 1, `p - 1`, `p`, `p + 1`, and negative values.
- Derivation refuses `y <= 1` ("check pubkey too small") and `y >= p - 1` ("check pubkey too large"). When `q` is known it refuses `y` outside the subgroup of order `q` ("check pubkey invalid"): `y = 2` and `y = p - 2` in `dh_2048_224`, a DH key of it included, and in the FB X9.42 parameters.
- With explicit X9.42 parameters OpenSSL computes `y^q` even when `p = 2 q + 1`. Shown with a composite `p` of that shape, the product of two 300-bit primes, a `g` of order 3, and a `y` whose Jacobi symbol is 1 though `y^q` is not 1: the parameters load and derivation fails with "check pubkey invalid" (`a_key_on_a_composite_p_of_safe_prime_shape_is_refused_by_both`). oxi-ssl takes the Jacobi symbol only in the named safe-prime groups, whose `p` is a known prime, since loading tests no primality.
- **In the named safe-prime groups (ffdhe and MODP), OpenSSL checks only the range**, SP 800-56A's partial validation, and derives with a `y` outside the subgroup: a quadratic non-residue such as `p - 2` or the smallest `c` with `c^q = p - 1`, for a DH or a DHX key. `O pkey -pubcheck` passes it too. oxi-ssl validates fully in every group, as SP 800-56A Rev. 3 section 5.6.2.3.1 asks and this unit's brief requires, so it refuses these keys; `refused_public_keys_are_refused_by_both` keeps out-of-subgroup keys to the groups where both refuse. An honest peer's key, `g^x` with `g = 2`, is always in the subgroup.

## Parameters

OpenSSL loads parameters with almost no checks and refuses them later. oxi-ssl refuses them when they are read (`parameters_are_checked_on_load_where_the_oracle_checks_them_later` runs every case against both oracles):

| Parameters | OpenSSL loads | `O pkeyparam -check` | `O genpkey -paramfile` |
|---|---|---|---|
| `p` even | yes | check p not prime | no inverse |
| `p` of 127 or 511 bits | yes | check p not safe prime, modulus too small | modulus too small |
| `p` of 10001 bits | yes | modulus too large | modulus too large |
| `g` of 0, 1, `p - 1`, `p`, `p + 1` | yes | not suitable generator | ok |
| `g` negative | 4.1.1 no ("unsupported"), 3.5.10 yes | 3.5.10: ok | 3.5.10: ok |
| `q` not dividing `p - 1`, or 1 | yes | not suitable generator, check q not prime, check invalid q value | not suitable generator or BN lib |
| `q` even: `2 q`, which divides `p - 1` and has `g^(2 q) = 1` | yes | check q not prime | BN lib |
| `q > p` | yes | check invalid q value | BN lib |
| `g` not of order `q` | yes | not suitable generator | not suitable generator |
| `j` not `(p - 1) / q` | yes | check invalid j value | ok |

512 bits is the shortest `p` key generation takes and 10000 bits the longest (`MIN_MODULUS_BITS`, `MAX_MODULUS_BITS`). `DecodeOptions::max_dh_modulus_bits`, 10000 by default, refuses a longer `p` in a file before any arithmetic. A named group's `p` and `g` with a `q` other than its own, such as `q + 2`, are no named group and are refused as any other `q` that does not divide `p - 1`.

`Params::check` adds the primality tests of `O pkeyparam -check`, and agrees with it on these (`parameter_checks_agree_with_the_oracle`):

| Parameters | `O pkeyparam -check` | `Params::check` |
|---|---|---|
| FB, X9.42 | valid | ok |
| FB with `q' = 61 q`, which divides `p - 1` with `g^q' = 1` | check q not prime | `InvalidSubgroupOrder` |
| FB without `q` | check p not safe prime | `InvalidModulus` |
| a composite `p = 2 q + 1` of 599 bits | check q not prime (its first reason) | `InvalidModulus` |

Every value it tests is public, so it runs `oxi_ssl_bignum::prime::is_probable_prime_vartime`: trial division by the odd primes below 4096, then up to 64 rounds of Miller-Rabin with random bases, stopping at the first that shows a value composite. A composite passes with probability at most 4^-64 = 2^-128, whoever chose it; a prime runs all 64 rounds. The constant-time `is_probable_prime`, which never stops early, stays for secret primes.

Measured on 5 Dec 2026 under a load of 26 to 34, one run each, `before` being the constant-time test on `p` and then on `q` or `(p - 1) / 2`, as `Params::check` ran them until then:

| Parameters | before | `Params::check` | `O pkeyparam -check`, 4.1.1 and 3.5.10 |
|---|---|---|---|
| 10000-bit `p` with the factors 3 and 7, no `q` | 55.3 s | 0.001 s | 0.01 s, 0.01 s |
| `p = 2^9941 - 1`, prime, no `q` (`(p - 1) / 2` is composite) | 143.7 s | 48.5 s | 46.7 s, 50.5 s |
| `p = 2^9941 - 1`, `q = 2^9940 - 1`, composite | 104.8 s | 71.1 s | 44.2 s, 55.9 s |
| FB with `q' = 61 q` | 0.58 s | 0.46 s | 0.20 s, 0.17 s |
| FB, both prime | 0.48 s | 0.63 s | 0.16 s, 0.17 s |
| the 599-bit composite `p` | 0.027 s | 0.000 s | 0.02 s, 0.02 s |

A prime `p` of 9941 bits still takes 64 exponentiations of its own length, so the second and third rows cost what OpenSSL's do; the two rows do the same work, and their gap is the load. The rows that end early end at the trial division or the first round.

## Left to later units

- **An exact `dhparam -check`.** OpenSSL loads parameters with almost no checks, and `O dhparam -check` then prints one reason for each failed check (three for a bad `q`) and "Error, invalid parameters generated", exit 1. oxi-ssl refuses such a file on load with one error, and `Params::check` reports the first failure only. The `dhparam` unit will add a parse that keeps `p`, `g`, `q`, `j`, and validationParms as read, and a check that lists every failed condition; keys and agreement keep the strict path.
- **Raccoon in TLS 1.2's DHE** goes to the TLS unit. `diffie_hellman_unpadded` strips the leading zero bytes in constant time but returns the length by design, and TLS 1.2's PRF hashes the premaster secret through HMAC, whose time shows that length (Merget and others, 2020). DHE must make a fresh key pair for each handshake, never cache or reuse one, and offer no static DH; the padded form serves wherever the protocol allows it.

## Speed

`O speed -elapsed -seconds 3 ffdh2048 ... ffdh8192` times one derivation from a key pair and a peer's public key, the peer's range check included; it has no key generation figure. `crates/oxi-ssl-conformance/tests/dh_speed.rs` times ours, and the closest figure to OpenSSL's is validation and agreement together. Measured on 5 Dec 2026, both pinned to one core of a machine under a load of 29 to 37, medians of five one-second runs:

| Group | OpenSSL 4.1.1 derive | oxi-ssl validation and agreement | agreement | validation | key generation |
|---|---|---|---|---|---|
| ffdhe2048 | 466 us | 932 us | 782 us | 249 us | 1004 us |
| ffdhe3072 | 1157 us | 3190 us | 2278 us | 462 us | 2006 us |
| ffdhe4096 | 2212 us | 5203 us | 4954 us | 1222 us | 5194 us |
| ffdhe6144 | 5669 us | 12199 us | 13267 us | 2056 us | 9318 us |
| ffdhe8192 | 9833 us | 29415 us | 23913 us | 3802 us | 19100 us |

Both sides raise the peer's key to a private value of the same length (225 to 400 bits). Under callgrind an ffdhe2048 agreement takes 5.58 million instructions and validation 1.66 million, and 4096 bits 30.5 and 6.2 million; over 80% of an agreement is `oxi_ssl_bignum`'s Montgomery multiplication and squaring kernels, portable Rust without the `mulx` and `adx` assembly OpenSSL's x86-64 build uses, which would need `unsafe`. That kernel is the gap of two to three times; oxi-ssl's full validation, which OpenSSL skips in these groups, adds a quarter.
