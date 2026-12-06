# Finite-field Diffie-Hellman: what OpenSSL 4.1.1 and 3.5.10 do that no document says

Every behavior below was found by running the two oracle binaries, and both releases agree on all of them unless a line says otherwise. `crates/oxi-ssl-conformance/tests/dh_oracle.rs` checks most of them on every run, against each oracle in `OXI_SSL_ORACLES`; the rest are recorded in `oxi_ssl::pkey::dh`'s documentation and unit tests. In the commands, `O` is the oracle binary, and every command reads its standard input from `/dev/null`. Keys come from `O genpkey -algorithm DH` or `-algorithm DHX` with `-pkeyopt group:NAME`, parameters from the same with `-genparam`, and shared secrets from `O pkeyutl -derive -inkey KEY -peerkey PEER`.

## Groups

- `group:` takes the names EVP_PKEY-DH(7) lists, in any letter case (`FFDHE2048`, `Ffdhe2048`, and `DH_1024_160` work; `modp1536` does not). 4.1.1 still offers RFC 5114's `dh_1024_160`, `dh_2048_224`, and `dh_2048_256` by name, so `oxi_ssl::pkey::dh::Group` has all 14.
- The p, g, and q OpenSSL writes for each group are those of RFC 7919, RFC 3526, and RFC 5114 (`dh_oracle.rs` reads every group's key and parameters files back byte for byte, and `dh_kat.rs` checks the constants against the RFC text).
- A key or parameters file names no group; OpenSSL finds the group from `(p, g)`, and from `q` too in an X9.42 file. `O pkey -text` prints `GROUP: ffdhe2048` for a PKCS #3 key that holds only `p` and `g`. `Params::new` does the same.

## Key files

- **DH** keys use `dhKeyAgreement` (1.2.840.113549.1.3.1) with PKCS #3's `DHParameter { prime, base, privateValueLength OPTIONAL }`; **DHX** keys use `dhpublicnumber` (1.2.840.10046.2.1) with X9.42's `DomainParameters { p, g, q, j OPTIONAL, validationParms OPTIONAL }`. `O list -public-key-algorithms` names them `DH`/`dhKeyAgreement` and `DHX`/`X9.42 DH`/`dhpublicnumber`.
- The private key is an INTEGER in the PKCS#8 OCTET STRING, the public key an INTEGER in the SPKI BIT STRING, both in their fewest octets; PKCS#8 is version 0 without a public key. A DHX key of a named group carries the group's `q`; a DH key never does.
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
- A shared secret of 1 fails with "invalid secret": shown with FB parameters without `q` (the ACVP KAS-FFC set's, a 2048-bit `p` with 61 dividing `(p - 1) / q`), a private value of 61, and a peer key of order 61.
- Keys on different parameters fail with "mismatching domain parameters", other groups and the same `p` with another `g` alike; a DH key against a DHX key of the same group fails with "Type of peer public key: DHX does not match type of private key: DH". The DH module has no key types, so a caller that reads key files compares `KeyAlgorithm`s.

## Public keys

- Loading checks nothing: `O pkey -pubin` loads `y` of 0, 1, `p - 1`, `p`, `p + 1`, and negative values.
- Derivation refuses `y <= 1` ("check pubkey too small") and `y >= p - 1` ("check pubkey too large"). When `q` is known it refuses `y` outside the subgroup of order `q` ("check pubkey invalid"): `y = 2` and `y = p - 2` in `dh_2048_224`, a DH key of it included, and in the FB X9.42 parameters.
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

512 bits is the shortest `p` key generation takes and 10000 bits the longest (`MIN_MODULUS_BITS`, `MAX_MODULUS_BITS`). `DecodeOptions::max_dh_modulus_bits`, 10000 by default, refuses a longer `p` in a file before any arithmetic. `Params::check` adds the primality tests of `O pkeyparam -check`.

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
