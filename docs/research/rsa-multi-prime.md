# RSA keys of more than two primes: what OpenSSL 4.1.1 and 3.5.10 do

RFC 8017 (section 3.2) lets an RSA private key hold `u >= 2` primes: the quintuple `(p, q, dP, dQ, qInv)` and a triplet `(r_i, d_i, t_i)` for each further prime, `d_i = d mod (r_i - 1)` and `t_i` the inverse modulo `r_i` of `r_1 ... r_(i-1)`; RSADP (section 5.1.2, step 2.b) recombines the parts prime by prime, and appendix A.1.2 writes them as RSAPrivateKey version 1 with otherPrimeInfos. Every behavior below was found by running the two oracle binaries, and both releases agree on all of it. `O` is the oracle. `crates/oxi-ssl-conformance/tests/rsa_multi_prime.rs` checks the key files, signatures, decryption, and `-check` verdicts against both oracles on every run, and the corpus (`rust/app-cases`, cases `*-3p-*` and `*-4p-*`) records the commands.

## Generation

- **How many primes.** `O genrsa -primes N` and `O genpkey -pkeyopt rsa_keygen_primes:N` (also `primes:N`, and `req -newkey rsa:BITS -pkeyopt rsa_keygen_primes:N`) make keys of at most 2 primes below 1024 bits, 3 below 4096, 4 below 8192, and 5 from there; past that, and for 0 or 1 prime, generation fails with "key prime num invalid" (`genrsa: Error generating RSA key`). The man pages' "less than 16" (genrsa) and "no larger than 10" (EVP_PKEY-RSA) are never reached. `genrsa -primes 0` and `-1` are option errors ("Non-positive number"), and `rsa_keygen_primes:-1` fails to set the parameter. Shown by sweeping `genrsa -primes 3..6` over 512, 1023, 1024, 2047, 2048, 4095, 4096, 8191, 8192, and 16384 bits. RSA-PSS keys take the same counts (`genpkey -algorithm RSA-PSS -pkeyopt rsa_keygen_primes:3`).
- **Shape.** The key has exactly the bits asked, odd sizes too (1025, 2047, 4097); its first `bits mod N` primes have `bits / N + 1` bits and the rest `bits / N` (1024 bits of three primes are 342, 341, and 341; 4097 of four are 1025 and three of 1024); every prime has its top two bits set; `p > q`, and the primes after the second come in no order; `d = e^-1 mod (r_1 - 1) ... (r_u - 1)`, never modulo `λ(n)`, at every size and exponent (EVP_PKEY-RSA(7): the FIPS 186-5 path is for two primes only). `-3` makes three-prime keys with `e = 3`. Shown by parsing 30 keys of 3 to 5 primes with Python and comparing `d` with both inverses.
- **oxi-ssl** (`RsaPrivateKey::generate_multi_prime`) makes the same shape: each prime by FIPS 186-5 Appendix A.1.3's step 4 (top two bits, `gcd(r - 1, e) = 1`, Miller-Rabin), a set whose product falls short of the size or repeats a prime drawn again (about one set in two for five primes, one in forty for three), `d` modulo the product of every `r_i - 1` and above `2^(nlen / 2)`, and `p > q`. Its keys pass both oracles' `rsa -check` and `pkey -check`, and the oracles' signatures with them equal its own byte for byte (`keys_made_here_pass_the_oracles_checks`).

## Key files

- Both oracles read RSAPrivateKey version 1 with otherPrimeInfos in PKCS#1, PKCS#8, and encrypted PKCS#8, and write it back unchanged. Version 1 without otherPrimeInfos does not load. Version 0 with otherPrimeInfos loads as a key of all its primes, and `rsa -check` then says "n does not equal p q"; oxi-ssl refuses it (`Error::UnsupportedVersion`), as RFC 8017 requires version 1 there.
- **The PEM writer of `pkey -traditional` reverses the triplets.** `O pkey -traditional`, `O pkcs8 -traditional`, and `O genrsa -traditional`, writing an `RSA PRIVATE KEY` PEM block, put the triplets of the third and later primes in reverse order; `O rsa -traditional`, every DER writer, and every PKCS#8 writer keep them in order. For three primes the order cannot show. For four and five, each `t_i` then inverts the wrong product (`r_3`'s triplet holds `(p q r_4)^-1 mod r_3`), and the oracle's own `rsa -check` calls the key "RSA key not ok" ("mp coefficient not inverse of r"). Reading never reorders. Shown on `genrsa -primes 4 4096` with and without `-traditional` (10 keys each: every traditional one not ok, every PKCS#8 one ok) and by converting one key through each writer. oxi-ssl writes the triplets in order; the corpus lines `pkey-4p-traditional` and `pkcs8-4p-traditional` are pending with that reason.
- **Microsoft's forms.** `O rsa -outform MSBLOB` and `-outform PVK -pvk-none` write a key of more primes with its first two primes and their CRT values, so the blob's `n` is not `p q` and `rsa -check` on it says "n does not equal p q"; it still signs, by `d` modulo `n`. oxi-ssl writes the same bytes and reads them back with that problem.

## Reading a key whose parts do not fit

Both oracles load every key below and judge it only under `-check`. `O rsa -check` prints "RSA key not ok" on stderr after the error stack and exits 0, and goes on to write the text, modulus, and key asked for; `O pkey -check` prints "Key is invalid" on stderr, writes nothing more, and exits 1; `O pkey -pubcheck` says "Key is valid" for all of them, and with `-check` beside it the full check wins.

| Key (1024 bits, three primes, one part changed) | Problem `rsa -check` names | Oracle signs |
|---|---|---|
| `t_3 + 1`, `t_3 = 0`, `t_3 + r_3` | mp coefficient not inverse of r | yes |
| `d_3 + 2`, `d_3 + (r_3 - 1)` | mp exponent not congruent to d | yes |
| `r_3` another prime, `n` kept | n does not equal product of primes, d e not congruent to 1 | yes |
| `r_3` even | d e not congruent to 1, mp coefficient not inverse of r | no ("no inverse") |
| `r_3` composite, the rest consistent | mp r not prime | yes |
| primes `p, q, q`, `n = p q q` | BN_mod_inverse: no inverse | yes |
| `d + 2` | d e not congruent to 1, dmp1 not congruent to d, ... | yes |
| `qInv + 1` | iqmp not inverse of q | yes |
| three primes at 512 or 768 bits, four at 1024, six to seventeen at 2048 and 4096 | invalid multi prime key | at five primes or fewer |

oxi-ssl reads key files the same way (`RsaPrivateKey::read_components`): it keeps the values as given, notes the first problem in the order `crates/oxi-ssl-pkey/src/rsa/key.rs` checks them (the count against `max_primes`, each prime odd and at least 3, the product, `d e = 1` modulo every `r_i - 1`, a coefficient with no inverse, each exponent, each coefficient), and `rsa -check` and `pkey -check` give the oracle's verdict for each row; `checks_judge_broken_keys_as_the_oracles_do` compares the verdicts. Its private operation never releases a result that fails `s^e = m`: a key whose given CRT values are wrong runs on a CRT derived from its primes and `e`, and one whose primes do not multiply to `n` or give no CRT runs on `d` modulo `n`, so each row signs correctly as long as `n`, `e`, and `d` agree, and fails with `FaultDetected` otherwise (the even prime and the product rows with a wrong `d` too). The oracle refuses to sign with more than five primes; oxi-ssl signs with them, by `d` modulo `n`, since it builds no CRT past five primes, so a key file of many small primes costs no more than its length. `RsaPrivateKey::from_components`, for callers that build a key from its parts, still refuses every row.

## Text

`-text` prints the quintuple as for two primes, then `prime3:`, `exponent3:`, `coefficient3:`, `prime4:`, and so on, under the header `Private-Key: (BITS bit, N primes)`. A value of at most 64 bits is printed on its label's line as `value (0xhex)`, and zero as `0`: after a space for `modulus`, `privateExponent`, and the quintuple (`coefficient: 5 (0x5)`), but with no space for a triplet (`coefficient3:5 (0x5)`, `exponent3:0`); a public key's `Modulus:` the same way as `modulus`. oxi-ssl prints the same, and the corpus holds a dump of each kind (`rsa-3p-repeated-text`, whose `t_3` is 0).

## Signing and decryption

Every PKCS#1 v1.5 signature an oracle makes with a key of three, four, or five primes equals oxi-ssl's byte for byte, PSS signatures verify both ways, and each side decrypts the other's OAEP and PKCS#1 v1.5 ciphertexts, with the oracles' own key files and with keys made here. Wycheproof's three files of three-prime OAEP keys (`vectors/rsa/wycheproof-three-primes-oaep-*.kat`, 110 records) decrypt as their results say.

## In oxi-ssl

`RsaPrivateKey` holds a key whose values fit together as its CRT, shaped as the second representation: `q` with `dQ`, `p` with `dP` and `qInv`, and each further prime with `d_i`, `t_i`, and the product of the primes before it. The private operation and the blinding inverse lift their result prime by prime (RSADP, step 2.b) with no allocation, so two-prime keys run as before. The constant-time scan (`scripts/ct-scans/rsa.scan`) roots the private operation and the blinding draw, and plants RSA6 to RSA10 (`scripts/ct-plants.tsv`) show it reaches the lift, the CRT's first power, the inverse modulo a further prime, the exponentiation by `d` of a key with no CRT, and the product check of generation; the functions that walk the primes after the second to build a key branch on their number and widths only and are named public there, as `import` is.
