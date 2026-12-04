//! HashSLH-DSA (FIPS 205 Algorithm 23) for all twelve pre-hash functions,
//! with no oracle: `sign_prehash_deterministic(M, ctx, PH)` must equal
//! `sign_internal(M′, None)`, where M′ = 1 ‖ len(ctx) ‖ ctx ‖ DER(OID) ‖
//! PH(M) is built here from a table of object identifiers and digest
//! lengths kept apart from the library's.

#![forbid(unsafe_code)]

use std::fs;

use oxi_ssl::hash::{Algorithm, Hasher};
use oxi_ssl::pkey::slh_dsa::{ParameterSet, SigningKey};
use oxi_ssl_conformance::kat::vectors_dir;

/// The DER encoding of an OBJECT IDENTIFIER under NIST's hashAlgs,
/// 2.16.840.1.101.3.4.2: tag 06, length 09, the arcs, less the last one.
const HASH_ALGS: [u8; 10] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];

/// Each pre-hash function, the last arc of its OID under hashAlgs, and the
/// length of PH(M) in bytes. FIPS 205 Algorithm 23 spells out SHA-256 (1),
/// SHA-512 (3), SHAKE128 with 256 bits of output (11), and SHAKE256 with
/// 512 bits (12), and section 10.2.2 allows the other approved hash
/// functions under their own OIDs, which NIST registers under the same
/// node. `the_table_has_the_oracles_object_identifiers` checks every arc
/// against the oracles' `list -digest-algorithms`.
const PREHASH: [(Algorithm, u8, usize); 12] = [
    (Algorithm::Sha256, 1, 32),
    (Algorithm::Sha384, 2, 48),
    (Algorithm::Sha512, 3, 64),
    (Algorithm::Sha224, 4, 28),
    (Algorithm::Sha512_224, 5, 28),
    (Algorithm::Sha512_256, 6, 32),
    (Algorithm::Sha3_224, 7, 28),
    (Algorithm::Sha3_256, 8, 32),
    (Algorithm::Sha3_384, 9, 48),
    (Algorithm::Sha3_512, 10, 64),
    (Algorithm::Shake128, 11, 32),
    (Algorithm::Shake256, 12, 64),
];

/// PH(M), `len` bytes of it.
fn digest(hash: Algorithm, len: usize, message: &[u8]) -> Vec<u8> {
    let mut hasher = Hasher::new(hash);
    hasher.update(message);
    let mut out = vec![0; len];
    let finished = if hash.is_xof() {
        hasher.finalize_xof_into(&mut out)
    } else {
        hasher.finalize_into(&mut out)
    };
    finished.unwrap_or_else(|err| panic!("{}: {err}", hash.name()));
    out
}

/// M′ of Algorithm 23 line 24, which Algorithm 25 line 20 rebuilds.
fn encoded(context: &[u8], arc: u8, digest: &[u8]) -> Vec<u8> {
    let len = u8::try_from(context.len()).unwrap_or_else(|err| panic!("{err}"));
    [&[1, len][..], context, &HASH_ALGS, &[arc], digest].concat()
}

#[test]
fn every_prehash_function_signs_the_encoding_of_algorithm_23() {
    let set = ParameterSet::Shake128f;
    let n = set.n();
    let seed: Vec<u8> = (0u8..).take(3 * n).collect();
    let key = SigningKey::from_seeds(set, &seed[..n], &seed[n..2 * n], &seed[2 * n..])
        .unwrap_or_else(|err| panic!("{err}"));
    let verifying_key = key.verifying_key();
    let message = b"The quick brown fox jumps over the lazy dog";
    let context = b"oxi-ssl";
    let mut checked = 0;
    for (hash, arc, len) in PREHASH {
        let name = hash.name();
        let m_prime = encoded(context, arc, &digest(hash, len, message));
        let expected = key
            .sign_internal(&m_prime, None)
            .unwrap_or_else(|err| panic!("{name}: {err}"));
        let signature = key
            .sign_prehash_deterministic(message, context, hash)
            .unwrap_or_else(|err| panic!("{name}: {err}"));
        assert!(
            signature == expected,
            "{name}: sign_prehash_deterministic does not sign M′"
        );
        verifying_key
            .verify_prehash(message, context, hash, &signature)
            .unwrap_or_else(|err| panic!("{name}: {err}"));
        checked += 1;
    }
    assert_eq!(checked, 12, "pre-hash functions checked");
}

/// Every hashAlgs line of each oracle's committed `list
/// -digest-algorithms` names a function of the table, which gives it the
/// same arc.
#[test]
fn the_table_has_the_oracles_object_identifiers() {
    for version in ["3.5.10", "4.1.1"] {
        let path = vectors_dir()
            .join("oracle")
            .join(version)
            .join("list")
            .join("digest-algorithms.txt");
        let text =
            fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let mut seen = Vec::new();
        for line in text.lines() {
            let Some(rest) = line.trim().strip_prefix("{ 2.16.840.1.101.3.4.2.") else {
                continue;
            };
            let (arc, names) = rest
                .split_once(", ")
                .unwrap_or_else(|| panic!("{version}: {line}"));
            let arc: u8 = arc
                .parse()
                .unwrap_or_else(|err| panic!("{version}: {line}: {err}"));
            let name = names
                .split([',', ' '])
                .next()
                .unwrap_or_else(|| panic!("{version}: {line}"));
            let hash =
                Algorithm::from_name(name).unwrap_or_else(|| panic!("{version}: unknown {name}"));
            let row = PREHASH.iter().find(|(known, ..)| *known == hash);
            assert_eq!(row.map(|row| row.1), Some(arc), "{version}: {name}");
            assert!(!seen.contains(&hash), "{version}: {name} listed twice");
            seen.push(hash);
        }
        assert_eq!(seen.len(), 12, "{version}: hashAlgs functions listed");
    }
}
