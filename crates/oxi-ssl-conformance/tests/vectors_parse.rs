//! Every post-quantum vector file parses, holds the number of records
//! `scripts/vectors/pqc.sh` wrote, and carries the fields its known-answer
//! tests read. A truncated or hand-edited vector file fails here instead of
//! letting a known-answer test pass over fewer cases.
//!
//! docs/research/pqc-vectors.md explains each file and each field.

#![forbid(unsafe_code)]

use oxi_ssl_conformance::kat;

/// What one vector file must hold.
struct Expect {
    /// The file, relative to `vectors/`.
    file: &'static str,
    /// The number of records.
    records: usize,
    /// Fields every record has, each valid hex.
    hex: &'static [&'static str],
    /// Fields some records have, each valid hex where present.
    optional_hex: &'static [&'static str],
    /// Fields every record has, of any value.
    text: &'static [&'static str],
}

/// The values a field with a fixed vocabulary may take.
const VOCABULARY: &[(&str, &[&str])] = &[
    ("testPassed", &["true", "false"]),
    ("deterministic", &["true", "false"]),
    ("externalMu", &["true", "false"]),
    ("signatureInterface", &["internal", "external"]),
    ("preHash", &["none", "pure", "preHash"]),
    ("result", &["valid", "invalid", "acceptable"]),
    ("kpkeKeyGen", &["G(d)"]),
];

fn check(expect: &Expect) {
    let records = match kat::load(expect.file) {
        Ok(records) => records,
        Err(err) => panic!("{err}"),
    };
    assert_eq!(
        records.len(),
        expect.records,
        "{}: record count",
        expect.file
    );
    for record in &records {
        let at = format!("{}:{}", expect.file, record.line);
        for key in expect.hex {
            assert!(record.get(key).is_some(), "{at}: no `{key}`");
            assert!(record.bytes(key).is_some(), "{at}: `{key}` is not hex");
        }
        for key in expect.optional_hex {
            if record.get(key).is_some() {
                assert!(record.bytes(key).is_some(), "{at}: `{key}` is not hex");
            }
        }
        for key in expect.text {
            assert!(record.get(key).is_some(), "{at}: no `{key}`");
        }
        for (key, allowed) in VOCABULARY {
            if let Some(value) = record.get(key) {
                assert!(allowed.contains(&value), "{at}: `{key} = {value}`");
            }
        }
    }
}

macro_rules! vector_file {
    ($test:ident, $file:literal, $records:literal,
     hex: [$($hex:literal),*], optional: [$($optional:literal),*], text: [$($text:literal),*]) => {
        #[test]
        fn $test() {
            check(&Expect {
                file: $file,
                records: $records,
                hex: &[$($hex),*],
                optional_hex: &[$($optional),*],
                text: &[$($text),*],
            });
        }
    };
}

// NIST ACVP: ML-KEM.
vector_file!(acvp_ml_kem_keygen, "acvp/ML-KEM-keyGen-FIPS203.kat", 75,
    hex: ["d", "z", "ek", "dk"], optional: [], text: ["parameterSet", "tcId"]);
vector_file!(acvp_ml_kem_encapdecap, "acvp/ML-KEM-encapDecap-FIPS203.kat", 42,
    hex: ["ek", "dk"], optional: ["c", "k", "m"], text: ["parameterSet", "function", "tcId"]);
vector_file!(acvp_ml_kem_encapdecap_tr1, "acvp/ML-KEM-encapDecap-FIPS203-tr1.kat", 84,
    hex: ["ek", "dk"], optional: ["c", "k", "m", "d", "z"],
    text: ["parameterSet", "function", "keyFormat", "tcId"]);

// NIST ACVP: ML-DSA.
vector_file!(acvp_ml_dsa_keygen, "acvp/ML-DSA-keyGen-FIPS204.kat", 75,
    hex: ["seed", "pk", "sk"], optional: [], text: ["parameterSet", "tcId"]);
vector_file!(acvp_ml_dsa_siggen, "acvp/ML-DSA-sigGen-FIPS204.kat", 51,
    hex: ["pk", "sk", "signature"], optional: ["message", "context", "mu", "rnd"],
    text: ["parameterSet", "deterministic", "signatureInterface", "preHash", "externalMu", "hashAlg", "tcId"]);
vector_file!(acvp_ml_dsa_siggen_tr1_seed, "acvp/ML-DSA-sigGen-FIPS204-tr1.seed.kat", 51,
    hex: ["seed", "pk", "sk", "signature"], optional: ["message", "context", "mu", "rnd"],
    text: ["parameterSet", "keyFormat", "deterministic", "signatureInterface", "preHash", "externalMu", "hashAlg", "tcId"]);
vector_file!(acvp_ml_dsa_sigver, "acvp/ML-DSA-sigVer-FIPS204.kat", 63,
    hex: ["pk", "signature"], optional: ["message", "context", "mu", "sk"],
    text: ["parameterSet", "signatureInterface", "preHash", "externalMu", "hashAlg", "testPassed", "reason", "tcId"]);

// NIST ACVP: SLH-DSA.
vector_file!(acvp_slh_dsa_keygen, "acvp/SLH-DSA-keyGen-FIPS205.kat", 120,
    hex: ["skSeed", "skPrf", "pkSeed", "sk", "pk"], optional: [], text: ["parameterSet", "tcId"]);
vector_file!(acvp_slh_dsa_keygen_tr1, "acvp/SLH-DSA-keyGen-FIPS205-tr1.kat", 150,
    hex: ["skSeed", "skPrf", "pkSeed", "sk", "pk"], optional: [], text: ["parameterSet", "tcId"]);
vector_file!(acvp_slh_dsa_siggen_sha2_128s, "acvp/SLH-DSA-sigGen-FIPS205.SHA2-128s.kat", 21,
    hex: ["sk", "pk", "message", "signature"], optional: ["context", "additionalRandomness"],
    text: ["parameterSet", "deterministic", "signatureInterface", "preHash", "hashAlg", "tcId"]);
vector_file!(acvp_slh_dsa_siggen_shake_128s, "acvp/SLH-DSA-sigGen-FIPS205.SHAKE-128s.kat", 20,
    hex: ["sk", "pk", "message", "signature"], optional: ["context", "additionalRandomness"],
    text: ["parameterSet", "deterministic", "signatureInterface", "preHash", "hashAlg", "tcId"]);
vector_file!(acvp_slh_dsa_siggen_tr1_internal, "acvp/SLH-DSA-sigGen-FIPS205-tr1.internal.kat", 18,
    hex: ["sk", "pk", "message", "signature"], optional: ["context", "additionalRandomness"],
    text: ["parameterSet", "deterministic", "signatureInterface", "preHash", "hashAlg", "tcId"]);
vector_file!(acvp_slh_dsa_sigver_sha2_128s, "acvp/SLH-DSA-sigVer-FIPS205.SHA2-128s.kat", 22,
    hex: ["pk", "message", "signature"], optional: ["context", "sk", "additionalRandomness"],
    text: ["parameterSet", "signatureInterface", "preHash", "hashAlg", "testPassed", "reason", "tcId"]);
vector_file!(acvp_slh_dsa_sigver_shake_128s, "acvp/SLH-DSA-sigVer-FIPS205.SHAKE-128s.kat", 22,
    hex: ["pk", "message", "signature"], optional: ["context", "sk", "additionalRandomness"],
    text: ["parameterSet", "signatureInterface", "preHash", "hashAlg", "testPassed", "reason", "tcId"]);
vector_file!(acvp_slh_dsa_sigver_tr1_sha2_128_24, "acvp/SLH-DSA-sigVer-FIPS205-tr1.SHA2-128-24.kat", 21,
    hex: ["pk", "message", "signature"], optional: ["context", "sk", "additionalRandomness"],
    text: ["parameterSet", "signatureInterface", "preHash", "hashAlg", "testPassed", "reason", "tcId"]);
vector_file!(acvp_slh_dsa_sigver_tr1_shake_128_24, "acvp/SLH-DSA-sigVer-FIPS205-tr1.SHAKE-128-24.kat", 21,
    hex: ["pk", "message", "signature"], optional: ["context", "sk", "additionalRandomness"],
    text: ["parameterSet", "signatureInterface", "preHash", "hashAlg", "testPassed", "reason", "tcId"]);

// C2SP CCTV.
vector_file!(cctv_ml_kem_accumulated, "cctv/ML-KEM-accumulated.kat", 6,
    hex: ["hash"], optional: [], text: ["parameterSet", "kpkeKeyGen", "iterations"]);
vector_file!(cctv_ml_kem_modulus, "cctv/ML-KEM-modulus.kat", 58,
    hex: ["ek"], optional: [], text: ["parameterSet", "position", "value", "result"]);
vector_file!(cctv_ml_kem_strcmp, "cctv/ML-KEM-strcmp.kat", 3,
    hex: ["dk", "c", "K"], optional: [], text: ["parameterSet"]);
vector_file!(cctv_ml_kem_unluckysample, "cctv/ML-KEM-unluckysample.kat", 3,
    hex: ["d", "z", "ek", "dk", "m", "K", "c"], optional: [], text: ["parameterSet", "kpkeKeyGen"]);
vector_file!(cctv_ml_dsa_accumulated, "cctv/ML-DSA-accumulated.kat", 9,
    hex: ["hash"], optional: [], text: ["parameterSet", "iterations"]);
vector_file!(cctv_ml_dsa_field_accumulated, "cctv/ML-DSA-field-accumulated.kat", 1,
    hex: ["hash"], optional: [], text: ["q"]);

// C2SP Wycheproof: ML-KEM.
vector_file!(wycheproof_mlkem_512, "wycheproof/mlkem_512_test.kat", 27,
    hex: ["seed", "c", "K"], optional: ["ek"], text: ["parameterSet", "result", "flags", "tcId"]);
vector_file!(wycheproof_mlkem_768, "wycheproof/mlkem_768_test.kat", 27,
    hex: ["seed", "c", "K"], optional: ["ek"], text: ["parameterSet", "result", "flags", "tcId"]);
vector_file!(wycheproof_mlkem_1024, "wycheproof/mlkem_1024_test.kat", 27,
    hex: ["seed", "c", "K"], optional: ["ek"], text: ["parameterSet", "result", "flags", "tcId"]);
vector_file!(wycheproof_mlkem_512_encaps, "wycheproof/mlkem_512_encaps_test.kat", 19,
    hex: ["m", "ek", "c", "K"], optional: [], text: ["parameterSet", "result", "flags", "tcId"]);
vector_file!(wycheproof_mlkem_768_encaps, "wycheproof/mlkem_768_encaps_test.kat", 19,
    hex: ["m", "ek", "c", "K"], optional: [], text: ["parameterSet", "result", "flags", "tcId"]);
vector_file!(wycheproof_mlkem_1024_encaps, "wycheproof/mlkem_1024_encaps_test.kat", 19,
    hex: ["m", "ek", "c", "K"], optional: [], text: ["parameterSet", "result", "flags", "tcId"]);
vector_file!(wycheproof_mlkem_512_keygen_seed, "wycheproof/mlkem_512_keygen_seed_test.kat", 2,
    hex: ["seed", "ek", "dk"], optional: [], text: ["parameterSet", "result", "flags", "tcId"]);
vector_file!(wycheproof_mlkem_768_keygen_seed, "wycheproof/mlkem_768_keygen_seed_test.kat", 2,
    hex: ["seed", "ek", "dk"], optional: [], text: ["parameterSet", "result", "flags", "tcId"]);
vector_file!(wycheproof_mlkem_1024_keygen_seed, "wycheproof/mlkem_1024_keygen_seed_test.kat", 2,
    hex: ["seed", "ek", "dk"], optional: [], text: ["parameterSet", "result", "flags", "tcId"]);
vector_file!(wycheproof_mlkem_512_semi_expanded_decaps, "wycheproof/mlkem_512_semi_expanded_decaps_test.kat", 9,
    hex: ["dk", "c", "ek"], optional: ["K"], text: ["parameterSet", "result", "flags", "tcId"]);
vector_file!(wycheproof_mlkem_768_semi_expanded_decaps, "wycheproof/mlkem_768_semi_expanded_decaps_test.kat", 9,
    hex: ["dk", "c", "ek"], optional: ["K"], text: ["parameterSet", "result", "flags", "tcId"]);
vector_file!(wycheproof_mlkem_1024_semi_expanded_decaps, "wycheproof/mlkem_1024_semi_expanded_decaps_test.kat", 9,
    hex: ["dk", "c", "ek"], optional: ["K"], text: ["parameterSet", "result", "flags", "tcId"]);

// C2SP Wycheproof: ML-DSA.
vector_file!(wycheproof_mldsa_44_sign_seed, "wycheproof/mldsa_44_sign_seed_test.kat", 54,
    hex: ["privateSeed", "publicKey", "sig"], optional: ["msg", "mu", "ctx", "rnd"],
    text: ["algorithm", "result", "flags", "tcId"]);
vector_file!(wycheproof_mldsa_65_sign_seed, "wycheproof/mldsa_65_sign_seed_test.kat", 69,
    hex: ["privateSeed", "publicKey", "sig"], optional: ["msg", "mu", "ctx", "rnd"],
    text: ["algorithm", "result", "flags", "tcId"]);
vector_file!(wycheproof_mldsa_87_sign_seed, "wycheproof/mldsa_87_sign_seed_test.kat", 69,
    hex: ["privateSeed", "publicKey", "sig"], optional: ["msg", "mu", "ctx", "rnd"],
    text: ["algorithm", "result", "flags", "tcId"]);
vector_file!(wycheproof_mldsa_44_sign_noseed, "wycheproof/mldsa_44_sign_noseed_test.kat", 41,
    hex: ["privateKey", "publicKey", "sig"], optional: ["msg", "mu", "ctx", "rnd"],
    text: ["algorithm", "result", "flags", "tcId"]);
vector_file!(wycheproof_mldsa_65_sign_noseed, "wycheproof/mldsa_65_sign_noseed_test.kat", 42,
    hex: ["privateKey", "publicKey", "sig"], optional: ["msg", "mu", "ctx", "rnd"],
    text: ["algorithm", "result", "flags", "tcId"]);
vector_file!(wycheproof_mldsa_87_sign_noseed, "wycheproof/mldsa_87_sign_noseed_test.kat", 42,
    hex: ["privateKey", "publicKey", "sig"], optional: ["msg", "mu", "ctx", "rnd"],
    text: ["algorithm", "result", "flags", "tcId"]);
vector_file!(wycheproof_mldsa_44_verify, "wycheproof/mldsa_44_verify_test.kat", 80,
    hex: ["publicKey", "msg", "sig"], optional: ["ctx"], text: ["algorithm", "result", "flags", "tcId"]);
vector_file!(wycheproof_mldsa_65_verify, "wycheproof/mldsa_65_verify_test.kat", 79,
    hex: ["publicKey", "msg", "sig"], optional: ["ctx"], text: ["algorithm", "result", "flags", "tcId"]);
vector_file!(wycheproof_mldsa_87_verify, "wycheproof/mldsa_87_verify_test.kat", 81,
    hex: ["publicKey", "msg", "sig"], optional: ["ctx"], text: ["algorithm", "result", "flags", "tcId"]);
