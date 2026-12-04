//! Known-answer tests for PBKDF2: RFC 6070 (HMAC-SHA-1) and RFC 7914 §11
//! (HMAC-SHA-256), copied from the RFC texts.

#![forbid(unsafe_code)]

use oxi_ssl::hash::{Algorithm, pbkdf2};
use oxi_ssl_conformance::hex;

struct Pbkdf2Case {
    hash: &'static str,
    password: &'static [u8],
    salt: &'static [u8],
    iterations: u32,
    key: &'static str,
}

/// RFC 6070 §2, all six vectors, including 2^24 iterations.
const RFC_6070: [Pbkdf2Case; 6] = [
    Pbkdf2Case {
        hash: "SHA-1",
        password: b"password",
        salt: b"salt",
        iterations: 1,
        key: "0c60c80f961f0e71f3a9b524af6012062fe037a6",
    },
    Pbkdf2Case {
        hash: "SHA-1",
        password: b"password",
        salt: b"salt",
        iterations: 2,
        key: "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957",
    },
    Pbkdf2Case {
        hash: "SHA-1",
        password: b"password",
        salt: b"salt",
        iterations: 4096,
        key: "4b007901b765489abead49d926f721d065a429c1",
    },
    Pbkdf2Case {
        hash: "SHA-1",
        password: b"password",
        salt: b"salt",
        iterations: 16_777_216,
        key: "eefe3d61cd4da4e4e9945b3d6ba2158c2634e984",
    },
    Pbkdf2Case {
        hash: "SHA-1",
        password: b"passwordPASSWORDpassword",
        salt: b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
        iterations: 4096,
        key: "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038",
    },
    Pbkdf2Case {
        hash: "SHA-1",
        password: b"pass\0word",
        salt: b"sa\0lt",
        iterations: 4096,
        key: "56fa6aa75548099dcc37d7f03425e0c3",
    },
];

/// RFC 7914 §11, both PBKDF2-HMAC-SHA-256 vectors.
const RFC_7914: [Pbkdf2Case; 2] = [
    Pbkdf2Case {
        hash: "SHA-256",
        password: b"passwd",
        salt: b"salt",
        iterations: 1,
        key: "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
    },
    Pbkdf2Case {
        hash: "SHA-256",
        password: b"Password",
        salt: b"NaCl",
        iterations: 80_000,
        key: "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d",
    },
];

/// Derive each case through the runtime function, as `openssl kdf` names
/// its digest; the hash crate's unit tests show it equals the generic one.
/// Returns how many cases ran.
fn run(cases: &[Pbkdf2Case]) -> usize {
    for case in cases {
        let at = format!("{} with {} iterations", case.hash, case.iterations);
        let expected = hex(case.key).unwrap_or_else(|| panic!("{at}: bad hex"));
        let algorithm =
            Algorithm::from_name(case.hash).unwrap_or_else(|| panic!("{at}: unknown hash"));
        let mut key = vec![0u8; expected.len()];
        pbkdf2::derive_dyn(
            algorithm,
            case.password,
            case.salt,
            case.iterations,
            &mut key,
        )
        .unwrap_or_else(|e| panic!("{at}: {e}"));
        assert_eq!(key, expected, "{at}");
    }
    cases.len()
}

#[test]
fn rfc_6070_pbkdf2_hmac_sha1() {
    assert_eq!(run(&RFC_6070), 6);
}

#[test]
fn rfc_7914_pbkdf2_hmac_sha256() {
    assert_eq!(run(&RFC_7914), 2);
}
