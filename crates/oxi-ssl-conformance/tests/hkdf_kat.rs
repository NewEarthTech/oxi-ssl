//! Known-answer tests for HKDF: RFC 5869 Appendix A, and the Wycheproof
//! HKDF files for SHA-1, SHA-256, SHA-384, and SHA-512, honoring each
//! test's expected result.

#![forbid(unsafe_code)]

use oxi_ssl::hash::{Algorithm, Error, hkdf};
use oxi_ssl_conformance::hex;
use oxi_ssl_conformance::kat::{self, Record};

/// One RFC 5869 Appendix A test case, as hex. An empty salt stands for
/// both a zero-length salt and, in A.7, a salt that is not provided.
struct Rfc5869 {
    section: &'static str,
    hash: &'static str,
    ikm: &'static str,
    salt: &'static str,
    info: &'static str,
    len: usize,
    prk: &'static str,
    okm: &'static str,
}

/// RFC 5869 Appendix A, test cases 1 to 7, copied from the RFC text.
const RFC_5869: [Rfc5869; 7] = [
    Rfc5869 {
        section: "A.1",
        hash: "SHA-256",
        ikm: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        salt: "000102030405060708090a0b0c",
        info: "f0f1f2f3f4f5f6f7f8f9",
        len: 42,
        prk: "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
        okm: "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    },
    Rfc5869 {
        section: "A.2",
        hash: "SHA-256",
        ikm: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
        salt: "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        info: "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        len: 82,
        prk: "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
        okm: "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
    },
    Rfc5869 {
        section: "A.3",
        hash: "SHA-256",
        ikm: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        salt: "",
        info: "",
        len: 42,
        prk: "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
        okm: "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
    },
    Rfc5869 {
        section: "A.4",
        hash: "SHA-1",
        ikm: "0b0b0b0b0b0b0b0b0b0b0b",
        salt: "000102030405060708090a0b0c",
        info: "f0f1f2f3f4f5f6f7f8f9",
        len: 42,
        prk: "9b6c18c432a7bf8f0e71c8eb88f4b30baa2ba243",
        okm: "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896",
    },
    Rfc5869 {
        section: "A.5",
        hash: "SHA-1",
        ikm: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
        salt: "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        info: "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        len: 82,
        prk: "8adae09a2a307059478d309b26c4115a224cfaf6",
        okm: "0bd770a74d1160f7c9f12cd5912a06ebff6adcae899d92191fe4305673ba2ffe8fa3f1a4e5ad79f3f334b3b202b2173c486ea37ce3d397ed034c7f9dfeb15c5e927336d0441f4c4300e2cff0d0900b52d3b4",
    },
    Rfc5869 {
        section: "A.6",
        hash: "SHA-1",
        ikm: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        salt: "",
        info: "",
        len: 42,
        prk: "da8c8a73c7fa77288ec6f5e7c297786aa0d32d01",
        okm: "0ac1af7002b3d761d1e55298da9d0506b9ae52057220a306e07b6b87e8df21d0ea00033de03984d34918",
    },
    Rfc5869 {
        section: "A.7",
        hash: "SHA-1",
        ikm: "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
        salt: "",
        info: "",
        len: 42,
        prk: "2adccada18779e7c2077ad2eb19d3f3e731385dd",
        okm: "2c91117204d745f3500d636a62f64f0ab3bae548aa53d423b0d1f27ebba6f5e5673a081d70cce7acfc48",
    },
];

fn bytes(text: &str) -> Vec<u8> {
    hex(text).unwrap_or_else(|| panic!("bad hex {text:?}"))
}

fn algorithm(name: &str) -> Algorithm {
    Algorithm::from_name(name).unwrap_or_else(|| panic!("unknown hash {name}"))
}

/// Each case's PRK from extract, OKM from expand on that PRK, and OKM from
/// the one-shot function.
#[test]
fn rfc_5869_appendix_a() {
    let mut checked = 0;
    for case in &RFC_5869 {
        let at = case.section;
        let algorithm = algorithm(case.hash);
        let (ikm, salt, info) = (bytes(case.ikm), bytes(case.salt), bytes(case.info));
        let mut prk = vec![0u8; algorithm.output_len()];
        hkdf::extract_dyn(algorithm, &salt, &ikm, &mut prk).unwrap_or_else(|e| panic!("{at}: {e}"));
        assert_eq!(prk, bytes(case.prk), "{at}: PRK");
        let mut expanded = vec![0u8; case.len];
        hkdf::expand_dyn(algorithm, &prk, &info, &mut expanded)
            .unwrap_or_else(|e| panic!("{at}: {e}"));
        assert_eq!(expanded, bytes(case.okm), "{at}: OKM from expand");
        let mut derived = vec![0u8; case.len];
        hkdf::derive_dyn(algorithm, &salt, &ikm, &info, &mut derived)
            .unwrap_or_else(|e| panic!("{at}: {e}"));
        assert_eq!(derived, bytes(case.okm), "{at}: OKM from derive");
        checked += 1;
    }
    assert_eq!(checked, RFC_5869.len());
}

fn field(record: &Record, name: &str) -> Vec<u8> {
    record
        .bytes(name)
        .unwrap_or_else(|| panic!("line {}: no hex field {name}", record.line))
}

/// Run one Wycheproof file: a valid test must derive its OKM, and an
/// invalid one (all of them ask for more than 255 hash lengths) must be
/// refused. Returns the (valid, invalid) counts.
fn run_wycheproof(file: &str, algorithm: Algorithm) -> (usize, usize) {
    let records = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
    let (mut valid, mut invalid) = (0, 0);
    for record in &records {
        let at = format!("{file} line {}: tcId {:?}", record.line, record.get("tcId"));
        let size = record
            .number("size")
            .unwrap_or_else(|| panic!("{at}: size"));
        let size = usize::try_from(size).unwrap_or_else(|_| panic!("{at}: size {size}"));
        let mut okm = vec![0u8; size];
        let result = hkdf::derive_dyn(
            algorithm,
            &field(record, "salt"),
            &field(record, "ikm"),
            &field(record, "info"),
            &mut okm,
        );
        match record.get("result") {
            Some("valid") => {
                assert_eq!(result, Ok(()), "{at}");
                assert_eq!(okm, field(record, "okm"), "{at}");
                valid += 1;
            }
            Some("invalid") => {
                assert_eq!(result, Err(Error::OutputTooLong), "{at}");
                invalid += 1;
            }
            other => panic!("{at}: result {other:?}"),
        }
    }
    (valid, invalid)
}

#[test]
fn wycheproof_hkdf() {
    let files = [
        ("wycheproof/hkdf_sha1.kat", "SHA-1", (84, 3)),
        ("wycheproof/hkdf_sha256.kat", "SHA-256", (83, 3)),
        ("wycheproof/hkdf_sha384.kat", "SHA-384", (80, 3)),
        ("wycheproof/hkdf_sha512.kat", "SHA-512", (80, 3)),
    ];
    for (file, hash, counts) in files {
        assert_eq!(run_wycheproof(file, algorithm(hash)), counts, "{file}");
    }
}
