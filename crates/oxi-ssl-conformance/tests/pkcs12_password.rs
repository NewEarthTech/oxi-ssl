//! Passwords as BMPStrings, against files OpenSSL 4.1.1 and 3.5.10 wrote
//! (`scripts/pkcs12-fixtures.sh`, `pkcs12/passwords/`).
//!
//! Each of 16 passwords, chosen where turning bytes into a BMPString takes
//! care (a surrogate, overlong two- and three-byte forms, five- and six-byte
//! forms, a code point above U+10FFFF, F5, C1, a lone continuation byte, a
//! BOM, U+FFFE, an emoji, Latin-1, a sequence cut off at the end, and 3,000
//! bytes), protects a file whose MAC, certificates, and key are all keyed
//! through appendix B. Every MAC verifies under the password's bytes as
//! given, with no retry in another form, and every safe and key decrypts:
//! 32 files, so oxi-ssl forms each BMPString as both oracles do.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use oxi_ssl::pkcs::pkcs12::{BagValue, Limits, Pfx};
use oxi_ssl_conformance::hex;
use oxi_ssl_conformance::kat::vectors_dir;

fn root(version: &str) -> PathBuf {
    vectors_dir().join("oracle").join(version).join("pkcs12")
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

#[test]
fn every_password_keys_as_the_oracles_key_it() {
    let mut count = 0;
    for version in ["4.1.1", "3.5.10"] {
        let cases = String::from_utf8(read(&root(version).join("cases.tsv"))).expect("UTF-8");
        for line in cases.lines().filter(|line| line.starts_with("passwords/")) {
            let fields: Vec<&str> = line.split('\t').collect();
            let path = root(version).join(fields[0]);
            let password = hex(fields[1]).expect("hex password");
            let pfx = Pfx::from_der(&read(&path), &Limits::default())
                .unwrap_or_else(|err| panic!("{}: {err:?}", path.display()));
            assert_eq!(
                pfx.verify_mac(Some(&password)),
                Ok(()),
                "{}",
                path.display()
            );
            let (resolved, bags) = pfx
                .decrypt_all(&password)
                .unwrap_or_else(|err| panic!("{}: {err:?}", path.display()));
            assert!(!resolved.is_legacy(), "{}", path.display());
            assert_eq!(
                resolved.password(),
                Some(&password[..]),
                "{}",
                path.display()
            );
            let kinds: Vec<bool> = bags
                .iter()
                .map(|bag| matches!(bag.value, BagValue::Key(_)))
                .collect();
            assert_eq!(
                kinds,
                [false, true],
                "{}: a certificate, then the key",
                path.display()
            );
            assert_eq!(
                pfx.decrypt_with(Some(&password)).map(|bags| bags.len()),
                Ok(2)
            );
            count += 1;
        }
    }
    eprintln!("pkcs12: {count} files under tricky passwords open under their bytes as given");
    assert_eq!(count, 32);
}
