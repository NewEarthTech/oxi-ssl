//! The key files the `pkcs8`, `rsa`, `ec`, and `genrsa` commands rest on,
//! passed between oxi-ssl and each `openssl` oracle from `oracles()`:
//!
//! - the traditional PEM encryption (`Proc-Type` and `DEK-Info`) under
//!   every cipher of [`PemCipher`], for an EC key in SEC 1 and an RSA key in
//!   PKCS#1: each oracle's file is read and written back byte for byte from
//!   its own IV, and each file oxi-ssl writes the oracle reads, but for
//!   CBC-CTS, which the oracle writes and neither side reads;
//! - encrypted PKCS#8 under the PKCS #12 schemes over Triple DES
//!   (`pkcs8 -v1`) and PBES2 with scrypt (`pkcs8 -scrypt`), both ways;
//! - RSA keys in Microsoft's PRIVATEKEYBLOB, PUBLICKEYBLOB, and PVK forms,
//!   byte for byte both ways;
//! - EC parameters, byte for byte.
//!
//! Each test counts what it checked and asserts the count.

#![forbid(unsafe_code)]

use std::fs;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::process::Output;

use oxi_ssl::hash::scrypt;
use oxi_ssl::pkcs::pkcs12::{EncryptionScheme, Pkcs12PbeCipher, Pkcs12PbeParameters};
use oxi_ssl::pkcs::{
    EcParameters, EncryptedPrivateKeyInfo, Error, Pbes2Cipher, PemCipher, PrivateKey, PublicKey,
    ScryptParameters,
};
use oxi_ssl::pkey::ec::{self, Curve};
use oxi_ssl::pkey::rsa::RsaPrivateKey;
use oxi_ssl::rand::SystemRng;
use oxi_ssl_conformance::{CommandDeadline, Oracle, oracles};

fn run(oracle: &Oracle, dir: &Path, args: &[&str]) -> Output {
    oracle
        .command()
        .args(args)
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()))
}

/// Runs `openssl` and returns its stdout, panicking unless it succeeds.
fn stdout(oracle: &Oracle, dir: &Path, args: &[&str]) -> Vec<u8> {
    let output = run(oracle, dir, args);
    assert!(
        output.status.success(),
        "{} {args:?}: {}",
        oracle.version,
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
}

fn scratch(oracle: &Oracle, test: &str) -> PathBuf {
    let (major, minor, patch) = oracle.release;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("keys_traditional")
        .join(format!("{major}.{minor}.{patch}"))
        .join(test);
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

/// A P-256 key from a fixed scalar and a 1,024-bit RSA key made here, with
/// the command that writes each in its traditional form.
fn keys() -> [(&'static str, PrivateKey); 2] {
    let ec = ec::PrivateKey::from_bytes(Curve::P256, &[7; 32]).expect("scalar");
    let rsa = RsaPrivateKey::generate(1024, &[1, 0, 1], &mut SystemRng).expect("generates");
    [("ec", PrivateKey::from(ec)), ("rsa", PrivateKey::from(rsa))]
}

/// The IV of a traditional PEM file, from its `DEK-Info` header.
fn dek_iv(pem: &str) -> Vec<u8> {
    let line = pem
        .lines()
        .find_map(|line| line.strip_prefix("DEK-Info: "))
        .expect("DEK-Info");
    let (_, hex) = line.split_once(',').expect("comma");
    oxi_ssl_conformance::hex(hex).expect("hex IV")
}

#[test]
fn traditional_files_pass_both_ways_byte_for_byte() {
    for oracle in oracles() {
        let dir = scratch(&oracle, "traditional");
        let mut checked = 0;
        for (command, key) in keys() {
            write(&dir.join("key.pem"), key.to_pem().as_bytes());
            let public = key.public_key();
            for cipher in PemCipher::all() {
                let option = format!("-{}", cipher.name().to_lowercase());
                let mut args = vec![
                    command,
                    "-in",
                    "key.pem",
                    &option,
                    "-passout",
                    "pass:secret",
                ];
                if command == "rsa" {
                    args.push("-traditional");
                }
                let theirs = String::from_utf8(stdout(&oracle, &dir, &args)).expect("PEM text");
                let read = PrivateKey::from_encrypted_traditional_pem(theirs.as_bytes(), b"secret");
                if cipher.is_readable() {
                    let read =
                        read.unwrap_or_else(|err| panic!("{} {cipher}: {err}", oracle.version));
                    assert_eq!(read.public_key(), public, "{cipher}");
                    assert_eq!(
                        PrivateKey::from_encrypted_traditional_pem(theirs.as_bytes(), b"wrong")
                            .err(),
                        Some(Error::DecryptionFailed),
                        "{cipher}"
                    );
                } else {
                    assert_eq!(read.err(), Some(Error::UnsupportedEncryption), "{cipher}");
                }
                let ours = key
                    .to_encrypted_traditional_pem_with_iv(cipher, b"secret", &dek_iv(&theirs))
                    .expect("writes");
                assert_eq!(*ours, theirs, "{} {cipher}", oracle.version);
                let fresh = key
                    .to_encrypted_traditional_pem(cipher, b"secret", &mut SystemRng)
                    .expect("writes");
                write(&dir.join("ours.pem"), fresh.as_bytes());
                let read_back = run(
                    &oracle,
                    &dir,
                    &[
                        "pkey",
                        "-in",
                        "ours.pem",
                        "-passin",
                        "pass:secret",
                        "-pubout",
                    ],
                );
                assert_eq!(
                    read_back.status.success(),
                    cipher.is_readable(),
                    "{} {cipher}: {}",
                    oracle.version,
                    String::from_utf8_lossy(&read_back.stderr)
                );
                if cipher.is_readable() {
                    assert_eq!(read_back.stdout, public.to_pem().into_bytes(), "{cipher}");
                }
                checked += 1;
            }
        }
        assert_eq!(checked, 2 * PemCipher::all().count());
        eprintln!("{}: {checked} traditional files both ways", oracle.version);
    }
}

#[test]
fn pkcs8_v1_and_scrypt_files_pass_both_ways() {
    let iterations = NonZeroU32::new(2048).expect("nonzero");
    for oracle in oracles() {
        let dir = scratch(&oracle, "pkcs8");
        let mut checked = 0;
        for (_, key) in keys() {
            write(&dir.join("key.pem"), key.to_pem().as_bytes());
            let public = key.public_key();
            let options: [&[&str]; 4] = [
                &["-v1", "PBE-SHA1-3DES"],
                &["-v1", "PBE-SHA1-2DES"],
                &["-scrypt", "-scrypt_N", "1024"],
                &["-scrypt", "-v2", "camellia-192-cbc"],
            ];
            for option in options {
                let mut args = vec![
                    "pkcs8",
                    "-topk8",
                    "-in",
                    "key.pem",
                    "-passout",
                    "pass:secret",
                ];
                args.extend_from_slice(option);
                args.extend_from_slice(&["-outform", "DER"]);
                let theirs = stdout(&oracle, &dir, &args);
                let read = PrivateKey::from_encrypted_der(&theirs, b"secret")
                    .unwrap_or_else(|err| panic!("{} {option:?}: {err}", oracle.version));
                assert_eq!(read.public_key(), public, "{option:?}");
                assert_eq!(
                    PrivateKey::from_encrypted_der(&theirs, b"wrong").err(),
                    Some(Error::DecryptionFailed),
                    "{option:?}"
                );
                checked += 1;
            }
            let schemes = [
                EncryptionScheme::Pkcs12Pbe(Pkcs12PbeParameters {
                    cipher: Pkcs12PbeCipher::DesEde3Cbc,
                    salt: vec![1; 8],
                    iterations,
                }),
                EncryptionScheme::Pkcs12Pbe(Pkcs12PbeParameters {
                    cipher: Pkcs12PbeCipher::DesEdeCbc,
                    salt: vec![2; 8],
                    iterations,
                }),
                EncryptionScheme::Scrypt(ScryptParameters {
                    salt: vec![3; 16],
                    params: scrypt::Params {
                        n: 1024,
                        r: 8,
                        p: 1,
                    },
                    cipher: Pbes2Cipher::Aes256Cbc,
                    iv: vec![4; 16],
                }),
            ];
            for scheme in schemes {
                let ours = EncryptedPrivateKeyInfo::encrypt_with_scheme(
                    &key.to_der(),
                    "pässword".as_bytes(),
                    &scheme,
                )
                .expect("encrypts");
                write(&dir.join("ours.der"), &ours);
                let read_back = stdout(
                    &oracle,
                    &dir,
                    &[
                        "pkey",
                        "-in",
                        "ours.der",
                        "-inform",
                        "DER",
                        "-passin",
                        "pass:pässword",
                        "-pubout",
                    ],
                );
                assert_eq!(read_back, public.to_pem().into_bytes(), "{scheme:?}");
                checked += 1;
            }
        }
        assert_eq!(checked, 2 * 7);
        eprintln!(
            "{}: {checked} encrypted PKCS#8 files both ways",
            oracle.version
        );
    }
}

#[test]
fn microsoft_blobs_pass_both_ways_byte_for_byte() {
    for oracle in oracles() {
        let dir = scratch(&oracle, "blobs");
        let [_, (_, key)] = keys();
        write(&dir.join("key.pem"), key.to_pem().as_bytes());
        let forms: [(&[&str], Vec<u8>); 3] = [
            (
                &["-outform", "MSBLOB"],
                key.to_msblob().expect("writes").to_vec(),
            ),
            (
                &["-pubout", "-outform", "MSBLOB"],
                key.public_key().to_msblob().expect("writes"),
            ),
            (
                &["-outform", "PVK", "-pvk-none"],
                key.to_pvk().expect("writes").to_vec(),
            ),
        ];
        for (options, ours) in forms {
            let mut args = vec!["rsa", "-in", "key.pem"];
            args.extend_from_slice(options);
            assert_eq!(stdout(&oracle, &dir, &args), ours, "{options:?}");
        }
        assert_eq!(
            PrivateKey::from_msblob(&key.to_msblob().expect("writes")).map(|k| k.public_key()),
            Ok(key.public_key())
        );
        assert_eq!(
            PublicKey::from_msblob(&key.public_key().to_msblob().expect("writes")),
            Ok(key.public_key())
        );
        eprintln!("{}: 3 Microsoft forms byte for byte", oracle.version);
    }
}

#[test]
fn ec_parameters_match_byte_for_byte() {
    for oracle in oracles() {
        let dir = scratch(&oracle, "ecparam");
        for (name, curve) in [
            ("P-256", Curve::P256),
            ("P-384", Curve::P384),
            ("P-521", Curve::P521),
        ] {
            let pem = stdout(&oracle, &dir, &["ecparam", "-name", name]);
            let der = stdout(
                &oracle,
                &dir,
                &["ecparam", "-name", name, "-outform", "DER"],
            );
            let params = EcParameters::new(curve);
            assert_eq!(params.to_pem().into_bytes(), pem, "{name}");
            assert_eq!(params.to_der(), der, "{name}");
            assert_eq!(EcParameters::from_pem(&pem), Ok(params));
            assert_eq!(EcParameters::from_der(&der), Ok(params));
        }
        let explicit = stdout(
            &oracle,
            &dir,
            &["ecparam", "-name", "P-256", "-param_enc", "explicit"],
        );
        assert_eq!(
            EcParameters::from_pem(&explicit),
            Err(Error::ExplicitParameters)
        );
        eprintln!("{}: 3 curves byte for byte", oracle.version);
    }
}

/// The `DEK-Info` header as the oracle reads it: spaces and tabs after the
/// cipher name are dropped, but not a space after the comma, and an IV
/// with a digit that is not hex is refused as a bad header, before any
/// decryption (docs/research/key-formats.md).
#[test]
fn dek_info_reads_as_the_oracle_reads_it() {
    let ec = PrivateKey::from(ec::PrivateKey::from_bytes(Curve::P256, &[7; 32]).expect("scalar"));
    let cipher = PemCipher::from_name("aes-128-cbc").expect("known");
    let pem = ec
        .to_encrypted_traditional_pem_with_iv(cipher, b"secret", &[0x10; 16])
        .expect("writes");
    let header = "DEK-Info: AES-128-CBC,10101010101010101010101010101010";
    assert!(pem.contains(header), "{}", pem.as_str());
    let read = |dek: &str| {
        let edited = pem.replace(header, dek);
        PrivateKey::from_encrypted_traditional_pem(edited.as_bytes(), b"secret")
            .map(|key| key.public_key())
    };
    let mut checked = 0;
    for dek in [
        header,
        "DEK-Info: AES-128-CBC ,10101010101010101010101010101010",
        "DEK-Info: AES-128-CBC \t ,10101010101010101010101010101010",
        "DEK-Info:\taes-128-cbc\t,10101010101010101010101010101010",
    ] {
        assert_eq!(read(dek), Ok(ec.public_key()), "{dek}");
        checked += 1;
    }
    for (dek, error) in [
        (
            "DEK-Info: AES-128-CBC, 10101010101010101010101010101010",
            Error::InvalidParameters,
        ),
        (
            "DEK-Info: AES-128-CBC,1010101010101010101010101010101g",
            Error::InvalidParameters,
        ),
        (
            "DEK-Info: AES-128-CBC,x0101010101010101010101010101010",
            Error::InvalidParameters,
        ),
        (
            "DEK-Info: AES-128 CBC,10101010101010101010101010101010",
            Error::UnsupportedEncryption,
        ),
    ] {
        assert_eq!(read(dek).err(), Some(error), "{dek}");
        checked += 1;
    }
    assert_eq!(checked, 8);
}
