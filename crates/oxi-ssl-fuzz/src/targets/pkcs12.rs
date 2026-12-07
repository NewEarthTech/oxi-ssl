//! PKCS #12 files: the PFX read, the password resolved through the MAC,
//! every safe and shrouded key decrypted, and the whole written back.
//!
//! A file whose MAC does not verify is read on with the password as given,
//! so that a change anywhere still reaches the safes and bags behind it.
//! Whatever reads in full is written again with its own salts and IVs,
//! every shrouded key re-encrypted, and that file must read back and write
//! the same bytes.

use std::num::NonZeroU32;

use oxi_ssl_asn1::{ObjectIdentifier, OctetString, Writer};
use oxi_ssl_hash::Algorithm;
use oxi_ssl_pkcs::pkcs12::{
    self, Attributes, BagValue, CertBag, EncryptionScheme, KeyBag, Limits, MacAlgorithm,
    MacParameters, OtherBag, Pbmac1Parameters, Pfx, Pkcs12PbeCipher, Pkcs12PbeParameters, SafeBag,
    SafeContents, SecretBag, ShroudedKeyBag,
};
use oxi_ssl_pkcs::{Pbes2Cipher, Pbes2Parameters, Pbkdf2Prf, PrivateKey};
use oxi_ssl_pkey::{ed25519, ml_kem};

use super::{Outcome, round_trip};

/// The password of the seeds and of the fixtures.
const PASSWORD: &[u8] = b"oxi-ssl fixture passphrase";

/// The most iterations one derivation may run: the seeds run one, and a
/// fixture's 2,048 are refused before anything is derived, which is the
/// path a low limit exists for.
const MAX_ITERATIONS: u32 = 64;

fn limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_iterations = MAX_ITERATIONS;
    limits.max_total_iterations = 64 * u64::from(MAX_ITERATIONS);
    limits.max_size = 1 << 17;
    limits
}

pub(crate) fn run(input: &[u8]) -> Outcome {
    let Ok(pfx) = Pfx::from_der(input, &limits()) else {
        return Outcome::Rejected;
    };
    let password = match pfx.resolve_password(PASSWORD) {
        Ok(resolved) => resolved.password().map(<[u8]>::to_vec),
        Err(_) => Some(PASSWORD.to_vec()),
    };
    let _ = pfx.mac_data().map(|mac| mac.parameters.mac_len());
    let Some(written) = rewrite(&pfx, password.as_deref()) else {
        return Outcome::Rejected;
    };
    let Ok(again) = Pfx::from_der(&written, &limits()) else {
        return Outcome::Mismatch("PKCS #12 wrote a file it refuses".into());
    };
    match rewrite(&again, password.as_deref()) {
        Some(twice) => round_trip("PKCS #12", &written, &twice),
        None => Outcome::Mismatch("PKCS #12 wrote a file it cannot decrypt".into()),
    }
}

/// The file written again from what it holds, or `None` when some part of
/// it does not read.
fn rewrite(pfx: &Pfx, password: Option<&[u8]>) -> Option<Vec<u8>> {
    let mut safes = Vec::new();
    for safe in pfx.safes().ok()? {
        let _ = safe.encryption();
        let mut contents = safe.contents(password).ok()?;
        contents.bags = reshroud(pfx, contents.bags, password)?;
        safes.push(contents);
    }
    for bag in safes.iter().flat_map(|safe| &safe.bags) {
        let _ = bag.attributes.friendly_name();
        let _ = bag.attributes.local_key_id();
        for attribute in bag.attributes.iter() {
            let _ = attribute.values().count();
        }
        if let BagValue::Cert(cert) | BagValue::Crl(cert) = &bag.value {
            let _ = cert.x509_der();
        }
    }
    // The writer runs whatever iteration count it is given; a MAC the reader
    // would refuse to derive is left out rather than computed.
    let mac = pfx
        .mac_data()
        .map(|mac| &mac.parameters)
        .filter(|mac| mac.work().get() <= MAX_ITERATIONS);
    pkcs12::write(&safes, mac, password).ok()
}

/// Every shrouded key decrypted and encrypted again with its own scheme,
/// nested bags included.
fn reshroud(pfx: &Pfx, bags: Vec<SafeBag>, password: Option<&[u8]>) -> Option<Vec<SafeBag>> {
    bags.into_iter()
        .map(|bag| {
            let value = match bag.value {
                BagValue::ShroudedKey(key) => {
                    let plain = pfx.decrypt_key(&key, password).ok()?;
                    let _ = plain.info();
                    let scheme = key.scheme().ok()?;
                    BagValue::ShroudedKey(ShroudedKeyBag::encrypt(&plain, password, &scheme).ok()?)
                }
                BagValue::SafeContents(nested) => {
                    BagValue::SafeContents(reshroud(pfx, nested, password)?)
                }
                value => value,
            };
            Some(SafeBag {
                value,
                attributes: bag.attributes,
            })
        })
        .collect()
}

fn one() -> NonZeroU32 {
    NonZeroU32::MIN
}

fn pbes2(cipher: Pbes2Cipher, prf: Pbkdf2Prf) -> EncryptionScheme {
    EncryptionScheme::Pbes2(Pbes2Parameters {
        salt: vec![0x5a; 16],
        iterations: one(),
        prf,
        cipher,
        iv: vec![0xa5; 16],
    })
}

fn pbe(cipher: Pkcs12PbeCipher) -> EncryptionScheme {
    EncryptionScheme::Pkcs12Pbe(Pkcs12PbeParameters {
        cipher,
        salt: vec![0x3c; 8],
        iterations: one(),
    })
}

/// Files the writer makes with one iteration per derivation: every bag
/// type, every scheme, both MACs, and none.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let ed25519 = KeyBag::from_key(&PrivateKey::from(ed25519::SigningKey::from_seed(&[7; 32])));
    let ml_kem = KeyBag::from_key(&PrivateKey::from(ml_kem::DecapsulationKey::from_seed(
        ml_kem::ParameterSet::MlKem512,
        &[9; 64],
    )));
    let mut named = Attributes::default();
    let _ = named.push_friendly_name("seed key");
    named.push_local_key_id(&[1, 2, 3, 4]);
    named.push_csp_name(b"CSP");
    named.push_local_machine_keyset();
    named.push_trusted_key_usage(&[ObjectIdentifier::from_dotted("2.5.29.37.0")]);
    let certificate = CertBag::x509_certificate(&[0x30, 0x03, 0x02, 0x01, 0x00]);
    let mut secret = Writer::new();
    secret.write(&OctetString::new(b"secret"));
    let bags = vec![
        SafeBag {
            value: BagValue::Key(ed25519.clone()),
            attributes: named.clone(),
        },
        SafeBag {
            value: BagValue::Cert(certificate.clone()),
            attributes: named.clone(),
        },
        SafeBag::new(BagValue::Crl(CertBag::x509_crl(&[0x30, 0x00]))),
        SafeBag::new(BagValue::Secret(SecretBag {
            secret_type: ObjectIdentifier::from_dotted("1.2.3.4"),
            value: secret.into_vec().into(),
        })),
        SafeBag::new(BagValue::SafeContents(vec![SafeBag::new(BagValue::Cert(
            certificate,
        ))])),
        SafeBag::new(BagValue::Other(OtherBag {
            bag_id: ObjectIdentifier::from_dotted("1.2.840.113549.1.12.10.1.99"),
            value: vec![0x05, 0x00],
        })),
    ];
    let hmac = |digest| MacParameters {
        algorithm: MacAlgorithm::Hmac(digest),
        salt: vec![0x11; 8],
        iterations: one(),
    };
    let pbmac1 = MacParameters {
        algorithm: MacAlgorithm::Pbmac1(Pbmac1Parameters {
            salt: vec![0x22; 16],
            iterations: one(),
            key_len: 32,
            prf: Pbkdf2Prf::HMAC_SHA256,
            hmac: Pbkdf2Prf::HMAC_SHA256,
        }),
        salt: vec![0x22; 16],
        iterations: one(),
    };
    let schemes = [
        pbes2(Pbes2Cipher::Aes256Cbc, Pbkdf2Prf::HMAC_SHA256),
        pbes2(Pbes2Cipher::Aes128Cbc, Pbkdf2Prf::HMAC_SHA1),
        pbe(Pkcs12PbeCipher::DesEde3Cbc),
        pbe(Pkcs12PbeCipher::DesEdeCbc),
    ];
    let macs = [
        Some(hmac(Algorithm::Sha256)),
        Some(hmac(Algorithm::Sha1)),
        Some(hmac(Algorithm::Sha3_256)),
        Some(pbmac1),
        None,
    ];
    let mut out = Vec::new();
    for (index, scheme) in schemes.iter().enumerate() {
        let key = if index % 2 == 0 { &ed25519 } else { &ml_kem };
        let Ok(shrouded) = ShroudedKeyBag::encrypt(key, Some(PASSWORD), scheme) else {
            continue;
        };
        let safes = [
            SafeContents {
                encryption: Some(scheme.clone()),
                bags: bags.clone(),
            },
            SafeContents {
                encryption: None,
                bags: vec![SafeBag {
                    value: BagValue::ShroudedKey(shrouded),
                    attributes: named.clone(),
                }],
            },
        ];
        if let Ok(der) = pkcs12::write(&safes, macs[index].as_ref(), Some(PASSWORD)) {
            out.push(der);
        }
    }
    let clear = [SafeContents {
        encryption: None,
        bags,
    }];
    if let Ok(der) = pkcs12::write(&clear, macs[4].as_ref(), Some(PASSWORD)) {
        out.push(der);
    }
    out
}
