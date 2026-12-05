//! Private and public keys from DER and PEM.

use oxi_ssl_asn1::Reader;
use oxi_ssl_pkcs::{DecodeOptions, PrivateKey, PrivateKeyInfo, PublicKey, SubjectPublicKeyInfo};

use super::{Outcome, combine, round_trip};
use crate::rng::Rng;

/// A generator for the ML-KEM pairwise test that gives the same bytes on
/// every run, so every input replays exactly.
pub(crate) struct FixedRng(pub(crate) Rng);

impl oxi_ssl_rand::Rng for FixedRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
        for byte in dest {
            *byte = self.0.byte();
        }
        Ok(())
    }
}

fn read_private_key(der: &[u8]) -> Result<PrivateKey, oxi_ssl_pkcs::Error> {
    PrivateKey::from_der_with(der, &DecodeOptions::default(), &mut FixedRng(Rng::new(0)))
}

pub(crate) fn private_key(input: &[u8]) -> Outcome {
    let from_pem = match PrivateKey::from_pem_with(
        input,
        &DecodeOptions::default(),
        &mut FixedRng(Rng::new(0)),
    ) {
        Ok(key) => {
            let block = oxi_ssl_pem::decode_all(input)
                .ok()
                .and_then(|blocks| {
                    blocks
                        .into_iter()
                        .find(|block| block.label == "PRIVATE KEY")
                })
                .map(|block| block.contents.clone())
                .unwrap_or_default();
            private_key_written_back(&block, Ok(key))
        }
        Err(_) => Outcome::Rejected,
    };
    combine([
        private_key_info(input),
        private_key_written_back(input, read_private_key(input)),
        from_pem,
    ])
}

/// A PrivateKeyInfo writes back to its input, except that a v2 structure
/// with no public key comes back as v1, as the crate documents.
fn private_key_info(input: &[u8]) -> Outcome {
    let Ok(info) = PrivateKeyInfo::from_der(input) else {
        return Outcome::Rejected;
    };
    let version = Reader::new(input)
        .read_sequence()
        .and_then(|mut fields| fields.read::<u64>());
    if version == Ok(1) && info.public_key.is_none() {
        return Outcome::Accepted;
    }
    round_trip("PrivateKeyInfo", input, &info.to_der())
}

/// A key writes DER that reads back as a key that writes the same DER.
/// When it writes the very DER it was read from, reading that again would
/// repeat the first read, so the check stops there.
fn private_key_written_back(read: &[u8], key: Result<PrivateKey, oxi_ssl_pkcs::Error>) -> Outcome {
    let Ok(key) = key else {
        return Outcome::Rejected;
    };
    let _ = key.public_key().to_der();
    let written = key.to_der();
    if written.as_slice() == read {
        return Outcome::Accepted;
    }
    match read_private_key(&written) {
        Ok(again) => round_trip("PrivateKey", &written, &again.to_der()),
        Err(error) => Outcome::Mismatch(format!("PrivateKey wrote DER it refuses: {error}")),
    }
}

pub(crate) fn public_key(input: &[u8]) -> Outcome {
    let spki = match SubjectPublicKeyInfo::from_der(input) {
        Ok(spki) => round_trip("SubjectPublicKeyInfo", input, &spki.to_der()),
        Err(_) => Outcome::Rejected,
    };
    combine([
        spki,
        public_key_written_back(PublicKey::from_der(input)),
        public_key_written_back(PublicKey::from_pem(input)),
    ])
}

fn public_key_written_back(key: Result<PublicKey, oxi_ssl_pkcs::Error>) -> Outcome {
    let Ok(key) = key else {
        return Outcome::Rejected;
    };
    let written = key.to_der();
    match PublicKey::from_der(&written) {
        Ok(again) if again == key => round_trip("PublicKey", &written, &again.to_der()),
        Ok(_) => Outcome::Mismatch("PublicKey read back as another key".into()),
        Err(error) => Outcome::Mismatch(format!("PublicKey wrote DER it refuses: {error}")),
    }
}
