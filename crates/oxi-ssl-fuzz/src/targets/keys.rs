//! Private and public keys from DER and PEM, and encrypted private keys.

use oxi_ssl_asn1::{Reader, Writer};
use oxi_ssl_pkcs::{
    AlgorithmIdentifier, DecodeOptions, EncryptedPrivateKeyInfo, Pbes2Parameters, PrivateKey,
    PrivateKeyInfo, PublicKey, SubjectPublicKeyInfo,
};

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
            let block = oxi_ssl_pem::decode_labeled(input, "PRIVATE KEY")
                .map(|block| block.contents().to_vec())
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

/// The passphrase of the encrypted key fixtures.
const PASSPHRASE: &[u8] = b"oxi-ssl fixture passphrase";

/// The most PBKDF2 iterations the encrypted-key target derives: the
/// fixtures' 2,048, while a key asking for more is refused before any
/// derivation, which is the path a low `max_iterations` exists for.
const MAX_ITERATIONS: u32 = 2_048;

/// An EncryptedPrivateKeyInfo from DER and PEM: its PBES2 parameters
/// written back, and the key inside decrypted under a low iteration cap and
/// written back.
pub(crate) fn encrypted_private_key(input: &[u8]) -> Outcome {
    let mut options = DecodeOptions::default();
    options.max_iterations = MAX_ITERATIONS;
    let parameters = match EncryptedPrivateKeyInfo::from_der(input) {
        Ok(info) => pbes2_written_back(&info),
        Err(_) => Outcome::Rejected,
    };
    let from_der = PrivateKey::from_encrypted_der_with(
        input,
        PASSPHRASE,
        &options,
        &mut FixedRng(Rng::new(0)),
    );
    let from_pem = PrivateKey::from_encrypted_pem_with(
        input,
        PASSPHRASE,
        &options,
        &mut FixedRng(Rng::new(0)),
    );
    combine([
        parameters,
        private_key_written_back(&[], from_der),
        private_key_written_back(&[], from_pem),
    ])
}

/// PBES2 parameters write DER that parses back to the same parameters.
fn pbes2_written_back(info: &EncryptedPrivateKeyInfo<'_>) -> Outcome {
    let Ok(parameters) = info.parameters() else {
        return Outcome::Rejected;
    };
    let mut writer = Writer::new();
    parameters.encode(&mut writer);
    let written = writer.into_vec();
    let again = Reader::new(&written)
        .read_element()
        .ok()
        .and_then(|_| AlgorithmIdentifier::decode(&mut Reader::new(&written)).ok())
        .map(|algorithm| Pbes2Parameters::from_algorithm(&algorithm));
    match again {
        Some(Ok(again)) if again == parameters => Outcome::Accepted,
        Some(Ok(_)) => Outcome::Mismatch("Pbes2Parameters read back different".into()),
        _ => Outcome::Mismatch("Pbes2Parameters wrote DER it refuses".into()),
    }
}
