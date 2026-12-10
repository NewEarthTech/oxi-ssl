//! `pkeyutl -verifyrecover`'s readers of the block an RSA signature
//! recovers: the PKCS#1 v1.5 payload and the DigestInfo inside it, the
//! ANSI X9.31 digest, and the whole block with no padding.
//!
//! A recovered block is what the public key makes of a signature, so a
//! mutated signature reaches the readers only as noise. The target holds
//! the corpus's RSA key (`rust/app-cases/files/keys/RSA.der`) and makes the
//! signature itself, with the raw private operation on a block built from
//! the input, so the mutations land on the block the readers see.
//!
//! The input is one byte of options, then the block after its first byte,
//! which is zero so the block is below the modulus; a shorter body is
//! padded with zeros at its end and a longer one cut. The options' low
//! two bits pick the padding (PKCS#1 v1.5 twice, none, X9.31), the next
//! four a digest of [`DIGESTS`] or none, bit 6 drops the signature's
//! leading zero bytes, as a signature shorter than the modulus, and bit 7
//! has the body fill the whole block, as an X9.31 block does from its
//! `6b`, refused when that is not below the modulus. The digest is set
//! before the padding, since X9.31 takes only a digest it can name. The
//! seeds are PKCS#1
//! v1.5 blocks of each digest's DigestInfo, one read with no digest and
//! one with no padding, and an X9.31 block.
//!
//! Each recovery is checked against another reader: with no padding the
//! block comes back whole; without a digest, the payload is what a plain
//! reading of `00 01`, at least 8 bytes of `ff`, and `00` leaves; with a
//! digest, the digest comes back exactly when the library's PKCS#1 v1.5
//! verification takes it.

use std::sync::OnceLock;

use oxi_ssl_cli::keys::signature::{SignatureParams, recover};
use oxi_ssl_hash::Algorithm;
use oxi_ssl_pkcs::{DecodeOptions, KeyAlgorithm, PrivateKey, PublicKey};
use oxi_ssl_pkey::rsa::RsaPrivateKey;

use super::Outcome;
use super::keys::FixedRng;
use crate::rng::Rng;

const RSA_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../rust/app-cases/files/keys/RSA.der"
));

/// The digests the options pick from, by the names `-pkeyopt digest:`
/// takes. X9.31 names only SHA-1 and the SHA-2s; the others fail there.
const DIGESTS: [(&str, Algorithm); 9] = [
    ("sha1", Algorithm::Sha1),
    ("sha224", Algorithm::Sha224),
    ("sha256", Algorithm::Sha256),
    ("sha384", Algorithm::Sha384),
    ("sha512", Algorithm::Sha512),
    ("md5", Algorithm::Md5),
    ("sha3-256", Algorithm::Sha3_256),
    ("ripemd160", Algorithm::Ripemd160),
    ("md5-sha1", Algorithm::Md5Sha1),
];

/// The paddings the options pick from, by the names
/// `-pkeyopt rsa_padding_mode:` takes.
const PADDINGS: [&str; 4] = ["pkcs1", "none", "x931", "pkcs1"];

struct Key {
    private: RsaPrivateKey,
    public: PublicKey,
}

fn key() -> Option<&'static Key> {
    static KEY: OnceLock<Option<Key>> = OnceLock::new();
    KEY.get_or_init(|| {
        let key = PrivateKey::from_der_with(
            RSA_DER,
            &DecodeOptions::default(),
            &mut FixedRng(Rng::new(0)),
        )
        .ok()?;
        Some(Key {
            private: key.rsa_decryption_key()?.clone(),
            public: key.public_key(),
        })
    })
    .as_ref()
}

pub(crate) fn run(input: &[u8]) -> Outcome {
    let (Some(key), Some((&options, body))) = (key(), input.split_first()) else {
        return Outcome::Rejected;
    };
    let k = key.private.public_key().size();
    let mut block = vec![0u8; k];
    let skip = usize::from(options & 0x80 == 0);
    for (to, from) in block.iter_mut().skip(skip).zip(body) {
        *to = *from;
    }
    let Ok(mut signature) = key.private.sign_raw(&block, &mut FixedRng(Rng::new(1))) else {
        return Outcome::Rejected;
    };
    if options & 0x40 != 0 {
        let zeros = signature.iter().take_while(|&&byte| byte == 0).count();
        signature.drain(..zeros);
    }
    let padding = PADDINGS[usize::from(options & 3)];
    let digest = DIGESTS.get(usize::from((options >> 2) & 0x0f)).copied();
    let mut params = SignatureParams::for_recovery(&key.public);
    let set = match digest {
        Some((name, _)) => params.set(KeyAlgorithm::Rsa, b"digest", name.as_bytes()),
        None => Some(()),
    }
    .and_then(|()| params.set(KeyAlgorithm::Rsa, b"rsa_padding_mode", padding.as_bytes()));
    if set.is_none() {
        return Outcome::Rejected;
    }
    let recovered = recover(&key.public, &params, &signature);
    let expected = match (padding, digest) {
        ("none", _) => Some(block.clone()),
        ("pkcs1", None) => pkcs1_payload(&block).map(<[u8]>::to_vec),
        ("pkcs1", Some((_, digest))) => pkcs1_payload(&block)
            .and_then(|payload| payload.len().checked_sub(digest.output_len()))
            .and_then(|at| {
                let candidate = pkcs1_payload(&block)?.get(at..)?;
                let rsa = key.private.public_key();
                rsa.verify_pkcs1v15(digest, candidate, &signature)
                    .is_ok()
                    .then(|| candidate.to_vec())
            }),
        (_, Some((_, digest))) => match &recovered {
            Some(value) if value.len() != digest.output_len() => {
                return Outcome::Mismatch(format!(
                    "X9.31 recovered {} bytes of a {}-byte digest",
                    value.len(),
                    digest.output_len()
                ));
            }
            _ => recovered.clone(),
        },
        _ => recovered.clone(),
    };
    if recovered != expected {
        return Outcome::Mismatch(format!(
            "{padding} with {:?} recovered {:?}, expected {:?}",
            digest.map(|(name, _)| name),
            recovered.as_deref().map(<[u8]>::len),
            expected.as_deref().map(<[u8]>::len)
        ));
    }
    match recovered {
        Some(_) => Outcome::Accepted,
        None => Outcome::Rejected,
    }
}

/// The data of a PKCS#1 v1.5 signature block read plainly: `00 01`, at
/// least 8 bytes of `ff`, `00`, then the data.
fn pkcs1_payload(block: &[u8]) -> Option<&[u8]> {
    let rest = block.strip_prefix(&[0x00, 0x01])?;
    let padding = rest.iter().take_while(|&&byte| byte == 0xff).count();
    (padding >= 8)
        .then(|| rest.get(padding..)?.strip_prefix(&[0x00]))
        .flatten()
}

/// PKCS#1 v1.5 blocks of each digest's DigestInfo over a digest of
/// counting bytes, with the options that pick it, each without its
/// leading zero; SHA-256's again read with no digest and with no padding;
/// and a whole X9.31 block of SHA-256's.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let Some(key) = key() else {
        return Vec::new();
    };
    let k = key.private.public_key().size();
    let mut seeds = Vec::new();
    for (index, (_, digest)) in DIGESTS.iter().enumerate() {
        let value: Vec<u8> = (0..digest.output_len()).map(|i| i as u8).collect();
        let Some(prefix) = oxi_ssl_pkey::rsa::digest_info_prefix(*digest) else {
            continue;
        };
        let info = [prefix, &value].concat();
        let mut block = vec![0x01];
        block.resize(k - 2 - info.len(), 0xff);
        block.push(0x00);
        block.extend_from_slice(&info);
        seeds.push([&[(index as u8) << 2][..], &block].concat());
    }
    let sha256 = seeds.iter().find(|seed| seed.first() == Some(&(2 << 2)));
    if let Some(sha256) = sha256.map(|seed| seed[1..].to_vec()) {
        let no_digest = (DIGESTS.len() as u8) << 2;
        seeds.push([&[no_digest][..], &sha256].concat());
        seeds.push([&[no_digest | 1][..], &sha256].concat());
    }
    let digest: Vec<u8> = (0..32).collect();
    let mut x931 = vec![0x6b];
    x931.resize(k - 3 - digest.len(), 0xbb);
    x931.push(0xba);
    x931.extend_from_slice(&digest);
    x931.extend_from_slice(&[0x34, 0xcc]);
    seeds.push([&[0x80 | (2 << 2) | 2][..], &x931].concat());
    seeds
}
