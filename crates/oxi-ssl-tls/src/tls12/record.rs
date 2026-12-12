//! TLS 1.2 record protection (RFC 5246 §6.2.3): AES-GCM with an explicit
//! nonce (RFC 5288 §3), ChaCha20-Poly1305 (RFC 7905 §2), and AES-CBC with
//! HMAC, MAC then encrypt or encrypt then MAC (RFC 7366).
//!
//! Every record's additional data or MAC covers the sequence number and
//! the header: type, version, and length (RFC 5246 §6.2.3.1, §6.2.3.3).
//! The record's type is the real one, and the plaintext is at most 2^14
//! bytes.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

use oxi_ssl_symm::{
    Aead, Aes, Aes128, Aes128Ccm, Aes128Gcm, Aes256Ccm, Aes256Gcm, BLOCK_SIZE, ChaCha20Poly1305,
    Tag,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

use crate::record::{HEADER_LEN, LEGACY_VERSION, MAX_PLAINTEXT_LEN};
use crate::suite::TAG_LEN;
use crate::tls12::cbc::{self, MAX_MAC_LEN, MacKey};
use crate::tls12::prf::DirectionKeys;
use crate::tls12::suite::{RecordCipher, Tls12CipherSuite};
use crate::{ContentType, Error};

/// The longest `TLSCiphertext.fragment` (RFC 5246 §6.2.3): 2^14 + 2048.
pub(crate) const MAX_CIPHERTEXT_LEN: usize = MAX_PLAINTEXT_LEN + 2048;

/// The length of an AES-GCM record's explicit nonce.
const EXPLICIT_NONCE_LEN: usize = 8;

/// The records AES-GCM may protect under one key: 2^24.5, as RFC 9846 §5.5
/// bounds the same AEAD in TLS 1.3. TLS 1.2 has no key update, so past it
/// a sender has to close the connection.
const AES_GCM_RECORD_LIMIT: u64 = 23_726_566;

/// The records AES-CCM may protect under one key: 2^23, the
/// confidentiality limit RFC 9147 §4.5.3 sets for AEAD_AES_128_CCM, which
/// bounds the 8-byte-tag form's encryption too.
const AES_CCM_RECORD_LIMIT: u64 = 1 << 23;

/// One direction's cipher and keys: each variant one box of its own state,
/// behind a tag as wide as the pointer. Every variant is then the same two
/// words, and its constructor writes both, so the value has no byte left
/// unwritten for the compiler to fill from a register that last held a
/// salt or an IV: when the AEAD variants were shorter than `Cbc`, the
/// constructor's shared exit stored such a register into their unused last
/// word, and the salt went with the value wherever it was moved.
#[repr(usize)]
enum Protection {
    Aes128Gcm(Box<Keyed<Aes128Gcm, 4>>),
    Aes256Gcm(Box<Keyed<Aes256Gcm, 4>>),
    Aes128Ccm(Box<Keyed<Aes128Ccm, 4>>),
    Aes256Ccm(Box<Keyed<Aes256Ccm, 4>>),
    ChaCha20Poly1305(Box<Keyed<ChaCha20Poly1305, 12>>),
    Cbc(Box<Cbc>),
}

// Two words, each written by every constructor.
const _: () = assert!(size_of::<Protection>() == 2 * size_of::<usize>());

/// An AEAD, the salt (AES-GCM and AES-CCM) or IV (ChaCha20-Poly1305) its
/// nonces start from, in a box of its own that is wiped on drop, and the
/// length of its tags. Every field is a word, so there is no padding.
struct Keyed<A, const N: usize> {
    aead: A,
    salt: Box<[u8; N]>,
    tag_len: usize,
}

impl<A, const N: usize> Keyed<A, N> {
    /// `aead` with the salt or IV `bytes` and tags of `tag_len` bytes.
    ///
    /// # Errors
    ///
    /// [`Error::WrongSecretLength`] for `bytes` of another length.
    fn new(aead: A, bytes: &[u8], tag_len: usize) -> Result<Box<Self>, Error> {
        let mut salt = Box::new([0u8; N]);
        salt.copy_from_slice(sized::<N>(bytes)?);
        Ok(Box::new(Self {
            aead,
            salt,
            tag_len,
        }))
    }
}

impl<A, const N: usize> Drop for Keyed<A, N> {
    fn drop(&mut self) {
        self.salt.zeroize();
    }
}

/// AES-CBC with HMAC.
struct Cbc {
    cipher: Aes,
    mac: MacKey,
    encrypt_then_mac: bool,
}

impl Protection {
    /// The protection of `suite` under `keys`, which the key block cut to
    /// the suite's lengths. The keys are read where they lie, so no copy
    /// of them is left behind.
    ///
    /// # Errors
    ///
    /// [`Error::WrongSecretLength`] for a key or IV of another length.
    fn new(
        suite: Tls12CipherSuite,
        keys: DirectionKeys<'_>,
        encrypt_then_mac: bool,
    ) -> Result<Self, Error> {
        Ok(match suite.record_cipher() {
            RecordCipher::AesGcm { key_len: 16 } => Self::Aes128Gcm(Keyed::new(
                Aes128Gcm::new(sized(keys.key)?),
                keys.iv,
                TAG_LEN,
            )?),
            RecordCipher::AesGcm { .. } => Self::Aes256Gcm(Keyed::new(
                Aes256Gcm::new(sized(keys.key)?),
                keys.iv,
                TAG_LEN,
            )?),
            RecordCipher::AesCcm {
                key_len: 16,
                tag_len,
            } => Self::Aes128Ccm(Keyed::new(
                Aes128Ccm::new(sized(keys.key)?),
                keys.iv,
                tag_len,
            )?),
            RecordCipher::AesCcm { tag_len, .. } => Self::Aes256Ccm(Keyed::new(
                Aes256Ccm::new(sized(keys.key)?),
                keys.iv,
                tag_len,
            )?),
            RecordCipher::ChaCha20Poly1305 => Self::ChaCha20Poly1305(Keyed::new(
                ChaCha20Poly1305::new(sized(keys.key)?),
                keys.iv,
                TAG_LEN,
            )?),
            RecordCipher::AesCbc { mac, .. } => Self::Cbc(Box::new(Cbc {
                cipher: Aes::new(keys.key).map_err(|_| Error::WrongSecretLength)?,
                mac: MacKey::new(mac, keys.mac_key),
                encrypt_then_mac,
            })),
        })
    }

    /// The length of an AEAD record's tag: 16 bytes, or 8 for the `_8`
    /// AES-CCM suites (RFC 6655 §4).
    fn tag_len(&self) -> usize {
        match self {
            Self::Aes128Gcm(keyed) => keyed.tag_len,
            Self::Aes256Gcm(keyed) => keyed.tag_len,
            Self::Aes128Ccm(keyed) => keyed.tag_len,
            Self::Aes256Ccm(keyed) => keyed.tag_len,
            Self::ChaCha20Poly1305(keyed) => keyed.tag_len,
            Self::Cbc(_) => TAG_LEN,
        }
    }

    /// The nonce of an AEAD record: the salt and the explicit nonce for
    /// AES-GCM and AES-CCM (RFC 5288 §3, RFC 6655 §3), the IV XORed with
    /// the sequence number for ChaCha20-Poly1305 (RFC 7905 §2).
    fn nonce(&self, sequence: u64, explicit: &[u8; EXPLICIT_NONCE_LEN], nonce: &mut [u8; 12]) {
        let salt: &[u8; 4] = match self {
            Self::Aes128Gcm(keyed) => &keyed.salt,
            Self::Aes256Gcm(keyed) => &keyed.salt,
            Self::Aes128Ccm(keyed) => &keyed.salt,
            Self::Aes256Ccm(keyed) => &keyed.salt,
            Self::ChaCha20Poly1305(keyed) => {
                nonce.copy_from_slice(&keyed.salt[..]);
                for (byte, s) in nonce[4..].iter_mut().zip(sequence.to_be_bytes()) {
                    *byte ^= s;
                }
                return;
            }
            Self::Cbc(_) => return,
        };
        nonce[..4].copy_from_slice(salt);
        nonce[4..].copy_from_slice(explicit);
    }

    /// Seals `buffer` in place and writes its tag, [`Protection::tag_len`]
    /// bytes, into `tag`; false for CBC, which is not an AEAD.
    fn seal_aead(&self, nonce: &[u8], aad: &[u8], buffer: &mut [u8], tag: &mut [u8]) -> bool {
        let full = match self {
            Self::Aes128Gcm(keyed) => keyed.aead.seal_in_place_detached(nonce, aad, buffer),
            Self::Aes256Gcm(keyed) => keyed.aead.seal_in_place_detached(nonce, aad, buffer),
            Self::ChaCha20Poly1305(keyed) => keyed.aead.seal_in_place_detached(nonce, aad, buffer),
            Self::Aes128Ccm(keyed) => {
                return keyed
                    .aead
                    .encrypt_in_place_detached(nonce, aad, buffer, tag)
                    .is_ok();
            }
            Self::Aes256Ccm(keyed) => {
                return keyed
                    .aead
                    .encrypt_in_place_detached(nonce, aad, buffer, tag)
                    .is_ok();
            }
            Self::Cbc(_) => return false,
        };
        let Ok(full) = full else {
            return false;
        };
        tag.copy_from_slice(full.as_bytes());
        true
    }

    /// Opens `buffer` in place against `tag`, [`Protection::tag_len`]
    /// bytes; false when it does not open, and for CBC.
    fn open_aead(&self, nonce: &[u8], aad: &[u8], buffer: &mut [u8], tag: &[u8]) -> bool {
        match self {
            Self::Aes128Gcm(keyed) => full_tag(tag).is_some_and(|tag| {
                keyed
                    .aead
                    .open_in_place_detached(nonce, aad, buffer, &tag)
                    .is_ok()
            }),
            Self::Aes256Gcm(keyed) => full_tag(tag).is_some_and(|tag| {
                keyed
                    .aead
                    .open_in_place_detached(nonce, aad, buffer, &tag)
                    .is_ok()
            }),
            Self::ChaCha20Poly1305(keyed) => full_tag(tag).is_some_and(|tag| {
                keyed
                    .aead
                    .open_in_place_detached(nonce, aad, buffer, &tag)
                    .is_ok()
            }),
            Self::Aes128Ccm(keyed) => keyed
                .aead
                .decrypt_in_place_detached(nonce, aad, buffer, tag)
                .is_ok(),
            Self::Aes256Ccm(keyed) => keyed
                .aead
                .decrypt_in_place_detached(nonce, aad, buffer, tag)
                .is_ok(),
            Self::Cbc(_) => false,
        }
    }
}

/// A 16-byte tag from the wire.
fn full_tag(tag: &[u8]) -> Option<Tag> {
    <[u8; TAG_LEN]>::try_from(tag).ok().map(Tag::from)
}

/// A key of `N` bytes, borrowed where it lies.
fn sized<const N: usize>(bytes: &[u8]) -> Result<&[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::WrongSecretLength)
}

/// Whether `computed`, the MAC of an encrypt-then-MAC record under the
/// peer's key, is `received`, compared in constant time (RFC 7366 §3): a
/// difference that showed where it lay would help forge a MAC byte by
/// byte. It is not inlined, so `scripts/ct-check.sh` scans it with
/// `computed` secret (`scripts/ct-scans/tls-cbc.scan`).
#[inline(never)]
fn macs_match(computed: &[u8], received: &[u8]) -> Choice {
    computed.ct_eq(received)
}

/// A public block of `N` bytes, such as an IV or a tag on the wire.
fn public<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::BadRecordMac)
}

/// The sequence number, type, version, and length the record's additional
/// data or MAC starts with (RFC 5246 §6.2.3.1).
fn mac_header(sequence: u64, content_type: u8, length: usize) -> [u8; 13] {
    let mut header = [0u8; 13];
    header[..8].copy_from_slice(&sequence.to_be_bytes());
    header[8] = content_type;
    header[9..11].copy_from_slice(&LEGACY_VERSION.to_be_bytes());
    header[11..].copy_from_slice(&(length as u16).to_be_bytes());
    header
}

impl Cbc {
    /// Appends a record's fragment, its IV first, after its header in
    /// `out`.
    fn seal(
        &mut self,
        sequence: u64,
        content_type: ContentType,
        content: &[u8],
        iv: &[u8; BLOCK_SIZE],
        out: &mut Vec<u8>,
    ) {
        let mac_len = self.mac.len();
        let mut tag = [0u8; MAX_MAC_LEN];
        // Room for the IV, the content, the MAC, and the padding first, so
        // that no growth of `out` copies the plaintext and frees it unwiped.
        out.reserve(2 * BLOCK_SIZE + content.len() + mac_len);
        out.extend_from_slice(iv);
        let at = out.len();
        out.extend_from_slice(content);
        let mac_in_plaintext = if self.encrypt_then_mac { 0 } else { mac_len };
        if !self.encrypt_then_mac {
            let header = mac_header(sequence, content_type.code(), content.len());
            self.mac.mac(&[&header, content], &mut tag[..mac_len]);
            out.extend_from_slice(&tag[..mac_len]);
        }
        let padding = BLOCK_SIZE - 1 - (content.len() + mac_in_plaintext) % BLOCK_SIZE;
        out.extend(core::iter::repeat_n(padding as u8, padding + 1));
        cbc::encrypt(&self.cipher, iv, &mut out[at..]);
        if self.encrypt_then_mac {
            let fragment_len = out.len() - at + BLOCK_SIZE;
            let header = mac_header(sequence, content_type.code(), fragment_len);
            self.mac
                .mac(&[&header, &out[at - BLOCK_SIZE..]], &mut tag[..mac_len]);
            out.extend_from_slice(&tag[..mac_len]);
        }
        tag.zeroize();
    }

    /// Opens a record's fragment in place and returns where its content
    /// sits: with encrypt-then-MAC the MAC is checked before decrypting
    /// (RFC 7366 §3); otherwise the record is decrypted and its padding and
    /// MAC checked in constant time ([`cbc::check_mac_then_encrypt`]).
    fn open(
        &mut self,
        sequence: u64,
        type_code: u8,
        fragment: &mut [u8],
    ) -> Result<Range<usize>, Error> {
        let mac_len = self.mac.len();
        if self.encrypt_then_mac {
            let encrypted_len = fragment
                .len()
                .checked_sub(mac_len)
                .filter(|&len| len >= 2 * BLOCK_SIZE && len.is_multiple_of(BLOCK_SIZE))
                .ok_or(Error::BadRecordMac)?;
            let (encrypted, received) = fragment.split_at_mut(encrypted_len);
            let mut computed = [0u8; MAX_MAC_LEN];
            let header = mac_header(sequence, type_code, encrypted_len);
            self.mac
                .mac(&[&header, encrypted], &mut computed[..mac_len]);
            let matched = macs_match(&computed[..mac_len], received);
            computed.zeroize();
            if !bool::from(matched) {
                return Err(Error::BadRecordMac);
            }
            let (iv, body) = encrypted.split_at_mut(BLOCK_SIZE);
            cbc::decrypt(&self.cipher, &public(iv)?, body);
            let (good, len) = cbc::check_padding(body);
            if !bool::from(good) {
                return Err(Error::BadRecordMac);
            }
            return Ok(BLOCK_SIZE..BLOCK_SIZE + len);
        }
        // After the IV: the MAC and at least one byte of padding, in whole
        // blocks.
        let plain_len = fragment.len().saturating_sub(BLOCK_SIZE);
        if plain_len <= mac_len || !plain_len.is_multiple_of(BLOCK_SIZE) {
            return Err(Error::BadRecordMac);
        }
        let (iv, body) = fragment.split_at_mut(BLOCK_SIZE);
        cbc::decrypt(&self.cipher, &public(iv)?, body);
        let mut header = mac_header(sequence, type_code, 0);
        let (good, len) = self.mac.check_mac_then_encrypt(&mut header, body);
        if !bool::from(good) {
            return Err(Error::BadRecordMac);
        }
        Ok(BLOCK_SIZE..BLOCK_SIZE + len)
    }
}

/// Protects the records one side sends after its `change_cipher_spec`.
pub(crate) struct Sealer12 {
    protection: Protection,
    next: Option<u64>,
    /// The record limit of AES-GCM or AES-CCM, or `None`.
    limit: Option<u64>,
    /// For CBC: the key that makes each record's IV, an AES-128 key drawn
    /// at random, which encrypts the sequence number. The IVs are distinct
    /// and unpredictable to anyone without the key (RFC 5246 §6.2.3.2).
    iv_key: Option<Aes128>,
}

impl Sealer12 {
    /// A sealer under `keys`, with `iv_seed` as a CBC suite's IV key.
    pub(crate) fn new(
        suite: Tls12CipherSuite,
        keys: DirectionKeys<'_>,
        encrypt_then_mac: bool,
        iv_seed: &[u8; 16],
    ) -> Result<Self, Error> {
        let protection = Protection::new(suite, keys, encrypt_then_mac)?;
        let limit = match suite.record_cipher() {
            RecordCipher::AesGcm { .. } => Some(AES_GCM_RECORD_LIMIT),
            RecordCipher::AesCcm { .. } => Some(AES_CCM_RECORD_LIMIT),
            _ => None,
        };
        let iv_key = suite.is_cbc().then(|| Aes128::new(iv_seed));
        Ok(Self {
            protection,
            next: Some(0),
            limit,
            iv_key,
        })
    }

    /// Seals one record of at most 2^14 bytes of `content` and appends it,
    /// header included, to `out`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRecord`] for content over 2^14 bytes, an empty
    /// handshake or alert record, or `change_cipher_spec`, which is never
    /// protected here; [`Error::KeyExhausted`] past the key's limit. `out`
    /// is then unchanged.
    pub(crate) fn seal(
        &mut self,
        content_type: ContentType,
        content: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let allowed = match content_type {
            ContentType::Handshake | ContentType::Alert => !content.is_empty(),
            ContentType::ApplicationData => true,
            ContentType::ChangeCipherSpec => false,
        };
        if !allowed || content.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::InvalidRecord);
        }
        let sequence = self.next.ok_or(Error::KeyExhausted)?;
        if self.limit.is_some_and(|limit| sequence >= limit) {
            return Err(Error::KeyExhausted);
        }
        let start = out.len();
        out.extend_from_slice(&[content_type.code(), 3, 3, 0, 0]);
        let sealed = match &mut self.protection {
            Protection::Cbc(cbc) => {
                let mut iv = [0u8; BLOCK_SIZE];
                iv[8..].copy_from_slice(&sequence.to_be_bytes());
                if let Some(key) = &self.iv_key {
                    key.encrypt_block(&mut iv);
                }
                cbc.seal(sequence, content_type, content, &iv, out);
                true
            }
            protection => {
                let explicit = sequence.to_be_bytes();
                if !matches!(protection, Protection::ChaCha20Poly1305(_)) {
                    out.extend_from_slice(&explicit);
                }
                let at = out.len();
                out.extend_from_slice(content);
                let mut nonce = [0u8; 12];
                protection.nonce(sequence, &explicit, &mut nonce);
                let aad = mac_header(sequence, content_type.code(), content.len());
                let mut tag = [0u8; TAG_LEN];
                let tag = &mut tag[..protection.tag_len()];
                let sealed = protection.seal_aead(&nonce, &aad, &mut out[at..], tag);
                nonce.zeroize();
                out.extend_from_slice(tag);
                sealed
            }
        };
        if !sealed {
            out[start..].zeroize();
            out.truncate(start);
            return Err(Error::InvalidRecord);
        }
        let length = (out.len() - start - HEADER_LEN) as u16;
        out[start + 3..start + 5].copy_from_slice(&length.to_be_bytes());
        self.next = sequence.checked_add(1);
        Ok(())
    }
}

impl fmt::Debug for Sealer12 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealer12")
            .field("next_sequence", &self.next)
            .finish_non_exhaustive()
    }
}

/// Opens the records the peer sends after its `change_cipher_spec`.
pub(crate) struct Opener12 {
    protection: Protection,
    next: Option<u64>,
}

impl Opener12 {
    pub(crate) fn new(
        suite: Tls12CipherSuite,
        keys: DirectionKeys<'_>,
        encrypt_then_mac: bool,
    ) -> Result<Self, Error> {
        Ok(Self {
            protection: Protection::new(suite, keys, encrypt_then_mac)?,
            next: Some(0),
        })
    }

    /// Opens a record whose header names the type `type_code`, whatever it
    /// is, `change_cipher_spec` and types TLS 1.2 does not define included,
    /// as a TLS 1.2 reader opens every record once the peer's records are
    /// protected and looks at its type after, as both oracles do. Its
    /// `fragment` follows the header; it is opened in place, and the
    /// content's place in `fragment` is returned.
    ///
    /// # Errors
    ///
    /// - [`Error::BadRecordMac`] when the record does not decrypt, its MAC
    ///   or its padding is wrong, or it is too short for its cipher: one
    ///   alert for all of these (RFC 5246 §7.2.2);
    /// - [`Error::RecordOverflow`] for content over 2^14 bytes;
    /// - [`Error::EmptyRecord`] for an empty record of a type other than
    ///   application data;
    /// - [`Error::SequenceExhausted`] after 2^64 records.
    pub(crate) fn open(
        &mut self,
        type_code: u8,
        fragment: &mut [u8],
    ) -> Result<Range<usize>, Error> {
        let sequence = self.next.ok_or(Error::SequenceExhausted)?;
        let content = match &mut self.protection {
            Protection::Cbc(cbc) => cbc.open(sequence, type_code, fragment)?,
            protection => {
                let explicit_len = match protection {
                    Protection::ChaCha20Poly1305(_) => 0,
                    _ => EXPLICIT_NONCE_LEN,
                };
                let len = fragment
                    .len()
                    .checked_sub(explicit_len + protection.tag_len())
                    .ok_or(Error::BadRecordMac)?;
                let mut explicit = [0u8; EXPLICIT_NONCE_LEN];
                explicit[..explicit_len].copy_from_slice(&fragment[..explicit_len]);
                let mut nonce = [0u8; 12];
                protection.nonce(sequence, &explicit, &mut nonce);
                let aad = mac_header(sequence, type_code, len);
                let (body, tag) = fragment[explicit_len..].split_at_mut(len);
                let opened = protection.open_aead(&nonce, &aad, body, tag);
                nonce.zeroize();
                if !opened {
                    return Err(Error::BadRecordMac);
                }
                explicit_len..explicit_len + len
            }
        };
        self.next = sequence.checked_add(1);
        if content.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::RecordOverflow);
        }
        if content.is_empty() && type_code != ContentType::ApplicationData.code() {
            return Err(Error::EmptyRecord);
        }
        Ok(content)
    }
}

impl fmt::Debug for Opener12 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opener12")
            .field("next_sequence", &self.next)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{AES_CCM_RECORD_LIMIT, AES_GCM_RECORD_LIMIT, Opener12, Sealer12};
    use crate::tls12::prf::MasterSecret;
    use crate::tls12::suite::RecordCipher;
    use crate::{ContentType, Error, Tls12CipherSuite};

    fn sealer_and_opener(suite: Tls12CipherSuite, etm: bool) -> (Sealer12, Opener12) {
        let master = MasterSecret::from_bytes(suite, &[0x21; 48]);
        let block = master
            .key_block(suite, &[1; 32], &[2; 32])
            .expect("key block");
        (
            Sealer12::new(suite, block.direction(true), etm, &[3; 16]).expect("sealer"),
            Opener12::new(suite, block.direction(true), etm).expect("opener"),
        )
    }

    #[test]
    fn every_suite_opens_what_it_seals_and_the_header_is_authenticated() {
        for &suite in Tls12CipherSuite::ALL {
            for etm in [false, true] {
                let (mut sealer, mut opener) = sealer_and_opener(suite, etm);
                for (content_type, content) in [
                    (ContentType::Handshake, &b"\x14\x00\x00\x0c012345678901"[..]),
                    (ContentType::ApplicationData, &[][..]),
                    (ContentType::Alert, &[1, 0][..]),
                    (ContentType::ApplicationData, &[0x61; 1 << 14][..]),
                ] {
                    let mut wire = Vec::new();
                    sealer
                        .seal(content_type, content, &mut wire)
                        .expect("seals");
                    assert_eq!(wire[..3], [content_type.code(), 3, 3]);
                    // An AEAD record is the explicit nonce, the content,
                    // and the tag: 8 bytes for the CCM_8 suites (RFC 6655
                    // §4), as their names say, 16 for the rest;
                    // ChaCha20-Poly1305 has no explicit nonce (RFC 7905 §2).
                    let ccm_tag = if suite.name().ends_with("_8") { 8 } else { 16 };
                    let overhead = match suite.record_cipher() {
                        RecordCipher::AesCcm { .. } => Some(8 + ccm_tag),
                        RecordCipher::AesGcm { .. } => Some(8 + 16),
                        RecordCipher::ChaCha20Poly1305 => Some(16),
                        RecordCipher::AesCbc { .. } => None,
                    };
                    if let Some(overhead) = overhead {
                        assert_eq!(
                            wire.len(),
                            5 + content.len() + overhead,
                            "{suite:?} {content_type:?}"
                        );
                    }
                    // The type is in the additional data or the MAC: the
                    // same record read as another type does not open.
                    let mut retyped = wire.clone();
                    let other = if content_type == ContentType::Alert {
                        ContentType::Handshake
                    } else {
                        ContentType::Alert
                    };
                    assert!(
                        opener_at(suite, etm, &opener)
                            .open(other.code(), &mut retyped[5..])
                            .is_err(),
                        "{suite:?} {etm} {content_type:?}"
                    );
                    let range = opener
                        .open(content_type.code(), &mut wire[5..])
                        .expect("opens");
                    assert_eq!(&wire[5..][range], content, "{suite:?} {etm}");
                }
            }
        }
    }

    /// A fresh opener of the same keys at `opener`'s sequence number.
    fn opener_at(suite: Tls12CipherSuite, etm: bool, opener: &Opener12) -> Opener12 {
        let mut fresh = sealer_and_opener(suite, etm).1;
        fresh.next = opener.next;
        fresh
    }

    #[test]
    fn aes_gcm_stops_at_its_record_limit_and_chacha20_poly1305_does_not() {
        let (mut sealer, _) = sealer_and_opener(Tls12CipherSuite::EcdheEcdsaAes128GcmSha256, false);
        sealer.next = Some(AES_GCM_RECORD_LIMIT - 1);
        let mut out = Vec::new();
        sealer
            .seal(ContentType::ApplicationData, b"last", &mut out)
            .expect("the last record");
        let before = out.len();
        assert_eq!(
            sealer.seal(ContentType::ApplicationData, b"over", &mut out),
            Err(Error::KeyExhausted)
        );
        assert_eq!(out.len(), before, "nothing written");
        for suite in [
            Tls12CipherSuite::EcdheEcdsaAes128Ccm,
            Tls12CipherSuite::EcdheEcdsaAes256Ccm8,
        ] {
            let (mut sealer, _) = sealer_and_opener(suite, false);
            sealer.next = Some(AES_CCM_RECORD_LIMIT);
            assert_eq!(
                sealer.seal(ContentType::ApplicationData, b"over", &mut out),
                Err(Error::KeyExhausted),
                "{suite:?}"
            );
        }
        let (mut sealer, _) =
            sealer_and_opener(Tls12CipherSuite::EcdheEcdsaChaCha20Poly1305, false);
        sealer.next = Some(AES_GCM_RECORD_LIMIT + 5);
        sealer
            .seal(ContentType::ApplicationData, b"more", &mut out)
            .expect("no limit but the sequence numbers");
        sealer.next = None;
        assert_eq!(
            sealer.seal(ContentType::ApplicationData, b"none", &mut out),
            Err(Error::KeyExhausted)
        );
    }

    #[test]
    fn sealing_refuses_what_tls_1_2_never_protects() {
        let (mut sealer, _) = sealer_and_opener(Tls12CipherSuite::EcdheEcdsaAes128CbcSha, true);
        let mut out = Vec::new();
        for (content_type, content) in [
            (ContentType::ChangeCipherSpec, &[1][..]),
            (ContentType::Handshake, &[][..]),
            (ContentType::Alert, &[][..]),
            (ContentType::ApplicationData, &[0; (1 << 14) + 1][..]),
        ] {
            assert_eq!(
                sealer.seal(content_type, content, &mut out),
                Err(Error::InvalidRecord),
                "{content_type:?}"
            );
        }
        assert!(out.is_empty());
        // A change_cipher_spec record is opened like any other, and its
        // type looked at after; this one does not open.
        let (_, mut opener) = sealer_and_opener(Tls12CipherSuite::EcdheEcdsaAes128CbcSha, true);
        assert_eq!(
            opener.open(ContentType::ChangeCipherSpec.code(), &mut [0; 64]),
            Err(Error::BadRecordMac)
        );
    }
}
