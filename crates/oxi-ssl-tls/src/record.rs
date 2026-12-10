//! Record protection (RFC 9846 §5.2 to §5.5): sealing and opening
//! protected records, and writing plaintext ones.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_symm::{Aead, Aes128Ccm, Aes128Gcm, Aes256Gcm, ChaCha20Poly1305, Tag};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

use crate::Error;
use crate::key_schedule::{RecordKey, TrafficKeys};
use crate::suite::{IV_LEN, TAG_LEN};

/// The length of a record header: type, legacy version, and length.
pub const HEADER_LEN: usize = 5;
/// The longest record plaintext, `TLSPlaintext.fragment` or
/// `TLSInnerPlaintext.content`: 2^14 bytes.
pub const MAX_PLAINTEXT_LEN: usize = 1 << 14;
/// The longest `TLSInnerPlaintext`: content, type, and padding together.
pub const MAX_INNER_PLAINTEXT_LEN: usize = MAX_PLAINTEXT_LEN + 1;
/// The longest `TLSCiphertext.encrypted_record`: 2^14 + 256 bytes.
pub const MAX_CIPHERTEXT_LEN: usize = MAX_PLAINTEXT_LEN + 256;

/// The legacy record version of every protected record, and of every
/// plaintext record but the first ClientHello's.
pub const LEGACY_VERSION: u16 = 0x0303;

/// The number of records AES-GCM may protect under one key: 2^24.5,
/// rounded down (§5.5), which keeps the AE advantage near 2^-57.
const AES_GCM_RECORD_LIMIT: u64 = 23_726_566;

/// The number of records AES-CCM and AES-CCM-8 may protect under one key:
/// 2^23, the confidentiality limit RFC 9147 §4.5.3 sets for
/// AEAD_AES_128_CCM, which RFC 9846 §5.5 leaves to the AEAD's analysis;
/// the TLS 1.2 CCM suites stop there too.
const AES_CCM_RECORD_LIMIT: u64 = 1 << 23;

/// A sealer reports [`SealStatus::KeyUpdateNeeded`] once this many records
/// or fewer remain under its key, so the caller has room to send a
/// KeyUpdate and the records already queued.
const KEY_UPDATE_RESERVE: u128 = 1 << 20;

/// A record's content type (§5.1).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContentType {
    /// `change_cipher_spec(20)`, sent in TLS 1.3 only for middlebox
    /// compatibility (Appendix E.4).
    ChangeCipherSpec,
    /// `alert(21)`.
    Alert,
    /// `handshake(22)`.
    Handshake,
    /// `application_data(23)`, also the outer type of every protected
    /// record.
    ApplicationData,
}

impl ContentType {
    /// The wire code.
    pub const fn code(self) -> u8 {
        match self {
            Self::ChangeCipherSpec => 20,
            Self::Alert => 21,
            Self::Handshake => 22,
            Self::ApplicationData => 23,
        }
    }

    /// The content type with wire code `code`, if TLS 1.3 defines it.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            20 => Some(Self::ChangeCipherSpec),
            21 => Some(Self::Alert),
            22 => Some(Self::Handshake),
            23 => Some(Self::ApplicationData),
            _ => None,
        }
    }
}

/// The content of one record, opened or read in the clear.
#[derive(Debug, PartialEq, Eq)]
pub struct Plaintext<'a> {
    /// The content type: for a protected record, the inner type.
    pub content_type: ContentType,
    /// The content, without padding.
    pub content: &'a [u8],
}

/// One record as it arrived: its header and its fragment, which an
/// [`Opener`] decrypts in place.
#[derive(Debug)]
pub struct Record<'a> {
    /// The outer content type.
    pub content_type: ContentType,
    /// The five header bytes, the additional data of a protected record.
    pub header: [u8; HEADER_LEN],
    /// The fragment that follows the header.
    pub fragment: &'a mut [u8],
}

/// Writes one plaintext record (§5.1): a ClientHello, a ServerHello, the
/// compatibility `change_cipher_spec`, or an alert sent before any key.
/// `legacy_version` is 0x0301 for the first ClientHello and
/// [`LEGACY_VERSION`] for every other record.
///
/// # Errors
///
/// [`Error::InvalidRecord`] for a fragment over 2^14 bytes, an empty
/// handshake or alert fragment, a `change_cipher_spec` other than the
/// single byte 1, or application data, which is never sent in the clear.
/// `out` is then unchanged.
pub fn write_plaintext(
    content_type: ContentType,
    legacy_version: u16,
    fragment: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let allowed = match content_type {
        ContentType::Handshake | ContentType::Alert => !fragment.is_empty(),
        ContentType::ChangeCipherSpec => fragment == [1],
        ContentType::ApplicationData => false,
    };
    if !allowed || fragment.len() > MAX_PLAINTEXT_LEN {
        return Err(Error::InvalidRecord);
    }
    out.push(content_type.code());
    out.extend_from_slice(&legacy_version.to_be_bytes());
    out.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
    out.extend_from_slice(fragment);
    Ok(())
}

/// A record cipher. Each cipher keeps its expanded key in heap
/// allocations of its own, so moving one moves pointers and copies no key.
/// AES-CCM's tag length is the length of the tag it is given: 16 bytes,
/// or 8 for AES-128-CCM-8.
///
/// Each variant is one box, behind a tag as wide as the pointer, so every
/// variant is the same two words and its constructor writes both: with the
/// ciphers held by value, the one-pointer ciphers left a word of the value
/// unwritten, which the compiler filled from whatever its stack slot held,
/// as the shorter variants of TLS 1.2's protection once took a salt from a
/// register.
#[repr(usize)]
enum RecordAead {
    Aes128Gcm(Box<Aes128Gcm>),
    Aes256Gcm(Box<Aes256Gcm>),
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
    Aes128Ccm(Box<Aes128Ccm>),
}

// Two words, each written by every constructor.
const _: () = assert!(size_of::<RecordAead>() == 2 * size_of::<usize>());

impl RecordAead {
    fn new(key: &RecordKey) -> Self {
        match key {
            RecordKey::Aes128Gcm(key) => Self::Aes128Gcm(Box::new(Aes128Gcm::new(key))),
            RecordKey::Aes256Gcm(key) => Self::Aes256Gcm(Box::new(Aes256Gcm::new(key))),
            RecordKey::ChaCha20Poly1305(key) => {
                Self::ChaCha20Poly1305(Box::new(ChaCha20Poly1305::new(key)))
            }
            RecordKey::Aes128Ccm(key) | RecordKey::Aes128Ccm8(key) => {
                Self::Aes128Ccm(Box::new(Aes128Ccm::new(key)))
            }
        }
    }

    /// Seals `buffer` in place and writes its tag into `tag`, which is as
    /// long as the suite's tag.
    fn seal(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), oxi_ssl_symm::Error> {
        let full = match self {
            Self::Aes128Gcm(aead) => aead.seal_in_place_detached(nonce, aad, buffer)?,
            Self::Aes256Gcm(aead) => aead.seal_in_place_detached(nonce, aad, buffer)?,
            Self::ChaCha20Poly1305(aead) => aead.seal_in_place_detached(nonce, aad, buffer)?,
            Self::Aes128Ccm(aead) => {
                return aead.encrypt_in_place_detached(nonce, aad, buffer, tag);
            }
        };
        tag.copy_from_slice(full.as_bytes());
        Ok(())
    }

    /// Opens `buffer` in place against `tag`, as long as the suite's tag.
    fn open(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8],
    ) -> Result<(), oxi_ssl_symm::Error> {
        let full = || {
            <[u8; TAG_LEN]>::try_from(tag)
                .map(Tag::from)
                .map_err(|_| oxi_ssl_symm::Error::InvalidTagLength { len: tag.len() })
        };
        match self {
            Self::Aes128Gcm(aead) => aead.open_in_place_detached(nonce, aad, buffer, &full()?),
            Self::Aes256Gcm(aead) => aead.open_in_place_detached(nonce, aad, buffer, &full()?),
            Self::ChaCha20Poly1305(aead) => {
                aead.open_in_place_detached(nonce, aad, buffer, &full()?)
            }
            Self::Aes128Ccm(aead) => aead.decrypt_in_place_detached(nonce, aad, buffer, tag),
        }
    }
}

/// The cipher, the IV, and the next sequence number of one direction.
struct Protection {
    aead: RecordAead,
    /// The suite's tag length.
    tag_len: usize,
    iv: Box<[u8; IV_LEN]>,
    /// The sequence number of the next record, or `None` once the record
    /// with sequence number 2^64 − 1 has been processed.
    next: Option<u64>,
}

impl Protection {
    fn new(keys: &TrafficKeys) -> Self {
        let material = keys.material();
        let mut iv = Box::new([0u8; IV_LEN]);
        iv.copy_from_slice(&material.iv);
        let tag_len = match material.key {
            RecordKey::Aes128Ccm8(_) => 8,
            _ => TAG_LEN,
        };
        Self {
            aead: RecordAead::new(&material.key),
            tag_len,
            iv,
            next: Some(0),
        }
    }

    /// Seals `buffer` in place under the nonce of `sequence`, and writes
    /// its tag, [`Protection::tag_len`] bytes, into `tag`.
    fn seal(
        &self,
        sequence: u64,
        aad: &[u8],
        buffer: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), oxi_ssl_symm::Error> {
        let mut nonce = [0u8; IV_LEN];
        self.write_nonce(sequence, &mut nonce);
        let sealed = self.aead.seal(&nonce, aad, buffer, tag);
        nonce.zeroize();
        sealed
    }

    /// Opens `buffer` in place under the nonce of `sequence`.
    fn open(
        &self,
        sequence: u64,
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8],
    ) -> Result<(), oxi_ssl_symm::Error> {
        let mut nonce = [0u8; IV_LEN];
        self.write_nonce(sequence, &mut nonce);
        let opened = self.aead.open(&nonce, aad, buffer, tag);
        nonce.zeroize();
        opened
    }

    /// The per-record nonce of §5.3: the sequence number, big-endian and
    /// padded on the left to the IV's length, XORed with the IV.
    fn write_nonce(&self, sequence: u64, nonce: &mut [u8; IV_LEN]) {
        nonce.copy_from_slice(&*self.iv);
        for (byte, sequence_byte) in nonce[IV_LEN - 8..].iter_mut().zip(sequence.to_be_bytes()) {
            *byte ^= sequence_byte;
        }
    }
}

impl Drop for Protection {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

/// What [`Sealer::seal`] reports about the key after sealing a record.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealStatus {
    /// The key has room for many more records.
    Sealed,
    /// The record was sealed, and the key is near its limit (§5.5): send a
    /// KeyUpdate, or close the connection, before many more records. Under
    /// AES-GCM it is reported from 2^24.5 − 2^20 records on, and under
    /// ChaCha20-Poly1305 from 2^64 − 2^20, near the end of the sequence
    /// numbers. The sealer refuses the record past the limit.
    KeyUpdateNeeded,
}

/// Protects the records one side sends under one traffic key (§5.2).
///
/// Each record takes the next 64-bit sequence number, which the nonce
/// mixes into the IV (§5.3). AES-GCM keys protect at most 2^24.5 records
/// (§5.5); a ChaCha20-Poly1305 key, every sequence number. Past either
/// limit [`seal`](Sealer::seal) refuses, and as the limit nears it reports
/// [`SealStatus::KeyUpdateNeeded`].
///
/// # Examples
///
/// ```
/// use oxi_ssl_tls::{CipherSuite, ContentType, Opener, RecordReader, Sealer, SealStatus, TrafficSecret};
///
/// let secret = TrafficSecret::from_bytes(CipherSuite::Aes128GcmSha256, &[7; 32])?;
/// let mut sealer = Sealer::new(secret.traffic_keys()?);
/// let mut wire = Vec::new();
/// assert_eq!(sealer.seal(ContentType::ApplicationData, b"hello", 0, &mut wire)?, SealStatus::Sealed);
///
/// let mut reader = RecordReader::new();
/// reader.set_opener(Opener::new(secret.traffic_keys()?));
/// reader.push(&wire);
/// let record = reader.next_plaintext()?.expect("one whole record");
/// assert_eq!(record.content, b"hello");
/// # Ok::<(), oxi_ssl_tls::Error>(())
/// ```
pub struct Sealer {
    protection: Protection,
    /// The AEAD's record limit, or `None` when only the sequence numbers
    /// limit the key.
    limit: Option<u64>,
}

impl Sealer {
    /// A sealer for the records sent under `keys`, starting at sequence
    /// number 0.
    ///
    /// The sealer takes the keys, which are wiped once its cipher is set
    /// up, so no second sealer can start at sequence number 0 under the
    /// same key and nonce: derive the keys again from the traffic secret
    /// for an opener of the same direction.
    pub fn new(keys: TrafficKeys) -> Self {
        let limit = match keys.material().key {
            RecordKey::Aes128Gcm(_) | RecordKey::Aes256Gcm(_) => Some(AES_GCM_RECORD_LIMIT),
            RecordKey::Aes128Ccm(_) | RecordKey::Aes128Ccm8(_) => Some(AES_CCM_RECORD_LIMIT),
            RecordKey::ChaCha20Poly1305(_) => None,
        };
        Self {
            protection: Protection::new(&keys),
            limit,
        }
    }

    /// The number of records this key may still seal.
    fn remaining(&self) -> u128 {
        let Some(next) = self.protection.next else {
            return 0;
        };
        let limit = self.limit.map_or(1 << 64, u128::from);
        limit.saturating_sub(u128::from(next))
    }

    /// Seals one record and appends it, header included, to `out`: the
    /// content, then the content type, then `padding` zero bytes, encrypted
    /// as a `TLSInnerPlaintext` under the next sequence number (§5.2,
    /// §5.4).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRecord`] for an empty handshake or alert record, a
    /// `change_cipher_spec` record, which is never protected, or an inner
    /// plaintext over 2^14 + 1 bytes; [`Error::KeyExhausted`] past the
    /// key's limit. `out` is then unchanged and no sequence number is used.
    pub fn seal(
        &mut self,
        content_type: ContentType,
        content: &[u8],
        padding: usize,
        out: &mut Vec<u8>,
    ) -> Result<SealStatus, Error> {
        let allowed = match content_type {
            ContentType::Handshake | ContentType::Alert => !content.is_empty(),
            ContentType::ApplicationData => true,
            ContentType::ChangeCipherSpec => false,
        };
        let inner_len = content
            .len()
            .checked_add(1)
            .and_then(|len| len.checked_add(padding))
            .filter(|&len| allowed && len <= MAX_INNER_PLAINTEXT_LEN)
            .ok_or(Error::InvalidRecord)?;
        if self.remaining() == 0 {
            return Err(Error::KeyExhausted);
        }
        let sequence = self.protection.next.ok_or(Error::KeyExhausted)?;
        let tag_len = self.protection.tag_len;
        let encrypted_len = inner_len + tag_len;
        let mut header = [ContentType::ApplicationData.code(), 0, 0, 0, 0];
        header[1..3].copy_from_slice(&LEGACY_VERSION.to_be_bytes());
        header[3..].copy_from_slice(&(encrypted_len as u16).to_be_bytes());

        let start = out.len();
        out.reserve(HEADER_LEN + encrypted_len);
        out.extend_from_slice(&header);
        out.extend_from_slice(content);
        out.push(content_type.code());
        out.resize(start + HEADER_LEN + encrypted_len, 0);
        let (inner, tag) = out[start + HEADER_LEN..].split_at_mut(inner_len);
        let sealed = self.protection.seal(sequence, &header, inner, tag);
        if sealed.is_err() {
            // The AEADs take any record of these lengths, so this does not
            // happen; if it did, nothing of the record stays behind.
            out[start..].zeroize();
            out.truncate(start);
            return Err(Error::InvalidRecord);
        }
        self.protection.next = sequence.checked_add(1);
        Ok(if self.remaining() <= KEY_UPDATE_RESERVE {
            SealStatus::KeyUpdateNeeded
        } else {
            SealStatus::Sealed
        })
    }
}

impl fmt::Debug for Sealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealer")
            .field("next_sequence", &self.protection.next)
            .finish_non_exhaustive()
    }
}

/// Opens the records the peer sends under one traffic key (§5.2).
///
/// It enforces no AEAD usage limit, as §5.5 asks of receivers, only the
/// end of the 64-bit sequence numbers.
pub struct Opener {
    protection: Protection,
}

impl Opener {
    /// An opener for the records received under `keys`, starting at
    /// sequence number 0. It takes the keys, as [`Sealer::new`] does.
    pub fn new(keys: TrafficKeys) -> Self {
        Self {
            protection: Protection::new(&keys),
        }
    }

    /// Decrypts `record` in place under the next sequence number, and
    /// returns its inner content type and its content without padding.
    ///
    /// # Errors
    ///
    /// - [`Error::UnexpectedRecord`] unless the outer type is
    ///   `application_data`, or when the inner type is unknown or
    ///   `change_cipher_spec`.
    /// - [`Error::BadRecordMac`] when the record does not decrypt.
    /// - [`Error::RecordOverflow`] for an inner plaintext over 2^14 + 1
    ///   bytes.
    /// - [`Error::MissingContentType`] for a plaintext of zeros, or an
    ///   empty one, as §5.4 says; both oracles answer a record of the tag
    ///   alone with `bad_record_mac` instead (docs/research/tls13-oracle.md).
    /// - [`Error::EmptyRecord`] for a handshake or alert record with no
    ///   content.
    /// - [`Error::SequenceExhausted`] after 2^64 records.
    pub fn open<'a>(&mut self, record: Record<'a>) -> Result<Plaintext<'a>, Error> {
        let Record {
            content_type,
            header,
            fragment,
        } = record;
        let (content_type, len) = self.open_in_place(content_type, &header, fragment)?;
        let fragment: &'a [u8] = fragment;
        Ok(Plaintext {
            content_type,
            content: content_of(fragment, len),
        })
    }

    /// [`open`](Opener::open), returning the inner content type and the
    /// content's length: the content starts the fragment, decrypted in
    /// place.
    pub(crate) fn open_in_place(
        &mut self,
        content_type: ContentType,
        header: &[u8; HEADER_LEN],
        fragment: &mut [u8],
    ) -> Result<(ContentType, usize), Error> {
        if content_type != ContentType::ApplicationData {
            return Err(Error::UnexpectedRecord);
        }
        let sequence = self.protection.next.ok_or(Error::SequenceExhausted)?;
        let split = fragment
            .len()
            .checked_sub(self.protection.tag_len)
            .ok_or(Error::BadRecordMac)?;
        let (ciphertext, tag) = fragment.split_at_mut(split);
        self.protection
            .open(sequence, header, ciphertext, tag)
            .map_err(|_| Error::BadRecordMac)?;
        self.protection.next = sequence.checked_add(1);
        read_inner_plaintext(ciphertext)
    }
}

/// The checks of a `TLSInnerPlaintext` once its record has opened (§5.4):
/// its length, which is the record's and public, then its content type and
/// where the type sits, which [`inner_content_type`] finds without
/// branching on a byte, and which [`release_inner`] makes the record's type
/// and the content's length. Everything here reads the decrypted
/// plaintext, so it takes no type parameter and is not inlined, and
/// `scripts/ct-check.sh` scans it with the plaintext named
/// (`scripts/ct-scans/tls-record.scan`).
#[inline(never)]
fn read_inner_plaintext(inner: &[u8]) -> Result<(ContentType, usize), Error> {
    if inner.len() > MAX_INNER_PLAINTEXT_LEN {
        return Err(Error::RecordOverflow);
    }
    let (found, code, type_at) = inner_content_type(inner);
    release_inner(found, code, type_at)
}

/// The record's content type and the content's length, from what
/// [`inner_content_type`] found. Both become public here: the record
/// delivers its content, of that length, under that type. This is the one
/// place that branches on them, so the scan names it public
/// (`scripts/ct-scans/tls-record.scan`).
#[inline(never)]
fn release_inner(found: Choice, code: u8, type_at: u64) -> Result<(ContentType, usize), Error> {
    if !bool::from(found) {
        return Err(Error::MissingContentType);
    }
    let type_at = usize::try_from(type_at).map_err(|_| Error::MissingContentType)?;
    // An inner change_cipher_spec, or a type TLS 1.3 does not define, is
    // refused; the match is written here rather than through
    // `ContentType::from_code`, so that no other function sees the type.
    let content_type = match code {
        21 => ContentType::Alert,
        22 => ContentType::Handshake,
        23 => ContentType::ApplicationData,
        _ => return Err(Error::UnexpectedRecord),
    };
    if type_at == 0 && content_type != ContentType::ApplicationData {
        return Err(Error::EmptyRecord);
    }
    Ok((content_type, type_at))
}

/// The bytes [`inner_content_type`] reads at a time in its first pass.
/// At 64 its scan of a 16 KiB plaintext costs about 18,000 instructions,
/// against 59,000 eight bytes at a time and 15,000 at 128.
const BLOCK: usize = 64;

/// The content type of a `TLSInnerPlaintext` (§5.4), the last byte that is
/// not zero, and where it sits; the first value says whether there is one,
/// which a plaintext of zeros lacks.
///
/// The padding hides the content's length (Appendix F.3), so the scan reads
/// every byte once, from the first to the last, and keeps what it finds
/// with constant-time selects: its time depends on the plaintext's length,
/// never on where the padding starts, and it branches on and indexes by
/// nothing it reads. It narrows in three passes. The first reads
/// [`BLOCK`] bytes at a time, eight at a time, and keeps the last block
/// that is not all zeros and where it starts, with one select per word
/// and one for the position. The second keeps, the same way, the last
/// word that is not zero among that block's words and the whole words
/// after the last block. The third finds the byte one at a time, in that
/// word and in the bytes after the last whole word. It is not inlined, so
/// `scripts/ct-check.sh` scans it as a function of its own
/// (`scripts/ct-scans/tls-record.scan`).
#[inline(never)]
fn inner_content_type(inner: &[u8]) -> (Choice, u8, u64) {
    let (blocks, rest) = inner.as_chunks::<BLOCK>();
    let mut last_block = [0u64; BLOCK / 8];
    let mut last_block_at = 0u64;
    let mut rest_at = 0u64;
    for block in blocks {
        let mut words = [0u64; BLOCK / 8];
        let mut any = 0u64;
        for (word, bytes) in words.iter_mut().zip(block.as_chunks::<8>().0) {
            *word = u64::from_le_bytes(*bytes);
            any |= *word;
        }
        let nonzero = !any.ct_eq(&0);
        for (kept, word) in last_block.iter_mut().zip(words) {
            kept.conditional_assign(&word, nonzero);
        }
        last_block_at.conditional_assign(&rest_at, nonzero);
        rest_at += BLOCK as u64;
    }
    let (rest_words, tail) = rest.as_chunks::<8>();
    let mut last_word = 0u64;
    let mut last_word_at = 0u64;
    let in_block = (last_block_at..).step_by(8).zip(last_block);
    let in_rest = (rest_at..)
        .step_by(8)
        .zip(rest_words.iter().map(|bytes| u64::from_le_bytes(*bytes)));
    for (at, word) in in_block.chain(in_rest) {
        let nonzero = !word.ct_eq(&0);
        last_word.conditional_assign(&word, nonzero);
        last_word_at.conditional_assign(&at, nonzero);
    }
    let tail_at = rest_at + 8 * rest_words.len() as u64;
    let mut found = Choice::from(0);
    let mut code = 0u8;
    let mut at = 0u64;
    let in_word = (last_word_at..).zip(last_word.to_le_bytes());
    let in_tail = (tail_at..).zip(tail.iter().copied());
    for (index, byte) in in_word.chain(in_tail) {
        let nonzero = !byte.ct_eq(&0);
        code.conditional_assign(&byte, nonzero);
        at.conditional_assign(&index, nonzero);
        found |= nonzero;
    }
    (found, code, at)
}

/// The content of a `TLSInnerPlaintext` whose type sits at `type_at`. The
/// content's length is what the record delivers, so it is public from here
/// on.
fn content_of(inner: &[u8], type_at: usize) -> &[u8] {
    inner.get(..type_at).unwrap_or_default()
}

impl fmt::Debug for Opener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opener")
            .field("next_sequence", &self.protection.next)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{
        AES_CCM_RECORD_LIMIT, AES_GCM_RECORD_LIMIT, ContentType, HEADER_LEN, KEY_UPDATE_RESERVE,
        LEGACY_VERSION, MAX_INNER_PLAINTEXT_LEN, MAX_PLAINTEXT_LEN, Opener, Plaintext, Record,
        SealStatus, Sealer, write_plaintext,
    };
    use crate::{CipherSuite, Error, TrafficKeys, TrafficSecret};

    fn keys(suite: CipherSuite) -> TrafficKeys {
        TrafficSecret::from_bytes(suite, &vec![0x5a; suite.hash_len()])
            .expect("hash length")
            .traffic_keys()
            .expect("derives")
    }

    fn record(wire: &mut [u8]) -> Record<'_> {
        let (header, fragment) = wire.split_at_mut(HEADER_LEN);
        Record {
            content_type: ContentType::from_code(header[0]).expect("known type"),
            header: header.try_into().expect("five bytes"),
            fragment,
        }
    }

    fn seal(
        sealer: &mut Sealer,
        content_type: ContentType,
        content: &[u8],
        padding: usize,
    ) -> Vec<u8> {
        let mut wire = Vec::new();
        let _ = sealer
            .seal(content_type, content, padding, &mut wire)
            .expect("seals");
        wire
    }

    /// A sealer and an opener under the same key whose next sequence number
    /// is `next`.
    fn pair_at(suite: CipherSuite, next: u64) -> (Sealer, Opener) {
        let keys = || keys(suite);
        let mut sealer = Sealer::new(keys());
        let mut opener = Opener::new(keys());
        sealer.protection.next = Some(next);
        opener.protection.next = Some(next);
        (sealer, opener)
    }

    #[test]
    fn open_inverts_seal_for_every_suite_type_and_padding() {
        for &suite in CipherSuite::ALL {
            let keys = || keys(suite);
            let mut sealer = Sealer::new(keys());
            let mut opener = Opener::new(keys());
            for (content_type, content, padding) in [
                (ContentType::Handshake, &b"\x14\x00\x00\x00"[..], 0),
                (ContentType::Alert, &[1, 0][..], 7),
                (ContentType::ApplicationData, &[][..], 0),
                (ContentType::ApplicationData, &[0; 100][..], 300),
            ] {
                let mut wire = seal(&mut sealer, content_type, content, padding);
                let tag_len = suite.aead().tag_len();
                assert_eq!(
                    wire.len(),
                    HEADER_LEN + content.len() + 1 + padding + tag_len
                );
                assert_eq!(wire[..3], [23, 3, 3]);
                assert_eq!(
                    opener.open(record(&mut wire)),
                    Ok(Plaintext {
                        content_type,
                        content
                    }),
                    "{suite:?} {content_type:?}"
                );
            }
        }
    }

    #[test]
    fn sequence_numbers_advance_so_a_record_opens_only_in_its_place() {
        let keys = || keys(CipherSuite::Aes128GcmSha256);
        let mut sealer = Sealer::new(keys());
        let mut first = seal(&mut sealer, ContentType::ApplicationData, b"one", 0);
        let second = seal(&mut sealer, ContentType::ApplicationData, b"two", 0);
        let mut out_of_place = second.clone();
        assert_eq!(
            Opener::new(keys()).open(record(&mut out_of_place)),
            Err(Error::BadRecordMac)
        );
        let mut opener = Opener::new(keys());
        assert!(opener.open(record(&mut first)).is_ok());
        let mut in_place = second;
        assert!(opener.open(record(&mut in_place)).is_ok());
    }

    #[test]
    fn the_header_is_authenticated() {
        let keys = || keys(CipherSuite::ChaCha20Poly1305Sha256);
        let mut wire = seal(
            &mut Sealer::new(keys()),
            ContentType::ApplicationData,
            b"x",
            0,
        );
        wire[2] = 1;
        assert_eq!(
            Opener::new(keys()).open(record(&mut wire)),
            Err(Error::BadRecordMac)
        );
    }

    #[test]
    fn the_largest_inner_plaintext_seals_and_one_more_byte_is_refused() {
        let keys = || keys(CipherSuite::Aes256GcmSha384);
        let mut sealer = Sealer::new(keys());
        let content = vec![1u8; MAX_PLAINTEXT_LEN];
        let mut out = Vec::new();
        let _ = sealer
            .seal(ContentType::ApplicationData, &content, 0, &mut out)
            .expect("2^14 bytes of content");
        assert_eq!(out.len(), HEADER_LEN + MAX_INNER_PLAINTEXT_LEN + 16);
        let mut refused = Vec::new();
        assert_eq!(
            sealer.seal(ContentType::ApplicationData, &content, 1, &mut refused),
            Err(Error::InvalidRecord)
        );
        assert_eq!(
            sealer.seal(ContentType::ApplicationData, &[], usize::MAX, &mut refused),
            Err(Error::InvalidRecord)
        );
        assert!(refused.is_empty());
    }

    #[test]
    fn seal_refuses_empty_handshake_and_alert_and_any_change_cipher_spec() {
        let mut sealer = Sealer::new(keys(CipherSuite::Aes128GcmSha256));
        let mut out = Vec::new();
        for (content_type, content) in [
            (ContentType::Handshake, &[][..]),
            (ContentType::Alert, &[][..]),
            (ContentType::ChangeCipherSpec, &[1][..]),
        ] {
            assert_eq!(
                sealer.seal(content_type, content, 0, &mut out),
                Err(Error::InvalidRecord),
                "{content_type:?}"
            );
        }
        assert!(out.is_empty());
        assert_eq!(
            sealer.protection.next,
            Some(0),
            "a sequence number was used"
        );
    }

    /// Each AES-CCM record carries its suite's tag, 16 bytes or 8 for
    /// CCM_8, and a flipped tag, ciphertext, or header byte, or a record
    /// cut by a byte, does not open.
    #[test]
    fn aes_ccm_records_carry_their_tag_and_refuse_flips_and_cuts() {
        for (suite, tag_len) in [
            (CipherSuite::Aes128CcmSha256, 16),
            (CipherSuite::Aes128Ccm8Sha256, 8),
        ] {
            let (mut sealer, _) = pair_at(suite, 0);
            let wire = seal(&mut sealer, ContentType::ApplicationData, b"ccm", 2);
            assert_eq!(wire.len(), HEADER_LEN + 3 + 1 + 2 + tag_len, "{suite:?}");
            let (_, mut opener) = pair_at(suite, 0);
            let mut intact = wire.clone();
            assert_eq!(
                opener.open(record(&mut intact)).map(|p| p.content.to_vec()),
                Ok(b"ccm".to_vec())
            );
            for at in [wire.len() - 1, wire.len() - tag_len, HEADER_LEN, 2] {
                let mut flipped = wire.clone();
                flipped[at] ^= 1;
                let (_, mut opener) = pair_at(suite, 0);
                assert_eq!(
                    opener.open(record(&mut flipped)),
                    Err(Error::BadRecordMac),
                    "{suite:?} {at}"
                );
            }
            let mut cut = wire[..wire.len() - 1].to_vec();
            let len = (cut.len() - HEADER_LEN) as u16;
            cut[3..5].copy_from_slice(&len.to_be_bytes());
            let (_, mut opener) = pair_at(suite, 0);
            assert_eq!(opener.open(record(&mut cut)), Err(Error::BadRecordMac));
            let mut short = wire[..HEADER_LEN + tag_len - 1].to_vec();
            short[3..5].copy_from_slice(&((tag_len - 1) as u16).to_be_bytes());
            let (_, mut opener) = pair_at(suite, 0);
            assert_eq!(opener.open(record(&mut short)), Err(Error::BadRecordMac));
        }
    }

    /// AES-CCM, either tag length, seals 2^23 records under one key,
    /// reporting KeyUpdateNeeded from 2^20 before the end.
    #[test]
    fn aes_ccm_stops_at_2_23_records() {
        for suite in [CipherSuite::Aes128CcmSha256, CipherSuite::Aes128Ccm8Sha256] {
            let mut out = Vec::new();
            let soft = AES_CCM_RECORD_LIMIT - KEY_UPDATE_RESERVE as u64;
            let (mut sealer, _) = pair_at(suite, soft - 2);
            let mut status =
                |sealer: &mut Sealer| sealer.seal(ContentType::ApplicationData, b"x", 0, &mut out);
            assert_eq!(status(&mut sealer), Ok(SealStatus::Sealed), "{suite:?}");
            assert_eq!(status(&mut sealer), Ok(SealStatus::KeyUpdateNeeded));
            let (mut sealer, _) = pair_at(suite, AES_CCM_RECORD_LIMIT - 1);
            assert_eq!(status(&mut sealer), Ok(SealStatus::KeyUpdateNeeded));
            assert_eq!(status(&mut sealer), Err(Error::KeyExhausted), "{suite:?}");
        }
        assert_eq!(AES_CCM_RECORD_LIMIT, 1 << 23);
    }

    #[test]
    fn aes_gcm_reports_key_update_needed_near_its_limit_and_refuses_past_it() {
        let soft = AES_GCM_RECORD_LIMIT - KEY_UPDATE_RESERVE as u64;
        let (mut sealer, _) = pair_at(CipherSuite::Aes128GcmSha256, soft - 2);
        let mut out = Vec::new();
        let status = |sealer: &mut Sealer, out: &mut Vec<u8>| {
            sealer.seal(ContentType::ApplicationData, b"x", 0, out)
        };
        assert_eq!(status(&mut sealer, &mut out), Ok(SealStatus::Sealed));
        assert_eq!(
            status(&mut sealer, &mut out),
            Ok(SealStatus::KeyUpdateNeeded)
        );
        let (mut sealer, _) = pair_at(CipherSuite::Aes256GcmSha384, AES_GCM_RECORD_LIMIT - 1);
        assert_eq!(
            status(&mut sealer, &mut out),
            Ok(SealStatus::KeyUpdateNeeded)
        );
        let before = out.len();
        assert_eq!(status(&mut sealer, &mut out), Err(Error::KeyExhausted));
        assert_eq!(out.len(), before, "written on error");
    }

    #[test]
    fn chacha20_poly1305_runs_to_the_last_sequence_number_and_no_further() {
        let (mut sealer, mut opener) = pair_at(CipherSuite::ChaCha20Poly1305Sha256, u64::MAX - 1);
        let mut out = Vec::new();
        assert_eq!(
            sealer.seal(ContentType::ApplicationData, b"a", 0, &mut out),
            Ok(SealStatus::KeyUpdateNeeded)
        );
        let mut last = Vec::new();
        assert_eq!(
            sealer.seal(ContentType::ApplicationData, b"b", 0, &mut last),
            Ok(SealStatus::KeyUpdateNeeded)
        );
        assert_eq!(
            sealer.seal(ContentType::ApplicationData, b"c", 0, &mut Vec::new()),
            Err(Error::KeyExhausted)
        );
        assert!(opener.open(record(&mut out)).is_ok());
        assert!(opener.open(record(&mut last)).is_ok(), "sequence 2^64 - 1");
        let mut another = last.clone();
        assert_eq!(
            opener.open(record(&mut another)),
            Err(Error::SequenceExhausted)
        );
    }

    #[test]
    fn opening_ignores_the_aes_gcm_usage_limit() {
        let (mut sealer, mut opener) =
            pair_at(CipherSuite::Aes128GcmSha256, AES_GCM_RECORD_LIMIT + 5);
        // A peer that kept sealing past the limit sends this record.
        sealer.limit = None;
        let mut wire = seal(&mut sealer, ContentType::ApplicationData, b"x", 0);
        assert!(opener.open(record(&mut wire)).is_ok());
    }

    /// Seals `inner` exactly as given, so a test can build plaintexts no
    /// honest sealer would.
    fn seal_raw(keys: TrafficKeys, inner: &[u8]) -> Vec<u8> {
        let mut sealer = Sealer::new(keys);
        let mut wire = Vec::new();
        let header_len = (inner.len() + 16) as u16;
        wire.extend_from_slice(&[23, 3, 3]);
        wire.extend_from_slice(&header_len.to_be_bytes());
        wire.extend_from_slice(inner);
        let header: [u8; 5] = wire[..5].try_into().expect("five bytes");
        let mut tag = [0u8; 16];
        sealer
            .protection
            .seal(0, &header, &mut wire[5..], &mut tag)
            .expect("seals");
        wire.extend_from_slice(&tag);
        sealer.protection.next = Some(1);
        wire
    }

    #[test]
    fn open_refuses_plaintexts_an_honest_sealer_never_makes() {
        let keys = || keys(CipherSuite::Aes128GcmSha256);
        let mut oversized = vec![1u8; MAX_INNER_PLAINTEXT_LEN];
        oversized.push(23);
        // The alerts are the ones both oracles send for the same records,
        // except that they answer an empty inner plaintext with
        // bad_record_mac where §5.4 asks for unexpected_message.
        for (inner, error, alert) in [
            (&[0u8, 0, 0][..], Error::MissingContentType, 10),
            (&[][..], Error::MissingContentType, 10),
            (&[22][..], Error::EmptyRecord, 10),
            (&[21, 0, 0][..], Error::EmptyRecord, 10),
            (&[1, 20][..], Error::UnexpectedRecord, 10),
            (&[1, 24][..], Error::UnexpectedRecord, 10),
            (&oversized[..], Error::RecordOverflow, 22),
        ] {
            let mut wire = seal_raw(keys(), inner);
            let what = &inner[..inner.len().min(4)];
            assert_eq!(
                Opener::new(keys()).open(record(&mut wire)),
                Err(error),
                "{what:?}"
            );
            assert_eq!(error.alert().code(), alert, "{what:?}");
        }
        let mut wire = seal_raw(keys(), &[1, 23]);
        let last = wire.len() - 1;
        wire[last] ^= 1;
        let error = Opener::new(keys()).open(record(&mut wire)).err();
        assert_eq!(error, Some(Error::BadRecordMac));
        assert_eq!(error.map(|e| e.alert().code()), Some(20), "bad_record_mac");
    }

    #[test]
    fn open_finds_the_type_before_the_padding() {
        let keys = || keys(CipherSuite::Aes128GcmSha256);
        let mut wire = seal_raw(keys(), &[0, 0, 5, 23, 0, 0, 0]);
        assert_eq!(
            Opener::new(keys()).open(record(&mut wire)),
            Ok(Plaintext {
                content_type: ContentType::ApplicationData,
                content: &[0, 0, 5]
            })
        );
    }

    #[test]
    fn open_refuses_a_forged_record_of_any_short_length() {
        let keys = || keys(CipherSuite::Aes128GcmSha256);
        for len in [0usize, 1, 15, 16] {
            let mut wire = vec![23, 3, 3, 0, len as u8];
            wire.resize(5 + len, 0);
            assert_eq!(
                Opener::new(keys()).open(record(&mut wire)),
                Err(Error::BadRecordMac),
                "{len} bytes"
            );
        }
    }

    #[test]
    fn open_refuses_a_plaintext_outer_type() {
        let keys = || keys(CipherSuite::Aes128GcmSha256);
        let mut wire = seal(&mut Sealer::new(keys()), ContentType::Handshake, b"\x01", 0);
        wire[0] = 22;
        assert_eq!(
            Opener::new(keys()).open(record(&mut wire)),
            Err(Error::UnexpectedRecord)
        );
    }

    #[test]
    fn write_plaintext_frames_a_record() {
        let mut out = vec![0xff];
        write_plaintext(
            ContentType::Handshake,
            0x0301,
            b"\x01\x00\x00\x00",
            &mut out,
        )
        .expect("valid");
        assert_eq!(out, [0xff, 22, 3, 1, 0, 4, 1, 0, 0, 0]);
        let mut ccs = Vec::new();
        write_plaintext(
            ContentType::ChangeCipherSpec,
            LEGACY_VERSION,
            &[1],
            &mut ccs,
        )
        .expect("valid");
        assert_eq!(ccs, [20, 3, 3, 0, 1, 1]);
    }

    #[test]
    fn write_plaintext_refuses_what_tls_1_3_never_sends_in_the_clear() {
        let long = vec![1u8; MAX_PLAINTEXT_LEN + 1];
        let mut out = Vec::new();
        for (content_type, fragment) in [
            (ContentType::ApplicationData, &b"data"[..]),
            (ContentType::Handshake, &[][..]),
            (ContentType::Alert, &[][..]),
            (ContentType::ChangeCipherSpec, &[2][..]),
            (ContentType::ChangeCipherSpec, &[1, 1][..]),
            (ContentType::Handshake, &long[..]),
        ] {
            assert_eq!(
                write_plaintext(content_type, LEGACY_VERSION, fragment, &mut out),
                Err(Error::InvalidRecord),
                "{content_type:?}"
            );
        }
        assert!(out.is_empty());
        write_plaintext(ContentType::Handshake, LEGACY_VERSION, &long[1..], &mut out)
            .expect("2^14 bytes");
    }

    #[test]
    fn the_limits_are_the_rfc_9846_numbers() {
        assert_eq!(MAX_PLAINTEXT_LEN, 16_384);
        assert_eq!(MAX_INNER_PLAINTEXT_LEN, 16_385);
        assert_eq!(super::MAX_CIPHERTEXT_LEN, 16_640);
        // floor(2^24.5), §5.5.
        assert_eq!(AES_GCM_RECORD_LIMIT, 23_726_566);
    }

    #[test]
    fn a_full_size_record_opens_with_and_without_padding() {
        let keys = || keys(CipherSuite::ChaCha20Poly1305Sha256);
        let mut sealer = Sealer::new(keys());
        let mut opener = Opener::new(keys());
        let full = vec![0x61; 16_384];
        let mut wire = seal(&mut sealer, ContentType::ApplicationData, &full, 0);
        assert_eq!(wire.len(), HEADER_LEN + 16_385 + 16);
        let opened = opener
            .open(record(&mut wire))
            .expect("16,384 bytes of content");
        assert_eq!(opened.content.len(), 16_384);
        let mut wire = seal(
            &mut sealer,
            ContentType::ApplicationData,
            &full[..100],
            16_284,
        );
        assert_eq!(
            wire.len() - HEADER_LEN - 16,
            16_385,
            "inner plaintext 2^14 + 1"
        );
        let opened = opener.open(record(&mut wire)).expect("padded to 2^14 + 1");
        assert_eq!(opened.content, &full[..100]);
    }

    #[test]
    fn the_last_aes_gcm_record_seals_and_the_next_is_refused() {
        let (mut sealer, _) = pair_at(CipherSuite::Aes128GcmSha256, 23_726_565);
        let mut wire = Vec::new();
        assert!(
            sealer
                .seal(ContentType::ApplicationData, b"x", 0, &mut wire)
                .is_ok()
        );
        assert_eq!(
            sealer.seal(ContentType::ApplicationData, b"x", 0, &mut wire),
            Err(Error::KeyExhausted)
        );
    }

    #[test]
    fn the_content_type_is_found_wherever_the_padding_starts() {
        let scan = |inner: &[u8]| {
            let (found, code, at) = super::inner_content_type(inner);
            bool::from(found).then_some((code, at))
        };
        for padding in [0, 1, 2, 31, 32, 255, 4096] {
            let mut inner = vec![7, 0, 9, 22];
            inner.resize(inner.len() + padding, 0);
            assert_eq!(scan(&inner), Some((22, 3)), "{padding}");
        }
        assert_eq!(scan(&[0; 40]), None);
        assert_eq!(scan(&[]), None);
        assert_eq!(scan(&[21]), Some((21, 0)));
    }

    /// The scan as it was before it read a block at a time: one select per
    /// byte. The block scan must find what it found.
    fn byte_scan(inner: &[u8]) -> Option<(u8, u64)> {
        use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
        let mut found = Choice::from(0);
        let mut code = 0u8;
        let mut at = 0u64;
        for (index, byte) in (0u64..).zip(inner) {
            let nonzero = !byte.ct_eq(&0);
            code.conditional_assign(byte, nonzero);
            at.conditional_assign(&index, nonzero);
            found |= nonzero;
        }
        bool::from(found).then_some((code, at))
    }

    fn block_scan(inner: &[u8]) -> Option<(u8, u64)> {
        let (found, code, at) = super::inner_content_type(inner);
        bool::from(found).then_some((code, at))
    }

    /// What `read_inner_plaintext` returned with the byte scan.
    fn read_with_byte_scan(inner: &[u8]) -> Result<(ContentType, usize), Error> {
        if inner.len() > MAX_INNER_PLAINTEXT_LEN {
            return Err(Error::RecordOverflow);
        }
        let (code, at) = byte_scan(inner).unwrap_or((0, 0));
        super::release_inner(subtle::Choice::from(u8::from(code != 0)), code, at)
    }

    /// Content of `len` bytes, zeros among them, so the last byte that is
    /// not zero is the type and not merely the last byte of the content.
    fn content(len: usize) -> Vec<u8> {
        (0..len).map(|i| [0x61, 0, 0x80, 0xff, 0][i % 5]).collect()
    }

    /// At every length to 200, three blocks and some whole words and
    /// bytes past them, with the type at every position and the bytes
    /// before it nonzero, zero, or mixed, or the type alone, the block scan
    /// finds the byte scan's type and position.
    #[test]
    fn the_block_scan_finds_what_the_byte_scan_found_at_every_position() {
        for len in 0..=200usize {
            assert_eq!(block_scan(&vec![0; len]), None, "{len} zeros");
            for type_at in 0..len {
                for fill in [0u8, 1, 0xff] {
                    let mut inner: Vec<u8> = content(len);
                    inner[..type_at].iter_mut().for_each(|b| *b |= fill);
                    inner[type_at] = 0x17;
                    inner[type_at + 1..].fill(0);
                    assert_eq!(
                        block_scan(&inner),
                        byte_scan(&inner),
                        "{len} {type_at} {fill}"
                    );
                    assert_eq!(block_scan(&inner), Some((0x17, type_at as u64)));
                }
                // The type alone, so that no other byte of its word or
                // block is nonzero.
                let mut lone = vec![0u8; len];
                lone[type_at] = 0x17;
                assert_eq!(
                    block_scan(&lone),
                    Some((0x17, type_at as u64)),
                    "{len} {type_at}"
                );
            }
        }
    }

    /// Every padding length from none to the most a record holds, every
    /// type code, and plaintexts of zeros at every length: the record
    /// reads as it did with the byte scan, and a plaintext of zeros is
    /// refused with unexpected_message.
    #[test]
    fn every_padding_length_and_type_reads_as_with_the_byte_scan() {
        for padding in 0..MAX_INNER_PLAINTEXT_LEN {
            let len = padding % 23;
            let code = (padding % 256) as u8;
            if len + 1 + padding <= MAX_INNER_PLAINTEXT_LEN + 1 {
                let mut inner = content(len);
                inner.push(code);
                inner.resize(len + 1 + padding, 0);
                assert_eq!(
                    super::read_inner_plaintext(&inner),
                    read_with_byte_scan(&inner),
                    "{len} {code} {padding}"
                );
            }
        }
        for code in 0..=255u8 {
            for padding in (0..20).chain(MAX_INNER_PLAINTEXT_LEN - 20..MAX_INNER_PLAINTEXT_LEN) {
                let mut inner = content(padding % 7);
                inner.push(code);
                inner.resize(inner.len() + padding, 0);
                assert_eq!(
                    super::read_inner_plaintext(&inner),
                    read_with_byte_scan(&inner),
                    "{code} {padding}"
                );
            }
        }
        for len in 0..=MAX_INNER_PLAINTEXT_LEN + 1 {
            let zeros = vec![0u8; len];
            let read = super::read_inner_plaintext(&zeros);
            assert_eq!(read, read_with_byte_scan(&zeros), "{len}");
            let expected = if len > MAX_INNER_PLAINTEXT_LEN {
                Error::RecordOverflow
            } else {
                Error::MissingContentType
            };
            assert_eq!(read, Err(expected), "{len}");
        }
        assert_eq!(Error::MissingContentType.alert().code(), 10);
    }

    /// The header is the additional data, so a protected record whose
    /// version was changed does not decrypt; a
    /// [`RecordReader`](crate::RecordReader) refuses one with decode_error
    /// before opening it, as both oracles do.
    #[test]
    fn a_protected_record_with_another_version_does_not_decrypt() {
        let keys = || keys(CipherSuite::Aes128GcmSha256);
        let mut wire = seal(&mut Sealer::new(keys()), ContentType::Handshake, b"\x14", 0);
        wire[2] = 1;
        assert_eq!(
            Opener::new(keys()).open(record(&mut wire)),
            Err(Error::BadRecordMac)
        );
    }
}
