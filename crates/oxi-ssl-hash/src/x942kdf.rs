//! The ANSI X9.42 key derivation function with DER-encoded other
//! information (RFC 2631 section 2.1.2), as OpenSSL's X942KDF-ASN1 (also
//! named X942KDF) computes it.
//!
//! Each block is `H(ZZ || OtherInfo)`, where `OtherInfo` is the DER of
//!
//! ```text
//! OtherInfo ::= SEQUENCE {
//!   keyInfo       SEQUENCE { algorithm OBJECT IDENTIFIER,
//!                            counter   OCTET STRING SIZE (4) },
//!   partyUInfo    [0] EXPLICIT OCTET STRING OPTIONAL,
//!   partyVInfo    [1] EXPLICIT OCTET STRING OPTIONAL,
//!   suppPubInfo   [2] EXPLICIT OCTET STRING OPTIONAL,
//!   suppPrivInfo  [3] EXPLICIT OCTET STRING OPTIONAL }
//! ```
//!
//! with the key-wrap algorithm the derived key is for, a 32-bit big-endian
//! counter from 1, and by default the wrap key's length in bits as the
//! four-byte suppPubInfo. These rules are what OpenSSL 4.1.1 and 3.5.10
//! compute (docs/research/hash-kdf-oracle.md): an empty field is left out,
//! setting suppPubInfo (even empty) drops the key length, and the
//! ACVP-only `acvp-info` bytes go in raw after keyInfo, before the key
//! length, and refuse every other field.
//!
//! Every derivation runs under a stack wipe, and each block of output lives
//! in zeroizing storage. The other information is public and is encoded
//! once, with the counter patched in place for each block.

use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::hkdf::with_digest;
use crate::stack::{KDF_STACK_WORDS, wiping_stack};
use crate::{Algorithm, Digest, Error};

/// The most blocks the 32-bit counter numbers, from 1.
const MAX_BLOCKS: u64 = u32::MAX as u64;

/// The key-wrap algorithm the derived key is for (OpenSSL's `cekalg`),
/// which names keyInfo's algorithm and sets the default suppPubInfo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyWrap {
    /// AES-128 key wrap, id-aes128-wrap.
    Aes128Wrap,
    /// AES-192 key wrap, id-aes192-wrap.
    Aes192Wrap,
    /// AES-256 key wrap, id-aes256-wrap.
    Aes256Wrap,
    /// Triple-DES key wrap, id-alg-CMS3DESwrap.
    Des3Wrap,
}

impl KeyWrap {
    /// Every key-wrap algorithm, in declaration order.
    pub const ALL: [KeyWrap; 4] = [
        Self::Aes128Wrap,
        Self::Aes192Wrap,
        Self::Aes256Wrap,
        Self::Des3Wrap,
    ];

    /// The names OpenSSL lists for the cipher, and its object identifier.
    fn names(self) -> [&'static str; 4] {
        match self {
            Self::Aes128Wrap => [
                "AES-128-WRAP",
                "AES128-WRAP",
                "id-aes128-wrap",
                "2.16.840.1.101.3.4.1.5",
            ],
            Self::Aes192Wrap => [
                "AES-192-WRAP",
                "AES192-WRAP",
                "id-aes192-wrap",
                "2.16.840.1.101.3.4.1.25",
            ],
            Self::Aes256Wrap => [
                "AES-256-WRAP",
                "AES256-WRAP",
                "id-aes256-wrap",
                "2.16.840.1.101.3.4.1.45",
            ],
            Self::Des3Wrap => [
                "DES3-WRAP",
                "id-smime-alg-CMS3DESwrap",
                "id-smime-alg-CMS3DESwrap",
                "1.2.840.113549.1.9.16.3.6",
            ],
        }
    }

    /// The algorithm OpenSSL's `cekalg` names, ignoring ASCII case: a name
    /// `openssl list -cipher-algorithms` gives it, or its object identifier.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|wrap| {
            wrap.names()
                .iter()
                .any(|known| known.eq_ignore_ascii_case(name))
        })
    }

    /// The DER of the algorithm's object identifier.
    fn oid(self) -> &'static [u8] {
        match self {
            Self::Aes128Wrap => &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x05,
            ],
            Self::Aes192Wrap => &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x19,
            ],
            Self::Aes256Wrap => &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2d,
            ],
            Self::Des3Wrap => &[
                0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x06,
            ],
        }
    }

    /// The wrap key's length in bits.
    pub fn key_bits(self) -> u32 {
        match self {
            Self::Aes128Wrap => 128,
            Self::Aes192Wrap | Self::Des3Wrap => 192,
            Self::Aes256Wrap => 256,
        }
    }
}

/// The optional fields of OtherInfo. An empty field is left out, as OpenSSL
/// leaves it out. [`Default`] sets none, so suppPubInfo is the key length.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OtherInfo<'a> {
    /// partyUInfo (OpenSSL's `partyu-info`, or `ukm`).
    pub party_u_info: &'a [u8],
    /// partyVInfo (OpenSSL's `partyv-info`).
    pub party_v_info: &'a [u8],
    /// suppPubInfo (OpenSSL's `supp-pubinfo`), or `None` for the key-wrap
    /// key's length in bits as four big-endian bytes. `Some` of an empty
    /// string leaves the field out, as OpenSSL's `use-keybits` of 0 does.
    pub supp_pub_info: Option<&'a [u8]>,
    /// suppPrivInfo (OpenSSL's `supp-privinfo`).
    pub supp_priv_info: &'a [u8],
    /// OpenSSL's `acvp-info`, for ACVP testing only: DER put in raw after
    /// keyInfo, in place of the four fields, with only the key length
    /// after it unless `supp_pub_info` is `Some` of an empty string.
    pub acvp_info: &'a [u8],
}

/// Appends a DER tag and the length `len`.
fn header(der: &mut Vec<u8>, tag: u8, len: usize) {
    der.push(tag);
    if len < 0x80 {
        der.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        der.push(0x80 | (bytes.len() - skip) as u8);
        der.extend_from_slice(&bytes[skip..]);
    }
}

/// The DER length of a value of `len` bytes with its tag and length.
fn encoded_len(len: usize) -> usize {
    let mut header = Vec::new();
    self::header(&mut header, 0, len);
    header.len() + len
}

/// Appends `[tag] EXPLICIT OCTET STRING` holding `value`, unless it is
/// empty.
fn explicit_octets(der: &mut Vec<u8>, tag: u8, value: &[u8]) {
    if value.is_empty() {
        return;
    }
    header(der, 0xa0 | tag, encoded_len(value.len()));
    header(der, 0x04, value.len());
    der.extend_from_slice(value);
}

/// The DER of OtherInfo with a zero counter, and where the counter's four
/// bytes are.
fn encode(wrap: KeyWrap, other: &OtherInfo<'_>) -> (Vec<u8>, usize) {
    let key_bits = wrap.key_bits().to_be_bytes();
    let supp_pub = other.supp_pub_info.unwrap_or(&key_bits);
    let mut fields = Vec::new();
    fields.extend_from_slice(other.acvp_info);
    explicit_octets(&mut fields, 0, other.party_u_info);
    explicit_octets(&mut fields, 1, other.party_v_info);
    explicit_octets(&mut fields, 2, supp_pub);
    explicit_octets(&mut fields, 3, other.supp_priv_info);
    let key_info_len = wrap.oid().len() + 6;
    let mut der = Vec::new();
    header(&mut der, 0x30, encoded_len(key_info_len) + fields.len());
    header(&mut der, 0x30, key_info_len);
    der.extend_from_slice(wrap.oid());
    header(&mut der, 0x04, 4);
    let counter_at = der.len();
    der.extend_from_slice(&[0; 4]);
    der.extend_from_slice(&fields);
    (der, counter_at)
}

/// Fills `out` from the shared secret `secret` with the hash `D`, for a key
/// wrapped with `wrap`, and the other information `other`.
///
/// # Errors
///
/// [`Error::InvalidKeyLength`] if `secret` is empty;
/// [`Error::InvalidParameter`] if `other` sets `acvp_info` with any of the
/// four fields; and [`Error::OutputTooLong`] if `out` needs
/// more than 2^32 − 1 blocks. `out` is then unchanged.
pub fn derive<D: Digest>(
    secret: &[u8],
    wrap: KeyWrap,
    other: &OtherInfo<'_>,
    out: &mut [u8],
) -> Result<(), Error> {
    if secret.is_empty() {
        return Err(Error::InvalidKeyLength);
    }
    let acvp_and_fields = !other.party_u_info.is_empty()
        || !other.party_v_info.is_empty()
        || other.supp_pub_info.is_some_and(|info| !info.is_empty())
        || !other.supp_priv_info.is_empty();
    if !other.acvp_info.is_empty() && acvp_and_fields {
        return Err(Error::InvalidParameter);
    }
    if (out.len() as u64).div_ceil(D::OUTPUT_LEN as u64) > MAX_BLOCKS {
        return Err(Error::OutputTooLong);
    }
    let (mut der, counter_at) = encode(wrap, other);
    wiping_stack::<KDF_STACK_WORDS, _>(|| blocks::<D>(secret, &mut der, counter_at, out));
    Ok(())
}

/// The blocks of [`derive()`], with the counter patched into `der` at
/// `counter_at`. Out of line, so the constant-time scan
/// (scripts/ct-scans/kdfs.scan) sees the lengths as parameters.
#[inline(never)]
fn blocks<D: Digest>(secret: &[u8], der: &mut [u8], counter_at: usize, out: &mut [u8]) {
    // Every block starts with the secret, so it is absorbed once: each block
    // but the last starts from a copy of that state, and the last from the
    // state itself, so one block costs no copy. Both states wipe themselves
    // when they drop.
    let mut after_secret = D::default();
    after_secret.update(secret);
    let mut block = Zeroizing::new(D::ZEROED_OUTPUT);
    let mut emit = |state: &mut D, counter: u32, chunk: &mut [u8]| {
        der[counter_at..counter_at + 4].copy_from_slice(&counter.to_be_bytes());
        state.update(der);
        state.finalize_into(&mut block);
        chunk.copy_from_slice(&(*block).as_ref()[..chunk.len()]);
    };
    let copies = out.len().div_ceil(D::OUTPUT_LEN).saturating_sub(1);
    let mut chunks = (1..=u32::MAX).zip(out.chunks_mut(D::OUTPUT_LEN));
    if copies > 0 {
        let mut hash = D::default();
        for (counter, chunk) in chunks.by_ref().take(copies) {
            hash.clone_from(&after_secret);
            emit(&mut hash, counter, chunk);
        }
    }
    if let Some((counter, chunk)) = chunks.next() {
        emit(&mut after_secret, counter, chunk);
    }
}

/// [`derive()`] with the hash chosen at run time.
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256, and the errors of
/// [`derive()`].
pub fn derive_dyn(
    algorithm: Algorithm,
    secret: &[u8],
    wrap: KeyWrap,
    other: &OtherInfo<'_>,
    out: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => derive::<D>(secret, wrap, other, out))
}

#[cfg(test)]
mod tests {
    use super::{KeyWrap, OtherInfo, derive, encode};
    use crate::{Error, Sha1, Sha256};

    fn hex(text: &str) -> alloc::vec::Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// RFC 2631 section 2.1.6, example 1: 3DES wrap, no partyAInfo, a
    /// 192-bit key from two blocks of SHA-1, and the DER of the first.
    #[test]
    fn rfc_2631_example_1() {
        let (mut der, at) = encode(KeyWrap::Des3Wrap, &OtherInfo::default());
        der[at + 3] = 1;
        assert_eq!(
            der,
            hex("301d3013060b2a864886f70d0109100306040400000001a2060404000000c0")
        );
        let zz: alloc::vec::Vec<u8> = (0..20).collect();
        let mut kek = [0u8; 24];
        derive::<Sha1>(&zz, KeyWrap::Des3Wrap, &OtherInfo::default(), &mut kek).expect("valid");
        assert_eq!(
            kek[..],
            hex("a09661392376f7044d9052a397883246b67f5f1ef63eb5fb")
        );
    }

    #[test]
    fn long_fields_take_long_form_lengths() {
        let ukm = [0x75u8; 300];
        let other = OtherInfo {
            party_u_info: &ukm,
            ..OtherInfo::default()
        };
        let (der, _) = encode(KeyWrap::Aes128Wrap, &other);
        assert_eq!(der[..4], [0x30, 0x82, 0x01, 0x4f]);
        let at = der.windows(4).position(|w| w == [0xa0, 0x82, 0x01, 0x30]);
        assert!(at.is_some(), "{der:02x?}");
    }

    #[test]
    fn names_and_lengths() {
        assert_eq!(
            KeyWrap::from_name("aes-128-wrap"),
            Some(KeyWrap::Aes128Wrap)
        );
        assert_eq!(
            KeyWrap::from_name("id-aes256-wrap"),
            Some(KeyWrap::Aes256Wrap)
        );
        assert_eq!(
            KeyWrap::from_name("2.16.840.1.101.3.4.1.25"),
            Some(KeyWrap::Aes192Wrap)
        );
        assert_eq!(KeyWrap::from_name("DES3-WRAP"), Some(KeyWrap::Des3Wrap));
        assert_eq!(KeyWrap::from_name("AES-128-CBC"), None);
        let bits: alloc::vec::Vec<u32> = KeyWrap::ALL.iter().map(|w| w.key_bits()).collect();
        assert_eq!(bits, [128, 192, 256, 192]);
    }

    #[test]
    fn refusals() {
        let mut out = [5u8; 16];
        assert_eq!(
            derive::<Sha256>(b"", KeyWrap::Aes128Wrap, &OtherInfo::default(), &mut out),
            Err(Error::InvalidKeyLength)
        );
        let other = OtherInfo {
            acvp_info: b"x",
            party_u_info: b"u",
            ..OtherInfo::default()
        };
        assert_eq!(
            derive::<Sha256>(b"s", KeyWrap::Aes128Wrap, &other, &mut out),
            Err(Error::InvalidParameter)
        );
        assert_eq!(out, [5; 16]);
    }
}
