//! Extensions (RFC 9846 §4.3): which handshake messages each one may
//! appear in, and the strict reading of an extension block.
//!
//! The table holds every extension of the IANA TLS ExtensionType registry
//! up to code 63 with the messages its "TLS 1.3" column names. An
//! extension whose column is "-" (TLS 1.2 only) may still appear in a
//! ClientHello, which a TLS 1.2 server may read too, and nowhere else.
//! Extensions outside the table are unknown: a ClientHello and a
//! CertificateRequest pass over them, and a server's message may not carry
//! them, since a client offers none.

use alloc::vec::Vec;

use crate::Error;
use crate::codec::{CodeSet, Reader, U16List, Writer};

/// The handshake messages that carry extensions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Carrier {
    ClientHello,
    ServerHello,
    HelloRetryRequest,
    EncryptedExtensions,
    Certificate,
    CertificateRequest,
    NewSessionTicket,
    /// A TLS 1.2 ServerHello, which may carry any extension the client
    /// offered (RFC 5246 §7.4.1.4).
    Tls12ServerHello,
}

impl Carrier {
    /// The carrier's bit in the registry, or `None` for one the TLS 1.3
    /// table does not govern.
    const fn bit(self) -> Option<u8> {
        Some(match self {
            Self::ClientHello => CH,
            Self::ServerHello => SH,
            Self::HelloRetryRequest => HRR,
            Self::EncryptedExtensions => EE,
            Self::Certificate => CT,
            Self::CertificateRequest => CR,
            Self::NewSessionTicket => NST,
            Self::Tls12ServerHello => return None,
        })
    }
}

const CH: u8 = 1;
const SH: u8 = 2;
const HRR: u8 = 4;
const EE: u8 = 8;
const CT: u8 = 16;
const CR: u8 = 32;
const NST: u8 = 64;
/// "-" in the registry's TLS 1.3 column: TLS 1.2 only, so a ClientHello
/// may carry it and no TLS 1.3 message may.
const TLS12_ONLY: u8 = CH;

pub(crate) const SERVER_NAME: u16 = 0;
/// `status_request` (RFC 6066 §8).
pub(crate) const STATUS_REQUEST: u16 = 5;
pub(crate) const SUPPORTED_GROUPS: u16 = 10;
pub(crate) const EC_POINT_FORMATS: u16 = 11;
pub(crate) const SIGNATURE_ALGORITHMS: u16 = 13;
pub(crate) const ALPN: u16 = 16;
pub(crate) const ENCRYPT_THEN_MAC: u16 = 22;
pub(crate) const EXTENDED_MASTER_SECRET: u16 = 23;
pub(crate) const RECORD_SIZE_LIMIT: u16 = 28;
/// `max_fragment_length` (RFC 6066 §4).
pub(crate) const MAX_FRAGMENT_LENGTH: u16 = 1;
/// TLS 1.2's `session_ticket` (RFC 5077 §3.2).
pub(crate) const SESSION_TICKET: u16 = 35;
pub(crate) const PRE_SHARED_KEY: u16 = 41;
pub(crate) const EARLY_DATA: u16 = 42;
pub(crate) const SUPPORTED_VERSIONS: u16 = 43;
pub(crate) const COOKIE: u16 = 44;
pub(crate) const PSK_KEY_EXCHANGE_MODES: u16 = 45;
pub(crate) const POST_HANDSHAKE_AUTH: u16 = 49;
/// `certificate_authorities` (RFC 9846 §4.2.4).
pub(crate) const CERTIFICATE_AUTHORITIES: u16 = 47;
pub(crate) const KEY_SHARE: u16 = 51;
pub(crate) const RENEGOTIATION_INFO: u16 = 0xff01;

/// The IANA registry from code 0 to 63 (updated 2026-11-30): each code and
/// the messages that may carry it in TLS 1.3. Reserved and unassigned
/// codes are absent.
const REGISTRY: &[(u16, u8)] = &[
    (0, CH | EE | CR),                        // server_name
    (1, CH | EE),                             // max_fragment_length
    (2, TLS12_ONLY),                          // client_certificate_url
    (3, TLS12_ONLY),                          // trusted_ca_keys
    (4, TLS12_ONLY),                          // truncated_hmac
    (5, CH | CR | CT),                        // status_request
    (6, TLS12_ONLY),                          // user_mapping
    (7, TLS12_ONLY),                          // client_authz
    (8, TLS12_ONLY),                          // server_authz
    (9, TLS12_ONLY),                          // cert_type
    (10, CH | EE),                            // supported_groups
    (11, TLS12_ONLY),                         // ec_point_formats
    (12, TLS12_ONLY),                         // srp
    (13, CH | CR),                            // signature_algorithms
    (14, CH | EE),                            // use_srtp
    (15, CH | EE),                            // heartbeat
    (16, CH | EE),                            // application_layer_protocol_negotiation
    (17, TLS12_ONLY),                         // status_request_v2
    (18, CH | CR | CT),                       // signed_certificate_timestamp
    (19, CH | EE),                            // client_certificate_type
    (20, CH | EE),                            // server_certificate_type
    (21, CH),                                 // padding
    (22, TLS12_ONLY),                         // encrypt_then_mac
    (23, TLS12_ONLY),                         // extended_main_secret
    (24, TLS12_ONLY),                         // token_binding
    (25, CH | EE),                            // cached_info
    (26, TLS12_ONLY),                         // tls_lts
    (27, CH | CR),                            // compress_certificate
    (28, CH | EE),                            // record_size_limit
    (29, CH),                                 // pwd_protect
    (30, CH),                                 // pwd_clear
    (31, CH | SH | HRR),                      // password_salt
    (32, CH | EE),                            // ticket_pinning
    (33, CH | SH),                            // tls_cert_with_extern_psk
    (34, CH | CR | CT),                       // delegated_credential
    (35, TLS12_ONLY),                         // session_ticket
    (36, TLS12_ONLY),                         // TLMSP
    (37, TLS12_ONLY),                         // TLMSP_proxying
    (38, TLS12_ONLY),                         // TLMSP_delegate
    (39, CH | EE),                            // supported_ekt_ciphers
    (41, CH | SH),                            // pre_shared_key
    (42, CH | EE | NST),                      // early_data
    (43, CH | SH | HRR),                      // supported_versions
    (44, CH | HRR),                           // cookie
    (45, CH),                                 // psk_key_exchange_modes
    (47, CH | CR),                            // certificate_authorities
    (48, CR),                                 // oid_filters
    (49, CH),                                 // post_handshake_auth
    (50, CH | CR),                            // signature_algorithms_cert
    (51, CH | SH | HRR),                      // key_share
    (52, CH | CR | CT),                       // transparency_info
    (53, TLS12_ONLY),                         // connection_id (deprecated)
    (54, CH | SH),                            // connection_id
    (55, CH | EE),                            // external_id_hash
    (56, CH | EE),                            // external_session_id
    (57, CH | EE),                            // quic_transport_parameters
    (58, CH | EE),                            // ticket_request
    (59, CH | CT),                            // dnssec_chain
    (60, CH | SH | HRR),                      // sequence_number_encryption_algorithms
    (61, CH | SH),                            // rrc
    (62, CH | SH | HRR | EE | CR | CT | NST), // tls_flags
    (63, CR | CT),                            // dane_clientid
    (0xff01, TLS12_ONLY),                     // renegotiation_info
];

/// The messages that may carry extension `code`, or `None` for an
/// extension this crate does not know.
fn allowed(code: u16) -> Option<u8> {
    REGISTRY
        .iter()
        .find(|(known, _)| *known == code)
        .map(|&(_, messages)| messages)
}

/// Whether extension `code` may appear in a message of kind `carrier`:
/// unknown extensions may, as far as this table goes.
fn fits(code: u16, carrier: Carrier) -> bool {
    match (allowed(code), carrier.bit()) {
        (Some(messages), Some(bit)) => messages & bit != 0,
        _ => true,
    }
}

/// The extensions of one message, in order, each type once.
#[derive(Clone, Debug, Default)]
pub(crate) struct Extensions<'a> {
    entries: Vec<(u16, &'a [u8])>,
}

impl<'a> Extensions<'a> {
    /// Reads an extension block's content (without its length) from a
    /// message of kind `carrier`.
    ///
    /// # Errors
    ///
    /// [`Error::DecodeError`] when an entry does not parse,
    /// [`Error::DuplicateExtension`] when a type appears twice, and
    /// [`Error::MisplacedExtension`] when a known extension appears in a
    /// message that may not carry it (§4.3).
    pub(crate) fn parse(block: &'a [u8], carrier: Carrier) -> Result<Self, Error> {
        Self::parse_with(block, carrier, &mut CodeSet::new())
    }

    /// [`Extensions::parse`], marking the types it has read in `seen`,
    /// which the caller passes empty and gets back empty when the block
    /// parses, so that the blocks of one Certificate share one set.
    ///
    /// # Errors
    ///
    /// As for [`Extensions::parse`]; `seen` then still holds marks.
    pub(crate) fn parse_with(
        block: &'a [u8],
        carrier: Carrier,
        seen: &mut CodeSet,
    ) -> Result<Self, Error> {
        let mut reader = Reader::new(block);
        let mut entries: Vec<(u16, &'a [u8])> = Vec::new();
        while !reader.is_empty() {
            let code = reader.u16()?;
            let data = reader.vec16(0, 0xffff)?;
            if !seen.insert(code) {
                return Err(Error::DuplicateExtension);
            }
            if !fits(code, carrier) {
                return Err(Error::MisplacedExtension);
            }
            entries.push((code, data));
        }
        for &(code, _) in &entries {
            seen.remove(code);
        }
        Ok(Self { entries })
    }

    /// Checks that every extension may appear in a message of kind
    /// `carrier` (§4.3).
    ///
    /// # Errors
    ///
    /// [`Error::MisplacedExtension`] for one that may not.
    pub(crate) fn check_carrier(&self, carrier: Carrier) -> Result<(), Error> {
        if self.entries.iter().all(|&(code, _)| fits(code, carrier)) {
            Ok(())
        } else {
            Err(Error::MisplacedExtension)
        }
    }

    /// The data of extension `code`, if present.
    pub(crate) fn get(&self, code: u16) -> Option<&'a [u8]> {
        self.entries
            .iter()
            .find(|(seen, _)| *seen == code)
            .map(|&(_, data)| data)
    }

    pub(crate) fn contains(&self, code: u16) -> bool {
        self.get(code).is_some()
    }

    /// The code of the last extension.
    pub(crate) fn last(&self) -> Option<u16> {
        self.entries.last().map(|&(code, _)| code)
    }

    /// Checks that every extension is one the peer offered, `except` the
    /// ones a server may send unasked (the HelloRetryRequest cookie).
    ///
    /// # Errors
    ///
    /// [`Error::UnsolicitedExtension`] for any other.
    pub(crate) fn check_offered(&self, offered: &[u16], except: &[u16]) -> Result<(), Error> {
        for (code, _) in &self.entries {
            if !offered.contains(code) && !except.contains(code) {
                return Err(Error::UnsolicitedExtension);
            }
        }
        Ok(())
    }
}

/// Writes one extension: its type and its data, which `body` writes.
pub(crate) fn write(writer: &mut Writer, code: u16, body: impl FnOnce(&mut Writer)) {
    writer.u16(code);
    writer.vec16(body);
}

/// `supported_versions` in a ClientHello: TLS 1.3, and TLS 1.2 after it
/// when `tls12` says so.
pub(crate) fn write_supported_versions_client(
    writer: &mut Writer,
    tls12: bool,
    grease: Option<u16>,
) {
    write(writer, SUPPORTED_VERSIONS, |w| {
        w.vec8(|w| {
            if let Some(grease) = grease {
                w.u16(grease);
            }
            w.u16(TLS13);
            if tls12 {
                w.u16(TLS12);
            }
        });
    });
}

/// The wire version of TLS 1.2.
pub(crate) const TLS12: u16 = 0x0303;

/// Reads a ClientHello's `supported_versions`: the versions it offers.
pub(crate) fn read_supported_versions(data: &[u8]) -> Result<U16List<'_>, Error> {
    let mut reader = Reader::new(data);
    let versions = reader.vec8(2, 254)?;
    reader.finish()?;
    U16List::new(versions)
}

/// The wire version of TLS 1.3.
pub(crate) const TLS13: u16 = 0x0304;

/// Reads a ClientHello's `supported_versions`: whether it offers TLS 1.3.
pub(crate) fn offers_tls13(data: &[u8]) -> Result<bool, Error> {
    let mut reader = Reader::new(data);
    let versions = reader.vec8(2, 254)?;
    reader.finish()?;
    let versions = U16List::new(versions)?;
    Ok(versions.iter().any(|version| version == TLS13))
}

/// Reads a ServerHello's or HelloRetryRequest's `supported_versions`: the
/// selected version.
pub(crate) fn selected_version(data: &[u8]) -> Result<u16, Error> {
    let mut reader = Reader::new(data);
    let version = reader.u16()?;
    reader.finish()?;
    Ok(version)
}

/// Reads a list of distinguished names, as the `certificate_authorities`
/// extension (RFC 9846 §4.2.4) and TLS 1.2's CertificateRequest (RFC 5246
/// §7.4.4) carry them, from a reader of the list's contents: each name's
/// bytes as sent, every one a Name as [`is_name`] reads one.
pub(crate) fn read_authorities(mut list: Reader<'_>) -> Result<Vec<Vec<u8>>, Error> {
    let mut names = Vec::new();
    while !list.is_empty() {
        let name = list.vec16(1, 0xffff)?;
        if !is_name(name) {
            return Err(Error::DecodeError);
        }
        names.push(name.to_vec());
    }
    Ok(names)
}

/// Whether `ber` is one Name (RFC 5280 §4.1.2.4) and nothing after it, as
/// both oracles read a name in this list (docs/research/cli-s-client-server.md):
/// BER, so lengths in any form, constructed strings, and an RDN's values in
/// any order; an empty name and an empty RDN taken; each attribute an
/// object identifier and one value of a type a certificate's name may hold;
/// a UTF8String UTF-8, a BMPString whole UCS-2 characters, a
/// UniversalString whole scalar values; the characters of other strings
/// not looked at.
fn is_name(ber: &[u8]) -> bool {
    let Ok(der) = oxi_ssl_asn1::ber_to_der(ber, &[], ber.len()) else {
        return false;
    };
    read_name(&der).is_some()
}

/// [`is_name`] of a name rewritten as DER.
fn read_name(der: &[u8]) -> Option<()> {
    let mut reader = oxi_ssl_asn1::Reader::new(der);
    let mut rdns = reader.read_sequence().ok()?;
    reader.finish().ok()?;
    while !rdns.is_empty() {
        let mut rdn = rdns.read_set().ok()?;
        while !rdn.is_empty() {
            let mut attribute = rdn.read_sequence().ok()?;
            let _: oxi_ssl_asn1::ObjectIdentifier = attribute.read().ok()?;
            let value = attribute.read_element().ok()?;
            attribute.finish().ok()?;
            if !is_name_value(value.tag(), value.contents()) {
                return None;
            }
        }
    }
    Some(())
}

/// Whether a value of `tag` holding `contents` is one a name may hold: a
/// universal type both oracles read in a certificate's name, as
/// `oxi_ssl_x509::AttributeValue` reads them (BIT STRING, the
/// ObjectDescriptor to REAL, the EMBEDDED PDV to SEQUENCE, NumericString,
/// PrintableString, TeletexString, IA5String, UniversalString,
/// CHARACTER STRING and BMPString), with the text of a UTF8String,
/// BMPString or UniversalString well formed.
fn is_name_value(tag: oxi_ssl_asn1::Tag, contents: &[u8]) -> bool {
    if tag.class() != oxi_ssl_asn1::Class::Universal
        || !matches!(tag.number(), 3 | 7..=9 | 11..=16 | 18..=20 | 22 | 28..=30)
    {
        return false;
    }
    match tag.number() {
        12 => core::str::from_utf8(contents).is_ok(),
        28 => {
            let (units, []) = contents.as_chunks::<4>() else {
                return false;
            };
            units
                .iter()
                .all(|&unit| char::from_u32(u32::from_be_bytes(unit)).is_some())
        }
        30 => {
            let (units, []) = contents.as_chunks::<2>() else {
                return false;
            };
            units
                .iter()
                .all(|&unit| char::from_u32(u32::from(u16::from_be_bytes(unit))).is_some())
        }
        _ => true,
    }
}

/// Writes `names` as a list of distinguished names, its length first.
pub(crate) fn write_authorities(w: &mut Writer, names: &[Vec<u8>]) {
    w.vec16(|w| {
        for name in names {
            w.vec16(|w| w.bytes(name));
        }
    });
}

/// Reads a `signature_algorithms` or `signature_algorithms_cert` list.
pub(crate) fn read_scheme_list(data: &[u8]) -> Result<U16List<'_>, Error> {
    let mut reader = Reader::new(data);
    let list = reader.u16_list(2, 0xfffe)?;
    reader.finish()?;
    Ok(list)
}

/// Reads a `supported_groups` list.
pub(crate) fn read_group_list(data: &[u8]) -> Result<U16List<'_>, Error> {
    let mut reader = Reader::new(data);
    let list = reader.u16_list(2, 0xffff)?;
    reader.finish()?;
    Ok(list)
}

/// Writes a list of two-byte values with a two-byte length.
pub(crate) fn write_u16_list(writer: &mut Writer, values: impl IntoIterator<Item = u16>) {
    writer.vec16(|w| {
        for value in values {
            w.u16(value);
        }
    });
}

/// One entry of a ClientHello's `key_share`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct KeyShareEntry<'a> {
    pub(crate) group: u16,
    pub(crate) key_exchange: &'a [u8],
}

fn read_key_share_entry<'a>(reader: &mut Reader<'a>) -> Result<KeyShareEntry<'a>, Error> {
    let group = reader.u16()?;
    let key_exchange = reader.vec16(1, 0xffff)?;
    Ok(KeyShareEntry {
        group,
        key_exchange,
    })
}

/// Reads a ClientHello's `key_share`: the client's shares in order.
pub(crate) fn read_client_shares(data: &[u8]) -> Result<Vec<KeyShareEntry<'_>>, Error> {
    let mut reader = Reader::new(data);
    let mut shares = Reader::new(reader.vec16(0, 0xffff)?);
    reader.finish()?;
    let mut entries = Vec::new();
    while !shares.is_empty() {
        entries.push(read_key_share_entry(&mut shares)?);
    }
    Ok(entries)
}

/// Reads a ServerHello's `key_share`: the server's one share.
pub(crate) fn read_server_share(data: &[u8]) -> Result<KeyShareEntry<'_>, Error> {
    let mut reader = Reader::new(data);
    let entry = read_key_share_entry(&mut reader)?;
    reader.finish()?;
    Ok(entry)
}

/// Reads a HelloRetryRequest's `key_share`: the group the server selects.
pub(crate) fn read_selected_group(data: &[u8]) -> Result<u16, Error> {
    let mut reader = Reader::new(data);
    let group = reader.u16()?;
    reader.finish()?;
    Ok(group)
}

/// Reads a `cookie`.
pub(crate) fn read_cookie(data: &[u8]) -> Result<&[u8], Error> {
    let mut reader = Reader::new(data);
    let cookie = reader.vec16(1, 0xffff)?;
    reader.finish()?;
    Ok(cookie)
}

/// Reads an ALPN `protocol_name_list` (RFC 7301 §3.1): each name 1 to
/// 255 bytes, the list at least one name.
pub(crate) fn read_protocols(data: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut reader = Reader::new(data);
    let mut list = Reader::new(reader.vec16(2, 0xffff)?);
    reader.finish()?;
    let mut names = Vec::new();
    while !list.is_empty() {
        names.push(list.vec8(1, 0xff)?);
    }
    Ok(names)
}

/// Writes an ALPN `protocol_name_list`.
pub(crate) fn write_protocols<'p>(writer: &mut Writer, names: impl IntoIterator<Item = &'p [u8]>) {
    writer.vec16(|w| {
        for name in names {
            w.vec8(|w| w.bytes(name));
        }
    });
}

/// `psk_ke`, PSK-only key establishment (§4.3.9).
pub(crate) const PSK_KE: u8 = 0;
/// `psk_dhe_ke`, PSK with a fresh key exchange (§4.3.9).
pub(crate) const PSK_DHE_KE: u8 = 1;

/// The modes a ClientHello's `psk_key_exchange_modes` offers. Unknown
/// modes are passed over.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PskModes {
    pub(crate) ke: bool,
    pub(crate) dhe: bool,
}

/// Reads `psk_key_exchange_modes`: `ke_modes<1..255>`.
pub(crate) fn read_psk_modes(data: &[u8]) -> Result<PskModes, Error> {
    let mut reader = Reader::new(data);
    let modes = reader.vec8(1, 0xff)?;
    reader.finish()?;
    Ok(PskModes {
        ke: modes.contains(&PSK_KE),
        dhe: modes.contains(&PSK_DHE_KE),
    })
}

/// One `PskIdentity` of a ClientHello's `pre_shared_key` (§4.3.11).
#[derive(Clone, Copy, Debug)]
pub(crate) struct PskIdentity<'a> {
    pub(crate) identity: &'a [u8],
    pub(crate) obfuscated_ticket_age: u32,
}

/// A ClientHello's `OfferedPsks` (§4.3.11): the identities and a binder for
/// each, in the same order.
#[derive(Clone, Debug)]
pub(crate) struct OfferedPsks<'a> {
    pub(crate) identities: Vec<PskIdentity<'a>>,
    pub(crate) binders: Vec<&'a [u8]>,
    /// The length of the binders list with its two-byte length: the bytes
    /// that end the ClientHello, which a binder does not cover
    /// (§4.3.11.2).
    pub(crate) binders_len: usize,
}

/// Reads a ClientHello's `pre_shared_key`.
///
/// # Errors
///
/// [`Error::DecodeError`] when it does not parse, and
/// [`Error::IllegalParameter`] when the binders do not pair one to one
/// with the identities.
pub(crate) fn read_offered_psks(data: &[u8]) -> Result<OfferedPsks<'_>, Error> {
    let mut reader = Reader::new(data);
    let mut identities_reader = Reader::new(reader.vec16(7, 0xffff)?);
    let binders_bytes = reader.vec16(33, 0xffff)?;
    reader.finish()?;
    let mut identities = Vec::new();
    while !identities_reader.is_empty() {
        let identity = identities_reader.vec16(1, 0xffff)?;
        let obfuscated_ticket_age = identities_reader.u32()?;
        identities.push(PskIdentity {
            identity,
            obfuscated_ticket_age,
        });
    }
    let mut binders_reader = Reader::new(binders_bytes);
    let mut binders = Vec::new();
    while !binders_reader.is_empty() {
        binders.push(binders_reader.vec8(32, 0xff)?);
    }
    if binders.len() != identities.len() {
        return Err(Error::IllegalParameter);
    }
    Ok(OfferedPsks {
        identities,
        binders,
        binders_len: 2 + binders_bytes.len(),
    })
}

/// Writes a ClientHello's `pre_shared_key` with each of `offered`'s
/// identities, its obfuscated ticket age, and a binder of its length in
/// zero bytes, which the caller fills in once the ClientHello is whole.
pub(crate) fn write_offered_psks(writer: &mut Writer, offered: &[(&[u8], u32, usize)]) {
    write(writer, PRE_SHARED_KEY, |w| {
        w.vec16(|w| {
            for &(identity, obfuscated_ticket_age, _) in offered {
                w.vec16(|w| w.bytes(identity));
                w.u32(obfuscated_ticket_age);
            }
        });
        w.vec16(|w| {
            for &(_, _, binder_len) in offered {
                w.vec8(|w| w.bytes(&[0; 255][..binder_len.min(255)]));
            }
        });
    });
}

/// The length of the binders list [`write_offered_psks`] writes for
/// binders of these lengths.
pub(crate) fn offered_psk_binders_len(binder_lens: impl IntoIterator<Item = usize>) -> usize {
    2 + binder_lens.into_iter().map(|len| 1 + len).sum::<usize>()
}

/// Reads a ServerHello's `pre_shared_key`: the selected identity.
pub(crate) fn read_selected_identity(data: &[u8]) -> Result<u16, Error> {
    let mut reader = Reader::new(data);
    let index = reader.u16()?;
    reader.finish()?;
    Ok(index)
}

/// Reads `early_data` in a ClientHello or EncryptedExtensions, which is
/// empty.
pub(crate) fn read_empty(data: &[u8]) -> Result<(), Error> {
    if data.is_empty() {
        Ok(())
    } else {
        Err(Error::DecodeError)
    }
}

/// The smallest `record_size_limit` a peer may send (RFC 8449 §4).
pub(crate) const MIN_RECORD_SIZE_LIMIT: u16 = 64;

/// Reads `record_size_limit` (RFC 8449 §4): the most bytes of
/// `TLSInnerPlaintext` the peer takes in a record.
///
/// # Errors
///
/// [`Error::DecodeError`] when it does not parse, and
/// [`Error::IllegalParameter`] for a limit under 64.
pub(crate) fn read_record_size_limit(data: &[u8]) -> Result<u16, Error> {
    let mut reader = Reader::new(data);
    let limit = reader.u16()?;
    reader.finish()?;
    if limit < MIN_RECORD_SIZE_LIMIT {
        return Err(Error::IllegalParameter);
    }
    Ok(limit)
}

/// Reads `max_fragment_length` (RFC 6066 §4): one MaxFragmentLength,
/// 2^9 (1) to 2^12 (4). Returns the code and the length it names.
///
/// # Errors
///
/// [`Error::DecodeError`] when it is not one byte, and
/// [`Error::IllegalParameter`] for a value RFC 6066 does not allow.
pub(crate) fn read_max_fragment_length(data: &[u8]) -> Result<(u8, usize), Error> {
    let mut reader = Reader::new(data);
    let code = reader.u8()?;
    reader.finish()?;
    match code {
        1..=4 => Ok((code, 1 << (8 + code))),
        _ => Err(Error::IllegalParameter),
    }
}

/// The `host_name` type of a ServerName (RFC 6066 §3).
const HOST_NAME: u8 = 0;

/// Reads a ClientHello's `server_name` (RFC 6066 §3): the host name, if
/// the list holds one. A list may name each type once.
pub(crate) fn read_server_name(data: &[u8]) -> Result<Option<&[u8]>, Error> {
    let mut reader = Reader::new(data);
    let mut list = Reader::new(reader.vec16(1, 0xffff)?);
    reader.finish()?;
    let mut host = None;
    while !list.is_empty() {
        let name_type = list.u8()?;
        let name = list.vec16(1, 0xffff)?;
        if name_type == HOST_NAME {
            if host.is_some() {
                return Err(Error::IllegalParameter);
            }
            host = Some(name);
        }
    }
    Ok(host)
}

/// Writes a ClientHello's `server_name` with one host name.
pub(crate) fn write_server_name(writer: &mut Writer, host: &[u8]) {
    write(writer, SERVER_NAME, |w| {
        w.vec16(|w| {
            w.u8(HOST_NAME);
            w.vec16(|w| w.bytes(host));
        });
    });
}

/// `ocsp(1)`, the `CertificateStatusType` of RFC 6066 §8.
const STATUS_TYPE_OCSP: u8 = 1;

/// The longest TLS 1.2 CertificateStatus body a client takes: 16 KiB, at
/// which both oracles' clients refuse the message as too large
/// (docs/research/tls12-oracle.md). In TLS 1.3 the response travels in an
/// extension, which its two-byte length bounds.
pub(crate) const MAX_CERTIFICATE_STATUS_LEN: usize = 1 << 14;

/// Writes a ClientHello's `status_request` as OpenSSL's client sends it:
/// OCSP, with no responder IDs and no request extensions (RFC 6066 §8).
pub(crate) fn write_status_request(writer: &mut Writer) {
    write(writer, STATUS_REQUEST, |w| {
        w.u8(STATUS_TYPE_OCSP);
        w.vec16(|_| {});
        w.vec16(|_| {});
    });
}

/// Reads a ClientHello's `status_request` (RFC 6066 §8): whether it asks
/// for an OCSP response. Each `ResponderID` must be one in DER, and the
/// request extensions, when there are any, DER `Extensions`, as both
/// oracles require; a status type other than OCSP is not refused, only not
/// answered.
pub(crate) fn read_status_request(data: &[u8]) -> Result<bool, Error> {
    let mut reader = Reader::new(data);
    if reader.u8()? != STATUS_TYPE_OCSP {
        return Ok(false);
    }
    let mut responders = Reader::new(reader.vec16(0, 0xffff)?);
    while !responders.is_empty() {
        read_responder_id(responders.vec16(1, 0xffff)?).map_err(|_| Error::DecodeError)?;
    }
    let extensions = reader.vec16(0, 0xffff)?;
    if !extensions.is_empty() {
        read_request_extensions(extensions).map_err(|_| Error::DecodeError)?;
    }
    reader.finish()?;
    Ok(true)
}

/// Reads `der` as one `ResponderID` (RFC 6960 §4.2.1): `[1]` Name or `[2]`
/// KeyHash, an OCTET STRING.
fn read_responder_id(der: &[u8]) -> Result<(), oxi_ssl_x509::Error> {
    let mut reader = oxi_ssl_asn1::Reader::new(der);
    if let Some(mut name) = reader.read_optional_explicit(1)? {
        oxi_ssl_x509::Name::decode(&mut name)?;
        name.finish()?;
    } else {
        let mut key_hash = reader.read_explicit(2)?;
        key_hash.read::<oxi_ssl_asn1::OctetString<'_>>()?;
        key_hash.finish()?;
    }
    Ok(reader.finish()?)
}

/// Reads `der` as an OCSP request's `Extensions` (RFC 6960 §4.4), as
/// OpenSSL reads them: an empty list, a critical flag written out as FALSE
/// and an identifier given twice all pass.
fn read_request_extensions(der: &[u8]) -> Result<(), oxi_ssl_x509::Error> {
    let mut reader = oxi_ssl_asn1::Reader::new(der);
    // Each extension takes more than one byte.
    oxi_ssl_x509::Extensions::decode_list(&mut reader, der.len())?;
    Ok(reader.finish()?)
}

/// Reads a `CertificateStatus` (RFC 6066 §8): the body of TLS 1.2's
/// message and of TLS 1.3's `status_request` in a CertificateEntry (RFC
/// 9846 §4.4.2.1). It holds an OCSPResponse, which must parse, as both
/// oracles' clients require; this crate checks nothing else of it and
/// hands its DER to the caller.
///
/// # Errors
///
/// [`Error::DecodeError`] for a status type other than OCSP or bytes
/// after the response, and [`Error::BadCertificateStatusResponse`] for a
/// response that is no OCSPResponse.
pub(crate) fn read_certificate_status(data: &[u8]) -> Result<&[u8], Error> {
    let mut reader = Reader::new(data);
    if reader.u8()? != STATUS_TYPE_OCSP {
        return Err(Error::DecodeError);
    }
    let response = reader.vec24(1, 0xff_ffff)?;
    reader.finish()?;
    oxi_ssl_ocsp::OcspResponse::from_der(response)
        .map_err(|_| Error::BadCertificateStatusResponse)?;
    Ok(response)
}

/// Writes a `CertificateStatus` holding `response`.
pub(crate) fn write_certificate_status(writer: &mut Writer, response: &[u8]) {
    writer.u8(STATUS_TYPE_OCSP);
    writer.vec24(|w| w.bytes(response));
}

#[cfg(test)]
mod tests {
    use super::{
        Carrier, Extensions, REGISTRY, read_certificate_status, read_client_shares, read_protocols,
        read_server_name, read_status_request,
    };
    use crate::Error;

    #[test]
    fn registry_codes_are_sorted_and_unique() {
        for pair in REGISTRY.windows(2) {
            assert!(pair[0].0 < pair[1].0, "{:?}", pair);
        }
    }

    #[test]
    fn a_duplicate_extension_is_refused() {
        let block = [0, 43, 0, 0, 0, 43, 0, 0];
        assert_eq!(
            Extensions::parse(&block, Carrier::ClientHello).err(),
            Some(Error::DuplicateExtension)
        );
    }

    #[test]
    fn a_known_extension_in_the_wrong_message_is_refused() {
        // signature_algorithms in EncryptedExtensions.
        let block = [0, 13, 0, 4, 0, 2, 8, 7];
        assert_eq!(
            Extensions::parse(&block, Carrier::EncryptedExtensions).err(),
            Some(Error::MisplacedExtension)
        );
        // A TLS 1.2 extension in a ServerHello.
        let block = [0, 23, 0, 0];
        assert_eq!(
            Extensions::parse(&block, Carrier::ServerHello).err(),
            Some(Error::MisplacedExtension)
        );
    }

    #[test]
    fn unknown_and_grease_extensions_pass_in_a_client_hello() {
        let block = [0x0a, 0x0a, 0, 0, 0x12, 0x34, 0, 1, 9];
        let extensions = Extensions::parse(&block, Carrier::ClientHello).expect("passes");
        assert_eq!(extensions.get(0x1234), Some(&[9][..]));
    }

    #[test]
    fn an_unoffered_extension_is_unsolicited() {
        let block = [0, 16, 0, 0];
        let extensions = Extensions::parse(&block, Carrier::EncryptedExtensions).expect("parses");
        assert_eq!(
            extensions.check_offered(&[0, 10], &[]),
            Err(Error::UnsolicitedExtension)
        );
        assert_eq!(extensions.check_offered(&[16], &[]), Ok(()));
    }

    #[test]
    fn a_truncated_entry_is_a_decode_error() {
        let block = [0, 43, 0, 5, 1];
        assert_eq!(
            Extensions::parse(&block, Carrier::ClientHello).err(),
            Some(Error::DecodeError)
        );
    }

    #[test]
    fn key_shares_alpn_and_server_names_read_strictly() {
        let shares = [0, 6, 0, 29, 0, 2, 1, 2];
        let entries = read_client_shares(&shares).expect("one share");
        assert_eq!(
            (entries[0].group, entries[0].key_exchange),
            (29, &[1, 2][..])
        );
        assert_eq!(
            read_client_shares(&[0, 6, 0, 29, 0, 0, 0, 0]).err(),
            Some(Error::DecodeError)
        );
        assert_eq!(read_protocols(&[0, 3, 2, b'h', b'2']), Ok(vec![&b"h2"[..]]));
        assert_eq!(read_protocols(&[0, 1, 0]).err(), Some(Error::DecodeError));
        let sni = [0, 6, 0, 0, 3, b'a', b'.', b'b'];
        assert_eq!(read_server_name(&sni), Ok(Some(&b"a.b"[..])));
    }

    /// A `status_request` for OCSP with `responders`, each a vector of its
    /// own, and `extensions`.
    fn status_request(responders: &[&[u8]], extensions: &[u8]) -> Vec<u8> {
        let mut list = Vec::new();
        for responder in responders {
            list.extend(u16::try_from(responder.len()).expect("short").to_be_bytes());
            list.extend_from_slice(responder);
        }
        let mut data = alloc::vec![1];
        data.extend(u16::try_from(list.len()).expect("short").to_be_bytes());
        data.extend(list);
        data.extend(
            u16::try_from(extensions.len())
                .expect("short")
                .to_be_bytes(),
        );
        data.extend_from_slice(extensions);
        data
    }

    #[test]
    fn status_requests_and_certificate_statuses_read_strictly() {
        // What both oracles' servers answer: a ResponderID by name or by
        // key hash, and request extensions that are none, an empty list,
        // or Extensions as OpenSSL reads them, with an explicit FALSE or an
        // identifier twice.
        let extension: &[u8] = &[0x30, 8, 6, 3, 0x55, 4, 3, 4, 1, 0];
        let twice = [&[0x30, 20][..], extension, extension].concat();
        let critical_false = [0x30, 13, 0x30, 11, 6, 3, 0x55, 4, 3, 1, 1, 0, 4, 1, 0];
        for (responders, extensions) in [
            (&[][..], &[][..]),
            (&[], &[0x30, 0][..]),
            (&[], &[&[0x30, 10][..], extension].concat()),
            (&[], &twice),
            (&[], &critical_false),
            (&[&[0xa2, 2, 4, 0][..], &[0xa1, 2, 0x30, 0]], &[]),
        ] {
            let data = status_request(responders, extensions);
            assert_eq!(read_status_request(&data), Ok(true), "{data:02x?}");
        }
        assert_eq!(read_status_request(&[2, 0, 0]), Ok(false));
        // What both answer with decode_error: a ResponderID or extensions
        // that are not that DER, or have bytes after it.
        for (responders, extensions) in [
            (&[&[7, 7][..]][..], &[][..]),
            (&[&[0xa2, 2, 4, 0, 0xff][..]], &[]),
            (&[&[0xa0, 2, 4, 0][..]], &[]),
            (&[&[0xa2, 1, 4, 0][..]], &[]),
            (&[], &[9][..]),
            (&[], &[0x30, 0x82, 0xff]),
            (&[], &[0x30, 2, 0x82, 0xff]),
            (&[], &[0x30, 0, 0, 0]),
            (&[], &[0x30, 2, 5, 0]),
        ] {
            let data = status_request(responders, extensions);
            assert_eq!(
                read_status_request(&data),
                Err(Error::DecodeError),
                "{data:02x?}"
            );
        }
        for bad in [
            &[1, 0, 0, 0][..],
            &[1, 0, 2, 0, 0, 0, 0],
            &[1, 0, 0, 0, 0, 0],
            &[],
        ] {
            assert_eq!(read_status_request(bad), Err(Error::DecodeError), "{bad:?}");
        }
        let try_later = crate::test_support::TRY_LATER;
        let mut status = alloc::vec![1, 0, 0, 5];
        status.extend_from_slice(try_later);
        assert_eq!(read_certificate_status(&status), Ok(try_later));
        for bad in [
            &[2, 0, 0, 2, 0x30, 0][..],
            &[1, 0, 0, 0],
            &[1, 0, 0, 3, 0x30, 0],
            &[1, 0, 0, 1, 0x30, 0],
        ] {
            assert_eq!(
                read_certificate_status(bad),
                Err(Error::DecodeError),
                "{bad:?}"
            );
        }
        // Bytes that are no OCSPResponse, as both oracles' clients refuse.
        assert_eq!(
            read_certificate_status(&[1, 0, 0, 2, 0x30, 0]),
            Err(Error::BadCertificateStatusResponse)
        );
    }
}
