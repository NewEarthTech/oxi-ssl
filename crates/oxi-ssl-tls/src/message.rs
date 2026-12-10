//! The handshake messages of RFC 9846 §4 as typed values with a strict
//! codec (§3, Appendix B.3).
//!
//! Each `decode` reads one message body and refuses bytes after its last
//! field, any length out of range, and an extension block that breaks the
//! rules of [`Extensions::parse`]. The `encode` functions write a whole
//! handshake message, header included.

use alloc::vec::Vec;

use crate::Error;
use crate::codec::{CodeSet, Reader, U16List, Writer};
use crate::extension::{Carrier, Extensions};

/// Handshake message types (§4, Appendix B.3).
pub(crate) mod kind {
    /// TLS 1.2's HelloRequest (RFC 5246 §7.4.1.1).
    pub(crate) const HELLO_REQUEST: u8 = 0;
    pub(crate) const CLIENT_HELLO: u8 = 1;
    pub(crate) const SERVER_HELLO: u8 = 2;
    pub(crate) const NEW_SESSION_TICKET: u8 = 4;
    pub(crate) const END_OF_EARLY_DATA: u8 = 5;
    pub(crate) const ENCRYPTED_EXTENSIONS: u8 = 8;
    pub(crate) const CERTIFICATE: u8 = 11;
    /// TLS 1.2's ServerKeyExchange (RFC 5246 §7.4.3).
    pub(crate) const SERVER_KEY_EXCHANGE: u8 = 12;
    pub(crate) const CERTIFICATE_REQUEST: u8 = 13;
    /// TLS 1.2's ServerHelloDone (RFC 5246 §7.4.5).
    pub(crate) const SERVER_HELLO_DONE: u8 = 14;
    /// TLS 1.2's CertificateStatus (RFC 6066 §8).
    pub(crate) const CERTIFICATE_STATUS: u8 = 22;
    pub(crate) const CERTIFICATE_VERIFY: u8 = 15;
    /// TLS 1.2's ClientKeyExchange (RFC 5246 §7.4.7).
    pub(crate) const CLIENT_KEY_EXCHANGE: u8 = 16;
    pub(crate) const FINISHED: u8 = 20;
    pub(crate) const KEY_UPDATE: u8 = 24;
}

/// The `legacy_version` of every TLS 1.3 hello: TLS 1.2.
pub(crate) const LEGACY_HELLO_VERSION: u16 = 0x0303;

/// `ServerHello.random` of a HelloRetryRequest: SHA-256 of
/// "HelloRetryRequest" (§4.2.3).
pub(crate) const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// The last eight bytes of `ServerHello.random` from a TLS 1.3 server that
/// negotiates TLS 1.2 (`...01`) or TLS 1.1 and below (`...00`) (§4.2.3).
pub(crate) const DOWNGRADE_SENTINELS: [[u8; 8]; 2] = [
    [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01],
    [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00],
];

/// Writes one handshake message: its type, its 24-bit length, and the body
/// `body` writes.
pub(crate) fn encode(msg_type: u8, body: impl FnOnce(&mut Writer)) -> Result<Vec<u8>, Error> {
    let mut writer = Writer::new();
    writer.u8(msg_type);
    writer.vec24(body);
    writer.finish()
}

/// A ClientHello (§4.2.2).
///
/// TLS 1.3 negotiates the version in `supported_versions` alone (§4.3.1);
/// `legacy_version` decides only a TLS 1.2 negotiation without that
/// extension (§4.3.1, RFC 5246 Appendix E.1).
#[derive(Clone, Debug)]
pub(crate) struct ClientHello<'a> {
    pub(crate) legacy_version: u16,
    pub(crate) random: [u8; 32],
    pub(crate) session_id: &'a [u8],
    pub(crate) cipher_suites: U16List<'a>,
    pub(crate) compression_methods: &'a [u8],
    /// `None` when no extension block follows the compression methods, as
    /// in a ClientHello from before TLS 1.2.
    pub(crate) extensions: Option<Extensions<'a>>,
}

impl<'a> ClientHello<'a> {
    pub(crate) fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let legacy_version = reader.u16()?;
        let random = *reader.array::<32>()?;
        let session_id = reader.vec8(0, 32)?;
        let cipher_suites = reader.u16_list(2, 0xfffe)?;
        let compression_methods = reader.vec8(1, 0xff)?;
        let extensions = if reader.is_empty() {
            None
        } else {
            let block = reader.vec16(7, 0xffff)?;
            Some(Extensions::parse(block, Carrier::ClientHello)?)
        };
        reader.finish()?;
        Ok(Self {
            legacy_version,
            random,
            session_id,
            cipher_suites,
            compression_methods,
            extensions,
        })
    }
}

/// A ServerHello or a HelloRetryRequest (§4.2.3, §4.2.4).
///
/// A TLS 1.3 client ignores `legacy_version` (§4.3.1); a TLS 1.2
/// ServerHello, which carries no `supported_versions`, names its version
/// there. Its extensions are checked against the TLS 1.3 table only when
/// it carries `supported_versions` or is a HelloRetryRequest: TLS 1.2 has
/// no such table, and a TLS 1.2 ServerHello carries the TLS 1.2-only
/// extensions it answers.
#[derive(Clone, Debug)]
pub(crate) struct ServerHello<'a> {
    pub(crate) legacy_version: u16,
    pub(crate) random: [u8; 32],
    pub(crate) session_id_echo: &'a [u8],
    pub(crate) cipher_suite: u16,
    pub(crate) compression_method: u8,
    /// `None` when no extension block follows, as from a TLS 1.2 server.
    pub(crate) extensions: Option<Extensions<'a>>,
}

impl<'a> ServerHello<'a> {
    pub(crate) fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let legacy_version = reader.u16()?;
        let random = *reader.array::<32>()?;
        let session_id_echo = reader.vec8(0, 32)?;
        let cipher_suite = reader.u16()?;
        let compression_method = reader.u8()?;
        let carrier = if random == HELLO_RETRY_RANDOM {
            Carrier::HelloRetryRequest
        } else {
            Carrier::ServerHello
        };
        let extensions = if reader.is_empty() {
            None
        } else {
            let block = reader.vec16(0, 0xffff)?;
            let extensions = Extensions::parse(block, Carrier::Tls12ServerHello)?;
            if carrier == Carrier::HelloRetryRequest
                || extensions.contains(crate::extension::SUPPORTED_VERSIONS)
            {
                extensions.check_carrier(carrier)?;
            }
            Some(extensions)
        };
        reader.finish()?;
        Ok(Self {
            legacy_version,
            random,
            session_id_echo,
            cipher_suite,
            compression_method,
            extensions,
        })
    }

    pub(crate) fn is_hello_retry_request(&self) -> bool {
        self.random == HELLO_RETRY_RANDOM
    }
}

/// Writes a ServerHello or HelloRetryRequest with the extensions
/// `extensions` writes.
pub(crate) fn encode_server_hello(
    random: &[u8; 32],
    session_id_echo: &[u8],
    cipher_suite: u16,
    extensions: impl FnOnce(&mut Writer),
) -> Result<Vec<u8>, Error> {
    encode(kind::SERVER_HELLO, |w| {
        w.u16(LEGACY_HELLO_VERSION);
        w.bytes(random);
        w.vec8(|w| w.bytes(session_id_echo));
        w.u16(cipher_suite);
        w.u8(0);
        w.vec16(extensions);
    })
}

/// Reads EncryptedExtensions (§4.4.1).
pub(crate) fn decode_encrypted_extensions(body: &[u8]) -> Result<Extensions<'_>, Error> {
    let mut reader = Reader::new(body);
    let block = reader.vec16(0, 0xffff)?;
    reader.finish()?;
    Extensions::parse(block, Carrier::EncryptedExtensions)
}

/// A CertificateRequest (§4.4.2).
#[derive(Clone, Debug)]
pub(crate) struct CertificateRequest<'a> {
    pub(crate) context: &'a [u8],
    pub(crate) extensions: Extensions<'a>,
}

impl<'a> CertificateRequest<'a> {
    pub(crate) fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let context = reader.vec8(0, 0xff)?;
        let block = reader.vec16(0, 0xffff)?;
        reader.finish()?;
        Ok(Self {
            context,
            extensions: Extensions::parse(block, Carrier::CertificateRequest)?,
        })
    }
}

/// One entry of a Certificate message: a certificate's DER and its
/// extensions.
#[derive(Clone, Debug)]
pub(crate) struct CertificateEntry<'a> {
    pub(crate) cert_data: &'a [u8],
    pub(crate) extensions: Extensions<'a>,
}

/// A Certificate message (§4.5.1).
#[derive(Clone, Debug)]
pub(crate) struct CertificateMessage<'a> {
    pub(crate) context: &'a [u8],
    pub(crate) entries: Vec<CertificateEntry<'a>>,
}

impl<'a> CertificateMessage<'a> {
    pub(crate) fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let context = reader.vec8(0, 0xff)?;
        let mut list = Reader::new(reader.vec24(0, 0xff_ffff)?);
        reader.finish()?;
        let mut entries = Vec::new();
        let mut seen = CodeSet::new();
        while !list.is_empty() {
            let cert_data = list.vec24(1, 0xff_ffff)?;
            let block = list.vec16(0, 0xffff)?;
            entries.push(CertificateEntry {
                cert_data,
                extensions: Extensions::parse_with(block, Carrier::Certificate, &mut seen)?,
            });
        }
        Ok(Self { context, entries })
    }
}

/// Writes a Certificate message with `context`, empty but in
/// post-handshake authentication. The entry of the certificate at index
/// `i` carries `status_request` with `ocsp[i]`'s OCSP response when there
/// is one (§4.4.2.1), and every other entry no extension.
///
/// # Errors
///
/// [`Error::InvalidConfig`] for a response that does not fit an extension.
pub(crate) fn encode_certificate<'c>(
    context: &[u8],
    chain: impl IntoIterator<Item = &'c [u8]>,
    ocsp: &[Option<Vec<u8>>],
) -> Result<Vec<u8>, Error> {
    encode(kind::CERTIFICATE, |w| {
        w.vec8(|w| w.bytes(context));
        w.vec24(|w| {
            for (index, der) in chain.into_iter().enumerate() {
                w.vec24(|w| w.bytes(der));
                w.vec16(|w| {
                    if let Some(Some(response)) = ocsp.get(index) {
                        crate::extension::write(w, crate::extension::STATUS_REQUEST, |w| {
                            crate::extension::write_certificate_status(w, response);
                        });
                    }
                });
            }
        });
    })
}

/// A CertificateVerify (§4.5.2).
#[derive(Clone, Copy, Debug)]
pub(crate) struct CertificateVerify<'a> {
    pub(crate) scheme: u16,
    pub(crate) signature: &'a [u8],
}

impl<'a> CertificateVerify<'a> {
    pub(crate) fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let scheme = reader.u16()?;
        let signature = reader.vec16(0, 0xffff)?;
        reader.finish()?;
        Ok(Self { scheme, signature })
    }
}

pub(crate) fn encode_certificate_verify(scheme: u16, signature: &[u8]) -> Result<Vec<u8>, Error> {
    encode(kind::CERTIFICATE_VERIFY, |w| {
        w.u16(scheme);
        w.vec16(|w| w.bytes(signature));
    })
}

pub(crate) fn encode_finished(verify_data: &[u8]) -> Result<Vec<u8>, Error> {
    encode(kind::FINISHED, |w| w.bytes(verify_data))
}

/// `KeyUpdate.request_update` (§4.7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyUpdateRequest {
    NotRequested,
    Requested,
}

pub(crate) fn decode_key_update(body: &[u8]) -> Result<KeyUpdateRequest, Error> {
    let mut reader = Reader::new(body);
    let request = match reader.u8()? {
        0 => KeyUpdateRequest::NotRequested,
        1 => KeyUpdateRequest::Requested,
        _ => return Err(Error::IllegalParameter),
    };
    reader.finish()?;
    Ok(request)
}

pub(crate) fn encode_key_update(request: KeyUpdateRequest) -> Result<Vec<u8>, Error> {
    encode(kind::KEY_UPDATE, |w| {
        w.u8(match request {
            KeyUpdateRequest::NotRequested => 0,
            KeyUpdateRequest::Requested => 1,
        });
    })
}

/// Writes a CertificateRequest (§4.4.2) asking for a certificate that
/// signs with one of `schemes`, issued under one of `authorities` (DER
/// names) when there are any.
pub(crate) fn encode_certificate_request(
    context: &[u8],
    schemes: impl IntoIterator<Item = u16>,
    authorities: &[Vec<u8>],
) -> Result<Vec<u8>, Error> {
    encode(kind::CERTIFICATE_REQUEST, |w| {
        w.vec8(|w| w.bytes(context));
        w.vec16(|w| {
            crate::extension::write(w, crate::extension::SIGNATURE_ALGORITHMS, |w| {
                crate::extension::write_u16_list(w, schemes);
            });
            if !authorities.is_empty() {
                crate::extension::write(w, crate::extension::CERTIFICATE_AUTHORITIES, |w| {
                    crate::extension::write_authorities(w, authorities);
                });
            }
        });
    })
}

/// The names of a CertificateRequest's `certificate_authorities`, when it
/// has the extension. An empty list, which RFC 9846 §4.2.4 does not allow,
/// is taken as none: OpenSSL's server sends one under `-no_ca_names`, and
/// its client takes it.
///
/// # Errors
///
/// [`Error::DecodeError`] when the extension does not parse.
pub(crate) fn requested_authorities(
    request: &CertificateRequest<'_>,
) -> Result<Option<Vec<Vec<u8>>>, Error> {
    request
        .extensions
        .get(crate::extension::CERTIFICATE_AUTHORITIES)
        .map(read_authorities_extension)
        .transpose()
}

/// The names a `certificate_authorities` extension's data lists (RFC 9846
/// §4.2.4), in a CertificateRequest or a ClientHello alike: each a Name as
/// both oracles read one, the list no longer than its length allows,
/// nothing after it. An empty list reads as no names.
///
/// # Errors
///
/// [`Error::DecodeError`] when the data does not parse.
pub(crate) fn read_authorities_extension(data: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let mut reader = Reader::new(data);
    let list = Reader::new(reader.vec16(0, 0xffff)?);
    reader.finish()?;
    crate::extension::read_authorities(list)
}

/// EndOfEarlyData (§4.6), which has an empty body.
pub(crate) fn encode_end_of_early_data() -> Result<Vec<u8>, Error> {
    encode(kind::END_OF_EARLY_DATA, |_| {})
}

/// A NewSessionTicket (§4.7.1).
#[derive(Clone, Copy, Debug)]
pub(crate) struct NewSessionTicket<'a> {
    pub(crate) lifetime: u32,
    pub(crate) age_add: u32,
    pub(crate) nonce: &'a [u8],
    pub(crate) ticket: &'a [u8],
    /// The `early_data` extension's `max_early_data_size`, if present.
    pub(crate) max_early_data: Option<u32>,
}

impl<'a> NewSessionTicket<'a> {
    /// Reads a NewSessionTicket. Extensions this crate does not know are
    /// passed over (§4.7.1); `early_data` must hold four bytes.
    pub(crate) fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let lifetime = reader.u32()?;
        let age_add = reader.u32()?;
        let nonce = reader.vec8(0, 0xff)?;
        let ticket = reader.vec16(1, 0xffff)?;
        let block = reader.vec16(0, 0xffff)?;
        reader.finish()?;
        let extensions = Extensions::parse(block, Carrier::NewSessionTicket)?;
        let max_early_data = extensions
            .get(crate::extension::EARLY_DATA)
            .map(|data| {
                let mut reader = Reader::new(data);
                let size = reader.u32()?;
                reader.finish()?;
                Ok(size)
            })
            .transpose()?;
        Ok(Self {
            lifetime,
            age_add,
            nonce,
            ticket,
            max_early_data,
        })
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, Error> {
        encode(kind::NEW_SESSION_TICKET, |w| {
            w.u32(self.lifetime);
            w.u32(self.age_add);
            w.vec8(|w| w.bytes(self.nonce));
            w.vec16(|w| w.bytes(self.ticket));
            w.vec16(|w| {
                if let Some(size) = self.max_early_data {
                    crate::extension::write(w, crate::extension::EARLY_DATA, |w| w.u32(size));
                }
            });
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CertificateMessage, ClientHello, KeyUpdateRequest, ServerHello, decode_key_update,
        encode_certificate, encode_key_update, encode_server_hello,
    };
    use crate::Error;

    #[test]
    fn a_server_hello_round_trips() {
        let message = encode_server_hello(&[9; 32], &[1, 2], 0x1301, |w| {
            crate::extension::write(w, 43, |w| w.u16(0x0304));
        })
        .expect("encodes");
        let hello = ServerHello::decode(&message[4..]).expect("decodes");
        assert_eq!(message[4..6], [3, 3], "legacy_version");
        assert_eq!(hello.session_id_echo, [1, 2]);
        assert_eq!(hello.cipher_suite, 0x1301);
        assert!(!hello.is_hello_retry_request());
        let extensions = hello.extensions.expect("a block");
        assert_eq!(extensions.get(43), Some(&[3, 4][..]));
    }

    #[test]
    fn a_server_hello_with_trailing_bytes_is_a_decode_error() {
        let mut message = encode_server_hello(&[9; 32], &[], 0x1301, |_| {}).expect("encodes");
        message.push(0);
        assert_eq!(
            ServerHello::decode(&message[4..]).err(),
            Some(Error::DecodeError)
        );
    }

    #[test]
    fn a_client_hello_session_id_over_32_bytes_is_a_decode_error() {
        let mut body = vec![3, 3];
        body.extend([0; 32]);
        body.push(33);
        body.extend([0; 33]);
        body.extend([0, 2, 0x13, 0x01, 1, 0]);
        assert_eq!(ClientHello::decode(&body).err(), Some(Error::DecodeError));
    }

    #[test]
    fn certificates_round_trip_and_an_empty_entry_is_refused() {
        let message = encode_certificate(&[], [&b"one"[..], b"two"], &[]).expect("encodes");
        let decoded = CertificateMessage::decode(&message[4..]).expect("decodes");
        let entries: Vec<&[u8]> = decoded.entries.iter().map(|e| e.cert_data).collect();
        assert_eq!(entries, [&b"one"[..], b"two"]);
        assert!(
            decoded
                .entries
                .iter()
                .all(|e| e.extensions.last().is_none())
        );
        let empty_entry = [0, 0, 0, 5, 0, 0, 0, 0, 0];
        assert_eq!(
            CertificateMessage::decode(&empty_entry).err(),
            Some(Error::DecodeError)
        );
    }

    #[test]
    fn an_entry_staples_its_own_response_and_one_too_long_does_not_encode() {
        let ocsp = [None, Some(alloc::vec![0x30, 3, 1, 2, 3])];
        let message = encode_certificate(&[], [&b"one"[..], b"two"], &ocsp).expect("encodes");
        let decoded = CertificateMessage::decode(&message[4..]).expect("decodes");
        assert_eq!(decoded.entries[0].extensions.get(5), None);
        assert_eq!(
            decoded.entries[1].extensions.get(5),
            Some(&[1, 0, 0, 5, 0x30, 3, 1, 2, 3][..])
        );
        // The largest response an entry's extension block holds, and one
        // byte more.
        let fits = [Some(alloc::vec![0; 0xffff - 8])];
        assert!(encode_certificate(&[], [&b"one"[..]], &fits).is_ok());
        let over = [Some(alloc::vec![0; 0xffff - 7])];
        assert_eq!(
            encode_certificate(&[], [&b"one"[..]], &over).err(),
            Some(Error::InvalidConfig)
        );
    }

    #[test]
    fn each_certificate_entry_is_checked_for_duplicates_on_its_own() {
        // Entries holding the same extension type each, and one entry
        // holding it twice. status_request (5) may sit in a Certificate.
        let entry = |extensions: &[u8]| {
            let mut entry = alloc::vec![0, 0, 1, 0x30];
            entry.extend(u16::try_from(extensions.len()).expect("fits").to_be_bytes());
            entry.extend_from_slice(extensions);
            entry
        };
        let certificate = |entries: &[Vec<u8>]| {
            let list = entries.concat();
            let mut body = alloc::vec![0];
            body.extend(&u32::try_from(list.len()).expect("fits").to_be_bytes()[1..]);
            body.extend(list);
            body
        };
        let once = entry(&[0, 5, 0, 0]);
        let twice = entry(&[0, 5, 0, 0, 0, 5, 0, 0]);
        let three = certificate(&[once.clone(), once.clone(), once]);
        let decoded =
            CertificateMessage::decode(&three).expect("each entry carries status_request once");
        assert_eq!(decoded.entries.len(), 3);
        assert_eq!(
            CertificateMessage::decode(&certificate(&[entry(&[]), twice])).err(),
            Some(Error::DuplicateExtension)
        );
    }

    #[test]
    fn key_update_accepts_0_and_1_only() {
        let message = encode_key_update(KeyUpdateRequest::Requested).expect("encodes");
        assert_eq!(message, [24, 0, 0, 1, 1]);
        assert_eq!(decode_key_update(&[0]), Ok(KeyUpdateRequest::NotRequested));
        assert_eq!(decode_key_update(&[2]), Err(Error::IllegalParameter));
        assert_eq!(decode_key_update(&[1, 0]), Err(Error::DecodeError));
    }
}
