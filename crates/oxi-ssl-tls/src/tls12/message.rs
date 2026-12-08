//! The TLS 1.2 handshake messages TLS 1.3 does not share (RFC 5246 §7.4,
//! RFC 8422 §5), with the same strict codec: every length in range and no
//! byte after the last field.

use alloc::vec::Vec;

use crate::codec::{Reader, U16List, Writer};
use crate::extension::{
    MAX_CERTIFICATE_STATUS_LEN, read_certificate_status, write_certificate_status,
};
use crate::message::{encode, kind};
use crate::{Error, Tls12KeyExchange};

/// `ECCurveType.named_curve` (RFC 8422 §5.4), the only curve type left.
const NAMED_CURVE: u8 = 3;

/// `ClientCertificateType` values (RFC 5246 §7.4.4, RFC 8422 §5.5).
pub(crate) const RSA_SIGN: u8 = 1;
pub(crate) const ECDSA_SIGN: u8 = 64;

/// A TLS 1.2 Certificate (RFC 5246 §7.4.2): the chain's DER encodings,
/// end-entity first, with no context and no extensions.
pub(crate) fn decode_certificate(body: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut reader = Reader::new(body);
    let mut list = Reader::new(reader.vec24(0, 0xff_ffff)?);
    reader.finish()?;
    let mut chain = Vec::new();
    while !list.is_empty() {
        chain.push(list.vec24(1, 0xff_ffff)?);
    }
    Ok(chain)
}

pub(crate) fn encode_certificate<'c>(
    chain: impl IntoIterator<Item = &'c [u8]>,
) -> Result<Vec<u8>, Error> {
    encode(kind::CERTIFICATE, |w| {
        w.vec24(|w| {
            for der in chain {
                w.vec24(|w| w.bytes(der));
            }
        });
    })
}

/// A CertificateStatus (RFC 6066 §8): the OCSP response that follows the
/// server's Certificate.
///
/// # Errors
///
/// [`Error::HandshakeMessageTooLarge`] for a body over 16 KiB, which both
/// oracles' clients refuse with `illegal_parameter`
/// ([`MAX_CERTIFICATE_STATUS_LEN`]), and [`Error::DecodeError`] for one
/// that does not parse.
pub(crate) fn decode_certificate_status(body: &[u8]) -> Result<&[u8], Error> {
    if body.len() > MAX_CERTIFICATE_STATUS_LEN {
        return Err(Error::HandshakeMessageTooLarge);
    }
    read_certificate_status(body)
}

/// Writes a CertificateStatus holding `response`.
pub(crate) fn encode_certificate_status(response: &[u8]) -> Result<Vec<u8>, Error> {
    encode(kind::CERTIFICATE_STATUS, |w| {
        write_certificate_status(w, response);
    })
}

/// The ECDHE ServerKeyExchange (RFC 8422 §5.4): the group and share,
/// and the signature over the randoms and those parameters.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ServerKeyExchange<'a> {
    pub(crate) group: u16,
    pub(crate) public: &'a [u8],
    /// `ServerECDHParams` as it arrived, which the signature covers.
    pub(crate) params: &'a [u8],
    pub(crate) scheme: u16,
    pub(crate) signature: &'a [u8],
}

impl<'a> ServerKeyExchange<'a> {
    /// Reads a ServerKeyExchange.
    ///
    /// # Errors
    ///
    /// [`Error::DecodeError`] when it does not parse, and
    /// [`Error::IllegalParameter`] for a curve type other than
    /// `named_curve`.
    pub(crate) fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let curve_type = reader.u8()?;
        if curve_type != NAMED_CURVE {
            return Err(Error::IllegalParameter);
        }
        let group = reader.u16()?;
        let public = reader.vec8(1, 0xff)?;
        let params = &body[..4 + public.len()];
        let scheme = reader.u16()?;
        let signature = reader.vec16(0, 0xffff)?;
        reader.finish()?;
        Ok(Self {
            group,
            public,
            params,
            scheme,
            signature,
        })
    }
}

/// `ServerDHParams` (RFC 5246 §7.4.3): the prime, the generator, and the
/// server's public value, each big-endian with a two-byte length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DhParams<'a> {
    pub(crate) p: &'a [u8],
    pub(crate) g: &'a [u8],
    pub(crate) ys: &'a [u8],
}

impl<'a> DhParams<'a> {
    fn read(reader: &mut Reader<'a>) -> Result<Self, Error> {
        Ok(Self {
            p: reader.vec16(1, 0xffff)?,
            g: reader.vec16(1, 0xffff)?,
            ys: reader.vec16(1, 0xffff)?,
        })
    }

    fn write(&self, writer: &mut Writer) {
        writer.vec16(|w| w.bytes(self.p));
        writer.vec16(|w| w.bytes(self.g));
        writer.vec16(|w| w.bytes(self.ys));
    }

    /// The encoded `ServerDHParams`, which the server signs.
    pub(crate) fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut writer = Writer::new();
        self.write(&mut writer);
        writer.finish()
    }
}

/// The ServerKeyExchange of DHE_RSA (RFC 5246 §7.4.3): `ServerDHParams`,
/// then the scheme and the signature over both randoms and the params.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DheServerKeyExchange<'a> {
    pub(crate) dh: DhParams<'a>,
    /// `ServerDHParams` as it arrived, which the signature covers.
    pub(crate) params: &'a [u8],
    pub(crate) scheme: u16,
    pub(crate) signature: &'a [u8],
}

impl<'a> DheServerKeyExchange<'a> {
    /// Reads a DHE_RSA ServerKeyExchange.
    ///
    /// # Errors
    ///
    /// [`Error::DecodeError`] when it does not parse.
    pub(crate) fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let dh = DhParams::read(&mut reader)?;
        let params = &body[..6 + dh.p.len() + dh.g.len() + dh.ys.len()];
        let scheme = reader.u16()?;
        let signature = reader.vec16(0, 0xffff)?;
        reader.finish()?;
        Ok(Self {
            dh,
            params,
            scheme,
            signature,
        })
    }
}

/// `ServerECDHParams` for `group` and `public`.
pub(crate) fn encode_ecdh_params(group: u16, public: &[u8]) -> Result<Vec<u8>, Error> {
    let mut writer = Writer::new();
    writer.u8(NAMED_CURVE);
    writer.u16(group);
    writer.vec8(|w| w.bytes(public));
    writer.finish()
}

pub(crate) fn encode_server_key_exchange(
    params: &[u8],
    scheme: u16,
    signature: &[u8],
) -> Result<Vec<u8>, Error> {
    encode(kind::SERVER_KEY_EXCHANGE, |w| {
        w.bytes(params);
        w.u16(scheme);
        w.vec16(|w| w.bytes(signature));
    })
}

/// A TLS 1.2 CertificateRequest (RFC 5246 §7.4.4): the certificate types
/// and signature schemes the server takes. The authorities it names are
/// read and passed over.
#[derive(Clone, Debug)]
pub(crate) struct CertificateRequest12<'a> {
    pub(crate) certificate_types: &'a [u8],
    pub(crate) schemes: U16List<'a>,
    /// The DER names of the authorities it lists.
    pub(crate) authorities: Vec<Vec<u8>>,
}

impl<'a> CertificateRequest12<'a> {
    pub(crate) fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let certificate_types = reader.vec8(1, 0xff)?;
        let schemes = reader.u16_list(2, 0xfffe)?;
        let authorities = Reader::new(reader.vec16(0, 0xffff)?);
        reader.finish()?;
        Ok(Self {
            certificate_types,
            schemes,
            authorities: crate::extension::read_authorities(authorities)?,
        })
    }
}

pub(crate) fn encode_certificate_request(
    certificate_types: &[u8],
    schemes: impl IntoIterator<Item = u16>,
    authorities: &[Vec<u8>],
) -> Result<Vec<u8>, Error> {
    encode(kind::CERTIFICATE_REQUEST, |w| {
        w.vec8(|w| w.bytes(certificate_types));
        crate::extension::write_u16_list(w, schemes);
        crate::extension::write_authorities(w, authorities);
    })
}

/// A ClientKeyExchange of any of the key exchanges here: the PSK identity
/// of a pre-shared-key suite (RFC 4279 §2), then the client's ECDHE share
/// (RFC 8422 §5.7, RFC 5489 §2), its DH public value (RFC 5246 §7.4.7.2,
/// RFC 4279 §3), or its encrypted pre-master secret (RFC 5246 §7.4.7.1,
/// RFC 4279 §4), or nothing more for PSK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClientKeyExchange<'a> {
    pub(crate) psk_identity: Option<&'a [u8]>,
    /// The ECDHE share, the DH public value, or the encrypted pre-master
    /// secret; empty for PSK.
    pub(crate) exchange: &'a [u8],
}

impl<'a> ClientKeyExchange<'a> {
    /// Reads a ClientKeyExchange of key exchange `kx`.
    ///
    /// # Errors
    ///
    /// [`Error::DecodeError`] when it does not parse.
    pub(crate) fn decode(kx: Tls12KeyExchange, body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let psk_identity = if kx.uses_psk() {
            Some(reader.vec16(0, 0xffff)?)
        } else {
            None
        };
        let exchange = if kx.uses_ecdhe() {
            reader.vec8(1, 0xff)?
        } else if kx.uses_dhe() {
            reader.vec16(1, 0xffff)?
        } else if kx.uses_rsa_encryption() {
            reader.vec16(0, 0xffff)?
        } else {
            &[]
        };
        reader.finish()?;
        Ok(Self {
            psk_identity,
            exchange,
        })
    }

    pub(crate) fn encode(&self, kx: Tls12KeyExchange) -> Result<Vec<u8>, Error> {
        encode(kind::CLIENT_KEY_EXCHANGE, |w| {
            if let Some(identity) = self.psk_identity {
                w.vec16(|w| w.bytes(identity));
            }
            if kx.uses_ecdhe() {
                w.vec8(|w| w.bytes(self.exchange));
            } else if kx.uses_dhe() || kx.uses_rsa_encryption() {
                w.vec16(|w| w.bytes(self.exchange));
            }
        })
    }
}

/// The ServerKeyExchange of a pre-shared-key suite: the PSK identity hint
/// (RFC 4279 §2), and after it, unsigned, `ServerECDHParams` for ECDHE_PSK
/// (RFC 5489 §2) or `ServerDHParams` for DHE_PSK (RFC 4279 §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PskServerKeyExchange<'a> {
    pub(crate) hint: &'a [u8],
    /// The group and the server's share, for ECDHE_PSK.
    pub(crate) ecdhe: Option<(u16, &'a [u8])>,
    /// The server's DH parameters and public value, for DHE_PSK.
    pub(crate) dhe: Option<DhParams<'a>>,
}

impl<'a> PskServerKeyExchange<'a> {
    /// Reads the ServerKeyExchange of a suite with key exchange `kx`, a
    /// pre-shared-key one.
    ///
    /// # Errors
    ///
    /// [`Error::DecodeError`] when it does not parse, and
    /// [`Error::IllegalParameter`] for a curve type other than
    /// `named_curve`.
    pub(crate) fn decode(kx: Tls12KeyExchange, body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let hint = reader.vec16(0, 0xffff)?;
        let ecdhe = if kx.uses_ecdhe() {
            if reader.u8()? != NAMED_CURVE {
                return Err(Error::IllegalParameter);
            }
            let group = reader.u16()?;
            Some((group, reader.vec8(1, 0xff)?))
        } else {
            None
        };
        let dhe = if kx.uses_dhe() {
            Some(DhParams::read(&mut reader)?)
        } else {
            None
        };
        reader.finish()?;
        Ok(Self { hint, ecdhe, dhe })
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, Error> {
        encode(kind::SERVER_KEY_EXCHANGE, |w| {
            w.vec16(|w| w.bytes(self.hint));
            if let Some((group, public)) = self.ecdhe {
                w.u8(NAMED_CURVE);
                w.u16(group);
                w.vec8(|w| w.bytes(public));
            }
            if let Some(dh) = &self.dhe {
                dh.write(w);
            }
        })
    }
}

/// A TLS 1.2 NewSessionTicket (RFC 5077 §3.3): the lifetime hint in
/// seconds, 0 for none, and the ticket, empty when the server sends none
/// after all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NewSessionTicket12<'a> {
    pub(crate) lifetime_hint: u32,
    pub(crate) ticket: &'a [u8],
}

impl<'a> NewSessionTicket12<'a> {
    pub(crate) fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let lifetime_hint = reader.u32()?;
        let ticket = reader.vec16(0, 0xffff)?;
        reader.finish()?;
        Ok(Self {
            lifetime_hint,
            ticket,
        })
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, Error> {
        encode(kind::NEW_SESSION_TICKET, |w| {
            w.u32(self.lifetime_hint);
            w.vec16(|w| w.bytes(self.ticket));
        })
    }
}

pub(crate) fn encode_server_hello_done() -> Result<Vec<u8>, Error> {
    encode(kind::SERVER_HELLO_DONE, |_| {})
}

/// Reads `renegotiation_info` (RFC 5746 §3.2): `renegotiated_connection`.
pub(crate) fn read_renegotiation_info(data: &[u8]) -> Result<&[u8], Error> {
    let mut reader = Reader::new(data);
    let connection = reader.vec8(0, 0xff)?;
    reader.finish()?;
    Ok(connection)
}

/// Reads `ec_point_formats` (RFC 8422 §5.1.2): whether it holds the
/// uncompressed format.
pub(crate) fn offers_uncompressed(data: &[u8]) -> Result<bool, Error> {
    let mut reader = Reader::new(data);
    let formats = reader.vec8(1, 0xff)?;
    reader.finish()?;
    Ok(formats.contains(&0))
}

#[cfg(test)]
mod tests {
    use super::{
        CertificateRequest12, ClientKeyExchange, DhParams, DheServerKeyExchange,
        NewSessionTicket12, PskServerKeyExchange, ServerKeyExchange, decode_certificate,
        decode_certificate_status, encode_certificate, encode_certificate_request,
        encode_certificate_status, encode_ecdh_params, encode_server_key_exchange,
        offers_uncompressed, read_renegotiation_info,
    };
    use crate::{Error, Tls12KeyExchange};

    #[test]
    fn a_server_key_exchange_round_trips_and_keeps_its_signed_params() {
        let params = encode_ecdh_params(29, &[9; 32]).expect("params");
        let message = encode_server_key_exchange(&params, 0x0403, &[1, 2, 3]).expect("encodes");
        let decoded = ServerKeyExchange::decode(&message[4..]).expect("decodes");
        assert_eq!(decoded.group, 29);
        assert_eq!(decoded.public, [9; 32]);
        assert_eq!(decoded.params, params);
        assert_eq!(
            (decoded.scheme, decoded.signature),
            (0x0403, &[1, 2, 3][..])
        );
        let mut explicit = message[4..].to_vec();
        explicit[0] = 1;
        assert_eq!(
            ServerKeyExchange::decode(&explicit).err(),
            Some(Error::IllegalParameter)
        );
        let mut trailing = message[4..].to_vec();
        trailing.push(0);
        assert_eq!(
            ServerKeyExchange::decode(&trailing).err(),
            Some(Error::DecodeError)
        );
        let empty_point = [3, 0, 29, 0, 4, 3, 0, 0];
        assert_eq!(
            ServerKeyExchange::decode(&empty_point).err(),
            Some(Error::DecodeError)
        );
    }

    #[test]
    fn certificates_round_trip_and_an_empty_one_is_refused() {
        let message = encode_certificate([&b"one"[..], b"two"]).expect("encodes");
        assert_eq!(
            decode_certificate(&message[4..]),
            Ok(vec![&b"one"[..], b"two"])
        );
        assert_eq!(decode_certificate(&[0, 0, 0]), Ok(vec![]));
        assert_eq!(
            decode_certificate(&[0, 0, 3, 0, 0, 0]).err(),
            Some(Error::DecodeError)
        );
    }

    #[test]
    fn a_certificate_request_round_trips_and_needs_a_type_and_a_scheme() {
        let message = encode_certificate_request(&[1, 64], [0x0403, 0x0804], &[]).expect("encodes");
        let decoded = CertificateRequest12::decode(&message[4..]).expect("decodes");
        assert_eq!(decoded.certificate_types, [1, 64]);
        assert_eq!(decoded.schemes.iter().collect::<Vec<_>>(), [0x0403, 0x0804]);
        for body in [&[0, 0, 2, 4, 3, 0, 0][..], &[1, 64, 0, 0, 0, 0][..]] {
            assert_eq!(
                CertificateRequest12::decode(body).err(),
                Some(Error::DecodeError)
            );
        }
        let with_authority = [1, 64, 0, 2, 4, 3, 0, 4, 0, 2, 0x30, 0];
        assert!(CertificateRequest12::decode(&with_authority).is_ok());
    }

    #[test]
    fn small_extensions_and_the_client_share_read_strictly() {
        assert_eq!(read_renegotiation_info(&[0]), Ok(&[][..]));
        assert_eq!(read_renegotiation_info(&[1, 7]), Ok(&[7][..]));
        assert_eq!(read_renegotiation_info(&[]).err(), Some(Error::DecodeError));
        assert_eq!(offers_uncompressed(&[1, 0]), Ok(true));
        assert_eq!(offers_uncompressed(&[2, 1, 2]), Ok(false));
        assert_eq!(offers_uncompressed(&[0]).err(), Some(Error::DecodeError));
        let ecdhe = |body: &'static [u8]| ClientKeyExchange::decode(Tls12KeyExchange::Ecdhe, body);
        assert_eq!(ecdhe(&[1, 5]).map(|kx| kx.exchange), Ok(&[5][..]));
        assert_eq!(ecdhe(&[0]).err(), Some(Error::DecodeError));
    }

    #[test]
    fn each_client_key_exchange_round_trips_and_reads_strictly() {
        use Tls12KeyExchange as Kx;
        for (kx, identity, exchange) in [
            (Kx::Ecdhe, None, &[4u8; 65][..]),
            (Kx::Rsa, None, &[9; 256][..]),
            (Kx::Psk, Some(&b"Client_identity"[..]), &[][..]),
            (Kx::EcdhePsk, Some(&b"id"[..]), &[7; 32][..]),
            (Kx::RsaPsk, Some(&b""[..]), &[1; 128][..]),
            (Kx::Dhe, None, &[3; 256][..]),
            (Kx::DhePsk, Some(&b"id"[..]), &[4; 384][..]),
        ] {
            let message = ClientKeyExchange {
                psk_identity: identity,
                exchange,
            };
            let encoded = message.encode(kx).expect("encodes");
            assert_eq!(
                ClientKeyExchange::decode(kx, &encoded[4..]),
                Ok(message),
                "{kx:?}"
            );
            let mut trailing = encoded[4..].to_vec();
            trailing.push(0);
            assert_eq!(
                ClientKeyExchange::decode(kx, &trailing).err(),
                Some(Error::DecodeError),
                "{kx:?}"
            );
        }
        // An empty ECDHE share or DH value, and a PSK suite's identity cut
        // short.
        assert!(ClientKeyExchange::decode(Kx::EcdhePsk, &[0, 0, 0]).is_err());
        assert!(ClientKeyExchange::decode(Kx::Dhe, &[0, 0]).is_err());
        assert!(ClientKeyExchange::decode(Kx::Psk, &[0, 5, 1]).is_err());
    }

    #[test]
    fn psk_server_key_exchanges_and_tickets_round_trip() {
        let hint_only = PskServerKeyExchange {
            hint: b"hint",
            ecdhe: None,
            dhe: None,
        };
        let encoded = hint_only.encode().expect("encodes");
        assert_eq!(
            PskServerKeyExchange::decode(Tls12KeyExchange::Psk, &encoded[4..]),
            Ok(hint_only)
        );
        let with_share = PskServerKeyExchange {
            hint: b"",
            ecdhe: Some((29, &[5; 32][..])),
            dhe: None,
        };
        let encoded = with_share.encode().expect("encodes");
        assert_eq!(
            PskServerKeyExchange::decode(Tls12KeyExchange::EcdhePsk, &encoded[4..]),
            Ok(with_share)
        );
        let mut explicit = encoded[4..].to_vec();
        explicit[2] = 1;
        assert_eq!(
            PskServerKeyExchange::decode(Tls12KeyExchange::EcdhePsk, &explicit).err(),
            Some(Error::IllegalParameter)
        );
        let dh = DhParams {
            p: &[0xff; 256],
            g: &[2],
            ys: &[7; 255],
        };
        let with_params = PskServerKeyExchange {
            hint: b"hint",
            ecdhe: None,
            dhe: Some(dh),
        };
        let encoded = with_params.encode().expect("encodes");
        assert_eq!(encoded.len(), 4 + 2 + 4 + 2 + 256 + 2 + 1 + 2 + 255);
        assert_eq!(
            PskServerKeyExchange::decode(Tls12KeyExchange::DhePsk, &encoded[4..]),
            Ok(with_params)
        );
        // An empty prime, generator, or public value does not parse.
        for (p, g, ys) in [
            (&[][..], &[2][..], &[7][..]),
            (&[0xff; 4][..], &[][..], &[7][..]),
            (&[0xff; 4][..], &[2][..], &[][..]),
        ] {
            let empty = PskServerKeyExchange {
                hint: b"",
                ecdhe: None,
                dhe: Some(DhParams { p, g, ys }),
            }
            .encode()
            .expect("encodes");
            assert_eq!(
                PskServerKeyExchange::decode(Tls12KeyExchange::DhePsk, &empty[4..]).err(),
                Some(Error::DecodeError),
                "{p:?} {g:?} {ys:?}"
            );
        }
        let mut signed = dh.encode().expect("encodes");
        let params_len = signed.len();
        signed.extend_from_slice(&[0x08, 0x04, 0, 3, 1, 2, 3]);
        let decoded = DheServerKeyExchange::decode(&signed).expect("decodes");
        assert_eq!(decoded.dh, dh);
        assert_eq!(decoded.params.len(), params_len);
        assert_eq!(
            (decoded.scheme, decoded.signature),
            (0x0804, &[1, 2, 3][..])
        );
        let ticket = NewSessionTicket12 {
            lifetime_hint: 7200,
            ticket: &[3; 100],
        };
        let encoded = ticket.encode().expect("encodes");
        assert_eq!(encoded[..4], [4, 0, 0, 106]);
        assert_eq!(NewSessionTicket12::decode(&encoded[4..]), Ok(ticket));
        assert!(NewSessionTicket12::decode(&[0, 0, 0]).is_err());
    }

    #[test]
    fn a_certificate_status_round_trips_up_to_16_kib() {
        use crate::test_support::{TRY_LATER, ocsp_response};
        let message = encode_certificate_status(TRY_LATER).expect("encodes");
        assert_eq!(message, [22, 0, 0, 9, 1, 0, 0, 5, 0x30, 3, 10, 1, 3]);
        assert_eq!(decode_certificate_status(&message[4..]), Ok(TRY_LATER));
        // The largest body both oracles take, and one byte more.
        let largest = encode_certificate_status(&ocsp_response((1 << 14) - 4)).expect("encodes");
        assert_eq!(largest.len() - 4, 1 << 14);
        assert!(decode_certificate_status(&largest[4..]).is_ok());
        let over = encode_certificate_status(&ocsp_response((1 << 14) - 3)).expect("encodes");
        assert_eq!(
            decode_certificate_status(&over[4..]),
            Err(Error::HandshakeMessageTooLarge)
        );
        assert_eq!(
            decode_certificate_status(&[1, 0, 0, 0]),
            Err(Error::DecodeError)
        );
    }
}
