//! The TLS 1.2 handshake messages TLS 1.3 does not share (RFC 5246 §7.4,
//! RFC 8422 §5), with the same strict codec: every length in range and no
//! byte after the last field.

use alloc::vec::Vec;

use crate::Error;
use crate::codec::{Reader, U16List, Writer};
use crate::message::{encode, kind};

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
#[derive(Clone, Copy, Debug)]
pub(crate) struct CertificateRequest12<'a> {
    pub(crate) certificate_types: &'a [u8],
    pub(crate) schemes: U16List<'a>,
}

impl<'a> CertificateRequest12<'a> {
    pub(crate) fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let certificate_types = reader.vec8(1, 0xff)?;
        let schemes = reader.u16_list(2, 0xfffe)?;
        let mut authorities = Reader::new(reader.vec16(0, 0xffff)?);
        reader.finish()?;
        while !authorities.is_empty() {
            authorities.vec16(1, 0xffff)?;
        }
        Ok(Self {
            certificate_types,
            schemes,
        })
    }
}

pub(crate) fn encode_certificate_request(
    certificate_types: &[u8],
    schemes: impl IntoIterator<Item = u16>,
) -> Result<Vec<u8>, Error> {
    encode(kind::CERTIFICATE_REQUEST, |w| {
        w.vec8(|w| w.bytes(certificate_types));
        crate::extension::write_u16_list(w, schemes);
        w.vec16(|_| {});
    })
}

/// Reads an ECDHE ClientKeyExchange (RFC 8422 §5.7): the client's share.
pub(crate) fn decode_client_key_exchange(body: &[u8]) -> Result<&[u8], Error> {
    let mut reader = Reader::new(body);
    let public = reader.vec8(1, 0xff)?;
    reader.finish()?;
    Ok(public)
}

pub(crate) fn encode_client_key_exchange(public: &[u8]) -> Result<Vec<u8>, Error> {
    encode(kind::CLIENT_KEY_EXCHANGE, |w| w.vec8(|w| w.bytes(public)))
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
        CertificateRequest12, ServerKeyExchange, decode_certificate, decode_client_key_exchange,
        encode_certificate, encode_certificate_request, encode_ecdh_params,
        encode_server_key_exchange, offers_uncompressed, read_renegotiation_info,
    };
    use crate::Error;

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
        let message = encode_certificate_request(&[1, 64], [0x0403, 0x0804]).expect("encodes");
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
        assert_eq!(decode_client_key_exchange(&[1, 5]), Ok(&[5][..]));
        assert_eq!(
            decode_client_key_exchange(&[0]).err(),
            Some(Error::DecodeError)
        );
    }
}
