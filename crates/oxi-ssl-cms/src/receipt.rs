//! Signed receipts (RFC 2634 section 2): the receipt request a signer puts
//! in its signed attributes, the Receipt a recipient signs back, and the
//! checks that tie a signed receipt to the message it answers, as
//! `openssl cms -sign`, `-sign_receipt` and `-verify_receipt` 4.1.1 make
//! and check them.

use alloc::vec::Vec;

use oxi_ssl_asn1::{Integer, ObjectIdentifier, OctetString, Reader, Tag, Writer};
use oxi_ssl_x509::GeneralName;

use crate::algorithm;
use crate::attribute::{Attribute, Attributes};
use crate::{Error, SignedData, SignerInfo, oid};

/// The most GeneralNames a receipt request lists in all, and the most in
/// one GeneralNames: RFC 2634 bounds receiptsTo at 16 entries and leaves
/// the rest open, and OpenSSL bounds none.
const MAX_NAMES: usize = 128;

/// `ReceiptRequest` (RFC 2634 section 2.7): which recipients should sign a
/// receipt, and to whom they should send it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptRequest {
    /// The signedContentIdentifier: 32 random bytes as OpenSSL makes it.
    pub signed_content_identifier: Vec<u8>,
    /// The receiptsFrom.
    pub receipts_from: ReceiptsFrom,
    /// The receiptsTo: one GeneralNames per entity a receipt goes to.
    pub receipts_to: Vec<Vec<GeneralName>>,
}

/// `ReceiptsFrom` (RFC 2634 section 2.7).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReceiptsFrom {
    /// `allOrFirstTier [0]`: 0 for every recipient
    /// (`-receipt_request_all`), 1 for first-tier recipients
    /// (`-receipt_request_first`). OpenSSL writes -1 when neither is given,
    /// and prints any value but 0 and 1 as unknown.
    AllOrFirstTier(i64),
    /// `receiptList [1]`: the recipients asked, one GeneralNames each
    /// (`-receipt_request_from`).
    ReceiptList(Vec<Vec<GeneralName>>),
}

impl ReceiptRequest {
    /// The request's attribute, `id-aa-receiptRequest` with this value.
    pub fn attribute(&self) -> Attribute {
        Attribute::single(oid::RECEIPT_REQUEST, self.to_der())
    }

    /// The DER of the value.
    pub fn to_der(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.write(&OctetString::new(&self.signed_content_identifier));
            match &self.receipts_from {
                ReceiptsFrom::AllOrFirstTier(value) => {
                    w.element(Tag::context(0), &integer_contents(*value));
                }
                ReceiptsFrom::ReceiptList(list) => {
                    w.constructed(Tag::context_constructed(1), |w| write_names(w, list));
                }
            }
            w.sequence(|w| write_names(w, &self.receipts_to));
        });
        writer.into_vec()
    }

    /// Parses a request's value, its names at most 128 in all.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when it is not a ReceiptRequest, [`Error::X509`] for a
    /// name that does not parse, and [`Error::TooManyAttributes`] past the
    /// bound.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let mut top = Reader::new(der);
        let mut fields = top.read_sequence()?;
        top.finish()?;
        let identifier: OctetString<'_> = fields.read()?;
        let mut count = 0;
        let receipts_from = match fields.peek_tag()? {
            Some(tag) if tag == Tag::context(0) => {
                let value: Integer<'_> = fields.read_implicit(0)?;
                ReceiptsFrom::AllOrFirstTier(small(value.as_bytes())?)
            }
            Some(tag) if tag == Tag::context_constructed(1) => {
                let mut list = fields.read_constructed(tag)?;
                ReceiptsFrom::ReceiptList(read_names(&mut list, &mut count)?)
            }
            _ => return Err(Error::Der(oxi_ssl_asn1::Error::InvalidTag)),
        };
        let mut to = fields.read_sequence()?;
        let receipts_to = read_names(&mut to, &mut count)?;
        fields.finish()?;
        Ok(Self {
            signed_content_identifier: identifier.as_bytes().to_vec(),
            receipts_from,
            receipts_to,
        })
    }
}

/// `Receipt` (RFC 2634 section 2.8): what a recipient signs back for a
/// signer's receipt request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// The content type of the message the receipt answers.
    pub content_type: ObjectIdentifier,
    /// The request's signedContentIdentifier.
    pub signed_content_identifier: Vec<u8>,
    /// The signature value of the SignerInfo that asked.
    pub originator_signature_value: Vec<u8>,
}

impl Receipt {
    /// The DER of the Receipt, version 1.
    pub fn to_der(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.write(&1u64);
            w.write(&self.content_type);
            w.write(&OctetString::new(&self.signed_content_identifier));
            w.write(&OctetString::new(&self.originator_signature_value));
        });
        writer.into_vec()
    }

    /// Parses a Receipt of version 1.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when it is not one.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let mut top = Reader::new(der);
        let mut fields = top.read_sequence()?;
        top.finish()?;
        let version: u64 = fields.read()?;
        if version != 1 {
            return Err(Error::Der(oxi_ssl_asn1::Error::InvalidTag));
        }
        let content_type = fields.read()?;
        let identifier: OctetString<'_> = fields.read()?;
        let signature: OctetString<'_> = fields.read()?;
        fields.finish()?;
        Ok(Self {
            content_type,
            signed_content_identifier: identifier.as_bytes().to_vec(),
            originator_signature_value: signature.as_bytes().to_vec(),
        })
    }
}

impl Attributes {
    /// The receipt request, if the attributes hold one: `None` without one,
    /// and the parse of the first value of the first one otherwise.
    pub fn receipt_request(&self) -> Option<Result<ReceiptRequest, Error>> {
        let attribute = self.get(&oid::RECEIPT_REQUEST)?;
        Some(
            attribute
                .values()
                .first()
                .ok_or(Error::Der(oxi_ssl_asn1::Error::Truncated))
                .and_then(|value| ReceiptRequest::from_der(value)),
        )
    }

    /// The msgSigDigest attribute's value (RFC 2634 section 2.10), if the
    /// attributes hold exactly one with one value.
    pub fn message_signature_digest(&self) -> Option<&[u8]> {
        let mut matching = self.iter().filter(|a| *a.oid() == oid::MSG_SIG_DIGEST);
        let attribute = matching.next()?;
        if matching.next().is_some() {
            return None;
        }
        let [value] = attribute.values() else {
            return None;
        };
        let mut reader = Reader::new(value);
        let octets: OctetString<'_> = reader.read().ok()?;
        reader.finish().ok()?;
        Some(octets.as_bytes())
    }
}

/// The value of a msgSigDigest attribute.
pub fn message_signature_digest_attribute(digest: &[u8]) -> Attribute {
    let mut writer = Writer::new();
    writer.write(&OctetString::new(digest));
    Attribute::single(oid::MSG_SIG_DIGEST, writer.into_vec())
}

/// The digest of a SignerInfo's signed attributes under its own digest
/// algorithm: what its signature covers, and the msgSigDigest a receipt
/// for it carries (RFC 2634 section 2.4, step 1.2).
fn signature_digest(signer: &SignerInfo) -> Result<Vec<u8>, Error> {
    let attributes = signer.signed_attributes().ok_or(Error::NoReceiptRequest)?;
    let digest = signer
        .digest_algorithm()
        .digest()
        .ok_or(Error::UnsupportedAlgorithm)?;
    Ok(algorithm::digest(digest, &attributes.to_der()))
}

impl SignedData {
    /// What a recipient signs for the receipt request of the message's
    /// first SignerInfo, as `openssl cms -sign_receipt` does (RFC 2634
    /// section 2.4): the Receipt, and the msgSigDigest, the digest of that
    /// SignerInfo's signed attributes under its digest algorithm. OpenSSL
    /// reads the first SignerInfo only, and signs whether or not its
    /// signature verifies.
    ///
    /// # Errors
    ///
    /// [`Error::NoReceiptRequest`] when the first SignerInfo carries no
    /// receipt request, [`Error::Der`] or [`Error::X509`] when its request
    /// does not parse, and [`Error::UnsupportedAlgorithm`] for a digest
    /// oxi-ssl lacks.
    pub fn receipt(&self) -> Result<(Receipt, Vec<u8>), Error> {
        let signer = self.signer_infos().first().ok_or(Error::NoReceiptRequest)?;
        let attributes = signer.signed_attributes().ok_or(Error::NoReceiptRequest)?;
        let request = attributes
            .receipt_request()
            .ok_or(Error::NoReceiptRequest)??;
        let content_type = attributes
            .content_type()
            .unwrap_or_else(|| self.encapsulated_content().content_type().clone());
        let receipt = Receipt {
            content_type,
            signed_content_identifier: request.signed_content_identifier,
            originator_signature_value: signer.signature().to_vec(),
        };
        Ok((receipt, signature_digest(signer)?))
    }

    /// Checks `receipt`, a signed receipt whose own signature has been
    /// verified, against this message, the one it answers, as
    /// `openssl cms -verify_receipt` does (RFC 2634 section 2.6): its
    /// content is a Receipt; a SignerInfo here has the signature it names;
    /// that SignerInfo carries a receipt request with its content
    /// identifier; and the receipt's first signer carries the msgSigDigest
    /// of that SignerInfo's signed attributes and the content type of a
    /// receipt.
    ///
    /// # Errors
    ///
    /// [`Error::NotReceipt`] when the content is not a Receipt,
    /// [`Error::ReceiptDecode`] when it does not parse,
    /// [`Error::NoMatchingSignature`], [`Error::NoReceiptRequest`],
    /// [`Error::ContentIdentifierMismatch`], [`Error::NoMsgSigDigest`],
    /// [`Error::MsgSigDigestMismatch`], and
    /// [`Error::ReceiptContentTypeMismatch`].
    pub fn check_receipt(&self, receipt: &SignedData) -> Result<(), Error> {
        let content = receipt.encapsulated_content();
        if *content.content_type() != oid::RECEIPT {
            return Err(Error::NotReceipt);
        }
        let parsed = content
            .content()
            .ok_or(Error::ReceiptDecode)
            .and_then(|der| Receipt::from_der(der).map_err(|_| Error::ReceiptDecode))?;
        let original = self
            .signer_infos()
            .iter()
            .find(|signer| signer.signature() == parsed.originator_signature_value.as_slice())
            .ok_or(Error::NoMatchingSignature)?;
        let request = original
            .signed_attributes()
            .and_then(Attributes::receipt_request)
            .ok_or(Error::NoReceiptRequest)?
            .map_err(|_| Error::NoReceiptRequest)?;
        if request.signed_content_identifier != parsed.signed_content_identifier {
            return Err(Error::ContentIdentifierMismatch);
        }
        let signer = receipt.signer_infos().first().ok_or(Error::NoSigners)?;
        let attributes = signer.signed_attributes().ok_or(Error::NoMsgSigDigest)?;
        let sent = attributes
            .message_signature_digest()
            .ok_or(Error::NoMsgSigDigest)?;
        if sent != signature_digest(original)?.as_slice() {
            return Err(Error::MsgSigDigestMismatch);
        }
        let original_type = original
            .signed_attributes()
            .and_then(Attributes::content_type)
            .unwrap_or_else(|| self.encapsulated_content().content_type().clone());
        if attributes.content_type() != Some(oid::RECEIPT) || parsed.content_type != original_type {
            return Err(Error::ReceiptContentTypeMismatch);
        }
        Ok(())
    }
}

/// Writes each GeneralNames of `list` as a SEQUENCE OF GeneralName.
fn write_names(writer: &mut Writer, list: &[Vec<GeneralName>]) {
    for names in list {
        writer.sequence(|w| {
            for name in names {
                name.encode(w);
            }
        });
    }
}

/// Reads GeneralNames, each a SEQUENCE OF GeneralName, to the end of
/// `reader`, counting every name against [`MAX_NAMES`].
fn read_names(reader: &mut Reader<'_>, count: &mut usize) -> Result<Vec<Vec<GeneralName>>, Error> {
    let mut list = Vec::new();
    while !reader.is_empty() {
        let mut sequence = reader.read_sequence()?;
        let mut names = Vec::new();
        while !sequence.is_empty() {
            *count += 1;
            if *count > MAX_NAMES {
                return Err(Error::TooManyAttributes);
            }
            names.push(GeneralName::decode(&mut sequence)?);
        }
        list.push(names);
    }
    Ok(list)
}

/// The contents octets of INTEGER `value`, in the fewest octets.
fn integer_contents(value: i64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let (byte, next) = (bytes[start], bytes[start + 1]);
        let redundant = (byte == 0 && next & 0x80 == 0) || (byte == 0xff && next & 0x80 != 0);
        if !redundant {
            break;
        }
        start += 1;
    }
    bytes[start..].to_vec()
}

/// The value of an INTEGER's contents octets, when it fits in 64 bits.
fn small(contents: &[u8]) -> Result<i64, Error> {
    if contents.is_empty() || contents.len() > 8 {
        return Err(Error::Der(oxi_ssl_asn1::Error::InvalidTag));
    }
    let negative = contents[0] & 0x80 != 0;
    let mut value: i64 = if negative { -1 } else { 0 };
    for &byte in contents {
        value = (value << 8) | i64::from(byte);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;

    use super::*;

    fn request(from: ReceiptsFrom) -> ReceiptRequest {
        ReceiptRequest {
            signed_content_identifier: vec![7; 32],
            receipts_from: from,
            receipts_to: vec![vec![GeneralName::Rfc822Name(String::from("a@example"))]],
        }
    }

    /// The bytes `openssl cms -sign -receipt_request_to a@example` writes
    /// after its random identifier: `-1` for receiptsFrom when neither
    /// `-receipt_request_all` nor `-receipt_request_first` is given, 0 and
    /// 1 when they are, and a receiptList for `-receipt_request_from`.
    #[test]
    fn requests_are_written_as_openssl_writes_them() {
        let tail = |from| {
            let der = request(from).to_der();
            der[36..].to_vec()
        };
        let to = [
            0x30, 0x0d, 0x30, 0x0b, 0x81, 0x09, b'a', b'@', b'e', b'x', b'a', b'm', b'p', b'l',
            b'e',
        ];
        let mut expected = vec![0x80, 0x01, 0xff];
        expected.extend_from_slice(&to);
        assert_eq!(tail(ReceiptsFrom::AllOrFirstTier(-1)), expected);
        expected[2] = 0x00;
        assert_eq!(tail(ReceiptsFrom::AllOrFirstTier(0)), expected);
        expected[2] = 0x01;
        assert_eq!(tail(ReceiptsFrom::AllOrFirstTier(1)), expected);
        for from in [
            ReceiptsFrom::AllOrFirstTier(-1),
            ReceiptsFrom::AllOrFirstTier(300),
            ReceiptsFrom::AllOrFirstTier(i64::MIN),
            ReceiptsFrom::ReceiptList(vec![
                vec![GeneralName::Rfc822Name(String::from("x@example"))],
                vec![GeneralName::DnsName(String::from("host.example"))],
            ]),
        ] {
            let request = request(from);
            assert_eq!(ReceiptRequest::from_der(&request.to_der()), Ok(request));
        }
    }

    #[test]
    fn malformed_requests_are_refused() {
        let good = request(ReceiptsFrom::AllOrFirstTier(0)).to_der();
        for cut in 0..good.len() {
            assert!(
                ReceiptRequest::from_der(&good[..cut]).is_err(),
                "cut at {cut}"
            );
        }
        let mut wrong_choice = good.clone();
        wrong_choice[36] = 0x82;
        assert!(ReceiptRequest::from_der(&wrong_choice).is_err());
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(ReceiptRequest::from_der(&trailing).is_err());
        let many = ReceiptRequest {
            receipts_to: vec![vec![GeneralName::Rfc822Name(String::from("a@b"))]; 129],
            ..request(ReceiptsFrom::AllOrFirstTier(0))
        };
        assert_eq!(
            ReceiptRequest::from_der(&many.to_der()),
            Err(Error::TooManyAttributes)
        );
    }

    #[test]
    fn receipts_round_trip_and_only_version_1_reads() {
        let receipt = Receipt {
            content_type: oid::DATA,
            signed_content_identifier: vec![1; 32],
            originator_signature_value: vec![2; 64],
        };
        let der = receipt.to_der();
        assert_eq!(der[..5], [0x30, 0x72, 0x02, 0x01, 0x01]);
        assert_eq!(Receipt::from_der(&der), Ok(receipt));
        let mut version_2 = der.clone();
        version_2[4] = 2;
        assert!(Receipt::from_der(&version_2).is_err());
        for cut in 0..der.len() {
            assert!(Receipt::from_der(&der[..cut]).is_err());
        }
    }
}
