//! The envelope certificates, certificate requests and CRLs share: a
//! SEQUENCE of the signed body, the signatureAlgorithm, and the
//! signatureValue BIT STRING (RFC 5280 sections 4.1 and 5.1, RFC 2986
//! section 4.2). The envelope knows its three parts by their places in the
//! DER, so a signature is always checked over the body as read.

use alloc::vec::Vec;
use core::ops::Range;

use oxi_ssl_asn1::{BitString, Element, Reader, Tag, Writer};
use oxi_ssl_pkcs::PublicKey;

use crate::{Error, SignatureAlgorithm};

/// The places of a signed object's three parts in its DER, and its outer
/// signature algorithm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Envelope {
    body: Range<usize>,
    algorithm_der: Range<usize>,
    signature: Range<usize>,
    unused_bits: u8,
    algorithm: SignatureAlgorithm,
}

impl Envelope {
    /// Reads the envelope of `der`, which holds it and nothing after it,
    /// and gives a reader over the body's contents.
    pub(crate) fn parse(der: &[u8]) -> Result<(Self, Reader<'_>), Error> {
        Self::parse_with(der, false)
    }

    /// [`Envelope::parse`], the outer algorithm read as
    /// [`SignatureAlgorithm::decode_whole_lenient`] reads it when
    /// `lenient`.
    pub(crate) fn parse_with(der: &[u8], lenient: bool) -> Result<(Self, Reader<'_>), Error> {
        let mut top = Reader::new(der);
        let outer = read_sequence_element(&mut top)?;
        let mut fields = top.encapsulated(outer.contents())?;
        top.finish()?;
        let body = read_sequence_element(&mut fields)?;
        let algorithm_element = read_sequence_element(&mut fields)?;
        let signature: BitString = fields.read()?;
        let algorithm_der = encode_element(&algorithm_element);
        let algorithm_reader = fields.encapsulated(&algorithm_der)?;
        let algorithm = if lenient {
            SignatureAlgorithm::decode_whole_lenient(algorithm_reader)?
        } else {
            SignatureAlgorithm::decode_whole(algorithm_reader)?
        };
        let body_reader = fields.encapsulated(body.contents())?;
        fields.finish()?;
        let place = |slice: &[u8]| {
            der.subslice_range(slice)
                .map(|range| range.start..range.end)
                .ok_or(Error::Der(oxi_ssl_asn1::Error::Truncated))
        };
        let body_start = place(outer.contents())?.start;
        let body_end = place(body.contents())?.end;
        let algorithm_end = place(algorithm_element.contents())?.end;
        let envelope = Self {
            body: body_start..body_end,
            algorithm_der: body_end..algorithm_end,
            signature: place(signature.as_bytes())?,
            unused_bits: signature.unused_bits(),
            algorithm,
        };
        Ok((envelope, body_reader))
    }

    /// The signed body's DER, as read.
    pub(crate) fn body<'d>(&self, der: &'d [u8]) -> &'d [u8] {
        der.get(self.body.clone()).unwrap_or_default()
    }

    /// The outer signatureAlgorithm's DER, as read.
    pub(crate) fn algorithm_der<'d>(&self, der: &'d [u8]) -> &'d [u8] {
        der.get(self.algorithm_der.clone()).unwrap_or_default()
    }

    /// The outer signatureAlgorithm.
    pub(crate) fn algorithm(&self) -> &SignatureAlgorithm {
        &self.algorithm
    }

    /// The signatureValue's bytes.
    pub(crate) fn signature<'d>(&self, der: &'d [u8]) -> &'d [u8] {
        der.get(self.signature.clone()).unwrap_or_default()
    }

    /// Checks the signature over the body as read with `key`. `inner` is
    /// the DER of the signature field inside the body, which must be the
    /// outer one byte for byte (RFC 5280 sections 4.1.1.2 and 5.1.1.2); a
    /// certificate request has none.
    pub(crate) fn verify(
        &self,
        der: &[u8],
        inner: Option<&[u8]>,
        key: &PublicKey,
    ) -> Result<(), Error> {
        self.verify_over(self.body(der), der, inner, key)
    }

    /// [`Envelope::verify`], the signature checked over `body`: the body
    /// as it was read when that was BER, which `der` holds as DER.
    pub(crate) fn verify_over(
        &self,
        body: &[u8],
        der: &[u8],
        inner: Option<&[u8]>,
        key: &PublicKey,
    ) -> Result<(), Error> {
        if inner.is_some_and(|inner| inner != self.algorithm_der(der)) {
            return Err(Error::SignatureAlgorithmMismatch);
        }
        if self.unused_bits != 0 {
            return Err(Error::InvalidSignature);
        }
        crate::sign::verify(&self.algorithm, key, body, self.signature(der))
    }
}

/// The DER of a signed object: `body`, `algorithm` and `signature` in one
/// SEQUENCE.
pub(crate) fn assemble(
    body: &[u8],
    algorithm: &SignatureAlgorithm,
    signature: &[u8],
) -> Result<Vec<u8>, Error> {
    let bits = BitString::new(0, signature)?;
    let mut writer = Writer::new();
    writer.sequence(|w| {
        let mut reader = Reader::new(body);
        let element = reader.read_element()?;
        reader.finish()?;
        w.element(element.tag(), element.contents());
        algorithm.encode(w);
        w.write(&bits);
        Ok::<(), Error>(())
    })?;
    Ok(writer.into_vec())
}

/// Reads the next element, which must be a SEQUENCE.
pub(crate) fn read_sequence_element<'a>(reader: &mut Reader<'a>) -> Result<Element<'a>, Error> {
    let element = reader.read_element()?;
    if element.tag() == Tag::SEQUENCE {
        Ok(element)
    } else {
        Err(Error::Der(oxi_ssl_asn1::Error::UnexpectedTag {
            expected: Tag::SEQUENCE,
            found: element.tag(),
        }))
    }
}

/// The DER of an element read whole. DER fixes the encoding of a tag and a
/// length, so this is the element's bytes as read.
pub(crate) fn encode_element(element: &Element<'_>) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.element(element.tag(), element.contents());
    writer.into_vec()
}

/// The contents of the first PEM block with one of `labels`, decoded
/// alone, as the commands read a file: a broken block after it does not
/// matter.
pub(crate) fn first_pem_block(text: &[u8], labels: &[&str]) -> Result<Vec<u8>, Error> {
    let first = labels
        .iter()
        .filter_map(|label| {
            let begin = alloc::format!("-----BEGIN {label}-----");
            text.windows(begin.len())
                .position(|window| window == begin.as_bytes())
                .map(|at| (at, *label))
        })
        .min();
    let (_, label) = first.ok_or(Error::MissingPemBlock)?;
    Ok(oxi_ssl_pem::decode_labeled(text, label)?
        .contents()
        .to_vec())
}
