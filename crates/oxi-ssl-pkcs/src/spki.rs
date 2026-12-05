//! SubjectPublicKeyInfo (RFC 5280, section 4.1.2.7).

use alloc::vec::Vec;

use oxi_ssl_asn1::{BitString, Reader, Writer};

use crate::{AlgorithmIdentifier, Error};

/// `SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier,
/// subjectPublicKey BIT STRING }`, borrowed from the input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectPublicKeyInfo<'a> {
    /// The key's algorithm and its parameters.
    pub algorithm: AlgorithmIdentifier<'a>,
    /// The encoded public key.
    pub subject_public_key: BitString<'a>,
}

impl<'a> SubjectPublicKeyInfo<'a> {
    /// Parses DER that holds one SubjectPublicKeyInfo and nothing after it.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when `der` is not that structure.
    pub fn from_der(der: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(der);
        let spki = Self::decode(&mut reader)?;
        reader.finish()?;
        Ok(spki)
    }

    /// Reads a SubjectPublicKeyInfo, as a certificate parser does from inside
    /// a TBSCertificate.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when the next element is not that structure.
    pub fn decode(reader: &mut Reader<'a>) -> Result<Self, Error> {
        Self::decode_fields(reader).map(|(spki, _)| spki)
    }

    /// Reads a SubjectPublicKeyInfo, and returns with it a reader at the
    /// depth of its fields, whose nesting the key inside continues.
    pub(crate) fn decode_fields(reader: &mut Reader<'a>) -> Result<(Self, Reader<'a>), Error> {
        let mut fields = reader.read_sequence()?;
        let algorithm = AlgorithmIdentifier::decode(&mut fields)?;
        let subject_public_key = fields.read()?;
        let depth = fields.clone();
        fields.finish()?;
        Ok((
            Self {
                algorithm,
                subject_public_key,
            },
            depth,
        ))
    }

    /// Writes the SubjectPublicKeyInfo.
    pub fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            self.algorithm.encode(w);
            w.write(&self.subject_public_key);
        });
    }

    /// The DER encoding.
    pub fn to_der(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        self.encode(&mut writer);
        writer.into_vec()
    }
}
