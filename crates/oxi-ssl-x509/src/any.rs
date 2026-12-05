//! An element of any type, kept as read.

use alloc::vec::Vec;

use oxi_ssl_asn1::{Reader, Tag, Writer};

use crate::Error;

/// One DER element held as its tag and contents octets: an ASN.1 `ANY`
/// that this crate does not interpret, such as an unknown attribute value
/// or a policy qualifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Any {
    tag: Tag,
    contents: Vec<u8>,
}

impl Any {
    /// An element with tag `tag` and these contents octets.
    pub fn new(tag: Tag, contents: &[u8]) -> Self {
        Self {
            tag,
            contents: contents.to_vec(),
        }
    }

    /// The tag.
    pub fn tag(&self) -> Tag {
        self.tag
    }

    /// The contents octets.
    pub fn contents(&self) -> &[u8] {
        &self.contents
    }

    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let element = reader.read_element()?;
        Ok(Self::new(element.tag(), element.contents()))
    }

    pub(crate) fn encode(&self, writer: &mut Writer) {
        writer.element(self.tag, &self.contents);
    }
}
