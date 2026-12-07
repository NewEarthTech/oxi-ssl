//! Extensions (RFC 5280 section 4.2): each one's identifier, criticality,
//! and value octets, in order, with typed views through [`ExtensionValue`].

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use oxi_ssl_asn1::{ObjectIdentifier, OctetString, Reader, Writer};

use crate::Error;

/// The value of one kind of extension, read from and written to the DER
/// inside extnValue.
///
/// ```
/// use oxi_ssl_x509::{BasicConstraints, Extension};
///
/// let ca = BasicConstraints { ca: true, path_len_constraint: Some(0) };
/// let extension = Extension::from_value(true, &ca);
/// assert_eq!(extension.value(), [0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00]);
/// assert_eq!(extension.decode_value::<BasicConstraints>(), Ok(ca));
/// ```
pub trait ExtensionValue: Sized {
    /// The extension's identifier.
    const OID: ObjectIdentifier;

    /// Reads the value from the reader over extnValue's contents.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] or [`Error::InvalidValue`] when the DER is not the
    /// extension's value.
    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error>;

    /// Writes the value.
    fn encode(&self, writer: &mut Writer);
}

/// `Extension ::= SEQUENCE { extnID OBJECT IDENTIFIER, critical BOOLEAN
/// DEFAULT FALSE, extnValue OCTET STRING }`, with the value kept as the DER
/// it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    oid: ObjectIdentifier,
    critical: bool,
    value: Vec<u8>,
}

impl Extension {
    /// An extension whose extnValue holds `value`.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when `value` is not exactly one DER element.
    pub fn new(oid: ObjectIdentifier, critical: bool, value: Vec<u8>) -> Result<Self, Error> {
        let mut reader = Reader::new(&[]).encapsulated(&value)?;
        reader.read_element()?;
        reader.finish()?;
        Ok(Self {
            oid,
            critical,
            value,
        })
    }

    /// The extension that holds a typed value.
    pub fn from_value<T: ExtensionValue>(critical: bool, value: &T) -> Self {
        let mut writer = Writer::new();
        value.encode(&mut writer);
        Self {
            oid: T::OID,
            critical,
            value: writer.into_vec(),
        }
    }

    /// The extension's identifier.
    pub fn oid(&self) -> &ObjectIdentifier {
        &self.oid
    }

    /// Whether the extension is critical.
    pub fn critical(&self) -> bool {
        self.critical
    }

    /// The DER the extnValue OCTET STRING holds.
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// The typed value.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] when the extension is another kind, and the
    /// errors of the kind's [`ExtensionValue::decode`], including
    /// [`Error::Der`] when DER follows the value.
    pub fn decode_value<T: ExtensionValue>(&self) -> Result<T, Error> {
        if self.oid != T::OID {
            return Err(Error::InvalidValue);
        }
        let mut reader = Reader::new(&[]).encapsulated(&self.value)?;
        let value = T::decode(&mut reader)?;
        reader.finish()?;
        Ok(value)
    }

    /// Reads one Extension. A critical flag written out as FALSE is refused,
    /// as DER leaves a DEFAULT value out (X.690 11.5). The value's octets
    /// are kept unread: a typed view checks them when it decodes them, and
    /// an extension nobody here knows stays opaque, so a certificate whose
    /// unknown extension holds something other than one DER element still
    /// reads, as it does in OpenSSL, and fails only where it is processed.
    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut fields = reader.read_sequence()?;
        let oid = fields.read()?;
        let critical = match fields.read_optional::<bool>()? {
            Some(true) => true,
            Some(false) => return Err(Error::ExplicitDefault),
            None => false,
        };
        let value: OctetString = fields.read()?;
        fields.finish()?;
        Ok(Self {
            oid,
            critical,
            value: value.as_bytes().to_vec(),
        })
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.write(&self.oid);
            if self.critical {
                w.write(&true);
            }
            w.write(&OctetString::new(&self.value));
        });
    }
}

/// A certificate's extensions, in order, at most one of each identifier.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Extensions {
    list: Vec<Extension>,
}

impl Extensions {
    /// The extensions in the order given.
    ///
    /// # Errors
    ///
    /// [`Error::DuplicateExtension`] when two share an identifier (RFC 5280
    /// section 4.2).
    pub fn new(list: Vec<Extension>) -> Result<Self, Error> {
        let mut seen = BTreeSet::new();
        if list
            .iter()
            .all(|extension| seen.insert(extension.oid.as_bytes()))
        {
            Ok(Self { list })
        } else {
            Err(Error::DuplicateExtension)
        }
    }

    /// The extensions, in order.
    pub fn iter(&self) -> core::slice::Iter<'_, Extension> {
        self.list.iter()
    }

    /// How many extensions there are.
    pub fn len(&self) -> usize {
        self.list.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// The extension with identifier `oid`.
    pub fn get(&self, oid: &ObjectIdentifier) -> Option<&Extension> {
        self.list.iter().find(|extension| extension.oid == *oid)
    }

    /// The typed value of the extension of kind `T`, or `None` when the
    /// certificate has none.
    ///
    /// # Errors
    ///
    /// The errors of [`Extension::decode_value`].
    pub fn find<T: ExtensionValue>(&self) -> Result<Option<T>, Error> {
        self.get(&T::OID).map(Extension::decode_value).transpose()
    }

    /// Reads `Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension` as a
    /// certificate, request or CRL holds it (RFC 5280 section 4.2): at least
    /// one, each identifier once, and no critical flag written out as FALSE.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] for DER that is not such a sequence,
    /// [`Error::ExplicitDefault`] for a critical FALSE,
    /// [`Error::DuplicateExtension`] for an identifier given twice, and
    /// [`Error::InvalidValue`] for an empty list.
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut sequence = reader.read_sequence()?;
        let mut list = Vec::new();
        while !sequence.is_empty() {
            list.push(Extension::decode(&mut sequence)?);
        }
        if list.is_empty() {
            return Err(Error::InvalidValue);
        }
        Self::new(list)
    }

    /// Reads `Extensions` as [`Extensions::decode`] does, refusing the same
    /// input, and calls `visit` with each extension's identifier and
    /// criticality without keeping them: a CRL checks each entry's
    /// extensions this way without an allocation per entry. Duplicates are
    /// found among the first few in place and past them with a set.
    pub(crate) fn visit(
        reader: &mut Reader<'_>,
        mut visit: impl FnMut(&ObjectIdentifier, bool),
    ) -> Result<(), Error> {
        const FEW: usize = 4;
        let mut sequence = reader.read_sequence()?;
        let mut few: [ObjectIdentifier; FEW] =
            core::array::from_fn(|_| ObjectIdentifier::from_dotted("0.0"));
        let mut count = 0usize;
        let mut more: BTreeSet<Vec<u8>> = BTreeSet::new();
        while !sequence.is_empty() {
            let mut fields = sequence.read_sequence()?;
            let oid: ObjectIdentifier = fields.read()?;
            let critical = match fields.read_optional::<bool>()? {
                Some(true) => true,
                Some(false) => return Err(Error::ExplicitDefault),
                None => false,
            };
            fields.read::<OctetString>()?;
            fields.finish()?;
            let known = few.get(..count.min(FEW)).unwrap_or_default();
            if known.contains(&oid) || more.contains(oid.as_bytes()) {
                return Err(Error::DuplicateExtension);
            }
            visit(&oid, critical);
            match few.get_mut(count) {
                Some(slot) => *slot = oid,
                None => {
                    more.insert(oid.as_bytes().to_vec());
                }
            }
            count += 1;
        }
        if count == 0 {
            return Err(Error::InvalidValue);
        }
        Ok(())
    }

    /// Writes the extensions as one DER `SEQUENCE OF Extension`, in order.
    pub fn encode(&self, writer: &mut Writer) {
        Self::encode_list(writer, &self.list);
    }

    /// Reads `SEQUENCE OF Extension` as OpenSSL reads the extension lists
    /// of an OCSP request or response (RFC 6960 section 4.4): in order,
    /// an identifier given twice kept twice, a critical flag written out as
    /// FALSE read as not critical, and an empty list read as empty. Each
    /// value's octets are kept unread, as [`Extensions::decode`] keeps them.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] for DER that is not such a sequence, and
    /// [`Error::TooManyExtensions`] for more than `max` extensions.
    pub fn decode_list(reader: &mut Reader<'_>, max: usize) -> Result<Vec<Extension>, Error> {
        let mut sequence = reader.read_sequence()?;
        let mut list = Vec::new();
        while !sequence.is_empty() {
            if list.len() == max {
                return Err(Error::TooManyExtensions);
            }
            let mut fields = sequence.read_sequence()?;
            let oid = fields.read()?;
            let critical = fields.read_optional::<bool>()?.unwrap_or(false);
            let value: OctetString = fields.read()?;
            fields.finish()?;
            list.push(Extension {
                oid,
                critical,
                value: value.as_bytes().to_vec(),
            });
        }
        Ok(list)
    }

    /// Writes `list` as one DER `SEQUENCE OF Extension`, in order, each
    /// critical flag only when it is TRUE: what [`Extensions::decode_list`]
    /// reads back.
    pub fn encode_list(writer: &mut Writer, list: &[Extension]) {
        writer.sequence(|w| {
            for extension in list {
                extension.encode(w);
            }
        });
    }
}

impl<'a> IntoIterator for &'a Extensions {
    type Item = &'a Extension;
    type IntoIter = core::slice::Iter<'a, Extension>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{Extension, Extensions};
    use crate::tests::hex;
    use crate::{BasicConstraints, Error, ExtensionValue, KeyUsage};

    #[test]
    fn an_extension_value_is_one_element() {
        assert!(Extension::new(KeyUsage::OID, true, hex("03020186")).is_ok());
        assert!(Extension::new(KeyUsage::OID, true, hex("0302018605")).is_err());
        assert!(Extension::new(KeyUsage::OID, true, hex("030201860500")).is_err());
        assert!(Extension::new(KeyUsage::OID, true, vec![]).is_err());
    }

    #[test]
    fn extensions_refuse_a_second_instance() {
        let usage = Extension::new(KeyUsage::OID, true, hex("03020186")).expect("one element");
        let leaf = Extension::from_value(
            false,
            &BasicConstraints {
                ca: false,
                path_len_constraint: None,
            },
        );
        let list = Extensions::new(vec![usage.clone(), leaf.clone()]).expect("distinct");
        assert_eq!(list.len(), 2);
        assert_eq!(list.get(&KeyUsage::OID), Some(&usage));
        assert_eq!(
            Extensions::new(vec![usage.clone(), leaf.clone(), usage.clone()]),
            Err(Error::DuplicateExtension)
        );
        let san =
            Extension::new(crate::SubjectAltName::OID, false, hex("30038201 61")).expect("san");
        assert_eq!(
            Extensions::new(vec![usage.clone(), leaf.clone(), san.clone(), leaf]),
            Err(Error::DuplicateExtension),
            "the second extension repeated, not next to its twin"
        );
        assert_eq!(
            Extensions::new(vec![san.clone(), usage.clone(), san]),
            Err(Error::DuplicateExtension),
            "the first repeated last"
        );
    }

    /// A list read as OpenSSL reads OCSP's keeps a second instance, reads a
    /// critical FALSE as not critical, reads an empty list, and stops at
    /// its limit; writing it back drops only the FALSE.
    #[test]
    fn a_list_keeps_what_a_certificate_refuses() {
        let usage = "300b0603551d0f0404030201 86";
        let usage_false = "300e0603551d0f0101000404030201 86";
        let der = hex(&alloc::format!("301d {usage} {usage_false}"));
        let mut reader = oxi_ssl_asn1::Reader::new(&der);
        let list = Extensions::decode_list(&mut reader, 2).expect("reads");
        assert_eq!(list.len(), 2);
        assert!(list.iter().all(|extension| !extension.critical()));
        assert_eq!(list[0], list[1]);
        let mut reader = oxi_ssl_asn1::Reader::new(&der);
        assert_eq!(
            Extensions::decode_list(&mut reader, 1),
            Err(Error::TooManyExtensions)
        );
        let mut reader = oxi_ssl_asn1::Reader::new(&der);
        assert_eq!(Extensions::decode(&mut reader), Err(Error::ExplicitDefault));
        let mut writer = oxi_ssl_asn1::Writer::new();
        Extensions::encode_list(&mut writer, &list);
        assert_eq!(
            writer.into_vec(),
            hex(&alloc::format!("301a {usage} {usage}"))
        );
        let empty = hex("3000");
        let mut reader = oxi_ssl_asn1::Reader::new(&empty);
        assert_eq!(Extensions::decode_list(&mut reader, 0), Ok(vec![]));
    }

    /// Duplicates are found with a set, so a hostile certificate with tens of
    /// thousands of extensions costs time in proportion to their number.
    #[test]
    fn sixty_thousand_extensions_read_in_linear_time() {
        const COUNT: u32 = 60_000;
        let mut writer = oxi_ssl_asn1::Writer::new();
        writer.sequence(|w| {
            for index in 0..COUNT {
                let oid: oxi_ssl_asn1::ObjectIdentifier =
                    alloc::format!("1.3.6.1.4.1.99999.{index}")
                        .parse()
                        .expect("oid");
                w.sequence(|w| {
                    w.write(&oid);
                    w.write(&oxi_ssl_asn1::OctetString::new(&[0x05, 0x00]));
                });
            }
        });
        let der = writer.into_vec();
        let start = std::time::Instant::now();
        let read = Extensions::decode(&mut oxi_ssl_asn1::Reader::new(&der)).expect("distinct");
        let elapsed = start.elapsed();
        assert_eq!(read.len(), 60_000);
        assert!(elapsed < std::time::Duration::from_secs(2), "{elapsed:?}");
    }

    #[test]
    fn a_view_reads_only_its_own_identifier() {
        let usage = Extension::new(KeyUsage::OID, true, hex("03020186")).expect("one element");
        assert!(usage.decode_value::<KeyUsage>().is_ok());
        assert_eq!(
            usage.decode_value::<BasicConstraints>(),
            Err(Error::InvalidValue)
        );
    }
}
