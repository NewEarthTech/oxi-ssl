//! Building a file as `openssl pkcs12 -export` builds one.

use alloc::string::String;
use alloc::vec::Vec;

use oxi_ssl_asn1::{BitString, ObjectIdentifier, Writer};
use oxi_ssl_hash::{Digest, Sha1};
use oxi_ssl_rand::Rng;

use super::Error;
use super::bag::{Attributes, BagValue, CertBag, KEY_USAGE, KeyBag, SafeBag, ShroudedKeyBag};
use super::mac::{MacOptions, MacParameters};
use super::pfx::{SafeContents, write_twopass};
use super::scheme::Encryption;

/// The key usage `-keyex` and `-keysig` mark a key with, a non-standard
/// extension that Microsoft's software reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUsage {
    /// `-keyex`: for key exchange and signing (`KEY_EX`, keyEncipherment).
    Exchange,
    /// `-keysig`: for signing only (`KEY_SIG`, digitalSignature).
    Signature,
}

/// How `pkcs12 -export` encrypts and protects what it writes. The default
/// is OpenSSL 4.1's, [`ExportOptions::openssl`]: keys and certificates under
/// PBES2 with AES-256-CBC, HMAC-SHA-256, and 2,048 iterations, and an
/// HMAC-SHA-256 MAC over 2,048 iterations with a 16-byte salt. A part set
/// to `None` is written in the clear or, for the MAC, left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExportOptions {
    /// The key's encryption, `-keypbe`; `None` writes a keyBag in the clear
    /// (`-keypbe NONE`).
    pub key_encryption: Option<Encryption>,
    /// The certificates' encryption, `-certpbe` or `-descert`; `None` writes
    /// them in the clear (`-certpbe NONE`).
    pub cert_encryption: Option<Encryption>,
    /// The MAC; `None` writes none (`-nomac`).
    pub mac: Option<MacOptions>,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self::openssl()
    }
}

impl ExportOptions {
    /// OpenSSL 4.1's defaults, with every part set.
    pub fn openssl() -> Self {
        Self {
            key_encryption: Some(Encryption::default()),
            cert_encryption: Some(Encryption::default()),
            mac: Some(MacOptions::default()),
        }
    }
}

/// What `pkcs12 -export` puts in a file: a key, its certificate, other
/// certificates, and the attributes its options add.
///
/// The certificates come first, in one safe, the key's own first; the key
/// follows in a safe of its own. When both the key and its certificate are
/// given, both carry a `localKeyId` holding the SHA-1 of the certificate's
/// DER, as OpenSSL ties them. The certificates are DER and are not checked
/// here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Export {
    /// The private key, `-inkey`.
    pub key: Option<KeyBag>,
    /// The key's certificate, the first in `-in` that matches the key.
    pub certificate: Option<Vec<u8>>,
    /// Other certificates, from `-in`, `-certfile`, or `-chain`, in order.
    pub ca_certificates: Vec<CaCertificate>,
    /// The friendly name of the key and its certificate, `-name`.
    pub name: Option<String>,
    /// The friendly names of the other certificates in order, `-caname`,
    /// each in place of the certificate's own; names past the last
    /// certificate are not used.
    pub ca_names: Vec<String>,
    /// The Microsoft CSP name of the key, `-CSP`, whose bytes become the
    /// BMPString's characters one for one.
    pub csp_name: Option<Vec<u8>>,
    /// Whether the key is marked for the local machine keyset, `-LMK`.
    pub local_machine_keyset: bool,
    /// The key usage among the key's PKCS #8 attributes, `-keyex` or
    /// `-keysig`.
    pub key_usage: Option<KeyUsage>,
    /// The uses every certificate is trusted for, written as Java's trusted
    /// key usage attribute, `-jdktrust`; empty writes none.
    pub trusted_key_usage: Vec<ObjectIdentifier>,
}

/// A certificate other than the key's own, with the friendly name and the
/// local key identifier it came with: a PKCS #12 file read with
/// `-certfile` gives its certificates theirs, which OpenSSL keeps with each
/// certificate and writes back. A certificate from PEM or DER has neither.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CaCertificate {
    /// The certificate's DER.
    pub der: Vec<u8>,
    /// The friendly name it came with.
    pub friendly_name: Option<String>,
    /// The local key identifier it came with.
    pub local_key_id: Option<Vec<u8>>,
}

impl From<Vec<u8>> for CaCertificate {
    fn from(der: Vec<u8>) -> Self {
        Self {
            der,
            friendly_name: None,
            local_key_id: None,
        }
    }
}

impl Export {
    /// The safes and the MAC parameters this export writes, the salts and
    /// IVs drawn from `rng`: certificates first, then the key, then the MAC
    /// salt. With [`write`](super::write), the deterministic half, it makes
    /// [`Export::to_der`].
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] when `rng` fails, [`Error::InvalidName`] for a name
    /// outside the Basic Multilingual Plane, and the errors of
    /// [`MacOptions::generate`] and [`ShroudedKeyBag::encrypt`].
    pub fn to_safes(
        &self,
        password: Option<&[u8]>,
        options: &ExportOptions,
        rng: &mut impl Rng,
    ) -> Result<(Vec<SafeContents>, Option<MacParameters>), Error> {
        let local_key_id = match (&self.key, &self.certificate) {
            (Some(_), Some(certificate)) => {
                let mut id = Vec::new();
                id.extend_from_slice(&Sha1::digest(certificate));
                Some(id)
            }
            _ => None,
        };
        let mut safes = Vec::new();
        let mut bags = Vec::new();
        let ca = self.ca_certificates.iter().zip(
            self.ca_names
                .iter()
                .map(Some)
                .chain(core::iter::repeat(None)),
        );
        let leaf = self
            .certificate
            .iter()
            .map(|certificate| (certificate, self.name.as_ref(), local_key_id.as_deref()));
        let others = ca.map(|(certificate, name)| {
            (
                &certificate.der,
                name.or(certificate.friendly_name.as_ref()),
                certificate.local_key_id.as_deref(),
            )
        });
        for (certificate, name, id) in leaf.chain(others) {
            let mut attributes = Attributes::default();
            if let Some(name) = name {
                attributes.push_friendly_name(name)?;
            }
            if let Some(id) = id {
                attributes.push_local_key_id(id);
            }
            if !self.trusted_key_usage.is_empty() {
                attributes.push_trusted_key_usage(&self.trusted_key_usage);
            }
            bags.push(SafeBag {
                value: BagValue::Cert(CertBag::x509_certificate(certificate)),
                attributes,
            });
        }
        if !bags.is_empty() {
            let encryption = match &options.cert_encryption {
                Some(encryption) => Some(encryption.generate(rng)?),
                None => None,
            };
            safes.push(SafeContents { encryption, bags });
        }
        if let Some(key) = &self.key {
            let key = match self.key_usage {
                Some(usage) => {
                    let bits: &[u8] = match usage {
                        KeyUsage::Exchange => &[0x10],
                        KeyUsage::Signature => &[0x80],
                    };
                    let unused = bits[0].trailing_zeros() as u8;
                    let mut value = Writer::new();
                    value.write(&BitString::new(unused, bits)?);
                    let mut attributes = Attributes::default();
                    attributes.push(&KEY_USAGE, &[&value.into_vec()])?;
                    key.with_key_attributes(&attributes)?
                }
                None => key.clone(),
            };
            let mut attributes = Attributes::default();
            if let Some(name) = &self.name {
                attributes.push_friendly_name(name)?;
            }
            if let Some(id) = &local_key_id {
                attributes.push_local_key_id(id);
            }
            if let Some(csp) = &self.csp_name {
                attributes.push_csp_name(csp);
            }
            if self.local_machine_keyset {
                attributes.push_local_machine_keyset();
            }
            let value = match &options.key_encryption {
                Some(encryption) => BagValue::ShroudedKey(ShroudedKeyBag::encrypt(
                    &key,
                    password,
                    &encryption.generate(rng)?,
                )?),
                None => BagValue::Key(key),
            };
            safes.push(SafeContents {
                encryption: None,
                bags: alloc::vec![SafeBag { value, attributes }],
            });
        }
        let mac = match &options.mac {
            Some(mac) => Some(mac.generate(rng)?),
            None => None,
        };
        Ok((safes, mac))
    }

    /// The file, encrypted and protected under `password` as `options` say,
    /// with salts and IVs drawn from `rng`.
    ///
    /// # Errors
    ///
    /// The errors of [`Export::to_safes`] and [`write`](super::write).
    pub fn to_der(
        &self,
        password: Option<&[u8]>,
        options: &ExportOptions,
        rng: &mut impl Rng,
    ) -> Result<Vec<u8>, Error> {
        let (safes, mac) = self.to_safes(password, options, rng)?;
        write_twopass(&safes, mac.as_ref(), password, password)
    }

    /// [`Export::to_der`] with one password for the MAC and another for
    /// the encryption, as `-twopass` writes.
    ///
    /// # Errors
    ///
    /// The errors of [`Export::to_der`].
    pub fn to_der_twopass(
        &self,
        mac_password: Option<&[u8]>,
        password: Option<&[u8]>,
        options: &ExportOptions,
        rng: &mut impl Rng,
    ) -> Result<Vec<u8>, Error> {
        let (safes, mac) = self.to_safes(password, options, rng)?;
        write_twopass(&safes, mac.as_ref(), mac_password, password)
    }
}
