//! The PFX (RFC 7292, section 4): the authenticated safe, its contents, and
//! the MAC over them.

use alloc::vec::Vec;
use core::cell::Cell;

use oxi_ssl_asn1::{
    Integer, ObjectIdentifier, OctetString, Reader, Tag, Writer, ber_to_der, ber_to_der_prefix,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::bag::{
    BagBudget, BagValue, KeyBag, SafeBag, ShroudedKeyBag, decode_safe_contents,
    encode_safe_contents,
};
use super::mac::{MacData, MacParameters};
use super::scheme::{EncryptionScheme, MAX_ITERATIONS};
use super::{Error, Limits, password};
use crate::AlgorithmIdentifier;
use crate::encrypted::Padding;

/// `id-data` (RFC 5652, section 4).
const DATA: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.7.1");
/// `id-encryptedData` (RFC 5652, section 8).
const ENCRYPTED_DATA: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.7.6");

/// `[0] IMPLICIT OCTET STRING`, primitive.
const ENCRYPTED_CONTENT: Tag = Tag::context(0);
/// The same, constructed from segments, as BER allows.
const ENCRYPTED_CONTENT_SEGMENTED: Tag = Tag::context_constructed(0);

/// A PFX read but not decrypted: the authenticated safe and the MAC.
///
/// Every derivation it runs, for its MAC, its safes, and the keys in them
/// ([`Pfx::decrypt_key`]), is charged to one budget of iterations, and every
/// safe and bag read to one budget of bags, both from the [`Limits`] it was
/// read with, so a file can make its reader do only so much work however
/// the reader walks it.
#[derive(Debug)]
pub struct Pfx {
    /// The contents of the authSafe's OCTET STRING, as the MAC covers them.
    auth_safe: Zeroizing<Vec<u8>>,
    mac: Option<MacData>,
    limits: Limits,
    iterations_left: Cell<u64>,
    bags_left: Cell<usize>,
}

/// One ContentInfo of the authenticated safe.
#[derive(Debug)]
pub struct Safe<'a> {
    pfx: &'a Pfx,
    content: SafeContent,
}

/// What a safe holds. A `data` safe may hold keys in the clear, so two
/// compare in constant time over its bytes.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum SafeContent {
    /// `data`: a SafeContents in the clear, as encoded.
    Data(Zeroizing<Vec<u8>>),
    /// `encryptedData`: a SafeContents encrypted with a password.
    Encrypted {
        /// The DER of the contentEncryptionAlgorithm.
        algorithm: Vec<u8>,
        /// The encryptedContent.
        ciphertext: Vec<u8>,
    },
    /// Another content type, such as `envelopedData`, which public-key
    /// privacy mode uses and oxi-ssl does not read.
    Other(ObjectIdentifier),
}

impl PartialEq for SafeContent {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Data(ours), Self::Data(theirs)) => {
                bool::from(ours.as_slice().ct_eq(theirs.as_slice()))
            }
            (
                Self::Encrypted {
                    algorithm,
                    ciphertext,
                },
                Self::Encrypted {
                    algorithm: other_algorithm,
                    ciphertext: other_ciphertext,
                },
            ) => algorithm == other_algorithm && ciphertext == other_ciphertext,
            (Self::Other(ours), Self::Other(theirs)) => ours == theirs,
            _ => false,
        }
    }
}

impl Eq for SafeContent {}

/// The bags of one safe, decrypted, and how the safe was encrypted: what a
/// file is read into and written from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeContents {
    /// The encryption, or `None` for a `data` safe.
    pub encryption: Option<EncryptionScheme>,
    /// The bags, in order.
    pub bags: Vec<SafeBag>,
}

/// The password a file opens with, as [`Pfx::resolve_password`] finds it.
/// Two compare in constant time over the password's bytes.
#[derive(Clone)]
pub struct ResolvedPassword {
    password: Option<Zeroizing<Vec<u8>>>,
    legacy: bool,
}

impl PartialEq for ResolvedPassword {
    fn eq(&self, other: &Self) -> bool {
        let passwords = match (&self.password, &other.password) {
            (Some(ours), Some(theirs)) => bool::from(ours.as_slice().ct_eq(theirs.as_slice())),
            (None, None) => true,
            _ => false,
        };
        passwords && self.legacy == other.legacy
    }
}

impl Eq for ResolvedPassword {}

impl core::fmt::Debug for ResolvedPassword {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResolvedPassword")
            .field("absent", &self.password.is_none())
            .field("legacy", &self.legacy)
            .finish_non_exhaustive()
    }
}

impl ResolvedPassword {
    /// The password to decrypt with.
    pub fn password(&self) -> Option<&[u8]> {
        self.password.as_deref().map(Vec::as_slice)
    }

    /// Whether it is the legacy form, the given bytes read as ISO 8859-1,
    /// for which OpenSSL warns "using broken algorithm".
    pub fn is_legacy(&self) -> bool {
        self.legacy
    }
}

impl Pfx {
    /// Reads a PFX from DER or BER.
    ///
    /// ```text
    /// PFX ::= SEQUENCE {
    ///   version     INTEGER {v3(3)}(v3,...),
    ///   authSafe    ContentInfo,
    ///   macData     MacData OPTIONAL }
    /// ```
    ///
    /// As OpenSSL reads one, any version is taken, and bytes after a PFX
    /// of definite length are ignored.
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] for input or DER longer than
    /// [`Limits::max_size`], [`Error::Der`] when the input is not that
    /// structure, [`Error::UnsupportedContentType`] when the authSafe is not `data`
    /// (public-key integrity mode signs it), and the MacData's errors:
    /// [`Error::UnsupportedMac`] for a digest or scheme oxi-ssl lacks, and
    /// [`Error::InvalidParameters`] for an iteration count of 0 or above 2^31
    /// − 1. A PBMAC1 key length is checked where a key is derived: verifying
    /// takes 20 to 64 bytes, and writing 1 to 64.
    pub fn from_der(der: &[u8], limits: &Limits) -> Result<Self, Error> {
        if der.len() > limits.max_size {
            return Err(Error::TooLarge);
        }
        let der = ber_to_der(first_element(der), &[], limits.max_size).map_err(too_large)?;
        let mut reader = Reader::new(&der);
        let mut fields = reader.read_sequence()?;
        reader.finish()?;
        fields.read::<Integer>()?;
        let mut content_info = fields.read_sequence()?;
        if content_info.read::<ObjectIdentifier>()? != DATA {
            return Err(Error::UnsupportedContentType);
        }
        let mut content = content_info.read_explicit(0)?;
        let auth_safe = Zeroizing::new(content.read::<OctetString>()?.as_bytes().to_vec());
        content.finish()?;
        content_info.finish()?;
        let mac = if fields.is_empty() {
            None
        } else {
            Some(MacData::decode(&mut fields)?)
        };
        fields.finish()?;
        Ok(Self {
            auth_safe,
            mac,
            limits: limits.clone(),
            iterations_left: Cell::new(limits.max_total_iterations),
            bags_left: Cell::new(limits.max_bags),
        })
    }

    /// The MacData, or `None` for a file with no MAC.
    pub fn mac_data(&self) -> Option<&MacData> {
        self.mac.as_ref()
    }

    /// Charges a derivation of `iterations` to the budget, refusing one
    /// above the per-derivation limit or past the budget before anything is
    /// derived.
    fn charge(&self, iterations: u32) -> Result<(), Error> {
        if iterations > self.limits.max_iterations {
            return Err(Error::TooManyIterations);
        }
        let left = self
            .iterations_left
            .get()
            .checked_sub(u64::from(iterations))
            .ok_or(Error::WorkLimit)?;
        self.iterations_left.set(left);
        Ok(())
    }

    /// Checks the MAC under exactly `password`; an absent password and the
    /// empty one key the appendix B MAC differently.
    ///
    /// # Errors
    ///
    /// [`Error::MissingMac`] when the file has none, [`Error::MacMismatch`]
    /// when it does not verify, [`Error::TooManyIterations`] and
    /// [`Error::WorkLimit`] from the limits, and [`Error::UnsupportedMac`].
    pub fn verify_mac(&self, password: Option<&[u8]>) -> Result<(), Error> {
        let mac = self.mac.as_ref().ok_or(Error::MissingMac)?;
        self.charge(mac.parameters.work().get())?;
        if bool::from(mac.verify(password, &self.auth_safe)?) {
            Ok(())
        } else {
            Err(Error::MacMismatch)
        }
    }

    /// The password that opens the file, found as OpenSSL's `pkcs12`
    /// command finds it from the one it is given: the MAC is checked with
    /// `password`; when that fails, the empty password is tried again as an
    /// absent one, and a password with bytes outside ASCII in its legacy
    /// form, each byte read as ISO 8859-1 ([`ResolvedPassword::is_legacy`]).
    /// The form that verifies is the one to decrypt with.
    ///
    /// That order shows in the time a wrong password takes: one derivation
    /// when it is all ASCII, two when it is empty or holds a byte outside
    /// ASCII. So the time tells whether a wrong password was ASCII, as it
    /// does in OpenSSL, whose retries this follows.
    ///
    /// # Errors
    ///
    /// [`Error::MissingMac`] for a file with no MAC, which has no password
    /// to find ([`Pfx::decrypt_with`] reads one), [`Error::MacMismatch`] when
    /// no form verifies, and the other errors of [`Pfx::verify_mac`].
    pub fn resolve_password(&self, password: &[u8]) -> Result<ResolvedPassword, Error> {
        let given = || ResolvedPassword {
            password: Some(Zeroizing::new(password.to_vec())),
            legacy: false,
        };
        if self.mac.is_none() {
            return Err(Error::MissingMac);
        }
        match self.verify_mac(Some(password)) {
            Err(Error::MacMismatch) => {}
            Ok(()) => return Ok(given()),
            Err(error) => return Err(error),
        }
        if password.is_empty() {
            self.verify_mac(None)?;
            return Ok(ResolvedPassword {
                password: None,
                legacy: false,
            });
        }
        // The lengths differ exactly when a byte is outside ASCII; otherwise
        // the legacy form is the password itself.
        let legacy = password::latin1_as_utf8(password);
        if legacy.len() == password.len() {
            return Err(Error::MacMismatch);
        }
        self.verify_mac(Some(&legacy))?;
        Ok(ResolvedPassword {
            password: Some(legacy),
            legacy: true,
        })
    }

    /// The ContentInfos of the authenticated safe, in order.
    ///
    /// ```text
    /// AuthenticatedSafe ::= SEQUENCE OF ContentInfo
    /// EncryptedData ::= SEQUENCE {
    ///   version               CMSVersion,
    ///   encryptedContentInfo  EncryptedContentInfo,
    ///   unprotectedAttrs      [1] IMPLICIT UnprotectedAttributes OPTIONAL }
    /// EncryptedContentInfo ::= SEQUENCE {
    ///   contentType                 ContentType,
    ///   contentEncryptionAlgorithm  ContentEncryptionAlgorithmIdentifier,
    ///   encryptedContent            [0] IMPLICIT EncryptedContent OPTIONAL }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when the contents are not that structure, an
    /// encryptedData without its encryptedContent among them,
    /// [`Error::TooManyBags`] past the budget of bags, which each safe
    /// counts against, and [`Error::TooLarge`].
    pub fn safes(&self) -> Result<Vec<Safe<'_>>, Error> {
        let der = crate::EncryptedPrivateKeyInfo::ber_to_der(&self.auth_safe, self.limits.max_size)
            .map_err(too_large)?;
        let mut reader = Reader::new(&der);
        let mut infos = reader.read_sequence()?;
        reader.finish()?;
        let mut safes = Vec::new();
        while !infos.is_empty() {
            self.take_bag()?;
            let mut info = infos.read_sequence()?;
            let content_type = info.read::<ObjectIdentifier>()?;
            let content = if content_type == DATA {
                let mut content = info.read_explicit(0)?;
                let data = content.read::<OctetString>()?.as_bytes();
                content.finish()?;
                SafeContent::Data(Zeroizing::new(data.to_vec()))
            } else if content_type == ENCRYPTED_DATA {
                let mut content = info.read_explicit(0)?;
                let mut encrypted_data = content.read_sequence()?;
                content.finish()?;
                encrypted_data.read::<u64>()?;
                let mut fields = encrypted_data.read_sequence()?;
                fields.read::<ObjectIdentifier>()?;
                let algorithm = AlgorithmIdentifier::decode(&mut fields)?;
                let ciphertext = encrypted_content(&mut fields)?;
                fields.finish()?;
                // Unprotected attributes are read past.
                if encrypted_data.peek_tag()? == Some(Tag::context_constructed(1)) {
                    encrypted_data.read_element()?;
                }
                encrypted_data.finish()?;
                let mut algorithm_der = Writer::new();
                algorithm.encode(&mut algorithm_der);
                SafeContent::Encrypted {
                    algorithm: algorithm_der.into_vec(),
                    ciphertext,
                }
            } else {
                if !info.is_empty() {
                    info.read_element()?;
                }
                SafeContent::Other(content_type)
            };
            info.finish()?;
            safes.push(Safe { pfx: self, content });
        }
        Ok(safes)
    }

    fn take_bag(&self) -> Result<(), Error> {
        let left = self
            .bags_left
            .get()
            .checked_sub(1)
            .ok_or(Error::TooManyBags)?;
        self.bags_left.set(left);
        Ok(())
    }

    /// Decrypts a shrouded key from this file with `password`, charging
    /// the derivation to the file's budget.
    ///
    /// # Errors
    ///
    /// The errors of [`ShroudedKeyBag::decrypt`] and [`Error::WorkLimit`].
    pub fn decrypt_key(
        &self,
        bag: &ShroudedKeyBag,
        password: Option<&[u8]>,
    ) -> Result<KeyBag, Error> {
        self.charge(bag.scheme()?.iterations().get())?;
        bag.decrypt(password, self.limits.max_iterations)
    }

    /// Reads, checks, and decrypts the whole file with one password, as
    /// OpenSSL's `pkcs12` command does: the password is resolved through
    /// the MAC ([`Pfx::resolve_password`]), every safe is decrypted with the
    /// form that verified, and so is every shrouded key, which comes back as
    /// a key bag. Bags nested in safeContentsBags take their parent's place,
    /// in order.
    ///
    /// A file with no MAC is refused: anyone can strip a MAC and add safes
    /// of their own. Reading one anyway is [`Pfx::decrypt_with`], as
    /// `-nomacver` reads, where OpenSSL warns "MAC is absent".
    ///
    /// # Errors
    ///
    /// [`Error::MissingMac`] for a file with no MAC, and the errors of
    /// [`Pfx::resolve_password`] and [`Pfx::decrypt_with`].
    pub fn decrypt_all(&self, password: &[u8]) -> Result<(ResolvedPassword, Vec<SafeBag>), Error> {
        let resolved = self.resolve_password(password)?;
        let bags = self.decrypt_with(resolved.password())?;
        Ok((resolved, bags))
    }

    /// Decrypts every safe and shrouded key with `password` without
    /// checking the MAC, as `-nomacver` reads, as a file with no MAC is read,
    /// and as `-twopass` reads after checking the MAC with its own password
    /// ([`Pfx::verify_mac`]). Nothing here vouches for what the file holds. Bags
    /// nested in safeContentsBags take their parent's place, in order.
    ///
    /// # Errors
    ///
    /// The errors of [`Pfx::safes`], [`Safe::contents`], and
    /// [`Pfx::decrypt_key`].
    pub fn decrypt_with(&self, password: Option<&[u8]>) -> Result<Vec<SafeBag>, Error> {
        let mut out = Vec::new();
        for safe in self.safes()? {
            let contents = safe.contents(password)?;
            self.flatten(contents.bags, password, &mut out)?;
        }
        Ok(out)
    }

    fn flatten(
        &self,
        bags: Vec<SafeBag>,
        password: Option<&[u8]>,
        out: &mut Vec<SafeBag>,
    ) -> Result<(), Error> {
        for bag in bags {
            match bag.value {
                BagValue::SafeContents(nested) => self.flatten(nested, password, out)?,
                BagValue::ShroudedKey(key) => out.push(SafeBag {
                    value: BagValue::Key(self.decrypt_key(&key, password)?),
                    attributes: bag.attributes,
                }),
                value => out.push(SafeBag {
                    value,
                    attributes: bag.attributes,
                }),
            }
        }
        Ok(())
    }
}

/// The encryptedContent, whole: primitive, or in the segments BER allows.
fn encrypted_content(fields: &mut Reader<'_>) -> Result<Vec<u8>, Error> {
    match fields.peek_tag()? {
        Some(ENCRYPTED_CONTENT) => Ok(fields.read_element()?.contents().to_vec()),
        Some(ENCRYPTED_CONTENT_SEGMENTED) => {
            let mut segments = fields.read_constructed(ENCRYPTED_CONTENT_SEGMENTED)?;
            let mut out = Vec::new();
            while !segments.is_empty() {
                out.extend_from_slice(segments.read::<OctetString>()?.as_bytes());
            }
            Ok(out)
        }
        Some(found) => Err(Error::Der(oxi_ssl_asn1::Error::UnexpectedTag {
            expected: ENCRYPTED_CONTENT,
            found,
        })),
        None => Err(Error::Der(oxi_ssl_asn1::Error::Truncated)),
    }
}

/// The first element of `der` when its length is definite, which is all
/// OpenSSL reads of a file; otherwise all of `der`.
fn first_element(der: &[u8]) -> &[u8] {
    let mut reader = Reader::new(der);
    match reader.read_element() {
        Ok(element) => {
            let contents = element.contents();
            let end = contents.as_ptr() as usize - der.as_ptr() as usize + contents.len();
            der.get(..end).unwrap_or(der)
        }
        Err(_) => der,
    }
}

fn too_large(error: oxi_ssl_asn1::Error) -> Error {
    match error {
        oxi_ssl_asn1::Error::TooLarge => Error::TooLarge,
        other => Error::Der(other),
    }
}

impl Safe<'_> {
    /// What the safe holds.
    pub fn content(&self) -> &SafeContent {
        &self.content
    }

    /// The encryption scheme, for an `encryptedData` safe.
    pub fn encryption(&self) -> Option<Result<EncryptionScheme, Error>> {
        match &self.content {
            SafeContent::Encrypted { algorithm, .. } => Some(scheme_of(algorithm)),
            _ => None,
        }
    }

    /// The safe's bags, decrypted with `password` when it is encrypted,
    /// with the scheme it was encrypted with. Shrouded keys stay encrypted
    /// ([`Pfx::decrypt_key`]). Decrypted bytes are read as a SafeContents
    /// whether or not their padding checks, so the time taken does not tell
    /// bad padding from bad contents; both give one error.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedContentType`] for a content type other than data
    /// and encryptedData, the errors of [`EncryptionScheme::from_algorithm`],
    /// [`Error::TooManyIterations`] and [`Error::WorkLimit`] from the limits,
    /// [`Error::DecryptionFailed`] for a wrong password, [`Error::Der`] for a
    /// SafeContents in the clear that is not one, and [`Error::TooManyBags`],
    /// [`Error::NestingTooDeep`], and [`Error::TooLarge`] past the limits.
    pub fn contents(&self, password: Option<&[u8]>) -> Result<SafeContents, Error> {
        let pfx = self.pfx;
        let mut bags_left = pfx.bags_left.get();
        let mut budget = BagBudget {
            bags_left: &mut bags_left,
            nesting_left: pfx.limits.max_nesting,
        };
        let result = match &self.content {
            SafeContent::Data(data) => {
                let der = crate::EncryptedPrivateKeyInfo::ber_to_der(data, pfx.limits.max_size)
                    .map_err(too_large)?;
                decode_safe_contents(&der, &mut budget).map(|bags| SafeContents {
                    encryption: None,
                    bags,
                })
            }
            SafeContent::Encrypted {
                algorithm,
                ciphertext,
            } => {
                let scheme = scheme_of(algorithm)?;
                let (plaintext, padding) = open_safe(pfx, &scheme, ciphertext, password)?;
                bags_from_plaintext(&plaintext, padding, pfx.limits.max_size, &mut budget).map(
                    |bags| SafeContents {
                        encryption: Some(scheme),
                        bags,
                    },
                )
            }
            SafeContent::Other(_) => Err(Error::UnsupportedContentType),
        };
        pfx.bags_left.set(bags_left);
        result
    }
}

/// The content of an encrypted safe, `ciphertext` under `scheme`,
/// decrypted with `password` once its iterations are charged to `pfx`'s
/// budget: the plaintext, whole, and what its padding says. The part of
/// [`Safe::contents`] that a secret reaches, kept out of line between the
/// reading of the file's bytes and of the plaintext so that a
/// constant-time scan can start at it.
#[inline(never)]
fn open_safe(
    pfx: &Pfx,
    scheme: &EncryptionScheme,
    ciphertext: &[u8],
    password: Option<&[u8]>,
) -> Result<(Zeroizing<Vec<u8>>, Padding), Error> {
    pfx.charge(scheme.iterations().get())?;
    scheme.check(ciphertext, pfx.limits.max_iterations)?;
    let (plaintext, padding) = scheme.decrypt(ciphertext, password);
    Ok((plaintext, padding))
}

/// The decrypted bytes of a safe read as a SafeContents as far as their own
/// encoding goes, never as far as the padding says, then refused unless the
/// padding checks and ends them there, so that a wrong password, bad
/// padding, and bytes of the wrong structure give one error after the same
/// reading; a limit the bags pass is told as itself when the padding
/// checks. The DER's tags and lengths decide the reading, as for any
/// SafeContents; the keys inside, in key bags or shrouded, are copied and
/// not looked at. This is the one place the padding's verdict decides
/// anything. It runs outside the roots of `scripts/ct-scans/pkcs12.scan`,
/// which counts the heap as secret, so that no DER reader is reached from
/// one; the verdict itself is folded by [`Padding::ends_at`], which
/// `pkcs8.scan` roots.
#[inline(never)]
fn bags_from_plaintext(
    plaintext: &[u8],
    padding: Padding,
    max_size: usize,
    budget: &mut BagBudget<'_>,
) -> Result<Vec<SafeBag>, Error> {
    let read = ber_to_der_prefix(plaintext, &[], max_size).map_err(too_large);
    let ends = padding.ends_at(read.as_ref().map_or(0, |(_, len)| *len));
    let bags = read.and_then(|(der, _)| decode_safe_contents(&der, budget));
    match bags {
        Ok(bags) if bool::from(ends) => Ok(bags),
        Err(error @ (Error::TooManyBags | Error::NestingTooDeep)) if bool::from(ends) => Err(error),
        _ => Err(Error::DecryptionFailed),
    }
}

fn scheme_of(algorithm: &[u8]) -> Result<EncryptionScheme, Error> {
    let mut reader = Reader::new(algorithm);
    let algorithm = AlgorithmIdentifier::decode(&mut reader)?;
    EncryptionScheme::from_algorithm(&algorithm)
}

/// Writes a PFX holding `safes`, each encrypted under `password` with the
/// scheme it names or in the clear, with the MAC `mac` sets out computed
/// under `password`, or with none. Nothing is drawn at random: the schemes
/// and the MAC carry their salts and IVs, so the same arguments always give
/// the same bytes. Shrouded keys are written as they are; encrypt them
/// first with [`ShroudedKeyBag::encrypt`].
///
/// # Errors
///
/// [`Error::InvalidParameters`] for an iteration count above 2^31 − 1 or a
/// PBMAC1 key length of 0 or above 64 bytes, and [`Error::UnsupportedMac`]
/// for a MAC digest the MAC does not run over.
pub fn write(
    safes: &[SafeContents],
    mac: Option<&MacParameters>,
    password: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    write_twopass(safes, mac, password, password)
}

/// [`write()`] with the MAC computed under `mac_password` and the safes
/// encrypted under `password`, as `-twopass` writes.
///
/// # Errors
///
/// The errors of [`write()`].
pub fn write_twopass(
    safes: &[SafeContents],
    mac: Option<&MacParameters>,
    mac_password: Option<&[u8]>,
    password: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    let mut encoded = Vec::with_capacity(safes.len());
    for safe in safes {
        let mut contents = Writer::new();
        encode_safe_contents(&safe.bags, &mut contents);
        let contents = Zeroizing::new(contents.into_vec());
        encoded.push(match &safe.encryption {
            None => (None, contents),
            Some(scheme) => {
                if scheme.iterations().get() > MAX_ITERATIONS {
                    return Err(Error::InvalidParameters);
                }
                (
                    Some(scheme),
                    Zeroizing::new(scheme.encrypt(&contents, password)?),
                )
            }
        });
    }
    let mut auth_safe = Writer::new();
    auth_safe.sequence(|w| {
        for (scheme, bytes) in &encoded {
            w.sequence(|w| match scheme {
                None => {
                    w.write(&DATA);
                    w.explicit(0, |w| w.write(&OctetString::new(bytes)));
                }
                Some(scheme) => {
                    w.write(&ENCRYPTED_DATA);
                    w.explicit(0, |w| {
                        w.sequence(|w| {
                            w.write(&0u64);
                            w.sequence(|w| {
                                w.write(&DATA);
                                scheme.encode(w);
                                w.element(ENCRYPTED_CONTENT, bytes);
                            });
                        });
                    });
                }
            });
        }
    });
    drop(encoded);
    let auth_safe = Zeroizing::new(auth_safe.into_vec());
    let mac = match mac {
        Some(parameters) => {
            if parameters.work().get() > MAX_ITERATIONS
                || parameters.iterations.get() > MAX_ITERATIONS
            {
                return Err(Error::InvalidParameters);
            }
            Some((parameters, parameters.compute(mac_password, &auth_safe)?))
        }
        None => None,
    };
    let mut writer = Writer::new();
    writer.sequence(|w| {
        w.write(&3u64);
        w.sequence(|w| {
            w.write(&DATA);
            w.explicit(0, |w| w.write(&OctetString::new(&auth_safe)));
        });
        if let Some((parameters, value)) = &mac {
            parameters.encode(value, w);
        }
    });
    Ok(writer.into_vec())
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::num::NonZeroU32;

    use oxi_ssl_asn1::{ObjectIdentifier, Writer};

    use super::{Pfx, Safe, SafeContent, SafeContents, write};
    use crate::pkcs12::bag::{BagValue, OtherBag, SafeBag, encode_safe_contents};
    use crate::pkcs12::{EncryptionScheme, Error, Limits, MacAlgorithm, MacParameters};
    use crate::{Pbes2Cipher, Pbes2Parameters, Pbkdf2Prf};

    /// A safe whose decrypted bytes are a whole SafeContents but end in
    /// padding that does not check is refused, as a wrong password is: the
    /// ciphertext of the SafeContents and one more block, cut back to the
    /// SafeContents' own blocks, which end in a zero byte.
    #[test]
    fn a_safe_with_bad_padding_is_refused_whatever_it_holds() {
        let scheme = EncryptionScheme::Pbes2(Pbes2Parameters {
            salt: vec![1; 16],
            iterations: NonZeroU32::MIN,
            prf: Pbkdf2Prf::HMAC_SHA256,
            cipher: Pbes2Cipher::Aes128Cbc,
            iv: vec![2; 16],
        });
        let mut bags = vec![];
        // Other bags of a NULL value until the encoding fills whole blocks.
        let der = loop {
            bags.push(SafeBag::new(BagValue::Other(OtherBag {
                bag_id: ObjectIdentifier::from_dotted("1.2.3"),
                value: vec![0x05, 0x00],
            })));
            let mut contents = Writer::new();
            encode_safe_contents(&bags, &mut contents);
            let der = contents.into_vec();
            if der.len().is_multiple_of(16) {
                break der;
            }
        };
        assert_eq!(der.last(), Some(&0));
        let mut extended = der.clone();
        extended.extend_from_slice(&[0; 16]);
        let ciphertext = scheme.encrypt(&extended, Some(b"pw")).expect("encrypts");
        let cut = ciphertext[..der.len()].to_vec();
        scheme.check(&cut, 1).expect("whole blocks");
        let (plaintext, padding) = scheme.decrypt(&cut, Some(b"pw"));
        assert_eq!(plaintext.as_slice(), der);
        assert!(!bool::from(padding.ends_at(der.len())));
        let file = write(
            &[SafeContents {
                encryption: None,
                bags: vec![],
            }],
            None,
            None,
        )
        .expect("writes");
        let pfx = Pfx::from_der(&file, &Limits::default()).expect("reads");
        let safe = Safe {
            pfx: &pfx,
            content: SafeContent::Encrypted {
                algorithm: scheme.to_der(),
                ciphertext: cut,
            },
        };
        assert_eq!(
            safe.contents(Some(b"pw")).err(),
            Some(Error::DecryptionFailed)
        );
    }

    /// A wrong password costs one MAC derivation when it is all ASCII and
    /// two when it holds a byte outside ASCII, whose legacy form is tried
    /// too, as [`Pfx::resolve_password`] says: under a budget of two
    /// derivations, the right password still opens the file after a wrong
    /// ASCII one, and no longer does after a wrong one outside ASCII.
    #[test]
    fn a_wrong_ascii_password_derives_once() {
        let mac = MacParameters {
            algorithm: MacAlgorithm::Hmac(oxi_ssl_hash::Algorithm::Sha256),
            salt: vec![3; 16],
            iterations: NonZeroU32::new(10).expect("nonzero"),
        };
        let safes = [SafeContents {
            encryption: None,
            bags: vec![],
        }];
        let file = write(&safes, Some(&mac), Some(b"pw")).expect("writes");
        let limits = Limits {
            max_total_iterations: 2 * 10,
            ..Limits::default()
        };
        let pfx = Pfx::from_der(&file, &limits).expect("reads");
        assert_eq!(
            pfx.resolve_password(b"wrong").err(),
            Some(Error::MacMismatch)
        );
        assert!(pfx.resolve_password(b"pw").is_ok());
        let pfx = Pfx::from_der(&file, &limits).expect("reads");
        assert_eq!(
            pfx.resolve_password("wr\u{f6}ng".as_bytes()).err(),
            Some(Error::MacMismatch)
        );
        assert_eq!(pfx.resolve_password(b"pw").err(), Some(Error::WorkLimit));
    }
}
