//! A certificate file as the oracle's store opens one: PEM or DER
//! certificates, or a PKCS #12 file, whose certificates come with the
//! friendly name and local key identifier of their bags. `pkcs12 -export
//! -certfile` and every certificate option of `ocsp` read files so.
//!
//! The store opens a PKCS #12 file with no MAC under the absent password,
//! and one with a MAC under the empty password if that verifies, else
//! under the command's certificate-file password (`-passcerts`), else
//! under one it asks for. A file that does not open, or holds no
//! certificate, is one it cannot decode.

use oxi_ssl::pkcs::pkcs12::{BagValue, Error, Limits, Pfx, SafeBag};
use oxi_ssl::x509::Certificate;

use crate::Io;
use crate::keys::pass;
use crate::verification::{self, Stop, store_path};

/// The longest answer to the password prompt.
const PROMPT_MAX: usize = 1024;

/// A certificate the store read, with what its PKCS #12 bag said of it.
pub struct Stored {
    /// The certificate.
    pub certificate: Certificate,
    /// The bag's friendly name, the first value when it is a BMPString.
    pub friendly_name: Option<String>,
    /// The bag's local key identifier, the first value when it is an OCTET
    /// STRING.
    pub local_key_id: Option<Vec<u8>>,
}

/// The certificates of the file `name`, named in the messages as `what`,
/// a PKCS #12 file opened as the module says with `password` as the
/// certificate-file password.
///
/// # Errors
///
/// [`Stop`] after the oracle's message for a file that does not open or
/// holds no certificate.
pub fn load(
    name: &[u8],
    what: &str,
    password: Option<&[u8]>,
    io: &mut Io<'_>,
) -> Result<Vec<Stored>, Stop> {
    let pfx = std::fs::read(store_path(name))
        .ok()
        .and_then(|bytes| Pfx::from_der(&bytes, &Limits::default()).ok());
    let Some(pfx) = pfx else {
        let found = verification::load_certificates(name, what, io)?;
        return Ok(found
            .into_iter()
            .map(|certificate| Stored {
                certificate,
                friendly_name: None,
                local_key_id: None,
            })
            .collect());
    };
    let found: Vec<Stored> = open(&pfx, password, io)
        .unwrap_or_default()
        .iter()
        .filter_map(stored)
        .collect();
    if found.is_empty() {
        say!(io.stderr, "Could not find or decode ", what, " from ", name);
        return Err(Stop(1));
    }
    Ok(found)
}

/// The certificates of the file `name` alone, as [`load`] reads them with
/// no certificate-file password.
///
/// # Errors
///
/// As for [`load`].
pub fn certificates(name: &[u8], what: &str, io: &mut Io<'_>) -> Result<Vec<Certificate>, Stop> {
    load(name, what, None, io)
        .map(|found| found.into_iter().map(|stored| stored.certificate).collect())
}

/// Every bag of `pfx`, opened as the store opens it.
fn open(pfx: &Pfx, password: Option<&[u8]>, io: &mut Io<'_>) -> Result<Vec<SafeBag>, Error> {
    if pfx.mac_data().is_none() {
        return pfx.decrypt_with(None);
    }
    let opened = pfx.decrypt_all(b"").or_else(|_| match password {
        Some(password) => pfx.decrypt_all(password),
        None => pass::prompt_verified(
            b"Enter pass phrase for PKCS12 import pass phrase:",
            false,
            PROMPT_MAX,
            "-passcerts",
            io,
        )
        .map_or(Err(Error::MacMismatch), |password| {
            pfx.decrypt_all(&password)
        }),
    });
    opened.map(|(_, bags)| bags)
}

/// The certificate a bag holds, if it holds an X.509 certificate that
/// decodes, with its bag's attributes.
fn stored(bag: &SafeBag) -> Option<Stored> {
    let BagValue::Cert(cert) = &bag.value else {
        return None;
    };
    Some(Stored {
        certificate: Certificate::from_der(cert.x509_der()?).ok()?,
        friendly_name: bag.attributes.friendly_name(),
        local_key_id: bag.attributes.local_key_id().map(<[u8]>::to_vec),
    })
}
