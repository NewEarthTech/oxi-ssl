//! A certificate file as the oracle's store opens one: PEM or DER
//! certificates, or a PKCS #12 file, whose certificates come with the
//! friendly name and local key identifier of their bags. `pkcs12 -export
//! -certfile` and every certificate option of `ocsp` read files so.
//!
//! The store opens a PKCS #12 file with no MAC under the absent password,
//! and one with a MAC under the empty password if that verifies, else the
//! absent one, else the command's certificate-file password
//! (`-passcerts`), else one it asks for. A MAC that does not verify under
//! a password, or cannot be verified at all (a PBMAC1 key length outside
//! 20 to 64 bytes), moves it on to the next, as the oracle moves on; a
//! file that fails after its MAC verified does not. Each password is tried
//! on a read of its own,
//! with the whole budget of [`Limits`], so the two that fail first spend
//! none of the one that opens the file. Then it reads the safes with the
//! password that opened the file, as the oracle's store does, decrypting
//! each shrouded key and keeping only what the bags hold beside it: a key
//! that does not decrypt refuses the file, as the oracle refuses it, while
//! one oxi-ssl cannot decrypt at all, under a scheme it lacks (SM4) or
//! past its limits on iterations, which the oracle has not, is passed over.
//! A file that does not open, or holds no certificate, is one it cannot
//! decode.

use oxi_ssl::pkcs::pkcs12::{BagValue, Error, Limits, Pfx, SafeBag};
use oxi_ssl::x509::Certificate;

use crate::Io;
use crate::keys::file::read_secret_file_or_empty;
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
    // Read once, through the capped reader: a folder, or a file or FIFO
    // past 16 MiB, holds nothing, and a FIFO cannot be opened again. The
    // buffer is wiped, since a PKCS #12 file may hold a key in the clear.
    let bytes = read_secret_file_or_empty(&store_path(name))
        .map_err(|error| verification::unopened(&error, name, what, io))?;
    if Pfx::from_der(&bytes, &Limits::default()).is_err() {
        let found = verification::certificates(&bytes);
        if found.is_empty() {
            say!(io.stderr, "Could not find or decode ", what, " from ", name);
            return Err(Stop(1));
        }
        return Ok(found
            .into_iter()
            .map(|certificate| Stored {
                certificate,
                friendly_name: None,
                local_key_id: None,
            })
            .collect());
    }
    let found: Vec<Stored> = open(&bytes, password, io)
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

/// The bags of the PKCS #12 file `bytes` but its keys, opened as the store
/// opens it, nested bags in their parents' place.
fn open(bytes: &[u8], password: Option<&[u8]>, io: &mut Io<'_>) -> Result<Vec<SafeBag>, Error> {
    let read = || Pfx::from_der(bytes, &Limits::default());
    let pfx = read()?;
    if pfx.mac_data().is_none() {
        return bags(&pfx, None);
    }
    for probe in [Some(&b""[..]), None] {
        let pfx = read()?;
        if pfx.verify_mac(probe).is_ok() {
            return bags(&pfx, probe);
        }
    }
    let asked;
    let password: &[u8] = match password {
        Some(password) => password,
        None => {
            asked = pass::prompt_verified(
                b"Enter pass phrase for PKCS12 import pass phrase:",
                false,
                PROMPT_MAX,
                "-passcerts",
                io,
            )
            .ok_or(Error::MacMismatch)?;
            &asked
        }
    };
    let pfx = read()?;
    let resolved = pfx.resolve_password(password)?;
    bags(&pfx, resolved.password())
}

/// Every bag but the keys of every safe of `pfx`, the safes and shrouded
/// keys decrypted with `password`, nested bags in their parents' place.
fn bags(pfx: &Pfx, password: Option<&[u8]>) -> Result<Vec<SafeBag>, Error> {
    let mut out = Vec::new();
    for safe in pfx.safes()? {
        flatten(pfx, safe.contents(password)?.bags, password, &mut out)?;
    }
    Ok(out)
}

fn flatten(
    pfx: &Pfx,
    bags: Vec<SafeBag>,
    password: Option<&[u8]>,
    out: &mut Vec<SafeBag>,
) -> Result<(), Error> {
    for bag in bags {
        match bag.value {
            BagValue::SafeContents(nested) => flatten(pfx, nested, password, out)?,
            BagValue::ShroudedKey(key) => {
                if let Err(error) = pfx.decrypt_key(&key, password)
                    && !matches!(
                        error,
                        Error::UnsupportedEncryption | Error::TooManyIterations | Error::WorkLimit
                    )
                {
                    return Err(error);
                }
            }
            BagValue::Key(_) => {}
            _ => out.push(bag),
        }
    }
    Ok(())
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
