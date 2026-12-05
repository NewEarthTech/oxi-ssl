//! Trust stores: the certificates a path may end in, read from a PEM bundle
//! (`-CAfile`) or a hashed directory (`-CApath`).

use alloc::vec::Vec;

use crate::verify::names::{canonical, subject_hash};
use crate::{Certificate, Error};

/// A certificate in the store, with its subject's canonical name kept for
/// lookups.
#[derive(Clone, Debug)]
pub(crate) struct Anchor {
    pub(crate) certificate: Certificate,
    pub(crate) subject: Vec<u8>,
}

/// The trusted certificates a path may end in.
///
/// Every certificate added is trusted for every purpose. A certificate in
/// the store ends a path when it is self-signed, or, with
/// [`VerifyOptions::partial_chain`](crate::VerifyOptions::partial_chain),
/// whatever it is. The trust settings of a `TRUSTED CERTIFICATE` block are
/// not kept.
///
/// ```
/// use oxi_ssl_x509::{Certificate, TrustStore};
///
/// let bundle = std::fs::read("/etc/ssl/certs/ca-certificates.crt").unwrap_or_default();
/// let mut store = TrustStore::new();
/// let added = store.add_pem(&bundle)?;
/// assert_eq!(added, store.len());
/// # Ok::<(), oxi_ssl_x509::Error>(())
/// ```
#[derive(Clone, Debug, Default)]
pub struct TrustStore {
    anchors: Vec<Anchor>,
}

impl TrustStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a certificate. A certificate already in the store, byte for
    /// byte, is not added twice. Returns whether it was added.
    pub fn add(&mut self, certificate: Certificate) -> bool {
        if self.contains(&certificate) {
            return false;
        }
        let subject = canonical(certificate.subject());
        self.anchors.push(Anchor {
            certificate,
            subject,
        });
        true
    }

    /// Adds every certificate of PEM text, as `-CAfile` reads a bundle.
    /// Returns how many were added.
    ///
    /// # Errors
    ///
    /// The errors of [`Certificate::from_pem_all`]; nothing is added then.
    pub fn add_pem(&mut self, text: &[u8]) -> Result<usize, Error> {
        let certificates = Certificate::from_pem_all(text)?;
        Ok(certificates
            .into_iter()
            .map(|certificate| usize::from(self.add(certificate)))
            .sum())
    }

    /// Reads a `-CAfile`: PEM text holding certificates, or one DER
    /// certificate. Returns how many were added.
    ///
    /// # Errors
    ///
    /// The errors of [`Certificate::from_pem_all`] or
    /// [`Certificate::from_der`].
    pub fn add_ca_file_contents(&mut self, contents: &[u8]) -> Result<usize, Error> {
        if contents.windows(11).any(|window| window == b"-----BEGIN ") {
            self.add_pem(contents)
        } else {
            Ok(usize::from(self.add(Certificate::from_der(contents)?)))
        }
    }

    /// Adds the certificates of a hashed directory's files, given as
    /// `(file name, contents)` pairs, the way `-CApath` finds them: a file
    /// named `HHHHHHHH.D` (eight lowercase hexadecimal digits, a dot, and a
    /// decimal number, as `openssl rehash` names links) is read as PEM, and
    /// of its certificates those whose [`subject_hash`] is `HHHHHHHH` are
    /// added. For each hash the numbers are tried from 0 up and the first
    /// missing one ends the run, so `H.0` and `H.2` without `H.1` give only
    /// `H.0`. Other files, and files that do not read as PEM certificates,
    /// are skipped. Returns how many certificates were added.
    pub fn add_hashed_files<'f>(
        &mut self,
        files: impl IntoIterator<Item = (&'f str, &'f [u8])>,
    ) -> usize {
        let mut named: Vec<(u32, u32, &[u8])> = files
            .into_iter()
            .filter_map(|(name, contents)| {
                let (hash, number) = parse_hashed_name(name)?;
                Some((hash, number, contents))
            })
            .collect();
        named.sort_by_key(|&(hash, number, _)| (hash, number));
        let mut added = 0;
        let mut expected = (None, 0u32);
        for (hash, number, contents) in named {
            if expected.0 != Some(hash) {
                expected = (Some(hash), 0);
            }
            if number != expected.1 {
                continue;
            }
            expected.1 = expected.1.saturating_add(1);
            let Ok(certificates) = Certificate::from_pem_all(contents) else {
                continue;
            };
            for certificate in certificates {
                if subject_hash(certificate.subject()) == hash && self.add(certificate) {
                    added += 1;
                }
            }
        }
        added
    }

    /// Reads a `-CAfile` from disk.
    ///
    /// # Errors
    ///
    /// The file's I/O error, or [`std::io::ErrorKind::InvalidData`] carrying
    /// the [`Error`] when it does not read as certificates.
    #[cfg(feature = "std")]
    pub fn add_ca_file(&mut self, path: impl AsRef<std::path::Path>) -> std::io::Result<usize> {
        let contents = std::fs::read(path)?;
        self.add_ca_file_contents(&contents)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
    }

    /// Reads a `-CApath` directory from disk, as
    /// [`TrustStore::add_hashed_files`] describes.
    ///
    /// # Errors
    ///
    /// The I/O error of listing the directory. A file that cannot be read is
    /// skipped.
    #[cfg(feature = "std")]
    pub fn add_ca_path(&mut self, dir: impl AsRef<std::path::Path>) -> std::io::Result<usize> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if parse_hashed_name(&name).is_none() {
                continue;
            }
            if let Ok(contents) = std::fs::read(entry.path()) {
                files.push((name, contents));
            }
        }
        Ok(self.add_hashed_files(
            files
                .iter()
                .map(|(name, contents)| (name.as_str(), contents.as_slice())),
        ))
    }

    /// How many certificates the store holds.
    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// The certificates, in the order added.
    pub fn certificates(&self) -> impl Iterator<Item = &Certificate> {
        self.anchors.iter().map(|anchor| &anchor.certificate)
    }

    /// Whether the store holds this certificate, byte for byte.
    pub fn contains(&self, certificate: &Certificate) -> bool {
        self.anchors
            .iter()
            .any(|anchor| anchor.certificate.to_der() == certificate.to_der())
    }

    pub(crate) fn anchors(&self) -> &[Anchor] {
        &self.anchors
    }
}

/// `HHHHHHHH.D`: the hash and the number.
fn parse_hashed_name(name: &str) -> Option<(u32, u32)> {
    let (hash, number) = name.split_once('.')?;
    let lower_hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
    if hash.len() != 8 || !hash.bytes().all(lower_hex) {
        return None;
    }
    if number.is_empty() || !number.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((u32::from_str_radix(hash, 16).ok()?, number.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::parse_hashed_name;

    #[test]
    fn hashed_names_are_eight_hex_digits_a_dot_and_a_number() {
        assert_eq!(parse_hashed_name("0f5dc4f3.0"), Some((0x0f5d_c4f3, 0)));
        assert_eq!(parse_hashed_name("0f5dc4f3.12"), Some((0x0f5d_c4f3, 12)));
        assert_eq!(parse_hashed_name("0F5DC4F3.0"), None);
        assert_eq!(parse_hashed_name("0f5dc4f3.r0"), None);
        assert_eq!(parse_hashed_name("0f5dc4f.0"), None);
        assert_eq!(parse_hashed_name("0f5dc4f3."), None);
        assert_eq!(parse_hashed_name("root.pem"), None);
    }
}
