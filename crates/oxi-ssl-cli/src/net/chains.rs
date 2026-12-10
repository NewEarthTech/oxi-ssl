//! Which store does what for `s_client` and `s_server`, and the chains
//! they send: the separate stores of `-verifyCA*` and `-chainCA*`,
//! `-build_chain`, `-crl_download`, `s_client -requestCAfile`, and the
//! extended certificates of `-xcert` and its options
//! (docs/research/cli-s-client-server.md, "Stores and chains").
//!
//! The trust store of `-CAfile`, `-CApath` and `-CAstore` checks the
//! peer's chain and completes the command's own. Any `-verifyCA*` option
//! makes a store of its own, with the `-CRL` CRLs, that checks the peer in
//! its place, and any `-chainCA*` option one that completes the command's
//! chains in its place; neither reads a default location. A certificate
//! given with a chain is sent with that chain; one without is sent with the
//! path its store finds above it, the trust anchor included, as far as the
//! store reaches, whatever a check of that path would say. `-build_chain`
//! (and an extended certificate's `-xchain_build`) instead requires a path
//! that verifies, from the given chain alone when there is one, and refuses
//! a certificate it cannot build one for.

use std::sync::Mutex;

use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::tls::{CertifiedKey, ChainCheck, ChainChecks, Error as TlsError, ExtendedCertificate};
use oxi_ssl::x509::name::NameFlags;
use oxi_ssl::x509::{Certificate, Continuation, TrustStore, VerifyOptions, verify_report};

use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{KeySource, read_file_or_empty};
use crate::opts::{Entry, FileFormat, Value};
use crate::verification::{Stop, Trust, load_certificates, now, read_file, store_path, time_at};

/// `s_client`'s options here, in 4.1.1's `-help` order.
pub const CLIENT_ENTRIES: [Entry; 17] = [
    Entry::flag("build_chain", "Build client certificate chain"),
    Entry::opt(
        "requestCAfile",
        Value::InFile,
        "PEM format file of CA names to send to the server",
    ),
    Entry::flag("crl_download", "Download CRL from distribution points"),
    Entry::opt(
        "chainCAfile",
        Value::InFile,
        "File in PEM format with trusted CA certs to build own cert chain",
    ),
    Entry::opt(
        "chainCApath",
        Value::Dir,
        "Dir with trusted CA cert files in PEM format to build own cert chain",
    ),
    Entry::opt(
        "chainCAstore",
        Value::Uri,
        "URI of trusted CA cert store to build own cert chain",
    ),
    Entry::Note("NOTE: these override -CApath, -CAfile, and -CAstore for client chain building"),
    Entry::opt(
        "verifyCAfile",
        Value::InFile,
        "File in PEM format with trusted CA certs for server cert verification",
    ),
    Entry::opt(
        "verifyCApath",
        Value::Dir,
        "Dir with trusted CA cert files in PEM format for server cert verification",
    ),
    Entry::opt(
        "verifyCAstore",
        Value::Uri,
        "URI of trusted CA cert store for server cert verification",
    ),
    Entry::Note("NOTE: these override -CApath, -CAfile, and -CAstore for server cert verification"),
    EXTENDED[0],
    EXTENDED[1],
    EXTENDED[2],
    EXTENDED[3],
    EXTENDED[4],
    EXTENDED[5],
];

/// `s_server`'s options here, in 4.1.1's `-help` order.
pub const SERVER_ENTRIES: [Entry; 16] = [
    Entry::flag("build_chain", "Build server certificate chain"),
    Entry::flag(
        "crl_download",
        "Download CRLs from distribution points in certificate CDP entries",
    ),
    Entry::opt(
        "chainCAfile",
        Value::InFile,
        "File in PEM format with trusted CA certs to build own cert chain",
    ),
    Entry::opt(
        "chainCApath",
        Value::Dir,
        "Dir with trusted CA cert files in PEM format to build own cert chain",
    ),
    Entry::opt(
        "chainCAstore",
        Value::Uri,
        "URI of trusted CA cert store to build own cert chain",
    ),
    Entry::Note("NOTE: these override -CApath, -CAfile, and -CAstore for server chain building"),
    Entry::opt(
        "verifyCAfile",
        Value::InFile,
        "File in PEM format with trusted CA certs for client cert verification",
    ),
    Entry::opt(
        "verifyCApath",
        Value::Dir,
        "Dir with trusted CA cert files in PEM format for client cert verification",
    ),
    Entry::opt(
        "verifyCAstore",
        Value::Uri,
        "URI of trusted CA cert store for client cert verification",
    ),
    Entry::Note("NOTE: these override -CApath, -CAfile, and -CAstore for client cert verification"),
    EXTENDED[0],
    EXTENDED[1],
    EXTENDED[2],
    EXTENDED[3],
    EXTENDED[4],
    EXTENDED[5],
];

/// The extended certificates' options, which both commands list alike.
const EXTENDED: [Entry; 6] = [
    Entry::opt("xkey", Value::InFile, "key for Extended certificates"),
    Entry::opt("xcert", Value::InFile, "cert for Extended certificates"),
    Entry::opt("xchain", Value::InFile, "chain for Extended certificates"),
    Entry::flag(
        "xchain_build",
        "build certificate chain for the extended certificates",
    ),
    Entry::opt(
        "xcertform",
        Value::PemDer,
        "format of Extended certificate (PEM/DER/P12); has no effect",
    ),
    Entry::opt(
        "xkeyform",
        Value::PemDer,
        "format of Extended certificate's key (DER/PEM/P12); has no effect",
    ),
];

/// A store's locations: the last of each option given.
#[derive(Clone, Copy, Default)]
pub struct Locations<'a> {
    /// The `...CAfile`.
    pub file: Option<&'a [u8]>,
    /// The `...CApath`.
    pub path: Option<&'a [u8]>,
    /// The `...CAstore`.
    pub store: Option<&'a [u8]>,
}

impl Locations<'_> {
    fn given(&self) -> bool {
        self.file.is_some() || self.path.is_some() || self.store.is_some()
    }
}

/// One extended certificate as the command line gave it: `-xcert` starts
/// a new one once the last has a certificate, and `-xkey`, `-xchain`,
/// `-xchain_build` and the formats go to the last.
#[derive(Clone, Copy, Default)]
pub struct Extended<'a> {
    /// `-xcert`.
    pub cert: Option<&'a [u8]>,
    /// `-xkey`; the certificate's file without it.
    pub key: Option<&'a [u8]>,
    /// `-xchain`.
    pub chain: Option<&'a [u8]>,
    /// `-xchain_build`.
    pub build: bool,
    /// `-xcertform`: PEM unless it says DER.
    pub certform: Option<FileFormat>,
    /// `-xkeyform`: PEM unless it says DER.
    pub keyform: Option<FileFormat>,
}

/// A certificate with its chain set: the chain it is sent with, or `None`
/// when `-build_chain` or `-xchain_build` found no path that verifies.
pub struct Loaded {
    /// The certificate.
    pub leaf: Certificate,
    /// The chain, the certificate first, or `None` when it could not be
    /// built.
    pub chain: Option<Vec<Certificate>>,
    /// The chain given with the certificate, which an extended
    /// certificate's check judges.
    pub given: Vec<Certificate>,
    /// The certificate's key.
    pub key: PrivateKey,
}

/// What the command line says about stores and chains.
#[derive(Default)]
pub struct Chains<'a> {
    /// `-verifyCAfile`, `-verifyCApath` and `-verifyCAstore`.
    pub verify: Locations<'a>,
    /// `-chainCAfile`, `-chainCApath` and `-chainCAstore`.
    pub chain: Locations<'a>,
    /// `-build_chain`.
    pub build: bool,
    /// `-crl_download`.
    pub crl_download: bool,
    /// `s_client -requestCAfile`.
    pub request_ca_file: Option<&'a [u8]>,
    /// The extended certificates, in command-line order.
    pub extended: Vec<Extended<'a>>,
}

impl<'a> Chains<'a> {
    /// Records the option `name`, and returns whether it was one of these.
    ///
    /// # Errors
    ///
    /// [`Stop`] after `COMMAND: Key already specified` or `Chain already
    /// specified`, which both oracles say as the option is read, for a
    /// second `-xkey` or `-xchain` for one certificate.
    pub fn option(
        &mut self,
        command: &str,
        name: &str,
        value: &'a [u8],
        io: &mut Io<'_>,
    ) -> Result<bool, Stop> {
        match name {
            "verifyCAfile" => self.verify.file = Some(value),
            "verifyCApath" => self.verify.path = Some(value),
            "verifyCAstore" => self.verify.store = Some(value),
            "chainCAfile" => self.chain.file = Some(value),
            "chainCApath" => self.chain.path = Some(value),
            "chainCAstore" => self.chain.store = Some(value),
            "build_chain" => self.build = true,
            "crl_download" => self.crl_download = true,
            "requestCAfile" => self.request_ca_file = Some(value),
            "xcert" => {
                if self.extended.last().is_none_or(|last| last.cert.is_some()) {
                    self.extended.push(Extended::default());
                }
                self.last().cert = Some(value);
            }
            "xkey" | "xchain" => {
                let last = self.last();
                let (slot, what) = if name == "xkey" {
                    (&mut last.key, "Key")
                } else {
                    (&mut last.chain, "Chain")
                };
                if slot.is_some() {
                    say!(io.stderr, command, ": ", what, " already specified");
                    return Err(Stop(1));
                }
                *slot = Some(value);
            }
            "xchain_build" => self.last().build = true,
            "xcertform" => self.last().certform = FileFormat::parse(value).ok(),
            "xkeyform" => self.last().keyform = FileFormat::parse(value).ok(),
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Whether any `-verifyCA*` option was given.
    pub fn verify_given(&self) -> bool {
        self.verify.given()
    }

    /// The extended certificate the next option goes to.
    fn last(&mut self) -> &mut Extended<'a> {
        if self.extended.is_empty() {
            self.extended.push(Extended::default());
        }
        let last = self.extended.len() - 1;
        &mut self.extended[last]
    }

    /// The extended certificates with a certificate: one given only a key
    /// or a chain is passed over, as both oracles pass it over.
    pub fn extended(&self) -> impl Iterator<Item = &Extended<'a>> {
        self.extended
            .iter()
            .filter(|extended| extended.cert.is_some())
    }

    /// The separate stores, verification's (with `crls`) then chain
    /// building's, each `None` when none of its options was given, loaded
    /// as both oracles load them: each file, folder and store URI in that
    /// order, the first that fails ending the command with its line and
    /// `second`, the command's own.
    ///
    /// # Errors
    ///
    /// [`Stop`] after those lines.
    pub fn load_stores(
        &self,
        crls: &[Vec<u8>],
        second: &str,
        io: &mut Io<'_>,
    ) -> Result<(Option<TrustStore>, Option<TrustStore>), Stop> {
        let verify = load_locations(
            &self.verify,
            crls,
            (
                "Error loading trusted peer verification cert file ",
                "Error adding trusted peer verification cert store file ",
            ),
            second,
            io,
        )?;
        // 4.1.1's own spelling.
        let chain = load_locations(
            &self.chain,
            &[],
            (
                "Error loading trusted chain building cert file ",
                "Error adddng trusted chain building cert store file ",
            ),
            second,
            io,
        )?;
        Ok((verify, chain))
    }

    /// The extended certificates, each loaded as both oracles load them:
    /// the last given first, and in each its certificate, then its key
    /// (from the certificate's file without `-xkey`), then its chain; the
    /// first that fails ends the command with its line. Each is sent with
    /// its chain, or the one [`chain_for`] finds in `store`.
    ///
    /// # Errors
    ///
    /// [`Stop`] after the line.
    pub fn load_extended(&self, io: &mut Io<'_>) -> Result<Vec<Given>, Stop> {
        let mut loaded: Vec<Given> = Vec::new();
        for extended in self.extended().collect::<Vec<_>>().into_iter().rev() {
            let Some(cert) = extended.cert else {
                continue;
            };
            let leaf = load_extended_certificate(cert, extended.certform, io)?;
            let source = KeySource {
                path: Some(extended.key.unwrap_or(cert)),
                format: Some(extended.keyform.unwrap_or(FileFormat::Pem)),
                description: None,
                passphrase: None,
            };
            let key = source
                .private_key_as("private key of server key", &KeyCodecs::default(), io)
                .map_err(|_| Stop(1))?;
            let chain = match extended.chain {
                Some(name) => Some(load_certificates(name, "certificates of server chain", io)?),
                None => None,
            };
            loaded.push(Given {
                leaf,
                chain,
                key,
                build: extended.build,
                // `-xchain_build` builds from the store alone, passing over
                // `-xchain`'s certificates.
                build_from_store: true,
            });
        }
        loaded.reverse();
        Ok(loaded)
    }
}

/// A certificate as the command line gave it, before its chain is set.
pub struct Given {
    /// The certificate.
    pub leaf: Certificate,
    /// The chain given with it, if any.
    pub chain: Option<Vec<Certificate>>,
    /// Its key.
    pub key: PrivateKey,
    /// `-build_chain`, or `-xchain_build` for an extended certificate.
    pub build: bool,
    /// Whether building passes over the given chain, as `-xchain_build`
    /// does, where `-build_chain` builds from the given chain alone.
    pub build_from_store: bool,
}

impl Given {
    /// The chain this certificate is sent with, `store` completing it
    /// ([`chain_for`]), and its key.
    pub fn finish(self, store: &TrustStore) -> Loaded {
        let given = if self.build && self.build_from_store {
            None
        } else {
            self.chain.as_deref()
        };
        Loaded {
            chain: chain_for(&self.leaf, given, store, self.build),
            given: self.chain.unwrap_or_default(),
            leaf: self.leaf,
            key: self.key,
        }
    }
}

impl Loaded {
    /// The extended certificate the library chooses among, sent with its
    /// chain, or with the given one when none could be built, which
    /// [`Checks`] refuses once a check finds it valid.
    ///
    /// # Errors
    ///
    /// The library's error for a key that is not the certificate's.
    pub fn extended(self) -> Result<ExtendedCertificate, TlsError> {
        let chain = self.chain.unwrap_or_else(|| {
            core::iter::once(self.leaf.clone())
                .chain(self.given.iter().cloned())
                .collect()
        });
        let certified = CertifiedKey::new(chain, self.key)?;
        Ok(ExtendedCertificate::new(certified, self.given))
    }
}

/// The lines both oracles print as they check each extended certificate
/// (SSL_check_chain(3)), on stderr: `Checking cert chain N:`, the subject,
/// and each flag; and the refusal of one found valid whose chain
/// `-xchain_build` could not build, which ends the handshake with
/// `internal_error`.
pub struct Checks {
    /// Each certificate's subject, as `-nameopt` prints it, and whether
    /// its chain could not be built.
    certificates: Vec<(Vec<u8>, bool)>,
    lines: Mutex<Vec<Vec<u8>>>,
}

impl Checks {
    /// The checks of `loaded`'s certificates, their subjects printed under
    /// `flags`.
    pub fn new(loaded: &[Loaded], flags: NameFlags) -> Self {
        Self {
            certificates: loaded
                .iter()
                .map(|loaded| {
                    (
                        super::summary::name(loaded.leaf.subject(), flags),
                        loaded.chain.is_none(),
                    )
                })
                .collect(),
            lines: Mutex::new(Vec::new()),
        }
    }

    /// The lines printed since the last call.
    pub fn take(&self) -> Vec<Vec<u8>> {
        self.lines
            .lock()
            .map(|mut lines| std::mem::take(&mut *lines))
            .unwrap_or_default()
    }
}

impl ChainChecks for Checks {
    fn checked(&self, index: usize, check: &ChainCheck) -> Result<(), TlsError> {
        let (subject, unbuilt) = self
            .certificates
            .get(index)
            .ok_or(TlsError::InvalidConfig)?;
        let flags = [
            ("Overall Validity", check.valid),
            ("Sign with EE key", check.sign),
            ("EE signature", check.end_entity_signature),
            ("CA signature", check.authority_signatures),
            ("EE key parameters", check.end_entity_parameters),
            ("CA key parameters", check.authority_parameters),
            ("Explicitly sign with EE key", check.explicit_sign),
            ("Issuer Name", check.issuer_name),
            ("Certificate Type", check.certificate_type),
        ];
        if let Ok(mut lines) = self.lines.lock() {
            lines.push(format!("Checking cert chain {}:", index + 1).into_bytes());
            lines.push([b"Subject: ".as_slice(), subject].concat());
            for (name, holds) in flags {
                let verdict = if holds { "OK" } else { "NOT OK" };
                lines.push(format!("\t{name}: {verdict}").into_bytes());
            }
            lines.push(b"\tSuite B: not tested".to_vec());
        }
        if check.valid && *unbuilt {
            return Err(TlsError::InvalidConfig);
        }
        Ok(())
    }
}

/// One store's locations loaded, or `None` when none was given; `lines`
/// names a file that holds nothing and a store URI that does not open.
fn load_locations(
    locations: &Locations<'_>,
    crls: &[Vec<u8>],
    (file_line, store_line): (&str, &str),
    second: &str,
    io: &mut Io<'_>,
) -> Result<Option<TrustStore>, Stop> {
    if !locations.given() {
        return Ok(None);
    }
    let trust = Trust {
        ca_file: locations.file,
        ca_path: locations.path,
        ca_store: locations.store,
        no_ca_file: true,
        no_ca_path: true,
        trusted: None,
        crls: crls.to_vec(),
    };
    match trust.load() {
        Ok(store) => Ok(Some(store)),
        Err(error) => {
            let (line, name) = match error {
                crate::verification::StoreError::CaFile(name) => (file_line, name),
                crate::verification::StoreError::CaStore(name) => (store_line, name),
            };
            say!(io.stderr, line, name);
            say!(io.stderr, second);
            Err(Stop(1))
        }
    }
}

/// An extended certificate's certificate, PEM unless `-xcertform DER`
/// says DER, as both oracles read it.
fn load_extended_certificate(
    name: &[u8],
    format: Option<FileFormat>,
    io: &mut Io<'_>,
) -> Result<Certificate, Stop> {
    const WHAT: &str = "certificate of Server Certificate";
    let bytes = read_file(&store_path(name), name, WHAT, io)?;
    let found = match format {
        Some(FileFormat::Der) => Certificate::from_der(&bytes).ok(),
        _ => Certificate::from_pem_all(&bytes)
            .ok()
            .and_then(|all| all.into_iter().next()),
    };
    found.ok_or_else(|| {
        say!(io.stderr, "Could not find or decode ", WHAT, " from ", name);
        Stop(1)
    })
}

/// The chain `leaf` is sent with, itself first. With `build`, the path a
/// verification at the clock's time finds and accepts, in `given` alone
/// when a chain was given and in `store` otherwise, or `None` when there
/// is none, as `-build_chain` refuses it. Without, `given` as it is, or the
/// path `store` finds above `leaf`, the trust anchor included, whether it
/// verifies or not.
pub fn chain_for(
    leaf: &Certificate,
    given: Option<&[Certificate]>,
    store: &TrustStore,
    build: bool,
) -> Option<Vec<Certificate>> {
    if let (Some(given), false) = (given, build) {
        return Some(core::iter::once(leaf).chain(given).cloned().collect());
    }
    let own;
    let store = match given {
        Some(given) => {
            let mut held = TrustStore::new();
            for certificate in given {
                held.add(certificate.clone());
            }
            own = held;
            &own
        }
        None => store,
    };
    let options = VerifyOptions::new(time_at(now()).ok()?);
    let report = verify_report(leaf, &[], store, &options, Continuation::Always);
    if build && report.result().is_err() {
        return None;
    }
    Some(
        report
            .chain()
            .iter()
            .map(|link| link.certificate().clone())
            .collect(),
    )
}

/// The most bytes of names, each with its 2-byte length, that a
/// ClientHello's `certificate_authorities` holds: 2^16 - 1 bytes of
/// extensions, less the extension's header and the list's length.
const NAMES_MAX: usize = 0xffff - 6;

/// What `-requestCAfile`'s file names.
#[derive(Debug)]
pub enum Requested {
    /// The certificates whose subjects the ClientHello lists.
    Names(Vec<Certificate>),
    /// Subjects past what a ClientHello's list holds, 2^16 - 1 bytes of
    /// extensions less the extension's header and the list's length: both
    /// oracles fail the handshake before they send a ClientHello.
    TooLong,
}

/// The certificates whose subjects `-requestCAfile`'s file names, in its
/// order, each subject once by its DER, as both oracles keep a name once:
/// the file's PEM certificates, other blocks and DER passed over; `None`
/// for a file that does not open, as both oracles refuse only that (`Error
/// loading CA names`). A folder and a file past 16 MiB name none, as both
/// oracles find none in a folder, `/dev/zero`, a FIFO of zeros or a long
/// file of zeros; the oracles read a long file to its end, finding the
/// certificates it starts with. The reading stops once the names pass
/// what a ClientHello holds.
pub fn authority_names(name: &[u8]) -> Option<Requested> {
    let bytes = read_file_or_empty(&crate::opts::path(name)).ok()?;
    let blocks = oxi_ssl::pem::decode_all(&bytes).unwrap_or_default();
    let mut names: Vec<Certificate> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut listed = 0usize;
    for block in blocks {
        if !matches!(block.label(), "CERTIFICATE" | "X509 CERTIFICATE") {
            continue;
        }
        let Ok(certificate) = Certificate::from_der(block.contents()) else {
            continue;
        };
        let subject = certificate.subject().to_der();
        if seen.contains(&subject) {
            continue;
        }
        listed += 2 + subject.len();
        if listed > NAMES_MAX {
            return Some(Requested::TooLong);
        }
        seen.insert(subject);
        names.push(certificate);
    }
    Some(Requested::Names(names))
}

/// Takes each check of a certificate held to it unprinted: the plain
/// certificate `s_client -strict` checks as it checks `-xcert`'s.
pub struct Unreported;

impl ChainChecks for Unreported {
    fn checked(&self, _index: usize, _check: &ChainCheck) -> Result<(), TlsError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Chains, Given, chain_for};
    use crate::Io;
    use oxi_ssl::x509::{Certificate, TrustStore};

    fn fixture(relative: &str) -> Certificate {
        let path = format!(
            "{}/../oxi-ssl-conformance/vectors/oracle/4.1.1/tls/{relative}",
            env!("CARGO_MANIFEST_DIR")
        );
        Certificate::from_pem(&std::fs::read(path).expect("fixture")).expect("PEM")
    }

    fn store(certificates: &[&Certificate]) -> TrustStore {
        let mut store = TrustStore::new();
        for certificate in certificates {
            store.add((*certificate).clone());
        }
        store
    }

    fn subjects(chain: &[Certificate]) -> Vec<Vec<u8>> {
        chain.iter().map(|c| c.subject().to_der()).collect()
    }

    #[test]
    fn a_chain_is_completed_from_the_store_as_far_as_it_reaches() {
        let (leaf, int, root) = (
            fixture("chain/leaf.pem"),
            fixture("chain/intermediate.pem"),
            fixture("chain/root.pem"),
        );
        let full = chain_for(&leaf, None, &store(&[&int, &root]), false).expect("a chain");
        assert_eq!(
            subjects(&full),
            subjects(&[leaf.clone(), int.clone(), root.clone()])
        );
        let partial = chain_for(&leaf, None, &store(&[&int]), false).expect("a chain");
        assert_eq!(subjects(&partial), subjects(&[leaf.clone(), int.clone()]));
        let alone = chain_for(&leaf, None, &store(&[&root]), false).expect("a chain");
        assert_eq!(subjects(&alone), subjects(std::slice::from_ref(&leaf)));
        // A given chain is sent as it is, whatever the store holds.
        let given = chain_for(
            &leaf,
            Some(std::slice::from_ref(&int)),
            &store(&[&int, &root]),
            false,
        );
        assert_eq!(subjects(&given.expect("a chain")), subjects(&[leaf, int]));
    }

    #[test]
    fn build_chain_refuses_a_chain_that_does_not_verify() {
        let (leaf, int, root) = (
            fixture("chain/leaf.pem"),
            fixture("chain/intermediate.pem"),
            fixture("chain/root.pem"),
        );
        assert!(chain_for(&leaf, None, &store(&[&int]), true).is_none());
        let built = chain_for(&leaf, None, &store(&[&int, &root]), true).expect("builds");
        assert_eq!(built.len(), 3);
        // With a given chain, it alone builds: the store is passed over.
        let int_alone = std::slice::from_ref(&int);
        assert!(chain_for(&leaf, Some(int_alone), &store(&[&int, &root]), true).is_none());
        let given = [int.clone(), root.clone()];
        assert_eq!(
            chain_for(&leaf, Some(&given), &TrustStore::new(), true).map(|c| c.len()),
            Some(3)
        );
    }

    #[test]
    fn xchain_build_builds_from_the_store_alone() {
        let (leaf, int, root) = (
            fixture("chain/leaf.pem"),
            fixture("chain/intermediate.pem"),
            fixture("chain/root.pem"),
        );
        let key = || {
            let path = format!(
                "{}/../oxi-ssl-conformance/vectors/oracle/4.1.1/tls/chain/leaf.key",
                env!("CARGO_MANIFEST_DIR")
            );
            oxi_ssl::pkcs::PrivateKey::from_pem(&std::fs::read(path).expect("key")).expect("key")
        };
        let given = |build_from_store| Given {
            leaf: leaf.clone(),
            chain: Some(vec![int.clone(), root.clone()]),
            key: key(),
            build: true,
            build_from_store,
        };
        assert!(given(true).finish(&TrustStore::new()).chain.is_none());
        assert_eq!(
            given(false)
                .finish(&TrustStore::new())
                .chain
                .map(|c| c.len()),
            Some(3)
        );
        assert_eq!(given(true).finish(&store(&[&int, &root])).given.len(), 2);
    }

    #[test]
    fn requested_names_are_each_subject_once_in_order() {
        let dir = std::env::temp_dir().join(format!("oxi-ssl-names-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("folder");
        let (root, int) = (fixture("chain/root.pem"), fixture("chain/intermediate.pem"));
        let file = dir.join("names.pem");
        std::fs::write(&file, [root.to_pem(), int.to_pem(), root.to_pem()].concat()).expect("file");
        let Some(super::Requested::Names(names)) =
            super::authority_names(file.to_str().expect("utf-8").as_bytes())
        else {
            panic!("names");
        };
        assert_eq!(subjects(&names), subjects(&[root, int]));
        assert!(
            super::authority_names(dir.join("absent.pem").to_str().expect("utf-8").as_bytes())
                .is_none()
        );
        let _ = std::fs::remove_file(&file);
        let _ = std::fs::remove_dir(&dir);
    }

    /// A folder, a file past 16 MiB, `/dev/zero` and a FIFO of zeros name
    /// no authority, as both oracles send none for each but the long file,
    /// which they read to its end, finding the root it starts with; the
    /// FIFO's read stops at the bound.
    #[test]
    fn long_names_files_name_none() {
        use crate::keys::file::flood;

        let root = fixture("chain/root.pem");
        let named = |path: &std::path::Path| match super::authority_names(
            path.to_str().expect("utf-8").as_bytes(),
        ) {
            Some(super::Requested::Names(names)) => Some(names.len()),
            Some(super::Requested::TooLong) => Some(usize::MAX),
            None => None,
        };
        let long = flood::oversized("names-long", root.to_pem().as_bytes());
        assert_eq!(named(&long), Some(0));
        let short = flood::file("names-short", root.to_pem().as_bytes());
        assert_eq!(named(&short), Some(1));
        let folder = short.parent().expect("a folder");
        assert_eq!(named(folder), Some(0));
        #[cfg(unix)]
        {
            assert_eq!(named(std::path::Path::new("/dev/zero")), Some(0));
            let (fifo, writer) = flood::fifo("names-fifo");
            assert_eq!(named(&fifo), Some(0));
            flood::assert_stopped(writer);
        }
    }

    /// `count` certificates of one key whose subjects are the common names
    /// `n00000`, `n00001`, ..., as PEM: one is signed and the others are
    /// its DER with the name's digits changed, which `-requestCAfile`
    /// reads the subject of and never verifies.
    fn numbered(count: usize) -> Vec<u8> {
        use oxi_ssl::x509::name::attribute::COMMON_NAME;
        use oxi_ssl::x509::{Algorithm, AttributeValue, CertificateBuilder, Name, Validity};
        let key = oxi_ssl::pkcs::PrivateKey::from(oxi_ssl::pkey::ed25519::SigningKey::from_seed(
            &[3; 32],
        ));
        let name =
            |text: &str| Name::from_attributes([(COMMON_NAME, AttributeValue::Utf8(text.into()))]);
        let validity = Validity::new(
            oxi_ssl::asn1::DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
            oxi_ssl::asn1::DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
        );
        let der = CertificateBuilder::new(
            1u64.into(),
            name("issuer"),
            validity,
            name("n00000"),
            &key.public_key(),
        )
        .sign_deterministic(
            &key,
            Algorithm::for_key(key.algorithm(), None).expect("Ed25519"),
        )
        .expect("signs")
        .to_der()
        .to_vec();
        let at = der
            .windows(6)
            .position(|w| w == b"n00000")
            .expect("the name");
        let mut pem = Vec::new();
        for index in 0..count {
            let mut copy = der.clone();
            copy[at + 1..at + 6].copy_from_slice(format!("{index:05}").as_bytes());
            pem.extend(
                Certificate::from_der(&copy)
                    .expect("DER")
                    .to_pem()
                    .into_bytes(),
            );
        }
        pem
    }

    #[test]
    fn names_past_a_client_hello_are_too_long() {
        use super::Requested;
        let read = |count: usize| {
            let file = crate::keys::file::flood::file("names-many", &numbered(count));
            super::authority_names(file.to_str().expect("utf-8").as_bytes()).expect("opens")
        };
        // 21 bytes a name: 3,120 fill 65,520 of the 65,529 a list holds.
        assert!(matches!(read(3_120), Requested::Names(names) if names.len() == 3_120));
        assert!(matches!(read(3_121), Requested::TooLong));
        assert!(matches!(read(4_000), Requested::TooLong));
    }

    #[test]
    fn a_subject_given_many_times_is_named_once() {
        let one = numbered(1);
        let file = crate::keys::file::flood::file("names-same", &one.repeat(4_000));
        let named = super::authority_names(file.to_str().expect("utf-8").as_bytes());
        assert!(matches!(named, Some(super::Requested::Names(names)) if names.len() == 1));
    }

    #[test]
    fn xcert_starts_a_certificate_and_a_second_key_is_refused() {
        let (mut input, mut stdout, mut stderr) = (&b""[..], Vec::new(), Vec::new());
        let mut io = Io {
            stdin: crate::Stdin::new(&mut input),
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        let mut chains = Chains::default();
        for (name, value) in [
            ("xkey", "k1"),
            ("xcert", "c1"),
            ("xcert", "c2"),
            ("xkey", "k2"),
        ] {
            assert!(
                chains
                    .option("s_client", name, value.as_bytes(), &mut io)
                    .expect("taken")
            );
        }
        let certificates: Vec<Option<&[u8]>> = chains.extended().map(|x| x.cert).collect();
        let keys: Vec<Option<&[u8]>> = chains.extended().map(|x| x.key).collect();
        assert_eq!(certificates, [Some(&b"c1"[..]), Some(&b"c2"[..])]);
        assert_eq!(keys, [Some(&b"k1"[..]), Some(&b"k2"[..])]);
        assert!(chains.option("s_client", "xkey", b"k3", &mut io).is_err());
        drop(io);
        assert_eq!(stderr, b"s_client: Key already specified\n");
    }
}
