//! Writing a PKCS #12 file, as `pkcs12 -export` does, in the oracle's
//! order: the key, the certificates of `-in` and the one that matches the
//! key, the untrusted certificates, the chain, the extra certificates, the
//! password, the MAC digest, the safes, the MAC, and last the output.
//!
//! The certificate that matches the key is the key's own, tied to it by a
//! `localKeyID`; every other certificate follows it, those of `-in` first,
//! then the chain's that are not among them, then `-certfile`'s. Without a
//! key, every certificate of `-in` is one of the others, and the chain is
//! built for the first.

use oxi_ssl::asn1::ObjectIdentifier;
use oxi_ssl::hash::Algorithm;
use oxi_ssl::pkcs::pkcs12::{
    CaCertificate, Encryption, Export, ExportOptions, KeyBag, MacOptions, MacParameters,
    Pkcs12PbeCipher, write_twopass,
};
use oxi_ssl::pkcs::{EncryptOptions, Pbkdf2Prf, PrivateKey};
use oxi_ssl::rand::SystemRng;
use oxi_ssl::x509::{Certificate, verify};
use std::num::NonZeroU32;
use zeroize::Zeroizing;

use super::{MacIterations, Passwords, Pbe, Request, SPEC, fail, store};
use crate::Io;
use crate::keys::file::{Access, KeySource, create_output, read_secret_capped};
use crate::keys::pass::{self, Passphrase};
use crate::opts::{FileFormat, ParseError};
use crate::stream::MAX_INPUT;
use crate::verification::{self, StoreError, Validation, certificates, load_certificates};

/// A failure already said on stderr, with its exit code.
struct Failed(u8);

/// Writes the file; the exit code.
pub(super) fn run(request: &Request<'_>, passwords: Passwords, io: &mut Io<'_>) -> u8 {
    match export(request, passwords, io) {
        Ok(()) => 0,
        Err(Failed(code)) => code,
    }
}

fn export(request: &Request<'_>, passwords: Passwords, io: &mut Io<'_>) -> Result<(), Failed> {
    // -jdktrust marks certificates for a Java trust store, which takes no
    // key beside them.
    let nokeys = request.nokeys || request.jdktrust.is_some();
    if request.noout || (nokeys && request.nocerts) {
        say!(
            io.stderr,
            "Nothing to export due to -noout or -nocerts and -nokeys"
        );
        return Err(Failed(1));
    }
    if request.nocerts {
        say!(io.stderr, "Warning: -chain option ignored with -nocerts");
    }
    if request.legacy && request.certpbe.is_none() {
        say!(
            io.stderr,
            "pkcs12: -legacy encrypts certificates with RC2-40-CBC, which oxi-ssl does not implement; give -descert or -certpbe"
        );
        return Err(Failed(1));
    }
    let key = if nokeys {
        None
    } else {
        Some(load_key(
            request,
            passwords.input.as_deref().map(Vec::as_slice),
            io,
        )?)
    };
    let mut others = if request.nocerts {
        Vec::new()
    } else {
        input_certificates(request, io)?
    };
    let mut own = None;
    if let Some(key) = &key
        && !request.nocerts
    {
        // The base provider alone loads no certificate's public key to
        // match the key with.
        let public = key.public_key();
        let matched = others.iter().position(|certificate| {
            !request.codecs.base_alone() && certificate.public_key().ok().as_ref() == Some(&public)
        });
        match matched {
            Some(index) => own = Some(others.remove(index)),
            None => {
                say!(
                    io.stderr,
                    "No cert in -in file '",
                    request.input.unwrap_or(b"<stdin>"),
                    "' matches private key"
                );
                return Err(Failed(1));
            }
        }
    }
    let untrusted = match request.untrusted {
        Some(name) => load(request, name, "untrusted certificates", io)?,
        None => Vec::new(),
    };
    let built = match own.as_ref().or(others.first()) {
        Some(target) if request.chain && !request.nocerts => {
            chain(request, target, &untrusted, io)?
        }
        _ => Vec::new(),
    };
    for certificate in built {
        if !others
            .iter()
            .any(|other| other.to_der() == certificate.to_der())
        {
            others.push(certificate);
        }
    }
    let extra = match request.certfile {
        Some(name) => certfile(name, passwords.certs.as_deref().map(Vec::as_slice), io)?,
        None => Vec::new(),
    };
    let (mac_password, password) = file_passwords(request, passwords.output, io)?;
    let out_name = request.out.unwrap_or(b"(null)");
    let structure_failed = |io: &mut Io<'_>| {
        say!(io.stderr, "Error creating PKCS12 structure for ", out_name);
        Failed(1)
    };
    // Without the default provider's algorithms nothing is digested or
    // encrypted: the structure fails when a key and its certificate share
    // a localKeyId, the SHA-1 of the certificate, or when a part present
    // is encrypted; the MAC's digest is fetched after it, by name.
    let no_algorithms = !request.providers.fetch();
    if no_algorithms {
        let certificates = own.is_some() || !others.is_empty() || !extra.is_empty();
        let encrypted = encryption(request, key.is_some(), certificates).is_none_or(|options| {
            key.is_some() && options.key_encryption.is_some()
                || certificates && options.cert_encryption.is_some()
        });
        if key.is_some() && own.is_some() || encrypted {
            return Err(structure_failed(io));
        }
    }
    let digest = match request.macalg {
        Some(name) => {
            let Some(digest) = std::str::from_utf8(name)
                .ok()
                .and_then(Algorithm::from_name)
                .filter(|_| !no_algorithms)
            else {
                let error = ParseError::UnknownDigest(name.to_vec());
                return Err(Failed(fail(&error, io)));
            };
            Some(digest)
        }
        None => None,
    };
    let mut contents = Export::default();
    contents.key = key.as_ref().map(KeyBag::from_key);
    contents.certificate = own.map(Certificate::into_der);
    contents.ca_certificates = others
        .into_iter()
        .map(|certificate| CaCertificate::from(certificate.into_der()))
        .chain(extra)
        .collect();
    contents.csp_name = request.csp.map(<[u8]>::to_vec);
    contents.local_machine_keyset = request.lmk;
    contents.key_usage = request.key_usage;
    contents.trusted_key_usage = request
        .jdktrust
        .and_then(|name| std::str::from_utf8(name).ok())
        .and_then(object)
        .into_iter()
        .collect();
    contents.name = match request.name.map(std::str::from_utf8) {
        Some(Ok(name)) => Some(name.to_string()),
        Some(Err(_)) => return Err(structure_failed(io)),
        None => None,
    };
    contents.ca_names = request
        .canames
        .iter()
        .map(|name| std::str::from_utf8(name).map(str::to_string))
        .collect::<Result<_, _>>()
        .map_err(|_| structure_failed(io))?;
    let has_certificates = contents.certificate.is_some() || !contents.ca_certificates.is_empty();
    let mut options = encryption(request, contents.key.is_some(), has_certificates)
        .ok_or_else(|| structure_failed(io))?;
    options.mac = None;
    let (safes, _) = contents
        .to_safes(Some(&password), &options, &mut SystemRng)
        .map_err(|_| structure_failed(io))?;
    let mac = match mac_options(request, digest) {
        Ok(None) => None,
        // Without the default provider's algorithms no MAC is made.
        Ok(Some(MacOptions::Hmac { .. })) if no_algorithms => return Err(mac_failed(io)),
        Ok(Some(mac)) if !no_algorithms => {
            Some(mac.generate(&mut SystemRng).map_err(|_| mac_failed(io))?)
        }
        Ok(Some(_)) | Err(()) => {
            say!(io.stderr, "Error creating PBMAC1");
            return Err(Failed(1));
        }
    };
    // The file holds the key in the clear under -keypbe NONE, so it is
    // wiped once written. The certificates are encrypted as it is written,
    // and the oracle fails on a scheme they do not fit, a key wrap over a
    // length it does not take, as it makes the structure, before the MAC.
    let write = |mac: Option<&MacParameters>| {
        write_twopass(&safes, mac, Some(&mac_password), Some(&password)).map(Zeroizing::new)
    };
    let der = write(mac.as_ref()).map_err(|_| match write(None) {
        Ok(_) => mac_failed(io),
        Err(_) => structure_failed(io),
    })?;
    let mut output = create_output(request.out, Access::Private, Some(SPEC.command), io)
        .map_err(|_| Failed(1))?;
    output
        .write_all(&der, io.stdout)
        .map_err(|error| Failed(output.failed(SPEC.command, &error, io.stderr)))
}

fn mac_failed(io: &mut Io<'_>) -> Failed {
    say!(
        io.stderr,
        "Error creating PKCS12 MAC; no PKCS12KDF support?"
    );
    say!(
        io.stderr,
        "Use -nomac or -pbmac1_pbkdf2 if PKCS12KDF support not available"
    );
    Failed(1)
}

/// A file of certificates, as [`load_certificates`] reads one, through the
/// oracle's file store, which does not open it under a `-propquery` that
/// matches no decoder.
fn load(
    request: &Request<'_>,
    name: &[u8],
    what: &str,
    io: &mut Io<'_>,
) -> Result<Vec<Certificate>, Failed> {
    if !request.codecs.decodable() {
        return Err(Failed(verification::unfetched(name, what, io).0));
    }
    load_certificates(name, what, io).map_err(|stop| Failed(stop.0))
}

/// `-certfile`'s certificates as the oracle's store reads the file
/// ([`store`]), a PKCS #12 file's with the friendly name and local key
/// identifier of their bags, which they keep.
fn certfile(
    name: &[u8],
    passcerts: Option<&[u8]>,
    io: &mut Io<'_>,
) -> Result<Vec<CaCertificate>, Failed> {
    let found = store::load(name, "extra certificates from -certfile", passcerts, io)
        .map_err(|stop| Failed(stop.0))?;
    Ok(found
        .into_iter()
        .map(|stored| {
            let mut certificate = CaCertificate::from(stored.certificate.into_der());
            certificate.friendly_name = stored.friendly_name;
            certificate.local_key_id = stored.local_key_id;
            certificate
        })
        .collect())
}

/// The key, from `-inkey`, else `-in`, else stdin, in PEM only, as the
/// oracle reads it there.
fn load_key(
    request: &Request<'_>,
    passphrase: Option<&[u8]>,
    io: &mut Io<'_>,
) -> Result<PrivateKey, Failed> {
    let (path, what) = match request.inkey {
        Some(path) => (Some(path), "private key from -inkey file"),
        None => (request.input, "private key from -in file"),
    };
    let source = KeySource {
        path,
        format: Some(FileFormat::Pem),
        description: None,
        passphrase,
    };
    source
        .private_key_as(what, &request.codecs, io)
        .map_err(|_| Failed(1))
}

/// The certificates of `-in`, or of what stdin still holds.
fn input_certificates(request: &Request<'_>, io: &mut Io<'_>) -> Result<Vec<Certificate>, Failed> {
    const WHAT: &str = "certificates from -in file";
    let Some(path) = request.input else {
        return stdin_certificates(request, WHAT, io);
    };
    load(request, path, WHAT, io)
}

/// The certificates of what stdin still holds, named `what`.
fn stdin_certificates(
    request: &Request<'_>,
    what: &str,
    io: &mut Io<'_>,
) -> Result<Vec<Certificate>, Failed> {
    if !request.codecs.decodable() {
        return Err(Failed(verification::unfetched(b"<stdin>", what, io).0));
    }
    // Stdin past 16 MiB holds nothing the oracle looks for, which reads
    // a flood of zeros without end.
    let bytes = match read_secret_capped(&mut io.stdin, 0, MAX_INPUT) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::FileTooLarge => Zeroizing::default(),
        Err(_) => return Err(Failed(1)),
    };
    let found = certificates(&bytes);
    if found.is_empty() {
        say!(
            io.stderr,
            "Could not find or decode ",
            what,
            " from <stdin>"
        );
        return Err(Failed(1));
    }
    Ok(found)
}

/// The chain of `target` past itself, built from the untrusted
/// certificates to an anchor of the trust store, at the clock's time.
fn chain(
    request: &Request<'_>,
    target: &Certificate,
    untrusted: &[Certificate],
    io: &mut Io<'_>,
) -> Result<Vec<Certificate>, Failed> {
    let store = request.trust.load().map_err(|error| {
        match error {
            StoreError::CaFile(name) => say!(io.stderr, "Error loading file ", name),
            StoreError::CaStore(name) => say!(io.stderr, "Error loading store URI ", name),
        }
        Failed(1)
    })?;
    let options = Validation::new()
        .map_err(|stop| Failed(stop.0))?
        .options_at(verification::now());
    match verify(target, untrusted, &store, &options) {
        Ok(path) => Ok(path.certificates().iter().skip(1).cloned().collect()),
        Err(error) => {
            say!(io.stderr, "Error getting chain: ", error.text());
            Err(Failed(1))
        }
    }
}

/// The MAC's password and the file's: `-passout` for both, or as the
/// oracle asks, each twice, `Enter Export Password:`, after `Enter MAC
/// Password:` with `-twopass`.
fn file_passwords(
    request: &Request<'_>,
    given: Option<Passphrase>,
    io: &mut Io<'_>,
) -> Result<(Passphrase, Passphrase), Failed> {
    let ask = |prompt: &[u8], io: &mut Io<'_>| {
        let answer = pass::prompt_password(prompt, true, "-passout", io);
        if answer.is_none() {
            say!(io.stderr, "Can't read Password");
        }
        answer.ok_or(Failed(1))
    };
    if request.twopass {
        let mac = ask(b"Enter MAC Password:", io)?;
        let password = ask(b"Enter Export Password:", io)?;
        return Ok((mac, password));
    }
    let password = match given {
        Some(password) => password,
        None => ask(b"Enter Export Password:", io)?,
    };
    Ok((password.clone(), password))
}

/// The object identifier a `-jdktrust` value names: a short or long name,
/// or dotted. A name the oracle does not know marks nothing.
fn object(name: &str) -> Option<ObjectIdentifier> {
    oxi_ssl::x509::name::object_by_name(name).or_else(|| name.parse().ok())
}

/// How the key and certificates are encrypted: `-keypbe` and `-certpbe`
/// (or `-descert`), else Triple DES for the key under `-legacy`, else
/// PBES2 with AES-256-CBC, with `-iter`'s count. `None` when the file has
/// a key, or certificates, as `key` and `certificates` say, to encrypt
/// under a [`Pbe::Refused`] object.
fn encryption(request: &Request<'_>, key: bool, certificates: bool) -> Option<ExportOptions> {
    let iterations = NonZeroU32::new(request.iterations()).unwrap_or(NonZeroU32::MIN);
    let scheme = |pbe: Pbe, present: bool| match pbe {
        Pbe::Refused if present => None,
        // A part the file does not have is encrypted under nothing.
        Pbe::Clear | Pbe::Refused => Some(None),
        Pbe::Pkcs12(cipher) => Some(Some(Encryption::Pkcs12Pbe { cipher, iterations })),
        Pbe::Pbes2(cipher) => {
            let mut options = EncryptOptions::default();
            options.cipher = cipher;
            options.iterations = iterations;
            Some(Some(Encryption::Pbes2(options)))
        }
    };
    let default_key = if request.legacy {
        Pbe::Pkcs12(Pkcs12PbeCipher::DesEde3Cbc)
    } else {
        Pbe::Pbes2(oxi_ssl::pkcs::Pbes2Cipher::Aes256Cbc)
    };
    let mut options = ExportOptions::openssl();
    options.key_encryption = scheme(request.keypbe.unwrap_or(default_key), key)?;
    options.cert_encryption = scheme(
        request
            .certpbe
            .unwrap_or(Pbe::Pbes2(oxi_ssl::pkcs::Pbes2Cipher::Aes256Cbc)),
        certificates,
    )?;
    Some(options)
}

/// The MAC: none with `-nomac`, PBMAC1 with `-pbmac1_pbkdf2`, else HMAC
/// over `-macalg`'s digest, or SHA-1 under `-legacy`, or SHA-256. `Err`
/// when PBMAC1 names a digest it has no HMAC for.
fn mac_options(request: &Request<'_>, digest: Option<Algorithm>) -> Result<Option<MacOptions>, ()> {
    let iterations = match request.mac_iterations() {
        MacIterations::NoMac => return Ok(None),
        MacIterations::Count(count) => NonZeroU32::new(count).unwrap_or(NonZeroU32::MIN),
    };
    let salt_len = usize::try_from(request.macsaltlen()).unwrap_or(usize::MAX);
    if request.pbmac1 {
        let prf_digest = match request.pbmac1_md {
            Some(name) => std::str::from_utf8(name)
                .ok()
                .and_then(Algorithm::from_name)
                .ok_or(())?,
            // As the oracle does, PBKDF2 runs over the MAC's digest unless
            // -pbmac1_pbkdf2_md names another.
            None => digest.unwrap_or(Algorithm::Sha256),
        };
        let prf = Pbkdf2Prf::new(prf_digest).ok_or(())?;
        let hmac = Pbkdf2Prf::new(digest.unwrap_or(Algorithm::Sha256)).ok_or(())?;
        return Ok(Some(MacOptions::Pbmac1 {
            prf,
            hmac,
            iterations,
            salt_len,
        }));
    }
    let default = if request.legacy {
        Algorithm::Sha1
    } else {
        Algorithm::Sha256
    };
    Ok(Some(MacOptions::Hmac {
        digest: digest.unwrap_or(default),
        iterations,
        salt_len,
    }))
}
