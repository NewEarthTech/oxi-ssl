//! Reading a PKCS #12 file, as `pkcs12` does without `-export`: the file
//! is read and its MAC checked, then its safes are walked in order, each
//! bag printed to the output as PEM after its attributes, and with
//! `-info` each part named on stderr as it is reached.
//!
//! Everything printed goes into one buffer, wiped when dropped, which is
//! written when the walk ends, however it ends, so a file that fails part
//! way leaves what came before the failure, as the oracle's does.

use oxi_ssl::pkcs::pkcs12::{
    BagValue, Error, KeyBag, LOCAL_KEY_ID, Limits, MacAlgorithm, Pfx, SafeBag, SafeContent,
};
use oxi_ssl::pkcs::{KeyAlgorithm, Pbes2Cipher};
use oxi_ssl::rand::SystemRng;
use oxi_ssl::x509::name::NameFlags;
use oxi_ssl::x509::{Certificate, NameContext};
use zeroize::Zeroizing;

use super::{OutputCipher, Passwords, Request, SPEC, text};
use crate::Io;
use crate::keys::file::{Access, Input, create_output, open_input, read_secret_capped};
use crate::keys::pass::{self, Passphrase};
use crate::keys::write::{self, Encoding};
use crate::stream::MAX_INPUT;

/// The most bytes a prompt's answer may hold.
const PROMPT_MAX: usize = 1024;

/// The fewest bytes the oracle takes for a passphrase to encrypt keys
/// with, when it asks for one.
const PEM_PROMPT_MIN: usize = 4;

/// What `pkcs12` says when the walk fails.
const OUTPUT_FAILURE: &str = "Error outputting keys and certificates";

/// A failure the walk already said on stderr.
struct Failed;

/// Reads the file, checks it, and prints what it holds; the exit code.
pub(super) fn run(request: &Request<'_>, passwords: Passwords, io: &mut Io<'_>) -> u8 {
    let Ok(bytes) = read_input(request.input, io) else {
        return 1;
    };
    // A file that does not decode gets only the oracle's error stack.
    let pfx = match Pfx::from_der(&bytes, &Limits::default()) {
        Ok(pfx) => pfx,
        Err(Error::Der(_)) => return 1,
        Err(error) => {
            say!(io.stderr, "pkcs12: ", error.to_string());
            return 1;
        }
    };
    let Some((mac_password, password)) = file_passwords(request, passwords.input, io) else {
        say!(io.stderr, "Can't read Password");
        return 1;
    };
    let password = if request.nomacver {
        if request.info
            && let Some(mac) = pfx.mac_data()
        {
            say!(io.stderr, text::mac(mac).trim_end());
        }
        Some(password)
    } else {
        match check_mac(request, &pfx, &mac_password, password, io) {
            Ok(password) => password,
            Err(Failed) => return 1,
        }
    };
    let mut output = match create_output(request.out, Access::Private, Some(SPEC.command), io) {
        Ok(output) => output,
        Err(_) => return 1,
    };
    let mut walk = Walk {
        request,
        pfx: &pfx,
        password: password.as_deref().map(Vec::as_slice),
        passout: passwords.output,
        out: Zeroizing::new(Vec::new()),
    };
    let walked = walk.safes(io);
    if walked.is_err() {
        say!(io.stderr, OUTPUT_FAILURE);
    }
    if let Err(error) = output.write_all(&walk.out, io.stdout) {
        return output.failed(SPEC.command, &error, io.stderr);
    }
    u8::from(walked.is_err())
}

/// The file's bytes, from `-in` or stdin, in a buffer wiped on drop: a
/// file of keys in the clear is a secret. A file that opens but does not
/// read, such as a folder on Unix, gets only the oracle's error stack, and
/// so does one past 16 MiB, `/dev/zero` among them, where the oracle reads
/// only the outer element's header of a file of zeros before it fails.
fn read_input(path: Option<&[u8]>, io: &mut Io<'_>) -> Result<Zeroizing<Vec<u8>>, Failed> {
    let read = match open_input(path, io).map_err(|_| Failed)? {
        Input::Stdin { .. } => read_secret_capped(&mut io.stdin, 0, MAX_INPUT),
        Input::File(file) => {
            let len = file.metadata().map_or(0, |meta| meta.len());
            read_secret_capped(file, len, MAX_INPUT)
        }
    };
    read.map_err(|_| Failed)
}

/// The MAC's password and the encryption's: the one given for both, or,
/// as the oracle asks, `Enter Import Password:`, after `Enter MAC
/// Password:` with `-twopass`. `None` when a prompt gets no answer.
fn file_passwords(
    request: &Request<'_>,
    given: Option<Passphrase>,
    io: &mut Io<'_>,
) -> Option<(Passphrase, Passphrase)> {
    let ask = |prompt: &[u8], io: &mut Io<'_>| {
        pass::prompt_verified(prompt, false, PROMPT_MAX, "-passin", io)
    };
    if request.twopass {
        let mac = ask(b"Enter MAC Password:", io)?;
        let password = ask(b"Enter Import Password:", io)?;
        return Some((mac, password));
    }
    let password = match given {
        Some(password) => password,
        None => ask(b"Enter Import Password:", io)?,
    };
    Some((password.clone(), password))
}

/// Checks the MAC as the oracle does, saying it with `-info`, and returns
/// the password the file decrypts with: the form of the given one that
/// verified, with a warning when that is the legacy Latin-1 form, or with
/// `-twopass` the import password as given. A file with no MAC is read
/// with a warning.
fn check_mac(
    request: &Request<'_>,
    pfx: &Pfx,
    mac_password: &[u8],
    password: Passphrase,
    io: &mut Io<'_>,
) -> Result<Option<Passphrase>, Failed> {
    let Some(mac) = pfx.mac_data() else {
        say!(io.stderr, "Warning: MAC is absent!");
        return Ok(Some(password));
    };
    if request.info {
        say!(io.stderr, text::mac(mac).trim_end());
    }
    // A property query that leaves no algorithm to fetch leaves no
    // appendix B derivation for an HMAC MAC.
    if !request.providers.fetch() && matches!(mac.parameters.algorithm, MacAlgorithm::Hmac(_)) {
        say!(
            io.stderr,
            "Error verifying PKCS12 MAC; no PKCS12KDF support."
        );
        say!(
            io.stderr,
            "Use -nomacver if MAC verification is not required."
        );
        return Err(Failed);
    }
    match pfx.resolve_password(mac_password) {
        Ok(_) if request.twopass => Ok(Some(password)),
        Ok(resolved) => {
            if resolved.is_legacy() {
                say!(io.stderr, "Warning: using broken algorithm");
            }
            Ok(resolved
                .password()
                .map(|password| Zeroizing::new(password.to_vec())))
        }
        Err(Error::MacMismatch) => {
            say!(io.stderr, "Mac verify error: invalid password?");
            Err(Failed)
        }
        // A PBMAC1 key length outside 20 to 64 bytes, which the oracle
        // refuses with its error stack alone.
        Err(Error::InvalidParameters) => Err(Failed),
        Err(error) => {
            say!(io.stderr, "Mac verify error: ", error.to_string());
            Err(Failed)
        }
    }
}

/// The walk over the file's safes and bags.
struct Walk<'r, 'a> {
    request: &'r Request<'a>,
    pfx: &'r Pfx,
    password: Option<&'r [u8]>,
    /// `-passout`'s passphrase, which keys are encrypted with.
    passout: Option<Passphrase>,
    out: Zeroizing<Vec<u8>>,
}

impl Walk<'_, '_> {
    fn info(&self, line: &str, io: &mut Io<'_>) {
        if self.request.info {
            say!(io.stderr, line);
        }
    }

    fn keys(&self) -> bool {
        !self.request.nokeys && !self.request.noout
    }

    fn certs(&self) -> bool {
        !self.request.nocerts && !self.request.noout
    }

    fn safes(&mut self, io: &mut Io<'_>) -> Result<(), Failed> {
        let safes = self.pfx.safes().map_err(|_| Failed)?;
        for safe in &safes {
            match safe.content() {
                SafeContent::Data(_) => self.info("PKCS7 Data", io),
                SafeContent::Encrypted { algorithm, .. } => self.info(
                    &format!("PKCS7 Encrypted data: {}", text::scheme(algorithm)),
                    io,
                ),
                _ => {}
            }
            // Without a cipher to fetch, nothing encrypted opens.
            if safe.encryption().is_some() && !self.request.providers.fetch() {
                return Err(Failed);
            }
            let contents = safe.contents(self.password).map_err(|_| Failed)?;
            self.bags(&contents.bags, io)?;
        }
        Ok(())
    }

    fn bags(&mut self, bags: &[SafeBag], io: &mut Io<'_>) -> Result<(), Failed> {
        bags.iter().try_for_each(|bag| self.bag(bag, io))
    }

    fn bag(&mut self, bag: &SafeBag, io: &mut Io<'_>) -> Result<(), Failed> {
        match &bag.value {
            BagValue::Key(key) => {
                self.info("Key bag", io);
                if self.keys() {
                    self.attributes(bag);
                    self.key(key, io)?;
                }
            }
            BagValue::ShroudedKey(shrouded) => {
                self.info(
                    &format!(
                        "Shrouded Keybag: {}",
                        text::shrouded_scheme(shrouded.as_der())
                    ),
                    io,
                );
                if self.keys() {
                    self.attributes(bag);
                    if !self.request.providers.fetch() {
                        return Err(Failed);
                    }
                    let key = self
                        .pfx
                        .decrypt_key(shrouded, self.password)
                        .map_err(|_| Failed)?;
                    self.key(&key, io)?;
                }
            }
            BagValue::Cert(cert) => {
                self.info("Certificate bag", io);
                let client = bag
                    .attributes
                    .iter()
                    .any(|attribute| attribute.oid == LOCAL_KEY_ID);
                let wanted = if client {
                    !self.request.cacerts
                } else {
                    !self.request.clcerts
                };
                if !self.certs() || !wanted {
                    return Ok(());
                }
                self.attributes(bag);
                if let Some(der) = cert.x509_der() {
                    let certificate = Certificate::from_der(der).map_err(|_| Failed)?;
                    self.certificate(&certificate);
                }
            }
            BagValue::Secret(secret) => {
                self.info("Secret bag", io);
                self.attributes(bag);
                say!(
                    io.stderr,
                    "Bag Type: ",
                    text::long_name(&secret.secret_type)
                );
                let _ = io.stderr.write_all(b"Bag Value: ");
                if let Ok(value) = oxi_ssl::asn1::Reader::new(&secret.value).read_element() {
                    self.out.extend(text::value_text(&value));
                }
                self.out.push(b'\n');
            }
            BagValue::SafeContents(nested) => {
                self.info("Safe Contents bag", io);
                self.attributes(bag);
                self.bags(nested, io)?;
            }
            BagValue::Crl(_) => say!(io.stderr, "Warning unsupported bag type: crlBag"),
            BagValue::Other(other) => say!(
                io.stderr,
                "Warning unsupported bag type: ",
                text::long_name(&other.bag_id)
            ),
            _ => {}
        }
        Ok(())
    }

    fn attributes(&mut self, bag: &SafeBag) {
        text::attributes(
            &mut self.out,
            "Bag Attributes",
            &text::bag_attributes(&bag.attributes),
        );
    }

    fn certificate(&mut self, certificate: &Certificate) {
        self.out.extend_from_slice(b"subject=");
        self.out.extend(
            certificate
                .subject()
                .print(NameFlags::DEFAULT, NameContext::Field),
        );
        self.out.extend_from_slice(b"\nissuer=");
        self.out.extend(
            certificate
                .issuer()
                .print(NameFlags::DEFAULT, NameContext::Field),
        );
        self.out.push(b'\n');
        self.out.extend_from_slice(certificate.to_pem().as_bytes());
    }

    /// Prints a key's own attributes and writes it as PEM: in the clear
    /// with `-noenc`, else encrypted with the cipher option, or AES-256-CBC,
    /// under `-passout`, or under a passphrase asked for twice.
    fn key(&mut self, bag: &KeyBag, io: &mut Io<'_>) -> Result<(), Failed> {
        let info = bag.info().map_err(|_| Failed)?;
        let algorithm = KeyAlgorithm::from_oid(info.algorithm.oid()).ok_or(Failed)?;
        let key = bag
            .private_key_with(
                &self.request.codecs.decode_options(algorithm),
                &mut SystemRng,
            )
            .map_err(|_| Failed)?;
        text::attributes(
            &mut self.out,
            "Key Attributes",
            &text::key_attributes(info.attributes),
        );
        let passphrase = if self.request.noenc {
            None
        } else {
            match &self.passout {
                Some(passout) => Some(passout.clone()),
                None => Some(pem_passphrase(io).ok_or(Failed)?),
            }
        };
        let cipher = match self.request.cipher {
            None => Pbes2Cipher::Aes256Cbc,
            Some(OutputCipher::Pbes2(cipher)) => cipher,
            Some(OutputCipher::Unwritable) if passphrase.is_some() => return Err(Failed),
            Some(OutputCipher::Unwritable) => Pbes2Cipher::Aes256Cbc,
        };
        let encoding = Encoding {
            der: false,
            traditional: false,
            encryption: passphrase
                .as_deref()
                .map(|passphrase| (cipher, passphrase.as_slice())),
        };
        let pem = write::encode_private(&key, &encoding, &self.request.codecs).ok_or(Failed)?;
        self.out.extend_from_slice(&pem);
        Ok(())
    }
}

/// The passphrase to encrypt a key with, asked for as the oracle asks:
/// `Enter PEM pass phrase:`, refused under four bytes before it is asked
/// again, then again after `Verifying - `.
fn pem_passphrase(io: &mut Io<'_>) -> Option<Passphrase> {
    let first =
        pass::prompt_verified(b"Enter PEM pass phrase:", false, PROMPT_MAX, "-passout", io)?;
    if first.len() < PEM_PROMPT_MIN {
        return None;
    }
    let again = pass::prompt_verified(
        b"Verifying - Enter PEM pass phrase:",
        false,
        PROMPT_MAX,
        "-passout",
        io,
    )?;
    if first.as_slice() != again.as_slice() {
        say!(io.stderr, "Verify failure");
        return None;
    }
    Some(first)
}
