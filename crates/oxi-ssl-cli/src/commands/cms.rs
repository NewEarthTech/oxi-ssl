//! `cms` (openssl-cms(1)) and `smime` (openssl-smime(1)): sign, verify,
//! encrypt, decrypt, and print CMS and PKCS #7 messages, in S/MIME, PEM, or
//! DER, over the `oxi_ssl::cms` library.
//!
//! The two commands share this engine and differ where the oracles do
//! ([`Flavor`]): `smime` writes PKCS #7 v1.5 with the `x-pkcs7` MIME types
//! and the `PKCS7` PEM label, signs with RSA and ECDSA only, encrypts to RSA
//! only, exits 0 after a usage error, and has `-pk7out`.
//!
//! Options are read in order, and the ones that pair up act where they
//! stand, as the oracle's do: `-signer` and `-inkey` make signer and key
//! pairs, `-keyopt` applies to the last signer or recipient, `-recip`
//! loads its certificate at once when encrypting, `-recip_kdf` and
//! `-recip_ukm` apply to the last recipient, and the last operation option
//! wins. Then the inputs load in the oracle's order and the operation runs;
//! the exit codes are the man page's: 1 for the command line, 2 for an
//! input that does not read, 3 for a message that cannot be made, 4 for one
//! that does not verify or decrypt, and 5 for signers that cannot be
//! written.
//!
//! Text: what is signed or encrypted is read in S/MIME's canonical form
//! (lines ending in CRLF) unless `-binary`, with a `text/plain` header
//! before it under `-text`; what is verified or decrypted is written as it
//! is, without its `text/plain` header under `-text`.
//!
//! A failure the oracle explains only in its error stack is explained here
//! in one line shaped as a stack line (`00000000:error:...:REASON:...`),
//! with the reason the oracle gives, so scripts that look for it find it.
//!
//! Not here (`docs/research/cli-cms.md`): receipts, `-resign`, `-digest`,
//! `-verify_partial`, `-originator`, compression (4.1.1 has none either), the
//! ciphers the CMS library does not encrypt with, and the validation
//! options the X.509 library has no setting for.

mod load;
mod sink;
mod spec;
mod stream;
mod symmetric;
mod write;

use oxi_ssl::asn1::{DateTime, ObjectIdentifier};
use oxi_ssl::cms::{
    AgreementKdf, CertificateIdentifier, Content, ContentCipher, ContentFailure, ContentInfo,
    DecryptOptions, DecryptionKey, DigestedData, EnvelopedDataBuilder, Error as CmsError,
    KeyTransportPadding, KeyWrap, Recipient, SignedDataBuilder, Signer, VerifyOptions,
};
use oxi_ssl::hash::Algorithm as Digest;
use oxi_ssl::pkcs::{KeyAlgorithm, PrivateKey};
use oxi_ssl::rand::{Rng, SystemRng};
use oxi_ssl::x509::name::NameOptions;
use oxi_ssl::x509::{Certificate, TrustStore};
use zeroize::Zeroizing;

use self::load::Inputs;
use super::random::RandomState;
use super::usage_error;
use crate::Io;
use crate::keys::file::{Access, Output, create_output};
use crate::keys::{hex_bytes, split_pkeyopt};
use crate::mime::{self, Envelope, Types};
use crate::opts::{FileFormat, MailFormat, ParseError, Spec, Token};
use crate::verification::{Stop, StoreError, Trust, Validation};

/// Which command runs the engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    /// `cms`.
    Cms,
    /// `smime`.
    Smime,
}

impl Flavor {
    fn spec(self) -> &'static Spec {
        match self {
            Self::Cms => &spec::CMS,
            Self::Smime => &spec::SMIME,
        }
    }

    fn name(self) -> &'static str {
        self.spec().command
    }

    /// The exit code after a usage error: `smime` exits 0.
    fn usage_code(self) -> u8 {
        match self {
            Self::Cms => 1,
            Self::Smime => 0,
        }
    }

    fn types(self) -> Types {
        match self {
            Self::Cms => Types::Cms,
            Self::Smime => Types::Pkcs7,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Cms => oxi_ssl::cms::CMS_PEM_LABEL,
            Self::Smime => oxi_ssl::cms::PKCS7_PEM_LABEL,
        }
    }

    /// What the verification lines start with.
    fn verification(self) -> &'static str {
        match self {
            Self::Cms => "CMS Verification",
            Self::Smime => "Verification",
        }
    }
}

/// What the command does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operation {
    Encrypt,
    Decrypt,
    Sign,
    Verify,
    Resign,
    SignReceipt,
    VerifyReceipt,
    DigestCreate,
    DigestVerify,
    Compress,
    Uncompress,
    EncryptedDataEncrypt,
    EncryptedDataDecrypt,
    DataCreate,
    DataOut,
    Cmsout,
    Pk7out,
}

impl Operation {
    fn named(name: &str) -> Option<Self> {
        Some(match name {
            "encrypt" => Self::Encrypt,
            "decrypt" => Self::Decrypt,
            "sign" => Self::Sign,
            "verify" => Self::Verify,
            "resign" => Self::Resign,
            "sign_receipt" => Self::SignReceipt,
            "verify_receipt" => Self::VerifyReceipt,
            "digest_create" => Self::DigestCreate,
            "digest_verify" => Self::DigestVerify,
            "compress" => Self::Compress,
            "uncompress" => Self::Uncompress,
            "EncryptedData_encrypt" => Self::EncryptedDataEncrypt,
            "EncryptedData_decrypt" => Self::EncryptedDataDecrypt,
            "data_create" => Self::DataCreate,
            "data_out" => Self::DataOut,
            "cmsout" => Self::Cmsout,
            "pk7out" => Self::Pk7out,
            _ => return None,
        })
    }
}

/// One `-signer` with the `-inkey` that pairs with it, and its
/// `-keyopt`s.
#[derive(Debug, Default)]
struct SignerFiles<'a> {
    certificate: Option<&'a [u8]>,
    key: Option<&'a [u8]>,
    keyopts: Vec<&'a [u8]>,
}

/// One recipient given with `-recip` while encrypting, and the options
/// that follow it.
struct RecipientSpec<'a> {
    certificate: Certificate,
    keyopts: Vec<&'a [u8]>,
    kdf: Option<&'a [u8]>,
    ukm: Option<&'a [u8]>,
}

/// A command line, read.
struct Request<'a> {
    flavor: Flavor,
    operation: Option<Operation>,
    input: Option<&'a [u8]>,
    output: Option<&'a [u8]>,
    config: Option<&'a [u8]>,
    inform: MailFormat,
    outform: MailFormat,
    stream: bool,
    binary: bool,
    crlfeol: bool,
    asciicrlf: bool,
    pwri_password: Option<&'a [u8]>,
    secret_key: Option<Zeroizing<Vec<u8>>>,
    secret_key_id: Option<Vec<u8>>,
    passin: Option<&'a [u8]>,
    keyform: Option<FileFormat>,
    /// The signers given, the last one still open.
    signers: Vec<SignerFiles<'a>>,
    open_signer: SignerFiles<'a>,
    recipients: Vec<RecipientSpec<'a>>,
    recip_file: Option<&'a [u8]>,
    cipher: Option<ContentCipherChoice>,
    kek_cipher: Option<ContentCipher>,
    wrap: Option<KeyWrap>,
    debug_decrypt: bool,
    digest: Option<Digest>,
    certfiles: Vec<&'a [u8]>,
    cades: bool,
    nodetach: bool,
    nocerts: bool,
    noattr: bool,
    nosmimecap: bool,
    no_signing_time: bool,
    content: Option<&'a [u8]>,
    no_content_verify: bool,
    no_attr_verify: bool,
    nosigs: bool,
    noverify: bool,
    nointern: bool,
    nochain: bool,
    verify_retcode: bool,
    trust: Trust<'a>,
    validation: Validation,
    keyid: bool,
    econtent_type: Option<ObjectIdentifier>,
    text: bool,
    certsout: Option<&'a [u8]>,
    to: Option<&'a [u8]>,
    from: Option<&'a [u8]>,
    subject: Option<&'a [u8]>,
    noout: bool,
    print: bool,
    names: NameOptions,
    random: RandomState,
    params: Vec<&'a [u8]>,
}

/// The cipher an option named: one the CMS library encrypts content with,
/// or another the oracle knows.
#[derive(Clone, Copy, Debug)]
enum ContentCipherChoice {
    Cms(ContentCipher),
    Other(&'static super::enc::cipher::Cipher),
}

/// The message the first element of `bytes` holds, as the commands read a
/// DER file: what follows it is ignored.
pub(super) fn message(bytes: &[u8]) -> Option<ContentInfo> {
    load::first_message(bytes.to_vec()).ok()
}

/// Runs `cms`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    run_as(Flavor::Cms, args, io)
}

/// Runs `cms` or `smime`.
pub fn run_as(flavor: Flavor, args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let request = match parse(flavor, args, io) {
        Ok(request) => request,
        Err(Stop(code)) => return code,
    };
    let code = match execute(&request, io) {
        Ok(()) => 0,
        Err(Stop(code)) => code,
    };
    request.random.finish(code, io)
}

/// A usage error in the flavor's words.
fn usage(flavor: Flavor, error: &ParseError, io: &mut Io<'_>) -> Stop {
    match usage_error(flavor.name(), flavor.spec(), error, io) {
        0 => Stop(0),
        _ => Stop(flavor.usage_code()),
    }
}

/// A line, then the usage hint, as for a command line that asks for
/// nothing the command can do.
fn usage_line(flavor: Flavor, line: &str, io: &mut Io<'_>) -> Stop {
    say!(io.stderr, line);
    say!(io.stderr, flavor.name(), ": Use -help for summary.");
    Stop(flavor.usage_code())
}

/// One reason line, shaped as the oracle's error stack lines are.
fn reason(io: &mut Io<'_>, library: &str, reason: &str, data: &str) {
    say!(
        io.stderr,
        "00000000:error:00000000:",
        library,
        " routines::",
        reason,
        ":::",
        data
    );
}

/// The reason lines for a library failure: a content check that failed
/// says how first, as the oracle's stack does.
fn cms_reason(io: &mut Io<'_>, error: &CmsError) {
    let data = match error {
        CmsError::CertificateVerify { error, .. } => format!("Verify error: {}", error.text()),
        CmsError::ContentVerify { cause, .. } => {
            let detail = match cause {
                ContentFailure::MessageDigestUnreadable => "error reading messagedigest attribute",
                ContentFailure::MessageDigestWrongLength => "messagedigest attribute wrong length",
                _ => "verification failure",
            };
            reason(io, "CMS", detail, "");
            String::new()
        }
        _ => String::new(),
    };
    reason(io, "CMS", error.reason(), &data);
}

fn parse<'a>(flavor: Flavor, args: &'a [Vec<u8>], io: &mut Io<'_>) -> Result<Request<'a>, Stop> {
    let mut request = Request {
        flavor,
        operation: None,
        input: None,
        output: None,
        config: None,
        inform: MailFormat::Smime,
        outform: MailFormat::Smime,
        stream: false,
        binary: false,
        crlfeol: false,
        asciicrlf: false,
        pwri_password: None,
        secret_key: None,
        secret_key_id: None,
        passin: None,
        keyform: None,
        signers: Vec::new(),
        open_signer: SignerFiles::default(),
        recipients: Vec::new(),
        recip_file: None,
        cipher: None,
        kek_cipher: None,
        wrap: None,
        debug_decrypt: false,
        digest: None,
        certfiles: Vec::new(),
        cades: false,
        nodetach: false,
        nocerts: false,
        noattr: false,
        nosmimecap: false,
        no_signing_time: false,
        content: None,
        no_content_verify: false,
        no_attr_verify: false,
        nosigs: false,
        noverify: false,
        nointern: false,
        nochain: false,
        verify_retcode: false,
        trust: Trust::default(),
        validation: Validation::new()?,
        keyid: false,
        econtent_type: None,
        text: false,
        certsout: None,
        to: None,
        from: None,
        subject: None,
        noout: false,
        print: false,
        names: NameOptions::new(),
        random: RandomState::default(),
        params: Vec::new(),
    };
    let mut parser = flavor.spec().parser(args);
    let mut unlisted: Option<&[u8]> = None;
    for token in parser.by_ref() {
        let (name, value) = match token {
            Ok(Token::Opt(opt, value)) if !opt.name.is_empty() => (opt.name, value),
            Ok(Token::Opt(_, _)) => {
                unlisted_option(flavor, &mut request, &mut unlisted, b"", io)?;
                continue;
            }
            Ok(Token::Unlisted(name)) => {
                unlisted_option(flavor, &mut request, &mut unlisted, name, io)?;
                continue;
            }
            Err(error) => return Err(usage(flavor, &error, io)),
        };
        // -cert... takes a value and ends the options.
        if name == "cert..." {
            break;
        }
        option(&mut request, name, value.unwrap_or_default(), io)?;
    }
    request.params = parser.params();
    finish_parse(&mut request, io)?;
    Ok(request)
}

/// An option the table does not list: a cipher, for every operation, or a
/// digest-less mistake. A second one is refused with the first.
fn unlisted_option<'a>(
    flavor: Flavor,
    request: &mut Request<'a>,
    unlisted: &mut Option<&'a [u8]>,
    name: &'a [u8],
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    if let Some(first) = unlisted {
        let error = ParseError::MultipleCiphers(first.to_vec(), name.to_vec());
        return Err(usage(flavor, &error, io));
    }
    let Some(cipher) = cipher_named(name) else {
        say!(
            io.stderr,
            flavor.name(),
            ": Unknown option or cipher: ",
            name
        );
        if flavor == Flavor::Smime {
            say!(io.stderr, flavor.name(), ": Use -help for summary.");
        }
        return Err(Stop(flavor.usage_code()));
    };
    *unlisted = Some(name);
    request.cipher = Some(cipher);
    Ok(())
}

/// The cipher `name` names, in any case: one the CMS library encrypts
/// content with, or another the oracle runs.
fn cipher_named(name: &[u8]) -> Option<ContentCipherChoice> {
    let text = std::str::from_utf8(name).ok()?.to_ascii_lowercase();
    let cms = match text.as_str() {
        "aes128" | "aes-128-cbc" => Some(ContentCipher::Aes128Cbc),
        "aes192" | "aes-192-cbc" => Some(ContentCipher::Aes192Cbc),
        "aes256" | "aes-256-cbc" => Some(ContentCipher::Aes256Cbc),
        "des3" | "des-ede3-cbc" => Some(ContentCipher::DesEde3Cbc),
        "aes-128-gcm" | "id-aes128-gcm" => Some(ContentCipher::Aes128Gcm),
        "aes-192-gcm" | "id-aes192-gcm" => Some(ContentCipher::Aes192Gcm),
        "aes-256-gcm" | "id-aes256-gcm" => Some(ContentCipher::Aes256Gcm),
        "aes-128-ccm" | "id-aes128-ccm" => Some(ContentCipher::Aes128Ccm),
        "aes-192-ccm" | "id-aes192-ccm" => Some(ContentCipher::Aes192Ccm),
        "aes-256-ccm" | "id-aes256-ccm" => Some(ContentCipher::Aes256Ccm),
        "chacha20-poly1305" => Some(ContentCipher::ChaCha20Poly1305),
        _ => None,
    };
    if let Some(cipher) = cms {
        return Some(ContentCipherChoice::Cms(cipher));
    }
    match super::enc::cipher::Lookup::find(name) {
        super::enc::cipher::Lookup::Cipher(cipher) => Some(ContentCipherChoice::Other(cipher)),
        _ => None,
    }
}

/// The key wrap `-wrap` names.
fn wrap_named(name: &[u8]) -> Option<KeyWrap> {
    let text = std::str::from_utf8(name).ok()?;
    KeyWrap::from_name(text)
}

/// Acts on one option where it stands.
fn option<'a>(
    request: &mut Request<'a>,
    name: &'static str,
    value: &'a [u8],
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    let flavor = request.flavor;
    if let Some(operation) = Operation::named(name) {
        request.operation = Some(operation);
        return Ok(());
    }
    if request.validation.option(flavor.name(), name, value, io)?
        || request.trust.option(name, value)
    {
        return Ok(());
    }
    if request.random.take(name, Some(value)) {
        return Ok(());
    }
    match name {
        "in" => request.input = Some(value),
        "out" => request.output = Some(value),
        "config" => request.config = Some(value),
        "inform" => request.inform = MailFormat::parse(value).unwrap_or(MailFormat::Smime),
        "outform" => request.outform = MailFormat::parse(value).unwrap_or(MailFormat::Smime),
        "stream" | "indef" => request.stream = true,
        "noindef" => request.stream = false,
        "binary" => request.binary = true,
        "crlfeol" => request.crlfeol = true,
        "asciicrlf" => request.asciicrlf = true,
        "pwri_password" => request.pwri_password = Some(value),
        "secretkey" => {
            let Some(key) = hex_bytes(value) else {
                say!(io.stderr, "Invalid key ", value);
                return Err(Stop(1));
            };
            request.secret_key = Some(key);
        }
        "secretkeyid" => {
            let Some(id) = hex_bytes(value) else {
                return Err(usage_line(
                    flavor,
                    &format!("Invalid id {}", String::from_utf8_lossy(value)),
                    io,
                ));
            };
            request.secret_key_id = Some(id.to_vec());
        }
        "passin" => request.passin = Some(value),
        "keyform" => request.keyform = FileFormat::parse(value).ok(),
        "signer" => {
            let open = std::mem::take(&mut request.open_signer);
            if open.certificate.is_some() {
                request.signers.push(open);
            } else {
                request.open_signer.keyopts = open.keyopts;
            }
            request.open_signer.certificate = Some(value);
        }
        "inkey" => {
            if request.open_signer.key.is_some() {
                if request.open_signer.certificate.is_none() {
                    say!(io.stderr, "Illegal -inkey without -signer");
                    return Err(Stop(1));
                }
                let open = std::mem::take(&mut request.open_signer);
                request.signers.push(open);
            }
            request.open_signer.key = Some(value);
        }
        "keyopt" => {
            if request.operation == Some(Operation::Encrypt) {
                let Some(last) = request.recipients.last_mut() else {
                    return Err(usage_line(flavor, "No key specified", io));
                };
                last.keyopts.push(value);
            } else {
                if request.open_signer.certificate.is_none() && request.open_signer.key.is_none() {
                    return Err(usage_line(flavor, "No key specified", io));
                }
                request.open_signer.keyopts.push(value);
            }
        }
        "recip" => {
            if request.operation == Some(Operation::Encrypt) {
                let certificate = load::certificate(value, "recipient certificate file", io)
                    .map_err(|_| Stop(1))?;
                request.recipients.push(RecipientSpec {
                    certificate,
                    keyopts: Vec::new(),
                    kdf: None,
                    ukm: None,
                });
            } else {
                request.recip_file = Some(value);
            }
        }
        "recip_kdf" | "recip_ukm" => {
            let Some(last) = request.recipients.last_mut() else {
                return Err(usage_line(flavor, "No recipient specified", io));
            };
            if name == "recip_kdf" {
                last.kdf = Some(value);
            } else {
                last.ukm = Some(value);
            }
        }
        "kekcipher" => match cipher_named(value) {
            Some(ContentCipherChoice::Cms(cipher)) => request.kek_cipher = Some(cipher),
            _ => {
                say!(
                    io.stderr,
                    flavor.name(),
                    ": Unknown option or cipher: ",
                    value
                );
                return Err(Stop(1));
            }
        },
        "wrap" => {
            let Some(wrap) = wrap_named(value) else {
                say!(
                    io.stderr,
                    flavor.name(),
                    ": Unknown option or cipher: ",
                    value
                );
                return Err(Stop(1));
            };
            request.wrap = Some(wrap);
        }
        "aes128-wrap" => request.wrap = Some(KeyWrap::Aes128),
        "aes192-wrap" => request.wrap = Some(KeyWrap::Aes192),
        "aes256-wrap" => request.wrap = Some(KeyWrap::Aes256),
        "des3-wrap" => request.wrap = Some(KeyWrap::DesEde3),
        "debug_decrypt" => request.debug_decrypt = true,
        "md" => {
            let digest = std::str::from_utf8(value).ok().and_then(Digest::from_name);
            let Some(digest) = digest else {
                say!(
                    io.stderr,
                    flavor.name(),
                    ": Unknown option or message digest: ",
                    value
                );
                return Err(Stop(flavor.usage_code()));
            };
            request.digest = Some(digest);
        }
        // The last -certfile is the one read.
        "certfile" => request.certfiles = vec![value],
        "cades" => request.cades = true,
        "nodetach" => request.nodetach = true,
        "nocerts" => request.nocerts = true,
        "noattr" => request.noattr = true,
        "nosmimecap" => request.nosmimecap = true,
        "no_signing_time" => request.no_signing_time = true,
        "content" => request.content = Some(value),
        "no_content_verify" => request.no_content_verify = true,
        "no_attr_verify" => request.no_attr_verify = true,
        "nosigs" => request.nosigs = true,
        "noverify" => request.noverify = true,
        "nointern" => request.nointern = true,
        "nochain" => request.nochain = true,
        "verify_retcode" => request.verify_retcode = true,
        "keyid" => request.keyid = true,
        "econtent_type" => {
            let oid = std::str::from_utf8(value).ok().and_then(|text| {
                text.parse::<ObjectIdentifier>()
                    .ok()
                    .or_else(|| oxi_ssl::x509::name::object_by_name(text))
            });
            let Some(oid) = oid else {
                return Err(usage_line(
                    flavor,
                    &format!("Invalid OID {}", String::from_utf8_lossy(value)),
                    io,
                ));
            };
            request.econtent_type = Some(oid);
        }
        "text" => request.text = true,
        "certsout" => request.certsout = Some(value),
        "to" => request.to = Some(value),
        "from" => request.from = Some(value),
        "subject" => request.subject = Some(value),
        "noout" => request.noout = true,
        "print" => {
            request.print = true;
            request.noout = true;
        }
        "nameopt" => {
            let ok = std::str::from_utf8(value)
                .ok()
                .is_some_and(|text| request.names.push(text).is_ok());
            if !ok {
                say!(io.stderr, flavor.name(), ": Use -help for summary.");
                return Err(Stop(flavor.usage_code()));
            }
        }
        // Receipts, a pre-computed digest, the originator, partial
        // verification, the X.509 settings the library does not have, and
        // the provider options are not implemented.
        "verify_receipt"
        | "digest"
        | "rctform"
        | "receipt_request_all"
        | "receipt_request_first"
        | "receipt_request_from"
        | "receipt_request_to"
        | "receipt_request_print"
        | "originator"
        | "verify_partial"
        | "x509_strict"
        | "suiteB_128_only"
        | "suiteB_128"
        | "suiteB_192"
        | "allow_proxy_certs" => {
            say!(io.stderr, flavor.name(), ": -", name, " is not implemented");
            return Err(Stop(1));
        }
        // The provider options change nothing oxi-ssl does.
        _ => {}
    }
    Ok(())
}

/// What the oracle checks once the options are read, in its order.
fn finish_parse(request: &mut Request<'_>, io: &mut Io<'_>) -> Result<(), Stop> {
    let flavor = request.flavor;
    let open = std::mem::take(&mut request.open_signer);
    if open.certificate.is_some() || open.key.is_some() {
        request.signers.push(open);
    }
    let Some(operation) = request.operation else {
        let line = match flavor {
            Flavor::Cms => "No operation option (-encrypt|-decrypt|-sign|-verify|...) specified.",
            Flavor::Smime => "No operation (-encrypt|-sign|...) specified",
        };
        return Err(usage_line(flavor, line, io));
    };
    if matches!(
        operation,
        Operation::Sign | Operation::Resign | Operation::SignReceipt
    ) {
        if request.signers.is_empty() {
            return Err(usage_line(flavor, "No signer certificate specified", io));
        }
    } else if operation == Operation::Decrypt {
        if request.recip_file.is_none()
            && request.signers.iter().all(|signer| signer.key.is_none())
            && request.secret_key.is_none()
            && request.pwri_password.is_none()
        {
            return Err(usage_line(
                flavor,
                "No recipient certificate or key specified",
                io,
            ));
        }
    } else if operation == Operation::Encrypt
        && request.recipients.is_empty()
        && request.params.is_empty()
        && request.secret_key.is_none()
        && request.pwri_password.is_none()
    {
        return Err(usage_line(
            flavor,
            "No recipient(s) certificate(s) specified",
            io,
        ));
    }
    if operation != Operation::Encrypt && !request.params.is_empty() {
        say!(
            io.stderr,
            "Warning: recipient certificate file parameters ignored for operation other than -encrypt"
        );
    }
    Ok(())
}

/// The key `-inkey` names, or the signer's own file: `-recip` when
/// decrypting.
fn decryption_key_file<'a>(request: &Request<'a>) -> Option<&'a [u8]> {
    request
        .signers
        .last()
        .and_then(|signer| signer.key)
        .or(request.recip_file)
}

fn execute(request: &Request<'_>, io: &mut Io<'_>) -> Result<(), Stop> {
    let flavor = request.flavor;
    let Some(operation) = request.operation else {
        return Err(Stop(flavor.usage_code()));
    };
    request.random.load(io).map_err(Stop)?;
    if let Some(config) = request.config {
        load::config(flavor, config, io)?;
    }
    let mut inputs = Inputs::default();
    if operation == Operation::Encrypt {
        let what = match flavor {
            Flavor::Cms => "recipient certificate",
            Flavor::Smime => "recipient certificate file",
        };
        for param in &request.params {
            inputs
                .recipients
                .push(load::certificate(param, what, io).map_err(|_| Stop(2))?);
        }
    }
    for file in &request.certfiles {
        inputs
            .extra
            .extend(load::extra_certificates(file, io).map_err(|_| Stop(2))?);
    }
    if operation == Operation::Decrypt {
        if let Some(file) = request.recip_file {
            inputs.recip = Some(
                load::certificate(file, "recipient certificate file", io).map_err(|_| Stop(2))?,
            );
        }
        if let Some(file) = decryption_key_file(request) {
            inputs.key = Some(load::private_key(request, file, io)?);
        }
    }
    match operation {
        Operation::Resign
        | Operation::SignReceipt
        | Operation::VerifyReceipt
        | Operation::Compress
        | Operation::Uncompress => unsupported(request, operation, io),
        Operation::Sign => sign(request, &inputs, io),
        Operation::Encrypt => encrypt(request, &inputs, io),
        Operation::DataCreate | Operation::DigestCreate | Operation::EncryptedDataEncrypt => {
            create(request, operation, io)
        }
        Operation::Verify
        | Operation::Decrypt
        | Operation::DigestVerify
        | Operation::EncryptedDataDecrypt
        | Operation::DataOut
        | Operation::Cmsout
        | Operation::Pk7out => read_message_and(request, operation, &inputs, io),
    }
}

/// The operations oxi-ssl does not implement, and compression, which
/// 4.1.1 refuses as oxi-ssl does.
fn unsupported(request: &Request<'_>, operation: Operation, io: &mut Io<'_>) -> Result<(), Stop> {
    match operation {
        Operation::Compress => {
            let _ = load::read_input(request.input, io)?;
            say!(io.stderr, "Error creating CMS structure");
            reason(io, "CMS", "unsupported compression algorithm", "");
            Err(Stop(3))
        }
        _ => {
            say!(
                io.stderr,
                request.flavor.name(),
                ": this operation is not implemented"
            );
            Err(Stop(1))
        }
    }
}

/// The envelope headers the command line gave.
fn envelope<'a>(request: &Request<'a>) -> Envelope<'a> {
    Envelope {
        to: request.to,
        from: request.from,
        subject: request.subject,
        crlf: request.crlfeol,
    }
}

/// The `smime-type` of a message, for its MIME part.
fn smime_type(message: &ContentInfo) -> Option<&'static str> {
    match message.content() {
        Content::SignedData(signed) if signed.signer_infos().is_empty() => Some("certs-only"),
        Content::SignedData(_) => Some("signed-data"),
        Content::EnvelopedData(_) => Some("enveloped-data"),
        Content::AuthEnvelopedData(_) => Some("authEnveloped-data"),
        Content::Other { content_type, .. }
            if *content_type == ObjectIdentifier::from_dotted("1.2.840.113549.1.9.16.1.9") =>
        {
            Some("compressed-data")
        }
        _ => None,
    }
}

/// Writes `message`, read or made, in the output format: DER again, or
/// with `stream` OpenSSL's indefinite-length form.
fn write_message(
    request: &Request<'_>,
    message: &ContentInfo,
    stream: bool,
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    let der = message.to_der().map_err(|error| {
        cms_reason(io, &error);
        Stop(3)
    })?;
    write::write_der(request, &der, smime_type(message), stream, io)
}

/// Opens the output and writes `bytes` to it.
fn emit(request: &Request<'_>, bytes: &[u8], io: &mut Io<'_>) -> Result<(), Stop> {
    let mut output = open_output(request, io)?;
    write_to(request, &mut output, bytes, io)
}

fn open_output<'a>(request: &Request<'a>, io: &mut Io<'_>) -> Result<Output<'a>, Stop> {
    create_output(request.output, Access::Public, None, io).map_err(|_| Stop(2))
}

fn write_to(
    request: &Request<'_>,
    output: &mut Output<'_>,
    bytes: &[u8],
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    output
        .write_all(bytes, io.stdout)
        .map_err(|error| Stop(output.failed(request.flavor.name(), &error, io.stderr)))
}

/// The micalg parameter: each digest of the message by its MIME name.
fn micalg(message: &ContentInfo) -> String {
    let Some(signed) = message.signed_data() else {
        return String::new();
    };
    let names: Vec<&str> = signed
        .digest_algorithms()
        .iter()
        .map(|algorithm| match algorithm.digest() {
            Some(Digest::Sha1) => "sha1",
            Some(Digest::Sha256) => "sha-256",
            Some(Digest::Sha384) => "sha-384",
            Some(Digest::Sha512) => "sha-512",
            Some(Digest::Shake128) => "shake-128",
            Some(Digest::Shake256) => "shake-256",
            Some(Digest::Md5) => "md5",
            _ => "unknown",
        })
        .collect();
    names.join(",")
}

/// A random boundary: 32 hex digits in upper case.
fn boundary() -> Result<String, Stop> {
    let mut bytes = [0u8; 16];
    SystemRng.fill_bytes(&mut bytes).map_err(|_| Stop(3))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02X}")).collect())
}

/// The keyopt values that apply to a signer.
#[derive(Default)]
struct SignerOptions {
    pss: bool,
    deterministic: bool,
}

fn signer_options(keyopts: &[&[u8]]) -> Result<SignerOptions, Vec<u8>> {
    let mut options = SignerOptions::default();
    for &keyopt in keyopts {
        let (name, value) = split_pkeyopt(keyopt);
        match (name, value) {
            (b"rsa_padding_mode", Some(b"pss")) => options.pss = true,
            (b"rsa_padding_mode", Some(b"pkcs1")) => options.pss = false,
            (b"nonce-type", Some(b"1")) => options.deterministic = true,
            (b"nonce-type", Some(b"0")) => options.deterministic = false,
            _ => return Err(keyopt.to_vec()),
        }
    }
    Ok(options)
}

/// Whether `smime` signs with this key: RSA and ECDSA only.
fn smime_signs(key: &PrivateKey) -> bool {
    matches!(key.algorithm(), KeyAlgorithm::Rsa | KeyAlgorithm::Ec)
}

/// The signing time: the clock's.
fn signing_time() -> Result<DateTime, Stop> {
    crate::verification::time_at(crate::verification::now())
}

fn sign(request: &Request<'_>, inputs: &Inputs, io: &mut Io<'_>) -> Result<(), Stop> {
    let flavor = request.flavor;
    // The input is opened, or read whole, first, as the oracle does.
    let (raw, input) = if request.stream {
        (Vec::new(), Some(load::open_input(request.input, io)?))
    } else {
        (load::read_input(request.input, io)?, None)
    };
    let mut loaded: Vec<(Certificate, PrivateKey, SignerOptions, &[u8])> = Vec::new();
    for files in &request.signers {
        let certificate_file = files.certificate.unwrap_or_default();
        // smime loads its signers as it signs, so a failure is one to sign.
        let failed = match flavor {
            Flavor::Cms => Stop(2),
            Flavor::Smime => Stop(3),
        };
        let certificate =
            load::certificate(certificate_file, "signer certificate", io).map_err(|_| failed)?;
        let key_file = files.key.unwrap_or(certificate_file);
        let key = load::signing_key(request, key_file, io).map_err(|_| failed)?;
        if Signer::new(&certificate, &key).is_err() {
            if flavor == Flavor::Cms {
                say!(
                    io.stderr,
                    "Error adding SignerInfo with key from ",
                    key_file
                );
            }
            reason(io, "CMS", "private key does not match certificate", "");
            return Err(Stop(3));
        }
        if flavor == Flavor::Smime && !smime_signs(&key) {
            reason(io, "PKCS7", "signing not supported for this key type", "");
            return Err(Stop(3));
        }
        if request.keyid
            && let Err(error) = CertificateIdentifier::for_certificate(&certificate, true)
        {
            say!(
                io.stderr,
                "Error adding SignerInfo with key from ",
                key_file
            );
            cms_reason(io, &error);
            return Err(Stop(3));
        }
        let options = match signer_options(&files.keyopts) {
            Ok(options) => options,
            Err(keyopt) => {
                say!(
                    io.stderr,
                    "Error setting CMS key parameter \"",
                    keyopt,
                    "\""
                );
                return Err(Stop(3));
            }
        };
        loaded.push((certificate, key, options, key_file));
    }
    let attached = request.nodetach || (request.stream && request.outform != MailFormat::Smime);
    let time = signing_time()?;
    let mut builder = SignedDataBuilder::new(&[]);
    if flavor == Flavor::Smime {
        builder = builder.pkcs7();
    }
    if attached {
        builder = builder.attached();
    }
    if let Some(content_type) = &request.econtent_type {
        builder = builder.content_type(content_type.clone());
    } else if request.asciicrlf && !request.binary {
        builder = builder.content_type(ObjectIdentifier::from_dotted("1.2.840.113549.1.9.16.1.27"));
    }
    if request.nocerts {
        builder = builder.no_signer_certificates();
    }
    for certificate in &inputs.extra {
        builder = builder.certificate(certificate.clone());
    }
    let mut deterministic = true;
    for (certificate, key, options, _) in &loaded {
        let mut signer = Signer::new(certificate, key).map_err(|_| Stop(3))?;
        if let Some(digest) = request.digest {
            signer = signer.digest(digest);
        }
        if request.keyid {
            signer = signer.subject_key_identifier();
        }
        if request.noattr {
            signer = signer.no_attributes();
        } else {
            if flavor == Flavor::Smime || !request.no_signing_time {
                signer = signer.signing_time(time);
            }
            if request.nosmimecap {
                signer = signer.no_smime_capabilities();
            }
            if request.cades {
                signer = signer.signing_certificate();
            }
        }
        if options.pss {
            signer = signer.rsa_pss();
        }
        let ecdsa_fixed = key.algorithm() == KeyAlgorithm::Ec && options.deterministic;
        let fixed =
            ecdsa_fixed || matches!(key.algorithm(), KeyAlgorithm::Ed25519 | KeyAlgorithm::Ed448);
        deterministic &= fixed;
        builder = builder.signer(signer);
    }
    let stream = builder
        .stream()
        .map_err(|error| write::creation_failed(&error, io))?;
    let signing = Signing {
        stream,
        deterministic,
    };
    let smime = request.outform == MailFormat::Smime && !attached;
    let micalg_of = |message: &ContentInfo| micalg(message);
    match input {
        None => {
            let content = write::content(request, &raw);
            let mut signing = signing;
            signing.stream.update(&content);
            let message = signing.sign(io)?;
            if smime {
                let [head, middle, end] = mime::signed_parts(
                    &envelope(request),
                    flavor.types(),
                    &micalg_of(&message),
                    &boundary()?,
                );
                let mut out = write::MessageOut::text(request, io.stderr)?;
                out.raw(request, &head, io.stdout, io.stderr)?;
                out.raw(request, &content, io.stdout, io.stderr)?;
                out.raw(request, &middle, io.stdout, io.stderr)?;
                out.base64(request, message.to_ber(), io.stdout, io.stderr)?;
                out.raw(request, &end, io.stdout, io.stderr)?;
                out.close(request, io.stdout, io.stderr)
            } else if attached {
                write::write_framed(request, &message, &content, false, io)
            } else {
                write::write_der(request, message.to_ber(), smime_type(&message), false, io)
            }
        }
        Some(input) => {
            let unsigned = signing
                .stream
                .unsigned()
                .map_err(|error| write::creation_failed(&error, io))?;
            let Signing {
                mut stream,
                deterministic,
            } = signing;
            if smime {
                let [head, middle, end] = mime::signed_parts(
                    &envelope(request),
                    flavor.types(),
                    &micalg_of(&unsigned),
                    &boundary()?,
                );
                let mut out = write::MessageOut::text(request, io.stderr)?;
                out.raw(request, &head, io.stdout, io.stderr)?;
                let stdout = &mut *io.stdout;
                write::content_pieces(
                    request,
                    input,
                    &mut io.stdin,
                    io.stderr,
                    |piece, stderr| {
                        stream.update(piece);
                        out.raw(request, piece, stdout, stderr)
                    },
                )?;
                let message = Signing {
                    stream,
                    deterministic,
                }
                .sign(io)?;
                out.raw(request, &middle, io.stdout, io.stderr)?;
                out.base64(request, message.to_ber(), io.stdout, io.stderr)?;
                out.raw(request, &end, io.stdout, io.stderr)?;
                return out.close(request, io.stdout, io.stderr);
            }
            let before = stream::streamed(unsigned.to_ber()).ok_or(Stop(3))?;
            let kind = if loaded.is_empty() {
                "certs-only"
            } else {
                "signed-data"
            };
            let mut out = write::MessageOut::open(request, Some(kind), io.stdout, io.stderr)?;
            out.write(request, &before.head, io.stdout, io.stderr)?;
            let stdout = &mut *io.stdout;
            write::content_pieces(request, input, &mut io.stdin, io.stderr, |piece, stderr| {
                stream.update(piece);
                write::segment(&mut out, request, piece, stdout, stderr)
            })?;
            let message = Signing {
                stream,
                deterministic,
            }
            .sign(io)?;
            let after = stream::streamed(message.to_ber()).ok_or(Stop(3))?;
            if after.head != before.head {
                say!(io.stderr, "Error creating CMS structure");
                return Err(Stop(3));
            }
            out.write(request, &after.tail, io.stdout, io.stderr)?;
            out.close(request, io.stdout, io.stderr)
        }
    }
}

/// The signers' signature over content that went past in pieces.
struct Signing<'b, 'a> {
    stream: oxi_ssl::cms::SignedDataStream<'b, 'a>,
    deterministic: bool,
}

impl Signing<'_, '_> {
    /// Signs, as the keys allow, and gives the message without its
    /// content.
    fn sign(self, io: &mut Io<'_>) -> Result<ContentInfo, Stop> {
        let signed = if self.deterministic {
            self.stream.sign_deterministic()
        } else {
            self.stream.sign(&mut SystemRng)
        };
        signed.map_err(|error| write::creation_failed(&error, io))
    }
}

/// The padding a recipient's `-keyopt`s ask for, and its KDF.
#[derive(Default)]
struct RecipientOptions {
    padding: Option<KeyTransportPadding>,
    agreement: Option<Digest>,
}

fn recipient_options(keyopts: &[&[u8]]) -> Result<RecipientOptions, Vec<u8>> {
    let mut options = RecipientOptions::default();
    let mut oaep = false;
    let mut oaep_digest = Digest::Sha1;
    let mut mgf1 = None;
    let mut label = Vec::new();
    for &keyopt in keyopts {
        let (name, value) = split_pkeyopt(keyopt);
        let digest = value
            .and_then(|value| std::str::from_utf8(value).ok())
            .and_then(Digest::from_name);
        match (name, value) {
            (b"rsa_padding_mode", Some(b"oaep")) => oaep = true,
            (b"rsa_padding_mode", Some(b"pkcs1")) => oaep = false,
            (b"rsa_oaep_md", Some(_)) if digest.is_some() => {
                oaep_digest = digest.unwrap_or(Digest::Sha1)
            }
            (b"rsa_mgf1_md", Some(_)) if digest.is_some() => mgf1 = digest,
            (b"rsa_oaep_label", Some(value)) => {
                label = hex_bytes(value).ok_or_else(|| keyopt.to_vec())?.to_vec();
            }
            (b"ecdh_kdf_md", Some(_)) if digest.is_some() => options.agreement = digest,
            _ => return Err(keyopt.to_vec()),
        }
    }
    if oaep {
        options.padding = Some(KeyTransportPadding::Oaep {
            digest: oaep_digest,
            mgf1_digest: mgf1.unwrap_or(oaep_digest),
            label,
        });
    }
    Ok(options)
}

/// One recipient to encrypt to, as the command line gave it.
#[derive(Clone, Copy)]
struct RecipientFiles<'r, 'a> {
    certificate: &'r Certificate,
    keyopts: &'r [&'a [u8]],
    kdf: Option<&'a [u8]>,
    ukm: Option<&'a [u8]>,
}

fn kem_digest(name: &[u8]) -> Option<Digest> {
    let text = std::str::from_utf8(name).ok()?.to_ascii_uppercase();
    match text.as_str() {
        "HKDF-SHA256" | "1.2.840.113549.1.9.16.3.28" => Some(Digest::Sha256),
        "HKDF-SHA384" | "1.2.840.113549.1.9.16.3.29" => Some(Digest::Sha384),
        "HKDF-SHA512" | "1.2.840.113549.1.9.16.3.30" => Some(Digest::Sha512),
        _ => None,
    }
}

fn encrypt(request: &Request<'_>, inputs: &Inputs, io: &mut Io<'_>) -> Result<(), Stop> {
    let flavor = request.flavor;
    // The input is opened, or read whole, first, as the oracle does.
    let (raw, input) = if request.stream {
        (Vec::new(), Some(load::open_input(request.input, io)?))
    } else {
        (load::read_input(request.input, io)?, None)
    };
    let cipher = match request.cipher {
        None => ContentCipher::Aes256Cbc,
        Some(ContentCipherChoice::Cms(cipher)) => cipher,
        Some(ContentCipherChoice::Other(other)) => {
            say!(
                io.stderr,
                flavor.name(),
                ": the CMS library does not encrypt with ",
                other.name
            );
            return Err(Stop(3));
        }
    };
    let mut builder = EnvelopedDataBuilder::new(&[]).cipher(cipher);
    if flavor == Flavor::Smime {
        builder = builder.pkcs7();
    }
    if let Some(content_type) = &request.econtent_type {
        builder = builder.content_type(content_type.clone());
    }
    // The parameters first, then each -recip with what followed it.
    let specs: Vec<RecipientFiles<'_, '_>> = inputs
        .recipients
        .iter()
        .map(|certificate| RecipientFiles {
            certificate,
            keyopts: &[],
            kdf: None,
            ukm: None,
        })
        .chain(request.recipients.iter().map(|spec| RecipientFiles {
            certificate: &spec.certificate,
            keyopts: &spec.keyopts,
            kdf: spec.kdf,
            ukm: spec.ukm,
        }))
        .collect();
    let ukms: Vec<Option<Vec<u8>>> = specs
        .iter()
        .map(|spec| spec.ukm.and_then(hex_bytes).map(|ukm| ukm.to_vec()))
        .collect();
    for (spec, ukm) in specs.iter().zip(&ukms) {
        let RecipientFiles {
            certificate,
            keyopts,
            kdf,
            ..
        } = *spec;
        let public = certificate.public_key().map_err(|_| Stop(3))?;
        if flavor == Flavor::Smime && public.algorithm() != KeyAlgorithm::Rsa {
            say!(io.stderr, "Error creating PKCS#7 structure");
            reason(
                io,
                "PKCS7",
                "encryption not supported for this key type",
                "",
            );
            return Err(Stop(3));
        }
        let options = match recipient_options(keyopts) {
            Ok(options) => options,
            Err(keyopt) => {
                say!(
                    io.stderr,
                    "Error setting CMS key parameter \"",
                    keyopt,
                    "\""
                );
                return Err(Stop(3));
            }
        };
        let mut recipient = Recipient::certificate(certificate);
        if request.keyid {
            recipient = recipient.subject_key_identifier();
        }
        if let Some(padding) = options.padding {
            recipient = recipient.padding(padding);
        }
        if let Some(digest) = options.agreement {
            recipient = recipient.agreement_kdf(AgreementKdf::X963(digest));
        }
        if let Some(wrap) = request.wrap {
            recipient = recipient.wrap(wrap);
        }
        if let Some(kdf) = kdf {
            let Some(digest) = kem_digest(kdf) else {
                say!(io.stderr, "Unknown KDF ", kdf);
                return Err(Stop(3));
            };
            recipient = recipient.kem_kdf(digest);
        }
        if let Some(ukm) = ukm {
            recipient = recipient.ukm(ukm);
        }
        builder = builder.recipient(recipient);
    }
    if let Some(key) = &request.secret_key {
        let Some(id) = &request.secret_key_id else {
            say!(io.stderr, "No secret key id");
            return Err(Stop(2));
        };
        let mut recipient = Recipient::kek(key, id);
        if let Some(wrap) = request.wrap {
            recipient = recipient.wrap(wrap);
        }
        builder = builder.recipient(recipient);
    }
    if let Some(password) = request.pwri_password {
        let mut recipient = Recipient::password(password);
        if let Some(cipher) = request.kek_cipher {
            recipient = recipient.kek_cipher(cipher);
        }
        builder = builder.recipient(recipient);
    }
    let mut stream = builder
        .stream(&mut SystemRng)
        .map_err(|error| write::creation_failed(&error, io))?;
    let Some(input) = input else {
        let content = write::content(request, &raw);
        let mut ciphertext = Vec::with_capacity(content.len().saturating_add(32));
        stream.update(&content, &mut ciphertext);
        drop(content);
        drop(raw);
        let message = stream
            .finish(&mut ciphertext)
            .map_err(|error| write::creation_failed(&error, io))?;
        return write::write_framed(request, &message, &ciphertext, false, io);
    };
    let before = stream
        .message()
        .map_err(|error| write::creation_failed(&error, io))?;
    let frame = stream::streamed(before.to_ber()).ok_or(Stop(3))?;
    let mut out = write::MessageOut::open(request, smime_type(&before), io.stdout, io.stderr)?;
    out.write(request, &frame.head, io.stdout, io.stderr)?;
    let mut ciphertext = Vec::with_capacity(write::SEGMENT + 32);
    let stdout = &mut *io.stdout;
    write::content_pieces(request, input, &mut io.stdin, io.stderr, |piece, stderr| {
        ciphertext.clear();
        stream.update(piece, &mut ciphertext);
        if ciphertext.is_empty() {
            return Ok(());
        }
        write::segment(&mut out, request, &ciphertext, stdout, stderr)
    })?;
    ciphertext.clear();
    let message = stream
        .finish(&mut ciphertext)
        .map_err(|error| write::creation_failed(&error, io))?;
    for piece in ciphertext.chunks(write::SEGMENT) {
        write::segment(&mut out, request, piece, io.stdout, io.stderr)?;
    }
    let after = stream::streamed(message.to_ber()).ok_or(Stop(3))?;
    if after.head != frame.head {
        say!(io.stderr, "Error creating CMS structure");
        return Err(Stop(3));
    }
    out.write(request, &after.tail, io.stdout, io.stderr)?;
    out.close(request, io.stdout, io.stderr)
}

/// `-data_create`, `-digest_create` and `-EncryptedData_encrypt`.
fn create(request: &Request<'_>, operation: Operation, io: &mut Io<'_>) -> Result<(), Stop> {
    let raw = load::read_input(request.input, io)?;
    let content = write::content(request, &raw);
    let content_type = request
        .econtent_type
        .clone()
        .unwrap_or(ObjectIdentifier::from_dotted("1.2.840.113549.1.7.1"));
    let created = match operation {
        Operation::DataCreate => Ok(ContentInfo::data(&content)),
        // -econtent_type does not reach DigestedData.
        Operation::DigestCreate => DigestedData::build(
            ObjectIdentifier::from_dotted("1.2.840.113549.1.7.1"),
            &content,
            request.digest.unwrap_or(Digest::Sha1),
        ),
        _ => symmetric::encrypt(
            request.cipher,
            request.secret_key.as_deref().map(Vec::as_slice),
            content_type,
            &content,
        ),
    };
    let message = created.map_err(|error| write::creation_failed(&error, io))?;
    // A message made here is DER already.
    write::write_der(
        request,
        message.to_ber(),
        smime_type(&message),
        request.stream,
        io,
    )
}

/// Reads the input message, as `-inform` says, and the content that comes
/// with it.
fn read_message(
    request: &Request<'_>,
    io: &mut Io<'_>,
) -> Result<(ContentInfo, Option<Vec<u8>>), Stop> {
    let raw = load::read_input(request.input, io)?;
    let flavor = request.flavor;
    let fail = |io: &mut Io<'_>, why: &str| {
        match flavor {
            Flavor::Cms => say!(io.stderr, "Error reading SMIME Content Info"),
            Flavor::Smime => say!(io.stderr, "Error reading S/MIME message"),
        }
        if !why.is_empty() {
            reason(io, "asn1 encoding", why, "");
        }
        Stop(2)
    };
    // The text goes once it is decoded, before the message is parsed.
    let (bytes, content) = match request.inform {
        MailFormat::Der => (raw, None),
        MailFormat::Pem => {
            let block = oxi_ssl::pem::decode_all(&raw).ok().and_then(|blocks| {
                blocks.into_iter().find(|block| {
                    block.label() == oxi_ssl::cms::CMS_PEM_LABEL
                        || block.label() == oxi_ssl::cms::PKCS7_PEM_LABEL
                })
            });
            drop(raw);
            match block {
                Some(block) => (block.contents().to_vec(), None),
                None => return Err(fail(io, "")),
            }
        }
        MailFormat::Smime => {
            let read = mime::read(&raw);
            drop(raw);
            match read {
                Ok(read) => (read.message, read.content),
                Err(error) => return Err(fail(io, error.reason())),
            }
        }
    };
    let message = load::first_message(bytes).map_err(|_| fail(io, "not enough data"))?;
    Ok((message, content))
}

fn read_message_and(
    request: &Request<'_>,
    operation: Operation,
    inputs: &Inputs,
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    let (message, mime_content) = read_message(request, io)?;
    let detached = match request.content {
        Some(file) => Some(load::content_file(file, io)?),
        None => mime_content,
    };
    if let Some(file) = request.certsout {
        let pem: Vec<u8> = message
            .signed_data()
            .map(|signed| {
                signed
                    .certificates()
                    .flat_map(|certificate| certificate.to_pem().into_bytes())
                    .collect()
            })
            .unwrap_or_default();
        let written = create_output(
            Some(file),
            Access::Public,
            None,
            &mut Io {
                stdin: crate::Stdin::new(&mut &[][..]),
                stdout: &mut std::io::sink(),
                stderr: &mut std::io::sink(),
            },
        )
        .ok()
        .and_then(|mut output| output.write_all(&pem, &mut std::io::sink()).ok());
        if written.is_none() {
            say!(io.stderr, "Error writing certs to ", file);
            return Err(Stop(5));
        }
    }
    match operation {
        Operation::Verify => verify(request, &message, detached.as_deref(), inputs, io),
        // Only the content is needed to decrypt, so the input goes first.
        Operation::Decrypt => decrypt(
            request,
            &message.into_content(),
            detached.as_deref(),
            inputs,
            io,
        ),
        Operation::DigestVerify => {
            let Content::DigestedData(digested) = message.content() else {
                say!(io.stderr, "Verification failure");
                reason(io, "CMS", "type not digested data", "");
                return Err(Stop(4));
            };
            let content = digested.verify(detached.as_deref()).map_err(|error| {
                say!(io.stderr, "Verification failure");
                cms_reason(io, &error);
                Stop(4)
            })?;
            say!(io.stderr, "Verification successful");
            write_content(request, content, io)
        }
        Operation::EncryptedDataDecrypt => {
            let content = symmetric::decrypt(
                request.secret_key.as_deref().map(Vec::as_slice),
                &message,
                detached.as_deref(),
            )
            .map_err(|why| {
                reason(io, "CMS", why, "");
                Stop(4)
            })?;
            write_content(request, &content, io)
        }
        Operation::DataOut => {
            let Content::Data(content) = message.content() else {
                reason(io, "CMS", "type not data", "");
                return Err(Stop(4));
            };
            write_content(request, content, io)
        }
        Operation::Pk7out => {
            let der = message.to_der().map_err(|_| Stop(3))?;
            let pem = oxi_ssl::pem::encode(oxi_ssl::cms::PKCS7_PEM_LABEL, &der);
            emit(request, pem.as_bytes(), io)
        }
        _ => cmsout(request, &message, io),
    }
}

fn cmsout(request: &Request<'_>, message: &ContentInfo, io: &mut Io<'_>) -> Result<(), Stop> {
    if request.print {
        let text = message.print().map_err(|_| Stop(3))?;
        return emit(request, &text, io);
    }
    if request.noout {
        let _ = open_output(request, io)?;
        return Ok(());
    }
    write_message(request, message, request.stream, io)
}

/// Writes verified or decrypted content, without its text headers under
/// `-text`.
fn write_content(request: &Request<'_>, content: &[u8], io: &mut Io<'_>) -> Result<(), Stop> {
    let mut output = open_output(request, io)?;
    let body = if request.text {
        match mime::strip_text_headers(content) {
            Ok(body) => body,
            Err(error) => {
                let why = match error {
                    mime::TextError::NoHeaders => "mime parse error",
                    mime::TextError::NotText => "invalid mime type",
                };
                reason(io, "asn1 encoding", why, "");
                return Err(Stop(4));
            }
        }
    } else {
        content
    };
    write_to(request, &mut output, body, io)
}

/// The trust store, or the oracle's message for a file that does not load.
fn trust_store(request: &Request<'_>, io: &mut Io<'_>) -> Result<TrustStore, Stop> {
    request.trust.load().map_err(|error| {
        match error {
            StoreError::CaFile(name) => say!(io.stderr, "Error loading file ", name),
            StoreError::CaStore(name) => say!(io.stderr, "Error loading store URI ", name),
        }
        Stop(2)
    })
}

fn verify(
    request: &Request<'_>,
    message: &ContentInfo,
    detached: Option<&[u8]>,
    inputs: &Inputs,
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    let flavor = request.flavor;
    // -cades names the check in its lines.
    let verification = if request.cades {
        "CAdES Verification"
    } else {
        flavor.verification()
    };
    let store = trust_store(request, io)?;
    let mut output = open_output(request, io)?;
    let failed = |io: &mut Io<'_>, error: &CmsError| {
        say!(io.stderr, verification, " failure");
        match (flavor, error) {
            (Flavor::Smime, CmsError::NoSigners) => {
                reason(io, "PKCS7", "no signatures on data", "");
            }
            _ => cms_reason(io, error),
        }
        // -verify_retcode: 32, plus the path validation error's number.
        let code = match error {
            _ if !request.verify_retcode => 4,
            CmsError::CertificateVerify { error, .. } => {
                32u8.saturating_add(u8::try_from(error.code()).unwrap_or(0))
            }
            _ => 32,
        };
        Stop(code)
    };
    let Some(signed) = message.signed_data() else {
        return Err(failed(io, &CmsError::WrongContentType));
    };
    let ascii = signed.encapsulated_content().content_type()
        == &ObjectIdentifier::from_dotted("1.2.840.113549.1.9.16.1.27");
    let canonical: Option<std::borrow::Cow<'_, [u8]>> = detached.map(|content| {
        if request.binary {
            std::borrow::Cow::Borrowed(content)
        } else {
            std::borrow::Cow::Owned(mime::canonical(content, ascii))
        }
    });
    let mut options = VerifyOptions::new(
        request
            .validation
            .options_at(crate::verification::now())
            .time,
    );
    options.path = request.validation.options_at(crate::verification::now());
    if options.path.purpose.is_none() {
        options.path.purpose = Some(oxi_ssl::x509::Purpose::SmimeSign);
    }
    options.content = canonical.as_deref();
    options.certificates = &inputs.extra;
    options.no_intern = request.nointern;
    options.no_verify = request.noverify;
    options.no_signatures = request.nosigs;
    options.no_attribute_verify = request.no_attr_verify;
    options.no_content_verify = request.no_content_verify;
    options.signing_certificate = request.cades;
    let verified = match signed.verify(&store, &options) {
        Ok(verified) => verified,
        Err(error) => {
            // The oracle writes the content as it digests it, so a content
            // that fails its check has been written already.
            if let CmsError::ContentVerify { .. } = error
                && let Some(content) = detached.or(signed.encapsulated_content().content())
            {
                write_to(request, &mut output, content, io)?;
            }
            return Err(failed(io, &error));
        }
    };
    let body: &[u8] = match detached {
        Some(content) => content,
        None => verified.content(),
    };
    let body = if request.text {
        match mime::strip_text_headers(body) {
            Ok(body) => body,
            Err(error) => {
                say!(io.stderr, verification, " failure");
                let why = match error {
                    mime::TextError::NoHeaders => "mime parse error",
                    mime::TextError::NotText => "invalid mime type",
                };
                reason(io, "asn1 encoding", why, "");
                return Err(Stop(4));
            }
        }
    } else {
        body
    };
    say!(io.stderr, verification, " successful");
    write_to(request, &mut output, body, io)?;
    if let Some(file) = request
        .signers
        .first()
        .and_then(|signer| signer.certificate)
    {
        let pem: Vec<u8> = verified
            .signers()
            .iter()
            .flat_map(|certificate| certificate.to_pem().into_bytes())
            .collect();
        let written = std::fs::write(crate::opts::path(file), &pem);
        if written.is_err() {
            say!(io.stderr, "Error writing signers to ", file);
            return Err(Stop(5));
        }
    }
    Ok(())
}

/// The line a failed decryption ends with: `cms` names the key it was given
/// when no recipient opened, `smime` says the same thing whatever failed.
fn decrypt_failed(flavor: Flavor, using: Option<&str>, io: &mut Io<'_>) {
    match (flavor, using) {
        (Flavor::Smime, _) => say!(io.stderr, "Error decrypting PKCS#7 structure"),
        (Flavor::Cms, Some(using)) => say!(io.stderr, "Error decrypting CMS using ", using),
        (Flavor::Cms, None) => say!(io.stderr, "Error decrypting CMS structure"),
    }
}

/// Whether a decryption failed opening a recipient, which the oracle
/// names by the key it was given, rather than the content.
fn recipient_failure(error: &CmsError) -> bool {
    matches!(
        error,
        CmsError::NoMatchingRecipient
            | CmsError::KeyUnwrap
            | CmsError::KekUnwrap
            | CmsError::PasswordUnwrap
            | CmsError::KeyTransportDecrypt
            | CmsError::KeyAgreement
            | CmsError::NotEnveloped
            | CmsError::InvalidKeyLength
    )
}

fn decrypt(
    request: &Request<'_>,
    message: &Content,
    detached: Option<&[u8]>,
    inputs: &Inputs,
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    let mut output = open_output(request, io)?;
    let options = {
        let mut options = DecryptOptions::default();
        options.content = detached;
        options.debug = request.debug_decrypt;
        options
    };
    let (key, using) = if let Some(secret) = &request.secret_key {
        (
            DecryptionKey::Secret {
                key: secret,
                id: request.secret_key_id.as_deref(),
            },
            "secret key",
        )
    } else if let Some(key) = &inputs.key {
        (
            DecryptionKey::PrivateKey {
                key,
                certificate: inputs.recip.as_ref(),
            },
            "private key",
        )
    } else if let Some(password) = request.pwri_password {
        (DecryptionKey::Password(password), "password")
    } else {
        decrypt_failed(request.flavor, None, io);
        return Err(Stop(4));
    };
    let content = message
        .decrypt(&key, &options, &mut SystemRng)
        .map_err(|error| {
            let using = recipient_failure(&error).then_some(using);
            decrypt_failed(request.flavor, using, io);
            cms_reason(io, &error);
            Stop(4)
        })?;
    let body: &[u8] = if request.text {
        match mime::strip_text_headers(&content) {
            Ok(body) => body,
            Err(_) => {
                decrypt_failed(request.flavor, None, io);
                reason(io, "asn1 encoding", "invalid mime type", "");
                return Err(Stop(4));
            }
        }
    } else {
        &content
    };
    write_to(request, &mut output, body, io)
}

#[cfg(test)]
mod tests {
    use oxi_ssl::cms::KeyTransportPadding;
    use oxi_ssl::hash::Algorithm as Digest;

    use super::{kem_digest, recipient_options, signer_options};

    #[test]
    fn help_lists_every_option_as_the_oracle_does() {
        let help = super::spec::CMS.help();
        assert!(help.starts_with("Usage: cms [options] [cert...]\n -help "));
        assert!(help.contains(" -cert... parm              Recipient certs"));
        assert!(help.contains(
            "to include when signing\n                            or to use as preferred"
        ));
        let smime = super::spec::SMIME.help();
        assert!(smime.contains("Parameters:\n cert                  Recipient certs"));
    }

    #[test]
    fn recipient_keyopts_choose_oaep_and_the_kdf() {
        let options = recipient_options(&[b"rsa_padding_mode:oaep", b"rsa_oaep_md:sha256"]);
        assert_eq!(
            options.ok().and_then(|options| options.padding),
            Some(KeyTransportPadding::Oaep {
                digest: Digest::Sha256,
                mgf1_digest: Digest::Sha256,
                label: Vec::new(),
            })
        );
        let options = recipient_options(&[
            b"rsa_padding_mode:oaep",
            b"rsa_mgf1_md:sha384",
            b"rsa_oaep_label:0102",
        ]);
        assert_eq!(
            options.ok().and_then(|options| options.padding),
            Some(KeyTransportPadding::Oaep {
                digest: Digest::Sha1,
                mgf1_digest: Digest::Sha384,
                label: vec![1, 2],
            })
        );
        let options = recipient_options(&[b"ecdh_kdf_md:sha384"]);
        assert_eq!(
            options
                .ok()
                .map(|options| (options.padding, options.agreement)),
            Some((None, Some(Digest::Sha384)))
        );
        assert!(recipient_options(&[b"rsa_oaep_md:bogus"]).is_err());
    }

    #[test]
    fn signer_keyopts_choose_pss_and_the_nonce() {
        let options = signer_options(&[b"rsa_padding_mode:pss", b"nonce-type:1"]);
        assert_eq!(
            options
                .ok()
                .map(|options| (options.pss, options.deterministic)),
            Some((true, true))
        );
        assert!(signer_options(&[b"rsa_padding_mode:oaep"]).is_err());
    }

    #[test]
    fn kem_kdfs_are_named_as_the_oracle_names_them() {
        assert_eq!(kem_digest(b"HKDF-SHA384"), Some(Digest::Sha384));
        assert_eq!(kem_digest(b"hkdf-sha512"), Some(Digest::Sha512));
        assert_eq!(
            kem_digest(b"1.2.840.113549.1.9.16.3.28"),
            Some(Digest::Sha256)
        );
        assert_eq!(kem_digest(b"HKDF-SHA1"), None);
    }
}
