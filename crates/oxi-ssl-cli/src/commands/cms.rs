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
//! The provider options are read as ADR 0012 places them
//! ([`Providers::take`]); `-provider base` changes nothing. Under a
//! `-propquery` that matches none of the default provider's decoders, no
//! certificate or key file opens; under one that matches none of its
//! algorithms, no digest, cipher, signature, key transport or key
//! agreement starts, so signing, encrypting, decrypting, making a digest
//! and verifying fail where the oracle's do.
//!
//! Not here (`docs/research/cli-cms.md`): compression (4.1.1 has none
//! either), the ciphers the CMS library does not encrypt with (refused
//! with the oracle's reasons), and the validation options the X.509
//! library has no setting for.

mod load;
mod sink;
mod spec;
mod stream;
mod symmetric;
mod write;

pub(super) use self::spec::{CMS, SMIME};

use oxi_ssl::asn1::{DateTime, ObjectIdentifier};
use oxi_ssl::cms::{
    AgreementKdf, CertificateIdentifier, Content, ContentCipher, ContentFailure, ContentInfo,
    DecryptOptions, DecryptionKey, DigestedData, EnvelopedDataBuilder, Error as CmsError,
    KeyTransportPadding, KeyWrap, PssSalt, ReceiptRequest, ReceiptsFrom, Recipient, SignedData,
    SignedDataBuilder, Signer, Step, VerifyOptions,
};
use oxi_ssl::hash::Algorithm as Digest;
use oxi_ssl::pkcs::{KeyAlgorithm, PrivateKey};
use oxi_ssl::rand::{Rng, SystemRng};
use oxi_ssl::x509::name::NameOptions;
use oxi_ssl::x509::{Certificate, GeneralName, TrustStore};
use zeroize::Zeroizing;

use self::load::Inputs;
use super::params::Providers;
use super::random::RandomState;
use super::usage_error;
use crate::Io;
use crate::keys::codec::KeyCodecs;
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

/// Each operation and the option that asks for it.
const OPERATIONS: [(&str, Operation); 17] = [
    ("encrypt", Operation::Encrypt),
    ("decrypt", Operation::Decrypt),
    ("sign", Operation::Sign),
    ("verify", Operation::Verify),
    ("resign", Operation::Resign),
    ("sign_receipt", Operation::SignReceipt),
    ("verify_receipt", Operation::VerifyReceipt),
    ("digest_create", Operation::DigestCreate),
    ("digest_verify", Operation::DigestVerify),
    ("compress", Operation::Compress),
    ("uncompress", Operation::Uncompress),
    ("EncryptedData_encrypt", Operation::EncryptedDataEncrypt),
    ("EncryptedData_decrypt", Operation::EncryptedDataDecrypt),
    ("data_create", Operation::DataCreate),
    ("data_out", Operation::DataOut),
    ("cmsout", Operation::Cmsout),
    ("pk7out", Operation::Pk7out),
];

impl Operation {
    fn named(name: &str) -> Option<Self> {
        OPERATIONS
            .iter()
            .find(|(option, _)| *option == name)
            .map(|(_, operation)| *operation)
    }

    /// The option that asks for the operation.
    fn option(self) -> &'static str {
        OPERATIONS
            .iter()
            .find(|(_, operation)| *operation == self)
            .map_or("", |(option, _)| option)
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
    /// The names `-md`, `-wrap` (or the wrap flag) and `-kekcipher` gave,
    /// which the oracle fetches once the options are read.
    md_name: Option<&'a [u8]>,
    wrap_name: Option<&'a [u8]>,
    kek_cipher_name: Option<&'a [u8]>,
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
    /// The providers loaded and the last `-propquery`.
    providers: Providers,
    /// Whether no algorithm of the default provider can be fetched: it is
    /// not loaded, or the last `-propquery` matches none of them.
    no_algorithms: bool,
    /// How certificate and key files read: the last `-propquery` may match
    /// no decoder, and the base provider alone reads few keys.
    codecs: KeyCodecs,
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
    params: Vec<&'a [u8]>,
    /// `-verify_receipt`'s file, and `-rctform`.
    receipt_file: Option<&'a [u8]>,
    rctform: Option<FileFormat>,
    /// `-digest`, as given.
    given_digest: Option<&'a [u8]>,
    /// The receipt request options.
    receipts: ReceiptOptions<'a>,
    receipt_request_print: bool,
    originator: Option<&'a [u8]>,
    verify_partial: bool,
}

impl<'a> Request<'a> {
    /// A wrap flag: `-aes128-wrap` and the like, `name` without its dash.
    fn wrap_flag(&mut self, wrap: KeyWrap, name: &'static [u8]) {
        self.wrap = Some(wrap);
        self.wrap_name = Some(name);
    }
}

/// `-receipt_request_all`, `-receipt_request_first`,
/// `-receipt_request_from` and `-receipt_request_to`.
#[derive(Debug, Default)]
struct ReceiptOptions<'a> {
    /// `allOrFirstTier`: 0 for `-receipt_request_all`, 1 for `-first`; the
    /// last given counts.
    all_or_first: Option<i64>,
    from: Vec<&'a [u8]>,
    to: Vec<&'a [u8]>,
}

impl ReceiptOptions<'_> {
    /// Whether a receipt request was asked for.
    fn requested(&self) -> bool {
        self.all_or_first.is_some() || !self.from.is_empty()
    }

    /// The request, with a random content identifier, or `None` without
    /// `-receipt_request_to`.
    fn request(&self) -> Result<Option<ReceiptRequest>, Stop> {
        if self.to.is_empty() {
            return Ok(None);
        }
        let names = |list: &[&[u8]]| -> Vec<Vec<GeneralName>> {
            list.iter()
                .map(|address| {
                    vec![GeneralName::Rfc822Name(
                        String::from_utf8_lossy(address).into_owned(),
                    )]
                })
                .collect()
        };
        let receipts_from = if self.from.is_empty() {
            ReceiptsFrom::AllOrFirstTier(self.all_or_first.unwrap_or(-1))
        } else {
            ReceiptsFrom::ReceiptList(names(&self.from))
        };
        let mut identifier = vec![0u8; 32];
        SystemRng.fill_bytes(&mut identifier).map_err(|_| Stop(3))?;
        Ok(Some(ReceiptRequest {
            signed_content_identifier: identifier,
            receipts_from,
            receipts_to: names(&self.to),
        }))
    }
}

/// The cipher an option named: one the CMS library encrypts content with,
/// another the oracle knows, or one whose parameters the oracle cannot
/// write (ARIA-CCM, XTS), which it takes as a name and refuses when it
/// comes to write the content.
#[derive(Clone, Copy, Debug)]
enum ContentCipherChoice {
    Cms(ContentCipher),
    Other(&'static super::enc::cipher::Cipher),
    /// An authenticated cipher that neither the CMS library nor `enc` runs
    /// (OCB, SIV, GCM-SIV, the CBC-HMAC ciphers), which the oracle takes
    /// and has no identifier for.
    Aead,
    /// ARIA-CCM, which the oracle counts authenticated, or XTS.
    Unwritable {
        authenticated: bool,
    },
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

/// Runs `cms` or `smime`. `-writerand` is written as it ends, however it
/// ends.
pub fn run_as(flavor: Flavor, args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let mut random = RandomState::default();
    let code = match parse(flavor, args, &mut random, io).and_then(|request| execute(&request, io))
    {
        Ok(()) => 0,
        Err(Stop(code)) => code,
    };
    random.finish(code, io)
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

fn parse<'a>(
    flavor: Flavor,
    args: &'a [Vec<u8>],
    random: &mut RandomState,
    io: &mut Io<'_>,
) -> Result<Request<'a>, Stop> {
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
        md_name: None,
        wrap_name: None,
        kek_cipher_name: None,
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
        providers: Providers::default(),
        no_algorithms: false,
        codecs: KeyCodecs::default(),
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
        params: Vec::new(),
        receipt_file: None,
        rctform: None,
        given_digest: None,
        receipts: ReceiptOptions::default(),
        receipt_request_print: false,
        originator: None,
        verify_partial: false,
    };
    let mut parser = flavor.spec().parser(args);
    let mut unlisted: Option<&[u8]> = None;
    for token in parser.by_ref() {
        let (name, value) = match token {
            Ok(Token::Opt(opt, value)) if !opt.name.is_empty() => (opt.name, value),
            Ok(Token::Opt(_, _)) => {
                unlisted_option(flavor, &mut unlisted, b"", io)?;
                continue;
            }
            Ok(Token::Unlisted(name)) => {
                unlisted_option(flavor, &mut unlisted, name, io)?;
                continue;
            }
            Err(error) => return Err(usage(flavor, &error, io)),
        };
        // -cert... takes a value and ends the options.
        if name == "cert..." {
            break;
        }
        if random.take(name, value) {
            continue;
        }
        option(&mut request, name, value.unwrap_or_default(), io)?;
    }
    // The oracle opens the -rand files once the options are read, before
    // it looks anything up; smime exits 0 when one does not open.
    random.load(io).map_err(|_| Stop(flavor.usage_code()))?;
    request.no_algorithms = !request.providers.fetch();
    request.codecs.providers(&request.providers);
    // The digest and the ciphers are fetched once the options are read,
    // under the last -propquery, in this order: under one that matches no
    // algorithm, each name is unknown.
    if request.no_algorithms
        && let Some(name) = request.md_name
    {
        return Err(unknown_algorithm(flavor, "message digest", name, io));
    }
    // The cipher is looked up once the options are read, as the oracle
    // looks it up: an option it does not know is a second cipher first.
    if let Some(name) = unlisted {
        let Some(cipher) = cipher_named(name).filter(|_| !request.no_algorithms) else {
            return Err(unknown_algorithm(flavor, "cipher", name, io));
        };
        request.cipher = Some(cipher);
    }
    if request.no_algorithms
        && let Some(name) = request.wrap_name.or(request.kek_cipher_name)
    {
        return Err(unknown_algorithm(flavor, "cipher", name, io));
    }
    request.params = parser.params();
    finish_parse(&mut request, io)?;
    Ok(request)
}

/// The oracle's lines for a digest or cipher, `kind`, it cannot fetch by
/// `name`, and the exit code.
fn unknown_algorithm(flavor: Flavor, kind: &str, name: &[u8], io: &mut Io<'_>) -> Stop {
    say!(
        io.stderr,
        flavor.name(),
        ": Unknown option or ",
        kind,
        ": ",
        name
    );
    if flavor == Flavor::Smime {
        say!(io.stderr, flavor.name(), ": Use -help for summary.");
    }
    Stop(flavor.usage_code())
}

/// An option the table does not list: a cipher, for every operation, or a
/// mistake, kept to look up once the options are read. A second one is
/// refused with the first, whether either names a cipher or not.
fn unlisted_option<'a>(
    flavor: Flavor,
    unlisted: &mut Option<&'a [u8]>,
    name: &'a [u8],
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    if let Some(first) = unlisted {
        let error = ParseError::MultipleCiphers(first.to_vec(), name.to_vec());
        return Err(usage(flavor, &error, io));
    }
    *unlisted = Some(name);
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
        "camellia128" => Some(ContentCipher::Camellia128Cbc),
        "camellia192" => Some(ContentCipher::Camellia192Cbc),
        "camellia256" => Some(ContentCipher::Camellia256Cbc),
        "aria128" => Some(ContentCipher::Aria128Cbc),
        "aria192" => Some(ContentCipher::Aria192Cbc),
        "aria256" => Some(ContentCipher::Aria256Cbc),
        "des-ede-ecb" => Some(ContentCipher::DesEdeEcb),
        other => ContentCipher::from_name(other),
    };
    if let Some(cipher) = cms {
        return Some(ContentCipherChoice::Cms(cipher));
    }
    if matches!(
        text.as_str(),
        "aria-128-ccm" | "aria-192-ccm" | "aria-256-ccm"
    ) {
        return Some(ContentCipherChoice::Unwritable {
            authenticated: true,
        });
    }
    use super::enc::cipher::{Family, Lookup, Mode};
    match Lookup::find(name) {
        // RFC 3217's wrap by any of its names: the CMS library runs it over
        // content.
        Lookup::Cipher(cipher)
            if matches!((cipher.family, cipher.mode), (Family::DesEde3, Mode::Wrap)) =>
        {
            Some(ContentCipherChoice::Cms(ContentCipher::DesEde3Wrap))
        }
        Lookup::Cipher(cipher) => Some(ContentCipherChoice::Other(cipher)),
        Lookup::Xts => Some(ContentCipherChoice::Unwritable {
            authenticated: false,
        }),
        Lookup::Aead => Some(ContentCipherChoice::Aead),
        Lookup::Unknown => None,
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
        // smime takes one operation, cms the last.
        if let Some(before) = request.operation
            && flavor == Flavor::Smime
            && before != operation
        {
            say!(
                io.stderr,
                "smime: Cannot use -",
                name,
                " together with -",
                before.option()
            );
            return Err(Stop(flavor.usage_code()));
        }
        request.operation = Some(operation);
        if operation == Operation::VerifyReceipt {
            request.receipt_file = Some(value);
        }
        return Ok(());
    }
    if request.validation.option(flavor.name(), name, value, io)?
        || request.trust.option(name, value)
    {
        return Ok(());
    }
    // smime exits 0 when a provider option fails, as it does on a usage
    // error.
    if request
        .providers
        .take(flavor.name(), name, value, io)
        .map_err(|_| Stop(flavor.usage_code()))?
    {
        if name == "propquery" {
            request.codecs.propquery(value);
        }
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
                let certificate =
                    load::certificate(value, "recipient certificate file", &request.codecs, io)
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
            // RFC 3217's wrap cannot wrap a key RFC 3211's way; the oracle
            // crashes on it.
            Some(ContentCipherChoice::Cms(cipher)) if cipher != ContentCipher::DesEde3Wrap => {
                request.kek_cipher = Some(cipher);
                request.kek_cipher_name = Some(value);
            }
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
            request.wrap_name = Some(value);
        }
        "aes128-wrap" => request.wrap_flag(KeyWrap::Aes128, b"aes128-wrap"),
        "aes192-wrap" => request.wrap_flag(KeyWrap::Aes192, b"aes192-wrap"),
        "aes256-wrap" => request.wrap_flag(KeyWrap::Aes256, b"aes256-wrap"),
        "des3-wrap" => request.wrap_flag(KeyWrap::DesEde3, b"des3-wrap"),
        "debug_decrypt" => request.debug_decrypt = true,
        "md" => {
            let digest = std::str::from_utf8(value).ok().and_then(Digest::from_name);
            let Some(digest) = digest else {
                return Err(unknown_algorithm(flavor, "message digest", value, io));
            };
            request.digest = Some(digest);
            request.md_name = Some(value);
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
        "rctform" => request.rctform = FileFormat::parse(value).ok(),
        "digest" => request.given_digest = Some(value),
        "receipt_request_all" => request.receipts.all_or_first = Some(0),
        "receipt_request_first" => request.receipts.all_or_first = Some(1),
        "receipt_request_from" => request.receipts.from.push(value),
        "receipt_request_to" => request.receipts.to.push(value),
        "receipt_request_print" => request.receipt_request_print = true,
        "originator" => request.originator = Some(value),
        "verify_partial" => request.verify_partial = true,
        // The X.509 settings the library does not have are not
        // implemented, and the provider options change nothing.
        "suiteB_128_only" | "suiteB_128" | "suiteB_192" | "allow_proxy_certs" => {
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
    if request.receipts.requested() && request.receipts.to.is_empty() {
        return Err(usage_line(flavor, "No Signed Receipts Recipients", io));
    }
    let Some(operation) = request.operation else {
        let line = match flavor {
            Flavor::Cms => "No operation option (-encrypt|-decrypt|-sign|-verify|...) specified.",
            Flavor::Smime => "No operation (-encrypt|-sign|...) specified",
        };
        return Err(usage_line(flavor, line, io));
    };
    if operation == Operation::SignReceipt && request.signers.len() > 1 {
        return Err(usage_line(
            flavor,
            "Multiple signers or keys not allowed",
            io,
        ));
    }
    if matches!(operation, Operation::Sign | Operation::Resign) {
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
    if flavor == Flavor::Cms
        && request.nodetach
        && !matches!(operation, Operation::Sign | Operation::Resign)
    {
        say!(
            io.stderr,
            "Warning: -nodetach option is ignored for non-signing operation"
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
    if let Some(config) = request.config {
        super::load_config(flavor.name(), config, io).map_err(Stop)?;
    }
    let mut inputs = Inputs::default();
    if operation == Operation::SignReceipt {
        inputs.receipt_signer = Some(receipt_signer(request, io)?);
    }
    if let Some(text) = request.given_digest {
        inputs.digest = Some(given_digest(request, operation, text, io)?);
    }
    if operation == Operation::Encrypt {
        let what = match flavor {
            Flavor::Cms => "recipient certificate",
            Flavor::Smime => "recipient certificate file",
        };
        for param in &request.params {
            inputs
                .recipients
                .push(load::certificate(param, what, &request.codecs, io).map_err(|_| Stop(2))?);
        }
    }
    for file in &request.certfiles {
        inputs
            .extra
            .extend(load::extra_certificates(file, &request.codecs, io).map_err(|_| Stop(2))?);
    }
    if operation == Operation::Decrypt
        && let Some(file) = request.recip_file
    {
        inputs.recip = Some(
            load::certificate(file, "recipient certificate file", &request.codecs, io)
                .map_err(|_| Stop(2))?,
        );
    }
    if let Some(file) = request.originator {
        let originator =
            load::certificate(file, "originator certificate file", &request.codecs, io)
                .map_err(|_| Stop(2))?;
        // An originator certificate is not allowed for encryption: the
        // oracle stops there, saying nothing.
        if operation == Operation::Encrypt {
            return Err(Stop(3));
        }
        inputs.originator = Some(originator);
    }
    if operation == Operation::Decrypt
        && let Some(file) = decryption_key_file(request)
    {
        inputs.key = Some(load::private_key(request, file, io)?);
    }
    match operation {
        Operation::Compress | Operation::Uncompress => unsupported(request, operation, io),
        Operation::Resign => resign(request, &inputs, io),
        Operation::SignReceipt => sign_receipt(request, &inputs, io),
        Operation::VerifyReceipt => verify_receipt(request, &inputs, io),
        Operation::Sign if inputs.digest.is_some() => sign_digest(request, &inputs, io),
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

/// `-sign_receipt`'s one signer and its key, loaded before anything else:
/// with no `-signer`, the certificate comes from stdin.
fn receipt_signer(
    request: &Request<'_>,
    io: &mut Io<'_>,
) -> Result<(Certificate, PrivateKey), Stop> {
    const WHAT: &str = "receipt signer certificate file";
    let files = request.signers.first();
    let certificate_file = files.and_then(|files| files.certificate);
    let certificate = match certificate_file {
        Some(file) => load::certificate(file, WHAT, &request.codecs, io),
        None => load::stdin_certificate(WHAT, &request.codecs, io),
    }
    .map_err(|_| Stop(2))?;
    let key_file = files
        .and_then(|files| files.key)
        .or(certificate_file)
        .unwrap_or_default();
    let key = load::signing_key(request, key_file, io)?;
    Ok((certificate, key))
}

/// `-digest`'s bytes, once the operation and the input allow it.
fn given_digest(
    request: &Request<'_>,
    operation: Operation,
    text: &[u8],
    io: &mut Io<'_>,
) -> Result<Vec<u8>, Stop> {
    if operation != Operation::Sign {
        say!(io.stderr, "Cannot use -digest for non-signing operation");
        return Err(Stop(2));
    }
    if request.input.is_some() || request.nodetach || request.stream {
        say!(
            io.stderr,
            "Cannot use -digest when -in, -nodetach or streaming is used"
        );
        return Err(Stop(2));
    }
    let digest = hex_digest(text).map_err(|why| {
        say!(io.stderr, "Invalid hex value after -digest");
        reason(io, "common libcrypto", why, "");
        Stop(2)
    })?;
    Ok(digest)
}

/// Hex digits, two to an octet, as the oracle reads `-digest`: an empty or
/// odd-length string and any other character refused.
fn hex_digest(text: &[u8]) -> Result<Vec<u8>, &'static str> {
    if !text.iter().all(u8::is_ascii_hexdigit) {
        return Err("illegal hex digit");
    }
    if text.is_empty() {
        return Err("hex string too short");
    }
    if text.len() % 2 == 1 {
        return Err("odd number of digits");
    }
    hex_bytes(text)
        .map(|bytes| bytes.to_vec())
        .ok_or("illegal hex digit")
}

/// Compression, which 4.1.1 refuses as oxi-ssl does.
fn unsupported(request: &Request<'_>, operation: Operation, io: &mut Io<'_>) -> Result<(), Stop> {
    match operation {
        Operation::Compress => {
            let _ = load::read_input(request.input, io)?;
            let _output = open_output(request, io)?;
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
        Content::SignedData(signed)
            if *signed.encapsulated_content().content_type() == oxi_ssl::cms::oid::RECEIPT =>
        {
            Some("signed-receipt")
        }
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
fn write_message<'a>(
    output: Output<'a>,
    request: &Request<'a>,
    message: &ContentInfo,
    stream: bool,
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    let der = message.to_der().map_err(|error| {
        cms_reason(io, &error);
        Stop(3)
    })?;
    write::write_der(output, request, &der, smime_type(message), stream, io)
}

/// Writes `bytes` to `output`.
fn emit(
    mut output: Output<'_>,
    request: &Request<'_>,
    bytes: &[u8],
    io: &mut Io<'_>,
) -> Result<(), Stop> {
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
    salt_len: Option<PssSalt>,
    mgf1: Option<Digest>,
}

/// A signer's `-keyopt`s, read in order for a key of `algorithm`: the PSS
/// salt and MGF1 digest need PSS, from an RSA-PSS key or an earlier
/// `rsa_padding_mode:pss`.
fn signer_options(algorithm: KeyAlgorithm, keyopts: &[&[u8]]) -> Result<SignerOptions, Vec<u8>> {
    let mut options = SignerOptions::default();
    for &keyopt in keyopts {
        let (name, value) = split_pkeyopt(keyopt);
        let pss = options.pss || algorithm == KeyAlgorithm::RsaPss;
        match (name, value) {
            (b"rsa_padding_mode", Some(b"pss")) => options.pss = true,
            (b"rsa_padding_mode", Some(b"pkcs1")) => options.pss = false,
            (b"nonce-type", Some(b"1")) => options.deterministic = true,
            (b"nonce-type", Some(b"0")) => options.deterministic = false,
            (b"rsa_pss_saltlen", Some(value)) if pss => {
                options.salt_len = Some(pss_salt(value).ok_or_else(|| keyopt.to_vec())?);
            }
            (b"rsa_mgf1_md", Some(value)) if pss => {
                let digest = std::str::from_utf8(value).ok().and_then(Digest::from_name);
                options.mgf1 = Some(digest.ok_or_else(|| keyopt.to_vec())?);
            }
            _ => return Err(keyopt.to_vec()),
        }
    }
    Ok(options)
}

/// A PSS salt length as `rsa_pss_saltlen` takes it: a length, or a name or
/// number for the digest's, the longest, or `auto-digestmax`.
fn pss_salt(value: &[u8]) -> Option<PssSalt> {
    match value {
        b"digest" | b"-1" => Some(PssSalt::Digest),
        b"max" | b"auto" | b"-2" | b"-3" => Some(PssSalt::Max),
        b"auto-digestmax" | b"-4" => Some(PssSalt::AutoDigestMax),
        _ => std::str::from_utf8(value)
            .ok()?
            .parse::<u64>()
            .ok()
            .filter(|_| value.iter().all(u8::is_ascii_digit))
            .map(PssSalt::Length),
    }
}

/// Whether `smime` signs with this key: RSA and ECDSA only.
fn smime_signs(key: &PrivateKey) -> bool {
    matches!(key.algorithm(), KeyAlgorithm::Rsa | KeyAlgorithm::Ec)
}

/// The signing time: the clock's.
fn signing_time() -> Result<DateTime, Stop> {
    crate::verification::time_at(crate::verification::now())
}

/// A signer loaded: its certificate, key, keyopts, and key file.
type LoadedSigner<'a> = (Certificate, PrivateKey, SignerOptions, &'a [u8]);

/// Loads every `-signer` and its key, as the oracle does when it signs:
/// a signer that does not load stops the command, and so does one whose
/// key does not fit it or whose `-keyopt`s do not apply.
fn load_signers<'a>(request: &Request<'a>, io: &mut Io<'_>) -> Result<Vec<LoadedSigner<'a>>, Stop> {
    let flavor = request.flavor;
    let mut loaded: Vec<LoadedSigner<'a>> = Vec::new();
    for files in &request.signers {
        let certificate_file = files.certificate.unwrap_or_default();
        // smime loads its signers as it signs, so a failure is one to sign.
        let failed = match flavor {
            Flavor::Cms => Stop(2),
            Flavor::Smime => Stop(3),
        };
        let certificate =
            load::certificate(certificate_file, "signer certificate", &request.codecs, io)
                .map_err(|_| failed)?;
        let key_file = files.key.unwrap_or(certificate_file);
        let key = load::signing_key(request, key_file, io).map_err(|_| failed)?;
        // cms fetches the signer's digest as it adds the signer; smime
        // fetches it as it starts to write ([`sign`]), but cannot add a
        // signer whose key the base provider alone read, and says no more
        // than its error stack.
        if request.codecs.base_alone() && flavor == Flavor::Smime {
            return Err(Stop(3));
        }
        if request.no_algorithms && flavor == Flavor::Cms {
            say!(
                io.stderr,
                "Error adding SignerInfo with key from ",
                key_file
            );
            return Err(Stop(3));
        }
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
        let options = match signer_options(key.algorithm(), &files.keyopts) {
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
    Ok(loaded)
}

/// What a signer is made for: plain signing, signing with a receipt
/// request, which needs signed attributes, or a signed receipt, which
/// needs them too and takes neither `-md` nor `-keyopt`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SignerUse {
    Plain,
    ReceiptRequest,
    Receipt,
}

/// The signer `-sign`, `-resign` and `-sign_receipt` make of a loaded
/// certificate and key: the digest, the identifier, the attributes, and
/// the padding the command line gives. A receipt request or a receipt
/// needs signed attributes, so `-noattr` keeps them, without the S/MIME
/// capabilities and with a signing time whatever `-no_signing_time` says,
/// as the oracle does.
fn make_signer<'k>(
    request: &Request<'_>,
    certificate: &'k Certificate,
    key: &'k PrivateKey,
    options: &SignerOptions,
    time: DateTime,
    used: SignerUse,
) -> Result<Signer<'k>, Stop> {
    let mut signer = Signer::new(certificate, key).map_err(|_| Stop(3))?;
    if let Some(digest) = request.digest.filter(|_| used != SignerUse::Receipt) {
        signer = signer.digest(digest);
    }
    if request.keyid {
        signer = signer.subject_key_identifier();
    }
    if request.noattr && used == SignerUse::Plain {
        signer = signer.no_attributes();
    } else {
        if request.flavor == Flavor::Smime || !request.no_signing_time || request.noattr {
            signer = signer.signing_time(time);
        }
        if request.nosmimecap || request.noattr {
            signer = signer.no_smime_capabilities();
        }
        if request.cades {
            signer = signer.signing_certificate();
        }
    }
    if options.pss {
        signer = signer.rsa_pss();
    }
    if let Some(salt) = options.salt_len {
        signer = signer.pss_salt_length(salt);
    }
    if let Some(digest) = options.mgf1 {
        signer = signer.mgf1_digest(digest);
    }
    Ok(signer)
}

/// Whether a signer with this key and these options signs without a
/// generator: EdDSA, and ECDSA under `-keyopt nonce-type:1`. RSA draws
/// for blinding, and so signs with one even when its output is fixed.
fn needs_no_generator(key: &PrivateKey, options: &SignerOptions) -> bool {
    match key.algorithm() {
        KeyAlgorithm::Ec => options.deterministic,
        KeyAlgorithm::Ed25519 | KeyAlgorithm::Ed448 => true,
        _ => false,
    }
}

fn sign(request: &Request<'_>, inputs: &Inputs, io: &mut Io<'_>) -> Result<(), Stop> {
    let flavor = request.flavor;
    // The input is opened, or read whole, first, then the output, before
    // the signers load, as the oracle does.
    let (raw, input) = if request.stream {
        (Vec::new(), Some(load::open_input(request.input, io)?))
    } else {
        (load::read_input(request.input, io)?, None)
    };
    let output = open_output(request, io)?;
    let loaded = load_signers(request, io)?;
    let attached = request.nodetach || (request.stream && request.outform != MailFormat::Smime);
    let time = signing_time()?;
    let receipt_request = request.receipts.request()?;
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
        let mut signer = make_signer(
            request,
            certificate,
            key,
            options,
            time,
            if receipt_request.is_some() {
                SignerUse::ReceiptRequest
            } else {
                SignerUse::Plain
            },
        )?;
        if let Some(receipt_request) = &receipt_request {
            signer = signer.signed_attribute(receipt_request.attribute());
        }
        deterministic &= needs_no_generator(key, options);
        builder = builder.signer(signer);
    }
    let finalizing = finalizes(request, receipt_request.is_some());
    let mut stream = builder
        .stream()
        .map_err(|error| signing_failed(finalizing, &error, io))?;
    let multipart = request.outform == MailFormat::Smime && !attached;
    if request.no_algorithms {
        // smime fetches the signers' digests as it starts the content, so
        // a detached message stops after its headers and first boundary.
        if !multipart {
            return Err(Stop(3));
        }
        let unsigned = stream
            .unsigned()
            .map_err(|error| write::creation_failed(&error, io))?;
        let [head, ..] = mime::signed_parts(
            &envelope(request),
            flavor.types(),
            &micalg(&unsigned),
            &boundary()?,
        );
        let mut out = write::MessageOut::text(output, request);
        out.raw(request, &head, io.stdout, io.stderr)?;
        out.flush_headers(request, io.stdout, io.stderr)?;
        say!(io.stderr, "Error writing output");
        return Err(Stop(3));
    }
    let Some(input) = input else {
        let content = write::content(request, &raw);
        stream.update(&content);
        let message = signed(stream, deterministic, finalizing, io)?;
        return if multipart {
            write_multipart(output, request, &micalg(&message), io, |out, io| {
                out.raw(request, &content, io.stdout, io.stderr)?;
                Ok(message)
            })
        } else if attached {
            write::write_framed(output, request, &message, &content, io)
        } else {
            write::write_der(
                output,
                request,
                message.to_ber(),
                smime_type(&message),
                false,
                io,
            )
        };
    };
    let unsigned = stream
        .unsigned()
        .map_err(|error| write::creation_failed(&error, io))?;
    if multipart {
        return write_multipart(output, request, &micalg(&unsigned), io, |out, io| {
            let stdout = &mut *io.stdout;
            write::content_pieces(request, input, &mut io.stdin, io.stderr, |piece, stderr| {
                stream.update(piece);
                out.raw(request, piece, stdout, stderr)
            })?;
            signed(stream, deterministic, finalizing, io)
        });
    }
    let before = stream::streamed(unsigned.to_ber()).ok_or(Stop(3))?;
    let kind = if loaded.is_empty() {
        "certs-only"
    } else {
        "signed-data"
    };
    let mut out = write::MessageOut::open(output, request, Some(kind), io.stdout, io.stderr)?;
    out.write(request, &before.head, io.stdout, io.stderr)?;
    let stdout = &mut *io.stdout;
    write::content_pieces(request, input, &mut io.stdin, io.stderr, |piece, stderr| {
        stream.update(piece);
        write::segment(&mut out, request, piece, stdout, stderr)
    })?;
    let message = signed(stream, deterministic, finalizing, io)?;
    let after = stream::streamed(message.to_ber()).ok_or(Stop(3))?;
    if after.head != before.head {
        say!(io.stderr, "Error creating CMS structure");
        return Err(Stop(3));
    }
    out.write(request, &after.tail, io.stdout, io.stderr)?;
    out.close(request, io.stdout, io.stderr)
}

/// Whether the oracle finalizes the message apart from signing it, which it
/// does for `-keyopt`s and receipt requests, so a signature that fails says
/// "Error finalizing" rather than "Error creating".
fn finalizes(request: &Request<'_>, receipt_request: bool) -> bool {
    receipt_request
        || request
            .signers
            .iter()
            .any(|signer| !signer.keyopts.is_empty())
}

/// The line and reason a signature that cannot be made gives.
fn signing_failed(finalizing: bool, error: &CmsError, io: &mut Io<'_>) -> Stop {
    if finalizing {
        say!(io.stderr, "Error finalizing CMS structure");
        cms_reason(io, error);
        Stop(3)
    } else {
        write::creation_failed(error, io)
    }
}

/// `-sign -digest`: the signers sign the digest given, with no content
/// read, and the message is written detached in one part.
fn sign_digest(request: &Request<'_>, inputs: &Inputs, io: &mut Io<'_>) -> Result<(), Stop> {
    let Some(digest) = &inputs.digest else {
        return Err(Stop(3));
    };
    let output = open_output(request, io)?;
    let loaded = load_signers(request, io)?;
    let time = signing_time()?;
    let receipt_request = request.receipts.request()?;
    let mut builder = SignedDataBuilder::new(&[]).message_digest(digest);
    if let Some(content_type) = &request.econtent_type {
        builder = builder.content_type(content_type.clone());
    }
    if request.nocerts {
        builder = builder.no_signer_certificates();
    }
    for certificate in &inputs.extra {
        builder = builder.certificate(certificate.clone());
    }
    let mut deterministic = true;
    for (certificate, key, options, _) in &loaded {
        let mut signer = make_signer(
            request,
            certificate,
            key,
            options,
            time,
            if receipt_request.is_some() {
                SignerUse::ReceiptRequest
            } else {
                SignerUse::Plain
            },
        )?;
        if let Some(receipt_request) = &receipt_request {
            signer = signer.signed_attribute(receipt_request.attribute());
        }
        deterministic &= needs_no_generator(key, options);
        builder = builder.signer(signer);
    }
    let message = if deterministic {
        builder.sign_deterministic()
    } else {
        builder.sign(&mut SystemRng)
    }
    .map_err(|error| signing_failed(true, &error, io))?;
    write::write_der(
        output,
        request,
        message.to_ber(),
        smime_type(&message),
        false,
        io,
    )
}

/// `-resign`: the signers are added to the message read, each copying the
/// message digest of a signer already there, once that signer verifies
/// and the digest is the content's when the content is at hand. The
/// signer is looked for among `-certfile`'s certificates and those of the
/// signers added, then the message's own.
fn resign(request: &Request<'_>, inputs: &Inputs, io: &mut Io<'_>) -> Result<(), Stop> {
    let (message, mime_content) = read_message(request, io)?;
    let detached = match request.content {
        Some(file) => Some(load::content_file(file, io)?),
        None => mime_content,
    };
    let output = open_output(request, io)?;
    let loaded = load_signers(request, io)?;
    let time = signing_time()?;
    let mut certificates = inputs.extra.clone();
    certificates.extend(loaded.iter().map(|(certificate, ..)| certificate.clone()));
    let mut current = message;
    for (certificate, key, options, key_file) in &loaded {
        let failed = |io: &mut Io<'_>, error: &CmsError| {
            say!(
                io.stderr,
                "Error adding SignerInfo with key from ",
                *key_file
            );
            // Where the oracle copies the digest unchecked, say why not.
            match error {
                CmsError::ContentVerify { .. } => {
                    say!(io.stderr, "The message digest to copy is not the content's")
                }
                CmsError::SignatureFailure { .. }
                | CmsError::AttributeError { .. }
                | CmsError::SignerCertificateNotFound { .. } => say!(
                    io.stderr,
                    "The signer whose message digest is copied does not verify"
                ),
                _ => {}
            }
            cms_reason(io, error);
            Stop(3)
        };
        let Some(signed) = current.signed_data() else {
            return Err(failed(io, &CmsError::WrongContentType));
        };
        let signer = make_signer(request, certificate, key, options, time, SignerUse::Plain)?;
        let content = signed_content(request, signed, detached.as_deref());
        let content = content.as_deref();
        let next = if needs_no_generator(key, options) {
            signed.resign_deterministic(&signer, !request.nocerts, content, &certificates)
        } else {
            signed.resign(
                &signer,
                !request.nocerts,
                content,
                &certificates,
                &mut SystemRng,
            )
        };
        current = next.map_err(|error| failed(io, &error))?;
    }
    // The oracle cannot write a message it resigned with -keyopt or with
    // -stream: it writes the S/MIME headers, then fails.
    let keyopts = request
        .signers
        .iter()
        .any(|signer| !signer.keyopts.is_empty());
    if keyopts || request.stream {
        let out =
            write::MessageOut::open(output, request, smime_type(&current), io.stdout, io.stderr)?;
        out.flush_headers(request, io.stdout, io.stderr)?;
        say!(io.stderr, "Error writing CMS output");
        if keyopts {
            reason(io, "asn1 encoding", "illegal zero content", "");
        }
        return Err(Stop(6));
    }
    match detached {
        Some(content) if request.outform == MailFormat::Smime => {
            let canonical = if request.binary {
                content
            } else {
                mime::canonical(&content, false)
            };
            write_multipart(output, request, &micalg(&current), io, |out, io| {
                out.raw(request, &canonical, io.stdout, io.stderr)?;
                Ok(current)
            })
        }
        _ => write_message(output, request, &current, false, io),
    }
}

/// `-sign_receipt`: the receipt for the first signer's receipt request,
/// signed by the one signer.
fn sign_receipt(request: &Request<'_>, inputs: &Inputs, io: &mut Io<'_>) -> Result<(), Stop> {
    let Some((certificate, key)) = &inputs.receipt_signer else {
        return Err(Stop(3));
    };
    let (message, _) = read_message(request, io)?;
    let output = open_output(request, io)?;
    // Without the default provider's algorithms the receipt's digests do
    // not start, and the oracle prints only its error stack.
    if request.no_algorithms {
        return Err(Stop(3));
    }
    let Some(signed) = message.signed_data() else {
        reason(io, "CMS", CmsError::WrongContentType.reason(), "");
        return Err(Stop(3));
    };
    let (receipt, msg_sig_digest) = signed.receipt().map_err(|error| {
        cms_reason(io, &error);
        Stop(3)
    })?;
    // The oracle signs a receipt with neither -md nor -keyopt.
    let options = SignerOptions::default();
    let time = signing_time()?;
    let signer = make_signer(
        request,
        certificate,
        key,
        &options,
        time,
        SignerUse::Receipt,
    )
    .map_err(|_| {
        reason(io, "CMS", CmsError::KeyMismatch.reason(), "");
        Stop(3)
    })?
    .signed_attribute(oxi_ssl::cms::message_signature_digest_attribute(
        &msg_sig_digest,
    ));
    let receipt = receipt.to_der();
    let mut builder = SignedDataBuilder::new(&receipt)
        .content_type(oxi_ssl::cms::oid::RECEIPT)
        .attached()
        .signer(signer);
    if request.nocerts {
        builder = builder.no_signer_certificates();
    }
    for certificate in &inputs.extra {
        builder = builder.certificate(certificate.clone());
    }
    let signed_receipt = if needs_no_generator(key, &options) {
        builder.sign_deterministic()
    } else {
        builder.sign(&mut SystemRng)
    }
    .map_err(|error| {
        cms_reason(io, &error);
        Stop(3)
    })?;
    write_message(output, request, &signed_receipt, false, io)
}

/// `-verify_receipt`: the message read is the one the receipt answers; the
/// receipt is verified as a signed message, then checked against it.
fn verify_receipt(request: &Request<'_>, inputs: &Inputs, io: &mut Io<'_>) -> Result<(), Stop> {
    let (message, _) = read_message(request, io)?;
    let file = request.receipt_file.unwrap_or_default();
    let read = std::fs::File::open(crate::opts::path(file)).and_then(|opened| {
        let size = opened.metadata().map_or(0, |metadata| metadata.len());
        crate::keys::file::read_input(opened, size)
    });
    let Ok(bytes) = read else {
        say!(io.stderr, "Can't open receipt file ", file);
        return Err(Stop(2));
    };
    let receipt = read_receipt(request, bytes.to_vec()).map_err(|why| {
        say!(io.stderr, "Error reading receipt Content Info");
        if !why.is_empty() {
            reason(io, "asn1 encoding", why, "");
        }
        Stop(2)
    })?;
    let _output = open_output(request, io)?;
    let store = trust_store(request, io)?;
    let failed = |io: &mut Io<'_>, error: &CmsError| {
        say!(io.stderr, "Verification failure");
        cms_reason(io, error);
        Stop(4)
    };
    let Some(receipt) = receipt.signed_data() else {
        return Err(failed(io, &CmsError::WrongContentType));
    };
    let options = verify_options(request, None, inputs);
    if let Err(error) = receipt.verify(&store, &options) {
        print_policy_lines(request, receipt, &error, inputs, &store, io);
        return Err(failed(io, &error));
    }
    let Some(original) = message.signed_data() else {
        return Err(failed(io, &CmsError::NoMatchingSignature));
    };
    original
        .check_receipt(receipt)
        .map_err(|error| failed(io, &error))?;
    say!(io.stderr, "Verification successful");
    Ok(())
}

/// The receipt in `bytes`, read as `-rctform` says: S/MIME unless PEM or
/// DER. A failure gives the reason for its line.
fn read_receipt(request: &Request<'_>, bytes: Vec<u8>) -> Result<ContentInfo, &'static str> {
    let der = match request.rctform {
        Some(FileFormat::Der) => bytes,
        Some(_) => oxi_ssl::pem::decode_all(&bytes)
            .ok()
            .and_then(|blocks| {
                blocks.into_iter().find(|block| {
                    block.label() == oxi_ssl::cms::CMS_PEM_LABEL
                        || block.label() == oxi_ssl::cms::PKCS7_PEM_LABEL
                })
            })
            .map(|block| block.contents().to_vec())
            .ok_or("no start line")?,
        None => mime::read(&bytes).map_err(|error| error.reason())?.message,
    };
    load::first_message(der).map_err(|_| "not enough data")
}

/// The signers' signature over the content that went past, deterministic
/// when the keys allow, and the message without the content.
fn signed(
    stream: oxi_ssl::cms::SignedDataStream<'_, '_>,
    deterministic: bool,
    finalizing: bool,
    io: &mut Io<'_>,
) -> Result<ContentInfo, Stop> {
    let signed = if deterministic {
        stream.sign_deterministic()
    } else {
        stream.sign(&mut SystemRng)
    };
    signed.map_err(|error| signing_failed(finalizing, &error, io))
}

/// Writes a `multipart/signed` message: its headers, the content `sign`
/// writes and the detached signature it makes, and the rest.
fn write_multipart<'a>(
    output: Output<'a>,
    request: &Request<'a>,
    micalg: &str,
    io: &mut Io<'_>,
    sign: impl FnOnce(&mut write::MessageOut<'_>, &mut Io<'_>) -> Result<ContentInfo, Stop>,
) -> Result<(), Stop> {
    let [head, middle, end] = mime::signed_parts(
        &envelope(request),
        request.flavor.types(),
        micalg,
        &boundary()?,
    );
    let mut out = write::MessageOut::text(output, request);
    out.raw(request, &head, io.stdout, io.stderr)?;
    let message = sign(&mut out, io)?;
    out.raw(request, &middle, io.stdout, io.stderr)?;
    out.base64(request, message.to_ber(), io.stdout, io.stderr)?;
    out.raw(request, &end, io.stdout, io.stderr)?;
    out.close(request, io.stdout, io.stderr)
}

/// The padding a recipient's `-keyopt`s ask for, its KDF, and cofactor
/// Diffie-Hellman.
#[derive(Default)]
struct RecipientOptions {
    padding: Option<KeyTransportPadding>,
    agreement: Option<Digest>,
    cofactor: bool,
}

/// A recipient's `-keyopt`s for a key of `algorithm`: `ecdh_cofactor_mode`
/// takes 1 for cofactor Diffie-Hellman and 0 or -1 for standard, and only
/// for an EC key.
fn recipient_options(
    algorithm: KeyAlgorithm,
    keyopts: &[&[u8]],
) -> Result<RecipientOptions, Vec<u8>> {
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
            (b"ecdh_cofactor_mode", Some(b"1")) if algorithm == KeyAlgorithm::Ec => {
                options.cofactor = true;
            }
            (b"ecdh_cofactor_mode", Some(b"0" | b"-1")) if algorithm == KeyAlgorithm::Ec => {
                options.cofactor = false;
            }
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

/// Where the oracle's `smime -encrypt` stops under a cipher it will not
/// encrypt content with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Setting the cipher, before the recipients, for want of an
    /// identifier: `Error creating PKCS#7 structure`.
    Cipher,
    /// Starting the cipher, after the recipients: `Error creating PKCS#7
    /// structure`, or under `-stream`, where that comes as the message is
    /// written, `Error writing output` after the S/MIME headers.
    Setup,
    /// Writing the cipher's identifier, which it has none to write: `Error
    /// writing output` after the S/MIME headers, with `-stream` or without.
    Write,
}

/// How the oracle fails to encrypt content under a cipher it takes as a
/// name: `cms` when it makes the message, exit 3, or under `-stream` when
/// it writes it, `Error writing CMS output` after the S/MIME headers, exit
/// 6; `smime` at its [`Stage`], exit 3. The reasons are its stack lines.
#[derive(Clone, Copy, Debug)]
struct Refusal {
    smime: Stage,
    /// Whether the oracle counts the cipher authenticated, so that the
    /// headers `cms -stream` writes name `authEnveloped-data`.
    authenticated: bool,
    cms: &'static [(&'static str, &'static str)],
    smime_reasons: &'static [(&'static str, &'static str)],
    /// The reason a password recipient with no `-kekcipher` stops `cms`
    /// at, exit 3, or none when it gets as far as the content.
    password: Option<(&'static str, &'static str)>,
}

const NO_IDENTIFIER: &[(&str, &str)] = &[("CMS", "unsupported content encryption algorithm")];
const NO_PKCS7_IDENTIFIER: &[(&str, &str)] = &[("PKCS7", "cipher has no object identifier")];
const UNSUPPORTED: &[(&str, &str)] = &[("digital envelope", "unsupported cipher")];
const UNWRITABLE: &[(&str, &str)] = &[
    ("digital envelope", "unsupported cipher"),
    ("CMS", "cipher parameter initialisation error"),
];
const ZERO_CONTENT: (&str, &str) = ("asn1 encoding", "illegal zero content");
const UNSUPPORTED_KEK: (&str, &str) = ("CMS", "unsupported kek algorithm");
/// RFC 3217's wrap refusing content that is not whole 8-byte blocks.
const DES3_WRAP_FAILED: (&str, &str) = ("Provider", "cipher operation failed");
/// How the oracle fails to encrypt content that is not whole 8-byte blocks
/// under RFC 3217's wrap, as it fails for a cipher it cannot start.
const DES3_WRAP_PARTIAL: Refusal = Refusal::unstarted(&[DES3_WRAP_FAILED]);

impl Refusal {
    /// A cipher without an identifier.
    const fn unnamed(authenticated: bool) -> Self {
        Self {
            smime: Stage::Cipher,
            authenticated,
            cms: NO_IDENTIFIER,
            smime_reasons: NO_PKCS7_IDENTIFIER,
            password: Some(if authenticated {
                UNSUPPORTED_KEK
            } else {
                ZERO_CONTENT
            }),
        }
    }

    /// A cipher the oracle names and cannot start, for `reasons`.
    const fn unstarted(reasons: &'static [(&'static str, &'static str)]) -> Self {
        Self {
            smime: Stage::Setup,
            authenticated: false,
            cms: reasons,
            smime_reasons: reasons,
            password: None,
        }
    }

    /// The refusal for the cipher `choice` names, or `None` for one the
    /// command encrypts with.
    fn of(flavor: Flavor, choice: Option<ContentCipherChoice>) -> Option<Self> {
        use super::enc::cipher::{Family, Mode};
        match choice? {
            ContentCipherChoice::Cms(cipher) if flavor == Flavor::Smime => match cipher {
                ContentCipher::ChaCha20Poly1305 => Some(Self::unnamed(true)),
                ContentCipher::Aes128Ccm | ContentCipher::Aes192Ccm | ContentCipher::Aes256Ccm => {
                    Some(Self::unstarted(UNSUPPORTED))
                }
                _ if cipher.is_authenticated() => Some(Self::unstarted(&[(
                    "digital envelope",
                    "cipher parameter error",
                )])),
                _ => None,
            },
            ContentCipherChoice::Cms(_) => None,
            ContentCipherChoice::Aead => Some(Self::unnamed(true)),
            ContentCipherChoice::Unwritable { authenticated } => Some(Self {
                smime: Stage::Setup,
                authenticated,
                cms: UNWRITABLE,
                smime_reasons: UNSUPPORTED,
                password: Some(if authenticated {
                    UNSUPPORTED_KEK
                } else {
                    UNWRITABLE[0]
                }),
            }),
            ContentCipherChoice::Other(cipher) => Some(match (cipher.family, cipher.mode) {
                (Family::DesEde3, Mode::Cfb | Mode::Cfb1 | Mode::Cfb8) => Self {
                    smime: Stage::Write,
                    smime_reasons: &[ZERO_CONTENT],
                    ..Self::unnamed(false)
                },
                // Key wrap takes content of whole 8-byte blocks only.
                (Family::Aes, Mode::Wrap) => {
                    Self::unstarted(&[("Provider", "invalid input length")])
                }
                _ => Self::unnamed(false),
            }),
        }
    }

    /// Fails as the oracle does when it comes to make the message, or
    /// under `-stream` to write it, into `output`.
    fn fail(self, request: &Request<'_>, output: Output<'_>, io: &mut Io<'_>) -> Result<(), Stop> {
        let (written, reasons) = match request.flavor {
            Flavor::Cms => (request.stream, self.cms),
            Flavor::Smime => (
                self.smime == Stage::Write || self.smime == Stage::Setup && request.stream,
                self.smime_reasons,
            ),
        };
        if !written {
            if request.flavor == Flavor::Smime {
                say!(io.stderr, "Error creating PKCS#7 structure");
            }
            reasons_of(io, reasons);
            return Err(Stop(3));
        }
        if request.noout {
            return Ok(());
        }
        let kind = match (request.flavor, self.authenticated) {
            (Flavor::Cms, true) => "authEnveloped-data",
            _ => "enveloped-data",
        };
        let out = write::MessageOut::open(output, request, Some(kind), io.stdout, io.stderr)?;
        self.fail_writing(out, request, io)
    }

    /// Fails as the oracle does when it comes to write the message after
    /// the headers `out` holds: writes them and stops there.
    fn fail_writing(
        self,
        out: write::MessageOut<'_>,
        request: &Request<'_>,
        io: &mut Io<'_>,
    ) -> Result<(), Stop> {
        if request.noout {
            return Ok(());
        }
        out.flush_headers(request, io.stdout, io.stderr)?;
        let (line, code, reasons) = match request.flavor {
            Flavor::Cms => ("Error writing CMS output", 6, self.cms),
            Flavor::Smime => ("Error writing output", 3, self.smime_reasons),
        };
        say!(io.stderr, line);
        reasons_of(io, reasons);
        Err(Stop(code))
    }
}

/// Each of `reasons` as a stack line.
fn reasons_of(io: &mut Io<'_>, reasons: &[(&str, &str)]) {
    for (library, text) in reasons {
        reason(io, library, text, "");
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
    // Then the output, before the message is made: one the oracle cannot
    // make leaves it empty.
    let output = open_output(request, io)?;
    // Without the default provider's algorithms the content cipher does
    // not start.
    if request.no_algorithms {
        if flavor == Flavor::Smime {
            say!(io.stderr, "Error creating PKCS#7 structure");
        }
        return Err(Stop(3));
    }
    let refusal = Refusal::of(flavor, request.cipher);
    if let Some(refusal) =
        refusal.filter(|refusal| flavor == Flavor::Smime && refusal.smime == Stage::Cipher)
    {
        say!(io.stderr, "Error creating PKCS#7 structure");
        reasons_of(io, refusal.smime_reasons);
        return Err(Stop(3));
    }
    // The cipher the message is made under, none when it is refused.
    let cipher = match (request.cipher, refusal) {
        (_, Some(_)) => None,
        (Some(ContentCipherChoice::Cms(cipher)), None) => Some(cipher),
        _ => Some(ContentCipher::Aes256Cbc),
    };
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
    let mut recipients = Vec::with_capacity(specs.len() + 2);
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
        let options = match recipient_options(public.algorithm(), keyopts) {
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
        if options.cofactor {
            recipient = recipient.cofactor();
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
        recipients.push(recipient);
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
        recipients.push(recipient);
    }
    if let Some(password) = request.pwri_password {
        let mut recipient = Recipient::password(password);
        match (
            request.kek_cipher,
            refusal.and_then(|refusal| refusal.password),
        ) {
            (Some(cipher), _) => recipient = recipient.kek_cipher(cipher),
            // RFC 3211's key wrap needs a block mode, and the oracle will
            // not pick one in the content cipher's place.
            (None, Some((library, text))) => {
                reason(io, library, text, "");
                return Err(Stop(3));
            }
            (None, None) if cipher.is_some_and(ContentCipher::is_authenticated) => {
                reason(io, UNSUPPORTED_KEK.0, UNSUPPORTED_KEK.1, "");
                return Err(Stop(3));
            }
            // The oracle crashes here, writing or not.
            (None, None) if cipher == Some(ContentCipher::DesEde3Wrap) => {
                reason(io, DES3_WRAP_FAILED.0, DES3_WRAP_FAILED.1, "");
                return Err(Stop(3));
            }
            (None, None) => {}
        }
        recipients.push(recipient);
    }
    let Some(cipher) = cipher else {
        return refusal.map_or(Err(Stop(3)), |refusal| refusal.fail(request, output, io));
    };
    let mut builder = EnvelopedDataBuilder::new(&[]).cipher(cipher);
    if flavor == Flavor::Smime {
        builder = builder.pkcs7();
    }
    if let Some(content_type) = &request.econtent_type {
        builder = builder.content_type(content_type.clone());
    }
    for recipient in recipients {
        builder = builder.recipient(recipient);
    }
    let mut stream = builder
        .stream(&mut SystemRng)
        .map_err(|error| write::creation_failed(&error, io))?;
    let Some(input) = input else {
        let content = write::content(request, &raw);
        let mut ciphertext = Vec::with_capacity(content.len().saturating_add(32));
        let updated = stream.update(&content, &mut ciphertext);
        drop(content);
        drop(raw);
        let message = match updated.and_then(|()| stream.finish(&mut ciphertext)) {
            Ok(message) => message,
            // The wrap's one failure: content that is not whole blocks.
            Err(_) if cipher == ContentCipher::DesEde3Wrap => {
                return DES3_WRAP_PARTIAL.fail(request, output, io);
            }
            Err(error) => return Err(write::creation_failed(&error, io)),
        };
        return write::write_framed(output, request, &message, &ciphertext, io);
    };
    let before = stream
        .message()
        .map_err(|error| write::creation_failed(&error, io))?;
    let frame = stream::streamed(before.to_ber()).ok_or(Stop(3))?;
    let mut out =
        write::MessageOut::open(output, request, smime_type(&before), io.stdout, io.stderr)?;
    // The message's head goes out with its first ciphertext, so a cipher
    // that refuses the content at its end, as RFC 3217's wrap does, leaves
    // the headers alone written, as the oracle does.
    let mut head = Some(&frame.head);
    let mut ciphertext = Vec::with_capacity(write::SEGMENT + 32);
    let mut refused = None;
    let stdout = &mut *io.stdout;
    let streamed =
        write::content_pieces(request, input, &mut io.stdin, io.stderr, |piece, stderr| {
            ciphertext.clear();
            if let Err(error) = stream.update(piece, &mut ciphertext) {
                refused = Some(error);
                return Err(Stop(3));
            }
            if ciphertext.is_empty() {
                return Ok(());
            }
            if let Some(head) = head.take() {
                out.write(request, head, stdout, stderr)?;
            }
            write::segment(&mut out, request, &ciphertext, stdout, stderr)
        });
    if let Some(error) = refused {
        return Err(write::creation_failed(&error, io));
    }
    streamed?;
    ciphertext.clear();
    let message = match stream.finish(&mut ciphertext) {
        // The oracle's wrap refuses streamed content that is empty too,
        // with no reason, where it writes no wrap for it without -stream.
        Ok(_) if cipher == ContentCipher::DesEde3Wrap && ciphertext.is_empty() => {
            return Refusal::unstarted(&[]).fail_writing(out, request, io);
        }
        Ok(message) => message,
        Err(_) if cipher == ContentCipher::DesEde3Wrap => {
            return DES3_WRAP_PARTIAL.fail_writing(out, request, io);
        }
        Err(error) => return Err(write::creation_failed(&error, io)),
    };
    if let Some(head) = head.take() {
        out.write(request, head, io.stdout, io.stderr)?;
    }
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
    let output = open_output(request, io)?;
    let content = write::content(request, &raw);
    let content_type = request
        .econtent_type
        .clone()
        .unwrap_or(ObjectIdentifier::from_dotted("1.2.840.113549.1.7.1"));
    let created = match operation {
        Operation::DataCreate => Ok(ContentInfo::data(&content)),
        Operation::DigestCreate if request.no_algorithms => Err(CmsError::UnsupportedAlgorithm),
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
        output,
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
    let raw = load::read_message_input(request.input, io)?;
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
    // A stream too long to read is a message that does not read, as
    // /dev/zero is to the oracle.
    let Some(raw) = raw else {
        return Err(fail(io, ""));
    };
    // The text goes once it is decoded, before the message is parsed.
    let (bytes, content) = match request.inform {
        MailFormat::Der => (raw, None),
        // cms reads the CMS and PKCS7 labels, smime only PKCS7.
        MailFormat::Pem => {
            let block = oxi_ssl::pem::decode_all(&raw).ok().and_then(|blocks| {
                blocks.into_iter().find(|block| {
                    block.label() == oxi_ssl::cms::PKCS7_PEM_LABEL
                        || (flavor == Flavor::Cms && block.label() == oxi_ssl::cms::CMS_PEM_LABEL)
                })
            });
            drop(raw);
            match block {
                Some(block) => (block.contents().to_vec(), None),
                None => return Err(fail(io, "no start line")),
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
    // The output opens once the message is read, before the operation
    // loads anything of its own, as the oracle does.
    let output = open_output(request, io)?;
    match operation {
        Operation::Verify => verify(output, request, &message, detached.as_deref(), inputs, io),
        // Only the content is needed to decrypt, so the input goes first.
        Operation::Decrypt => decrypt(
            output,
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
            if request.no_algorithms {
                say!(io.stderr, "Verification failure");
                return Err(Stop(4));
            }
            let content = digested.verify(detached.as_deref()).map_err(|error| {
                say!(io.stderr, "Verification failure");
                cms_reason(io, &error);
                Stop(4)
            })?;
            say!(io.stderr, "Verification successful");
            write_content(output, request, content, io)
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
            write_content(output, request, &content, io)
        }
        Operation::DataOut => {
            let Content::Data(content) = message.content() else {
                reason(io, "CMS", "type not data", "");
                return Err(Stop(4));
            };
            write_content(output, request, content, io)
        }
        Operation::Pk7out => {
            let der = message.to_der().map_err(|_| Stop(3))?;
            let pem = oxi_ssl::pem::encode(oxi_ssl::cms::PKCS7_PEM_LABEL, &der);
            emit(output, request, pem.as_bytes(), io)
        }
        _ => cmsout(output, request, &message, io),
    }
}

fn cmsout<'a>(
    output: Output<'a>,
    request: &Request<'a>,
    message: &ContentInfo,
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    if request.print {
        let text = message
            .print_with(request.names.flags())
            .map_err(|_| Stop(3))?;
        return emit(output, request, &text, io);
    }
    if request.noout {
        return Ok(());
    }
    write_message(output, request, message, request.stream, io)
}

/// Writes verified or decrypted content, without its text headers under
/// `-text`.
fn write_content(
    mut output: Output<'_>,
    request: &Request<'_>,
    content: &[u8],
    io: &mut Io<'_>,
) -> Result<(), Stop> {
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

/// Detached content as the signers digested it: in canonical form, its
/// line ends CRLF, unless `-binary`.
fn signed_content<'c>(
    request: &Request<'_>,
    signed: &SignedData,
    detached: Option<&'c [u8]>,
) -> Option<std::borrow::Cow<'c, [u8]>> {
    let ascii = signed.encapsulated_content().content_type()
        == &ObjectIdentifier::from_dotted("1.2.840.113549.1.9.16.1.27");
    detached.map(|content| {
        if request.binary {
            std::borrow::Cow::Borrowed(content)
        } else {
            std::borrow::Cow::Owned(mime::canonical(content, ascii))
        }
    })
}

fn verify(
    mut output: Output<'_>,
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
    let canonical = signed_content(request, signed, detached);
    let options = verify_options(request, canonical.as_deref(), inputs);
    // The oracle writes the content as it digests it, so a content that
    // fails its check has been written already.
    let written_anyway = detached.or(signed.encapsulated_content().content());
    if request.no_algorithms || !request.codecs.decodable() {
        // The oracle can read no signer's key without the decoders, and
        // check no signature without the algorithms. smime under
        // -noverify writes the content as it digests it, when it can.
        if flavor == Flavor::Smime
            && request.noverify
            && !request.no_algorithms
            && let Some(content) = written_anyway
        {
            write_to(request, &mut output, content, io)?;
        }
        return Err(failed(io, &CmsError::UnsupportedAlgorithm));
    }
    let (content, report) = if request.verify_partial {
        let partial = signed.verify_each(&store, &options).map_err(|error| {
            print_policy_lines(request, signed, &error, inputs, &store, io);
            failed(io, &error)
        })?;
        if !partial.verified() {
            let error = partial
                .first_error()
                .copied()
                .unwrap_or(CmsError::NoSigners);
            print_policy_lines(request, signed, &error, inputs, &store, io);
            // Checking each signer on its own, the oracle reads the
            // content through first, and so writes it whatever fails.
            if let Some(content) = written_anyway {
                write_to(request, &mut output, content, io)?;
            }
            return Err(failed(io, &error));
        }
        (partial.content(), Some(partial))
    } else {
        match signed.verify(&store, &options) {
            Ok(verified) => (verified.content(), None),
            Err(error) => {
                print_policy_lines(request, signed, &error, inputs, &store, io);
                if let CmsError::ContentVerify { .. } = error
                    && let Some(content) = written_anyway
                {
                    write_to(request, &mut output, content, io)?;
                }
                return Err(failed(io, &error));
            }
        }
    };
    let body: &[u8] = match detached {
        Some(content) => content,
        None => content,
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
    if let Some(partial) = &report {
        print_partial(partial, io);
    }
    if request.receipt_request_print {
        print_receipt_requests(signed, io);
    }
    write_to(request, &mut output, body, io)?;
    if let Some(file) = request
        .signers
        .first()
        .and_then(|signer| signer.certificate)
    {
        let signers: Vec<Certificate> = match &report {
            Some(partial) => partial
                .signers()
                .iter()
                .filter(|signer| signer.passed())
                .map(|signer| signer.certificate().clone())
                .collect(),
            None => signed
                .signer_infos()
                .iter()
                .filter_map(|info| {
                    inputs
                        .extra
                        .iter()
                        .chain(signed.certificates().filter(|_| !request.nointern))
                        .find(|certificate| info.sid().matches(certificate))
                        .cloned()
                })
                .collect(),
        };
        let pem: Vec<u8> = signers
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

/// The options of `-verify` and `-verify_receipt`: the validation options
/// at the time `-attime` gives, the S/MIME signing purpose unless
/// `-purpose`, and the flags.
fn verify_options<'a>(
    request: &Request<'_>,
    content: Option<&'a [u8]>,
    inputs: &'a Inputs,
) -> VerifyOptions<'a> {
    let now = crate::verification::now();
    let mut options = VerifyOptions::new(request.validation.options_at(now).time);
    options.path = request.validation.options_at(now);
    if options.path.purpose.is_none() {
        options.path.purpose = Some(oxi_ssl::x509::Purpose::SmimeSign);
    }
    options.content = content;
    options.certificates = &inputs.extra;
    options.no_intern = request.nointern;
    options.no_chain = request.nochain;
    options.no_verify = request.noverify;
    options.no_signatures = request.nosigs;
    options.no_attribute_verify = request.no_attr_verify;
    options.no_content_verify = request.no_content_verify;
    options.signing_certificate = request.cades;
    options
}

/// After error 43, the policy sets of the path that failed, as the
/// oracle's verify callback prints them before the verdict.
fn print_policy_lines(
    request: &Request<'_>,
    signed: &SignedData,
    error: &CmsError,
    inputs: &Inputs,
    store: &TrustStore,
    io: &mut Io<'_>,
) {
    let CmsError::CertificateVerify { signer, error } = error else {
        return;
    };
    if error.kind() != oxi_ssl::x509::VerifyErrorKind::NoExplicitPolicy {
        return;
    }
    let Some(info) = signed.signer_infos().get(*signer) else {
        return;
    };
    let own = signed.certificates().filter(|_| !request.nointern);
    let Some(certificate) = inputs
        .extra
        .iter()
        .chain(own)
        .find(|certificate| info.sid().matches(certificate))
    else {
        return;
    };
    let mut untrusted = inputs.extra.clone();
    if !request.nochain {
        untrusted.extend(signed.certificates().cloned());
    }
    let mut path = request.validation.options_at(crate::verification::now());
    if path.purpose.is_none() {
        path.purpose = Some(oxi_ssl::x509::Purpose::SmimeSign);
    }
    let report = oxi_ssl::x509::verify_report(
        certificate,
        &untrusted,
        store,
        &path,
        oxi_ssl::x509::Continuation::Verify,
    );
    super::verify::print_policies(&report.policies().cloned().unwrap_or_default(), io);
}

/// `-verify_partial`'s report: each signer, its subject, and how each step
/// went.
fn print_partial(partial: &oxi_ssl::cms::PartialVerification<'_>, io: &mut Io<'_>) {
    let step = |step: &Step| {
        if step.passed() {
            "success"
        } else {
            "failure or not verified"
        }
    };
    for (index, signer) in partial.signers().iter().enumerate() {
        let subject = signer.certificate().subject().print(
            oxi_ssl::x509::NameFlags::ONELINE,
            oxi_ssl::x509::NameContext::Indented(0),
        );
        say!(io.stderr, format!("Signer {index}: "), subject);
        let verdict = if signer.passed() {
            "Verification successful"
        } else {
            "Verification failed"
        };
        say!(
            io.stderr,
            format!(
                "  {verdict} (cert: {}, attrs: {}, content: {})",
                step(signer.path()),
                step(signer.attributes()),
                step(signer.content())
            )
        );
    }
}

/// `-receipt_request_print`: each signer's receipt request, or that it has
/// none, which the oracle says of one that does not parse too.
fn print_receipt_requests(signed: &SignedData, io: &mut Io<'_>) {
    for (index, info) in signed.signer_infos().iter().enumerate() {
        say!(io.stderr, format!("Signer {}:", index + 1));
        match info
            .signed_attributes()
            .and_then(oxi_ssl::cms::Attributes::receipt_request)
        {
            Some(Ok(request)) => {
                let _ = io.stderr.write_all(&request.print());
            }
            None | Some(Err(_)) => say!(io.stderr, "  No Receipt Request"),
        }
    }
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
    mut output: Output<'_>,
    request: &Request<'_>,
    message: &Content,
    detached: Option<&[u8]>,
    inputs: &Inputs,
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    if request.flavor == Flavor::Smime && matches!(message, Content::AuthEnvelopedData(_)) {
        // PKCS #7 has no AuthEnvelopedData.
        decrypt_failed(request.flavor, None, io);
        reason(io, "PKCS7", "wrong content type", "");
        return Err(Stop(4));
    }
    let options = {
        let mut options = DecryptOptions::default();
        options.content = detached;
        options.debug = request.debug_decrypt;
        options.originator = inputs.originator.as_ref();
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
    if request.no_algorithms {
        // No key transport, key agreement, key unwrap or password
        // derivation starts. Against Bleichenbacher's attack the oracle
        // goes on from a failed RSA key transport, without -debug_decrypt,
        // under a random key, and fails on the content; it writes what
        // the blocks before the last decrypt to, which oxi-ssl does not
        // (ADR 0013).
        let transport = matches!(
            &key,
            DecryptionKey::PrivateKey { key, .. }
                if matches!(key.algorithm(), KeyAlgorithm::Rsa | KeyAlgorithm::RsaPss)
        );
        let using = (!transport || request.debug_decrypt).then_some(using);
        decrypt_failed(request.flavor, using, io);
        return Err(Stop(4));
    }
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

    use oxi_ssl::cms::PssSalt;
    use oxi_ssl::pkcs::KeyAlgorithm;

    use super::{kem_digest, pss_salt, recipient_options, signer_options};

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
        let options = recipient_options(
            KeyAlgorithm::Rsa,
            &[b"rsa_padding_mode:oaep", b"rsa_oaep_md:sha256"],
        );
        assert_eq!(
            options.ok().and_then(|options| options.padding),
            Some(KeyTransportPadding::Oaep {
                digest: Digest::Sha256,
                mgf1_digest: Digest::Sha256,
                label: Vec::new(),
            })
        );
        let options = recipient_options(
            KeyAlgorithm::Rsa,
            &[
                b"rsa_padding_mode:oaep",
                b"rsa_mgf1_md:sha384",
                b"rsa_oaep_label:0102",
            ],
        );
        assert_eq!(
            options.ok().and_then(|options| options.padding),
            Some(KeyTransportPadding::Oaep {
                digest: Digest::Sha1,
                mgf1_digest: Digest::Sha384,
                label: vec![1, 2],
            })
        );
        let options = recipient_options(KeyAlgorithm::Ec, &[b"ecdh_kdf_md:sha384"]);
        assert_eq!(
            options
                .ok()
                .map(|options| (options.padding, options.agreement)),
            Some((None, Some(Digest::Sha384)))
        );
        assert!(recipient_options(KeyAlgorithm::Rsa, &[b"rsa_oaep_md:bogus"]).is_err());
        let cofactor = |algorithm, keyopts: &[&[u8]]| {
            recipient_options(algorithm, keyopts).map(|options| options.cofactor)
        };
        assert_eq!(
            cofactor(KeyAlgorithm::Ec, &[b"ecdh_cofactor_mode:1"]),
            Ok(true)
        );
        assert_eq!(
            cofactor(
                KeyAlgorithm::Ec,
                &[b"ecdh_cofactor_mode:1", b"ecdh_cofactor_mode:-1"]
            ),
            Ok(false)
        );
        assert!(cofactor(KeyAlgorithm::Ec, &[b"ecdh_cofactor_mode:2"]).is_err());
        assert!(cofactor(KeyAlgorithm::X25519, &[b"ecdh_cofactor_mode:1"]).is_err());
        assert!(cofactor(KeyAlgorithm::Rsa, &[b"ecdh_cofactor_mode:0"]).is_err());
    }

    #[test]
    fn signer_keyopts_choose_pss_and_the_nonce() {
        let options = signer_options(
            KeyAlgorithm::Rsa,
            &[b"rsa_padding_mode:pss", b"nonce-type:1"],
        );
        assert_eq!(
            options
                .ok()
                .map(|options| (options.pss, options.deterministic)),
            Some((true, true))
        );
        assert!(signer_options(KeyAlgorithm::Rsa, &[b"rsa_padding_mode:oaep"]).is_err());
    }

    /// The salt and MGF1 settings need PSS before them, as the oracle's
    /// `-keyopt`s apply in order, and an RSA-PSS key has it already.
    #[test]
    fn pss_settings_need_pss() {
        let salt = |algorithm, keyopts: &[&[u8]]| {
            signer_options(algorithm, keyopts).map(|options| (options.salt_len, options.mgf1))
        };
        assert_eq!(
            salt(
                KeyAlgorithm::Rsa,
                &[b"rsa_padding_mode:pss", b"rsa_pss_saltlen:0"]
            ),
            Ok((Some(PssSalt::Length(0)), None))
        );
        assert_eq!(
            salt(
                KeyAlgorithm::RsaPss,
                &[b"rsa_pss_saltlen:max", b"rsa_mgf1_md:sha384"]
            ),
            Ok((Some(PssSalt::Max), Some(Digest::Sha384)))
        );
        assert!(salt(KeyAlgorithm::Rsa, &[b"rsa_pss_saltlen:0"]).is_err());
        assert!(salt(KeyAlgorithm::Ec, &[b"rsa_pss_saltlen:0"]).is_err());
        assert!(salt(KeyAlgorithm::RsaPss, &[b"rsa_pss_saltlen:x"]).is_err());
        assert!(salt(KeyAlgorithm::RsaPss, &[b"rsa_pss_saltlen:+1"]).is_err());
        assert!(salt(KeyAlgorithm::RsaPss, &[b"rsa_mgf1_md:bogus"]).is_err());
        assert_eq!(pss_salt(b"-4"), Some(PssSalt::AutoDigestMax));
        assert_eq!(pss_salt(b"-5"), None);
    }

    /// Under a `-propquery` that matches no algorithm an RSA key transport
    /// does not start. Without `-debug_decrypt` the oracle goes on under a
    /// random content key and writes what its blocks decrypt to, which no
    /// recording can hold (`cms-propquery-decrypt-fips-yes`, pending);
    /// oxi-ssl fails with the oracle's line and exit code and writes
    /// nothing. Under `-debug_decrypt` it names the private key.
    #[test]
    fn an_unfetched_key_transport_fails_and_writes_nothing() {
        use crate::commands::testing::run;

        let cms = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("rust")
            .join("app-cases")
            .join("files")
            .join("cms");
        let message = cms.join("enc.eml");
        let key = cms.join("keys").join("RSA.pem");
        let (message, key) = (message.to_string_lossy(), key.to_string_lossy());
        let decrypt = |debug: &[&str]| {
            let mut args = vec!["cms", "-propquery", "fips=yes", "-decrypt"];
            args.extend(["-in", &message, "-inkey", &key]);
            args.extend(debug);
            run(&args, b"")
        };
        assert_eq!(
            decrypt(&[]),
            (
                4,
                String::new(),
                "Error decrypting CMS structure\n".to_string()
            )
        );
        assert_eq!(
            decrypt(&["-debug_decrypt"]),
            (
                4,
                String::new(),
                "Error decrypting CMS using private key\n".to_string()
            )
        );
        // Without the query the same message decrypts.
        let (code, out, _) = run(&["cms", "-decrypt", "-in", &message, "-inkey", &key], b"");
        assert_eq!((code, out.contains("A message signed")), (0, true));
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
