//! `crl`: read a certificate revocation list, check its signature, print
//! its fields, make a delta CRL, and write it again (openssl-crl(1)).
//!
//! As the oracle orders it: the CRL is read from `-in`, or stdin, PEM or
//! DER as `-inform` allows; with `-verify`, `-CAfile`, `-CApath` or
//! `-CAstore`, its issuer's certificate is looked up in the trust store
//! and its signature checked; `-gendelta` replaces it with the delta CRL
//! from it to the newer CRL named, signed with `-key`; `-badsig` corrupts
//! its signature's last octet, which the fingerprint does not see; the
//! printing options print to stdout in the order of their last occurrence;
//! then the output opens, and `-text`, whose dates `-dateopt` leaves
//! alone, and the CRL unless `-noout` are written to it.
//!
//! Not here: the provider options other than `-provider default`,
//! `-provider-path` and `-provparam`.

use oxi_ssl::hash::{Algorithm as Digest, Hasher};
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::rand::SystemRng;
use oxi_ssl::x509::name::NameOptions;

use oxi_ssl::x509::{
    Algorithm, CRL_PEM_LABEL, CertificateRevocationList, CrlBuilder, CrlNumber, DeltaCrlIndicator,
    Extension, ExtensionValue, NameFlags, RevokedCertificate, SignatureAlgorithm, subject_hash,
};

use super::params::Providers;
use super::usage_error;
use crate::Io;
use crate::certtext::{self, CertOpt, DateFormat, TextOptions};
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{Access, KeySource, create_output, read_capped};
use crate::opts::{Entry, FileFormat, ParseError, Spec, Token, Value};
use crate::verification::{self, StoreError, Trust};

pub(super) const SPEC: Spec = Spec {
    command: "crl",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::flag("verify", "Verify CRL signature"),
        Entry::Section("Input options"),
        Entry::opt("in", Value::InFile, "Input file - default stdin"),
        Entry::opt(
            "inform",
            Value::PemDer,
            "CRL input format (DER or PEM); has no effect",
        ),
        Entry::opt("key", Value::InFile, "CRL signing Private key to use"),
        Entry::opt(
            "keyform",
            Value::PemDer,
            "Private key file format (DER/PEM/P12); has no effect",
        ),
        Entry::Section("Output options"),
        Entry::opt("out", Value::OutFile, "output file - default stdout"),
        Entry::opt("outform", Value::PemDer, "Output format - default PEM"),
        Entry::opt(
            "dateopt",
            Value::Str,
            "Datetime format used for printing. (rfc_822/iso_8601). Default is rfc_822.",
        ),
        Entry::flag("text", "Print out a text format version"),
        Entry::flag("hash", "Print hash value"),
        Entry::flag("hash_old", "Print old-style (MD5) hash value"),
        Entry::opt(
            "nameopt",
            Value::Str,
            "Certificate subject/issuer name printing options",
        ),
        Entry::flag("", "Any supported digest"),
        Entry::Section("CRL options"),
        Entry::flag("issuer", "Print issuer DN"),
        Entry::flag("lastupdate", "Set lastUpdate field"),
        Entry::flag("nextupdate", "Set nextUpdate field"),
        Entry::flag("noout", "No CRL output"),
        Entry::flag("fingerprint", "Print the crl fingerprint"),
        Entry::flag("crlnumber", "Print CRL number"),
        Entry::flag(
            "badsig",
            "Corrupt last byte of loaded CRL signature (for test)",
        ),
        Entry::opt(
            "gendelta",
            Value::InFile,
            "Other CRL to compare/diff to the Input one",
        ),
        Entry::Section("Certificate options"),
        Entry::opt(
            "CAfile",
            Value::InFile,
            "File in PEM format with trusted CA certs",
        ),
        Entry::opt(
            "CApath",
            Value::Dir,
            "Dir with trusted CA cert files in PEM format",
        ),
        Entry::opt("CAstore", Value::Uri, "URI of store with trusted CA certs"),
        Entry::flag("no-CAfile", "Do not load the default certificates file"),
        Entry::flag(
            "no-CApath",
            "Do not load certificates from the default certificates directory",
        ),
        Entry::flag(
            "no-CAstore",
            "Do not load certificates from the default certificates store",
        ),
        Entry::Section("Provider options"),
        Entry::opt(
            "provider-path",
            Value::Str,
            "Provider load path (must be before 'provider' argument if required)",
        ),
        Entry::opt(
            "provider",
            Value::Str,
            "Provider to load (can be specified multiple times)",
        ),
        Entry::opt(
            "provparam",
            Value::Str,
            "Set a provider key-value parameter",
        ),
        Entry::opt(
            "propquery",
            Value::Str,
            "Property query used when fetching algorithms",
        ),
    ],
};

/// A field a printing option prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Print {
    Issuer,
    Hash,
    HashOld,
    LastUpdate,
    NextUpdate,
    Fingerprint,
    CrlNumber,
}

/// A `crl` command line, read before any work is done.
#[derive(Default)]
struct CrlRequest<'a> {
    input: Option<&'a [u8]>,
    inform: Option<FileFormat>,
    key: Option<&'a [u8]>,
    keyform: Option<FileFormat>,
    out: Option<&'a [u8]>,
    der_out: bool,
    dates: DateFormat,
    names: Option<NameOptions>,
    text: bool,
    noout: bool,
    verify: bool,
    badsig: bool,
    gendelta: Option<&'a [u8]>,
    digest: Option<Digest>,
    prints: Vec<Print>,
    /// How many printing options were given, repeats included: with more
    /// than one, the hashes print with labels.
    print_count: usize,
    trust: Trust<'a>,
    providers: Providers,
}

/// Runs `crl`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    match parse(args, io).and_then(|request| crl(&request, io)) {
        Ok(code) | Err(code) => code,
    }
}

fn fail(error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error("crl", &SPEC, error, io)
}

fn parse<'a>(args: &'a [Vec<u8>], io: &mut Io<'_>) -> Result<CrlRequest<'a>, u8> {
    let mut request = CrlRequest::default();
    let mut codecs = KeyCodecs::default();
    let mut unlisted: Option<&[u8]> = None;
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (opt, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value),
            Ok(Token::Unlisted(name)) => {
                if let Some(first) = unlisted {
                    return Err(fail(
                        &ParseError::MultipleDigests(first.to_vec(), name.to_vec()),
                        io,
                    ));
                }
                unlisted = Some(name);
                continue;
            }
            Err(error) => return Err(fail(&error, io)),
        };
        let value = value.unwrap_or_default();
        if request.trust.option(opt, value) {
            if opt.starts_with("CA") {
                request.verify = true;
            }
            continue;
        }
        let format = || FileFormat::parse(value).ok();
        let mut print = |print: Print| {
            request.prints.retain(|&other| other != print);
            request.prints.push(print);
            request.print_count += 1;
        };
        match opt {
            "in" => request.input = Some(value),
            "inform" => request.inform = format(),
            "key" => request.key = Some(value),
            "keyform" => request.keyform = format(),
            "out" => request.out = Some(value),
            "outform" => request.der_out = format() == Some(FileFormat::Der),
            "dateopt" => {
                request.dates = if value.eq_ignore_ascii_case(b"rfc_822") {
                    DateFormat::Rfc822
                } else if value.eq_ignore_ascii_case(b"iso_8601") {
                    DateFormat::Iso8601
                } else {
                    return Err(fail(&ParseError::Incomplete, io));
                };
            }
            "nameopt" => {
                let names = request.names.get_or_insert_with(NameOptions::new);
                let pushed = std::str::from_utf8(value)
                    .ok()
                    .and_then(|text| names.push(text).ok());
                if pushed.is_none() {
                    return Err(fail(&ParseError::Incomplete, io));
                }
            }
            "text" => request.text = true,
            "noout" => request.noout = true,
            "verify" => request.verify = true,
            "badsig" => request.badsig = true,
            "gendelta" => request.gendelta = Some(value),
            "issuer" => print(Print::Issuer),
            "hash" => print(Print::Hash),
            "hash_old" => print(Print::HashOld),
            "lastupdate" => print(Print::LastUpdate),
            "nextupdate" => print(Print::NextUpdate),
            "fingerprint" => print(Print::Fingerprint),
            "crlnumber" => print(Print::CrlNumber),
            "provider" => request.providers.load("crl", value, io)?,
            "propquery" => request.providers.query(value),
            "provparam" => {
                if let Err(line) = codecs.provparam(value) {
                    say!(io.stderr, "crl: ", line);
                    return Err(1);
                }
            }
            _ => {}
        }
    }
    if let Some(extra) = parser.params().first() {
        let error = match unlisted {
            Some(digest) => ParseError::ExtraUnknown(digest.to_vec(), extra.to_vec()),
            None => ParseError::Extra(extra.to_vec()),
        };
        return Err(fail(&error, io));
    }
    if let Some(name) = unlisted {
        let digest = std::str::from_utf8(name).ok().and_then(Digest::from_name);
        match digest {
            Some(digest) => request.digest = Some(digest),
            None => return Err(fail(&ParseError::UnknownDigest(name.to_vec()), io)),
        }
    }
    Ok(request)
}

/// Reads the CRL in `name`, stdin for none, `what` it is in the oracle's
/// messages: in PEM,
/// the first `X509 CRL` block; in DER, the bytes; with no format given,
/// whichever the bytes are.
fn load_crl(
    name: Option<&[u8]>,
    format: Option<FileFormat>,
    what: &str,
    decode: bool,
    io: &mut Io<'_>,
) -> Result<CertificateRevocationList, u8> {
    let label: &[u8] = name.unwrap_or(b"<stdin>");
    // Under a -propquery that matches no decoder the oracle's store does
    // not open the file.
    if !decode {
        verification::unfetched(label, what, io);
        return Err(1);
    }
    let bytes = match name {
        Some(name) => {
            verification::read_file(&crate::opts::path(name), name, what, io).map_err(|_| 1u8)?
        }
        // Stdin past 16 MiB, or that does not read, holds no CRL, where the
        // oracle reads `/dev/zero` for as long as it lasts.
        None => read_capped(&mut io.stdin, 0).unwrap_or_default(),
    };
    let pem = match format {
        Some(FileFormat::Pem) => true,
        Some(FileFormat::Der) => false,
        _ => verification::is_pem(&bytes),
    };
    let crl = if pem {
        oxi_ssl::pem::decode_all(&bytes).ok().and_then(|blocks| {
            blocks
                .iter()
                .find(|block| block.label() == CRL_PEM_LABEL)
                .and_then(|block| CertificateRevocationList::from_der(block.contents()).ok())
        })
    } else {
        CertificateRevocationList::from_der(&bytes).ok()
    };
    crl.ok_or_else(|| {
        say!(
            io.stderr,
            "Could not find or decode ",
            what,
            " from ",
            label
        );
        1
    })
}

fn crl(request: &CrlRequest<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    let decode = request.providers.decode();
    let mut crl = load_crl(request.input, request.inform, "CRL", decode, io)?;
    if request.verify {
        verify(&crl, &request.trust, io)?;
    }
    if let Some(newer) = request.gendelta {
        let Some(key_name) = request.key else {
            say!(io.stderr, "Missing CRL signing key");
            return Err(1);
        };
        let newer = load_crl(Some(newer), request.inform, "other CRL", decode, io)?;
        let source = KeySource {
            path: Some(key_name),
            format: request.keyform,
            description: Some("CRL signing key"),
            passphrase: None,
        };
        let key = source
            .private_key(&KeyCodecs::default(), io)
            .map_err(|_| 1u8)?;
        crl = delta(&crl, &newer, &key, request.digest).ok_or_else(|| {
            say!(io.stderr, "Error creating delta CRL");
            1u8
        })?;
    }
    // The oracle corrupts the signature it holds, not the encoding it
    // read, so the fingerprint is of the CRL as read; a delta it made has
    // no encoding kept, and is fingerprinted corrupted.
    let mut fingerprinted = encoded(&crl);
    if request.badsig {
        let mut der = fingerprinted.clone();
        if let Some(last) = der.last_mut() {
            *last ^= 1;
        }
        crl = CertificateRevocationList::from_der(&der).map_err(|_| 1u8)?;
        if request.gendelta.is_some() {
            fingerprinted = der;
        }
    }
    let names = request
        .names
        .as_ref()
        .map_or_else(|| NameOptions::new().flags(), NameOptions::flags);
    let (printed, unprinted) = prints(&crl, &fingerprinted, request, names);
    let _ = io.stdout.write_all(&printed);
    match unprinted {
        Some(Unprinted::Hash) => return Err(1),
        Some(Unprinted::Fingerprint) => {
            say!(io.stderr, "out of memory");
            return Err(1);
        }
        None => {}
    }
    let mut out = create_output(request.out, Access::Public, None, io).map_err(|_| 1u8)?;
    let mut bytes = Vec::new();
    if request.text {
        // `-dateopt` changes the printing options' dates, not the text's.
        let options = TextOptions {
            names,
            dates: DateFormat::Rfc822,
            certopt: CertOpt::default(),
            aux: None,
            keys: true,
        };
        bytes.extend(certtext::crl(&crl, &options));
    }
    if !request.noout {
        let der = encoded(&crl);
        if request.der_out {
            bytes.extend_from_slice(&der);
        } else {
            bytes.extend_from_slice(oxi_ssl::pem::encode(CRL_PEM_LABEL, &der).as_bytes());
        }
    }
    match out.write_all(&bytes, io.stdout) {
        Ok(()) => Ok(0),
        Err(error) => Ok(out.failed("crl", &error, io.stderr)),
    }
}

/// The CRL as the oracle writes it: the TBSCertList as read, which the
/// signature covers, then the signature algorithm and value in DER, so a
/// CRL read in BER (which RFC 5280 does not allow) keeps verifying.
fn encoded(crl: &CertificateRevocationList) -> Vec<u8> {
    let mut rest = oxi_ssl::asn1::Writer::new();
    crl.signature_algorithm().encode(&mut rest);
    let signature = [&[0u8][..], crl.signature_value()].concat();
    rest.element(oxi_ssl::asn1::Tag::BIT_STRING, &signature);
    let body = [crl.tbs_der(), &rest.into_vec()].concat();
    let mut outer = oxi_ssl::asn1::Writer::new();
    outer.element(oxi_ssl::asn1::Tag::SEQUENCE, &body);
    outer.into_vec()
}

/// Checks the CRL's signature with the key of its issuer's certificate
/// in the trust store, saying `verify OK` or why not.
fn verify(crl: &CertificateRevocationList, trust: &Trust<'_>, io: &mut Io<'_>) -> Result<(), u8> {
    let store = match trust.open() {
        Ok(sources) => sources.store_for(Some(&[crl.issuer()])),
        Err(StoreError::CaFile(name)) => {
            say!(io.stderr, "Error loading file ", name);
            return Err(1);
        }
        Err(StoreError::CaStore(name)) => {
            say!(io.stderr, "Error loading store URI ", name);
            return Err(1);
        }
    };
    let issuers: Vec<_> = store
        .certificates()
        .filter(|certificate| certificate.subject() == crl.issuer())
        .collect();
    if issuers.is_empty() {
        say!(io.stderr, "Error getting CRL issuer certificate");
        return Err(1);
    }
    if issuers
        .iter()
        .any(|issuer| crl.verify_issued_by(issuer).is_ok())
    {
        say!(io.stderr, "verify OK");
        Ok(())
    } else {
        say!(io.stderr, "verify failure");
        Err(1)
    }
}

/// The lines the printing options print, in order.
/// The print that stopped the rest under the base provider alone, which
/// has no SHA-1 to hash a name or fingerprint a CRL with.
enum Unprinted {
    /// `-hash`, which prints `<ERROR>` with no newline.
    Hash,
    /// `-fingerprint`, which the oracle reports as `out of memory`.
    Fingerprint,
}

/// The lines the print options ask for, in their order, up to one the
/// base provider alone cannot print.
fn prints(
    crl: &CertificateRevocationList,
    der: &[u8],
    request: &CrlRequest<'_>,
    names: NameFlags,
) -> (Vec<u8>, Option<Unprinted>) {
    let labels = request.print_count > 1;
    let alone = !request.providers.has_default();
    let mut out = Vec::new();
    for print in &request.prints {
        match print {
            Print::Issuer => {
                out.extend_from_slice(b"issuer=");
                if names.is_multiline() {
                    out.push(b'\n');
                }
                out.extend(
                    crl.issuer()
                        .print(names, oxi_ssl::x509::name::NameContext::Field),
                );
            }
            Print::Hash => {
                if labels {
                    out.extend_from_slice(b"issuer name hash=");
                }
                if alone {
                    out.extend_from_slice(b"<ERROR>");
                    return (out, Some(Unprinted::Hash));
                }
                out.extend(format!("{:08x}", subject_hash(crl.issuer())).into_bytes());
            }
            Print::HashOld => {
                if labels {
                    out.extend_from_slice(b"issuer name old hash=");
                }
                // Without MD5 the oracle prints the hash it failed to make.
                let value = if alone {
                    0
                } else {
                    let digest = hash(Digest::Md5, &crl.issuer().to_der());
                    u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]])
                };
                out.extend(format!("{value:08x}").into_bytes());
            }
            Print::LastUpdate => {
                out.extend_from_slice(b"lastUpdate=");
                out.extend(certtext::time_text(crl.this_update(), request.dates).into_bytes());
            }
            Print::NextUpdate => {
                out.extend_from_slice(b"nextUpdate=");
                match crl.next_update() {
                    Some(time) => {
                        out.extend(certtext::time_text(time, request.dates).into_bytes());
                    }
                    None => out.extend_from_slice(b"NONE"),
                }
            }
            Print::Fingerprint if alone => return (out, Some(Unprinted::Fingerprint)),
            Print::Fingerprint => {
                let digest = request.digest.unwrap_or(Digest::Sha1);
                let hash = hash(digest, der);
                out.extend(format!("{} Fingerprint=", digest.name()).into_bytes());
                let hex: Vec<String> = hash.iter().map(|byte| format!("{byte:02X}")).collect();
                out.extend(hex.join(":").into_bytes());
            }
            Print::CrlNumber => {
                out.extend_from_slice(b"crlNumber=");
                match crl.extensions().get(&<CrlNumber as ExtensionValue>::OID) {
                    Some(extension) => out.extend(crl_number_text(extension)),
                    None => out.extend_from_slice(b"<NONE>"),
                }
            }
        }
        out.push(b'\n');
    }
    (out, None)
}

/// The CRL number extension's value as `-crlnumber` prints it: `0x` and
/// the INTEGER's octets in upper-case hex, a negative one's magnitude
/// after `0x-`.
fn crl_number_text(extension: &Extension) -> Vec<u8> {
    let mut reader = oxi_ssl::asn1::Reader::new(extension.value());
    match reader.read_element() {
        Ok(element) => {
            let hex = certtext::integer_hex(element.contents());
            match hex.strip_prefix(b"-") {
                Some(magnitude) => [b"0x-", magnitude].concat(),
                None => [b"0x", hex.as_slice()].concat(),
            }
        }
        Err(_) => Vec::new(),
    }
}

fn hash(digest: Digest, data: &[u8]) -> Vec<u8> {
    let mut hasher = Hasher::new(digest);
    hasher.update(data);
    let mut out = vec![0; digest.output_len()];
    let _ = hasher.finalize_into(&mut out);
    out
}

/// The delta CRL from `base` to `newer`, as the oracle's `-gendelta`
/// makes it: both complete CRLs of one issuer with CRL numbers, `newer`'s
/// the larger, both signed by `key`; the delta takes `newer`'s issuer and
/// dates, a critical delta CRL indicator holding `base`'s number, `newer`'s
/// number, and the entries of `newer` that `base` lacks, signed by `key`
/// with `digest`, SHA-1 by default. `None` when any of that fails.
fn delta(
    base: &CertificateRevocationList,
    newer: &CertificateRevocationList,
    key: &PrivateKey,
    digest: Option<Digest>,
) -> Option<CertificateRevocationList> {
    if base.issuer() != newer.issuer()
        || base.delta_crl_indicator().ok()?.is_some()
        || newer.delta_crl_indicator().ok()?.is_some()
    {
        return None;
    }
    let (base_number, newer_number) = (base.crl_number().ok()??, newer.crl_number().ok()??);
    let public = key.public_key();
    base.verify_signature(&public).ok()?;
    newer.verify_signature(&public).ok()?;
    if newer_number <= base_number {
        return None;
    }
    let algorithm: SignatureAlgorithm =
        Algorithm::for_key(key.algorithm(), Some(digest.unwrap_or(Digest::Sha1)))?.into();
    let mut builder = CrlBuilder::new(newer.issuer().clone(), newer.this_update().date_time())
        .extension(Extension::from_value(true, &DeltaCrlIndicator(base_number)))
        .extension(Extension::from_value(false, &newer_number));
    if let Some(next) = newer.next_update() {
        builder = builder.next_update(next.date_time());
    }
    for entry in newer.revoked() {
        if base.find(entry.serial_number()).is_none() {
            let extensions: Vec<Extension> = entry.extensions().iter().cloned().collect();
            let copy = RevokedCertificate::new(
                entry.serial_number().clone(),
                entry.revocation_date().date_time(),
            )
            .with_extensions(extensions)
            .ok()?;
            builder = builder.revoke(copy);
        }
    }
    // RSA draws its blinding from the generator, ECDSA its nonce.
    builder.sign(key, algorithm, &mut SystemRng).ok()
}
