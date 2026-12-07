//! The strictness survey of docs/research/x509-oracle.md: crafted
//! certificates, and what oxi-ssl and each `openssl` oracle make of them.
//!
//! Each case is a leaf certificate issued by one Ed25519 CA, built here
//! field by field with one field broken, and signed again over the
//! TBSCertificate as broken, so that a refusal comes from the broken field
//! and not from the signature. oxi-ssl's verdict is `Certificate::from_der`
//! and then `verify_issued_by` with the CA. An oracle's verdict is `x509
//! -inform DER -noout -text` and then `verify -CAfile ca.pem` on the PEM
//! form. The verdicts of oxi-ssl, 4.1.1 and 3.5.10 are recorded in `CASES`
//! and checked; an oracle of another release only prints its verdicts.
//! `--nocapture` prints the table the research note carries.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use oxi_ssl::asn1::DateTime;
use oxi_ssl::pem;
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::x509::name::attribute;
use oxi_ssl::x509::{
    Algorithm, AttributeValue, BasicConstraints, Certificate, CertificateBuilder, Extension,
    KeyUsage, Name, SerialNumber, SubjectKeyIdentifier, Validity,
};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{Oracle, oracles};

/// DER of one element with a minimal length.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(length(contents.len()));
    out.extend_from_slice(contents);
    out
}

fn length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![u8::try_from(len).expect("short length")];
    }
    let bytes: Vec<u8> = len
        .to_be_bytes()
        .into_iter()
        .skip_while(|&byte| byte == 0)
        .collect();
    let mut out = vec![0x80 | u8::try_from(bytes.len()).expect("length octets")];
    out.extend(bytes);
    out
}

/// One element whose length takes one octet more than it needs.
fn tlv_long(tag: u8, contents: &[u8]) -> Vec<u8> {
    let minimal = length(contents.len());
    let octets: Vec<u8> = if minimal[0] & 0x80 == 0 {
        vec![minimal[0]]
    } else {
        minimal[1..].to_vec()
    };
    let mut out = vec![
        tag,
        0x80 | u8::try_from(octets.len() + 1).expect("octets"),
        0,
    ];
    out.extend(octets);
    out.extend_from_slice(contents);
    out
}

/// One constructed element with the indefinite length of BER.
fn tlv_indefinite(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, 0x80];
    out.extend_from_slice(contents);
    out.extend([0, 0]);
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Minimal,
    LongLength,
    Indefinite,
}

fn wrap(form: Form, tag: u8, contents: &[u8]) -> Vec<u8> {
    match form {
        Form::Minimal => tlv(tag, contents),
        Form::LongLength => tlv_long(tag, contents),
        Form::Indefinite => tlv_indefinite(tag, contents),
    }
}

const ED25519_OID: [u8; 3] = [0x2b, 0x65, 0x70];
const ED448_OID: [u8; 3] = [0x2b, 0x65, 0x71];

fn algorithm_id(oid: &[u8], null: bool) -> Vec<u8> {
    let mut contents = tlv(0x06, oid);
    if null {
        contents.extend([0x05, 0x00]);
    }
    tlv(0x30, &contents)
}

fn utc(text: &str) -> Vec<u8> {
    tlv(0x17, text.as_bytes())
}

fn generalized(text: &str) -> Vec<u8> {
    tlv(0x18, text.as_bytes())
}

fn extension(oid: &[u8], critical: Option<bool>, value: &[u8]) -> Vec<u8> {
    let mut contents = tlv(0x06, oid);
    if let Some(critical) = critical {
        contents.extend([0x01, 0x01, if critical { 0xff } else { 0x00 }]);
    }
    contents.extend(tlv(0x04, value));
    tlv(0x30, &contents)
}

const SKID_OID: [u8; 3] = [0x55, 0x1d, 0x0e];
const SAN_OID: [u8; 3] = [0x55, 0x1d, 0x11];
/// 1.3.6.1.4.1.32473.1, under the private enterprise number RFC 5612 sets
/// aside for documentation.
const UNKNOWN_OID: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x01, 0x01];

fn atv(oid_last: u8, value: &str) -> Vec<u8> {
    let mut contents = tlv(0x06, &[0x55, 0x04, oid_last]);
    contents.extend(tlv(0x0c, value.as_bytes()));
    tlv(0x30, &contents)
}

/// The fields of the leaf, as DER, each one replaceable.
#[derive(Clone)]
struct Parts {
    version: Vec<u8>,
    serial: Vec<u8>,
    inner_algorithm: Vec<u8>,
    issuer: Vec<u8>,
    not_before: Vec<u8>,
    not_after: Vec<u8>,
    subject: Vec<u8>,
    spki: Vec<u8>,
    skid: Vec<u8>,
    unique_ids: Vec<u8>,
    extensions: Option<Vec<Vec<u8>>>,
    tbs_tail: Vec<u8>,
    tbs_form: Form,
    outer_algorithm: Vec<u8>,
    unused_bits: u8,
    certificate_tail: Vec<u8>,
    certificate_form: Form,
    after: Vec<u8>,
}

impl Parts {
    fn new(ca: &Certificate, spki: Vec<u8>, skid: Vec<u8>) -> Self {
        let mut subject = Vec::new();
        for (last, value) in [(0x06, "US"), (0x0a, "oxi-ssl"), (0x03, "leaf")] {
            let value = if last == 0x06 {
                let mut contents = tlv(0x06, &[0x55, 0x04, last]);
                contents.extend(tlv(0x13, value.as_bytes()));
                tlv(0x30, &contents)
            } else {
                atv(last, value)
            };
            subject.extend(tlv(0x31, &value));
        }
        Self {
            version: tlv(0xa0, &[0x02, 0x01, 0x02]),
            serial: vec![0x02, 0x02, 0x10, 0x01],
            inner_algorithm: algorithm_id(&ED25519_OID, false),
            issuer: ca.subject().to_der(),
            not_before: utc("260101000000Z"),
            not_after: utc("360101000000Z"),
            subject: tlv(0x30, &subject),
            spki,
            skid: skid.clone(),
            unique_ids: Vec::new(),
            extensions: Some(vec![extension(&SKID_OID, None, &tlv(0x04, &skid))]),
            tbs_tail: Vec::new(),
            tbs_form: Form::Minimal,
            outer_algorithm: algorithm_id(&ED25519_OID, false),
            unused_bits: 0,
            certificate_tail: Vec::new(),
            certificate_form: Form::Minimal,
            after: Vec::new(),
        }
    }

    fn tbs(&self) -> Vec<u8> {
        let mut validity = self.not_before.clone();
        validity.extend(&self.not_after);
        let mut contents = Vec::new();
        for field in [
            &self.version,
            &self.serial,
            &self.inner_algorithm,
            &self.issuer,
            &tlv(0x30, &validity),
            &self.subject,
            &self.spki,
            &self.unique_ids,
        ] {
            contents.extend(field);
        }
        if let Some(extensions) = &self.extensions {
            contents.extend(tlv(0xa3, &tlv(0x30, &extensions.concat())));
        }
        contents.extend(&self.tbs_tail);
        wrap(self.tbs_form, 0x30, &contents)
    }

    fn certificate(&self, key: &PrivateKey) -> Vec<u8> {
        let tbs = self.tbs();
        let PrivateKey::Ed25519(key) = key else {
            panic!("the CA key is Ed25519");
        };
        let mut bits = vec![self.unused_bits];
        bits.extend(key.sign(&tbs));
        let mut contents = tbs;
        contents.extend(&self.outer_algorithm);
        contents.extend(tlv(0x03, &bits));
        contents.extend(&self.certificate_tail);
        let mut out = wrap(self.certificate_form, 0x30, &contents);
        out.extend(&self.after);
        out
    }
}

/// One crafted case: its name, the change, the RFC or X.690 rule, and the
/// recorded verdicts of oxi-ssl, 4.1.1 and 3.5.10.
struct Case {
    name: &'static str,
    change: fn(&mut Parts),
    rule: &'static str,
    oxi: &'static str,
    v4: &'static str,
    v3: &'static str,
}

fn san_dns() -> Vec<u8> {
    tlv(0x30, &tlv(0x82, b"leaf.example"))
}

const CASES: &[Case] = &[
    Case {
        name: "control: unchanged",
        change: |_| {},
        rule: "-",
        oxi: "reads, verifies",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "Certificate length not minimal",
        change: |p| p.certificate_form = Form::LongLength,
        rule: "X.690 10.1: DER lengths are minimal",
        oxi: "refuses: Der(NonMinimalLength)",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "TBSCertificate length not minimal",
        change: |p| p.tbs_form = Form::LongLength,
        rule: "X.690 10.1",
        oxi: "refuses: Der(NonMinimalLength)",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "subject length not minimal",
        change: |p| {
            let contents = p.subject[2..].to_vec();
            p.subject = tlv_long(0x30, &contents);
        },
        rule: "X.690 10.1",
        oxi: "refuses: Der(NonMinimalLength)",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "Certificate length indefinite",
        change: |p| p.certificate_form = Form::Indefinite,
        rule: "X.690 10.1: DER uses the definite form",
        oxi: "refuses: Der(IndefiniteLength)",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "TBSCertificate length indefinite",
        change: |p| p.tbs_form = Form::Indefinite,
        rule: "X.690 10.1",
        oxi: "refuses: Der(IndefiniteLength)",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "serial negative (-1)",
        change: |p| p.serial = vec![0x02, 0x01, 0xff],
        rule: "RFC 5280 4.1.2.2: CAs MUST use a positive serial; users SHOULD handle negative ones gracefully",
        oxi: "reads, verifies",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "serial zero",
        change: |p| p.serial = vec![0x02, 0x01, 0x00],
        rule: "RFC 5280 4.1.2.2: positive",
        oxi: "reads, verifies",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "serial 21 octets",
        change: |p| {
            let mut serial = vec![0x02, 21, 0x01];
            serial.extend([0x02; 20]);
            p.serial = serial;
        },
        rule: "RFC 5280 4.1.2.2: CAs MUST NOT use more than 20 octets; users SHOULD handle 20",
        oxi: "reads, verifies",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "serial INTEGER not minimal",
        change: |p| p.serial = vec![0x02, 0x03, 0x00, 0x10, 0x01],
        rule: "X.690 8.3.2: INTEGER contents are minimal",
        oxi: "refuses: Der(InvalidInteger)",
        v4: "refuses (verify cannot load)",
        v3: "refuses (verify cannot load)",
    },
    Case {
        name: "multi-valued RDN, sorted",
        change: |p| {
            let mut set = atv(0x03, "b");
            set.extend(atv(0x0a, "a"));
            p.subject = tlv(0x30, &tlv(0x31, &set));
        },
        rule: "X.690 11.6: SET OF in ascending order",
        oxi: "reads, verifies",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "multi-valued RDN, unsorted",
        change: |p| {
            let mut set = atv(0x0a, "a");
            set.extend(atv(0x03, "b"));
            p.subject = tlv(0x30, &tlv(0x31, &set));
        },
        rule: "X.690 11.6",
        oxi: "refuses: Der(UnsortedSetOf)",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "empty subject, no SAN",
        change: |p| p.subject = vec![0x30, 0x00],
        rule: "RFC 5280 4.1.2.6: an empty subject needs a critical SAN (a CA requirement)",
        oxi: "reads, verifies",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "empty subject, critical SAN",
        change: |p| {
            p.subject = vec![0x30, 0x00];
            if let Some(list) = &mut p.extensions {
                list.push(extension(&SAN_OID, Some(true), &san_dns()));
            }
        },
        rule: "RFC 5280 4.1.2.6",
        oxi: "reads, verifies",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "empty subject, non-critical SAN",
        change: |p| {
            p.subject = vec![0x30, 0x00];
            if let Some(list) = &mut p.extensions {
                list.push(extension(&SAN_OID, None, &san_dns()));
            }
        },
        rule: "RFC 5280 4.2.1.6: the SAN MUST be critical when the subject is empty (a CA requirement)",
        oxi: "reads, verifies",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "v1 with extensions",
        change: |p| p.version = Vec::new(),
        rule: "RFC 5280 4.1.2.9: extensions only in v3",
        oxi: "refuses: FieldNotInVersion",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "v2 with extensions",
        change: |p| p.version = tlv(0xa0, &[0x02, 0x01, 0x01]),
        rule: "RFC 5280 4.1.2.9",
        oxi: "refuses: FieldNotInVersion",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "v1 with a unique identifier",
        change: |p| {
            p.version = Vec::new();
            p.extensions = None;
            p.unique_ids = vec![0x82, 0x02, 0x00, 0xaa];
        },
        rule: "RFC 5280 4.1.2.8: unique identifiers only in v2 and v3",
        oxi: "refuses: FieldNotInVersion",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "v2 with a unique identifier",
        change: |p| {
            p.version = tlv(0xa0, &[0x02, 0x01, 0x01]);
            p.extensions = None;
            p.unique_ids = vec![0x82, 0x02, 0x00, 0xaa];
        },
        rule: "RFC 5280 4.1.2.8",
        oxi: "reads, verifies",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "version v1 written out",
        change: |p| {
            p.version = tlv(0xa0, &[0x02, 0x01, 0x00]);
            p.extensions = None;
        },
        rule: "X.690 11.5: a DEFAULT value is left out",
        oxi: "refuses: ExplicitDefault",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "version 4",
        change: |p| p.version = tlv(0xa0, &[0x02, 0x01, 0x03]),
        rule: "RFC 5280 4.1.2.1: v1, v2 or v3",
        oxi: "refuses: UnsupportedVersion",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "duplicate extension",
        change: |p| {
            if let Some(list) = &mut p.extensions {
                let first = list[0].clone();
                list.push(first);
            }
        },
        rule: "RFC 5280 4.2: no more than one instance of an extension",
        oxi: "refuses: DuplicateExtension",
        v4: "refuses (verify error 20 unable to get local issuer certificate)",
        v3: "reads, verify error 20 unable to get local issuer certificate",
    },
    Case {
        name: "unknown critical extension",
        change: |p| {
            if let Some(list) = &mut p.extensions {
                list.push(extension(&UNKNOWN_OID, Some(true), &[0x05, 0x00]));
            }
        },
        rule: "RFC 5280 4.2: a certificate-using system MUST reject an unrecognized critical extension",
        oxi: "reads, verifies",
        v4: "reads, verify error 34 unhandled critical extension",
        v3: "reads, verify error 34 unhandled critical extension",
    },
    Case {
        name: "unknown non-critical extension",
        change: |p| {
            if let Some(list) = &mut p.extensions {
                list.push(extension(&UNKNOWN_OID, None, &[0x05, 0x00]));
            }
        },
        rule: "RFC 5280 4.2: an unrecognized non-critical extension MAY be ignored",
        oxi: "reads, verifies",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "critical FALSE written out",
        change: |p| {
            let skid = extension(&SKID_OID, Some(false), &tlv(0x04, &p.skid));
            if let Some(list) = &mut p.extensions {
                list[0] = skid;
            }
        },
        rule: "X.690 11.5",
        oxi: "refuses: ExplicitDefault",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "extensions present but empty",
        change: |p| p.extensions = Some(Vec::new()),
        rule: "RFC 5280 4.1: Extensions ::= SEQUENCE SIZE (1..MAX)",
        oxi: "refuses: InvalidValue",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "signatureAlgorithm differs from the TBS signature",
        change: |p| p.outer_algorithm = algorithm_id(&ED448_OID, false),
        rule: "RFC 5280 4.1.1.2: MUST be the same identifier",
        oxi: "reads, refuses signature: SignatureAlgorithmMismatch",
        v4: "reads, verify error 7 certificate signature failure",
        v3: "reads, verify error 7 certificate signature failure",
    },
    Case {
        name: "NULL parameters on Ed25519, both identifiers",
        change: |p| {
            p.inner_algorithm = algorithm_id(&ED25519_OID, true);
            p.outer_algorithm = algorithm_id(&ED25519_OID, true);
        },
        rule: "RFC 8410 3: parameters MUST be absent",
        oxi: "refuses: InvalidAlgorithmParameters",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "NULL parameters on the outer Ed25519 only",
        change: |p| p.outer_algorithm = algorithm_id(&ED25519_OID, true),
        rule: "RFC 8410 3, and RFC 5280 4.1.1.2",
        oxi: "refuses: InvalidAlgorithmParameters",
        v4: "reads, verify error 7 certificate signature failure",
        v3: "reads, verify error 7 certificate signature failure",
    },
    Case {
        name: "trailing byte after the Certificate",
        change: |p| p.after = vec![0x00],
        rule: "X.690: one Certificate is the whole encoding",
        oxi: "refuses: Der(TrailingData)",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "trailing element inside the Certificate",
        change: |p| p.certificate_tail = vec![0x05, 0x00],
        rule: "RFC 5280 4.1: Certificate has three fields",
        oxi: "refuses: Der(TrailingData)",
        v4: "refuses (verify cannot load)",
        v3: "refuses (verify cannot load)",
    },
    Case {
        name: "trailing element inside the TBSCertificate",
        change: |p| p.tbs_tail = vec![0x05, 0x00],
        rule: "RFC 5280 4.1: no field follows extensions",
        oxi: "refuses: Der(TrailingData)",
        v4: "refuses (verify cannot load)",
        v3: "refuses (verify cannot load)",
    },
    Case {
        name: "signature BIT STRING with an unused bit",
        change: |p| p.unused_bits = 1,
        rule: "RFC 8410 6: the signature is whole octets; X.690 11.2.1: unused bits are zero",
        oxi: "refuses: Der(InvalidBitString)",
        v4: "reads, verify error 7 certificate signature failure",
        v3: "reads, verify error 7 certificate signature failure",
    },
    Case {
        name: "notAfter UTCTime 491231235959Z (2049)",
        change: |p| p.not_after = utc("491231235959Z"),
        rule: "RFC 5280 4.1.2.5.1: YY below 50 is 20YY",
        oxi: "reads, verifies",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "notAfter GeneralizedTime 2049",
        change: |p| p.not_after = generalized("20491231235959Z"),
        rule: "RFC 5280 4.1.2.5: CAs MUST use UTCTime through 2049; applications MUST process either",
        oxi: "reads, verifies",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "notAfter GeneralizedTime 2050",
        change: |p| p.not_after = generalized("20500101000000Z"),
        rule: "RFC 5280 4.1.2.5: GeneralizedTime from 2050",
        oxi: "reads, verifies",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "notBefore UTCTime 500101000000Z (1950)",
        change: |p| p.not_before = utc("500101000000Z"),
        rule: "RFC 5280 4.1.2.5.1: YY of 50 or more is 19YY",
        oxi: "reads, verifies",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "notBefore GeneralizedTime 1949",
        change: |p| p.not_before = generalized("19491231235959Z"),
        rule: "RFC 5280 4.1.2.5",
        oxi: "reads, verifies",
        v4: "reads, verifies",
        v3: "reads, verifies",
    },
    Case {
        name: "UTCTime without seconds",
        change: |p| p.not_after = utc("3601010000Z"),
        rule: "RFC 5280 4.1.2.5.1: MUST include seconds",
        oxi: "refuses: Der(InvalidTime)",
        v4: "refuses (verify cannot load)",
        v3: "refuses (verify cannot load)",
    },
    Case {
        name: "UTCTime with an offset",
        change: |p| p.not_after = utc("360101000000+0000"),
        rule: "RFC 5280 4.1.2.5.1: MUST be Zulu",
        oxi: "refuses: Der(InvalidTime)",
        v4: "reads, verify error 14 format error in certificate's notAfter field",
        v3: "reads, verify error 14 format error in certificate's notAfter field",
    },
    Case {
        name: "GeneralizedTime with a fraction",
        change: |p| p.not_after = generalized("20500101000000.5Z"),
        rule: "RFC 5280 4.1.2.5.2: MUST NOT include fractional seconds",
        oxi: "refuses: Der(InvalidTime)",
        v4: "reads, verify error 14 format error in certificate's notAfter field",
        v3: "reads, verify error 14 format error in certificate's notAfter field",
    },
    Case {
        name: "GeneralizedTime without Z",
        change: |p| p.not_after = generalized("20500101000000"),
        rule: "RFC 5280 4.1.2.5.2: MUST be Zulu",
        oxi: "refuses: Der(InvalidTime)",
        v4: "refuses (verify cannot load)",
        v3: "refuses (verify cannot load)",
    },
];

fn run(oracle: &Oracle, dir: &Path, args: &[&str]) -> Output {
    oracle
        .command()
        .args(args)
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()))
}

fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
}

fn scratch(oracle: &Oracle) -> PathBuf {
    let (major, minor, patch) = oracle.release;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("x509_strictness")
        .join(format!("{major}.{minor}.{patch}"));
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

/// oxi-ssl's verdict: `reads, verifies`, `reads, refuses signature:
/// <error>`, or `refuses: <error>`.
fn oxi_verdict(der: &[u8], ca: &Certificate) -> String {
    match Certificate::from_der(der) {
        Err(err) => format!("refuses: {err:?}"),
        Ok(cert) => match cert.verify_issued_by(ca) {
            Ok(()) => "reads, verifies".into(),
            Err(err) => format!("reads, refuses signature: {err:?}"),
        },
    }
}

/// The `verify` error, as `error N` and its text, from the oracle's output.
fn verify_error(output: &Output) -> String {
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    text.lines()
        .find_map(|line| {
            let rest = line.strip_prefix("error ")?;
            let (number, rest) = rest.split_once(' ')?;
            let reason = rest.split_once(": ").map_or(rest, |(_, reason)| reason);
            number
                .parse::<u32>()
                .ok()
                .map(|number| format!("error {number} {reason}"))
        })
        .unwrap_or_else(|| "cannot load".into())
}

/// The oracle's verdict: `reads, verifies`, `reads, verify <error>`, or
/// `refuses`, with the verify verdict after a refusal to read when `verify`
/// reads the PEM form all the same.
fn oracle_verdict(oracle: &Oracle, dir: &Path, der: &[u8]) -> String {
    write(&dir.join("case.der"), der);
    write(
        &dir.join("case.pem"),
        pem::encode("CERTIFICATE", der).as_bytes(),
    );
    let parse = run(
        oracle,
        dir,
        &[
            "x509", "-inform", "DER", "-in", "case.der", "-noout", "-text",
        ],
    );
    let verify = run(oracle, dir, &["verify", "-CAfile", "ca.pem", "case.pem"]);
    let verify = if verify.status.success() {
        "verifies".to_string()
    } else {
        format!("verify {}", verify_error(&verify))
    };
    if parse.status.success() {
        format!("reads, {verify}")
    } else {
        format!("refuses ({verify})")
    }
}

fn validity() -> Validity {
    Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
        DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
    )
}

#[test]
fn crafted_certificates_read_as_recorded() {
    let key_file = vectors_dir().join("oracle/4.1.1/keys/ED25519/priv.pem");
    let key = PrivateKey::from_pem(&fs::read(&key_file).expect("key")).expect("key");
    let public = key.public_key();
    let ca_name = Name::from_attributes([
        (attribute::COUNTRY, AttributeValue::Printable("US".into())),
        (
            attribute::ORGANIZATION,
            AttributeValue::Utf8("oxi-ssl".into()),
        ),
        (
            attribute::COMMON_NAME,
            AttributeValue::Utf8("strictness-ca".into()),
        ),
    ]);
    let algorithm = Algorithm::for_key(public.algorithm(), None).expect("Ed25519");
    let ca = CertificateBuilder::new(
        SerialNumber::from(1),
        ca_name.clone(),
        validity(),
        ca_name,
        &public,
    )
    .extension(Extension::from_value(
        true,
        &BasicConstraints {
            ca: true,
            path_len_constraint: None,
        },
    ))
    .extension(Extension::from_value(
        true,
        &KeyUsage::new(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN).expect("usage"),
    ))
    .sign_deterministic(&key, algorithm)
    .expect("CA");
    let skid = SubjectKeyIdentifier::from_public_key(&public)
        .expect("SKID")
        .0;

    let mut mismatches = Vec::new();
    let all = oracles();
    let dirs: Vec<PathBuf> = all.iter().map(scratch).collect();
    for dir in &dirs {
        write(&dir.join("ca.pem"), ca.to_pem().as_bytes());
    }
    println!("| Case | Rule | oxi-ssl | 4.1.1 | 3.5.10 |");
    println!("|---|---|---|---|---|");
    for case in CASES {
        let mut parts = Parts::new(&ca, public.to_der(), skid.clone());
        (case.change)(&mut parts);
        let der = parts.certificate(&key);
        let oxi = oxi_verdict(&der, &ca);
        if oxi != case.oxi {
            mismatches.push(format!(
                "{}: oxi-ssl {oxi:?}, recorded {:?}",
                case.name, case.oxi
            ));
        }
        let mut columns = [String::new(), String::new()];
        for (oracle, dir) in all.iter().zip(&dirs) {
            let verdict = oracle_verdict(oracle, dir, &der);
            let recorded = match oracle.release {
                (4, 1, 1) => Some((0, case.v4)),
                (3, 5, 10) => Some((1, case.v3)),
                _ => None,
            };
            match recorded {
                Some((column, recorded)) => {
                    if verdict != recorded {
                        mismatches.push(format!(
                            "{}: {} {verdict:?}, recorded {recorded:?}",
                            case.name, oracle.version
                        ));
                    }
                    columns[column] = verdict;
                }
                None => eprintln!("{} {}: {verdict}", oracle.version, case.name),
            }
        }
        println!(
            "| {} | {} | {oxi} | {} | {} |",
            case.name, case.rule, columns[0], columns[1]
        );
    }
    if all.is_empty() {
        eprintln!(
            "SKIP crafted_certificates_read_as_recorded: no openssl oracle; oxi-ssl verdicts only"
        );
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}
