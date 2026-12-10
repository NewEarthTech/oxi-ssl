//! `asn1parse` and `passwd` over the input.
//!
//! `asn1parse` walks the input as BER with every way of printing it: with
//! indents and dumps, dug into at its second byte, as base64, as PEM, and
//! as a certificate, CRL, and CMS message for `-item`. Its own header
//! reader, not oxi-ssl-asn1's DER reader, reads what it prints, so it needs
//! a target of its own.
//!
//! `asn1parse-oid` reads the input up to its first NUL as an `-oid` file
//! and prints the rest as BER with the names it added.
//!
//! `rehash` reads the input up to its first NUL as a name in a folder, as
//! a link's name, and the rest as a file's text, which must hold one
//! certificate or CRL in PEM.
//!
//! `passwd` reads a salt and password lines: the input up to its first NUL
//! is the salt, the rest standard input, of which the first eight lines
//! are hashed with each scheme. A salt that names more than 5,000
//! SHA-crypt rounds, which the input could set to a billion, is given to
//! the MD5 schemes only.

use oxi_ssl_cli::Io;

use super::Outcome;

/// The `asn1parse` command lines the input is read with, on stdin.
const ASN1PARSE: [&[&str]; 7] = [
    &["asn1parse", "-inform", "DER", "-i", "-dump"],
    &[
        "asn1parse",
        "-inform",
        "DER",
        "-dlimit",
        "5",
        "-strparse",
        "2",
    ],
    &["asn1parse", "-inform", "B64", "-i"],
    &["asn1parse", "-in", "-"],
    &["asn1parse", "-inform", "DER", "-item", "X509"],
    &["asn1parse", "-inform", "DER", "-item", "X509_CRL"],
    &["asn1parse", "-inform", "DER", "-item", "CMS_ContentInfo"],
];

/// The schemes `passwd` hashes with.
const SCHEMES: [&str; 5] = ["-1", "-apr1", "-aixmd5", "-5", "-6"];

/// The most password lines one input hashes.
const MAX_LINES: usize = 8;

/// The most SHA-crypt rounds one input runs.
const MAX_ROUNDS: u64 = 5_000;

/// Runs one command in process, `stdin` its standard input, and drops
/// what it writes.
pub(crate) fn run_command(args: &[&str], mut stdin: &[u8]) {
    let args: Vec<Vec<u8>> = args.iter().map(|arg| arg.as_bytes().to_vec()).collect();
    let _ = oxi_ssl_cli::commands::dispatch(
        &args,
        &mut Io {
            stdin: oxi_ssl_cli::Stdin::new(&mut stdin),
            stdout: &mut std::io::sink(),
            stderr: &mut std::io::sink(),
        },
    );
}

pub(crate) fn asn1parse(input: &[u8]) -> Outcome {
    for args in ASN1PARSE {
        run_command(args, input);
    }
    Outcome::Accepted
}

/// The input cut at its first NUL, or all of it second when it has none.
fn split_at_nul(input: &[u8]) -> (&[u8], &[u8]) {
    match input.iter().position(|&byte| byte == 0) {
        Some(nul) => (&input[..nul], &input[nul + 1..]),
        None => (&[][..], input),
    }
}

pub(crate) fn asn1parse_oid(input: &[u8]) -> Outcome {
    let (oids, data) = split_at_nul(input);
    let _ = oxi_ssl_cli::commands::print_with_oids(oids, data);
    Outcome::Accepted
}

/// `-oid` files whose names show up in the BER after them.
pub(crate) fn asn1parse_oid_seeds() -> Vec<Vec<u8>> {
    let object = |contents: &[u8]| [&[0x06, contents.len() as u8][..], contents].concat();
    let sequence = |items: &[u8]| [&[0x30, items.len() as u8][..], items].concat();
    let data = sequence(
        &[
            object(&[0x2a, 3, 4]),
            object(&[0x88, 0x37, 1]),
            object(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1]),
            object(&[0x2a, 0, 3]),
            object(&[[0x2a, 0x84].as_slice(), &[0x80; 17], &[0]].concat()),
        ]
        .concat(),
    );
    [
        &b"1.2.3.4 sn ln\n2.999.1\tshort\tlong name\n"[..],
        b"1.2.03.4. a b\n1.2.3.5 a c\n",
        b"1.2.3.4\n2.999.1 x\n",
        b"0.39 x y\n2.999 z w\n# end\n1.2.3.4 q r\n",
        b"1.2..3 e f\n1.2.340282366920938463463374607431768211456 big Big Arc\n",
    ]
    .iter()
    .map(|oids| [*oids, &[0], &data].concat())
    .collect()
}

pub(crate) fn rehash(input: &[u8]) -> Outcome {
    let (name, text) = split_at_nul(input);
    match oxi_ssl_cli::commands::read_entry(name, text) {
        (None, None) => Outcome::Rejected,
        _ => Outcome::Accepted,
    }
}

/// Link names of each kind, each before a certificate.
pub(crate) fn rehash_seeds() -> Vec<Vec<u8>> {
    [
        &b"c974488b.0"[..],
        b"ABCDEF01.r3",
        b"00000001.-1",
        b"00000001.123456789012",
        b"00000002.",
        b"0000000g.0",
        b"x.pem",
    ]
    .iter()
    .map(|name| [*name, &[0], CERTIFICATE].concat())
    .collect()
}

/// A certificate in PEM, with a private key block of each label the
/// filter checks before it.
const CERTIFICATE: &[u8] = b"-----BEGIN RSA PRIVATE KEY-----\n\
Proc-Type: 4,ENCRYPTED\n\
DEK-Info: AES-128-CBC,00000000000000000000000000000000\n\
\n\
AAAA\n\
-----END RSA PRIVATE KEY-----\n\
-----BEGIN CERTIFICATE-----\n\
MIIBTDCB/6ADAgECAgEBMAUGAytlcDAuMQswCQYDVQQGEwJVUzEQMA4GA1UECgwH\n\
b3hpLXNzbDENMAsGA1UEAwwEcm9vdDAeFw0yNjAxMDEwMDAwMDBaFw0zNjAxMDEw\n\
MDAwMDBaMC4xCzAJBgNVBAYTAlVTMRAwDgYDVQQKDAdveGktc3NsMQ0wCwYDVQQD\n\
DARyb290MCowBQYDK2VwAyEAd3bocLkzVPKgskwj8qNsxOgOIjIYwbl5Jv3QGDlq\n\
K5ujQjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQW\n\
BBSQez8s2vM9R5o0tf6qkmSqtfWFLDAFBgMrZXADQQAFkPCeKHiPeEbDXvi2uZBl\n\
8HQuTF04oROj8nXxaQYKeQ2NlbBDyEGhfjDT11B7yfeu6dusEwDvEpxi9gynWSUH\n\
-----END CERTIFICATE-----\n";

pub(crate) fn passwd(input: &[u8]) -> Outcome {
    let (salt, lines) = match input.iter().position(|&byte| byte == 0) {
        Some(nul) => (&input[..nul], &input[nul + 1..]),
        None => (input, &[][..]),
    };
    let Ok(salt) = std::str::from_utf8(salt) else {
        return Outcome::Rejected;
    };
    let end = lines
        .iter()
        .enumerate()
        .filter(|(_, byte)| **byte == b'\n')
        .nth(MAX_LINES - 1)
        .map_or(lines.len(), |(at, _)| at + 1);
    let lines = &lines[..end];
    let costly = costly_rounds(salt.as_bytes());
    for scheme in SCHEMES {
        if costly && matches!(scheme, "-5" | "-6") {
            continue;
        }
        run_command(
            &["passwd", scheme, "-salt", salt, "-stdin", "-table"],
            lines,
        );
    }
    Outcome::Accepted
}

/// Whether the salt names more than [`MAX_ROUNDS`] SHA-crypt rounds: the
/// count C's `strtoul` reads after `rounds=`, white space, a sign, and
/// digits. A count with no digits reads as zero, a negative one wraps to
/// the largest unless it is zero, and one past 64 bits is the largest.
fn costly_rounds(salt: &[u8]) -> bool {
    let Some(count) = salt.strip_prefix(b"rounds=") else {
        return false;
    };
    let start = count
        .iter()
        .position(|byte| !b" \t\n\x0b\x0c\r".contains(byte))
        .unwrap_or(count.len());
    let count = &count[start..];
    let (negative, count) = match count.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, count),
    };
    let value = count
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .try_fold(0u64, |value, &digit| {
            value.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
        });
    match value {
        None => true,
        Some(0) => false,
        Some(value) => negative || value > MAX_ROUNDS,
    }
}

/// Salts of each kind with a few lines, long and with NULs among them.
pub(crate) fn passwd_seeds() -> Vec<Vec<u8>> {
    let mut long = vec![b'b'; 300];
    long.extend_from_slice(b"\nc\n");
    [
        &b"ab\0pw\n"[..],
        b"xxxxxxxx\0password\n\nlast",
        b"saltstring\0Hello world!\n",
        b"rounds=1000$abc\0pw\n",
        b"\0a\0b\nc\nd\n",
        b"$1$ab\0a\r\nb",
    ]
    .iter()
    .map(|seed| seed.to_vec())
    .chain([[&b"0123456789abcdefg\0"[..], &long].concat()])
    .collect()
}
