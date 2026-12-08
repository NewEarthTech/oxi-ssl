//! `asn1parse` and `passwd` over the input.
//!
//! `asn1parse` walks the input as BER with every way of printing it: with
//! indents and dumps, dug into at its second byte, as base64, as PEM, and
//! as a certificate, CRL, and CMS message for `-item`. Its own header
//! reader, not oxi-ssl-asn1's DER reader, reads what it prints, so it needs
//! a target of its own.
//!
//! `passwd` reads a salt and password lines: the input up to its first NUL
//! is the salt, the rest standard input, of which the first eight lines
//! are hashed with each scheme. A salt that names SHA-crypt's rounds,
//! which the input could set to a billion, is given to the MD5 schemes
//! only.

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

fn run_command(args: &[&str], mut stdin: &[u8]) {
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
    let rounds = salt.starts_with("rounds=");
    for scheme in SCHEMES {
        if rounds && matches!(scheme, "-5" | "-6") {
            continue;
        }
        run_command(
            &["passwd", scheme, "-salt", salt, "-stdin", "-table"],
            lines,
        );
    }
    Outcome::Accepted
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
