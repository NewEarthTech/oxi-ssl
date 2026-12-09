//! The URLs the HTTP clients read (`oxi_ssl_cli::http::Url::parse`): `ocsp
//! -url`, a CRL distribution point, an AIA OCSP URI, and a redirection's
//! `Location`. Whatever it takes is written into a GET request's head, as
//! `verify -crl_download` sends one, directly and through a proxy, and the
//! head must be refused or hold no CR, LF or NUL beyond its own line ends,
//! so no URL can add a header or a request of its own.
//!
//! The seeds are hand-made URLs under `corpus/url/`.

use oxi_ssl_cli::http::{Url, get_head};

use super::Outcome;

pub(crate) fn run(input: &[u8]) -> Outcome {
    let Some(url) = Url::parse(input) else {
        return Outcome::Rejected;
    };
    for proxied in [false, true] {
        let Ok(head) = get_head(&url, proxied) else {
            continue;
        };
        let Some(lines) = head.strip_suffix(b"\r\n\r\n") else {
            return Outcome::Mismatch("a head without its blank line".into());
        };
        let lines: Vec<&[u8]> = lines.split(|&byte| byte == b'\n').collect();
        let [request, host] = lines.as_slice() else {
            return Outcome::Mismatch(format!("a head of {} lines", lines.len()));
        };
        let request = request.strip_suffix(b"\r").unwrap_or(request);
        if [request, *host]
            .iter()
            .any(|line| line.iter().any(|&byte| byte == b'\r' || byte == 0))
        {
            return Outcome::Mismatch("a CR or NUL inside a line of the head".into());
        }
        if !request.starts_with(b"GET ") || !host.starts_with(b"Host: ") {
            return Outcome::Mismatch("a head that is not one GET and one Host".into());
        }
    }
    Outcome::Accepted
}
