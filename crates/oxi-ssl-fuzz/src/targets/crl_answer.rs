//! What `verify -crl_download` reads from a CRL distribution point
//! (`oxi_ssl_cli::http::read_answer`): the status line and headers under
//! the client's line limit, the `Content-Type` and `Content-Length`
//! checked, then one DER element under the cap, or a redirection's
//! `Location`. What it takes is one whole element of at most that many
//! bytes, which reads the same again, and which the command then reads as
//! a CRL.
//!
//! The seeds are each CRL fixture sent as a distribution point sends it,
//! redirections, and answers the client refuses.

use oxi_ssl_cli::http::{Answer, Lines, read_answer};
use oxi_ssl_x509::CertificateRevocationList;

use super::{Outcome, round_trip};

/// The cap the target reads under: the fuzzer's inputs are smaller than
/// the command's 32 MiB.
const MAX: usize = 1 << 16;

pub(crate) fn run(input: &[u8]) -> Outcome {
    let der = match read_answer(&mut &input[..], MAX) {
        Err(_) => return Outcome::Rejected,
        Ok(Answer::Moved(location)) if location.is_empty() => {
            return Outcome::Mismatch("an empty Location".into());
        }
        Ok(Answer::Moved(_)) => return Outcome::Accepted,
        Ok(Answer::Body(der)) => der,
    };
    if der.len() > MAX {
        return Outcome::Mismatch(format!("took {} bytes of DER", der.len()));
    }
    let Ok(Some(again)) = Lines::new(der.as_slice()).der(MAX) else {
        return Outcome::Mismatch("what it took is no whole element".into());
    };
    let read = round_trip("element", &der, &again);
    if read != Outcome::Accepted {
        return read;
    }
    let _ = CertificateRevocationList::from_der(&der);
    Outcome::Accepted
}

/// Each CRL fixture behind a `200`, and a redirection, a text answer, a
/// length that does not match, and a header past the line limit.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../oxi-ssl-conformance/vectors/oracle/4.1.1/x509-crl/crl"
    );
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .flat_map(|family| {
            std::fs::read_dir(family.path())
                .into_iter()
                .flatten()
                .flatten()
        })
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "der"))
        .collect();
    names.sort();
    let head = |der: &[u8]| {
        format!(
            "HTTP/1.0 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {}\r\n\r\n",
            der.len()
        )
        .into_bytes()
    };
    let mut seeds: Vec<Vec<u8>> = names
        .into_iter()
        .filter_map(|path| std::fs::read(path).ok())
        .map(|der| [head(&der), der].concat())
        .collect();
    let null = b"\x30\x00";
    seeds.push(b"HTTP/1.0 302 Found\r\nLocation: http://a.example/b.crl\r\n\r\n".to_vec());
    seeds.push(
        [
            &b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"[..],
            null,
        ]
        .concat(),
    );
    seeds.push([&b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\n"[..], null].concat());
    let mut long = b"HTTP/1.0 200 OK\nX: ".to_vec();
    long.extend(std::iter::repeat_n(b'a', 8185));
    long.extend_from_slice(b"\n\n");
    long.extend_from_slice(null);
    seeds.push(long);
    seeds
}
