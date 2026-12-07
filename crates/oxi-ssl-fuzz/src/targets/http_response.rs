//! What `ocsp -url` reads from a responder
//! (`oxi_ssl_cli::http::read_response`): the status line and headers under
//! the client's line limit, every `Content-Type` and `Content-Length`
//! checked, then one DER element under the response cap. What it takes is one whole element of
//! at most that many bytes, which reads the same again, and which the
//! client then reads as an OCSPResponse, its basic response as far as it
//! goes.
//!
//! The seeds are each fixture response sent as both oracles' responders
//! send it, and replies the client refuses or reads oddly.

use oxi_ssl_cli::http::{Lines, MAX_RESPONSE, read_response};
use oxi_ssl_ocsp::OcspResponse;

use super::{Outcome, round_trip};

pub(crate) fn run(input: &[u8]) -> Outcome {
    let Ok(der) = read_response(&mut &input[..]) else {
        return Outcome::Rejected;
    };
    if der.len() > MAX_RESPONSE {
        return Outcome::Mismatch(format!("took {} bytes of DER", der.len()));
    }
    let again = Lines::new(der.as_slice()).der(MAX_RESPONSE);
    let Ok(Some(again)) = again else {
        return Outcome::Mismatch("what it took is no whole element".into());
    };
    let read = round_trip("element", &der, &again);
    if read != Outcome::Accepted {
        return read;
    }
    if let Ok(response) = OcspResponse::from_der(&der) {
        let _ = response.basic();
        let _ = oxi_ssl_ocsp::print_response(&response);
    }
    Outcome::Accepted
}

/// Each fixture response behind the head both oracles' responders write,
/// and replies with a header past the line limit, two of each checked
/// header, a chunked body, and headers the stream ends in.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../oxi-ssl-conformance/vectors/oracle/4.1.1/ocsp/responses"
    );
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "der"))
        .collect();
    names.sort();
    let head = |der: &[u8]| {
        format!(
            "HTTP/1.0 200 OK\r\nContent-type: application/ocsp-response\r\nContent-Length: {}\r\n\r\n",
            der.len()
        )
        .into_bytes()
    };
    let mut seeds = Vec::new();
    for path in names {
        let Ok(der) = std::fs::read(&path) else {
            continue;
        };
        seeds.push([head(&der), der].concat());
    }
    let ok = b"\x30\x03\x0a\x01\x01";
    let mut long = b"HTTP/1.1 200 OK\nContent-Type: application/ocsp-response\nX: ".to_vec();
    long.extend(std::iter::repeat_n(b'a', 8185));
    long.extend_from_slice(b"\n\n");
    long.extend_from_slice(ok);
    seeds.push(long);
    for twice in [
        "Content-Type: application/ocsp-response\r\nContent-Type: text/plain\r\n",
        "Content-Type: application/ocsp-response\r\nContent-Length: 5\r\nContent-Length: 6\r\n",
        "Content-Type: application/ocsp-response\r\nTransfer-Encoding: chunked\r\n",
    ] {
        seeds.push(
            [
                b"HTTP/1.0 200 OK\r\n".as_slice(),
                twice.as_bytes(),
                b"\r\n",
                ok,
            ]
            .concat(),
        );
    }
    seeds.push(b"HTTP/1.0 200 OK\r\nContent-Type: application/ocsp-response\r\nX: y".to_vec());
    seeds
}
