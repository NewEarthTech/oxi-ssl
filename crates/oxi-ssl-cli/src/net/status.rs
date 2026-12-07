//! OCSP stapling in the two commands (docs/research/cli-s-client-server.md):
//! what `s_client -status` prints of the responses a server stapled, the
//! check `-ocsp_check_leaf` and `-ocsp_check_all` make of them, and the
//! stapler behind `s_server -status_file`, `-status`, `-status_url`,
//! `-status_timeout`, `-status_all` and `-status_verbose`, which reads a
//! response from a file or asks the responder over HTTP for each
//! handshake, as OpenSSL 4.1.1's certificate status callbacks do.

use std::sync::Mutex;
use std::time::Duration;

use oxi_ssl::hash::Algorithm as Digest;
use oxi_ssl::ocsp::{
    CertId, OcspResponse, RequestBuilder, ResponseStatus, Status, StatusCheck, VerifyOptions,
};
use oxi_ssl::tls::{OcspStapler, ProtocolVersion};
use oxi_ssl::x509::{AuthorityInfoAccess, Certificate, GeneralName, TrustStore};

use crate::commands::ocsp::response_text;
use crate::http::{Post, Url};

/// The rule between and around the responses `s_client` prints.
const RULE: &str = "======================================\n";

/// What `s_client -status` prints once the handshake is done, as 4.1.1
/// prints it: in TLS 1.3 the count of stapled responses and each in its
/// rules, in TLS 1.2 the one response; each response as `ocsp
/// -resp_text` prints it, followed by an empty line.
pub fn client_block(version: Option<ProtocolVersion>, responses: &[Option<Vec<u8>>]) -> Vec<u8> {
    let stapled: Vec<&[u8]> = responses.iter().flatten().map(Vec::as_slice).collect();
    let mut out = Vec::new();
    match (version, stapled.is_empty()) {
        (Some(ProtocolVersion::Tls13), true) => {
            out.extend_from_slice(b"OCSP responses: no responses sent\n");
        }
        (Some(ProtocolVersion::Tls13), false) => {
            out.extend_from_slice(
                format!("OCSP responses: number of responses: {}\n", stapled.len()).as_bytes(),
            );
        }
        (_, true) => out.extend_from_slice(b"OCSP response: no OCSP response received\n"),
        (_, false) => out.extend_from_slice(b"OCSP response: \n"),
    }
    for (index, der) in stapled.into_iter().enumerate() {
        if index > 0 {
            out.push(b'\n');
        }
        out.extend_from_slice(RULE.as_bytes());
        out.extend(stapled_text(der));
        out.push(b'\n');
        out.extend_from_slice(RULE.as_bytes());
    }
    out
}

/// One stapled response as text: `ocsp -resp_text`'s, or, for bytes that
/// are no OCSP response, OpenSSL's `response parse error` line and the
/// bytes in hex.
fn stapled_text(der: &[u8]) -> Vec<u8> {
    match OcspResponse::from_der(der) {
        Ok(response) => response_text(&response),
        Err(_) => {
            let mut out = b"response parse error\n".to_vec();
            out.extend(hex_dump(der));
            out
        }
    }
}

/// Bytes as OpenSSL's `BIO_dump_indent` prints them, four spaces in:
/// offset, sixteen bytes in hex with a dash after the eighth, and the
/// bytes as text, dots for those not printable.
fn hex_dump(bytes: &[u8]) -> Vec<u8> {
    let mut out = String::new();
    for (row, chunk) in bytes.chunks(16).enumerate() {
        out.push_str(&format!("    {:04x} - ", row * 16));
        for column in 0..16 {
            match chunk.get(column) {
                Some(byte) => {
                    let separator = if column == 7 && chunk.len() > 8 {
                        '-'
                    } else {
                        ' '
                    };
                    out.push_str(&format!("{byte:02x}{separator}"));
                }
                None => out.push_str("   "),
            }
        }
        out.push_str("  ");
        for &byte in chunk {
            out.push(if (b' '..=b'~').contains(&byte) {
                char::from(byte)
            } else {
                '.'
            });
        }
        out.push('\n');
    }
    out.into_bytes()
}

/// Which certificates `-ocsp_check_leaf` and `-ocsp_check_all` require a
/// good status for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Required {
    /// The end-entity certificate.
    Leaf,
    /// Every certificate of the path but the trust anchor.
    All,
}

/// Whether the response stapled for `path[depth]`, issued by
/// `path[depth + 1]`, is a verified OCSP response that gives it a good
/// status at `time`, as `-ocsp_check_leaf` requires: OpenSSL's error 74,
/// `OCSP verification failed`, otherwise. The responder is verified
/// against `store`, the peer's certificates standing in as intermediates.
pub fn good_status(
    path: &[Certificate],
    depth: usize,
    stapled: Option<&[u8]>,
    store: &TrustStore,
    time: oxi_ssl::asn1::DateTime,
) -> bool {
    let (Some(certificate), Some(issuer), Some(der)) =
        (path.get(depth), path.get(depth + 1), stapled)
    else {
        return false;
    };
    let Ok(response) = OcspResponse::from_der(der) else {
        return false;
    };
    if response.status() != ResponseStatus::Successful {
        return false;
    }
    let Ok(basic) = response.basic() else {
        return false;
    };
    let mut options = VerifyOptions::new(time);
    options.other_certificates = path;
    let Ok(verified) = basic.verify(store, &options) else {
        return false;
    };
    // The response names the certificate under its own hash.
    basic.responses().iter().any(|single| {
        single
            .cert_id()
            .digest()
            .and_then(|digest| CertId::for_certificate(digest, certificate, issuer).ok())
            .is_some_and(|id| {
                matches!(
                    verified.status(&id, &StatusCheck::new(time)),
                    Ok(Status::Good)
                )
            })
    })
}

/// Where `s_server` takes the responses it staples from.
pub enum Source {
    /// `-status_file`: the DER responses, read anew for each handshake,
    /// the first for the end-entity certificate, the next for the
    /// certificate above it under `-status_all`.
    Files(Vec<Vec<u8>>),
    /// `-status`: the responder each certificate's authority information
    /// access names, or `-status_url`'s, asked over HTTP within
    /// `-status_timeout`.
    Responder {
        /// `-status_url`, for a certificate that names no responder.
        fallback: Option<Url>,
        /// `-status_timeout`: how long connecting and the exchange may
        /// take; for ever without it, as in the oracles.
        timeout: Option<Duration>,
    },
}

/// `s_server`'s stapler. What it says goes to stderr once the handshake
/// is over, as the command prints nothing during one.
pub struct Stapler {
    source: Source,
    /// `-status_all`: a response for every certificate of the chain, in
    /// TLS 1.3.
    all: bool,
    /// `-status_verbose`.
    verbose: bool,
    /// The certificates a certificate's issuer is looked up among: the
    /// server's chain, then the trust store.
    issuers: Vec<Certificate>,
    lines: Mutex<Vec<Vec<u8>>>,
}

impl Stapler {
    /// A stapler from `source`, whose fetches look up issuers among the
    /// chain and `store`.
    pub fn new(source: Source, all: bool, verbose: bool, store: &TrustStore) -> Self {
        Self {
            source,
            all,
            verbose,
            issuers: store.certificates().cloned().collect(),
            lines: Mutex::new(Vec::new()),
        }
    }

    /// What the stapler said during the last handshake, which it no longer
    /// holds.
    pub fn take_lines(&self) -> Vec<Vec<u8>> {
        self.lines
            .lock()
            .map(|mut lines| std::mem::take(&mut *lines))
            .unwrap_or_default()
    }

    fn say(&self, line: impl Into<Vec<u8>>) {
        if let Ok(mut lines) = self.lines.lock() {
            lines.push(line.into());
        }
    }

    /// The responses for `chain`, saying why one is missing: in file
    /// mode every file's, or none at all when one does not read, which
    /// 4.1.1 counts as -1 responses; otherwise one per certificate it asks
    /// about, the end-entity's alone unless `-status_all`.
    fn responses(&self, chain: &[Certificate]) -> Option<Vec<Option<Vec<u8>>>> {
        match &self.source {
            Source::Files(files) => files
                .iter()
                .map(|name| self.read_file(name).map(Some))
                .collect(),
            Source::Responder { fallback, timeout } => {
                let count = if self.all { chain.len() } else { 1 };
                Some(
                    (0..count)
                        .map(|index| self.ask_responder(chain, index, fallback.as_ref(), *timeout))
                        .collect(),
                )
            }
        }
    }

    fn read_file(&self, name: &[u8]) -> Option<Vec<u8>> {
        let shown = String::from_utf8_lossy(name);
        let bytes = match std::fs::read(crate::opts::path(name)) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.say(format!(
                    "Can't open \"{shown}\" for reading, {}",
                    crate::commands::strerror(&error)
                ));
                self.say(format!(
                    "cert_status: Cannot open OCSP response file {shown}"
                ));
                return None;
            }
        };
        if OcspResponse::from_der(&bytes).is_err() {
            self.say(format!(
                "cert_status: Error reading OCSP response from file {shown}"
            ));
            return None;
        }
        Some(bytes)
    }

    fn ask_responder(
        &self,
        chain: &[Certificate],
        index: usize,
        fallback: Option<&Url>,
        timeout: Option<Duration>,
    ) -> Option<Vec<u8>> {
        let certificate = chain.get(index)?;
        let named = responder_url(certificate);
        if let Some(url) = &named
            && self.verbose
        {
            self.say(format!("cert_status: AIA URL: {url}"));
        }
        let url = match named.as_deref().map(|text| Url::parse(text.as_bytes())) {
            Some(Some(url)) => url,
            Some(None) => {
                self.say("cert_status: can't parse AIA URL");
                return None;
            }
            None => match fallback {
                Some(url) => url.clone(),
                None => {
                    self.say("cert_status: no AIA and no default responder URL");
                    return None;
                }
            },
        };
        let Some(issuer) = self.issuer(chain, certificate) else {
            self.say("cert_status: Can't retrieve issuer certificate.");
            return None;
        };
        // TLS to the responder is not in this command (pending.jsonl).
        if url.tls {
            self.say("Error querying OCSP responder");
            self.say("cert_status: error querying responder");
            return None;
        }
        let request = CertId::for_certificate(Digest::Sha1, certificate, issuer)
            .and_then(|id| RequestBuilder::new().cert_id(id).build());
        let Ok(request) = request else {
            self.say("cert_status: Can't retrieve issuer certificate.");
            return None;
        };
        let host_header = url.host_header();
        let post = Post {
            host: &url.host,
            port: url.port,
            path: &url.path,
            host_header: &host_header,
            headers: &[],
            proxy: None,
            timeout,
        };
        match post
            .send(request.to_der())
            .ok()
            .filter(|der| OcspResponse::from_der(der).is_ok())
        {
            Some(der) => Some(der),
            None => {
                self.say("Error querying OCSP responder");
                self.say("cert_status: error querying responder");
                None
            }
        }
    }

    /// The issuer of `certificate`: the first certificate of the chain or
    /// the trust store whose subject is its issuer and whose key signed
    /// it.
    fn issuer<'a>(
        &'a self,
        chain: &'a [Certificate],
        certificate: &Certificate,
    ) -> Option<&'a Certificate> {
        chain.iter().chain(&self.issuers).find(|candidate| {
            candidate.subject() == certificate.issuer()
                && certificate.verify_issued_by(candidate).is_ok()
        })
    }
}

impl OcspStapler for Stapler {
    fn ocsp_responses(&self, chain: &[Certificate]) -> Vec<Option<Vec<u8>>> {
        if self.verbose {
            self.say("cert_status: callback called");
        }
        let responses = self.responses(chain);
        if self.verbose {
            self.say("cert_status: ocsp response sent:");
            let count = responses.as_ref().map_or(-1, |responses| {
                i64::try_from(responses.len()).unwrap_or(i64::MAX)
            });
            self.say(format!("cert_status: number of responses: {count}"));
            for (index, response) in responses.iter().flatten().enumerate() {
                match response.as_deref().map(OcspResponse::from_der) {
                    Some(Ok(parsed)) => {
                        let text = response_text(&parsed);
                        for line in text.split(|&byte| byte == b'\n') {
                            self.say(line.to_vec());
                        }
                        if text.ends_with(b"\n")
                            && let Ok(mut lines) = self.lines.lock()
                        {
                            lines.pop();
                        }
                    }
                    _ => self.say(format!(
                        "cert_status: no ocsp response for certificate with index {index}"
                    )),
                }
            }
        }
        let mut responses = responses.unwrap_or_default();
        // Without -status_all, the end-entity certificate's alone.
        if !self.all {
            responses.truncate(1);
        }
        responses
    }
}

/// The OCSP responder the certificate's authority information access
/// names: the first URI of the OCSP method.
fn responder_url(certificate: &Certificate) -> Option<String> {
    let access = certificate
        .extensions()
        .find::<AuthorityInfoAccess>()
        .ok()
        .flatten()?;
    access.0.into_iter().find_map(|description| {
        match (
            description.method == AuthorityInfoAccess::OCSP,
            description.location,
        ) {
            (true, GeneralName::Uri(uri)) => Some(uri),
            _ => None,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{client_block, hex_dump};
    use oxi_ssl::tls::ProtocolVersion;

    #[test]
    fn the_block_names_the_count_in_tls13_and_says_when_nothing_came() {
        let tls13 = Some(ProtocolVersion::Tls13);
        let tls12 = Some(ProtocolVersion::Tls12);
        assert_eq!(
            client_block(tls13, &[]),
            b"OCSP responses: no responses sent\n"
        );
        assert_eq!(
            client_block(tls12, &[None]),
            b"OCSP response: no OCSP response received\n"
        );
        let unparsed = [Some(b"ab".to_vec())];
        let text = "======================================\n\
                    response parse error\n    0000 - 61 62                                             ab\n\
                    \n======================================\n";
        assert_eq!(
            String::from_utf8(client_block(tls12, &unparsed)).expect("text"),
            format!("OCSP response: \n{text}")
        );
        let two = [Some(b"ab".to_vec()), None, Some(b"ab".to_vec())];
        assert_eq!(
            String::from_utf8(client_block(tls13, &two)).expect("text"),
            format!("OCSP responses: number of responses: 2\n{text}\n{text}")
        );
    }

    #[test]
    fn a_dump_marks_the_middle_and_shows_text() {
        let bytes: Vec<u8> = (0x5e..0x6f).collect();
        assert_eq!(
            String::from_utf8(hex_dump(&bytes)).expect("text"),
            "    0000 - 5e 5f 60 61 62 63 64 65-66 67 68 69 6a 6b 6c 6d   ^_`abcdefghijklm\n\
             \x20   0010 - 6e                                                n\n"
        );
    }
}
