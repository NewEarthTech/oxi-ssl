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
use oxi_ssl::tls::{OcspStapler, ProtocolVersion, ocsp_response_fits};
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

/// One stapled response as `ocsp -resp_text` prints it. The TLS library
/// takes only responses that parse, as both oracles' clients do.
fn stapled_text(der: &[u8]) -> Vec<u8> {
    OcspResponse::from_der(der)
        .map(|response| response_text(&response))
        .unwrap_or_default()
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
    /// `-status_file`: the files of DER responses, read anew for each
    /// handshake, each response going with the certificate it names.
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
        /// `-proxy`: the proxy to reach a responder through, else the
        /// environment's ([`crate::http::Proxy`]).
        proxy: Option<Vec<u8>>,
        /// `-no_proxy`: the hosts reached directly, else the
        /// environment's list.
        no_proxy: Option<Vec<u8>>,
    },
}

/// How the stapler asks a responder: [`Source::Responder`]'s settings.
#[derive(Clone, Copy)]
struct Ask<'a> {
    fallback: Option<&'a Url>,
    timeout: Option<Duration>,
    proxy: Option<&'a [u8]>,
    no_proxy: Option<&'a [u8]>,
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

    /// The responses gathered for `chain`, saying why one is missing: in
    /// file mode every file's in TLS 1.3 and the first's in TLS 1.2, in
    /// their order, or none at all when one does not read, which 4.1.1
    /// counts as -1 responses; otherwise one per certificate `count`
    /// covers, asked of its responder.
    fn gather(
        &self,
        chain: &[Certificate],
        count: usize,
        version: ProtocolVersion,
    ) -> Option<Vec<Option<Vec<u8>>>> {
        let files_read = match version {
            ProtocolVersion::Tls12 => 1,
            _ => usize::MAX,
        };
        match &self.source {
            Source::Files(files) => files
                .iter()
                .take(files_read)
                .map(|name| self.read_file(name).map(Some))
                .collect(),
            Source::Responder {
                fallback,
                timeout,
                proxy,
                no_proxy,
            } => Some(
                (0..count)
                    .map(|index| {
                        let ask = Ask {
                            fallback: fallback.as_ref(),
                            timeout: *timeout,
                            proxy: proxy.as_deref(),
                            no_proxy: no_proxy.as_deref(),
                        };
                        self.ask_responder(chain, index, &ask)
                    })
                    .collect(),
            ),
        }
    }

    fn read_file(&self, name: &[u8]) -> Option<Vec<u8>> {
        let shown = String::from_utf8_lossy(name);
        // A folder, and a file past 16 MiB, hold no response.
        let bytes = match crate::keys::file::read_file_or_empty(&crate::opts::path(name)) {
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

    fn ask_responder(&self, chain: &[Certificate], index: usize, ask: &Ask<'_>) -> Option<Vec<u8>> {
        let Ask {
            fallback, timeout, ..
        } = *ask;
        let certificate = chain.get(index)?;
        let named = responder_url(certificate);
        let url = match named
            .as_deref()
            .map(|text| (text, Url::parse(text.as_bytes())))
        {
            Some((text, Some(url))) => {
                if self.verbose {
                    self.say(format!("cert_status: AIA URL: {text}"));
                }
                url
            }
            Some((_, None)) => {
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
            proxy: crate::http::Proxy::new(ask.proxy, ask.no_proxy).for_host(&url.host),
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
    fn ocsp_responses(
        &self,
        chain: &[Certificate],
        version: ProtocolVersion,
    ) -> Vec<Option<Vec<u8>>> {
        if self.verbose {
            self.say("cert_status: callback called");
        }
        // The certificates a response may go with: the end-entity's alone
        // unless -status_all, and in TLS 1.2 always.
        let count = match (self.all, version) {
            (true, ProtocolVersion::Tls13) => chain.len(),
            _ => 1,
        };
        let responses = self.gather(chain, count, version);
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
        let responses = responses.unwrap_or_default();
        match self.source {
            // Each certificate takes the first file's response that fits
            // it, as 4.1.1 matches them, whatever the files' order.
            Source::Files(_) => (0..count)
                .map(|index| {
                    responses
                        .iter()
                        .flatten()
                        .find(|der| ocsp_response_fits(der, chain, index))
                        .cloned()
                })
                .collect(),
            Source::Responder { .. } => responses,
        }
    }
}

/// The OCSP responder the certificate's authority information access
/// names: the first URI of the OCSP method. Both oracles pass over a URI
/// that holds a NUL, as though the certificate named none.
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
            (true, GeneralName::Uri(uri)) if !uri.contains('\0') => Some(uri),
            _ => None,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{client_block, responder_url};
    use oxi_ssl::asn1::DateTime;
    use oxi_ssl::pkcs::PrivateKey;
    use oxi_ssl::pkey::ed25519::SigningKey;
    use oxi_ssl::tls::ProtocolVersion;
    use oxi_ssl::x509::name::attribute;
    use oxi_ssl::x509::{
        AccessDescription, Algorithm, AttributeValue, AuthorityInfoAccess, CertificateBuilder,
        Extension, GeneralName, Name, Validity,
    };

    /// Both oracles pass over an OCSP URI that holds a NUL: `s_server`
    /// says the certificate names no responder.
    #[test]
    fn a_responder_uri_with_a_nul_is_passed_over() {
        let key = PrivateKey::from(SigningKey::from_seed(&[1; 32]));
        let name =
            Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8("a".into()))]);
        let date = |year| DateTime::new(year, 1, 1, 0, 0, 0).expect("date");
        let with = |uris: &[&str]| {
            let access = AuthorityInfoAccess(
                uris.iter()
                    .map(|uri| AccessDescription {
                        method: AuthorityInfoAccess::OCSP,
                        location: GeneralName::Uri((*uri).to_string()),
                    })
                    .collect(),
            );
            let certificate = CertificateBuilder::new(
                1.into(),
                name.clone(),
                Validity::new(date(2026), date(2036)),
                name.clone(),
                &key.public_key(),
            )
            .extension(Extension::from_value(false, &access))
            .sign_deterministic(
                &key,
                Algorithm::for_key(key.algorithm(), None).expect("alg"),
            )
            .expect("certificate");
            responder_url(&certificate)
        };
        assert_eq!(with(&["http://a/x"]).as_deref(), Some("http://a/x"));
        assert_eq!(with(&["http://a/x\0y"]), None);
        assert_eq!(
            with(&["http://a/x\0y", "http://a/z"]).as_deref(),
            Some("http://a/z")
        );
    }

    const TRY_LATER: [u8; 5] = [0x30, 0x03, 0x0a, 0x01, 0x03];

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
        let text = "======================================\n\
                    OCSP Response Data:\n    OCSP Response Status: trylater (0x3)\n\
                    \n======================================\n";
        assert_eq!(
            String::from_utf8(client_block(tls12, &[Some(TRY_LATER.to_vec())])).expect("text"),
            format!("OCSP response: \n{text}")
        );
        let two = [Some(TRY_LATER.to_vec()), None, Some(TRY_LATER.to_vec())];
        assert_eq!(
            String::from_utf8(client_block(tls13, &two)).expect("text"),
            format!("OCSP responses: number of responses: 2\n{text}\n{text}")
        );
    }

    /// A `-status_file` past 16 MiB, a folder, and one that never ends hold
    /// no response, as 4.1.1 says of `/dev/zero`, a FIFO, a folder and a
    /// long file of zeros; the read stops at the bound.
    #[test]
    fn long_status_files_hold_no_response() {
        use super::{Source, Stapler};
        use crate::keys::file::flood;

        let read = |name: &str| {
            let stapler = Stapler::new(
                Source::Files(vec![name.as_bytes().to_vec()]),
                false,
                false,
                &oxi_ssl::x509::TrustStore::new(),
            );
            let response = stapler.read_file(name.as_bytes());
            (response, stapler.take_lines())
        };
        let unread = |name: &str| {
            let line = format!("cert_status: Error reading OCSP response from file {name}");
            (None, vec![line.into_bytes()])
        };
        let big = flood::oversized("status-file", b"");
        let folder = big
            .parent()
            .map(|dir| dir.to_string_lossy().into_owned())
            .unwrap_or_default();
        let name = big.to_string_lossy().into_owned();
        let ran = [read(&name), read(&folder)];
        flood::remove(&big);
        assert_eq!(ran, [unread(&name), unread(&folder)]);
        #[cfg(unix)]
        {
            let (fifo, writer) = flood::fifo("status-file");
            let name = fifo.to_string_lossy().into_owned();
            let ran = read(&name);
            let written = writer.join().unwrap_or_default();
            flood::remove(&fifo);
            assert_eq!(ran, unread(&name));
            assert!(
                written < 2 * crate::stream::MAX_INPUT,
                "{written} bytes written"
            );
        }
    }
}
