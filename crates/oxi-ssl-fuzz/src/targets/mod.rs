//! The fuzz targets: one row per parser.

mod ber;
mod cli;
mod cli_commands;
mod cms;
mod config;
mod crl;
mod crl_answer;
mod der;
mod dh;
mod handshake;
mod handshake12;
mod http_response;
mod key_formats;
mod keys;
mod mime;
mod ocsp;
mod ocsp_index;
mod ocsp_responder;
mod pem;
mod pkcs12;
mod plain;
mod recover;
mod request;
mod revocation;
mod saved_session;
mod selftest;
mod session;
mod symm;
mod tls;
mod url;
mod utils;
mod values;
mod wrap_ber;
mod x509;

use crate::mutate::Format;

/// What one run of a target made of its input.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The parser refused the input.
    Rejected,
    /// The parser accepted the input, and every check on it held.
    Accepted,
    /// The parser accepted the input, but what it wrote back differs from
    /// what it read.
    Mismatch(String),
}

/// What a target checks beyond the absence of a panic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invariant {
    /// Only that the parser returns.
    NoPanic,
    /// Also that whatever the parser accepts writes back to the same bytes.
    RoundTrip,
}

/// One fuzz target.
pub struct Target {
    /// The name `oxi-ssl-fuzz run` takes.
    pub name: &'static str,
    /// One line on what the target runs.
    pub about: &'static str,
    /// What the input is, which picks the mutators and the dictionary.
    pub format: Format,
    /// File patterns, relative to the repository root, whose files seed the
    /// corpus. A `*` matches within one path component.
    pub seeds: &'static [&'static str],
    /// Seeds the target makes itself, such as the flights of a real
    /// handshake, which no file can hold for long.
    pub generate: fn() -> Vec<Vec<u8>>,
    /// The checks the target makes.
    pub invariant: Invariant,
    /// The largest input the mutators make.
    pub max_len: usize,
    /// Files the child can open by relative path: pairs of a directory
    /// under the repository root and a pattern of its files. Children run
    /// in a read-only directory that holds a copy of each, under the
    /// directory's last component.
    pub files: &'static [(&'static str, &'static str)],
    /// How much memory a child may use, in MiB.
    pub memory_mb: u64,
    /// How long one input may run before it counts as a hang, in
    /// milliseconds of a coverage build, which runs several times slower
    /// than a release build.
    pub timeout_ms: u64,
    /// Runs one input.
    pub run: fn(&[u8]) -> Outcome,
}

/// Every target, in the order `list` prints them.
pub const TARGETS: &[Target] = &[
    Target {
        name: "der",
        about: "the DER Reader walked generically, every primitive type decoded and written back",
        format: Format::Der,
        seeds: &[
            "crates/oxi-ssl-conformance/vectors/oracle-der/*.der",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/*/*.der",
            "crates/oxi-ssl-fuzz/corpus/der/*",
        ],
        generate: no_seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 2_000,
        run: der::run,
    },
    Target {
        name: "ber",
        about: "ber_to_der: its DER is within max_len, read by the Reader, and rewrites to itself",
        format: Format::Der,
        seeds: &["crates/oxi-ssl-fuzz/corpus/ber/*"],
        generate: no_seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 256,
        timeout_ms: 2_000,
        run: ber::run,
    },
    Target {
        name: "pem",
        about: "PEM decode, decode_all, and decode_labeled, every block encoded and decoded again",
        format: Format::Pem,
        seeds: &[
            "crates/oxi-ssl-conformance/vectors/oracle-der/*.pem",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/errors/*.pem",
            "crates/oxi-ssl-fuzz/corpus/pem/*",
        ],
        generate: no_seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 2_000,
        run: pem::run,
    },
    Target {
        name: "private-key",
        about: "PrivateKey and PrivateKeyInfo from DER and PEM, written back; no SLH-DSA s-set seeds, whose keys take seconds each to check",
        format: Format::Der,
        seeds: &[
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/E*/priv*",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/ML-*/priv*",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/P-*/priv*",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/RSA-MULTIPRIME/priv-2048-3.pem",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/SLH-DSA-*f/priv*",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/X*/priv*",
            "crates/oxi-ssl-conformance/vectors/oracle-der/*.pkcs8.der",
            "crates/oxi-ssl-fuzz/corpus/private-key/*",
        ],
        generate: no_seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 30_000,
        run: keys::private_key,
    },
    Target {
        name: "public-key",
        about: "PublicKey and SubjectPublicKeyInfo from DER and PEM, written back",
        format: Format::Der,
        seeds: &[
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/*/pub.der",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/*/pub.pem",
            "crates/oxi-ssl-conformance/vectors/oracle-der/*.spki.der",
            "crates/oxi-ssl-fuzz/corpus/public-key/*",
        ],
        generate: no_seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 5_000,
        run: keys::public_key,
    },
    Target {
        name: "encrypted-key",
        about: "PrivateKey from an encrypted DER or PEM key under a 2,048-iteration cap, and its PBES2 parameters written back",
        format: Format::Pem,
        seeds: &[
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/encrypted-keys/E*/*",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/encrypted-keys/ML-*/*",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/encrypted-keys/P-*/*",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/encrypted-keys/X*/*",
            "crates/oxi-ssl-fuzz/corpus/encrypted-key/*",
        ],
        generate: no_seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: keys::encrypted_private_key,
    },
    Target {
        name: "wrap-ber",
        about: "EncryptedPrivateKeyInfo::ber_to_der, which reads OpenSSL's key wrap parameters, against plain BER and a walk of its own",
        format: Format::Der,
        seeds: &["crates/oxi-ssl-fuzz/corpus/wrap-ber/*"],
        generate: no_seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 256,
        timeout_ms: 2_000,
        run: wrap_ber::run,
    },
    Target {
        name: "tls-server",
        about: "a TLS 1.3 server fed client flights: ClientHellos, sealed client flights, 0-RTT data on a resumption, and sealed post-handshake records; s_server's ClientHello reader reads the ClientHellos too",
        format: Format::Tls,
        seeds: &["crates/oxi-ssl-fuzz/corpus/tls-server/*"],
        generate: handshake::server_seeds,
        invariant: Invariant::NoPanic,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: handshake::server_role,
    },
    Target {
        name: "tls-client",
        about: "a TLS 1.3 client fed server flights: ServerHellos, HelloRetryRequests, sealed server flights, resumed flights, and sealed post-handshake records",
        format: Format::Tls,
        seeds: &["crates/oxi-ssl-fuzz/corpus/tls-client/*"],
        generate: handshake::client_seeds,
        invariant: Invariant::NoPanic,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: handshake::client_role,
    },
    Target {
        name: "tls12-server",
        about: "a TLS 1.2 server fed client flights in 12 suites: ClientHellos, second flights, sealed post-handshake records, and resumptions by ticket and session ID",
        format: Format::Tls,
        seeds: &["crates/oxi-ssl-fuzz/corpus/tls12-server/*"],
        generate: handshake12::server_seeds,
        invariant: Invariant::NoPanic,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: handshake12::server_role,
    },
    Target {
        name: "tls12-client",
        about: "a TLS 1.2 client fed server flights in 12 suites: first and last flights, sealed post-handshake records, and resumed flights by ticket and session ID",
        format: Format::Tls,
        seeds: &["crates/oxi-ssl-fuzz/corpus/tls12-client/*"],
        generate: handshake12::client_seeds,
        invariant: Invariant::NoPanic,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: handshake12::client_role,
    },
    Target {
        name: "key-wrap",
        about: "key unwrapping, AES's KW and KWP at every key size and Triple DES's, written back",
        format: Format::Tls,
        seeds: &["crates/oxi-ssl-fuzz/corpus/key-wrap/*"],
        generate: symm::seeds,
        invariant: Invariant::RoundTrip,
        max_len: 4096,
        files: &[],
        memory_mb: 512,
        timeout_ms: 2_000,
        run: symm::key_wrap,
    },
    Target {
        name: "cli-opts",
        about: "the CLI option parser over NUL-separated argument lists, and help, list, version, dgst, genpkey, pkey, and pkeyutl run on them",
        format: Format::Args,
        seeds: &["crates/oxi-ssl-fuzz/corpus/cli-opts/*"],
        generate: no_seeds,
        invariant: Invariant::NoPanic,
        max_len: 4096,
        files: &[
            ("rust/app-cases/files/keys", "E*"),
            ("rust/app-cases/files/keys", "M*"),
            ("rust/app-cases/files/keys", "P-*"),
            ("rust/app-cases/files/keys", "X*"),
            ("rust/app-cases/files/keys", "SLH-DSA-*f.*"),
            ("rust/app-cases/files/keys", "garbage.pem"),
            ("rust/app-cases/files/keys", "truncated.pem"),
        ],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: cli::run,
    },
    Target {
        name: "cli-verify",
        about: "the CLI's verify over NUL-separated arguments, with the 4.1.1 path and CRL fixtures to read",
        format: Format::Args,
        seeds: &["crates/oxi-ssl-fuzz/corpus/cli-verify/*"],
        generate: cli::verify_seeds,
        invariant: Invariant::NoPanic,
        max_len: 4096,
        files: &cli::VERIFY_FILES,
        memory_mb: 512,
        timeout_ms: 10_000,
        run: cli::verify,
    },
    Target {
        name: "config",
        about: "configuration files: sections, quoting, escapes, expansion, .include and .pragma, every section built as extensions",
        format: Format::Pem,
        seeds: &[
            "rust/app-cases/x509-config-*.in/e.cnf",
            "rust/app-cases/x509-ext-*.in/e.cnf",
            "rust/app-cases/req-*.in/*.cnf",
            "rust/app-cases/files/x509/ca.cnf",
        ],
        generate: no_seeds,
        invariant: Invariant::NoPanic,
        max_len: 1 << 16,
        files: &[("rust/app-cases/files/x509", "*.cnf")],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: config::run,
    },
    Target {
        name: "certificate",
        about: "Certificate from DER and PEM with every extension view, and Name and SignatureAlgorithm on each element",
        format: Format::Der,
        seeds: &[
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509/*/*.der",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509/*/*.pem",
            "crates/oxi-ssl-conformance/vectors/oracle-der/cert.*",
            "crates/oxi-ssl-fuzz/corpus/certificate/*",
        ],
        generate: no_seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 17,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: x509::run,
    },
    Target {
        name: "cms",
        about: "CMS and PKCS #7 messages from BER and PEM, written back; their DER rewrite read again and printed in CMS's and PKCS #7's templates; every signer's attributes and signatures checked, all at once and one by one, receipt requests and receipts read and written back and receipts checked and made; every enveloped message decrypted with a KEK, a password, and an ML-KEM, an X25519 and a P-256 key",
        format: Format::Der,
        seeds: &[
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/cms/enc/*/*.der",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/cms/sign/*/*.der",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/cms/smime/*/*.der",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/cms/pkcs7/*.der",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/cms/other/*.der",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/cms/crafted/*.der",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/cms/receipt/*.der",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/cms/options/*.der",
            "crates/oxi-ssl-fuzz/corpus/cms/*",
        ],
        generate: no_seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 17,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: cms::run,
    },
    Target {
        name: "mime",
        about: "S/MIME as cms and smime read it: headers, folded parameters, multipart/signed parts and base64, written back as a part and as multipart/signed and read again; canonical text whole and in pieces",
        format: Format::Pem,
        seeds: &["crates/oxi-ssl-fuzz/corpus/mime/*"],
        generate: no_seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: mime::run,
    },
    Target {
        name: "ocsp",
        about: "OCSP requests and responses from BER and DER, written back and printed; statuses, verification past the signature, and the ResponseData signed again by the fixtures' CA, whose signature must verify",
        format: Format::Der,
        seeds: &[
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/ocsp/requests/*.der",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/ocsp/responses/*.der",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/ocsp/responses/status/*.der",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/ocsp/crafted/*.der",
            "crates/oxi-ssl-fuzz/corpus/ocsp/*",
        ],
        generate: no_seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: ocsp::run,
    },
    Target {
        name: "ocsp-responder",
        about: "what ocsp -port reads from a client: the HTTP request under the server's bounds, the OCSP request in it written back, and its answer from the fixtures' CA read back with one status per CertID and the nonce copied",
        format: Format::Der,
        seeds: &["crates/oxi-ssl-fuzz/corpus/ocsp-responder/*"],
        generate: ocsp_responder::seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: ocsp_responder::run,
    },
    Target {
        name: "http-response",
        about: "what ocsp -url reads from a responder: the status line and headers under the client's line limit, each Content-Type and Content-Length checked, and one DER element under the response cap, which reads the same again and is read as an OCSPResponse",
        format: Format::Der,
        seeds: &["crates/oxi-ssl-fuzz/corpus/http-response/*"],
        generate: http_response::seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 17,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: http_response::run,
    },
    Target {
        name: "crl-answer",
        about: "what verify -crl_download reads from a distribution point: the status line and headers under the client's line limit, Content-Type and Content-Length checked, and one DER element under the cap, which reads the same again and is read as a CRL, or a redirection's Location",
        format: Format::Der,
        seeds: &["crates/oxi-ssl-fuzz/corpus/crl-answer/*"],
        generate: crl_answer::seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 17,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: crl_answer::run,
    },
    Target {
        name: "url",
        about: "the URLs the HTTP clients read (ocsp -url, CRL distribution points, AIA, Location), each one taken written into a GET head directly and through a proxy, which must be refused or hold no CR, LF or NUL beyond its own line ends",
        format: Format::Pem,
        seeds: &["crates/oxi-ssl-fuzz/corpus/url/*"],
        generate: no_seeds,
        invariant: Invariant::RoundTrip,
        max_len: 4096,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: url::run,
    },
    Target {
        name: "ocsp-index",
        about: "the certificate status index ocsp -index reads, and every line's serial number asked about, which reads its revocation date, reason, hold instruction and compromise time",
        format: Format::Pem,
        seeds: &[
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/ocsp/inputs/index*.txt",
            "crates/oxi-ssl-fuzz/corpus/ocsp-index/*",
        ],
        generate: no_seeds,
        invariant: Invariant::NoPanic,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: ocsp_index::run,
    },
    Target {
        name: "request",
        about: "CertificateRequest from DER and PEM with every attribute and extension view, its self-signature, and the request built again",
        format: Format::Der,
        seeds: &[
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-csr/*/*.csr.der",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-csr/*/*.csr.pem",
            "crates/oxi-ssl-conformance/vectors/oracle-der/csr.*",
            "crates/oxi-ssl-fuzz/corpus/request/*",
        ],
        generate: no_seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 17,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: request::run,
    },
    Target {
        name: "crl",
        about: "CertificateRevocationList from DER and PEM with every entry and extension view, find, the signature, and the CRL built again",
        format: Format::Der,
        seeds: &[
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-crl/crl/*/*.crl.der",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-crl/crl/*/*.crl.pem",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-crl/revocation/*/*/*.crl.pem",
            "crates/oxi-ssl-conformance/vectors/oracle-der/crl.*",
            "crates/oxi-ssl-fuzz/corpus/crl/*",
        ],
        generate: no_seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 17,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: crl::run,
    },
    Target {
        name: "revocation",
        about: "verify with CRL checks on the 4.1.1 revocation fixtures' chain, over fuzzed CRLs signed with its keys",
        format: Format::Der,
        seeds: &["crates/oxi-ssl-fuzz/corpus/revocation/*"],
        generate: revocation::seeds,
        invariant: Invariant::NoPanic,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: revocation::run,
    },
    Target {
        name: "dh-params",
        about: "DhParameters, PKCS #3 and X9.42, from DER and PEM, written back",
        format: Format::Der,
        seeds: &["crates/oxi-ssl-fuzz/corpus/dh-params/*"],
        generate: dh::seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 14,
        files: &[],
        memory_mb: 512,
        timeout_ms: 30_000,
        run: dh::run,
    },
    Target {
        name: "dh-keygen",
        about: "a key made on DhParameters read from DER and PEM, as genpkey -paramfile makes one, written and read back with its public key",
        format: Format::Der,
        seeds: &[
            "crates/oxi-ssl-fuzz/corpus/dh-params/*",
            "crates/oxi-ssl-fuzz/corpus/dh-keygen/*",
        ],
        generate: dh::seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 14,
        files: &[],
        memory_mb: 512,
        timeout_ms: 30_000,
        run: dh::keygen,
    },
    Target {
        name: "verifyrecover",
        about: "pkeyutl -verifyrecover's readers of a recovered RSA block, PKCS#1 v1.5 with and without a DigestInfo, X9.31, and none, over blocks the target signs with the corpus's RSA key",
        format: Format::Der,
        seeds: &["crates/oxi-ssl-fuzz/corpus/verifyrecover/*"],
        generate: recover::seeds,
        invariant: Invariant::RoundTrip,
        max_len: 512,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: recover::run,
    },
    Target {
        name: "session-file",
        about: "s_client's and sess_id's session files, OpenSSL's session form from DER and PEM, printed and written back",
        format: Format::Der,
        seeds: &[
            "rust/app-cases/files/sessions/*",
            "crates/oxi-ssl-fuzz/corpus/session-file/*",
        ],
        generate: no_seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 14,
        files: &[],
        memory_mb: 512,
        timeout_ms: 2_000,
        run: session::run,
    },
    Target {
        name: "tls-records",
        about: "the TLS 1.3 deframer, record reader with and without record protection, and handshake reassembly",
        format: Format::Tls,
        seeds: &["crates/oxi-ssl-fuzz/corpus/tls-records/*"],
        generate: no_seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 2_000,
        run: tls::run,
    },
    Target {
        name: "pkcs12",
        about: "PKCS #12 files read, the MAC checked, every safe and shrouded key decrypted under a 64-iteration cap, and written back",
        format: Format::Der,
        seeds: &[
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/pkcs12/files/*.p12",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/pkcs12/legacy/*.p12",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/pkcs12/unsupported/*.p12",
            "crates/oxi-ssl-fuzz/corpus/pkcs12/*",
        ],
        generate: pkcs12::seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: pkcs12::run,
    },
    Target {
        name: "values",
        about: "the text options take, read straight by its parsers: -subj names, password sources, host:port, s_client's list options, -nameopt, addresses, identifiers, numbers, -pkeyopt values, and every registry of names, read back",
        format: Format::Args,
        seeds: &["crates/oxi-ssl-fuzz/corpus/values/*"],
        generate: values::seeds,
        invariant: Invariant::RoundTrip,
        max_len: 4096,
        files: &[],
        memory_mb: 512,
        timeout_ms: 2_000,
        run: values::run,
    },
    Target {
        name: "cli-commands",
        about: "the commands no other target runs, standard input from the input: ciphers, kdf, mac, enc, rand, req, x509, crl, crl2pkcs7, pkcs7, cms, smime, dhparam, pkeyparam, sess_id, pkey, pkeyutl",
        format: Format::Args,
        seeds: &["crates/oxi-ssl-fuzz/corpus/cli-commands/*"],
        generate: cli_commands::seeds,
        invariant: Invariant::NoPanic,
        max_len: 1 << 16,
        files: &cli_commands::FILES,
        memory_mb: 512,
        timeout_ms: 30_000,
        run: cli_commands::run,
    },
    Target {
        name: "asn1parse",
        about: "asn1parse's BER walk over the input, printed with indents and dumps, dug into, read as base64 and PEM, and printed as a certificate, CRL, and CMS message for -item",
        format: Format::Der,
        seeds: &[
            "crates/oxi-ssl-conformance/vectors/oracle-der/*.der",
            "rust/app-cases/files/verify/*.der",
            "rust/app-cases/files/cms/sign/*/*.der",
            "crates/oxi-ssl-fuzz/corpus/asn1parse/*",
        ],
        generate: no_seeds,
        invariant: Invariant::NoPanic,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: utils::asn1parse,
    },
    Target {
        name: "passwd",
        about: "passwd's salt reader, SHA-crypt's rounds prefix among them, and its fgets line reader, the input a salt, a NUL, and password lines hashed with each scheme",
        format: Format::Args,
        seeds: &["crates/oxi-ssl-fuzz/corpus/passwd/*"],
        generate: utils::passwd_seeds,
        invariant: Invariant::NoPanic,
        max_len: 4096,
        files: &[],
        memory_mb: 512,
        timeout_ms: 30_000,
        run: utils::passwd,
    },
    Target {
        name: "asn1parse-oid",
        about: "asn1parse's -oid file reader, the input up to its first NUL, and the names it adds, printed in the BER after it",
        format: Format::Args,
        seeds: &["crates/oxi-ssl-fuzz/corpus/asn1parse-oid/*"],
        generate: utils::asn1parse_oid_seeds,
        invariant: Invariant::NoPanic,
        max_len: 1 << 14,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: utils::asn1parse_oid,
    },
    Target {
        name: "rehash",
        about: "rehash's reading of a folder entry: the input up to its first NUL as a link's name, the rest as a file that must hold one certificate or CRL in PEM",
        format: Format::Pem,
        seeds: &[
            "rust/app-cases/files/verify/*.pem",
            "rust/app-cases/files/verify/crl/*/*/*.pem",
            "crates/oxi-ssl-fuzz/corpus/rehash/*",
        ],
        generate: utils::rehash_seeds,
        invariant: Invariant::NoPanic,
        max_len: 1 << 14,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: utils::rehash,
    },
    Target {
        name: "ms-blob",
        about: "Microsoft's PRIVATEKEYBLOB, PUBLICKEYBLOB, and PVK files, written back and read again, and read by rsa and pkey",
        format: Format::Der,
        seeds: &[
            "rust/app-cases/files/keys/RSA.msblob",
            "rust/app-cases/files/keys/RSA.pub.msblob",
            "rust/app-cases/files/keys/RSA.pvk",
            "crates/oxi-ssl-fuzz/corpus/ms-blob/*",
        ],
        generate: no_seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 14,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: key_formats::ms_blob,
    },
    Target {
        name: "traditional-pem",
        about: "the traditional PEM encryption: Proc-Type and DEK-Info headers, the decryption under the fixtures' passphrase, and the key inside, through the library and pkey, ec, and rsa",
        format: Format::Pem,
        seeds: &[
            "rust/app-cases/files/keys/P-256.trad.*.pem",
            "rust/app-cases/files/keys/RSA.trad.*.pem",
            "crates/oxi-ssl-fuzz/corpus/traditional-pem/*",
        ],
        generate: no_seeds,
        invariant: Invariant::NoPanic,
        max_len: 1 << 14,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: key_formats::traditional_pem,
    },
    Target {
        name: "saved-session",
        about: "the library's session files, SavedSession, Ticket, and Tls12Session from DER and PEM, written back, the three readers agreeing",
        format: Format::Der,
        seeds: &[
            "rust/app-cases/files/sessions/*",
            "crates/oxi-ssl-fuzz/corpus/saved-session/*",
        ],
        generate: saved_session::seeds,
        invariant: Invariant::RoundTrip,
        max_len: 1 << 14,
        files: &[],
        memory_mb: 512,
        timeout_ms: 2_000,
        run: saved_session::run,
    },
    Target {
        name: "starttls",
        about: "each s_client -starttls dialogue against a server of fuzzed reads, the first byte picking the protocol: at most the budget read, and an echo that is a line of a C string",
        format: Format::Der,
        seeds: &["crates/oxi-ssl-fuzz/corpus/starttls/*"],
        generate: plain::starttls_seeds,
        invariant: Invariant::NoPanic,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: plain::starttls,
    },
    Target {
        name: "proxy-answer",
        about: "a proxy's answer to s_client -proxy's CONNECT, in fuzzed reads: the status line as the oracle checks it and the headers up to a blank line, within the budget",
        format: Format::Der,
        seeds: &["crates/oxi-ssl-fuzz/corpus/proxy-answer/*"],
        generate: plain::proxy_seeds,
        invariant: Invariant::NoPanic,
        max_len: 1 << 16,
        files: &[],
        memory_mb: 512,
        timeout_ms: 10_000,
        run: plain::proxy_answer,
    },
    Target {
        name: "www-request",
        about: "s_server -WWW and -HTTP: the first request line of the input answered from a folder of two files, every file served inside it",
        format: Format::Args,
        seeds: &["crates/oxi-ssl-fuzz/corpus/www-request/*"],
        generate: plain::www_seeds,
        invariant: Invariant::NoPanic,
        max_len: 1 << 15,
        files: &plain::WWW_FILES,
        memory_mb: 512,
        timeout_ms: 10_000,
        run: plain::www_request,
    },
];

/// A target that fails in every way the engine must catch, on inputs that
/// start with the failure's name. It is not listed and CI never runs it;
/// the engine's own tests drive it.
pub const SELFTEST: Target = Target {
    name: "selftest",
    about: "fails on purpose: panic, abort, hang, alloc, stack, mismatch",
    format: Format::Args,
    seeds: &[],
    generate: no_seeds,
    invariant: Invariant::RoundTrip,
    max_len: 64,
    files: &[],
    memory_mb: 512,
    timeout_ms: 1_000,
    run: selftest::run,
};

/// For targets whose seeds are all files.
fn no_seeds() -> Vec<Vec<u8>> {
    Vec::new()
}

/// The target called `name`, the hidden self-test included.
pub fn find(name: &str) -> Option<&'static Target> {
    TARGETS
        .iter()
        .chain(core::iter::once(&SELFTEST))
        .find(|target| target.name == name)
}

/// Compares what a parser read with what it wrote.
pub(crate) fn round_trip(what: &str, read: &[u8], written: &[u8]) -> Outcome {
    if read == written {
        return Outcome::Accepted;
    }
    let at = read
        .iter()
        .zip(written)
        .position(|(a, b)| a != b)
        .unwrap_or(read.len().min(written.len()));
    Outcome::Mismatch(format!(
        "{what}: read {} bytes, wrote {}, first difference at offset {at}",
        read.len(),
        written.len()
    ))
}

/// Combines the outcomes of several checks on one input: the first
/// mismatch, else whether any accepted.
pub(crate) fn combine(outcomes: impl IntoIterator<Item = Outcome>) -> Outcome {
    let mut accepted = false;
    for outcome in outcomes {
        match outcome {
            Outcome::Mismatch(_) => return outcome,
            Outcome::Accepted => accepted = true,
            Outcome::Rejected => {}
        }
    }
    if accepted {
        Outcome::Accepted
    } else {
        Outcome::Rejected
    }
}
