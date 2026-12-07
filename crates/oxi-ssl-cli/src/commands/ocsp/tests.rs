//! The `ocsp` command in process: the client's flow on the part 1
//! fixtures, the index responder offline, and the server and client over
//! loopback sockets the tests bind themselves, every wait under a
//! deadline.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use oxi_ssl::ocsp::{CertStatus, OcspResponse, ResponseStatus};

use crate::commands::testing::run;
use crate::{Io, Stdin};

/// How long any one wait may take, with room for a loaded machine.
const DEADLINE: Duration = Duration::from_secs(60);

fn fixture(relative: &str) -> String {
    format!(
        "{}/../oxi-ssl-conformance/vectors/oracle/4.1.1/ocsp/{relative}",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn certs(name: &str) -> String {
    fixture(&format!("certs/{name}.pem"))
}

fn keys(name: &str) -> String {
    fixture(&format!("keys/{name}.pem"))
}

/// A file of this test's own in the system's temporary folder.
fn scratch(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("oxi-ssl-ocsp-{}-{name}", std::process::id()))
}

fn ocsp(args: &[&str]) -> (u8, String, String) {
    let all: Vec<&str> = std::iter::once("ocsp")
        .chain(args.iter().copied())
        .collect();
    run(&all, b"")
}

/// The responder options over the fixture CA and index.
fn index_args() -> Vec<String> {
    vec![
        "-index".into(),
        fixture("inputs/index.txt"),
        "-CA".into(),
        certs("ca"),
        "-rsigner".into(),
        certs("ca"),
        "-rkey".into(),
        keys("ca"),
    ]
}

fn strings(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

#[test]
fn statuses_print_after_the_response_verifies() {
    let (ca, leaf16, leaf17, leaf18) = (
        certs("ca"),
        certs("leaf16"),
        certs("leaf17"),
        certs("leaf18"),
    );
    let (code, out, err) = ocsp(&[
        "-respin",
        &fixture("responses/ca.der"),
        "-CAfile",
        &ca,
        "-issuer",
        &ca,
        "-cert",
        &leaf16,
        "-cert",
        &leaf17,
        "-cert",
        &leaf18,
        "-no_nonce",
    ]);
    let update = "\tThis Update: Dec  7 01:02:22 2026 GMT\n";
    assert_eq!(
        (code, out, err.as_str()),
        (
            0,
            format!(
                "{leaf16}: good\n{update}{leaf17}: revoked\n{update}\tReason: keyCompromise\n\
                 \tRevocation Time: Mar  1 00:00:00 2026 GMT\n{leaf18}: unknown\n{update}"
            ),
            "Response verify OK\n"
        )
    );
}

#[test]
fn a_status_the_response_lacks_fails_the_command() {
    let (ca, leaf17) = (certs("ca"), certs("leaf17"));
    let (code, out, _) = ocsp(&[
        "-respin",
        &fixture("responses/ca-nonce.der"),
        "-noverify",
        "-issuer",
        &ca,
        "-cert",
        &leaf17,
        "-no_nonce",
    ]);
    assert_eq!(
        (code, out),
        (1, format!("{leaf17}: ERROR: No Status found.\n"))
    );
}

#[test]
fn nonces_are_compared_before_verifying() {
    let ca = certs("ca");
    let (code, out, err) = ocsp(&[
        "-reqin",
        &fixture("requests/plain.der"),
        "-respin",
        &fixture("responses/ca.der"),
        "-CAfile",
        &ca,
    ]);
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (1, "", "Nonce Verify error\n")
    );
    let (code, _, err) = ocsp(&[
        "-reqin",
        &fixture("requests/plain.der"),
        "-respin",
        &fixture("responses/ca-no-nonce.der"),
        "-CAfile",
        &ca,
    ]);
    assert_eq!(
        (code, err.as_str()),
        (0, "WARNING: no nonce in response\nResponse verify OK\n")
    );
}

#[test]
fn a_status_outside_its_window_is_flagged() {
    let (ca, leaf16) = (certs("ca"), certs("leaf16"));
    let (code, out, _) = ocsp(&[
        "-respin",
        &fixture("crafted/stale.der"),
        "-CAfile",
        &ca,
        "-issuer",
        &ca,
        "-cert",
        &leaf16,
        "-no_nonce",
    ]);
    assert_eq!(code, 0);
    assert!(
        out.starts_with(&format!("{leaf16}: WARNING: Status times invalid.\ngood\n")),
        "{out}"
    );
}

#[test]
fn responder_errors_print_on_stdout() {
    let response = fixture("responses/status/01.der");
    let (code, out, err) = ocsp(&["-respin", &response, "-noverify"]);
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (1, "Responder Error: malformedrequest (1)\n", "")
    );
    let (code, _, err) = ocsp(&["-respin", &response, "-noverify", "-ignore_err"]);
    assert_eq!((code, err.as_str()), (1, "Error parsing response\n"));
}

/// The index answers a request offline, the way the oracle's does.
#[test]
fn the_index_answers_offline() {
    let ca = certs("ca");
    let mut args = index_args();
    let out_file = scratch("offline.der");
    let out_path = out_file.to_string_lossy().into_owned();
    for extra in [
        "-issuer",
        &ca,
        "-serial",
        "16",
        "-serial",
        "17",
        "-serial",
        "0x2C",
        "-serial",
        "0x50",
        "-serial",
        "99",
        "-no_nonce",
        "-respout",
        &out_path,
    ] {
        args.push(extra.to_string());
    }
    let (code, out, err) = ocsp(&strings(&args));
    assert_eq!((code, out.as_str()), (0, ""), "{err}");
    let response =
        OcspResponse::from_der(&std::fs::read(&out_file).expect("written")).expect("reads");
    let _ = std::fs::remove_file(&out_file);
    let basic = response.basic().expect("successful");
    let statuses: Vec<String> = basic
        .responses()
        .iter()
        .map(|single| match single.cert_status() {
            CertStatus::Good => "good".to_string(),
            CertStatus::Unknown => "unknown".to_string(),
            CertStatus::Revoked { reason, .. } => {
                format!("revoked {}", reason.map_or("-", |reason| reason.name()))
            }
        })
        .collect();
    // 0x50 is marked expired, so it is left out.
    assert_eq!(
        statuses,
        [
            "good",
            "revoked keyCompromise",
            "revoked cACompromise",
            "unknown"
        ]
    );
    assert_eq!(
        basic.responses()[2].extensions().len(),
        1,
        "invalidity date"
    );
    let CertStatus::Revoked { time, .. } = basic.responses()[1].cert_status() else {
        panic!("17 is revoked");
    };
    assert_eq!(
        *time,
        oxi_ssl::asn1::DateTime::new(2026, 3, 1, 0, 0, 0).expect("date")
    );
    assert!(
        basic
            .responses()
            .iter()
            .all(|single| single.next_update().is_none())
    );
    assert_eq!(basic.certificates().len(), 1);
}

/// The options that shape a response: `-resp_key_id`, `-resp_no_certs`,
/// `-rother`, `-rcid`, `-ndays` and `-nmin`.
#[test]
fn the_responder_options_shape_the_response() {
    let ca = certs("ca");
    let out_file = scratch("shaped.der");
    let out_path = out_file.to_string_lossy().into_owned();
    let answer = |extra: &[&str]| {
        let mut args = index_args();
        for arg in [
            "-issuer",
            &ca,
            "-serial",
            "16",
            "-no_nonce",
            "-respout",
            &out_path,
        ] {
            args.push(arg.to_string());
        }
        args.extend(extra.iter().map(|arg| (*arg).to_string()));
        assert_eq!(ocsp(&strings(&args)).0, 0);
        OcspResponse::from_der(&std::fs::read(&out_file).expect("written")).expect("reads")
    };
    let response = answer(&["-resp_key_id", "-resp_no_certs"]);
    let basic = response.basic().expect("successful");
    assert!(matches!(
        basic.responder_id(),
        oxi_ssl::ocsp::ResponderId::ByKey(_)
    ));
    assert!(basic.certificates().is_empty());
    let int = certs("int");
    let response = answer(&[
        "-rother", &int, "-rcid", "sha256", "-ndays", "1", "-nmin", "30",
    ]);
    let basic = response.basic().expect("successful");
    assert!(matches!(
        basic.responder_id(),
        oxi_ssl::ocsp::ResponderId::ByName(_)
    ));
    assert_eq!(basic.certificates().len(), 2);
    let single = &basic.responses()[0];
    assert_eq!(
        single.cert_id().digest(),
        Some(oxi_ssl::hash::Algorithm::Sha256)
    );
    let seconds = |time| oxi_ssl::x509::unix_from_date_time(time);
    assert_eq!(
        single
            .next_update()
            .map(|next| seconds(next) - seconds(single.this_update())),
        Some(86_400 + 1_800)
    );
    let _ = std::fs::remove_file(&out_file);
}

#[test]
fn index_lines_that_do_not_read_are_reported() {
    let ca = certs("ca");
    let index = scratch("bad-index.txt");
    let index_path = index.to_string_lossy().into_owned();
    let answer = |line: &str| {
        std::fs::write(&index, line).expect("index");
        let mut args = index_args();
        args[1].clone_from(&index_path);
        for extra in ["-issuer", &ca, "-serial", "16", "-no_nonce", "-resp_text"] {
            args.push(extra.to_string());
        }
        ocsp(&strings(&args))
    };
    let (code, out, err) = answer("R\t36Z\tbad\t10\tunknown\t/CN=a\n");
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (
            1,
            "Responder Error: internalerror (2)\n",
            "invalid revocation date bad\n"
        )
    );
    let (code, out, err) = answer("R\t36Z\t260301000000Z,bogus\t10\tunknown\t/CN=a\n");
    assert_eq!((code, err.as_str()), (0, "invalid reason code bogus\n"));
    assert!(out.contains("Cert Status: revoked") && !out.contains("Revocation Reason"));
    let (code, _, err) = answer("V\t36Z\t\t10\tunknown\n");
    let _ = std::fs::remove_file(&index);
    assert_eq!(
        (code, err),
        (
            1,
            format!("Problem with index file: {index_path} (could not load/parse file)\n")
        )
    );
}

/// A no-certs response from the CA verifies on the second try, with the
/// `-issuer` certificates; `-badsig` breaks the signature.
#[test]
fn the_second_try_and_a_bad_signature() {
    let ca = certs("ca");
    let file = scratch("nocerts.der");
    let path = file.to_string_lossy().into_owned();
    let respond = |extra: &[&str]| {
        let mut args = index_args();
        for arg in [
            "-issuer",
            &ca,
            "-serial",
            "16",
            "-no_nonce",
            "-resp_no_certs",
            "-respout",
            &path,
        ] {
            args.push(arg.to_string());
        }
        args.extend(extra.iter().map(|arg| (*arg).to_string()));
        assert_eq!(ocsp(&strings(&args)).0, 0);
        ocsp(&[
            "-respin",
            &path,
            "-CAfile",
            &ca,
            "-issuer",
            &ca,
            "-serial",
            "16",
            "-no_nonce",
        ])
    };
    let (code, out, err) = respond(&[]);
    assert_eq!((code, err.as_str()), (0, "Response verify OK\n"), "{out}");
    let (code, _, err) = respond(&["-badsig"]);
    let _ = std::fs::remove_file(&file);
    assert_eq!((code, err.as_str()), (1, "Response Verify Failure\n"));
}

#[test]
fn signing_options_the_key_cannot_take_are_internal_errors() {
    let ca = certs("ca");
    let respond = |extra: &[&str]| {
        let mut args = index_args();
        for arg in ["-issuer", &ca, "-serial", "16", "-no_nonce"] {
            args.push(arg.to_string());
        }
        args.extend(extra.iter().map(|arg| (*arg).to_string()));
        ocsp(&strings(&args))
    };
    let internal = "Responder Error: internalerror (2)\n";
    assert_eq!(
        respond(&["-rmd", "sha256"]),
        (1, internal.to_string(), String::new())
    );
    assert_eq!(
        respond(&["-rsigopt", "nonce-type:1"]),
        (
            1,
            internal.to_string(),
            "parameter error \"nonce-type:1\"\n".to_string()
        )
    );
    assert_eq!(
        respond(&["-rmd", "nosuch"]).2,
        "ocsp: Unknown option or message digest: nosuch\n"
    );
}

#[test]
fn serial_numbers_parse_as_the_oracle_reads_them() {
    let contents = |text: &str| super::parse_serial(text.as_bytes()).map(|s| s.as_bytes().to_vec());
    assert_eq!(contents("16"), Some(vec![0x10]));
    assert_eq!(contents("0x2C"), Some(vec![0x2c]));
    assert_eq!(contents("128"), Some(vec![0x00, 0x80]));
    assert_eq!(contents("-5"), Some(vec![0xfb]));
    assert_eq!(contents("-128"), Some(vec![0x80]));
    assert_eq!(contents("-256"), Some(vec![0xff, 0x00]));
    assert_eq!(contents("0"), Some(vec![0x00]));
    for refused in ["", "abc", "1x", "0x", "--5", "+5"] {
        assert_eq!(contents(refused), None, "{refused}");
    }
}

/// A server run in this process on a listener the test bound: its exit
/// code and streams arrive on the channel when it ends.
struct Server {
    port: u16,
    done: mpsc::Receiver<(u8, String, String)>,
}

impl Server {
    fn start(extra: &[&str]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("address").port();
        let mut args: Vec<Vec<u8>> = index_args().into_iter().map(String::into_bytes).collect();
        args.extend([b"-port".to_vec(), b"0".to_vec()]);
        args.extend(extra.iter().map(|arg| arg.as_bytes().to_vec()));
        let (sender, done) = mpsc::channel();
        std::thread::spawn(move || {
            let mut input: &[u8] = b"";
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = super::run_on(
                &args,
                listener,
                &mut Io {
                    stdin: Stdin::new(&mut input),
                    stdout: &mut out,
                    stderr: &mut err,
                },
            );
            let _ = sender.send((
                code,
                String::from_utf8_lossy(&out).into_owned(),
                String::from_utf8_lossy(&err).into_owned(),
            ));
        });
        Self { port, done }
    }

    fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect(("127.0.0.1", self.port)).expect("connects");
        stream.set_read_timeout(Some(DEADLINE)).expect("timeout");
        stream
    }

    /// Sends `bytes` and reads the reply to its end.
    fn exchange(&self, bytes: &[u8]) -> Vec<u8> {
        let mut stream = self.connect();
        stream.write_all(bytes).expect("sends");
        let _ = stream.shutdown(Shutdown::Write);
        let mut reply = Vec::new();
        let _ = stream.read_to_end(&mut reply);
        reply
    }

    fn finish(self) -> (u8, String, String) {
        self.done.recv_timeout(DEADLINE).expect("the server ends")
    }
}

fn post(der: &[u8]) -> Vec<u8> {
    [
        format!("POST / HTTP/1.0\r\nContent-Length: {}\r\n\r\n", der.len()).as_bytes(),
        der,
    ]
    .concat()
}

/// The OCSP response an HTTP reply carries.
fn carried(reply: &[u8]) -> OcspResponse {
    let at = reply
        .windows(4)
        .rposition(|window| window == b"\r\n\r\n")
        .expect("a head");
    OcspResponse::from_der(&reply[at + 4..]).expect("a response")
}

fn request() -> Vec<u8> {
    std::fs::read(fixture("requests/plain.der")).expect("request")
}

#[test]
fn the_server_answers_until_nrequest() {
    let server = Server::start(&["-nrequest", "2"]);
    for _ in 0..2 {
        let reply = server.exchange(&post(&request()));
        assert!(
            reply.starts_with(b"HTTP/1.0 200 OK\r\nContent-type: application/ocsp-response\r\n")
        );
        assert_eq!(carried(&reply).status(), ResponseStatus::Successful);
    }
    let (code, out, err) = server.finish();
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("ACCEPT 0.0.0.0:"), "{out}");
    assert_eq!(
        err.matches("ocsp: received request, 1st line: POST / HTTP/1.0\n")
            .count(),
        2,
        "{err}"
    );
}

#[test]
fn a_malformed_first_request_ends_the_server_quietly() {
    let server = Server::start(&[]);
    let reply = server.exchange(b"hello\r\n\r\n");
    assert_eq!(
        reply,
        b"HTTP/1.0 400 Bad Request\r\n\r\n\r\nHTTP/1.0 200 OK\r\nContent-type: application/ocsp-response\r\nContent-Length: 5\r\n\r\n\x30\x03\x0a\x01\x01"
    );
    let (code, out, err) = server.finish();
    assert!(!out.contains("Responder Error"), "{out}");
    assert_eq!(code, 1);
    assert!(err.contains("ocsp: HTTP request does not begin with GET or POST: hello\n"));
}

#[test]
fn a_malformed_request_after_an_answer_says_so() {
    let server = Server::start(&[]);
    let _ = server.exchange(&post(&request()));
    let _ = server.exchange(b"GET / HTTP/1.0\r\n\r\n");
    let (code, out, _) = server.finish();
    assert_eq!(code, 1);
    assert!(
        out.ends_with("Responder Error: malformedrequest (1)\n"),
        "{out}"
    );
}

#[test]
fn ignore_err_keeps_the_server_going() {
    let server = Server::start(&["-ignore_err", "-nrequest", "3"]);
    let long = [b"POST /".as_slice(), &[b'a'; 3000], b" HTTP/1.0\r\n\r\n"].concat();
    let reply = server.exchange(&long);
    assert!(reply.starts_with(b"HTTP/1.0 400 Bad Request\r\n"));
    let reply = server.exchange(b"POST / HTTP/1.0\r\n\r\n\x30\x84\x7f\xff\xff\xff");
    assert!(reply.starts_with(b"HTTP/1.0 400 Bad Request\r\n"));
    let reply = server.exchange(&post(&request()));
    assert_eq!(carried(&reply).status(), ResponseStatus::Successful);
    let (code, _, err) = server.finish();
    assert_eq!(code, 0);
    assert!(err.contains("ocsp: cannot parse HTTP header: missing end of line\n"));
    assert!(err.contains("ocsp: error parsing DER-encoded request content\n"));
}

/// A client that connects and says nothing is dropped at the deadline, and
/// the next client is answered.
#[test]
fn a_silent_client_is_dropped_at_its_deadline() {
    let server = Server::start(&["-timeout", "1", "-nrequest", "1"]);
    let mut silent = server.connect();
    let reply = server.exchange(&post(&request()));
    assert_eq!(carried(&reply).status(), ResponseStatus::Successful);
    let waited = std::time::Instant::now();
    let mut rest = Vec::new();
    let _ = silent.read_to_end(&mut rest);
    assert!(rest.is_empty());
    assert!(
        waited.elapsed() < Duration::from_secs(20),
        "dropped at one second"
    );
    assert_eq!(server.finish().0, 0);
}

/// A body that reads as DER but is no OCSPRequest is malformed, and ends
/// the server without `-ignore_err`.
#[test]
fn a_request_that_is_not_ocsp_ends_the_server() {
    let server = Server::start(&[]);
    let reply = server.exchange(b"POST / HTTP/1.0\r\n\r\n\x30\x03\x02\x01\x05");
    assert!(reply.starts_with(b"HTTP/1.0 400 Bad Request\r\n\r\n\r\n"));
    let (code, _, err) = server.finish();
    assert_eq!(code, 1);
    assert!(err.contains("ocsp: error parsing DER-encoded request content\n"));
}

/// Without `-multi` too, silent clients hold up only their own readers,
/// well before the 30-second deadline drops them.
#[test]
fn silent_clients_hold_up_only_their_readers() {
    let server = Server::start(&["-nrequest", "1"]);
    let _silent: Vec<TcpStream> = (0..4).map(|_| server.connect()).collect();
    let started = std::time::Instant::now();
    let reply = server.exchange(&post(&request()));
    assert_eq!(carried(&reply).status(), ResponseStatus::Successful);
    assert!(started.elapsed() < Duration::from_secs(20));
    assert_eq!(server.finish().0, 0);
}

/// With `-multi`, a silent client holds up only its own reader.
#[test]
fn multi_answers_past_a_silent_client() {
    let server = Server::start(&["-multi", "2", "-timeout", "50", "-nrequest", "1"]);
    let _silent = server.connect();
    let started = std::time::Instant::now();
    let reply = server.exchange(&post(&request()));
    assert_eq!(carried(&reply).status(), ResponseStatus::Successful);
    assert!(started.elapsed() < Duration::from_secs(40));
    // As the oracles' children are started again, `-multi` goes on past
    // `-nrequest` and a malformed request.
    assert!(
        server
            .exchange(b"hello\r\n\r\n")
            .starts_with(b"HTTP/1.0 400")
    );
    let reply = server.exchange(&post(&request()));
    assert_eq!(carried(&reply).status(), ResponseStatus::Successful);
}

#[test]
fn a_taken_port_says_so() {
    let taken = TcpListener::bind("0.0.0.0:0").expect("binds");
    let port = taken.local_addr().expect("address").port().to_string();
    let mut args = index_args();
    args.extend(["-port".to_string(), port.clone()]);
    let (code, _, err) = ocsp(&strings(&args));
    assert_eq!(
        (code, err),
        (1, format!("ocsp: error setting accept on port {port}\n"))
    );
}

/// The client posts as the oracles do and reads the reply.
#[test]
fn the_client_posts_and_reads_a_response() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
    let port = listener.local_addr().expect("address").port();
    let response = std::fs::read(fixture("responses/ca-no-nonce.der")).expect("response");
    let (sender, received) = mpsc::channel();
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let _ = stream.set_read_timeout(Some(DEADLINE));
        let mut head = Vec::new();
        let mut byte = [0u8];
        while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|n| n == 1) {
            head.push(byte[0]);
        }
        let _ = stream.write_all(
            &[
                b"HTTP/1.0 200 OK\r\nContent-Type: application/ocsp-response\r\n\r\n".as_slice(),
                &response,
            ]
            .concat(),
        );
        let _ = sender.send(head);
    });
    let (ca, leaf16) = (certs("ca"), certs("leaf16"));
    let url = format!("http://127.0.0.1:{port}/p?q");
    let (code, out, err) = ocsp(&[
        "-url",
        &url,
        "-header",
        "X=1",
        "-no_proxy",
        "127.0.0.1",
        "-issuer",
        &ca,
        "-cert",
        &leaf16,
        "-no_nonce",
        "-CAfile",
        &ca,
    ]);
    let head = received.recv_timeout(DEADLINE).expect("a request");
    assert_eq!(
        String::from_utf8_lossy(&head),
        "POST /p?q HTTP/1.0\r\nX: 1\r\nHost: 127.0.0.1\r\nContent-Type: application/ocsp-request\r\nContent-Length: 68\r\n\r\n"
    );
    assert_eq!((code, err.as_str()), (0, "Response verify OK\n"));
    assert!(out.starts_with(&format!("{leaf16}: good\n")));
}

#[test]
fn a_client_gives_up_on_a_silent_responder() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
    let port = listener.local_addr().expect("address").port();
    let url = format!("http://127.0.0.1:{port}/");
    let ca = certs("ca");
    let started = std::time::Instant::now();
    let (code, _, err) = ocsp(&[
        "-url",
        &url,
        "-timeout",
        "1",
        "-no_proxy",
        "127.0.0.1",
        "-issuer",
        &ca,
        "-serial",
        "16",
    ]);
    drop(listener);
    assert_eq!((code, err.as_str()), (1, "Error querying OCSP responder\n"));
    assert!(started.elapsed() < Duration::from_secs(30));
}
