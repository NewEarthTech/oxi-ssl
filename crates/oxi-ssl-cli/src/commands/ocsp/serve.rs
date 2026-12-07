//! `ocsp -index -port`: the responder as an HTTP server (RFC 6960 appendix
//! A), as both oracles run it, and bounded against hostile clients.
//!
//! It listens on every IPv4 address, prints `ACCEPT 0.0.0.0:PORT PID=N`,
//! and answers one request at a time, printing each request's first line
//! and its answer's on stderr, as the oracles do. A malformed request gets
//! a 400 status line and a malformedRequest response, then ends the server
//! with exit 1 unless `-ignore_err` says to go on; `-nrequest` ends it with
//! exit 0 after that many requests. When it stops after a response that
//! was not successful and some request was read whole, it prints the
//! status as a client would ("Responder Error"), as both oracles do.
//! Under `-multi` neither ends it: the oracles' children end that way and
//! their parent starts others, so it runs until stopped.
//!
//! Requests are read by threads of their own ([`READERS`], or `-multi`'s
//! count up to [`MOST_READERS`]), each request under a deadline
//! (`-timeout`, or [`REQUEST_TIME`]), so a client that sends slowly or not
//! at all holds up only its own reader, and is dropped without an answer
//! at the deadline. Both oracles read one request at a time with no
//! deadline, and spin a CPU while a client is silent.
//! A reader hands a whole request to the responder through a channel that
//! holds none, so at most one request per reader is in memory, each of at
//! most [`MAX_REQUEST`](crate::http::MAX_REQUEST) bytes. Where the oracles
//! fork a process per `-multi`, this runs threads; the index is read again
//! when its file changes, as the oracles' children do.

use std::io::Write as _;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::{Duration, Instant, SystemTime};

use oxi_ssl::ocsp::{OcspRequest, ResponseStatus};

use super::{
    ResponderFiles, Settings, emit, request_text, responder_error, response_text, write_file,
};
use crate::Io;
use crate::http::{MALFORMED, REQUEST_TIME, Received, Timed, read_request, response_message};
use crate::keys::file::Output;
use crate::opts;
use crate::verification::Stop;

/// The reader threads a server starts without `-multi`: enough that a few
/// silent clients do not hold up the rest until their deadlines.
pub const READERS: u64 = 8;
/// The most reader threads `-multi` starts.
pub const MOST_READERS: u64 = 64;

/// Runs the server until a malformed request or `-nrequest` ends it, and
/// returns the exit code.
pub fn serve(
    settings: &Settings<'_>,
    files: ResponderFiles,
    listener: Option<TcpListener>,
    out: &mut Output<'_>,
    io: &mut Io<'_>,
) -> u8 {
    let Some(port) = settings.listen_port() else {
        return 1;
    };
    let bound = match listener {
        Some(listener) => Ok(listener),
        None => TcpListener::bind(("0.0.0.0", port)),
    };
    let Ok(listener) = bound else {
        say!(
            io.stderr,
            "ocsp: error setting accept on port ",
            port.to_string()
        );
        return 1;
    };
    serve_on(settings, files, &listener, port, out, io)
}

/// [`serve`] on a listener already bound.
fn serve_on(
    settings: &Settings<'_>,
    mut files: ResponderFiles,
    listener: &TcpListener,
    port: u16,
    out: &mut Output<'_>,
    io: &mut Io<'_>,
) -> u8 {
    let bound = listener.local_addr().map_or(port, |address| address.port());
    let _ = writeln!(
        io.stdout,
        "ACCEPT 0.0.0.0:{bound} PID={}",
        std::process::id()
    );
    let _ = io.stdout.flush();
    say!(io.stderr, "ocsp: waiting for OCSP client connections...");
    let time = settings
        .timeout
        .map_or(REQUEST_TIME, |seconds| Duration::from_secs(seconds.max(1)));
    let stop = Arc::new(AtomicBool::new(false));
    let receiver = match start_readers(listener, settings, time, &stop) {
        Some(receiver) => receiver,
        None => {
            say!(
                io.stderr,
                "ocsp: error setting accept on port ",
                port.to_string()
            );
            return 1;
        }
    };
    let code = respond(settings, &mut files, &receiver, time, out, io);
    stop.store(true, Ordering::Relaxed);
    code
}

/// Starts the reader threads, each on its own handle of the listener, and
/// returns the end requests arrive at; `None` when the listener cannot be
/// shared.
fn start_readers(
    listener: &TcpListener,
    settings: &Settings<'_>,
    time: Duration,
    stop: &Arc<AtomicBool>,
) -> Option<Receiver<(TcpStream, Received)>> {
    listener.set_nonblocking(true).ok()?;
    let (sender, receiver) = sync_channel(0);
    let count = settings.multi.unwrap_or(READERS).clamp(1, MOST_READERS);
    for _ in 0..count {
        let listener = listener.try_clone().ok()?;
        let sender = sender.clone();
        let stop = Arc::clone(stop);
        std::thread::spawn(move || read_loop(&listener, &sender, time, &stop));
    }
    Some(receiver)
}

/// Accepts connections and reads one request from each under its deadline,
/// until the server stops. A connection that brings no request is closed;
/// an error accepting one is passed over, as accept(2) asks for the errors
/// it can return for a connection already gone.
fn read_loop(
    listener: &TcpListener,
    sender: &SyncSender<(TcpStream, Received)>,
    time: Duration,
    stop: &AtomicBool,
) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if stream.set_nonblocking(false).is_err() {
                    continue;
                }
                let received = read_request(&mut stream, Instant::now() + time);
                if received == Received::Nothing {
                    continue;
                }
                if sender.send((stream, received)).is_err() {
                    return;
                }
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// Answers the requests the readers hand over, and returns the exit code
/// when one ends the server.
fn respond(
    settings: &Settings<'_>,
    files: &mut ResponderFiles,
    receiver: &Receiver<(TcpStream, Received)>,
    time: Duration,
    out: &mut Output<'_>,
    io: &mut Io<'_>,
) -> u8 {
    let mut read_whole = false;
    let mut count = 0u64;
    let mut index_time = modified(files);
    for (mut stream, received) in receiver {
        let (status, malformed) = match received {
            Received::Request { first_line, der } => {
                say!(io.stderr, "ocsp: received request, 1st line: ", first_line);
                match OcspRequest::from_der(&der) {
                    Ok(request) => {
                        read_whole = true;
                        if settings.multi.is_some() {
                            let now = modified(files);
                            if now != index_time {
                                index_time = now;
                                files.reload();
                            }
                        }
                        match answer(settings, files, &request, &mut stream, time, out, io) {
                            Ok(status) => (status, false),
                            Err(Stop(code)) => return code,
                        }
                    }
                    Err(_) => {
                        say!(io.stderr, "ocsp: error parsing DER-encoded request content");
                        refuse(&mut stream, "HTTP/1.0 400 Bad Request", time, io);
                        (ResponseStatus::MalformedRequest, true)
                    }
                }
            }
            Received::Malformed {
                first_line,
                why,
                status,
            } => {
                if let Some(line) = first_line {
                    say!(io.stderr, "ocsp: received request, 1st line: ", line);
                }
                for line in why {
                    say!(io.stderr, "ocsp: ", line);
                }
                refuse(&mut stream, status, time, io);
                (ResponseStatus::MalformedRequest, true)
            }
            Received::Nothing => continue,
        };
        count += 1;
        // Under `-multi` each oracle child ends after `-nrequest` requests
        // or a malformed one, and its parent starts another, so the server
        // runs until it is stopped.
        let ended = if settings.multi.is_some() {
            None
        } else if malformed && !settings.ignore_err {
            Some(1)
        } else if settings.nrequest.is_some_and(|most| count >= most) {
            Some(0)
        } else {
            None
        };
        if let Some(code) = ended {
            if status != ResponseStatus::Successful && read_whole {
                let _ = emit(out, &responder_error(status), io);
            }
            return code;
        }
    }
    0
}

/// Answers one request read whole, printing and writing what the options
/// ask for, and returns the response's status.
fn answer(
    settings: &Settings<'_>,
    files: &ResponderFiles,
    request: &OcspRequest,
    stream: &mut TcpStream,
    time: Duration,
    out: &mut Output<'_>,
    io: &mut Io<'_>,
) -> Result<ResponseStatus, Stop> {
    if settings.req_text {
        emit(out, &request_text(request), io)?;
    }
    if let Some(file) = settings.reqout {
        write_file(file, request.to_der(), io)?;
    }
    let (response, _) = files.answer(settings, request, io).map_err(|_| Stop(1))?;
    if let Some(file) = settings.respout {
        write_file(file, response.to_der(), io)?;
    }
    if settings.resp_text {
        emit(out, &response_text(&response), io)?;
    }
    send(stream, &response_message(None, response.to_der()), time);
    say!(
        io.stderr,
        "ocsp: sending response, 1st line: HTTP/1.0 200 OK"
    );
    Ok(response.status())
}

/// Answers a malformed request: `status`, then a malformedRequest
/// response.
fn refuse(stream: &mut TcpStream, status: &str, time: Duration, io: &mut Io<'_>) {
    send(stream, &response_message(Some(status), &MALFORMED), time);
    say!(
        io.stderr,
        "ocsp: sending response, 1st line: HTTP/1.0 200 OK"
    );
}

/// Writes `bytes` to the client, giving up at the deadline, and closes the
/// connection.
fn send(stream: &mut TcpStream, bytes: &[u8], time: Duration) {
    let mut timed = Timed {
        stream,
        deadline: Some(Instant::now() + time),
    };
    let _ = timed.write_all(bytes);
    let _ = timed.flush();
    let _ = stream.shutdown(std::net::Shutdown::Write);
}

/// When the index file last changed, if the system says.
fn modified(files: &ResponderFiles) -> Option<SystemTime> {
    std::fs::metadata(opts::path(&files.index_file))
        .and_then(|metadata| metadata.modified())
        .ok()
}
