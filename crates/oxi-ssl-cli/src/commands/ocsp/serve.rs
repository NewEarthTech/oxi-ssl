//! `ocsp -index -port`: the responder as an HTTP server (RFC 6960 appendix
//! A), as both oracles run it, and bounded against hostile clients.
//!
//! It listens on every IPv4 address, prints `ACCEPT 0.0.0.0:PORT PID=N`,
//! and answers one request at a time, printing each request's first line
//! and its answer's on stderr, as the oracles do. A malformed request gets
//! a 400 status line and a malformedRequest response. After each response
//! that is not successful, once some request has been read whole, it
//! prints the status as a client would ("Responder Error"), and it ends
//! the server with exit 1 unless `-ignore_err` says to go on;
//! `-nrequest` ends it with exit 0 after that many requests, as both
//! oracles do. Under `-multi` neither ends it: the oracles' children end
//! that way and their parent starts others, so it runs until stopped.
//!
//! One thread accepts connections, and each gets a reader thread of its
//! own, at most [`READERS`] at once (or `-multi`'s count, up to
//! [`MOST_READERS`]); while that many are reading, further connections wait
//! in the listen queue. A client must send its first byte within
//! [`FIRST_BYTE`] (or `-timeout`, when shorter) and its whole request
//! within `-timeout` (or [`REQUEST_TIME`]), or it is dropped without an
//! answer. So a socket that sends nothing holds a reader for [`FIRST_BYTE`]
//! at most, and it takes as many clients as there are readers, each
//! sending slowly for the whole deadline, to hold the server up until the
//! deadline. Both
//! oracles read one request at a time with no deadline, so one silent
//! client stops them, and they spin a CPU meanwhile.
//! A reader hands a whole request to the responder through a channel that
//! holds none, so at most one request per reader is in memory, each of at
//! most [`MAX_REQUEST`](crate::http::MAX_REQUEST) bytes. Where the oracles
//! fork a process per `-multi`, this runs threads; the index is read again
//! when its file changes, as the oracles' children do.
//!
//! After each answer the server shuts its side and reads on, dropping
//! what comes, until the client closes, [`LINGER`] passes, or
//! [`LINGER_BYTES`] have come, and only then closes: closing with input
//! unread resets the connection, and on Windows the reset discards the
//! answer before the client reads it. Both oracles close with the input
//! unread. The reader of a request lingers once it is answered, so the
//! responder waits on no client, but the responder lingers itself after
//! the answer that ends the server, since the process ends next.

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
use crate::http::{
    MALFORMED, MAX_REQUEST, REQUEST_TIME, Received, Timed, read_request, response_message,
};
use crate::keys::file::Output;
use crate::opts;
use crate::verification::Stop;

/// A request read whole, its connection, and the way the connection goes
/// back to its reader once answered.
type Handed = (TcpStream, Received, SyncSender<TcpStream>);

/// The requests a server reads at once without `-multi`.
pub const READERS: usize = 32;
/// The most requests `-multi` has a server read at once.
pub const MOST_READERS: usize = 64;
/// How long a client may stay silent after connecting.
pub const FIRST_BYTE: Duration = Duration::from_secs(2);
/// How long the server reads on after an answer, waiting for the client
/// to close.
pub const LINGER: Duration = Duration::from_secs(1);
/// The most the server reads on after an answer: what is left of a
/// request refused unread, a line or a body of [`MAX_REQUEST`] bytes,
/// fits.
pub const LINGER_BYTES: u64 = 2 * MAX_REQUEST as u64;
/// How often the accepting thread looks for a connection while none waits,
/// and for a free reader while none is.
const POLL: Duration = Duration::from_millis(10);

/// Runs the server until a response that is not successful or `-nrequest`
/// ends it, and returns the exit code.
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
    let readers = settings.multi.map_or(READERS, |count| {
        usize::try_from(count)
            .unwrap_or(MOST_READERS)
            .clamp(1, MOST_READERS)
    });
    let receiver = match start_accepting(listener, readers, time, &stop) {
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

/// Starts the thread that accepts connections on a handle of the listener,
/// and returns the end requests arrive at; `None` when the listener cannot
/// be shared.
fn start_accepting(
    listener: &TcpListener,
    readers: usize,
    time: Duration,
    stop: &Arc<AtomicBool>,
) -> Option<Receiver<Handed>> {
    listener.set_nonblocking(true).ok()?;
    let listener = listener.try_clone().ok()?;
    let (sender, receiver) = sync_channel(0);
    let stop = Arc::clone(stop);
    std::thread::Builder::new()
        .spawn(move || accept_loop(&listener, &sender, readers, time, &stop))
        .ok()?;
    Some(receiver)
}

/// Accepts connections while fewer than `readers` are being read, and
/// reads each on a thread of its own, until the server stops. An error
/// accepting one is passed over, as accept(2) asks for the errors it can
/// return for a connection already gone.
fn accept_loop(
    listener: &TcpListener,
    sender: &SyncSender<Handed>,
    readers: usize,
    time: Duration,
    stop: &AtomicBool,
) {
    let (finished, done) = sync_channel::<()>(readers);
    let mut reading = 0;
    while !stop.load(Ordering::Relaxed) {
        while done.try_recv().is_ok() {
            reading -= 1;
        }
        if reading == readers {
            if done.recv_timeout(POLL).is_ok() {
                reading -= 1;
            }
            continue;
        }
        let Ok((stream, _)) = listener.accept() else {
            std::thread::sleep(POLL);
            continue;
        };
        let sender = sender.clone();
        let finished = finished.clone();
        let started = std::thread::Builder::new().spawn(move || {
            read_one(stream, &sender, time);
            let _ = finished.send(());
        });
        if started.is_ok() {
            reading += 1;
        }
    }
}

/// Reads one request from `stream`, hands it to the responder, and
/// lingers once it is answered; a client that sends nothing within
/// [`FIRST_BYTE`], or no whole request within `time`, is closed without
/// an answer.
fn read_one(mut stream: TcpStream, sender: &SyncSender<Handed>, time: Duration) {
    let deadline = Instant::now() + time;
    let waits = stream.set_nonblocking(false).is_ok()
        && stream.set_read_timeout(Some(FIRST_BYTE.min(time))).is_ok()
        && stream.peek(&mut [0]).is_ok_and(|read| read > 0);
    if !waits {
        return;
    }
    let received = read_request(&mut stream, deadline);
    if received == Received::Nothing {
        return;
    }
    let (back, answered) = sync_channel(1);
    if sender.send((stream, received, back)).is_ok()
        && let Ok(stream) = answered.recv()
    {
        linger(stream);
    }
}

/// Answers the requests the readers hand over, and returns the exit code
/// when one ends the server.
fn respond(
    settings: &Settings<'_>,
    files: &mut ResponderFiles,
    receiver: &Receiver<Handed>,
    time: Duration,
    out: &mut Output<'_>,
    io: &mut Io<'_>,
) -> u8 {
    let mut read_whole = false;
    let mut count = 0u64;
    let mut index_time = modified(files);
    for (mut stream, received, back) in receiver {
        let status = match received {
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
                            Ok(status) => status,
                            Err(Stop(code)) => return code,
                        }
                    }
                    Err(_) => {
                        say!(io.stderr, "ocsp: error parsing DER-encoded request content");
                        refuse(&mut stream, "HTTP/1.0 400 Bad Request", time, io);
                        ResponseStatus::MalformedRequest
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
                ResponseStatus::MalformedRequest
            }
            Received::Nothing => continue,
        };
        count += 1;
        let failed = status != ResponseStatus::Successful;
        if failed && read_whole {
            let _ = emit(out, &responder_error(status), io);
        }
        // Under `-multi` each oracle child ends after `-nrequest` requests
        // or a failed one, and its parent starts another, so the server
        // runs until it is stopped.
        let end = if settings.multi.is_some() {
            None
        } else if failed && !settings.ignore_err {
            Some(1)
        } else if settings.nrequest.is_some_and(|most| count >= most) {
            Some(0)
        } else {
            None
        };
        if let Some(code) = end {
            linger(stream);
            return code;
        }
        let _ = back.send(stream);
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

/// Reads and drops what the client sends after its answer, until it
/// closes, [`LINGER`] passes, or [`LINGER_BYTES`] have come, then closes
/// the connection, with nothing unread unless a bound was reached.
fn linger(mut stream: TcpStream) {
    let mut timed = Timed {
        stream: &mut stream,
        deadline: Some(Instant::now() + LINGER),
    };
    let mut left = std::io::Read::take(&mut timed, LINGER_BYTES);
    let _ = std::io::copy(&mut left, &mut std::io::sink());
}

/// When the index file last changed, if the system says.
fn modified(files: &ResponderFiles) -> Option<SystemTime> {
    std::fs::metadata(opts::path(&files.index_file))
        .and_then(|metadata| metadata.modified())
        .ok()
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    /// A client that never reads its response holds the responder only
    /// until the write's deadline, however large the response: 64 MiB is
    /// past what any system's socket buffers take.
    #[test]
    fn a_response_nobody_reads_is_dropped_at_its_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
        let address = listener.local_addr().expect("address");
        let client = TcpStream::connect(address).expect("connects");
        let (mut server, _) = listener.accept().expect("accepts");
        let (sender, sent) = mpsc::channel();
        std::thread::spawn(move || {
            let started = Instant::now();
            super::send(&mut server, &vec![0; 64 << 20], Duration::from_secs(1));
            let _ = sender.send(started.elapsed());
        });
        let took = sent
            .recv_timeout(Duration::from_secs(60))
            .expect("the write gives up at its deadline");
        drop(client);
        assert!(took < Duration::from_secs(30), "{took:?}");
    }
}
