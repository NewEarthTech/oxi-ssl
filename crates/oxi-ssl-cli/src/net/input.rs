//! What a connection waits on: bytes from the peer and lines from stdin,
//! as events on one channel, so a command reacts to whichever comes first
//! as the oracle's `select` loop does.
//!
//! The process's stdin is read from a thread of its own, on a duplicate
//! of its descriptor, so the command can end while the thread still waits
//! for a line, as the oracle ends when the peer closes. Any other stdin,
//! such as the bytes a test hands a command in process, is read whole
//! before the connection starts, a chunk per read.

use std::io::Read;
use std::net::TcpStream;
use std::sync::mpsc::Sender;

use crate::Io;

/// The most bytes one read of stdin takes, as one chunk: a command letter
/// counts only at the start of a chunk, as in the oracle.
pub const CHUNK: usize = 16 * 1024;

/// Something a connection waits for.
#[derive(Debug)]
pub enum Event {
    /// Bytes from connection `id`.
    Net(u64, Vec<u8>),
    /// Connection `id` ended: the peer closed it, or a read failed.
    NetEnd(u64),
    /// A chunk of stdin.
    Input(Vec<u8>),
    /// Stdin ended.
    InputEnd,
}

/// Starts delivering stdin to `events`: the bytes a passphrase read took
/// past its line first, then the stream.
pub fn pump_stdin(io: &mut Io<'_>, events: &Sender<Event>) {
    let held = io.stdin.take_held();
    if !held.is_empty() {
        let _ = events.send(Event::Input(held.to_vec()));
    }
    if io.stdin.is_process() {
        match process_stdin() {
            Some(file) => {
                let events = events.clone();
                std::thread::spawn(move || forward(file, &events));
            }
            None => {
                let _ = events.send(Event::InputEnd);
            }
        }
        return;
    }
    forward(&mut io.stdin, events);
}

/// Sends every chunk `reader` gives, then the end.
fn forward(mut reader: impl Read, events: &Sender<Event>) {
    let mut buffer = vec![0u8; CHUNK];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                if events
                    .send(Event::Input(
                        buffer.get(..read).unwrap_or_default().to_vec(),
                    ))
                    .is_err()
                {
                    return;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    let _ = events.send(Event::InputEnd);
}

/// A duplicate of the process's stdin descriptor, read without std's
/// lock, which the command's own stdin holds.
#[cfg(unix)]
fn process_stdin() -> Option<std::fs::File> {
    use std::os::fd::AsFd;
    std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .ok()
        .map(std::fs::File::from)
}

#[cfg(windows)]
fn process_stdin() -> Option<std::fs::File> {
    use std::os::windows::io::AsHandle;
    std::io::stdin()
        .as_handle()
        .try_clone_to_owned()
        .ok()
        .map(std::fs::File::from)
}

#[cfg(not(any(unix, windows)))]
fn process_stdin() -> Option<std::fs::File> {
    None
}

/// Starts reading connection `id` from a thread of `scope`, which sends
/// what it reads to `events` and ends when the socket does. The caller
/// shuts the socket down to stop it.
pub fn pump_socket<'scope>(
    scope: &'scope std::thread::Scope<'scope, '_>,
    id: u64,
    socket: TcpStream,
    events: Sender<Event>,
) {
    scope.spawn(move || {
        let mut socket = socket;
        let mut buffer = vec![0u8; CHUNK + 512];
        loop {
            match socket.read(&mut buffer) {
                Ok(0) | Err(_) => {
                    let _ = events.send(Event::NetEnd(id));
                    return;
                }
                Ok(read) => {
                    let bytes = buffer.get(..read).unwrap_or_default().to_vec();
                    if events.send(Event::Net(id, bytes)).is_err() {
                        return;
                    }
                }
            }
        }
    });
}
