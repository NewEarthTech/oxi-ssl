//! What a connection waits on: bytes from the peer and lines from stdin,
//! as events on one channel, so a command reacts to whichever comes first
//! as the oracle's `select` loop does.
//!
//! The channel holds [`QUEUE`] events at most. Once it is full, the thread
//! reading the socket waits to hand over what it read and reads no more,
//! so a peer that sends faster than the command takes its data in (a
//! client that never reads `-rev`'s answers, a server writing to a stdout
//! nobody reads) meets TCP's backpressure rather than filling memory.
//!
//! The process's stdin is read from a thread of its own, on a duplicate
//! of its descriptor, so the command can end while the thread still waits
//! for a line, as the oracle ends when the peer closes. Any other stdin,
//! such as the bytes a test hands a command in process, is read whole
//! before the connection starts, a chunk per read, into the events the
//! connection takes first.

use std::collections::VecDeque;
use std::io::Read;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};

use super::socket::Socket;
use crate::Io;

/// The most bytes one read of stdin takes, as one chunk: a command letter
/// counts only at the start of a chunk, as in the oracle.
pub const CHUNK: usize = 16 * 1024;

/// The most events the channel holds: with reads of a socket's
/// [`CHUNK`] bytes and a little more, some 70 KiB.
pub const QUEUE: usize = 4;

/// Something a connection waits for.
#[derive(Debug)]
pub enum Event {
    /// Bytes from connection `id`.
    Net(u64, Vec<u8>),
    /// Connection `id` ended: the peer closed it, or, with `true`, a read
    /// failed, as on a connection the peer reset.
    NetEnd(u64, bool),
    /// A chunk of stdin.
    Input(Vec<u8>),
    /// Stdin ended.
    InputEnd,
}

/// The channel a command's events come on, [`QUEUE`] events deep.
pub fn channel() -> (SyncSender<Event>, Receiver<Event>) {
    sync_channel(QUEUE)
}

/// Starts delivering stdin to `events`, and returns the events that come
/// first: the bytes a passphrase read took past its line, and the whole
/// of a stdin that is not the process's.
pub fn pump_stdin(io: &mut Io<'_>, events: &SyncSender<Event>) -> VecDeque<Event> {
    let mut first = VecDeque::new();
    let held = io.stdin.take_held();
    if !held.is_empty() {
        first.push_back(Event::Input(held.to_vec()));
    }
    if !io.stdin.is_process() {
        forward(&mut io.stdin, |event| {
            first.push_back(event);
            true
        });
    } else if let Some(file) = process_stdin() {
        let events = events.clone();
        std::thread::spawn(move || forward(file, |event| events.send(event).is_ok()));
    } else {
        first.push_back(Event::InputEnd);
    }
    first
}

/// Hands `send` every chunk `reader` gives, then the end, until `send`
/// says no more.
fn forward(mut reader: impl Read, mut send: impl FnMut(Event) -> bool) {
    let mut buffer = vec![0u8; CHUNK];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                if !send(Event::Input(
                    buffer.get(..read).unwrap_or_default().to_vec(),
                )) {
                    return;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    send(Event::InputEnd);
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
/// what it reads to `events`, waiting while the channel is full, and ends
/// when the socket does. The caller shuts the socket down and takes the
/// events left to stop it ([`super::link::Link::into_pending`]).
pub fn pump_socket<'scope>(
    scope: &'scope std::thread::Scope<'scope, '_>,
    id: u64,
    socket: Socket,
    events: SyncSender<Event>,
) {
    scope.spawn(move || {
        let mut socket = socket;
        let mut buffer = vec![0u8; CHUNK + 512];
        loop {
            match socket.receive(&mut buffer) {
                Ok(0) => {
                    let _ = events.send(Event::NetEnd(id, false));
                    return;
                }
                Err(_) => {
                    let _ = events.send(Event::NetEnd(id, true));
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
