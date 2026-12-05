//! Joining handshake messages across records (RFC 9846 §5.1).

use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroize;

use crate::Error;

/// The handshake message header: type and 24-bit length.
const MESSAGE_HEADER_LEN: usize = 4;

/// One handshake message.
#[derive(Debug, PartialEq, Eq)]
pub struct HandshakeMessage<'a> {
    /// The handshake type, such as 1 for ClientHello.
    pub msg_type: u8,
    /// The body, after the four-byte header.
    pub body: &'a [u8],
    /// The whole message, header included, as the transcript hashes it.
    pub encoded: &'a [u8],
}

/// Rebuilds handshake messages from the contents of handshake records: a
/// message may span several records, and a record may hold several
/// messages.
///
/// A message whose header announces more than the limit given to
/// [`new`](HandshakeReassembler::new) is refused as soon as its header
/// arrives, before its body is buffered. Both oracles refuse an oversized
/// ClientHello with `illegal_parameter`, and so does this error.
///
/// Handshake messages must not span a key change or be interleaved with
/// records of another type (§5.1): call
/// [`check_boundary`](HandshakeReassembler::check_boundary) before each key
/// change and when a record of another type arrives.
pub struct HandshakeReassembler {
    buffer: Vec<u8>,
    /// Where the first byte not yet returned in a message sits.
    start: usize,
    max_message_len: usize,
}

impl HandshakeReassembler {
    /// A reassembler that refuses messages with a body over
    /// `max_message_len` bytes.
    pub fn new(max_message_len: usize) -> Self {
        Self {
            buffer: Vec::new(),
            start: 0,
            max_message_len,
        }
    }

    /// Appends the content of one handshake record. Take every whole
    /// message with [`next_message`](HandshakeReassembler::next_message)
    /// before the next push.
    ///
    /// The bytes of messages already returned are wiped, and so is every
    /// byte left when the reassembler is dropped.
    pub fn push(&mut self, content: &[u8]) {
        crate::deframer::append_wiping(&mut self.buffer, &mut self.start, content);
    }

    /// The next whole message, or `None` until more records arrive.
    ///
    /// # Errors
    ///
    /// [`Error::HandshakeMessageTooLarge`] for a message whose body is over
    /// the limit.
    pub fn next_message(&mut self) -> Result<Option<HandshakeMessage<'_>>, Error> {
        let available = &self.buffer[self.start..];
        let Some(&[msg_type, high, middle, low]) = available.first_chunk::<MESSAGE_HEADER_LEN>()
        else {
            return Ok(None);
        };
        let len = usize::from(high) << 16 | usize::from(middle) << 8 | usize::from(low);
        if len > self.max_message_len {
            return Err(Error::HandshakeMessageTooLarge);
        }
        let total = MESSAGE_HEADER_LEN + len;
        let Some(encoded) = available.get(..total) else {
            return Ok(None);
        };
        self.start += total;
        Ok(Some(HandshakeMessage {
            msg_type,
            body: &encoded[MESSAGE_HEADER_LEN..],
            encoded,
        }))
    }

    /// Whether a whole message is waiting to be taken.
    ///
    /// # Errors
    ///
    /// As for [`next_message`](HandshakeReassembler::next_message).
    pub(crate) fn has_message(&self) -> Result<bool, Error> {
        let available = &self.buffer[self.start..];
        let Some(&[_, high, middle, low]) = available.first_chunk::<MESSAGE_HEADER_LEN>() else {
            return Ok(false);
        };
        let len = usize::from(high) << 16 | usize::from(middle) << 8 | usize::from(low);
        if len > self.max_message_len {
            return Err(Error::HandshakeMessageTooLarge);
        }
        Ok(available.len() >= MESSAGE_HEADER_LEN + len)
    }

    /// Whether every byte pushed has been returned in a message.
    pub(crate) fn is_on_boundary(&self) -> bool {
        self.start == self.buffer.len()
    }

    /// Checks that no partial message is waiting, as a key change or a
    /// record of another type requires.
    ///
    /// # Errors
    ///
    /// [`Error::IncompleteHandshakeMessage`] if part of a message is
    /// buffered.
    pub fn check_boundary(&self) -> Result<(), Error> {
        if self.start < self.buffer.len() {
            Err(Error::IncompleteHandshakeMessage)
        } else {
            Ok(())
        }
    }
}

impl Drop for HandshakeReassembler {
    fn drop(&mut self) {
        self.buffer.zeroize();
    }
}

impl fmt::Debug for HandshakeReassembler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeReassembler")
            .field("buffered", &(self.buffer.len() - self.start))
            .field("max_message_len", &self.max_message_len)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::HandshakeReassembler;
    use crate::Error;

    /// Messages as (type, body).
    type Messages = Vec<(u8, Vec<u8>)>;

    /// Every message, with every record content pushed in turn, and whether
    /// the reassembler ended on a message boundary.
    fn reassemble(records: &[&[u8]]) -> Result<(Messages, bool), Error> {
        let mut reassembler = HandshakeReassembler::new(1 << 16);
        let mut messages = Vec::new();
        for record in records {
            reassembler.push(record);
            while let Some(message) = reassembler.next_message()? {
                assert_eq!(message.encoded[4..], *message.body);
                assert_eq!(message.encoded[0], message.msg_type);
                messages.push((message.msg_type, message.body.to_vec()));
            }
        }
        Ok((messages, reassembler.check_boundary().is_ok()))
    }

    fn flight() -> Vec<u8> {
        let mut flight = vec![8, 0, 0, 2, 0, 0];
        flight.extend_from_slice(&[11, 0, 1, 0]);
        flight.extend((0..=255).map(|byte: u8| byte));
        flight.extend_from_slice(&[5, 0, 0, 0]);
        flight.extend_from_slice(&[20, 0, 0, 3, 7, 7, 7]);
        flight
    }

    #[test]
    fn one_record_holding_several_messages_splits_into_them() {
        let (messages, aligned) = reassemble(&[&flight()]).expect("valid");
        let types: Vec<u8> = messages.iter().map(|(msg_type, _)| *msg_type).collect();
        assert_eq!(types, [8, 11, 5, 20]);
        assert_eq!(messages[1].1.len(), 256);
        assert_eq!(messages[2].1, Vec::<u8>::new());
        assert!(aligned);
    }

    #[test]
    fn messages_split_across_records_at_every_offset_are_joined() {
        let flight = flight();
        let whole = reassemble(&[&flight]).expect("valid");
        for split in 0..=flight.len() {
            let (head, tail) = flight.split_at(split);
            assert_eq!(
                reassemble(&[head, tail]),
                Ok(whole.clone()),
                "split at {split}"
            );
        }
        let bytes: Vec<&[u8]> = flight.chunks(1).collect();
        assert_eq!(reassemble(&bytes), Ok(whole));
    }

    #[test]
    fn a_partial_message_is_not_a_boundary() {
        let flight = flight();
        for end in [1, 3, 4, 5, 10, 200, flight.len() - 1] {
            let (_, aligned) = reassemble(&[&flight[..end]]).expect("valid so far");
            assert!(!aligned, "end {end}");
        }
        let mut reassembler = HandshakeReassembler::new(100);
        reassembler.push(&[20, 0, 0, 3, 7]);
        assert_eq!(
            reassembler.check_boundary(),
            Err(Error::IncompleteHandshakeMessage)
        );
    }

    #[test]
    fn a_message_over_the_limit_is_refused_on_its_header() {
        let mut reassembler = HandshakeReassembler::new(300);
        reassembler.push(&[11, 0, 1, 0x2c]);
        assert!(matches!(reassembler.next_message(), Ok(None)), "300 bytes");
        let mut reassembler = HandshakeReassembler::new(300);
        reassembler.push(&[11, 0, 1, 0x2d]);
        assert_eq!(
            reassembler.next_message(),
            Err(Error::HandshakeMessageTooLarge)
        );
        let mut reassembler = HandshakeReassembler::new(1 << 20);
        reassembler.push(&[1, 0xff, 0xff, 0xff]);
        assert_eq!(
            reassembler.next_message(),
            Err(Error::HandshakeMessageTooLarge)
        );
    }
}
