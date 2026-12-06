//! The transcript hash (RFC 9846 §4.1).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_hash::{Algorithm, Digest, Sha256, Sha384};

use crate::suite::{MAX_HASH_LEN, SuiteHash};
use crate::{CipherSuite, Error};

/// The handshake type of the synthetic message that replaces the first
/// ClientHello after a HelloRetryRequest.
const MESSAGE_HASH: u8 = 254;

/// A hash of handshake messages: the `Messages` argument of Derive-Secret
/// and the input of a Finished or binder HMAC (§4.1, §7.1).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TranscriptHash {
    hash: SuiteHash,
    bytes: [u8; MAX_HASH_LEN],
}

impl TranscriptHash {
    /// The hash of `data` alone.
    pub(crate) fn of(hash: SuiteHash, data: &[u8]) -> Self {
        let mut running = Running::new(hash);
        running.update(data);
        running.finish()
    }

    /// The hash function.
    pub fn algorithm(&self) -> Algorithm {
        self.hash.algorithm()
    }

    pub(crate) fn suite_hash(&self) -> SuiteHash {
        self.hash
    }

    /// The hash value, as long as the hash's output.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.hash.output_len()]
    }
}

impl fmt::Debug for TranscriptHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TranscriptHash({:?}, ", self.hash.algorithm())?;
        for byte in self.as_bytes() {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// A running hash of the suite's hash function.
#[derive(Clone)]
enum Running {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl Running {
    fn new(hash: SuiteHash) -> Self {
        match hash {
            SuiteHash::Sha256 => Self::Sha256(Sha256::default()),
            SuiteHash::Sha384 => Self::Sha384(Sha384::default()),
        }
    }

    fn hash(&self) -> SuiteHash {
        match self {
            Self::Sha256(_) => SuiteHash::Sha256,
            Self::Sha384(_) => SuiteHash::Sha384,
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(state) => state.update(data),
            Self::Sha384(state) => state.update(data),
        }
    }

    fn finish(mut self) -> TranscriptHash {
        let mut bytes = [0u8; MAX_HASH_LEN];
        let hash = self.hash();
        match &mut self {
            Self::Sha256(state) => finish_into(state, &mut bytes),
            Self::Sha384(state) => finish_into(state, &mut bytes),
        }
        TranscriptHash { hash, bytes }
    }
}

fn finish_into<D: Digest>(state: &mut D, bytes: &mut [u8; MAX_HASH_LEN]) {
    let mut out = D::ZEROED_OUTPUT;
    state.finalize_into(&mut out);
    for (slot, byte) in bytes.iter_mut().zip(out.as_ref()) {
        *slot = *byte;
    }
}

#[derive(Clone)]
enum State {
    /// No suite yet: the messages are kept until one is chosen.
    Buffered(Vec<u8>),
    Hashing(Box<Running>),
}

/// The running transcript hash of a handshake (§4.1).
///
/// A client sends its ClientHello before it knows the cipher suite, and so
/// before it knows the hash. A transcript starts without one and keeps the
/// messages it is given; [`select`](Transcript::select) chooses the suite's
/// hash once, hashes what was kept, and from then on hashes each message as
/// it is added.
///
/// [`hello_retry_request`](Transcript::hello_retry_request) applies the
/// HelloRetryRequest rule: the first ClientHello is replaced with a
/// synthetic `message_hash` message holding its hash.
///
/// # Examples
///
/// ```
/// use oxi_ssl_tls::{CipherSuite, Transcript};
///
/// let mut transcript = Transcript::new();
/// transcript.add(&[1, 0, 0, 0]); // a (truncated) ClientHello
/// transcript.select(CipherSuite::Aes128GcmSha256)?;
/// transcript.add(&[2, 0, 0, 0]); // a (truncated) ServerHello
/// assert_eq!(transcript.hash()?.as_bytes().len(), 32);
/// # Ok::<(), oxi_ssl_tls::Error>(())
/// ```
#[derive(Clone)]
pub struct Transcript {
    state: State,
    /// How many messages the transcript holds, the synthetic one included.
    messages: usize,
    /// Whether the HelloRetryRequest rule has been applied.
    retried: bool,
}

impl Default for Transcript {
    fn default() -> Self {
        Self::new()
    }
}

impl Transcript {
    /// An empty transcript with no hash chosen.
    pub fn new() -> Self {
        Self {
            state: State::Buffered(Vec::new()),
            messages: 0,
            retried: false,
        }
    }

    /// Adds one handshake message, with its four-byte header and without
    /// any record header.
    pub fn add(&mut self, message: &[u8]) {
        match &mut self.state {
            State::Buffered(buffer) => buffer.extend_from_slice(message),
            State::Hashing(running) => running.update(message),
        }
        self.messages += 1;
    }

    /// The messages added so far, while no suite is selected: the
    /// ClientHello a TLS 1.2 handshake's transcript starts with.
    pub(crate) fn into_buffered(self) -> Option<alloc::vec::Vec<u8>> {
        match self.state {
            State::Buffered(buffer) => Some(buffer),
            State::Hashing(_) => None,
        }
    }

    /// Chooses the hash of `suite` and hashes the messages added so far.
    /// Choosing a suite with the same hash again does nothing.
    ///
    /// # Errors
    ///
    /// [`Error::WrongHash`] if a suite with another hash was chosen before.
    pub fn select(&mut self, suite: CipherSuite) -> Result<(), Error> {
        let hash = suite.suite_hash();
        match &self.state {
            State::Hashing(running) if running.hash() == hash => Ok(()),
            State::Hashing(_) => Err(Error::WrongHash),
            State::Buffered(buffer) => {
                let mut running = Box::new(Running::new(hash));
                running.update(buffer);
                self.state = State::Hashing(running);
                Ok(())
            }
        }
    }

    /// Applies the HelloRetryRequest rule (§4.1): chooses the hash of
    /// `suite`, the suite the HelloRetryRequest names, and replaces the
    /// first ClientHello with the message `message_hash`, which holds
    /// `Hash(ClientHello1)`. Add the HelloRetryRequest itself next.
    ///
    /// # Errors
    ///
    /// [`Error::HelloRetryOutOfOrder`] unless the transcript holds exactly
    /// one message and the rule has not been applied yet, and
    /// [`Error::WrongHash`] as for [`select`](Transcript::select).
    pub fn hello_retry_request(&mut self, suite: CipherSuite) -> Result<(), Error> {
        if self.messages != 1 || self.retried {
            return Err(Error::HelloRetryOutOfOrder);
        }
        self.select(suite)?;
        let client_hello = self.hash()?;
        let digest = client_hello.as_bytes();
        let mut running = Box::new(Running::new(client_hello.suite_hash()));
        // A hash is at most 48 bytes, so its length fits the last byte of
        // the 24-bit message length.
        let header = [MESSAGE_HASH, 0, 0, digest.len() as u8];
        running.update(&header);
        running.update(digest);
        self.state = State::Hashing(running);
        self.retried = true;
        Ok(())
    }

    /// The hash of the messages added so far.
    ///
    /// # Errors
    ///
    /// [`Error::HashNotSelected`] before a suite is chosen.
    pub fn hash(&self) -> Result<TranscriptHash, Error> {
        self.hash_with(&[])
    }

    /// The hash of the messages added so far followed by `partial`, without
    /// adding it: a PSK binder covers a ClientHello cut short before its
    /// binders (§4.3.11.2).
    ///
    /// # Errors
    ///
    /// [`Error::HashNotSelected`] before a suite is chosen.
    pub fn hash_with(&self, partial: &[u8]) -> Result<TranscriptHash, Error> {
        let State::Hashing(running) = &self.state else {
            return Err(Error::HashNotSelected);
        };
        let mut running = Running::clone(running);
        running.update(partial);
        Ok(running.finish())
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use oxi_ssl_hash::{Digest, Sha256, Sha384};

    use super::{Transcript, TranscriptHash};
    use crate::suite::SuiteHash;
    use crate::{CipherSuite, Error};

    fn sha256(parts: &[&[u8]]) -> Vec<u8> {
        let mut state = Sha256::default();
        for part in parts {
            state.update(part);
        }
        let mut out = [0u8; 32];
        state.finalize_into(&mut out);
        out.to_vec()
    }

    fn sha384(data: &[u8]) -> Vec<u8> {
        let mut out = [0u8; 48];
        let mut state = Sha384::default();
        state.update(data);
        state.finalize_into(&mut out);
        out.to_vec()
    }

    #[test]
    fn hash_is_refused_before_a_suite_is_chosen() {
        let mut transcript = Transcript::new();
        transcript.add(b"client hello");
        assert_eq!(transcript.hash(), Err(Error::HashNotSelected));
    }

    #[test]
    fn messages_added_before_selection_are_hashed_with_the_chosen_hash() {
        let mut transcript = Transcript::new();
        transcript.add(b"first");
        transcript
            .select(CipherSuite::Aes256GcmSha384)
            .expect("first selection");
        transcript.add(b"second");
        let hash = transcript.hash().expect("selected");
        assert_eq!(hash.as_bytes(), sha384(b"firstsecond"));
    }

    #[test]
    fn selecting_another_suite_with_the_same_hash_is_allowed() {
        let mut transcript = Transcript::new();
        transcript
            .select(CipherSuite::Aes128GcmSha256)
            .expect("first selection");
        assert_eq!(
            transcript.select(CipherSuite::ChaCha20Poly1305Sha256),
            Ok(())
        );
        assert_eq!(
            transcript.select(CipherSuite::Aes256GcmSha384),
            Err(Error::WrongHash)
        );
    }

    #[test]
    fn hash_with_leaves_the_transcript_unchanged() {
        let mut transcript = Transcript::new();
        transcript.add(b"one");
        transcript
            .select(CipherSuite::Aes128GcmSha256)
            .expect("selected");
        let with = transcript.hash_with(b"two").expect("selected");
        assert_eq!(with.as_bytes(), sha256(&[b"onetwo"]));
        assert_eq!(
            transcript.hash().expect("selected").as_bytes(),
            sha256(&[b"one"])
        );
    }

    #[test]
    fn hello_retry_request_replaces_client_hello_with_message_hash() {
        let client_hello = b"\x01\x00\x00\x02hi";
        let hello_retry = b"\x02\x00\x00\x01r";
        let mut transcript = Transcript::new();
        transcript.add(client_hello);
        transcript
            .hello_retry_request(CipherSuite::Aes128GcmSha256)
            .expect("first ClientHello only");
        transcript.add(hello_retry);
        let inner = sha256(&[client_hello]);
        let expected = sha256(&[&[254, 0, 0, 32], &inner, hello_retry]);
        assert_eq!(transcript.hash().expect("selected").as_bytes(), expected);
    }

    #[test]
    fn hello_retry_request_uses_sha384_lengths_for_sha384_suites() {
        let mut transcript = Transcript::new();
        transcript.add(b"ch1");
        transcript
            .hello_retry_request(CipherSuite::Aes256GcmSha384)
            .expect("first ClientHello only");
        let mut message_hash = alloc::vec![254, 0, 0, 48];
        message_hash.extend(sha384(b"ch1"));
        assert_eq!(
            transcript.hash().expect("selected").as_bytes(),
            sha384(&message_hash)
        );
    }

    #[test]
    fn hello_retry_request_is_refused_unless_one_message_is_held() {
        let mut empty = Transcript::new();
        assert_eq!(
            empty.hello_retry_request(CipherSuite::Aes128GcmSha256),
            Err(Error::HelloRetryOutOfOrder)
        );
        let mut two = Transcript::new();
        two.add(b"a");
        two.add(b"b");
        assert_eq!(
            two.hello_retry_request(CipherSuite::Aes128GcmSha256),
            Err(Error::HelloRetryOutOfOrder)
        );
    }

    #[test]
    fn hello_retry_request_is_refused_a_second_time() {
        let mut transcript = Transcript::new();
        transcript.add(b"ch1");
        transcript
            .hello_retry_request(CipherSuite::Aes128GcmSha256)
            .expect("first ClientHello only");
        assert_eq!(
            transcript.hello_retry_request(CipherSuite::Aes128GcmSha256),
            Err(Error::HelloRetryOutOfOrder)
        );
    }

    #[test]
    fn the_hash_of_nothing_is_the_empty_digest() {
        assert_eq!(
            TranscriptHash::of(SuiteHash::Sha256, b"").as_bytes(),
            sha256(&[])
        );
        assert_eq!(
            TranscriptHash::of(SuiteHash::Sha384, b"").as_bytes(),
            sha384(b"")
        );
    }
}
