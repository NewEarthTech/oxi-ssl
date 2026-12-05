//! Splitting a received byte stream into records (RFC 9846 §5.1), and the
//! read side of the record layer on top of it.

use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

use zeroize::Zeroize;

use crate::record::{HEADER_LEN, MAX_CIPHERTEXT_LEN, MAX_PLAINTEXT_LEN};
use crate::{ContentType, Error, Opener, Plaintext, Record};

/// The most compatibility `change_cipher_spec` records dropped in a row:
/// both oracles finish a handshake after 32 and refuse the 33rd with
/// `unexpected_message`.
const MAX_CHANGE_CIPHER_SPECS: u8 = 32;

/// Drops the bytes of `buffer` before `start`, wiping them, and appends
/// `bytes`. A buffer that must grow moves to a new allocation and wipes
/// the old one, so no freed block keeps a byte that was received.
pub(crate) fn append_wiping(buffer: &mut Vec<u8>, start: &mut usize, bytes: &[u8]) {
    let live = buffer.len() - *start;
    let needed = live + bytes.len();
    if needed > buffer.capacity() {
        let mut grown = Vec::with_capacity(needed.max(2 * buffer.capacity()));
        grown.extend_from_slice(&buffer[*start..]);
        buffer.zeroize();
        *buffer = grown;
    } else if *start > 0 {
        buffer.copy_within(*start.., 0);
        buffer[live..].zeroize();
        buffer.truncate(live);
    }
    *start = 0;
    buffer.extend_from_slice(bytes);
}

/// A record header that has arrived with all of its fragment.
struct Framed {
    content_type: ContentType,
    header: [u8; HEADER_LEN],
    /// Where the fragment sits in the deframer's buffer.
    fragment: Range<usize>,
}

/// Splits the bytes received from a peer, in chunks of any size, into
/// whole records.
///
/// A record is refused as soon as its header arrives if its type is not
/// one TLS 1.3 defines (`unexpected_message`) or its length is over the
/// limit for its type: 2^14 + 256 bytes for `application_data`, the outer
/// type of every protected record, and 2^14 for the others
/// (`record_overflow`). [`finish`](Deframer::finish) refuses a stream that
/// ends inside a record. The legacy record version is not checked: §5.1
/// says to ignore it.
///
/// After an error the stream cannot be trusted, so the connection ends.
#[derive(Default)]
pub struct Deframer {
    buffer: Vec<u8>,
    /// Where the first byte not yet returned in a record sits.
    start: usize,
}

impl Deframer {
    /// An empty deframer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends received bytes. Take every whole record with
    /// [`next_record`](Deframer::next_record) before the next push, so the
    /// buffer holds at most one partial record and the new bytes.
    ///
    /// The bytes of records already returned are wiped, and so is every
    /// byte left when the deframer is dropped.
    pub fn push(&mut self, bytes: &[u8]) {
        append_wiping(&mut self.buffer, &mut self.start, bytes);
    }

    /// The next whole record, or `None` until more bytes arrive.
    ///
    /// # Errors
    ///
    /// [`Error::UnexpectedRecord`] for an unknown content type, and
    /// [`Error::RecordOverflow`] for a length over the limit of the type.
    pub fn next_record(&mut self) -> Result<Option<Record<'_>>, Error> {
        let Some(framed) = self.next_framed()? else {
            return Ok(None);
        };
        Ok(Some(Record {
            content_type: framed.content_type,
            header: framed.header,
            fragment: &mut self.buffer[framed.fragment],
        }))
    }

    /// Checks, when the transport has closed, that no partial record is
    /// left.
    ///
    /// # Errors
    ///
    /// [`Error::TruncatedRecord`] if the stream ended inside a record.
    pub fn finish(&self) -> Result<(), Error> {
        if self.start < self.buffer.len() {
            Err(Error::TruncatedRecord)
        } else {
            Ok(())
        }
    }

    fn next_framed(&mut self) -> Result<Option<Framed>, Error> {
        let available = &self.buffer[self.start..];
        let Some(&header) = available.first_chunk::<HEADER_LEN>() else {
            return Ok(None);
        };
        let content_type = ContentType::from_code(header[0]).ok_or(Error::UnexpectedRecord)?;
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let limit = match content_type {
            ContentType::ApplicationData => MAX_CIPHERTEXT_LEN,
            ContentType::ChangeCipherSpec | ContentType::Alert | ContentType::Handshake => {
                MAX_PLAINTEXT_LEN
            }
        };
        if length > limit {
            return Err(Error::RecordOverflow);
        }
        if available.len() < HEADER_LEN + length {
            return Ok(None);
        }
        let begin = self.start + HEADER_LEN;
        self.start = begin + length;
        Ok(Some(Framed {
            content_type,
            header,
            fragment: begin..self.start,
        }))
    }
}

impl Drop for Deframer {
    fn drop(&mut self) {
        self.buffer.zeroize();
    }
}

impl fmt::Debug for Deframer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Deframer")
            .field("buffered", &(self.buffer.len() - self.start))
            .finish()
    }
}

/// The read side of the record layer: deframes the peer's bytes, opens
/// protected records, and passes over the compatibility
/// `change_cipher_spec` (Appendix E.4).
///
/// Before [`set_opener`](RecordReader::set_opener) it yields plaintext
/// handshake and alert records; after it, only protected records, so a
/// record in the clear is `unexpected_message`, as both oracles answer it,
/// with one exception: an alert in the clear while the handshake is in
/// progress, which a peer that fails before it has keys sends (both
/// oracles do, and read one as the peer's alert). Application data never
/// arrives in the clear.
///
/// While [`allow_change_cipher_spec`](RecordReader::allow_change_cipher_spec)
/// is on, from the first ClientHello until the peer's Finished, a
/// `change_cipher_spec` record holding the single byte 1 is dropped, up to
/// 32 in a row, as both oracles do (§5); the 33rd is refused. Any other
/// `change_cipher_spec` record, and every one while it is off, is
/// `unexpected_message`.
///
/// After an error the connection ends; the reader cannot go on.
#[derive(Default)]
pub struct RecordReader {
    deframer: Deframer,
    opener: Option<Opener>,
    change_cipher_spec: bool,
    /// How many `change_cipher_spec` records were dropped since the last
    /// record of another type.
    change_cipher_specs_dropped: u8,
    /// How many bytes of protected records may still be dropped unread
    /// before record protection starts.
    early_data_skip: usize,
}

impl RecordReader {
    /// A reader with no record protection, which refuses
    /// `change_cipher_spec`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends received bytes; see [`Deframer::push`].
    pub fn push(&mut self, bytes: &[u8]) {
        self.deframer.push(bytes);
    }

    /// Checks, when the transport has closed, that no partial record is
    /// left; see [`Deframer::finish`].
    ///
    /// # Errors
    ///
    /// [`Error::TruncatedRecord`] if the stream ended inside a record.
    pub fn finish(&self) -> Result<(), Error> {
        self.deframer.finish()
    }

    /// Opens every record from now on with `opener`, replacing (and wiping)
    /// any opener before it: at the start of record protection, and at
    /// each key change.
    pub fn set_opener(&mut self, opener: Opener) {
        self.opener = Some(opener);
    }

    /// Whether the handshake is in progress: a compatibility
    /// `change_cipher_spec` record is dropped and an alert in the clear is
    /// read. On from the first ClientHello until the peer's Finished.
    pub fn allow_change_cipher_spec(&mut self, allowed: bool) {
        self.change_cipher_spec = allowed;
    }

    /// Drops protected records that arrive before record protection
    /// starts, up to `budget` bytes of them in all: the 0-RTT data a server
    /// skips after it answers a ClientHello offering early data with a
    /// HelloRetryRequest (§4.3.10). A budget of 0 ends the skipping.
    pub fn skip_early_data(&mut self, budget: usize) {
        self.early_data_skip = budget;
    }

    /// The next record's content, opened if it is protected, or `None`
    /// until more bytes arrive.
    ///
    /// # Errors
    ///
    /// The errors of [`Deframer::next_record`] and [`Opener::open`], and:
    /// [`Error::InvalidChangeCipherSpec`] for a `change_cipher_spec` record
    /// that is not allowed, or the 33rd in a row; [`Error::UnexpectedRecord`]
    /// for application data in the clear, a handshake record in the clear
    /// once records are protected, or an alert in the clear once they are
    /// and the handshake is over; and [`Error::EmptyRecord`] for a plaintext
    /// handshake or alert record with no content.
    pub fn next_plaintext(&mut self) -> Result<Option<Plaintext<'_>>, Error> {
        loop {
            let Some(framed) = self.deframer.next_framed()? else {
                return Ok(None);
            };
            // The fragment is borrowed only on the paths that return it, so
            // the loop may go round again after a dropped change_cipher_spec.
            match framed.content_type {
                ContentType::ChangeCipherSpec => {
                    if self.change_cipher_spec
                        && self.deframer.buffer[framed.fragment] == [1]
                        && self.change_cipher_specs_dropped < MAX_CHANGE_CIPHER_SPECS
                    {
                        self.change_cipher_specs_dropped += 1;
                        continue;
                    }
                    return Err(Error::InvalidChangeCipherSpec);
                }
                ContentType::ApplicationData | ContentType::Handshake | ContentType::Alert => {
                    self.change_cipher_specs_dropped = 0;
                }
            }
            match framed.content_type {
                ContentType::ChangeCipherSpec => return Err(Error::InvalidChangeCipherSpec),
                ContentType::ApplicationData => {
                    let Some(opener) = &mut self.opener else {
                        let len = framed.fragment.len();
                        if len <= self.early_data_skip {
                            self.early_data_skip -= len;
                            continue;
                        }
                        return Err(Error::UnexpectedRecord);
                    };
                    let record = Record {
                        content_type: framed.content_type,
                        header: framed.header,
                        fragment: &mut self.deframer.buffer[framed.fragment],
                    };
                    return opener.open(record).map(Some);
                }
                ContentType::Handshake | ContentType::Alert => {
                    let clear_alert_allowed =
                        framed.content_type == ContentType::Alert && self.change_cipher_spec;
                    if self.opener.is_some() && !clear_alert_allowed {
                        return Err(Error::UnexpectedRecord);
                    }
                    let content = &self.deframer.buffer[framed.fragment];
                    if content.is_empty() {
                        return Err(Error::EmptyRecord);
                    }
                    return Ok(Some(Plaintext {
                        content_type: framed.content_type,
                        content,
                    }));
                }
            }
        }
    }
}

impl fmt::Debug for RecordReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordReader")
            .field("deframer", &self.deframer)
            .field("protected", &self.opener.is_some())
            .field("change_cipher_spec", &self.change_cipher_spec)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{Deframer, RecordReader};
    use crate::record::{MAX_CIPHERTEXT_LEN, MAX_PLAINTEXT_LEN};
    use crate::{CipherSuite, ContentType, Error, Opener, Sealer, TrafficKeys, TrafficSecret};

    /// Records as (type, header, fragment).
    type Records = Vec<(ContentType, [u8; 5], Vec<u8>)>;

    /// Whole records, with every chunk pushed in turn.
    fn deframe(chunks: &[&[u8]]) -> Result<Records, Error> {
        let mut deframer = Deframer::new();
        let mut records = Vec::new();
        for chunk in chunks {
            deframer.push(chunk);
            while let Some(record) = deframer.next_record()? {
                records.push((record.content_type, record.header, record.fragment.to_vec()));
            }
        }
        deframer.finish()?;
        Ok(records)
    }

    fn stream() -> Vec<u8> {
        let mut stream = vec![22, 3, 1, 0, 3, 1, 2, 3];
        stream.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        stream.extend_from_slice(&[23, 3, 3, 0, 0]);
        stream.extend_from_slice(&[21, 3, 3, 0, 2, 2, 40]);
        stream.extend_from_slice(&[23, 3, 3, 1, 0]);
        stream.extend((0..=255).map(|byte: u8| byte));
        stream
    }

    #[test]
    fn a_stream_split_at_every_offset_gives_the_same_records() {
        let stream = stream();
        let whole = deframe(&[&stream]).expect("valid stream");
        assert_eq!(whole.len(), 5);
        assert_eq!(
            whole[0],
            (ContentType::Handshake, [22, 3, 1, 0, 3], vec![1, 2, 3])
        );
        assert_eq!(whole[2].2, Vec::<u8>::new());
        assert_eq!(whole[4].2.len(), 256);
        for split in 0..=stream.len() {
            let (head, tail) = stream.split_at(split);
            assert_eq!(
                deframe(&[head, tail]),
                Ok(whole.clone()),
                "split at {split}"
            );
        }
    }

    #[test]
    fn a_stream_pushed_a_byte_at_a_time_gives_the_same_records() {
        let stream = stream();
        let bytes: Vec<&[u8]> = stream.chunks(1).collect();
        assert_eq!(deframe(&bytes), deframe(&[&stream]));
    }

    #[test]
    fn a_stream_ending_inside_a_record_is_truncated() {
        let stream = stream();
        for end in 1..stream.len() {
            let ends_on_a_record = [8, 14, 19, 26].contains(&end);
            let result = deframe(&[&stream[..end]]);
            if ends_on_a_record {
                assert!(result.is_ok(), "end {end}");
            } else {
                assert_eq!(result, Err(Error::TruncatedRecord), "end {end}");
            }
        }
    }

    #[test]
    fn an_unknown_content_type_is_refused_on_its_header() {
        for content_type in [0u8, 19, 24, 25, 255] {
            let mut deframer = Deframer::new();
            deframer.push(&[content_type, 3, 3, 0, 1]);
            assert_eq!(
                deframer.next_record().err(),
                Some(Error::UnexpectedRecord),
                "type {content_type}"
            );
        }
    }

    #[test]
    fn an_oversized_record_is_refused_on_its_header() {
        let over = |content_type: u8, len: usize| {
            let mut deframer = Deframer::new();
            let mut header = vec![content_type, 3, 3];
            header.extend_from_slice(&(len as u16).to_be_bytes());
            deframer.push(&header);
            deframer.next_record().err()
        };
        assert_eq!(over(23, MAX_CIPHERTEXT_LEN), None);
        assert_eq!(
            over(23, MAX_CIPHERTEXT_LEN + 1),
            Some(Error::RecordOverflow)
        );
        for content_type in [20, 21, 22] {
            assert_eq!(over(content_type, MAX_PLAINTEXT_LEN), None);
            assert_eq!(
                over(content_type, MAX_PLAINTEXT_LEN + 1),
                Some(Error::RecordOverflow),
                "type {content_type}"
            );
        }
    }

    fn keys() -> TrafficKeys {
        TrafficSecret::from_bytes(CipherSuite::Aes128GcmSha256, &[0x33; 32])
            .expect("32 bytes")
            .traffic_keys()
            .expect("derives")
    }

    /// Every record's (type, content), or the first error.
    fn read_all(
        reader: &mut RecordReader,
        bytes: &[u8],
    ) -> Result<Vec<(ContentType, Vec<u8>)>, Error> {
        reader.push(bytes);
        let mut out = Vec::new();
        while let Some(plaintext) = reader.next_plaintext()? {
            out.push((plaintext.content_type, plaintext.content.to_vec()));
        }
        Ok(out)
    }

    const CCS: [u8; 6] = [20, 3, 3, 0, 1, 1];

    #[test]
    fn change_cipher_spec_is_dropped_while_allowed_however_often_it_comes() {
        let mut reader = RecordReader::new();
        reader.allow_change_cipher_spec(true);
        let mut bytes = CCS.to_vec();
        bytes.extend_from_slice(&[22, 3, 3, 0, 1, 9]);
        bytes.extend_from_slice(&CCS);
        bytes.extend_from_slice(&CCS);
        assert_eq!(
            read_all(&mut reader, &bytes),
            Ok(vec![(ContentType::Handshake, vec![9])])
        );
    }

    #[test]
    fn change_cipher_spec_is_refused_when_not_allowed_or_not_the_byte_1() {
        for (allowed, record) in [
            (false, &CCS[..]),
            (true, &[20, 3, 3, 0, 1, 2][..]),
            (true, &[20, 3, 3, 0, 2, 1, 1][..]),
            (true, &[20, 3, 3, 0, 0][..]),
        ] {
            let mut reader = RecordReader::new();
            reader.allow_change_cipher_spec(allowed);
            assert_eq!(
                read_all(&mut reader, record),
                Err(Error::InvalidChangeCipherSpec),
                "{allowed} {record:?}"
            );
        }
    }

    #[test]
    fn change_cipher_spec_is_dropped_between_protected_records() {
        let keys = keys();
        let mut sealer = Sealer::new(&keys);
        let mut bytes = CCS.to_vec();
        let _ = sealer
            .seal(ContentType::Handshake, b"fin", 0, &mut bytes)
            .expect("seals");
        let mut reader = RecordReader::new();
        reader.allow_change_cipher_spec(true);
        reader.set_opener(Opener::new(&keys));
        assert_eq!(
            read_all(&mut reader, &bytes),
            Ok(vec![(ContentType::Handshake, b"fin".to_vec())])
        );
    }

    #[test]
    fn application_data_in_the_clear_is_refused() {
        let mut reader = RecordReader::new();
        assert_eq!(
            read_all(&mut reader, &[23, 3, 3, 0, 1, 0]),
            Err(Error::UnexpectedRecord)
        );
    }

    #[test]
    fn plaintext_records_are_refused_once_records_are_protected() {
        for record in [&[22, 3, 3, 0, 1, 1][..], &[21, 3, 3, 0, 2, 2, 10][..]] {
            let mut reader = RecordReader::new();
            reader.set_opener(Opener::new(&keys()));
            assert_eq!(
                read_all(&mut reader, record),
                Err(Error::UnexpectedRecord),
                "{record:?}"
            );
        }
    }

    #[test]
    fn empty_plaintext_handshake_and_alert_records_are_refused() {
        for record in [&[22, 3, 3, 0, 0][..], &[21, 3, 3, 0, 0][..]] {
            let mut reader = RecordReader::new();
            assert_eq!(read_all(&mut reader, record), Err(Error::EmptyRecord));
        }
    }

    #[test]
    fn a_new_opener_takes_over_from_the_next_record() {
        let first = keys();
        let second = TrafficSecret::from_bytes(CipherSuite::Aes128GcmSha256, &[0x44; 32])
            .expect("32 bytes")
            .traffic_keys()
            .expect("derives");
        let mut bytes = Vec::new();
        let _ = Sealer::new(&first)
            .seal(ContentType::ApplicationData, b"old", 0, &mut bytes)
            .expect("seals");
        let mut reader = RecordReader::new();
        reader.set_opener(Opener::new(&first));
        assert_eq!(
            read_all(&mut reader, &bytes),
            Ok(vec![(ContentType::ApplicationData, b"old".to_vec())])
        );
        let mut later = Vec::new();
        let _ = Sealer::new(&second)
            .seal(ContentType::ApplicationData, b"new", 0, &mut later)
            .expect("seals");
        reader.set_opener(Opener::new(&second));
        assert_eq!(
            read_all(&mut reader, &later),
            Ok(vec![(ContentType::ApplicationData, b"new".to_vec())])
        );
    }

    #[test]
    fn early_data_records_are_dropped_up_to_the_budget() {
        let mut reader = RecordReader::new();
        reader.skip_early_data(30);
        let record = |len: usize| {
            let mut bytes = vec![23, 3, 3, 0, len as u8];
            bytes.resize(5 + len, 0xee);
            bytes
        };
        reader.push(&record(20));
        reader.push(&[]);
        assert!(
            matches!(reader.next_plaintext(), Ok(None)),
            "20 of 30 bytes dropped"
        );
        reader.push(&record(20));
        assert_eq!(reader.next_plaintext().err(), Some(Error::UnexpectedRecord));
    }

    fn change_cipher_spec() -> Vec<u8> {
        vec![20, 3, 3, 0, 1, 1]
    }

    #[test]
    fn thirty_two_change_cipher_specs_in_a_row_are_dropped_and_the_33rd_refused() {
        let mut reader = RecordReader::new();
        reader.allow_change_cipher_spec(true);
        for _ in 0..32 {
            reader.push(&change_cipher_spec());
        }
        reader.push(&[22, 3, 3, 0, 4, 1, 0, 0, 0]);
        assert!(matches!(reader.next_plaintext(), Ok(Some(_))), "32 dropped");
        for _ in 0..32 {
            reader.push(&change_cipher_spec());
        }
        assert!(
            matches!(reader.next_plaintext(), Ok(None)),
            "the count restarts"
        );
        reader.push(&change_cipher_spec());
        assert_eq!(
            reader.next_plaintext().err(),
            Some(Error::InvalidChangeCipherSpec)
        );
    }

    #[test]
    fn a_clear_alert_is_read_during_the_handshake_only() {
        let keys = keys();
        let mut reader = RecordReader::new();
        reader.set_opener(Opener::new(&keys));
        reader.allow_change_cipher_spec(true);
        reader.push(&[21, 3, 3, 0, 2, 2, 40]);
        let alert = reader.next_plaintext().expect("read").expect("an alert");
        assert_eq!(
            (alert.content_type, alert.content),
            (ContentType::Alert, &[2, 40][..])
        );
        reader.allow_change_cipher_spec(false);
        reader.push(&[21, 3, 3, 0, 2, 2, 40]);
        assert_eq!(reader.next_plaintext().err(), Some(Error::UnexpectedRecord));
        let mut reader = RecordReader::new();
        reader.set_opener(Opener::new(&keys));
        reader.allow_change_cipher_spec(true);
        reader.push(&[22, 3, 3, 0, 4, 1, 0, 0, 0]);
        assert_eq!(reader.next_plaintext().err(), Some(Error::UnexpectedRecord));
    }

    #[test]
    fn records_of_16640_bytes_are_framed_and_16641_refused() {
        let mut deframer = Deframer::new();
        let mut wire = vec![23, 3, 3, 0x41, 0x00];
        wire.resize(5 + 16_640, 0);
        deframer.push(&wire);
        assert_eq!(
            deframer
                .next_record()
                .expect("16,640 bytes")
                .map(|r| r.fragment.len()),
            Some(16_640)
        );
        let mut deframer = Deframer::new();
        deframer.push(&[23, 3, 3, 0x41, 0x01]);
        assert_eq!(deframer.next_record().err(), Some(Error::RecordOverflow));
    }

    #[test]
    fn append_wiping_keeps_only_the_unread_bytes() {
        let mut buffer = Vec::with_capacity(8);
        let mut start = 0;
        super::append_wiping(&mut buffer, &mut start, b"abcdef");
        start = 4;
        super::append_wiping(&mut buffer, &mut start, b"gh");
        assert_eq!((buffer.as_slice(), start), (&b"efgh"[..], 0));
        start = 1;
        super::append_wiping(&mut buffer, &mut start, b"ijklmnopqrstuvwxyz");
        assert_eq!(buffer, b"fghijklmnopqrstuvwxyz");
    }
}
