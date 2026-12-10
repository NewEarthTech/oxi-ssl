//! The TLS 1.3 record layer: the deframer, the record reader with and
//! without record protection, and handshake message reassembly.
//!
//! The first input byte sets how the rest is read. Bit 7 picks protected
//! records, bit 6 allows the compatibility `change_cipher_spec`, and the
//! low six bits less one give how many bytes each push hands the reader.
//! Plaintext input is a stream of records, read once as it comes and once
//! by a reader that skips protected records before record protection, as
//! a server skips refused 0-RTT data, up to a budget of 97 bytes for each
//! byte a push hands it. Protected input is a list of
//! inner plaintexts, each a 16-bit length and its bytes, that the target
//! seals under fixed TLS_AES_128_GCM_SHA256 keys, as RFC 9846 §5.2 and
//! §5.3 lay out, so the reader opens them and parses what it finds.

use oxi_ssl_symm::{Aead, Aes128Gcm};
use oxi_ssl_tls::{
    Alert, CipherSuite, ContentType, Deframer, HandshakeReassembler, Opener, RecordReader,
    TrafficKeys, TrafficSecret, write_plaintext,
};

use super::{Outcome, combine, round_trip};

/// The largest handshake message the reassembler takes.
const MAX_MESSAGE: usize = 1 << 16;

/// The bytes of a record's authentication tag.
const TAG_LEN: usize = 16;

pub(crate) fn run(input: &[u8]) -> Outcome {
    let Some((&control, stream)) = input.split_first() else {
        return Outcome::Rejected;
    };
    let chunk = usize::from(control & 0x3f) + 1;
    let change_cipher_spec = control & 0x40 != 0;
    if control & 0x80 == 0 {
        return combine([
            read(stream, chunk, change_cipher_spec, None, None),
            read(stream, chunk, change_cipher_spec, None, Some(chunk * 97)),
            deframe(stream),
        ]);
    }
    let Some(keys) = keys() else {
        return Outcome::Rejected;
    };
    let records = protect(&keys, stream);
    read(
        &records,
        chunk,
        change_cipher_spec,
        Some(Opener::new(keys)),
        None,
    )
}

/// The record keys of a fixed traffic secret.
fn keys() -> Option<TrafficKeys> {
    TrafficSecret::from_bytes(CipherSuite::Aes128GcmSha256, &[7; 32])
        .and_then(|secret| secret.traffic_keys())
        .ok()
}

/// Feeds `stream` to a record reader `chunk` bytes at a time, and each
/// handshake record's content to a reassembler; with `skip`, the reader
/// drops protected records up to that budget first.
fn read(
    stream: &[u8],
    chunk: usize,
    change_cipher_spec: bool,
    opener: Option<Opener>,
    skip: Option<usize>,
) -> Outcome {
    let mut reader = RecordReader::new();
    reader.allow_change_cipher_spec(change_cipher_spec);
    reader.allow_clear_alerts(change_cipher_spec);
    reader.skip_early_data(skip);
    if let Some(opener) = opener {
        reader.set_opener(opener);
    }
    let mut messages = HandshakeReassembler::new(MAX_MESSAGE);
    for piece in stream.chunks(chunk) {
        reader.push(piece);
        loop {
            match reader.next_plaintext() {
                Ok(Some(plaintext)) => match plaintext.content_type {
                    ContentType::Handshake => {
                        messages.push(plaintext.content);
                        while let Ok(Some(message)) = messages.next_message() {
                            let _ = (message.msg_type, message.body.len(), message.encoded.len());
                        }
                    }
                    ContentType::Alert => {
                        if let Ok(alert) = Alert::parse(plaintext.content) {
                            let _ = alert.encode();
                        }
                    }
                    _ => {}
                },
                Ok(None) => break,
                Err(error) => {
                    let _ = error.alert();
                    return Outcome::Rejected;
                }
            }
        }
    }
    let _ = (reader.finish(), messages.check_boundary());
    Outcome::Accepted
}

/// Every plaintext record the deframer splits off writes back to the same
/// bytes.
fn deframe(stream: &[u8]) -> Outcome {
    let mut deframer = Deframer::new();
    deframer.push(stream);
    let mut outcomes = Vec::new();
    while let Ok(Some(record)) = deframer.next_record() {
        let version = u16::from_be_bytes([record.header[1], record.header[2]]);
        let mut written = Vec::new();
        if write_plaintext(record.content_type, version, record.fragment, &mut written).is_ok() {
            let mut read = record.header.to_vec();
            read.extend_from_slice(record.fragment);
            outcomes.push(round_trip("TLS record", &read, &written));
        }
    }
    let _ = deframer.finish();
    combine(outcomes)
}

/// Seals each inner plaintext in `items` as an application_data record,
/// with sequence numbers from zero.
fn protect(keys: &TrafficKeys, items: &[u8]) -> Vec<u8> {
    let Ok(key) = <&[u8; 16]>::try_from(keys.key()) else {
        return Vec::new();
    };
    let aead = Aes128Gcm::new(key);
    let mut records = Vec::new();
    let mut rest = items;
    let mut sequence: u64 = 0;
    while let Some((len, after)) = rest.split_first_chunk::<2>() {
        let len = usize::from(u16::from_be_bytes(*len));
        let Some((inner, after)) = after.split_at_checked(len) else {
            break;
        };
        let Ok(sealed_len) = u16::try_from(len + TAG_LEN) else {
            break;
        };
        let mut header = [0x17, 0x03, 0x03, 0, 0];
        header[3..].copy_from_slice(&sealed_len.to_be_bytes());
        let mut nonce = *keys.iv();
        for (byte, counter) in nonce[4..].iter_mut().zip(sequence.to_be_bytes()) {
            *byte ^= counter;
        }
        let mut sealed = inner.to_vec();
        let Ok(tag) = aead.seal_in_place_detached(&nonce, &header, &mut sealed) else {
            break;
        };
        records.extend_from_slice(&header);
        records.extend_from_slice(&sealed);
        records.extend_from_slice(tag.as_bytes());
        sequence += 1;
        rest = after;
    }
    records
}
