//! The peer's data on stdout, a record's worth in one write, as the oracle
//! writes what each record gave.

use std::io::{self, IoSlice, Write};

/// Writes all of `bytes` to `out`, in one write where `out` takes them at
/// once. Through std's line-buffered stdout, `write_all` sends what comes
/// up to the last newline and holds back the rest for a second write; a
/// vectored write of one slice that holds a newline goes out whole where
/// stdout takes vectored writes, as on Unix, and as `write_all` sends it
/// elsewhere.
///
/// # Errors
///
/// The error of a write that fails.
pub fn write_whole(out: &mut dyn Write, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        match out.write_vectored(&[IoSlice::new(bytes)]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => bytes = bytes.get(written..).unwrap_or_default(),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{self, LineWriter, Write};

    use super::write_whole;

    /// A stream that takes at most `most` bytes a write, and keeps what
    /// each write took.
    struct Short {
        most: usize,
        writes: Vec<Vec<u8>>,
    }

    impl Write for Short {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let taken = bytes.len().min(self.most);
            self.writes.push(bytes[..taken].to_vec());
            Ok(taken)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Every byte goes out once and in order, through a line-buffered
    /// stream as stdout is, whatever each write takes.
    #[test]
    fn every_byte_goes_out_in_order_however_little_a_write_takes() {
        let piece = [b"one\ntwo\nthr".as_slice(), &[b'e'; 2000]].concat();
        for most in [1, 7, 1500, usize::MAX] {
            for bytes in [&piece[..], b"no newline", b"ends with one\n", b""] {
                let mut out = LineWriter::new(Short {
                    most,
                    writes: Vec::new(),
                });
                write_whole(&mut out, bytes).expect("writes");
                out.flush().expect("flushes");
                assert_eq!(out.get_ref().writes.concat(), bytes, "{most}");
            }
        }
    }
}
