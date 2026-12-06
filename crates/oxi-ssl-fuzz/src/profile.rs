//! Reads the counters out of the raw profile an instrumented child writes
//! when it exits.
//!
//! A binary built with `-C instrument-coverage` counts in its
//! `__llvm_prf_cnts` section and, at exit, writes a raw profile: a header of
//! 64-bit fields, binary identifiers, one data record per function, then
//! the counters as 64-bit integers, then the bitmap, the names, and the
//! value profile. LLVM gives no compatibility promise for this layout
//! across versions, so the reader checks the magic and the version, and
//! [`Layout::of_binary`] checks the header against the binary's own
//! sections before the first batch runs.

use std::fmt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// `\xFFlprofr\x81` read as a little-endian `u64`: a raw profile from a
/// 64-bit little-endian target.
const MAGIC: u64 = 0xff6c_7072_6f66_7281;

/// The raw profile versions this reader knows, with the `u64` fields in
/// each one's header and the bytes in each data record: version 10 from
/// LLVM 22 (Rust 1.96 to 1.98) and version 11 from LLVM 23 (Rust 1.99 and
/// later). Version 11 added three header fields after the bitmap's and
/// one field to each record.
const VERSIONS: [(u64, usize, u64); 2] = [(10, 16, 64), (11, 19, 72)];

/// The longest header among [`VERSIONS`], in bytes.
const MAX_HEADER: usize = 19 * 8;

/// Header fields every known version puts first.
const BINARY_IDS_SIZE: usize = 2;
const NUM_DATA: usize = 3;
const PADDING_BEFORE_COUNTERS: usize = 4;
const NUM_COUNTERS: usize = 5;

/// Why a raw profile could not be read.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The file could not be read.
    Io(String),
    /// The file does not start with a 64-bit little-endian raw profile
    /// header.
    Magic,
    /// The file is a raw profile version this reader does not know.
    Version(u64),
    /// The header's sizes run past the end of the file.
    Truncated,
    /// The binary's profile sections disagree with what the header says.
    Layout(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "cannot read the raw profile: {error}"),
            Self::Magic => f.write_str("not a 64-bit little-endian raw profile"),
            Self::Version(version) => write!(
                f,
                "raw profile version {version}; this fuzzer reads versions 10 and 11 (Rust 1.96 to 1.100)"
            ),
            Self::Truncated => f.write_str("the raw profile ends before its counters do"),
            Self::Layout(why) => write!(f, "the raw profile does not match the binary: {why}"),
        }
    }
}

fn field(bytes: &[u8], index: usize) -> Option<u64> {
    let start = index.checked_mul(8)?;
    let octets = bytes.get(start..start + 8)?;
    Some(u64::from_le_bytes(octets.try_into().ok()?))
}

/// The sizes a binary's profile sections give, which its raw profile
/// repeats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// Bytes of per-function data records.
    pub data_bytes: u64,
    /// 64-bit counters.
    pub counters: u64,
}

impl Layout {
    /// Reads the layout from a raw profile's header, with the offset of
    /// its counters.
    ///
    /// # Errors
    ///
    /// [`Error::Magic`], [`Error::Version`], or [`Error::Truncated`].
    pub fn of_profile(bytes: &[u8]) -> Result<(Self, usize), Error> {
        if field(bytes, 0) != Some(MAGIC) {
            return Err(Error::Magic);
        }
        let version = field(bytes, 1).ok_or(Error::Truncated)? & 0xffff_ffff;
        let (_, header_fields, record_len) = VERSIONS
            .into_iter()
            .find(|(known, _, _)| *known == version)
            .ok_or(Error::Version(version))?;
        let get = |index| field(bytes, index).ok_or(Error::Truncated);
        let data_bytes = get(NUM_DATA)?
            .checked_mul(record_len)
            .ok_or(Error::Truncated)?;
        let counters = get(NUM_COUNTERS)?;
        let (ids, padding) = (get(BINARY_IDS_SIZE)?, get(PADDING_BEFORE_COUNTERS)?);
        let start = (header_fields as u64 * 8)
            .checked_add(ids)
            .and_then(|at| at.checked_add(data_bytes))
            .and_then(|at| at.checked_add(padding))
            .and_then(|at| usize::try_from(at).ok())
            .ok_or(Error::Truncated)?;
        Ok((
            Self {
                data_bytes,
                counters,
            },
            start,
        ))
    }

    /// The layout the binary at `path` writes: its data and counter
    /// sections' sizes, from its ELF section headers.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the file cannot be read, and [`Error::Layout`]
    /// when it is not a 64-bit little-endian ELF file with both sections.
    pub fn of_binary(path: &Path) -> Result<Self, Error> {
        let bytes = std::fs::read(path).map_err(|error| Error::Io(error.to_string()))?;
        let counters = elf_section_size(&bytes, b"__llvm_prf_cnts").ok_or_else(|| {
            Error::Layout("no __llvm_prf_cnts section; build with -C instrument-coverage".into())
        })?;
        let data_bytes = elf_section_size(&bytes, b"__llvm_prf_data")
            .ok_or_else(|| Error::Layout("no __llvm_prf_data section".into()))?;
        Ok(Self {
            data_bytes,
            counters: counters / 8,
        })
    }
}

/// The size of the section called `name` in a 64-bit little-endian ELF
/// file.
fn elf_section_size(elf: &[u8], name: &[u8]) -> Option<u64> {
    if elf.get(..6)? != b"\x7fELF\x02\x01" {
        return None;
    }
    let u16_at = |at: usize| Some(u16::from_le_bytes(elf.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(elf.get(at..at + 4)?.try_into().ok()?));
    let u64_at = |at: usize| Some(u64::from_le_bytes(elf.get(at..at + 8)?.try_into().ok()?));
    let table = usize::try_from(u64_at(0x28)?).ok()?;
    let entry_len = usize::from(u16_at(0x3a)?);
    let count = usize::from(u16_at(0x3c)?);
    let header = |index: usize| table.checked_add(index.checked_mul(entry_len)?);
    let names = usize::try_from(u64_at(header(usize::from(u16_at(0x3e)?))? + 0x18)?).ok()?;
    (0..count).find_map(|index| {
        let at = header(index)?;
        let start = names.checked_add(usize::try_from(u32_at(at)?).ok()?)?;
        let found = elf.get(start..start.checked_add(name.len() + 1)?)?;
        (found[..name.len()] == *name && found[name.len()] == 0)
            .then(|| u64_at(at + 0x20))
            .flatten()
    })
}

/// The counters in the raw profile at `path`, checked against `expected`.
/// Only the header and the counters are read.
///
/// # Errors
///
/// The errors of [`Layout::of_profile`], [`Error::Io`], and
/// [`Error::Layout`] when the profile's sizes are not the binary's.
pub fn read_counters(path: &Path, expected: Layout) -> Result<Vec<u64>, Error> {
    let io = |error: std::io::Error| Error::Io(error.to_string());
    let mut file = File::open(path).map_err(io)?;
    let mut header = [0u8; MAX_HEADER];
    file.read_exact(&mut header).map_err(io)?;
    let (layout, start) = Layout::of_profile(&header)?;
    let mut section = vec![0u8; section_len(layout, expected)?];
    file.seek(SeekFrom::Start(start as u64)).map_err(io)?;
    file.read_exact(&mut section)
        .map_err(|_| Error::Truncated)?;
    Ok(decode(&section))
}

fn section_len(layout: Layout, expected: Layout) -> Result<usize, Error> {
    if layout != expected {
        return Err(Error::Layout(format!(
            "header gives {} bytes of records and {} counters, the binary {} and {}",
            layout.data_bytes, layout.counters, expected.data_bytes, expected.counters
        )));
    }
    usize::try_from(layout.counters)
        .ok()
        .and_then(|count| count.checked_mul(8))
        .ok_or(Error::Truncated)
}

fn decode(section: &[u8]) -> Vec<u64> {
    section
        .as_chunks::<8>()
        .0
        .iter()
        .map(|octets| u64::from_le_bytes(*octets))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Error, Layout, MAGIC, read_counters};

    /// A raw profile with two functions, three counters, and 16 bytes of
    /// binary identifiers, in version 10's layout or else version 11's.
    fn profile(version: u64) -> Vec<u8> {
        let (fields, record) = if version & 0xffff_ffff == 10 {
            (16, 64)
        } else {
            (19, 72)
        };
        let mut header = vec![0u64; fields];
        header[0] = MAGIC;
        header[1] = version;
        header[2] = 16;
        header[3] = 2;
        header[5] = 3;
        let mut bytes: Vec<u8> = header
            .iter()
            .flat_map(|field| field.to_le_bytes())
            .collect();
        bytes.extend_from_slice(&[0xaa; 16]);
        bytes.extend_from_slice(&vec![0xbb; 2 * record]);
        for counter in [7u64, 0, 1 << 40] {
            bytes.extend_from_slice(&counter.to_le_bytes());
        }
        bytes.extend_from_slice(b"names\0\0\0");
        bytes
    }

    const V11: Layout = Layout {
        data_bytes: 2 * 72,
        counters: 3,
    };

    fn read(name: &str, bytes: &[u8], expected: Layout) -> Result<Vec<u64>, Error> {
        let path: PathBuf = std::env::temp_dir().join(format!(
            "oxi-ssl-fuzz-{}-{name}.profraw",
            std::process::id()
        ));
        std::fs::write(&path, bytes).map_err(|error| Error::Io(error.to_string()))?;
        let counters = read_counters(&path, expected);
        let _ = std::fs::remove_file(&path);
        counters
    }

    #[test]
    fn counters_come_from_after_the_data_records() {
        assert_eq!(read("after", &profile(11), V11), Ok(vec![7, 0, 1 << 40]));
    }

    #[test]
    fn version_10_records_are_shorter() {
        let v10 = Layout {
            data_bytes: 2 * 64,
            counters: 3,
        };
        assert_eq!(read("v10", &profile(10), v10), Ok(vec![7, 0, 1 << 40]));
    }

    #[test]
    fn an_unknown_version_is_refused() {
        assert_eq!(read("version", &profile(12), V11), Err(Error::Version(12)));
    }

    #[test]
    fn variant_bits_in_the_version_are_ignored() {
        assert!(read("variant", &profile(11 | 1 << 60), V11).is_ok());
    }

    #[test]
    fn a_profile_for_another_binary_is_refused() {
        let other = Layout {
            data_bytes: 2 * 72,
            counters: 4,
        };
        assert!(matches!(
            read("other", &profile(11), other),
            Err(Error::Layout(_))
        ));
    }

    #[test]
    fn a_short_file_is_truncated() {
        let mut bytes = profile(11);
        bytes.truncate(19 * 8 + 16 + 2 * 72 + 10);
        assert_eq!(read("short", &bytes, V11), Err(Error::Truncated));
    }
}
