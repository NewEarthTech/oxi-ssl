use core::fmt;

/// A way PEM text can fail to decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The text has no `-----BEGIN <label>-----` line at the start of a line,
    /// or, for [`decode_labeled`](crate::decode_labeled), none with the label
    /// asked for.
    NoBlock,
    /// No `-----END <label>-----` line closes the block, or a line in the
    /// block starts with five hyphens and is not an END line.
    MissingEnd,
    /// The END line names another label than the BEGIN line.
    LabelMismatch,
    /// The block carries RFC 1421 headers such as `Proc-Type`, which RFC 7468
    /// does not allow. Encrypted legacy PEM is not supported.
    Headers,
    /// The body holds a character outside the base64 alphabet and
    /// whitespace, a blank line after its first line, padding that does not
    /// end the base64, or, after a blank first line, a base64 line that is
    /// not 64 characters long and not the last.
    InvalidBase64,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoBlock => "no PEM BEGIN line",
            Self::MissingEnd => "PEM block has no END line",
            Self::LabelMismatch => "PEM END label differs from the BEGIN label",
            Self::Headers => "PEM headers are not supported",
            Self::InvalidBase64 => "PEM body is not valid base64",
        })
    }
}

impl core::error::Error for Error {}
