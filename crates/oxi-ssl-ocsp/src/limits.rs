/// Bounds on what a parser reads, so hostile input costs at most a known
/// amount of memory and time.
///
/// The defaults fit every request and response `openssl ocsp` writes for
/// real use; a caller that reads larger ones raises them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// The most bytes of input: 1 MiB. A response carries its responder's
    /// certificates, and an SLH-DSA-SHAKE-256f signature alone is 49,856
    /// bytes.
    pub max_len: usize,
    /// The most single requests in a request, and SingleResponses in a
    /// response: 1,024.
    pub max_responses: usize,
    /// The most certificates a signed request or a response carries: 64.
    pub max_certificates: usize,
    /// The most extensions in one list: 64.
    pub max_extensions: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_len: 1 << 20,
            max_responses: 1024,
            max_certificates: 64,
            max_extensions: 64,
        }
    }
}

impl Limits {
    /// No bound on the counts or the length: for reading back what this
    /// crate built, whose size its caller chose.
    pub(crate) fn unbounded() -> Self {
        Self {
            max_len: usize::MAX,
            max_responses: usize::MAX,
            max_certificates: usize::MAX,
            max_extensions: usize::MAX,
        }
    }
}
