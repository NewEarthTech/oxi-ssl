/// Bounds on what a parser reads, so hostile input costs at most a known
/// amount of memory and time.
///
/// The defaults fit every message `openssl cms` and `smime` write for real
/// use; a caller that reads larger messages raises them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// The most bytes of input: 64 MiB.
    pub max_len: usize,
    /// How many constructed elements deep the input may nest: 16. CMS
    /// nests nine deep at most where this crate reads it; certificates,
    /// CRLs, and attribute values are read by their own parsers. A BER
    /// element of indefinite length is found by walking what it holds, so
    /// input nested that way costs up to this many times its length.
    pub max_depth: usize,
    /// The most SignerInfos, digest algorithms, and RecipientInfos: 64.
    pub max_signers: usize,
    /// The most attributes in one set, and values in one attribute: 128.
    pub max_attributes: usize,
    /// The most certificates, and CRLs, a message carries: 1,024.
    pub max_certificates: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_len: 64 << 20,
            max_depth: 16,
            max_signers: 64,
            max_attributes: 128,
            max_certificates: 1024,
        }
    }
}

impl Limits {
    /// These limits with `max_len` bytes of input allowed, the other
    /// bounds kept: for a caller that holds the whole input already and so
    /// has bounded its size itself, as a command line does with the file it
    /// read.
    ///
    /// ```
    /// use oxi_ssl_cms::Limits;
    ///
    /// let limits = Limits::default().with_max_len(1 << 30);
    /// assert_eq!(limits.max_len, 1 << 30);
    /// assert_eq!(limits.max_depth, Limits::default().max_depth);
    /// ```
    #[must_use]
    pub const fn with_max_len(mut self, max_len: usize) -> Self {
        self.max_len = max_len;
        self
    }

    /// The defaults with no bound on the counts or the length: for reading
    /// back a message this crate built, whose size its caller chose.
    pub(crate) fn unbounded() -> Self {
        Self {
            max_len: usize::MAX,
            max_signers: usize::MAX,
            max_attributes: usize::MAX,
            max_certificates: usize::MAX,
            ..Self::default()
        }
    }
}
