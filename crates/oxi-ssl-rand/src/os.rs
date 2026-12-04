//! OS entropy through `getrandom`, and the DRBG it seeds (ADR 0004).

use crate::{CtrDrbg, EntropySource, Error, Rng};

/// An [`EntropySource`] that reads the operating system's random generator
/// through [`getrandom::fill`].
#[derive(Debug, Clone, Copy, Default)]
pub struct OsEntropy;

impl EntropySource for OsEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        getrandom::fill(dest).map_err(|_| Error::EntropyUnavailable)
    }
}

/// A [`CtrDrbg`] seeded and reseeded from [`OsEntropy`], with OpenSSL's
/// default configuration: the generator to reach for when nothing else is
/// called for, as RAND_bytes(3) is in OpenSSL.
#[derive(Debug)]
pub struct SystemRng(CtrDrbg<OsEntropy>);

impl SystemRng {
    /// Instantiate from OS entropy, with no personalization string.
    ///
    /// # Errors
    ///
    /// Returns [`Error::EntropyUnavailable`] when the operating system cannot
    /// supply entropy.
    pub fn new() -> Result<Self, Error> {
        CtrDrbg::new(OsEntropy, &[]).map(Self)
    }
}

impl Rng for SystemRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.0.fill_bytes(dest)
    }
}

#[cfg(test)]
mod tests {
    use super::{EntropySource, OsEntropy, SystemRng};
    use crate::Rng;

    #[test]
    fn system_rng_instances_produce_different_output() {
        let (mut first, mut second) = ([0u8; 32], [0u8; 32]);
        SystemRng::new().unwrap().fill_bytes(&mut first).unwrap();
        SystemRng::new().unwrap().fill_bytes(&mut second).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn system_rng_output_changes_between_calls() {
        let mut rng = SystemRng::new().unwrap();
        let (mut first, mut second) = ([0u8; 32], [0u8; 32]);
        rng.fill_bytes(&mut first).unwrap();
        rng.fill_bytes(&mut second).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn os_entropy_fills_the_whole_buffer() {
        let mut bytes = [0u8; 64];
        OsEntropy.fill_entropy(&mut bytes).unwrap();
        assert!(bytes[32..].iter().any(|&byte| byte != 0));
    }
}
