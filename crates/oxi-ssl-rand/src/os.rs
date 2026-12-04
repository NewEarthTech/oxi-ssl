//! The operating system's random generator (ADR 0007).

use crate::{EntropySource, Error, Rng};

/// The operating system's random generator, read through [`getrandom::fill`]
/// on every request.
///
/// Every request goes to the kernel, so a forked child never repeats its
/// parent's output (ADR 0007). It is also an [`EntropySource`], so it can
/// seed a [`CtrDrbg`](crate::CtrDrbg) for callers who want SP 800-90A output.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemRng;

impl Rng for SystemRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        getrandom::fill(dest).map_err(|_| Error::EntropyUnavailable)
    }
}

impl EntropySource for SystemRng {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.fill_bytes(dest)
    }
}

#[cfg(test)]
mod tests {
    use super::SystemRng;
    use crate::{CtrDrbg, EntropySource, Rng};

    #[test]
    fn system_rng_output_changes_between_calls() {
        let (mut first, mut second) = ([0u8; 32], [0u8; 32]);
        SystemRng.fill_bytes(&mut first).unwrap();
        SystemRng.fill_bytes(&mut second).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn system_rng_fills_the_whole_buffer() {
        let mut bytes = [0u8; 64];
        SystemRng.fill_entropy(&mut bytes).unwrap();
        assert!(bytes[32..].iter().any(|&byte| byte != 0));
    }

    #[test]
    fn system_rng_seeds_a_drbg() {
        let mut drbg = CtrDrbg::new(SystemRng, b"oxi-ssl").unwrap();
        let (mut first, mut second) = ([0u8; 32], [0u8; 32]);
        drbg.fill_bytes(&mut first).unwrap();
        drbg.fill_bytes(&mut second).unwrap();
        assert_ne!(first, second);
    }
}
