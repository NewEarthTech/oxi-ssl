//! ML-DSA's message representative μ, computed apart from the signer: the
//! digest OpenSSL names ML-DSA-MU.
//!
//! FIPS 204 Algorithm 7, line 6, sets `μ = H(tr || M′, 64)`, where H is
//! SHAKE256, `tr = H(pk, 64)` (line 6 of Algorithm 6), and pure ML-DSA's
//! `M′ = 0 || len(ctx) || ctx || M` (Algorithm 2, line 10). A signer that
//! takes μ in place of the message lets a large message be hashed
//! elsewhere, a piece at a time.

use crate::{Error, Shake256, Xof, XofReader};

/// The encoded public key lengths of ML-DSA-44, -65 and -87 (FIPS 204
/// Table 2).
const PUBLIC_KEY_LENS: [usize; 3] = [1312, 1952, 2592];

/// The longest context string FIPS 204 allows, in bytes.
pub const MAX_CONTEXT_LEN: usize = 255;

/// The external μ of pure ML-DSA under one public key and context string.
///
/// # Examples
///
/// ```
/// use oxi_ssl_hash::MlDsaMu;
///
/// let public_key = [7u8; 1312];
/// let mut mu = MlDsaMu::new(&public_key, b"context")?;
/// mu.update(b"a message, ");
/// mu.update(b"fed in pieces");
/// let mut out = [0u8; MlDsaMu::OUTPUT_LEN];
/// mu.finalize_into(&mut out);
/// # Ok::<(), oxi_ssl_hash::Error>(())
/// ```
#[derive(Clone)]
pub struct MlDsaMu {
    /// SHAKE256 after `tr || 0 || len(ctx) || ctx`.
    start: Shake256,
    running: Shake256,
}

impl MlDsaMu {
    /// The length of μ in bytes.
    pub const OUTPUT_LEN: usize = 64;

    /// μ for messages signed under `public_key`, an encoded ML-DSA-44, -65
    /// or -87 public key, with the context string `context`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKeyLength`] unless `public_key` is 1312, 1952 or
    /// 2592 bytes, and [`Error::InvalidParameter`] if `context` is longer
    /// than [`MAX_CONTEXT_LEN`] bytes.
    pub fn new(public_key: &[u8], context: &[u8]) -> Result<Self, Error> {
        if !PUBLIC_KEY_LENS.contains(&public_key.len()) {
            return Err(Error::InvalidKeyLength);
        }
        let Ok(context_len) = u8::try_from(context.len()) else {
            return Err(Error::InvalidParameter);
        };
        let mut tr = [0u8; 64];
        let mut shake = Shake256::default();
        shake.update(public_key);
        shake.reader().read(&mut tr);
        let mut start = Shake256::default();
        start.update(&tr);
        start.update(&[0, context_len]);
        start.update(context);
        let running = start.clone();
        Ok(Self { start, running })
    }

    /// Feeds message bytes.
    pub fn update(&mut self, data: &[u8]) {
        self.running.update(data);
    }

    /// Writes μ into `out` and starts a new message under the same key and
    /// context string.
    pub fn finalize_into(&mut self, out: &mut [u8; Self::OUTPUT_LEN]) {
        self.running.reader().read(out);
        self.running.clone_from(&self.start);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{MAX_CONTEXT_LEN, MlDsaMu};
    use crate::{Error, Shake256, Xof, XofReader};

    /// μ as FIPS 204 writes it, in one SHAKE256 over `tr || M′`.
    fn reference(public_key: &[u8], context: &[u8], message: &[u8]) -> [u8; 64] {
        let mut tr = [0u8; 64];
        let mut shake = Shake256::default();
        shake.update(public_key);
        shake.reader().read(&mut tr);
        let mut input = tr.to_vec();
        input.push(0);
        input.push(context.len() as u8);
        input.extend_from_slice(context);
        input.extend_from_slice(message);
        let mut mu = [0u8; 64];
        shake.update(&input);
        shake.reader().read(&mut mu);
        mu
    }

    #[test]
    fn mu_is_shake256_of_tr_and_the_formatted_message() {
        for (key_len, context) in [(1312, &b""[..]), (1952, b"ctx"), (2592, &[9; 255][..])] {
            let public_key: vec::Vec<u8> = (0..key_len).map(|i| (i * 7) as u8).collect();
            let mut mu = MlDsaMu::new(&public_key, context).expect("valid");
            let mut out = [0u8; 64];
            for message in [&b"abc"[..], b"", &[0x5a; 300]] {
                let (head, tail) = message.split_at(message.len() / 2);
                mu.update(head);
                mu.update(tail);
                mu.finalize_into(&mut out);
                assert_eq!(out, reference(&public_key, context, message), "{key_len}");
            }
        }
    }

    #[test]
    fn keys_of_other_lengths_and_long_contexts_are_refused() {
        for len in [0, 1311, 1313, 2048, 2593] {
            assert!(
                matches!(
                    MlDsaMu::new(&vec![0; len], b""),
                    Err(Error::InvalidKeyLength)
                ),
                "{len}"
            );
        }
        assert!(matches!(
            MlDsaMu::new(&[0; 1312], &[0; MAX_CONTEXT_LEN + 1]),
            Err(Error::InvalidParameter)
        ));
    }
}
