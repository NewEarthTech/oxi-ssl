//! `smime`: sign, verify, encrypt, and decrypt S/MIME v1.5 messages, which
//! are PKCS #7 (openssl-smime(1)). The engine is `cms`'s; see
//! [`super::cms::Flavor::Smime`] for where the two differ.

use super::cms::{Flavor, run_as};
use crate::Io;

/// Runs `smime`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    run_as(Flavor::Smime, args, io)
}
