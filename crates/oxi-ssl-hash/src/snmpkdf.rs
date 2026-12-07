//! The password-to-key algorithm of SNMPv3's user-based security model
//! (RFC 3414, appendix A.2), with any hash as RFC 7860 extends it, as
//! OpenSSL's SNMPKDF computes it:
//!
//! - `Ku = H(the password repeated to 1,048,576 bytes)`;
//! - `Kul = H(Ku | snmpEngineID | Ku)`, the key localized to one engine.
//!
//! The derivation runs under a stack wipe, and `Ku` lives in zeroizing
//! storage.

use zeroize::Zeroizing;

use crate::hkdf::with_digest;
use crate::stack::{KDF_STACK_WORDS, wiping_stack};
use crate::{Algorithm, Digest, Error};

/// How many bytes of the repeated password are hashed.
const EXPANDED_LEN: usize = 1 << 20;

/// The shortest password RFC 3414 section 11.2 lets an implementation
/// take: "passwords are at least 8 characters in length".
pub const MIN_PASSWORD_LEN: usize = 8;

/// The localized key `Kul` of `password` for the engine `engine_id`, into
/// `out`.
///
/// # Errors
///
/// [`Error::InvalidKeyLength`] for a password shorter than
/// [`MIN_PASSWORD_LEN`]. `out` is then unchanged.
pub fn derive<D: Digest>(
    password: &[u8],
    engine_id: &[u8],
    out: &mut D::Output,
) -> Result<(), Error> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err(Error::InvalidKeyLength);
    }
    wiping_stack::<KDF_STACK_WORDS, _>(|| localized_key::<D>(password, engine_id, out));
    Ok(())
}

/// The derivation of [`derive()`], for a password of at least
/// [`MIN_PASSWORD_LEN`] bytes. Out of line, so the constant-time scan
/// (scripts/ct-scans/kdfs.scan) roots it for each hash. The password's
/// length is public: where the repetition wraps is decided by it alone.
#[inline(never)]
fn localized_key<D: Digest>(password: &[u8], engine_id: &[u8], out: &mut D::Output) {
    let mut hash = D::default();
    let mut block = Zeroizing::new([0u8; 64]);
    let mut at = 0;
    for _ in 0..EXPANDED_LEN / 64 {
        for byte in block.iter_mut() {
            *byte = password[at];
            at += 1;
            if at == password.len() {
                at = 0;
            }
        }
        hash.update(&*block);
    }
    let mut ku = Zeroizing::new(D::ZEROED_OUTPUT);
    hash.finalize_into(&mut ku);
    hash.update((*ku).as_ref());
    hash.update(engine_id);
    hash.update((*ku).as_ref());
    hash.finalize_into(out);
}

/// [`derive()`] with the hash chosen at run time, into `out`, which must be
/// [`Algorithm::output_len`] bytes long.
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256,
/// [`Error::WrongOutputLength`] if `out` is not the hash's length, and the
/// errors of [`derive()`].
pub fn derive_dyn(
    algorithm: Algorithm,
    password: &[u8],
    engine_id: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => {
        derive::<D>(password, engine_id, crate::algorithm::output_mut::<D>(out)?)
    })
}

#[cfg(test)]
mod tests {
    use super::derive_dyn;
    use crate::{Algorithm, Error};

    const ENGINE: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    /// RFC 3414, appendix A.3.1 (MD5) and A.3.2 (SHA-1): "maplesyrup"
    /// localized to the engine ID 00...02.
    #[test]
    fn the_rfc_3414_examples() {
        let mut md5 = [0u8; 16];
        derive_dyn(Algorithm::Md5, b"maplesyrup", &ENGINE, &mut md5).expect("valid");
        assert_eq!(
            md5,
            0x526f_5eed_9fcc_e26f_8964_c293_0787_d82b_u128.to_be_bytes()
        );
        let mut sha1 = [0u8; 20];
        derive_dyn(Algorithm::Sha1, b"maplesyrup", &ENGINE, &mut sha1).expect("valid");
        assert_eq!(
            sha1,
            [
                0x66, 0x95, 0xfe, 0xbc, 0x92, 0x88, 0xe3, 0x62, 0x82, 0x23, 0x5f, 0xc7, 0x15, 0x1f,
                0x12, 0x84, 0x97, 0xb3, 0x8f, 0x3f
            ]
        );
    }

    #[test]
    fn a_short_password_or_a_wrong_length_is_refused() {
        let mut out = [3u8; 20];
        for password in [&b""[..], b"1", b"1234567"] {
            assert_eq!(
                derive_dyn(Algorithm::Sha1, password, &ENGINE, &mut out),
                Err(Error::InvalidKeyLength),
                "{} bytes",
                password.len()
            );
        }
        assert_eq!(out, [3; 20]);
        derive_dyn(Algorithm::Sha1, b"12345678", &ENGINE, &mut out).expect("8 bytes");
        assert_ne!(out, [3; 20]);
        assert_eq!(
            derive_dyn(Algorithm::Sha1, b"password", &ENGINE, &mut out[..16]),
            Err(Error::WrongOutputLength)
        );
    }
}
