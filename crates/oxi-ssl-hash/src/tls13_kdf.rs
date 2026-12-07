//! The key derivations of the TLS 1.3 key schedule (RFC 8446 §7.1), as
//! OpenSSL's TLS13-KDF exposes them: HKDF-Expand-Label with the label's
//! prefix given apart, and HKDF-Extract with TLS 1.3's derived salt.
//!
//! - [`expand`]: `HKDF-Expand(secret, HkdfLabel)`, where HkdfLabel is the
//!   output length in two bytes, then `prefix || label` and the context,
//!   each after its length in one byte. TLS 1.3 takes the prefix
//!   `"tls13 "`.
//! - [`extract`]: `HKDF-Extract(salt', ikm)`. With a salt, `salt'` is
//!   `Derive-Secret(salt, label, "")`, the [`expand`] of the salt with the
//!   hash of the empty string as the context, which is how each extract of
//!   the key schedule takes the secret before it (`"derived"`); without
//!   one, `salt'` is empty. Without input keying material, `ikm` is a hash
//!   length of zeros, as the schedule's first and last extracts take it.
//!
//! Every derivation runs under a stack wipe, and the derived salt lives in
//! zeroizing storage.

use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::hkdf::{hmac_expand, hmac_extract, max_output_len, with_digest};
use crate::stack::{KDF_STACK_WORDS, wiping_stack};
use crate::{Algorithm, Digest, Error};

/// HkdfLabel: the output length, then `prefix || label` and `context`, each
/// after its length in one byte.
fn hkdf_label(len: usize, prefix: &[u8], label: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
    let full_label =
        u8::try_from(prefix.len() + label.len()).map_err(|_| Error::InvalidParameter)?;
    let context_len = u8::try_from(context.len()).map_err(|_| Error::InvalidParameter)?;
    let len = u16::try_from(len).map_err(|_| Error::OutputTooLong)?;
    let mut info = Vec::with_capacity(4 + prefix.len() + label.len() + context.len());
    info.extend_from_slice(&len.to_be_bytes());
    info.push(full_label);
    info.extend_from_slice(prefix);
    info.extend_from_slice(label);
    info.push(context_len);
    info.extend_from_slice(context);
    Ok(info)
}

/// HKDF-Expand-Label: fills `out` from `secret` with the label
/// `prefix || label` and `context`.
///
/// # Errors
///
/// [`Error::InvalidParameter`] if `prefix` and `label` together, or
/// `context`, are over 255 bytes; [`Error::OutputTooLong`] if `out` is over
/// 255 hash lengths. `out` is then unchanged.
pub fn expand<D: Digest>(
    secret: &[u8],
    prefix: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    if out.len() > max_output_len::<D>() {
        return Err(Error::OutputTooLong);
    }
    let info = hkdf_label(out.len(), prefix, label, context)?;
    wiping_stack::<KDF_STACK_WORDS, _>(|| hmac_expand::<D>(secret, &info, out));
    Ok(())
}

/// HKDF-Extract with TLS 1.3's derived salt, into `prk`: with a non-empty
/// `salt`, the salt is first replaced by its HKDF-Expand-Label with the
/// label `prefix || label` and the hash of the empty string as the context;
/// `ikm` of `None` is a hash length of zeros.
///
/// # Errors
///
/// [`Error::InvalidParameter`] if `salt` is not empty and `prefix` and
/// `label` together are over 255 bytes. `prk` is then unchanged.
pub fn extract<D: Digest>(
    salt: &[u8],
    prefix: &[u8],
    label: &[u8],
    ikm: Option<&[u8]>,
    prk: &mut D::Output,
) -> Result<(), Error> {
    let info = if salt.is_empty() {
        None
    } else {
        let empty_hash = D::digest(&[]);
        Some(hkdf_label(
            D::OUTPUT_LEN,
            prefix,
            label,
            empty_hash.as_ref(),
        )?)
    };
    wiping_stack::<KDF_STACK_WORDS, _>(|| derived_extract::<D>(salt, info.as_deref(), ikm, prk));
    Ok(())
}

/// The derivation of [`extract`] once its label is built. Out of line, so
/// the constant-time scan (scripts/ct-scans/kdfs.scan) roots it for each
/// hash.
#[inline(never)]
fn derived_extract<D: Digest>(
    salt: &[u8],
    info: Option<&[u8]>,
    ikm: Option<&[u8]>,
    prk: &mut D::Output,
) {
    let mut derived = Zeroizing::new(D::ZEROED_OUTPUT);
    let salt = match info {
        Some(info) => {
            hmac_expand::<D>(salt, info, (*derived).as_mut());
            (*derived).as_ref()
        }
        None => &[],
    };
    let zeros = Zeroizing::new(D::ZEROED_OUTPUT);
    hmac_extract::<D>(salt, ikm.unwrap_or((*zeros).as_ref()), prk);
}

/// [`expand`] with the hash chosen at run time.
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256, and the errors of
/// [`expand`].
pub fn expand_dyn(
    algorithm: Algorithm,
    secret: &[u8],
    prefix: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => expand::<D>(secret, prefix, label, context, out))
}

/// [`extract`] with the hash chosen at run time, into `prk`, which must be
/// [`Algorithm::output_len`] bytes long.
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256,
/// [`Error::WrongOutputLength`] if `prk` is not the hash's length, and the
/// errors of [`extract`].
pub fn extract_dyn(
    algorithm: Algorithm,
    salt: &[u8],
    prefix: &[u8],
    label: &[u8],
    ikm: Option<&[u8]>,
    prk: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => {
        let prk = crate::algorithm::output_mut::<D>(prk)?;
        extract::<D>(salt, prefix, label, ikm, prk)
    })
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{expand_dyn, extract_dyn};
    use crate::{Algorithm, Digest, Error, Sha256, hkdf};

    /// The label RFC 8446 §7.1 spells out, for a context and a length.
    fn label(len: u16, label: &[u8], context: &[u8]) -> alloc::vec::Vec<u8> {
        let mut info = len.to_be_bytes().to_vec();
        info.push(label.len() as u8);
        info.extend_from_slice(label);
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        info
    }

    #[test]
    fn expand_is_hkdf_expand_over_the_tls13_label() {
        let mut out = [0u8; 40];
        expand_dyn(
            Algorithm::Sha256,
            b"secret",
            b"tls13 ",
            b"key",
            b"ctx",
            &mut out,
        )
        .expect("valid");
        let mut expected = [0u8; 40];
        hkdf::expand::<Sha256>(b"secret", &label(40, b"tls13 key", b"ctx"), &mut expected)
            .expect("valid");
        assert_eq!(out, expected);
    }

    #[test]
    fn extract_derives_the_salt_first_and_takes_zeros_for_no_input() {
        let mut out = [0u8; 32];
        extract_dyn(
            Algorithm::Sha256,
            b"salt",
            b"tls13 ",
            b"derived",
            Some(b"ikm"),
            &mut out,
        )
        .expect("valid");
        let mut derived = [0u8; 32];
        let empty = Sha256::digest(b"");
        hkdf::expand::<Sha256>(b"salt", &label(32, b"tls13 derived", &empty), &mut derived)
            .expect("valid");
        let mut expected = [0u8; 32];
        hkdf::extract::<Sha256>(&derived, b"ikm", &mut expected);
        assert_eq!(out, expected);

        extract_dyn(
            Algorithm::Sha256,
            b"",
            b"tls13 ",
            b"derived",
            None,
            &mut out,
        )
        .expect("valid");
        hkdf::extract::<Sha256>(b"", &[0; 32], &mut expected);
        assert_eq!(out, expected);
    }

    #[test]
    fn lengths_past_the_label_fields_are_refused() {
        let long = vec![b'a'; 250];
        let mut out = [7u8; 16];
        assert_eq!(
            expand_dyn(Algorithm::Sha256, b"k", b"tls13 ", &long, b"", &mut out),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            expand_dyn(Algorithm::Sha256, b"k", b"", b"", &vec![0; 256], &mut out),
            Err(Error::InvalidParameter)
        );
        assert_eq!(out, [7; 16]);
        assert_eq!(
            expand_dyn(
                Algorithm::Sha256,
                b"k",
                b"tls13 ",
                &long[..249],
                b"",
                &mut out
            ),
            Ok(())
        );
        let mut too_long = vec![0u8; 255 * 32 + 1];
        assert_eq!(
            expand_dyn(Algorithm::Sha256, b"k", b"", b"", b"", &mut too_long),
            Err(Error::OutputTooLong)
        );
        let mut prk = [0u8; 31];
        assert_eq!(
            extract_dyn(Algorithm::Sha256, b"", b"", b"", None, &mut prk),
            Err(Error::WrongOutputLength)
        );
        assert_eq!(
            expand_dyn(Algorithm::Shake128, b"k", b"", b"", b"", &mut out),
            Err(Error::NotFixedLength)
        );
    }
}
