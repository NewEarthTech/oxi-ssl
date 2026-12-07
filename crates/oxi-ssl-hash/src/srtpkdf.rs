//! The key derivation of SRTP (RFC 3711 §4.3), with AES in counter mode as
//! its PRF, as OpenSSL's SRTPKDF computes it.
//!
//! `key_id = label || r`, with `r` the packet index divided by the key
//! derivation rate (zero when the rate is zero); `x = key_id XOR
//! master_salt`, `key_id` aligned to the salt's last byte; and the output
//! is the AES-CTR keystream under the master key from the counter block `x
//! || 0x0000`. RFC 3711 takes `r` in 6 bytes for SRTP's 48-bit index and
//! the labels 0 to 2; OpenSSL takes SRTCP's index (labels 3 to 5) in 4
//! bytes, and RFC 6904's header labels 6 and 7 in 6.
//!
//! The derivation runs under a stack wipe.

use oxi_ssl_symm::{Aes, BLOCK_SIZE, Ctr};
use zeroize::Zeroizing;

use crate::Error;
use crate::stack::{KDF_STACK_WORDS, wiping_stack};

/// The length of the master salt, 112 bits.
pub const SALT_LEN: usize = 14;

/// Fills `out` with the key `label` names from the master key and salt,
/// with `r` the index divided by the key derivation rate, big-endian, in as
/// many bytes as the index takes.
///
/// # Errors
///
/// [`Error::InvalidKeyLength`] unless `master_key` is 16, 24, or 32 bytes,
/// an AES key; [`Error::InvalidParameter`] if `r` is over 13 bytes, which
/// leaves no room for the label in the salt. `out` is then unchanged.
pub fn derive(
    master_key: &[u8],
    master_salt: &[u8; SALT_LEN],
    label: u8,
    r: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    if r.len() >= SALT_LEN {
        return Err(Error::InvalidParameter);
    }
    let cipher = Aes::new(master_key).map_err(|_| Error::InvalidKeyLength)?;
    wiping_stack::<KDF_STACK_WORDS, _>(|| keystream(cipher, master_salt, label, r, out));
    Ok(())
}

/// The derivation of [`derive()`], once the key is expanded. Out of line, so
/// the constant-time scan (scripts/ct-scans/kdf-ciphers.scan) roots it.
#[inline(never)]
fn keystream(cipher: Aes, master_salt: &[u8; SALT_LEN], label: u8, r: &[u8], out: &mut [u8]) {
    let mut iv = Zeroizing::new([0u8; BLOCK_SIZE]);
    iv[..SALT_LEN].copy_from_slice(master_salt);
    let key_id = SALT_LEN - 1 - r.len();
    iv[key_id] ^= label;
    for (byte, &index) in iv[key_id + 1..SALT_LEN].iter_mut().zip(r) {
        *byte ^= index;
    }
    let mut ctr = Ctr::new(cipher, &iv);
    out.fill(0);
    ctr.apply_keystream(out);
}

#[cfg(test)]
mod tests {
    use super::derive;
    use crate::Error;

    const KEY: [u8; 16] = 0xe1f9_7a0d_3e01_8be0_d64f_a32c_06de_4139_u128.to_be_bytes();
    const SALT: [u8; 14] = [
        0x0e, 0xc6, 0x75, 0xad, 0x49, 0x8a, 0xfe, 0xeb, 0xb6, 0x96, 0x0b, 0x3a, 0xab, 0xe6,
    ];

    /// RFC 3711, appendix B.3: the session keys at index 0.
    #[test]
    fn the_rfc_3711_example() {
        let r = [0u8; 6];
        let mut cipher_key = [0u8; 16];
        derive(&KEY, &SALT, 0, &r, &mut cipher_key).expect("valid");
        assert_eq!(
            cipher_key,
            0xc61e_7a93_744f_39ee_1073_4afe_3ff7_a087_u128.to_be_bytes()
        );
        let mut salt = [0u8; 14];
        derive(&KEY, &SALT, 2, &r, &mut salt).expect("valid");
        assert_eq!(
            salt,
            [
                0x30, 0xcb, 0xbc, 0x08, 0x86, 0x3d, 0x8c, 0x85, 0xd4, 0x9d, 0xb3, 0x4a, 0x9a, 0xe1
            ]
        );
        let mut auth = [0u8; 20];
        derive(&KEY, &SALT, 1, &r, &mut auth).expect("valid");
        assert_eq!(
            auth,
            [
                0xce, 0xbe, 0x32, 0x1f, 0x6f, 0xf7, 0x71, 0x6b, 0x6f, 0xd4, 0xab, 0x49, 0xaf, 0x25,
                0x6a, 0x15, 0x6d, 0x38, 0xba, 0xa4
            ]
        );
    }

    #[test]
    fn keys_and_indexes_that_do_not_fit_are_refused() {
        let mut out = [5u8; 16];
        assert_eq!(
            derive(&KEY[..15], &SALT, 0, &[], &mut out),
            Err(Error::InvalidKeyLength)
        );
        assert_eq!(
            derive(&KEY, &SALT, 0, &[0; 14], &mut out),
            Err(Error::InvalidParameter)
        );
        assert_eq!(out, [5; 16]);
        assert_eq!(derive(&KEY, &SALT, 0, &[0; 13], &mut out), Ok(()));
    }
}
