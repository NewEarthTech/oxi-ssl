//! Microsoft's key blobs and the traditional PEM encryption, through the
//! library and through the commands that read them.
//!
//! `ms-blob` reads the input as a PRIVATEKEYBLOB, a PUBLICKEYBLOB, and a
//! PVK file, writes back what it accepts and reads that again, and runs
//! `rsa` and `pkey` over it. `traditional-pem` reads the input as an `EC
//! PRIVATE KEY` or `RSA PRIVATE KEY` block under `Proc-Type` and
//! `DEK-Info`, with the passphrase of the corpus fixtures it starts from,
//! so mutations reach past the decryption into the key's DER.

use oxi_ssl_pkcs::{PrivateKey, PublicKey};

use super::Outcome;
use super::utils::run_command;

/// The passphrase of the traditional PEM fixtures in
/// `rust/app-cases/files/keys/`.
const PASSPHRASE: &str = "secret";

pub(crate) fn ms_blob(input: &[u8]) -> Outcome {
    let private = PrivateKey::from_msblob(input);
    let public = PublicKey::from_msblob(input);
    let pvk = PrivateKey::from_pvk(input);
    for key in [&private, &pvk].into_iter().flatten() {
        if let Ok(written) = key.to_msblob()
            && PrivateKey::from_msblob(&written).map(|again| again.public_key())
                != Ok(key.public_key())
        {
            return Outcome::Mismatch("a written PRIVATEKEYBLOB does not read back".into());
        }
    }
    if let Ok(key) = &public
        && let Ok(written) = key.to_msblob()
        && PublicKey::from_msblob(&written).as_ref() != Ok(key)
    {
        return Outcome::Mismatch("a written PUBLICKEYBLOB does not read back".into());
    }
    for args in [
        &["rsa", "-inform", "MSBLOB", "-noout", "-text"][..],
        &["rsa", "-inform", "PVK", "-noout", "-modulus"],
        &["rsa", "-pubin", "-inform", "MSBLOB", "-noout"],
        &["pkey", "-noout"],
    ] {
        run_command(args, input);
    }
    if private.is_ok() || public.is_ok() || pvk.is_ok() {
        Outcome::Accepted
    } else {
        Outcome::Rejected
    }
}

pub(crate) fn traditional_pem(input: &[u8]) -> Outcome {
    let read = PrivateKey::from_encrypted_traditional_pem(input, PASSPHRASE.as_bytes());
    let passin = format!("pass:{PASSPHRASE}");
    for command in ["pkey", "ec", "rsa"] {
        run_command(&[command, "-passin", &passin, "-noout"], input);
    }
    if read.is_ok() {
        Outcome::Accepted
    } else {
        Outcome::Rejected
    }
}
