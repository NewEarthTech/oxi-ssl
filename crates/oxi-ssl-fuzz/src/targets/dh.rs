//! Diffie-Hellman parameters files, PKCS #3's `DH PARAMETERS` and X9.42's
//! `X9.42 DH PARAMETERS`, from DER and PEM, written back, and the keys
//! made on them (`dh-keygen`).
//!
//! The seeds are every named group's parameters in both forms, which the
//! target makes from the library's tables of RFC 7919, RFC 3526, and RFC
//! 5114, and parameters files from the 4.1.1 oracle in
//! `crates/oxi-ssl-fuzz/corpus/dh-params/`, made with `openssl genpkey
//! -genparam` and `-algorithm DH -pkeyopt group:ffdhe2048` (`p-ffdhe2048.pem`),
//! `-algorithm DH -pkeyopt group:modp_3072 -outform DER`
//! (`p-modp3072.der`), `-algorithm DHX -pkeyopt dh_rfc5114:3`
//! (`x-rfc5114-3.pem`), `-algorithm DHX -pkeyopt dh_rfc5114:1 -outform DER`
//! (`x-rfc5114-1.der`), and `-algorithm DHX -pkeyopt
//! dh_paramgen_prime_len:1024 -pkeyopt dh_paramgen_subprime_len:160`
//! (`x-gen1024.pem`, whose validationParms the X9.42 reader keeps). DH and
//! DHX keys go through the private-key and public-key targets, seeded with
//! the oracle's keys on these parameters in those targets' corpus folders:
//! `openssl genpkey -algorithm DH -pkeyopt group:ffdhe2048`, with and
//! without `-pkeyopt priv_len:224`, and `openssl genpkey -paramfile` on
//! `x-rfc5114-3.pem` and `x-gen1024.pem`, each with `openssl pkey -pubout`.

use oxi_ssl_pkcs::{DecodeOptions, DhParameters, Pkcs3, PrivateKey, PublicKey, X942};
use oxi_ssl_pkey::dh::{self, Group};

use super::keys::FixedRng;
use super::{Outcome, combine, round_trip};
use crate::rng::Rng;

pub(crate) fn run(input: &[u8]) -> Outcome {
    combine([
        written_back(DhParameters::from_pkcs3_der(input)),
        written_back(DhParameters::from_x942_der(input)),
        written_back(DhParameters::from_pem(input)),
    ])
}

/// Parameters write DER that reads back as the same parameters and writes
/// the same DER, and PEM that reads back as the same parameters.
fn written_back(read: Result<DhParameters, oxi_ssl_pkcs::Error>) -> Outcome {
    let Ok(parameters) = read else {
        return Outcome::Rejected;
    };
    let params = parameters.params();
    let _ = (params.group(), params.bits(), params.q());
    let written = parameters.to_der();
    let again =
        DhParameters::from_der_with(parameters.algorithm(), &written, &DecodeOptions::default());
    let der = match again {
        Ok(again) if again == parameters => round_trip("DhParameters", &written, &again.to_der()),
        Ok(_) => Outcome::Mismatch("DhParameters read back as other parameters".into()),
        Err(error) => Outcome::Mismatch(format!("DhParameters wrote DER it refuses: {error}")),
    };
    let pem = match DhParameters::from_pem(parameters.to_pem().as_bytes()) {
        Ok(again) if again == parameters => Outcome::Accepted,
        Ok(_) => Outcome::Mismatch("DhParameters PEM read back as other parameters".into()),
        Err(error) => Outcome::Mismatch(format!("DhParameters wrote PEM it refuses: {error}")),
    };
    combine([der, pem])
}

/// The longest `p` the key target makes a key on: a key on 10,000 bits
/// takes seconds in a coverage build, and the draw does not depend on the
/// length.
const MAX_KEYGEN_BITS: usize = 4096;

/// A key made on decoded parameters, as `genpkey -paramfile` makes one: the
/// parameters read from DER or PEM, a private key drawn on them with a
/// fixed generator, and the key and its public half written in DER, read
/// back as the same keys, and written again to the same bytes.
pub(crate) fn keygen(input: &[u8]) -> Outcome {
    combine(
        [
            DhParameters::from_pkcs3_der(input),
            DhParameters::from_x942_der(input),
            DhParameters::from_pem(input),
        ]
        .into_iter()
        .map(key_written_back),
    )
}

fn key_written_back(read: Result<DhParameters, oxi_ssl_pkcs::Error>) -> Outcome {
    let Ok(parameters) = read else {
        return Outcome::Rejected;
    };
    if parameters.params().bits() > MAX_KEYGEN_BITS {
        return Outcome::Rejected;
    }
    let Ok(private) = dh::PrivateKey::generate(parameters.params(), &mut FixedRng(Rng::new(0)))
    else {
        return Outcome::Rejected;
    };
    let key = match &parameters {
        DhParameters::Pkcs3(_) => Pkcs3::new(private).map(PrivateKey::Dh),
        DhParameters::X942(params) => params.key(private).map(PrivateKey::Dhx),
    };
    let key = match key {
        Ok(key) => key,
        Err(error) => return Outcome::Mismatch(format!("a key on read parameters: {error}")),
    };
    let written = key.to_der();
    let again = match PrivateKey::from_der_with(
        &written,
        &DecodeOptions::default(),
        &mut FixedRng(Rng::new(0)),
    ) {
        Ok(again) => again,
        Err(error) => {
            return Outcome::Mismatch(format!("PrivateKey wrote DER it refuses: {error}"));
        }
    };
    let public = key.public_key();
    let public_der = public.to_der();
    let public_again = match PublicKey::from_der(&public_der) {
        Ok(again) if again == public => round_trip("PublicKey", &public_der, &again.to_der()),
        Ok(_) => Outcome::Mismatch("PublicKey read back as another key".into()),
        Err(error) => Outcome::Mismatch(format!("PublicKey wrote DER it refuses: {error}")),
    };
    combine([
        round_trip("PrivateKey", &written, &again.to_der()),
        public_again,
    ])
}

/// Every named group's parameters, PKCS #3 where the form holds them and
/// X9.42, DER and PEM, and PKCS #3 with a privateValueLength.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for group in Group::ALL {
        if let Ok(pkcs3) = Pkcs3::new(group.params()) {
            let pkcs3 = DhParameters::Pkcs3(pkcs3);
            seeds.push(pkcs3.to_der());
            seeds.push(pkcs3.to_pem().into_bytes());
        }
        if let Ok(x942) = X942::new(group.params()) {
            let x942 = DhParameters::X942(x942);
            seeds.push(x942.to_der());
            seeds.push(x942.to_pem().into_bytes());
        }
    }
    if let Ok(with_length) =
        Pkcs3::new(Group::Ffdhe2048.params()).and_then(|pkcs3| pkcs3.with_private_value_length(224))
    {
        seeds.push(DhParameters::Pkcs3(with_length).to_der());
    }
    seeds
}
