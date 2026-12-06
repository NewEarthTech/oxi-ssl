//! Certificate revocation lists from DER and PEM: every entry and every
//! CRL and entry extension through its view, `find` for each entry, the
//! signature checked against the oracle fixtures' issuers, the PEM written
//! back, and the CRL built again from what was read.

use std::sync::OnceLock;

use oxi_ssl_x509::{Certificate, CertificateRevocationList, CrlBuilder, RevokedCertificate};

use super::x509::{name, signature_algorithm, signed, views};
use super::{Outcome, combine, round_trip};

macro_rules! issuers {
    ($($family:literal),* $(,)?) => {
        [$(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../oxi-ssl-conformance/vectors/oracle/4.1.1/x509-crl/crl/",
            $family,
            "/ca.pem"
        )).as_slice()),*]
    };
}

/// Issuers of the CRL fixtures, which the seeds are, so a seed's
/// signature checks and a mutant's reaches the same code with the right
/// key: every classical family's, and the smallest ML-DSA and SLH-DSA
/// ones. The larger post-quantum certificates are left out because every
/// child reads these when it starts, and their PEM takes a coverage build
/// tenths of a second to decode.
fn issuers() -> &'static [Certificate] {
    static ISSUERS: OnceLock<Vec<Certificate>> = OnceLock::new();
    ISSUERS.get_or_init(|| {
        issuers![
            "ED25519",
            "ED448",
            "P-256",
            "P-384",
            "P-521",
            "RSA",
            "RSA+PSS",
            "RSA-PSS",
            "ML-DSA-44",
            "SLH-DSA-SHA2-128s",
            "ext",
            "gendelta",
        ]
        .into_iter()
        .filter_map(|pem| Certificate::from_pem(pem).ok())
        .collect()
    })
}

pub(crate) fn run(input: &[u8]) -> Outcome {
    let mut outcomes = Vec::new();
    if let Ok(crl) = CertificateRevocationList::from_der(input) {
        outcomes.push(round_trip("CertificateRevocationList", input, crl.to_der()));
        outcomes.push(check(&crl));
    }
    if let Ok(crls) = CertificateRevocationList::from_pem_all(input) {
        outcomes.extend(crls.iter().map(check));
    }
    let _ = CertificateRevocationList::from_pem(input);
    combine(outcomes)
}

/// Everything a parsed CRL offers: its fields and extension readers, each
/// entry read and found again, its signature, and the CRL written again
/// two ways.
fn check(crl: &CertificateRevocationList) -> Outcome {
    let _ = (
        crl.version(),
        crl.this_update().date_time(),
        crl.next_update().map(oxi_ssl_x509::Time::date_time),
        crl.signature_value().len(),
        crl.tbs_der().len(),
        crl.crl_number(),
        crl.delta_crl_indicator(),
        crl.issuing_distribution_point(),
        crl.authority_key_identifier(),
        crl.freshest_crl(),
    );
    let mut outcomes = vec![
        reread(crl),
        rebuilt(crl),
        name(&crl.issuer().to_der()),
        signature_algorithm(&crl.signature_algorithm().to_der()),
        signature_algorithm(&crl.tbs_signature().to_der()),
    ];
    outcomes.extend(crl.extensions().iter().map(views));
    let mut read = 0;
    for entry in crl.revoked() {
        read += 1;
        let _ = (
            entry.reason(),
            entry.invalidity_date(),
            entry.certificate_issuer(),
            entry.revocation_date().date_time(),
        );
        outcomes.extend(entry.extensions().iter().map(views));
        if crl
            .find(entry.serial_number())
            .is_none_or(|found| found.serial_number() != entry.serial_number())
        {
            outcomes.push(Outcome::Mismatch(
                "CertificateRevocationList::find misses a listed serial".into(),
            ));
        }
    }
    if read != crl.revoked_count() {
        outcomes.push(Outcome::Mismatch(format!(
            "CertificateRevocationList lists {} entries but reads {read}",
            crl.revoked_count()
        )));
    }
    for issuer in issuers()
        .iter()
        .filter(|issuer| issuer.subject() == crl.issuer())
    {
        let _ = crl.verify_issued_by(issuer);
        if let Ok(key) = issuer.public_key() {
            let _ = crl.verify_signature(&key);
        }
    }
    combine(outcomes)
}

/// A CRL's PEM reads back as the same CRL.
fn reread(crl: &CertificateRevocationList) -> Outcome {
    match CertificateRevocationList::from_pem(crl.to_pem().as_bytes()) {
        Ok(again) => round_trip(
            "CertificateRevocationList PEM",
            crl.to_der(),
            again.to_der(),
        ),
        Err(error) => Outcome::Mismatch(format!(
            "CertificateRevocationList wrote PEM it refuses: {error}"
        )),
    }
}

/// A builder for the fields read.
fn builder(crl: &CertificateRevocationList) -> Option<CrlBuilder> {
    let mut builder = CrlBuilder::new(crl.issuer().clone(), crl.this_update().date_time());
    if let Some(next_update) = crl.next_update() {
        builder = builder.next_update(next_update.date_time());
    }
    for entry in crl.revoked() {
        let again = RevokedCertificate::new(
            entry.serial_number().clone(),
            entry.revocation_date().date_time(),
        )
        .with_extensions(entry.extensions().iter().cloned().collect())
        .ok()?;
        builder = builder.revoke(again);
    }
    Some(
        crl.extensions()
            .iter()
            .cloned()
            .fold(builder, CrlBuilder::extension),
    )
}

/// What the builder writes from the fields read, the parser reads back as
/// the same fields, and the builder writes again byte for byte. The first
/// writing may differ from the input: the builder picks the version and
/// each time's type, and leaves out an empty list of entries.
fn rebuilt(crl: &CertificateRevocationList) -> Outcome {
    let Some(Ok(tbs)) = builder(crl).map(|builder| builder.tbs_der(crl.tbs_signature())) else {
        return Outcome::Rejected;
    };
    let again = signed(&tbs, crl.signature_algorithm(), crl.signature_value())
        .map(|der| CertificateRevocationList::from_der(&der));
    let Some(Ok(again)) = again else {
        return Outcome::Mismatch("CrlBuilder wrote a CRL the parser refuses".into());
    };
    let same_entries = crl.revoked().zip(again.revoked()).all(|(read, written)| {
        read.serial_number() == written.serial_number()
            && read.revocation_date().date_time() == written.revocation_date().date_time()
            && read.extensions() == written.extensions()
    });
    if again.issuer() != crl.issuer()
        || again.this_update().date_time() != crl.this_update().date_time()
        || again.next_update().map(oxi_ssl_x509::Time::date_time)
            != crl.next_update().map(oxi_ssl_x509::Time::date_time)
        || again.extensions() != crl.extensions()
        || again.revoked_count() != crl.revoked_count()
        || !same_entries
    {
        return Outcome::Mismatch("CrlBuilder's CRL reads back different".into());
    }
    match builder(&again).map(|builder| builder.tbs_der(again.tbs_signature())) {
        Some(Ok(tbs_again)) => round_trip("CrlBuilder again", &tbs, &tbs_again),
        _ => Outcome::Mismatch("CrlBuilder's CRL does not build again".into()),
    }
}
