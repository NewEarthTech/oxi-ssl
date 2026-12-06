//! The text `openssl pkcs7 -print_certs` writes for the certificates a
//! message carries.

use alloc::vec::Vec;

use oxi_ssl_x509::{Certificate, Name, NameContext, NameFlags};

use crate::SignedData;

impl SignedData {
    /// What `openssl pkcs7 -print_certs` writes for each certificate the
    /// message carries, in the order read: a `subject=` and an `issuer=`
    /// line with the names printed under `flags` (`-nameopt`;
    /// [`NameFlags::DEFAULT`] when none is given), the certificate in PEM,
    /// and a blank line. The CRLs it prints after them are `openssl crl
    /// -text`'s, left to the command.
    pub fn print_certificates(&self, flags: NameFlags) -> Vec<u8> {
        let mut out = Vec::new();
        for certificate in self.certificates() {
            print_certificate(&mut out, certificate, flags);
        }
        out
    }
}

fn print_certificate(out: &mut Vec<u8>, certificate: &Certificate, flags: NameFlags) {
    name_line(out, b"subject=", certificate.subject(), flags);
    name_line(out, b"issuer=", certificate.issuer(), flags);
    out.extend_from_slice(certificate.to_pem().as_bytes());
    out.push(b'\n');
}

fn name_line(out: &mut Vec<u8>, label: &[u8], name: &Name, flags: NameFlags) {
    out.extend_from_slice(label);
    if flags.is_multiline() {
        out.push(b'\n');
    }
    out.extend_from_slice(&name.print(flags, NameContext::Field));
    out.push(b'\n');
}
