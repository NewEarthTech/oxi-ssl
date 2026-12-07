//! The MACs and key derivation functions of this crate under the names
//! OpenSSL gives them, for `openssl mac` and `openssl kdf`, as
//! [`Algorithm`](crate::Algorithm) names the digests.

/// A MAC this crate implements, by the names `openssl list
/// -mac-algorithms` gives it.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mac {
    /// HMAC over any fixed-length digest ([`Hmac`](crate::Hmac)).
    Hmac,
    /// KMAC128 ([`Kmac128`](crate::Kmac128)).
    Kmac128,
    /// KMAC256 ([`Kmac256`](crate::Kmac256)).
    Kmac256,
    /// Keyed BLAKE2b ([`Blake2bMac`](crate::Blake2bMac)).
    Blake2bMac,
    /// Keyed BLAKE2s ([`Blake2sMac`](crate::Blake2sMac)).
    Blake2sMac,
    /// SipHash ([`SipHash`](crate::SipHash)).
    SipHash,
}

impl Mac {
    /// Every MAC, in declaration order.
    pub const ALL: &'static [Mac] = &[
        Self::Hmac,
        Self::Kmac128,
        Self::Kmac256,
        Self::Blake2bMac,
        Self::Blake2sMac,
        Self::SipHash,
    ];

    /// The names OpenSSL 4.1.1 lists for the MAC, its own name first, and
    /// its object identifier where it has one.
    pub fn names(self) -> &'static [&'static str] {
        match self {
            Self::Hmac => &["HMAC"],
            Self::Kmac128 => &["KMAC-128", "KMAC128", "2.16.840.1.101.3.4.2.19"],
            Self::Kmac256 => &["KMAC-256", "KMAC256", "2.16.840.1.101.3.4.2.20"],
            Self::Blake2bMac => &["BLAKE2BMAC", "1.3.6.1.4.1.1722.12.2.1"],
            Self::Blake2sMac => &["BLAKE2SMAC", "1.3.6.1.4.1.1722.12.2.2"],
            Self::SipHash => &["SIPHASH"],
        }
    }

    /// The MAC's own name, such as "KMAC-128".
    pub fn name(self) -> &'static str {
        self.names()[0]
    }

    /// The MAC `name` refers to, ignoring ASCII case.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|mac| {
            mac.names()
                .iter()
                .any(|known| known.eq_ignore_ascii_case(name))
        })
    }
}

/// A key derivation function this crate implements, by the names `openssl
/// list -kdf-algorithms` gives it.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kdf {
    /// HKDF ([`hkdf`](crate::hkdf)).
    Hkdf,
    /// PBKDF2 ([`pbkdf2`](crate::pbkdf2)).
    Pbkdf2,
    /// scrypt ([`scrypt`](crate::scrypt)).
    Scrypt,
    /// The one-step KDF of SP 800-56C ([`sskdf`](crate::sskdf)).
    Sskdf,
    /// The ANSI X9.63 KDF ([`x963kdf`](crate::x963kdf)).
    X963Kdf,
    /// The X9.42 KDF with DER other information ([`x942kdf`](crate::x942kdf)).
    X942KdfAsn1,
    /// The TLS 1.0 to 1.2 PRF ([`tls1_prf`](crate::tls1_prf)).
    Tls1Prf,
    /// The SP 800-108 KDFs ([`kbkdf`](crate::kbkdf)).
    Kbkdf,
    /// The SSH KDF ([`sshkdf`](crate::sshkdf)).
    Sshkdf,
    /// Argon2i ([`argon2`](crate::argon2)).
    Argon2i,
    /// Argon2d ([`argon2`](crate::argon2)).
    Argon2d,
    /// Argon2id ([`argon2`](crate::argon2)).
    Argon2id,
    /// TLS 1.3's derivations ([`tls13_kdf`](crate::tls13_kdf)).
    Tls13Kdf,
    /// The IKEv2 KDF ([`ikev2kdf`](crate::ikev2kdf)).
    Ikev2Kdf,
    /// The SNMP password-to-key KDF ([`snmpkdf`](crate::snmpkdf)).
    SnmpKdf,
    /// The SRTP KDF ([`srtpkdf`](crate::srtpkdf)).
    SrtpKdf,
    /// The Kerberos 5 KDF ([`krb5kdf`](crate::krb5kdf)).
    Krb5Kdf,
    /// HMAC_DRBG as a KDF ([`hmac_drbg`](crate::hmac_drbg)).
    HmacDrbgKdf,
}

impl Kdf {
    /// Every KDF, in declaration order.
    pub const ALL: &'static [Kdf] = &[
        Self::Hkdf,
        Self::Pbkdf2,
        Self::Scrypt,
        Self::Sskdf,
        Self::X963Kdf,
        Self::X942KdfAsn1,
        Self::Tls1Prf,
        Self::Kbkdf,
        Self::Sshkdf,
        Self::Argon2i,
        Self::Argon2d,
        Self::Argon2id,
        Self::Tls13Kdf,
        Self::Ikev2Kdf,
        Self::SnmpKdf,
        Self::SrtpKdf,
        Self::Krb5Kdf,
        Self::HmacDrbgKdf,
    ];

    /// The names OpenSSL 4.1.1 lists for the KDF, its own name first, and
    /// its object identifier where it has one.
    pub fn names(self) -> &'static [&'static str] {
        match self {
            Self::Hkdf => &["HKDF"],
            Self::Pbkdf2 => &["PBKDF2", "1.2.840.113549.1.5.12"],
            Self::Scrypt => &["SCRYPT", "id-scrypt", "1.3.6.1.4.1.11591.4.11"],
            Self::Sskdf => &["SSKDF"],
            Self::X963Kdf => &["X963KDF", "X942KDF-CONCAT"],
            Self::X942KdfAsn1 => &["X942KDF-ASN1", "X942KDF"],
            Self::Tls1Prf => &["TLS1-PRF"],
            Self::Kbkdf => &["KBKDF"],
            Self::Sshkdf => &["SSHKDF"],
            Self::Argon2i => &["ARGON2I"],
            Self::Argon2d => &["ARGON2D"],
            Self::Argon2id => &["ARGON2ID"],
            Self::Tls13Kdf => &["TLS13-KDF"],
            Self::Ikev2Kdf => &["IKEV2KDF"],
            Self::SnmpKdf => &["SNMPKDF"],
            Self::SrtpKdf => &["SRTPKDF"],
            Self::Krb5Kdf => &["KRB5KDF"],
            Self::HmacDrbgKdf => &["HMAC-DRBG-KDF"],
        }
    }

    /// The KDF's own name, such as "SCRYPT".
    pub fn name(self) -> &'static str {
        self.names()[0]
    }

    /// The KDF `name` refers to, ignoring ASCII case.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|kdf| {
            kdf.names()
                .iter()
                .any(|known| known.eq_ignore_ascii_case(name))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Kdf, Mac};

    #[test]
    fn every_name_finds_its_entry_in_any_case() {
        for &mac in Mac::ALL {
            for name in mac.names() {
                assert_eq!(
                    Mac::from_name(&name.to_ascii_lowercase()),
                    Some(mac),
                    "{name}"
                );
            }
        }
        for &kdf in Kdf::ALL {
            for name in kdf.names() {
                assert_eq!(
                    Kdf::from_name(&name.to_ascii_uppercase()),
                    Some(kdf),
                    "{name}"
                );
            }
        }
        assert_eq!(Mac::from_name("CMAC"), None);
        assert_eq!(Kdf::from_name("tls13-kdf"), Some(Kdf::Tls13Kdf));
        assert_eq!(Kdf::from_name("PKCS12KDF"), None);
        assert_eq!(
            Kdf::from_name("X942KDF").map(Kdf::name),
            Some("X942KDF-ASN1")
        );
    }
}
