//! The TLS 1.2 suites `ciphers` knows, with the attributes OpenSSL's cipher
//! strings select them by and its `-v` describes them with.
//!
//! The rows are oxi-ssl-tls's suites in the order OpenSSL 4.1.1 lists them
//! for `ALL`, the order its cipher strings add suites in. The code points
//! and standard names come from the TLS library.

use oxi_ssl::tls::Tls12CipherSuite;

/// The lowest protocol version a suite runs in, as `-v` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    Ssl3,
    Tls1,
    Tls12,
}

/// The key exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kx {
    Rsa,
    Ecdhe,
    Dhe,
    Psk,
    EcdhePsk,
    DhePsk,
    RsaPsk,
}

/// What authenticates the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Au {
    Rsa,
    Ecdsa,
    Psk,
}

/// The record cipher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enc {
    Aes128,
    Aes256,
    Aes128Gcm,
    Aes256Gcm,
    Aes128Ccm,
    Aes256Ccm,
    Aes128Ccm8,
    Aes256Ccm8,
    ChaCha20,
}

/// The record MAC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mac {
    Sha1,
    Sha256,
    Sha384,
    Aead,
}

/// One TLS 1.2 suite.
#[derive(Clone, Copy, Debug)]
pub struct Row {
    /// OpenSSL's name.
    pub name: &'static str,
    pub version: Version,
    pub kx: Kx,
    pub au: Au,
    pub enc: Enc,
    pub mac: Mac,
}

const fn row(name: &'static str, version: Version, kx: Kx, au: Au, enc: Enc, mac: Mac) -> Row {
    Row {
        name,
        version,
        kx,
        au,
        enc,
        mac,
    }
}

use Au::{Ecdsa, Psk as APsk, Rsa as ARsa};
use Enc::{
    Aes128, Aes128Ccm, Aes128Ccm8, Aes128Gcm, Aes256, Aes256Ccm, Aes256Ccm8, Aes256Gcm, ChaCha20,
};
use Kx::{Dhe, DhePsk, Ecdhe, EcdhePsk, Psk, Rsa, RsaPsk};
use Mac::{Aead, Sha1, Sha256, Sha384};
use Version::{Ssl3, Tls1, Tls12};

/// Every row, in OpenSSL 4.1.1's `ALL` order.
pub const ROWS: [Row; 73] = [
    row(
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        Tls12,
        Ecdhe,
        Ecdsa,
        Aes256Gcm,
        Aead,
    ),
    row(
        "ECDHE-RSA-AES256-GCM-SHA384",
        Tls12,
        Ecdhe,
        ARsa,
        Aes256Gcm,
        Aead,
    ),
    row(
        "DHE-RSA-AES256-GCM-SHA384",
        Tls12,
        Dhe,
        ARsa,
        Aes256Gcm,
        Aead,
    ),
    row(
        "ECDHE-ECDSA-CHACHA20-POLY1305",
        Tls12,
        Ecdhe,
        Ecdsa,
        ChaCha20,
        Aead,
    ),
    row(
        "ECDHE-RSA-CHACHA20-POLY1305",
        Tls12,
        Ecdhe,
        ARsa,
        ChaCha20,
        Aead,
    ),
    row(
        "DHE-RSA-CHACHA20-POLY1305",
        Tls12,
        Dhe,
        ARsa,
        ChaCha20,
        Aead,
    ),
    row(
        "ECDHE-ECDSA-AES256-CCM",
        Tls12,
        Ecdhe,
        Ecdsa,
        Aes256Ccm,
        Aead,
    ),
    row("DHE-RSA-AES256-CCM", Tls12, Dhe, ARsa, Aes256Ccm, Aead),
    row(
        "ECDHE-ECDSA-AES128-GCM-SHA256",
        Tls12,
        Ecdhe,
        Ecdsa,
        Aes128Gcm,
        Aead,
    ),
    row(
        "ECDHE-RSA-AES128-GCM-SHA256",
        Tls12,
        Ecdhe,
        ARsa,
        Aes128Gcm,
        Aead,
    ),
    row(
        "DHE-RSA-AES128-GCM-SHA256",
        Tls12,
        Dhe,
        ARsa,
        Aes128Gcm,
        Aead,
    ),
    row(
        "ECDHE-ECDSA-AES128-CCM",
        Tls12,
        Ecdhe,
        Ecdsa,
        Aes128Ccm,
        Aead,
    ),
    row("DHE-RSA-AES128-CCM", Tls12, Dhe, ARsa, Aes128Ccm, Aead),
    row(
        "ECDHE-ECDSA-AES256-CCM8",
        Tls12,
        Ecdhe,
        Ecdsa,
        Aes256Ccm8,
        Aead,
    ),
    row(
        "ECDHE-ECDSA-AES128-CCM8",
        Tls12,
        Ecdhe,
        Ecdsa,
        Aes128Ccm8,
        Aead,
    ),
    row("DHE-RSA-AES256-CCM8", Tls12, Dhe, ARsa, Aes256Ccm8, Aead),
    row("DHE-RSA-AES128-CCM8", Tls12, Dhe, ARsa, Aes128Ccm8, Aead),
    row(
        "ECDHE-ECDSA-AES256-SHA384",
        Tls12,
        Ecdhe,
        Ecdsa,
        Aes256,
        Sha384,
    ),
    row(
        "ECDHE-RSA-AES256-SHA384",
        Tls12,
        Ecdhe,
        ARsa,
        Aes256,
        Sha384,
    ),
    row("DHE-RSA-AES256-SHA256", Tls12, Dhe, ARsa, Aes256, Sha256),
    row(
        "ECDHE-ECDSA-AES128-SHA256",
        Tls12,
        Ecdhe,
        Ecdsa,
        Aes128,
        Sha256,
    ),
    row(
        "ECDHE-RSA-AES128-SHA256",
        Tls12,
        Ecdhe,
        ARsa,
        Aes128,
        Sha256,
    ),
    row("DHE-RSA-AES128-SHA256", Tls12, Dhe, ARsa, Aes128, Sha256),
    row("ECDHE-ECDSA-AES256-SHA", Tls1, Ecdhe, Ecdsa, Aes256, Sha1),
    row("ECDHE-RSA-AES256-SHA", Tls1, Ecdhe, ARsa, Aes256, Sha1),
    row("DHE-RSA-AES256-SHA", Ssl3, Dhe, ARsa, Aes256, Sha1),
    row("ECDHE-ECDSA-AES128-SHA", Tls1, Ecdhe, Ecdsa, Aes128, Sha1),
    row("ECDHE-RSA-AES128-SHA", Tls1, Ecdhe, ARsa, Aes128, Sha1),
    row("DHE-RSA-AES128-SHA", Ssl3, Dhe, ARsa, Aes128, Sha1),
    row(
        "RSA-PSK-AES256-GCM-SHA384",
        Tls12,
        RsaPsk,
        ARsa,
        Aes256Gcm,
        Aead,
    ),
    row(
        "DHE-PSK-AES256-GCM-SHA384",
        Tls12,
        DhePsk,
        APsk,
        Aes256Gcm,
        Aead,
    ),
    row(
        "RSA-PSK-CHACHA20-POLY1305",
        Tls12,
        RsaPsk,
        ARsa,
        ChaCha20,
        Aead,
    ),
    row(
        "DHE-PSK-CHACHA20-POLY1305",
        Tls12,
        DhePsk,
        APsk,
        ChaCha20,
        Aead,
    ),
    row(
        "ECDHE-PSK-CHACHA20-POLY1305",
        Tls12,
        EcdhePsk,
        APsk,
        ChaCha20,
        Aead,
    ),
    row("DHE-PSK-AES256-CCM", Tls12, DhePsk, APsk, Aes256Ccm, Aead),
    row("AES256-GCM-SHA384", Tls12, Rsa, ARsa, Aes256Gcm, Aead),
    row("AES256-CCM", Tls12, Rsa, ARsa, Aes256Ccm, Aead),
    row("PSK-AES256-GCM-SHA384", Tls12, Psk, APsk, Aes256Gcm, Aead),
    row("PSK-CHACHA20-POLY1305", Tls12, Psk, APsk, ChaCha20, Aead),
    row("PSK-AES256-CCM", Tls12, Psk, APsk, Aes256Ccm, Aead),
    row(
        "RSA-PSK-AES128-GCM-SHA256",
        Tls12,
        RsaPsk,
        ARsa,
        Aes128Gcm,
        Aead,
    ),
    row(
        "DHE-PSK-AES128-GCM-SHA256",
        Tls12,
        DhePsk,
        APsk,
        Aes128Gcm,
        Aead,
    ),
    row("DHE-PSK-AES128-CCM", Tls12, DhePsk, APsk, Aes128Ccm, Aead),
    row("AES128-GCM-SHA256", Tls12, Rsa, ARsa, Aes128Gcm, Aead),
    row("AES128-CCM", Tls12, Rsa, ARsa, Aes128Ccm, Aead),
    row("PSK-AES128-GCM-SHA256", Tls12, Psk, APsk, Aes128Gcm, Aead),
    row("PSK-AES128-CCM", Tls12, Psk, APsk, Aes128Ccm, Aead),
    row("DHE-PSK-AES256-CCM8", Tls12, DhePsk, APsk, Aes256Ccm8, Aead),
    row("DHE-PSK-AES128-CCM8", Tls12, DhePsk, APsk, Aes128Ccm8, Aead),
    row("AES256-CCM8", Tls12, Rsa, ARsa, Aes256Ccm8, Aead),
    row("AES128-CCM8", Tls12, Rsa, ARsa, Aes128Ccm8, Aead),
    row("PSK-AES256-CCM8", Tls12, Psk, APsk, Aes256Ccm8, Aead),
    row("PSK-AES128-CCM8", Tls12, Psk, APsk, Aes128Ccm8, Aead),
    row("AES256-SHA256", Tls12, Rsa, ARsa, Aes256, Sha256),
    row("AES128-SHA256", Tls12, Rsa, ARsa, Aes128, Sha256),
    row(
        "ECDHE-PSK-AES256-CBC-SHA384",
        Tls1,
        EcdhePsk,
        APsk,
        Aes256,
        Sha384,
    ),
    row(
        "ECDHE-PSK-AES256-CBC-SHA",
        Tls1,
        EcdhePsk,
        APsk,
        Aes256,
        Sha1,
    ),
    row(
        "RSA-PSK-AES256-CBC-SHA384",
        Tls1,
        RsaPsk,
        ARsa,
        Aes256,
        Sha384,
    ),
    row(
        "DHE-PSK-AES256-CBC-SHA384",
        Tls1,
        DhePsk,
        APsk,
        Aes256,
        Sha384,
    ),
    row("RSA-PSK-AES256-CBC-SHA", Ssl3, RsaPsk, ARsa, Aes256, Sha1),
    row("DHE-PSK-AES256-CBC-SHA", Ssl3, DhePsk, APsk, Aes256, Sha1),
    row("AES256-SHA", Ssl3, Rsa, ARsa, Aes256, Sha1),
    row("PSK-AES256-CBC-SHA384", Tls1, Psk, APsk, Aes256, Sha384),
    row("PSK-AES256-CBC-SHA", Ssl3, Psk, APsk, Aes256, Sha1),
    row(
        "ECDHE-PSK-AES128-CBC-SHA256",
        Tls1,
        EcdhePsk,
        APsk,
        Aes128,
        Sha256,
    ),
    row(
        "ECDHE-PSK-AES128-CBC-SHA",
        Tls1,
        EcdhePsk,
        APsk,
        Aes128,
        Sha1,
    ),
    row(
        "RSA-PSK-AES128-CBC-SHA256",
        Tls1,
        RsaPsk,
        ARsa,
        Aes128,
        Sha256,
    ),
    row(
        "DHE-PSK-AES128-CBC-SHA256",
        Tls1,
        DhePsk,
        APsk,
        Aes128,
        Sha256,
    ),
    row("RSA-PSK-AES128-CBC-SHA", Ssl3, RsaPsk, ARsa, Aes128, Sha1),
    row("DHE-PSK-AES128-CBC-SHA", Ssl3, DhePsk, APsk, Aes128, Sha1),
    row("AES128-SHA", Ssl3, Rsa, ARsa, Aes128, Sha1),
    row("PSK-AES128-CBC-SHA256", Tls1, Psk, APsk, Aes128, Sha256),
    row("PSK-AES128-CBC-SHA", Ssl3, Psk, APsk, Aes128, Sha1),
];

impl Row {
    /// The TLS library's suite of this row.
    pub fn suite(&self) -> Option<Tls12CipherSuite> {
        Tls12CipherSuite::from_name(self.name)
    }

    /// The strength `@STRENGTH` sorts by: the key length, but 64 for the
    /// CCM suites with an 8-byte tag, as the oracle rates them.
    pub fn strength(&self) -> u32 {
        match self.enc {
            Aes128Ccm8 | Aes256Ccm8 => 64,
            Aes128 | Aes128Gcm | Aes128Ccm => 128,
            _ => 256,
        }
    }

    /// The `-v` line after the name: version, key exchange,
    /// authentication, cipher, and MAC.
    pub fn description(&self) -> String {
        let version = match self.version {
            Ssl3 => "SSLv3",
            Tls1 => "TLSv1",
            Tls12 => "TLSv1.2",
        };
        let kx = match self.kx {
            Rsa => "RSA",
            Ecdhe => "ECDH",
            Dhe => "DH",
            Psk => "PSK",
            EcdhePsk => "ECDHEPSK",
            DhePsk => "DHEPSK",
            RsaPsk => "RSAPSK",
        };
        let au = match self.au {
            ARsa => "RSA",
            Ecdsa => "ECDSA",
            APsk => "PSK",
        };
        let enc = match self.enc {
            Aes128 => "AES(128)",
            Aes256 => "AES(256)",
            Aes128Gcm => "AESGCM(128)",
            Aes256Gcm => "AESGCM(256)",
            Aes128Ccm => "AESCCM(128)",
            Aes256Ccm => "AESCCM(256)",
            Aes128Ccm8 => "AESCCM8(128)",
            Aes256Ccm8 => "AESCCM8(256)",
            ChaCha20 => "CHACHA20/POLY1305(256)",
        };
        let mac = match self.mac {
            Sha1 => "SHA1",
            Sha256 => "SHA256",
            Sha384 => "SHA384",
            Aead => "AEAD",
        };
        describe(version, kx, au, enc, mac)
    }
}

/// A `-v` description: `VERSION Kx=KX Au=AU Enc=ENC Mac=MAC`, padded as
/// the oracle pads them.
pub fn describe(version: &str, kx: &str, au: &str, enc: &str, mac: &str) -> String {
    format!("{version:<7} Kx={kx:<8} Au={au:<5} Enc={enc:<22} Mac={mac:<4}")
}

/// Whether a cipher string's alias selects `row`. Aliases ignore case.
/// Those for algorithms oxi-ssl does not have (ARIA, Camellia, DSS,
/// anonymous and SRP suites, NULL encryption, GOST and the old ciphers),
/// the Suite B aliases, which also set a Suite B mode oxi-ssl does not
/// have, and any word that is no alias select nothing, which in a cipher
/// string is the same as the oracle passing an unknown word over.
pub fn alias(word: &str, row: &Row) -> bool {
    let word = word.to_ascii_uppercase();
    let psk = matches!(row.kx, Psk | EcdhePsk | DhePsk | RsaPsk);
    let ccm8 = matches!(row.enc, Aes128Ccm8 | Aes256Ccm8);
    let ccm = matches!(row.enc, Aes128Ccm | Aes256Ccm) || ccm8;
    match word.as_str() {
        "ALL" => true,
        "COMPLEMENTOFDEFAULT" => ccm,
        "HIGH" => !ccm8,
        "MEDIUM" => ccm8,
        "KRSA" | "RSA" => row.kx == Rsa,
        "ARSA" => row.au == ARsa,
        "KDHE" | "KEDH" | "DH" | "DHE" | "EDH" => row.kx == Dhe,
        "KEECDH" | "KECDHE" | "ECDH" | "ECDHE" | "EECDH" => row.kx == Ecdhe,
        "AECDSA" | "ECDSA" => row.au == Ecdsa,
        "TLSV1.2" => row.version == Tls12,
        "TLSV1.0" | "TLSV1" => row.version == Tls1,
        "AES128" => matches!(row.enc, Aes128 | Aes128Gcm | Aes128Ccm | Aes128Ccm8),
        "AES256" => matches!(row.enc, Aes256 | Aes256Gcm | Aes256Ccm | Aes256Ccm8),
        "AES" => row.enc != ChaCha20,
        "AESGCM" => matches!(row.enc, Aes128Gcm | Aes256Gcm),
        "AESCCM" => ccm,
        "AESCCM8" => ccm8,
        "CHACHA20" => row.enc == ChaCha20,
        "SHA1" | "SHA" => row.mac == Sha1,
        "SHA256" => row.mac == Sha256,
        "SHA384" => row.mac == Sha384,
        "PSK" => psk,
        "APSK" => row.au == APsk,
        "KPSK" => row.kx == Psk,
        "KECDHEPSK" => row.kx == EcdhePsk,
        "KDHEPSK" => row.kx == DhePsk,
        "KRSAPSK" => row.kx == RsaPsk,
        "CBC" => matches!(row.enc, Aes128 | Aes256),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use oxi_ssl::tls::Tls12CipherSuite;

    use super::{ROWS, alias};

    /// How many of oxi-ssl's suites each alias selects in 4.1.1 (`openssl
    /// ciphers -v ALIAS`, the suites oxi-ssl runs counted).
    #[test]
    fn aliases_select_what_the_oracle_selects() {
        let counts = [
            ("ALL", 73),
            ("HIGH", 63),
            ("MEDIUM", 10),
            ("COMPLEMENTOFDEFAULT", 20),
            ("SHA1", 16),
            ("SHA", 16),
            ("SHA256", 10),
            ("SHA384", 6),
            ("TLSv1.2", 49),
            ("TLSv1.0", 14),
            ("AES", 66),
            ("AES128", 33),
            ("AES256", 33),
            ("AESGCM", 14),
            ("AESCCM", 20),
            ("AESCCM8", 10),
            ("CHACHA20", 7),
            ("CBC", 32),
            ("DH", 11),
            ("DHE", 11),
            ("kDHE", 11),
            ("ECDH", 18),
            ("ECDHE", 18),
            ("RSA", 10),
            ("kRSA", 10),
            ("aRSA", 35),
            ("aECDSA", 11),
            ("PSK", 34),
            ("aPSK", 27),
            ("kPSK", 11),
            ("kECDHEPSK", 5),
            ("kDHEPSK", 11),
            ("kRSAPSK", 7),
            ("ARIA", 0),
            ("SUITEB128", 0),
        ];
        for (word, count) in counts {
            let found = ROWS.iter().filter(|row| alias(word, row)).count();
            assert_eq!(found, count, "{word}");
        }
    }

    #[test]
    fn every_library_suite_has_one_row() {
        for suite in Tls12CipherSuite::ALL {
            let rows = ROWS
                .iter()
                .filter(|row| row.suite() == Some(*suite))
                .count();
            assert_eq!(rows, 1, "{}", suite.openssl_name());
        }
        assert_eq!(ROWS.len(), Tls12CipherSuite::ALL.len());
    }
}
