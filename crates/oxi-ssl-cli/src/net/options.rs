//! The TLS options `s_client` and `s_server` share: versions, suites,
//! groups, signature algorithms, ALPN, pre-shared keys, and the key log.
//!
//! The list options are the oracle's `SSL_CONF_cmd` settings, applied in
//! command-line order once the options are read, so the first that fails
//! is the one reported: `Call to SSL_CONF_cmd(-cipher, BOGUS) failed`.

use oxi_ssl::tls::{
    CipherSuite, ClientConfigBuilder, ExternalPsk, ProtocolVersion, ServerConfigBuilder,
    SignatureScheme, Tls12CipherSuite,
};
use zeroize::Zeroizing;

use super::names::{self, Groups};

/// A protocol version a flag names, oldest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Proto {
    /// TLS 1.0, which oxi-ssl does not speak.
    Tls10,
    /// TLS 1.1, which oxi-ssl does not speak.
    Tls11,
    /// TLS 1.2.
    Tls12,
    /// TLS 1.3.
    Tls13,
}

impl Proto {
    fn from_flag(name: &str) -> Option<Self> {
        Some(match name {
            "tls1" => Self::Tls10,
            "tls1_1" => Self::Tls11,
            "tls1_2" => Self::Tls12,
            "tls1_3" => Self::Tls13,
            _ => return None,
        })
    }

    fn from_no_flag(name: &str) -> Option<Self> {
        Self::from_flag(name.strip_prefix("no_")?)
    }

    /// A `-min_protocol` or `-max_protocol` value; `None` inside for
    /// `None`, which sets no bound.
    fn from_name(name: &[u8]) -> Option<Option<Self>> {
        Some(Some(match name {
            b"None" => return Some(None),
            b"SSLv3" | b"TLSv1" => Self::Tls10,
            b"TLSv1.1" => Self::Tls11,
            b"TLSv1.2" => Self::Tls12,
            b"TLSv1.3" => Self::Tls13,
            _ => return None,
        }))
    }
}

/// The shared TLS options as the command line gave them.
#[derive(Default)]
pub struct Tls<'a> {
    /// The protocol flags given (`-tls1_2`, `-tls1_3`, ...).
    protocols: Vec<Proto>,
    /// The `-no_` protocol flags given.
    disabled: Vec<Proto>,
    /// `-cipher`, `-ciphersuites`, `-groups`, `-curves`, `-sigalgs`,
    /// `-min_protocol` and `-max_protocol`, in order.
    conf: Vec<(&'static str, &'a [u8])>,
    /// `-alpn`.
    pub alpn: Option<&'a [u8]>,
    /// `-psk`.
    pub psk: Option<&'a [u8]>,
    /// `-psk_identity`.
    pub psk_identity: Option<&'a [u8]>,
    /// `-keylogfile`.
    pub keylog: Option<&'a [u8]>,
    /// `-no_ticket`.
    pub no_ticket: bool,
    /// `-no_middlebox`.
    pub no_middlebox: bool,
    /// `-no_etm`.
    pub no_etm: bool,
    /// `-no_ems`.
    pub no_ems: bool,
    /// `-allow_no_dhe_kex`: TLS 1.3 key exchange by the pre-shared key
    /// alone, `psk_ke`.
    pub allow_no_dhe_kex: bool,
    /// `-prefer_no_dhe_kex`: a server's preference for `psk_ke` when both
    /// sides allow it.
    pub prefer_no_dhe_kex: bool,
}

/// What the list options set; `None` leaves the library's default.
#[derive(Debug, Default)]
pub struct Settings {
    /// The versions offered or taken, newest first; empty when the flags
    /// leave none oxi-ssl speaks.
    pub versions: Vec<ProtocolVersion>,
    /// `-cipher`.
    pub tls12_suites: Option<Vec<Tls12CipherSuite>>,
    /// `-ciphersuites`.
    pub tls13_suites: Option<Vec<CipherSuite>>,
    /// `-groups` or `-curves`.
    pub groups: Option<Groups>,
    /// `-sigalgs`.
    pub sigalgs: Option<Vec<SignatureScheme>>,
}

impl<'a> Tls<'a> {
    /// Records the shared option `name`, and returns whether it was one.
    pub fn option(&mut self, name: &'static str, value: &'a [u8]) -> bool {
        if let Some(proto) = Proto::from_flag(name) {
            self.protocols.push(proto);
            return true;
        }
        if let Some(proto) = Proto::from_no_flag(name) {
            self.disabled.push(proto);
            return true;
        }
        match name {
            "cipher" | "ciphersuites" | "groups" | "curves" | "sigalgs" | "min_protocol"
            | "max_protocol" => self.conf.push((name, value)),
            "alpn" => self.alpn = Some(value),
            "psk" => self.psk = Some(value),
            "psk_identity" => self.psk_identity = Some(value),
            "keylogfile" => self.keylog = Some(value),
            "no_ticket" => self.no_ticket = true,
            "no_middlebox" => self.no_middlebox = true,
            "no_etm" => self.no_etm = true,
            "no_ems" => self.no_ems = true,
            "allow_no_dhe_kex" => self.allow_no_dhe_kex = true,
            "prefer_no_dhe_kex" => self.prefer_no_dhe_kex = true,
            // SSLv3 is never spoken.
            "no_ssl3" => {}
            _ => return false,
        }
        true
    }

    /// The oracle's refusal of the protocol flags, read once the options
    /// are: more than one, or one beside a `-no_` flag.
    pub fn conflict(&self) -> Option<&'static str> {
        if self.protocols.len() > 1 {
            Some("Cannot supply multiple protocol flags")
        } else if !self.protocols.is_empty() && !self.disabled.is_empty() {
            Some("Cannot supply both a protocol flag and '-no_<prot>'")
        } else {
            None
        }
    }

    /// The list options applied in order.
    ///
    /// # Errors
    ///
    /// The oracle's line for the first that fails.
    pub fn settings(&self) -> Result<Settings, String> {
        let mut settings = Settings::default();
        let (mut min, mut max) = (None, None);
        for &(name, value) in &self.conf {
            let ok = match name {
                "cipher" => {
                    names::tls12_suites(value).map(|list| settings.tls12_suites = Some(list))
                }
                "ciphersuites" => {
                    names::tls13_suites(value).map(|list| settings.tls13_suites = Some(list))
                }
                "groups" | "curves" => {
                    names::groups(value).map(|list| settings.groups = Some(list))
                }
                "sigalgs" => names::sigalgs(value).map(|list| settings.sigalgs = Some(list)),
                "min_protocol" => Proto::from_name(value).map(|bound| min = bound),
                _ => Proto::from_name(value).map(|bound| max = bound),
            };
            if ok.is_none() {
                return Err(format!(
                    "Call to SSL_CONF_cmd(-{name}, {}) failed",
                    String::from_utf8_lossy(value)
                ));
            }
        }
        if let Some(&only) = self.protocols.first() {
            (min, max) = (Some(only), Some(only));
        }
        settings.versions = [
            (Proto::Tls13, ProtocolVersion::Tls13),
            (Proto::Tls12, ProtocolVersion::Tls12),
        ]
        .into_iter()
        .filter(|(proto, _)| {
            min.is_none_or(|min| *proto >= min)
                && max.is_none_or(|max| *proto <= max)
                && !self.disabled.contains(proto)
        })
        .map(|(_, version)| version)
        .collect();
        Ok(settings)
    }

    /// The pre-shared key `-psk` gives, under `-psk_identity` or
    /// `default_identity`.
    ///
    /// # Errors
    ///
    /// The oracle's line for a key that is not hex: `Not a hex number
    /// 'KEY'`. A key of an odd number of digits, or none, gives no line.
    pub fn psk_key(&self, default_identity: &[u8]) -> Result<Option<ExternalPsk>, Option<Vec<u8>>> {
        let Some(hex) = self.psk else {
            return Ok(None);
        };
        if !hex.iter().all(u8::is_ascii_hexdigit) {
            return Err(Some([b"Not a hex number '".as_slice(), hex, b"'"].concat()));
        }
        let key: Zeroizing<Vec<u8>> = crate::keys::hex_bytes(hex).ok_or(None)?;
        let identity = self.psk_identity.unwrap_or(default_identity);
        ExternalPsk::new(identity, &key).map(Some).map_err(|_| None)
    }
}

/// Sets what `settings` gives on a client.
pub fn client(
    settings: &Settings,
    tls: &Tls<'_>,
    mut builder: ClientConfigBuilder,
) -> ClientConfigBuilder {
    builder = builder.protocol_versions(&settings.versions);
    if let Some(suites) = &settings.tls12_suites {
        builder = builder.tls12_cipher_suites(suites);
    }
    if let Some(suites) = &settings.tls13_suites {
        builder = builder.cipher_suites(suites);
    }
    if let Some(groups) = &settings.groups {
        if !groups.groups.is_empty() {
            builder = builder
                .groups(&groups.groups)
                .key_shares(&groups.key_shares);
        }
        if !groups.dhe.is_empty() {
            builder = builder.dhe_groups(&groups.dhe);
        }
    }
    if let Some(schemes) = &settings.sigalgs {
        builder = builder.signature_schemes(schemes);
    }
    // `-prefer_no_dhe_kex` changes nothing on a client: the server picks.
    builder
        .middlebox_compatibility(!tls.no_middlebox)
        .encrypt_then_mac(!tls.no_etm)
        .extended_master_secret(!tls.no_ems)
        .psk_ke(tls.allow_no_dhe_kex)
}

/// Sets what `settings` gives on a server.
pub fn server(
    settings: &Settings,
    tls: &Tls<'_>,
    mut builder: ServerConfigBuilder,
) -> ServerConfigBuilder {
    builder = builder.protocol_versions(&settings.versions);
    if let Some(suites) = &settings.tls12_suites {
        builder = builder.tls12_cipher_suites(suites);
    }
    if let Some(suites) = &settings.tls13_suites {
        builder = builder.cipher_suites(suites);
    }
    if let Some(groups) = &settings.groups {
        if !groups.groups.is_empty() {
            builder = builder.groups(&groups.groups);
        }
        if !groups.dhe.is_empty() {
            builder = builder.dhe_groups(&groups.dhe);
        }
    }
    if let Some(schemes) = &settings.sigalgs {
        builder = builder.signature_schemes(schemes);
    }
    builder
        .encrypt_then_mac(!tls.no_etm)
        .extended_master_secret(!tls.no_ems)
        .psk_ke(tls.allow_no_dhe_kex)
        .prefer_psk_ke(tls.prefer_no_dhe_kex)
}

#[cfg(test)]
mod tests {
    use super::Tls;
    use oxi_ssl::tls::ProtocolVersion;

    fn tls<'a>(options: &[(&'static str, &'a [u8])]) -> Tls<'a> {
        let mut tls = Tls::default();
        for &(name, value) in options {
            assert!(tls.option(name, value), "{name}");
        }
        tls
    }

    #[test]
    fn protocol_flags_pick_versions() {
        let versions =
            |options: &[(&'static str, &[u8])]| tls(options).settings().map(|s| s.versions);
        assert_eq!(
            versions(&[]),
            Ok(vec![ProtocolVersion::Tls13, ProtocolVersion::Tls12])
        );
        assert_eq!(
            versions(&[("tls1_2", b"")]),
            Ok(vec![ProtocolVersion::Tls12])
        );
        assert_eq!(
            versions(&[("no_tls1_3", b"")]),
            Ok(vec![ProtocolVersion::Tls12])
        );
        assert_eq!(versions(&[("tls1_1", b"")]), Ok(vec![]));
        assert_eq!(
            versions(&[("min_protocol", b"TLSv1.3")]),
            Ok(vec![ProtocolVersion::Tls13])
        );
    }

    #[test]
    fn conflicting_flags_are_refused() {
        assert!(
            tls(&[("tls1_2", b""), ("tls1_3", b"")])
                .conflict()
                .is_some()
        );
        assert!(
            tls(&[("tls1_3", b""), ("no_tls1_3", b"")])
                .conflict()
                .is_some()
        );
        assert!(tls(&[("tls1_3", b"")]).conflict().is_none());
    }

    #[test]
    fn the_first_bad_list_is_reported() {
        let error = tls(&[("groups", b"bogus"), ("cipher", b"BOGUS")])
            .settings()
            .err();
        assert_eq!(
            error.as_deref(),
            Some("Call to SSL_CONF_cmd(-groups, bogus) failed")
        );
    }

    #[test]
    fn psk_keys_are_hex() {
        let bad = tls(&[("psk", b"zz")]).psk_key(b"Client_identity").err();
        assert_eq!(bad, Some(Some(b"Not a hex number 'zz'".to_vec())));
        let good = tls(&[("psk", b"0102")]).psk_key(b"Client_identity");
        assert!(matches!(good, Ok(Some(_))));
    }
}
