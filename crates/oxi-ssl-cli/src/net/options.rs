//! The TLS options `s_client` and `s_server` share: versions, suites,
//! groups, signature algorithms, ALPN, pre-shared keys, the key log, and
//! the `SSL_CONF` flags ADR 0012 places in 1.0.
//!
//! The list options are the oracle's `SSL_CONF_cmd` settings, applied in
//! command-line order once the options are read, so the first that fails
//! is the one reported: `Call to SSL_CONF_cmd(-cipher, BOGUS) failed`. The
//! flags that serve a server alone (`-serverpref`, `-prioritize_chacha`,
//! `-no_resumption_on_reneg`) fail that way on a client, with `<NULL>` for
//! their value, as the oracle's do, and `-named_curve`, which the oracle
//! takes for TLS 1.0 and 1.1 alone, fails for any value in either.
//!
//! `-bugs`, `-no_renegotiation`, `-no_legacy_server_connect`,
//! `-no_tx_cert_comp` and `-no_rx_cert_comp` are taken and change nothing
//! (ADR 0012): oxi-ssl has none of the workarounds `-bugs` turns on, never
//! renegotiates, and compresses no certificates.

use oxi_ssl::tls::{
    CipherSuite, ClientConfigBuilder, Connection, ExternalPsk, NamedGroup, ProtocolVersion,
    ServerConfigBuilder, SignatureScheme, Tls12CipherSuite,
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
    /// `-min_protocol`, `-max_protocol` and `-record_padding`, in order.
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
    /// `-keymatexport`: the exporter label.
    pub keymatexport: Option<&'a [u8]>,
    /// `-keymatexportlen`, which the option table holds positive.
    pub keymatexportlen: Option<&'a [u8]>,
    /// `-max_send_frag`, which the option table holds positive.
    pub max_send_frag: Option<i64>,
    /// `-split_send_frag`. It and `-max_pipelines` change nothing, as
    /// OpenSSL 4.0 dropped pipelining (SSL_CTX_set_max_send_fragment(3)),
    /// and `-read_buf` is not kept at all, but the first two are checked
    /// as it checks them.
    pub split_send_frag: Option<i64>,
    /// `-max_pipelines`.
    pub max_pipelines: Option<i64>,
    /// `-maxfraglen`, a client's, checked as it is read.
    pub maxfraglen: Option<u16>,
    /// Whether these are a server's options: the server-only `SSL_CONF`
    /// flags fail on a client.
    pub server: bool,
    /// `-strict`.
    pub strict: bool,
    /// `-nbio`: the socket does not block.
    pub nbio: bool,
    /// `-ignore_unexpected_eof`: a peer that closes without
    /// `close_notify` has closed, not failed.
    pub ignore_unexpected_eof: bool,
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
    /// `-record_padding`: the block for application data, and for
    /// handshake messages and alerts.
    pub padding: Option<(u16, u16)>,
    /// `-client_sigalgs`: the schemes a server asks a client to sign with,
    /// and those a client signs with.
    pub client_sigalgs: Option<Vec<SignatureScheme>>,
    /// `-serverpref`, a server's.
    pub server_preference: bool,
    /// `-prioritize_chacha`, a server's.
    pub prioritize_chacha: bool,
}

impl<'a> Tls<'a> {
    /// A server's options, on which the server-only `SSL_CONF` flags take.
    pub fn server() -> Self {
        Self {
            server: true,
            ..Self::default()
        }
    }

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
            "cipher"
            | "ciphersuites"
            | "groups"
            | "curves"
            | "sigalgs"
            | "min_protocol"
            | "max_protocol"
            | "record_padding"
            | "client_sigalgs"
            | "named_curve"
            | "serverpref"
            | "prioritize_chacha"
            | "no_resumption_on_reneg" => {
                self.conf.push((name, value));
            }
            "strict" => self.strict = true,
            "nbio" => self.nbio = true,
            "ignore_unexpected_eof" => self.ignore_unexpected_eof = true,
            // Accepted, changing nothing (ADR 0012).
            "bugs"
            | "no_renegotiation"
            | "no_legacy_server_connect"
            | "no_tx_cert_comp"
            | "no_rx_cert_comp" => {}
            "max_send_frag" => self.max_send_frag = Some(crate::verification::number(value)),
            "split_send_frag" => self.split_send_frag = Some(crate::verification::number(value)),
            "max_pipelines" => self.max_pipelines = Some(crate::verification::number(value)),
            "read_buf" => {}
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
            "keymatexport" => self.keymatexport = Some(value),
            "keymatexportlen" => self.keymatexportlen = Some(value),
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
            let flag = matches!(
                name,
                "serverpref" | "prioritize_chacha" | "no_resumption_on_reneg"
            );
            let ok = match name {
                "serverpref" | "prioritize_chacha" | "no_resumption_on_reneg" if !self.server => {
                    None
                }
                "serverpref" => {
                    settings.server_preference = true;
                    Some(())
                }
                "prioritize_chacha" => {
                    settings.prioritize_chacha = true;
                    Some(())
                }
                "no_resumption_on_reneg" => Some(()),
                "named_curve" => None,
                "client_sigalgs" => {
                    names::sigalgs(value).map(|list| settings.client_sigalgs = Some(list))
                }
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
                "record_padding" => record_padding(value).map(|pad| settings.padding = Some(pad)),
                "min_protocol" => Proto::from_name(value).map(|bound| min = bound),
                _ => Proto::from_name(value).map(|bound| max = bound),
            };
            if ok.is_none() {
                let value = if flag {
                    "<NULL>".into()
                } else {
                    String::from_utf8_lossy(value)
                };
                return Err(format!("Call to SSL_CONF_cmd(-{name}, {value}) failed"));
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

    /// The oracle's checks of `-max_send_frag` (512 to 2^14),
    /// `-split_send_frag` (1 to the first) and `-max_pipelines` (1 to 32),
    /// in that order, once the list options are applied.
    ///
    /// # Errors
    ///
    /// The oracle's line for the first that fails.
    pub fn fragments(&self, command: &str) -> Result<(), String> {
        let most = self.max_send_frag.unwrap_or(MAX_FRAGMENT);
        if let Some(len) = self.max_send_frag
            && !(512..=MAX_FRAGMENT).contains(&len)
        {
            return Err(format!(
                "{command}: Max send fragment size {len} is out of permitted range"
            ));
        }
        if let Some(len) = self.split_send_frag
            && !(1..=most).contains(&len)
        {
            return Err(format!(
                "{command}: Split send fragment size {len} is out of permitted range"
            ));
        }
        if let Some(count) = self.max_pipelines
            && !(1..=32).contains(&count)
        {
            return Err(format!(
                "{command}: Max pipelines {count} is out of permitted range"
            ));
        }
        Ok(())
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

    /// The block `-keymatexport` adds to the full output: the label, the
    /// length (`-keymatexportlen`, 20 by default), and the keying material
    /// in upper-case hex, or `Error` where the exporter refuses the label
    /// or the length, as the oracle prints.
    pub fn keying_material(&self, connection: &Connection) -> Vec<Vec<u8>> {
        let Some(label) = self.keymatexport else {
            return Vec::new();
        };
        let len = self.keymatexportlen.map_or(20, crate::verification::number);
        let mut lines = vec![
            b"Keying material exporter:".to_vec(),
            [b"    Label: '".as_slice(), label, b"'"].concat(),
            format!("    Length: {len} bytes").into_bytes(),
        ];
        let mut material = Zeroizing::new(Vec::new());
        let size = usize::try_from(len).unwrap_or(0);
        let exported = material.try_reserve_exact(size).is_ok() && {
            material.resize(size, 0);
            connection
                .export_keying_material(label, None, &mut material)
                .is_ok()
        };
        if exported {
            let mut line = b"    Keying material: ".to_vec();
            for byte in material.iter() {
                line.extend(format!("{byte:02X}").bytes());
            }
            lines.push(line);
        } else {
            lines.push(b"    Error".to_vec());
        }
        lines
    }
}

/// The most content in one record, 2^14.
const MAX_FRAGMENT: i64 = 1 << 14;

/// A `-record_padding` value, `N` or `N,M`: the block for application data,
/// and for handshake messages and alerts, `N` for both without `M`. Each is
/// read as C's `strtol` reads base 0 (white space, `+`, then `0x` for hex,
/// `0` for octal, or decimal, and the rest passed over), with `M` after the
/// first comma, as the oracle reads them; a sign `-`, no digit, or a block
/// over 2^14 fails.
fn record_padding(value: &[u8]) -> Option<(u16, u16)> {
    let block = |text: &[u8]| -> Option<u16> {
        let text = text.trim_ascii_start();
        let text = text.strip_prefix(b"+").unwrap_or(text);
        let (radix, digits) = match text {
            [b'0', b'x' | b'X', next, ..] if next.is_ascii_hexdigit() => (16, &text[2..]),
            [b'0', ..] => (8, text),
            _ => (10, text),
        };
        let len = digits
            .iter()
            .take_while(|&&c| char::from(c).is_digit(radix))
            .count();
        if len == 0 {
            return None;
        }
        let number = digits[..len].iter().fold(0u64, |n, &c| {
            n.saturating_mul(u64::from(radix))
                .saturating_add(u64::from(char::from(c).to_digit(radix).unwrap_or(0)))
        });
        u16::try_from(number).ok().filter(|&n| n <= 1 << 14)
    };
    let application = block(value)?;
    let handshake = match value.iter().position(|&c| c == b',') {
        Some(comma) => block(&value[comma + 1..])?,
        None => application,
    };
    Some((application, handshake))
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
    if let Some(groups) = settings.groups.as_ref().filter(|g| !g.tuples.is_empty()) {
        builder = builder
            .groups(&groups.list())
            .key_shares(&groups.key_shares);
    }
    if let Some(schemes) = &settings.sigalgs {
        builder = builder.signature_schemes(schemes);
    }
    if let Some((application, handshake)) = settings.padding {
        builder = builder.record_padding(application, handshake);
    }
    if let Some(len) = tls.max_send_frag.and_then(|len| u16::try_from(len).ok()) {
        builder = builder.max_send_fragment(len);
    }
    if let Some(len) = tls.maxfraglen {
        builder = builder.max_fragment_length(len);
    }
    if let Some(schemes) = &settings.client_sigalgs {
        builder = builder.client_signature_schemes(schemes);
    }
    // `-prefer_no_dhe_kex` changes nothing on a client: the server picks;
    // nor does `-strict`, whose checks of a client's own chain never
    // changed what 4.1.1's client sent, but for the extended certificates'
    // checks, which `s_client` sets.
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
    if let Some(groups) = settings.groups.as_ref().filter(|g| !g.tuples.is_empty()) {
        let tuples: Vec<&[NamedGroup]> = groups.tuples.iter().map(Vec::as_slice).collect();
        builder = builder.group_tuples(&tuples);
    }
    if let Some(schemes) = &settings.sigalgs {
        builder = builder.signature_schemes(schemes);
    }
    if let Some((application, handshake)) = settings.padding {
        builder = builder.record_padding(application, handshake);
    }
    if let Some(len) = tls.max_send_frag.and_then(|len| u16::try_from(len).ok()) {
        builder = builder.max_send_fragment(len);
    }
    if let Some(schemes) = &settings.client_sigalgs {
        builder = builder.client_signature_schemes(schemes);
    }
    // The client's order picks unless `-serverpref`, as OpenSSL's does.
    builder
        .server_preference(settings.server_preference)
        .prioritize_chacha(settings.prioritize_chacha)
        .strict(tls.strict)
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
    fn record_padding_reads_as_the_oracle_reads_it() {
        use super::record_padding;
        for (value, read) in [
            (&b"512"[..], Some((512, 512))),
            (b"100,7", Some((100, 7))),
            (b"0x10", Some((16, 16))),
            (b"016", Some((14, 14))),
            (b"16x", Some((16, 16))),
            (b"16x,100", Some((16, 100))),
            (b"16,32,64", Some((16, 32))),
            (b" +16", Some((16, 16))),
            (b"0x,100", Some((0, 100))),
            (b"1e3", Some((1, 1))),
            (b"16384,16384", Some((16384, 16384))),
            (b"", None),
            (b"x", None),
            (b"-1", None),
            (b"-0", None),
            (b"16,", None),
            (b",16", None),
            (b"16,x", None),
            (b"16385", None),
            (b"16,0x4001", None),
            (b"99999999999999999999", None),
        ] {
            assert_eq!(
                record_padding(value),
                read,
                "{}",
                String::from_utf8_lossy(value)
            );
        }
    }

    #[test]
    fn the_fragment_checks_run_in_the_oracle_s_order() {
        let check = |options: &[(&'static str, &[u8])]| tls(options).fragments("s_client").err();
        assert_eq!(check(&[("max_send_frag", b"512")]), None);
        assert_eq!(
            check(&[("max_pipelines", b"99"), ("max_send_frag", b"1")]).as_deref(),
            Some("s_client: Max send fragment size 1 is out of permitted range")
        );
        assert_eq!(
            check(&[("max_send_frag", b"512"), ("split_send_frag", b"1024")]).as_deref(),
            Some("s_client: Split send fragment size 1024 is out of permitted range")
        );
        assert_eq!(check(&[("split_send_frag", b"16384")]), None);
        assert_eq!(
            check(&[("max_pipelines", b"33"), ("read_buf", b"1")]).as_deref(),
            Some("s_client: Max pipelines 33 is out of permitted range")
        );
        assert_eq!(check(&[("max_pipelines", b"32")]), None);
    }

    #[test]
    fn psk_keys_are_hex() {
        let bad = tls(&[("psk", b"zz")]).psk_key(b"Client_identity").err();
        assert_eq!(bad, Some(Some(b"Not a hex number 'zz'".to_vec())));
        let good = tls(&[("psk", b"0102")]).psk_key(b"Client_identity");
        assert!(matches!(good, Ok(Some(_))));
    }
}
