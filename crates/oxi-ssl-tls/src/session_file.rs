//! Client sessions in OpenSSL's session form: the DER of the ASN.1
//! sequence `openssl s_client -sess_out` writes and `-sess_in` and `openssl
//! sess_id` read, in PEM under the label `SSL SESSION PARAMETERS`.
//!
//! The form, read from OpenSSL 4.1.1's and 3.5.10's own files with
//! `asn1parse` and `sess_id -text` (neither oracle documents it), is a
//! SEQUENCE of a format version, 1; the protocol version, 0x0303 or 0x0304;
//! the suite's two code bytes; the session ID; and the master secret, which
//! in TLS 1.3 is the resumption PSK; then fields under explicit context
//! tags, each left out when it has no value:
//!
//! | Tag | Field | `sess_id -text` |
//! |---|---|---|
//! | 1 | when the session began, in seconds since 1970 | Start Time |
//! | 2 | how many seconds it lasts | Timeout |
//! | 3 | the server's certificate, without its chain | |
//! | 4 | the session ID context, empty on a client | Session-ID-ctx |
//! | 5 | the verification result, when not 0 (OK) | Verify return code |
//! | 6 | the server name the server acknowledged | |
//! | 7 | the PSK identity hint | PSK identity hint |
//! | 8 | the PSK identity | PSK identity |
//! | 9 | the ticket's lifetime hint | TLS session ticket lifetime hint |
//! | 10 | the ticket | TLS session ticket |
//! | 13 | flags; 1 for the extended master secret | Extended master secret |
//! | 14 | TLS 1.3's `ticket_age_add` | |
//! | 15 | TLS 1.3's `max_early_data` | Max Early Data |
//! | 16 | the ALPN protocol | |
//! | 19 | the key exchange group's code point | |
//!
//! Reading takes these and passes over any other tag. A session whose
//! certificate failed verification (tag 5) is refused, since a resumption
//! would trust that server without checking it again; so is a TLS 1.2
//! session without the extended master secret, which a client here never
//! offers (RFC 7627 §5.3). The DER and PEM written hold the master secret,
//! so they come back in buffers that are wiped when dropped.

use alloc::string::String;
use alloc::vec::Vec;

use oxi_ssl_asn1::{Class, OctetString, Reader, Writer};
use oxi_ssl_hash::{Digest, Sha256};
use oxi_ssl_x509::Certificate;
use zeroize::Zeroizing;

use crate::key_schedule::ResumptionPsk;
use crate::resumption::{MAX_TICKET_LIFETIME, Session12, Ticket, Tls12Session};
use crate::tls12::prf::MasterSecret;
use crate::{CipherSuite, Error, NamedGroup, Tls12CipherSuite, UnixTime};

/// The PEM label of a session.
pub const SESSION_PEM_LABEL: &str = "SSL SESSION PARAMETERS";

/// The format version, the sequence's first field.
const FORMAT: u64 = 1;
const TLS12: u64 = 0x0303;
const TLS13: u64 = 0x0304;
/// The flag of a session with the extended master secret.
const EXTENDED_MASTER_SECRET: u64 = 1;
/// The longest session ID (RFC 5246 §7.4.1.2).
const MAX_SESSION_ID: usize = 32;

const TIME: u32 = 1;
const TIMEOUT: u32 = 2;
const PEER: u32 = 3;
const SESSION_ID_CONTEXT: u32 = 4;
const VERIFY_RESULT: u32 = 5;
const HOSTNAME: u32 = 6;
const PSK_IDENTITY: u32 = 8;
const LIFETIME_HINT: u32 = 9;
const TICKET: u32 = 10;
const FLAGS: u32 = 13;
const AGE_ADD: u32 = 14;
const MAX_EARLY_DATA: u32 = 15;
const ALPN: u32 = 16;
const GROUP: u32 = 19;

/// A client session of either version, as a session file holds it.
#[derive(Debug)]
pub enum SavedSession {
    /// A TLS 1.3 ticket.
    Tls13(Ticket),
    /// A TLS 1.2 session, by ticket or by session ID.
    Tls12(Tls12Session),
}

impl SavedSession {
    /// The session in `der`, OpenSSL's session form.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSession`] when `der` is not such a session, or one
    /// this client cannot resume: of another version, a suite or group it
    /// does not know, a master secret of the wrong length, a certificate
    /// that failed verification or does not parse, or, in TLS 1.2, without
    /// the extended master secret.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let fields = Fields::read(der).ok_or(Error::InvalidSession)?;
        match fields.version {
            TLS13 => fields.ticket13().map(Self::Tls13),
            TLS12 => fields.session12().map(Self::Tls12),
            _ => Err(Error::InvalidSession),
        }
    }

    /// The session in the first `SSL SESSION PARAMETERS` block of `pem`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSession`] when `pem` holds no such block, or as for
    /// [`from_der`](Self::from_der).
    pub fn from_pem(pem: &[u8]) -> Result<Self, Error> {
        let block = oxi_ssl_pem::decode_labeled(pem, SESSION_PEM_LABEL)
            .map_err(|_| Error::InvalidSession)?;
        Self::from_der(block.contents())
    }

    /// The session in OpenSSL's session form.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSession`] when a certificate of the session does not
    /// parse.
    pub fn to_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        match self {
            Self::Tls13(ticket) => ticket.to_der(),
            Self::Tls12(session) => session.to_der(),
        }
    }

    /// The session as PEM, as `s_client -sess_out` writes it.
    ///
    /// # Errors
    ///
    /// As for [`to_der`](Self::to_der).
    pub fn to_pem(&self) -> Result<Zeroizing<String>, Error> {
        Ok(oxi_ssl_pem::encode(SESSION_PEM_LABEL, &self.to_der()?))
    }
}

impl Ticket {
    /// The ticket in OpenSSL's session form (the module's table): the
    /// resumption PSK as the master secret, the time it was received, its
    /// lifetime, `ticket_age_add`, `max_early_data`, the ALPN protocol, the
    /// group of the full handshake, the server name the server
    /// acknowledged, and the server's end-entity certificate. OpenSSL keeps
    /// no chain, so the others are left out. The
    /// session ID, which TLS 1.3 does not use, is the SHA-256 of the
    /// ticket.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSession`] when the server's certificate does not
    /// parse as DER.
    pub fn to_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let session_id = Sha256::digest(&self.identity);
        Fields {
            version: TLS13,
            suite: self.suite.code(),
            session_id: session_id.as_ref(),
            master: self.psk.as_bytes(),
            time: self.received.0,
            timeout: u64::from(self.lifetime),
            peer: self.server_certificates.first().map(Certificate::to_der),
            verify_result: 0,
            hostname: self.server_name.as_deref().map(str::as_bytes),
            psk_identity: None,
            lifetime_hint: Some(u64::from(self.lifetime)),
            ticket: Some(&self.identity),
            flags: 0,
            age_add: Some(u64::from(self.age_add)),
            max_early_data: u64::from(self.max_early_data),
            alpn: self.alpn.as_deref(),
            group: self.group.map(NamedGroup::code),
        }
        .write()
    }

    /// The ticket as PEM, as `s_client -sess_out` writes it.
    ///
    /// # Errors
    ///
    /// As for [`to_der`](Self::to_der).
    pub fn to_pem(&self) -> Result<Zeroizing<String>, Error> {
        Ok(oxi_ssl_pem::encode(SESSION_PEM_LABEL, &self.to_der()?))
    }

    /// The TLS 1.3 ticket in `der`, OpenSSL's session form.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSession`] for a TLS 1.2 session, and as for
    /// [`SavedSession::from_der`].
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        match SavedSession::from_der(der)? {
            SavedSession::Tls13(ticket) => Ok(ticket),
            SavedSession::Tls12(_) => Err(Error::InvalidSession),
        }
    }

    /// The TLS 1.3 ticket in the first `SSL SESSION PARAMETERS` block of
    /// `pem`.
    ///
    /// # Errors
    ///
    /// As for [`from_der`](Self::from_der) and
    /// [`SavedSession::from_pem`].
    pub fn from_pem(pem: &[u8]) -> Result<Self, Error> {
        match SavedSession::from_pem(pem)? {
            SavedSession::Tls13(ticket) => Ok(ticket),
            SavedSession::Tls12(_) => Err(Error::InvalidSession),
        }
    }
}

impl Tls12Session {
    /// The session in OpenSSL's session form (the module's table): the
    /// master secret, when it was made and its lifetime, the server's
    /// session ID or the ticket with its lifetime, the server name, the
    /// PSK identity of a pre-shared-key suite, the extended master secret
    /// flag, and the server's end-entity certificate. A ticket session's
    /// session ID is the SHA-256 of its ticket (RFC 5077 §3.4 lets the
    /// client choose one).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSession`] when the server's certificate does not
    /// parse as DER.
    pub fn to_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let hashed = self.ticket.as_deref().map(Sha256::digest);
        let session_id = match &hashed {
            Some(digest) => digest.as_ref(),
            None => &self.id[..],
        };
        let state = &self.state;
        Fields {
            version: TLS12,
            suite: state.suite.code(),
            session_id,
            master: state.master.as_bytes(),
            time: state.issued.0,
            timeout: u64::from(state.lifetime),
            peer: state.peer_chain.first().map(Certificate::to_der),
            verify_result: 0,
            hostname: state.server_name.as_deref().map(str::as_bytes),
            psk_identity: state.psk_identity.as_deref(),
            lifetime_hint: self.ticket.as_ref().map(|_| u64::from(state.lifetime)),
            ticket: self.ticket.as_deref(),
            flags: EXTENDED_MASTER_SECRET,
            age_add: None,
            max_early_data: 0,
            alpn: None,
            group: None,
        }
        .write()
    }

    /// The session as PEM, as `s_client -sess_out` writes it.
    ///
    /// # Errors
    ///
    /// As for [`to_der`](Self::to_der).
    pub fn to_pem(&self) -> Result<Zeroizing<String>, Error> {
        Ok(oxi_ssl_pem::encode(SESSION_PEM_LABEL, &self.to_der()?))
    }

    /// The TLS 1.2 session in `der`, OpenSSL's session form.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSession`] for a TLS 1.3 session, and as for
    /// [`SavedSession::from_der`].
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        match SavedSession::from_der(der)? {
            SavedSession::Tls12(session) => Ok(session),
            SavedSession::Tls13(_) => Err(Error::InvalidSession),
        }
    }

    /// The TLS 1.2 session in the first `SSL SESSION PARAMETERS` block of
    /// `pem`.
    ///
    /// # Errors
    ///
    /// As for [`from_der`](Self::from_der) and
    /// [`SavedSession::from_pem`].
    pub fn from_pem(pem: &[u8]) -> Result<Self, Error> {
        match SavedSession::from_pem(pem)? {
            SavedSession::Tls12(session) => Ok(session),
            SavedSession::Tls13(_) => Err(Error::InvalidSession),
        }
    }
}

/// The fields of a session, borrowed from DER being read or from a
/// session being written.
struct Fields<'a> {
    version: u64,
    suite: u16,
    session_id: &'a [u8],
    master: &'a [u8],
    time: u64,
    timeout: u64,
    peer: Option<&'a [u8]>,
    verify_result: u64,
    hostname: Option<&'a [u8]>,
    psk_identity: Option<&'a [u8]>,
    lifetime_hint: Option<u64>,
    ticket: Option<&'a [u8]>,
    flags: u64,
    age_add: Option<u64>,
    max_early_data: u64,
    alpn: Option<&'a [u8]>,
    group: Option<u16>,
}

impl<'a> Fields<'a> {
    fn write(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let peer = match self.peer {
            Some(der) => Some(
                Reader::new(der)
                    .read_element()
                    .map_err(|_| Error::InvalidSession)?,
            ),
            None => None,
        };
        let mut w = Writer::new();
        w.sequence(|w| {
            w.write(&FORMAT);
            w.write(&self.version);
            w.write(&OctetString::new(&self.suite.to_be_bytes()));
            w.write(&OctetString::new(self.session_id));
            w.write(&OctetString::new(self.master));
            w.explicit(TIME, |w| w.write(&self.time));
            w.explicit(TIMEOUT, |w| w.write(&self.timeout));
            if let Some(peer) = &peer {
                w.explicit(PEER, |w| w.element(peer.tag(), peer.contents()));
            }
            w.explicit(SESSION_ID_CONTEXT, |w| w.write(&OctetString::new(&[])));
            if self.verify_result != 0 {
                w.explicit(VERIFY_RESULT, |w| w.write(&self.verify_result));
            }
            let octets = |w: &mut Writer, number: u32, value: Option<&[u8]>| {
                if let Some(value) = value {
                    w.explicit(number, |w| w.write(&OctetString::new(value)));
                }
            };
            octets(w, HOSTNAME, self.hostname);
            octets(w, PSK_IDENTITY, self.psk_identity);
            if let Some(hint) = self.lifetime_hint {
                w.explicit(LIFETIME_HINT, |w| w.write(&hint));
            }
            octets(w, TICKET, self.ticket);
            if self.flags != 0 {
                w.explicit(FLAGS, |w| w.write(&self.flags));
            }
            if let Some(age_add) = self.age_add {
                w.explicit(AGE_ADD, |w| w.write(&age_add));
            }
            if self.max_early_data != 0 {
                w.explicit(MAX_EARLY_DATA, |w| w.write(&self.max_early_data));
            }
            octets(w, ALPN, self.alpn);
            if let Some(group) = self.group {
                w.explicit(GROUP, |w| w.write(&u64::from(group)));
            }
        });
        Ok(Zeroizing::new(w.into_vec()))
    }

    /// The fields of `der`, or `None` when it is not one DER session.
    fn read(der: &'a [u8]) -> Option<Self> {
        let mut outer = Reader::new(der);
        let mut r = outer.read_sequence().ok()?;
        outer.finish().ok()?;
        if r.read::<u64>().ok()? != FORMAT {
            return None;
        }
        let version = r.read::<u64>().ok()?;
        let suite: [u8; 2] = r.read::<OctetString>().ok()?.as_bytes().try_into().ok()?;
        let session_id = r.read::<OctetString>().ok()?.as_bytes();
        let master = r.read::<OctetString>().ok()?.as_bytes();
        if session_id.len() > MAX_SESSION_ID {
            return None;
        }
        let mut fields = Self {
            version,
            suite: u16::from_be_bytes(suite),
            session_id,
            master,
            time: 0,
            timeout: 0,
            peer: None,
            verify_result: 0,
            hostname: None,
            psk_identity: None,
            lifetime_hint: None,
            ticket: None,
            flags: 0,
            age_add: None,
            max_early_data: 0,
            alpn: None,
            group: None,
        };
        let mut last = 0;
        while let Some(tag) = r.peek_tag().ok()? {
            let number = tag.number();
            // DER puts the tags in ascending order, each once.
            if tag.class() != Class::ContextSpecific || !tag.is_constructed() || number <= last {
                return None;
            }
            last = number;
            if number == PEER {
                // The certificate's DER is the whole of the field.
                let field = r.read_element().ok()?;
                let mut certificate = Reader::new(field.contents());
                certificate.read_element().ok()?;
                certificate.finish().ok()?;
                fields.peer = Some(field.contents());
                continue;
            }
            let mut field = r.read_explicit(number).ok()?;
            let octets =
                |field: &mut Reader<'a>| field.read::<OctetString>().ok().map(|o| o.as_bytes());
            match number {
                TIME => fields.time = field.read().ok()?,
                TIMEOUT => fields.timeout = field.read().ok()?,
                VERIFY_RESULT => fields.verify_result = field.read().ok()?,
                HOSTNAME => fields.hostname = Some(octets(&mut field)?),
                PSK_IDENTITY => fields.psk_identity = Some(octets(&mut field)?),
                LIFETIME_HINT => fields.lifetime_hint = Some(field.read().ok()?),
                TICKET => fields.ticket = Some(octets(&mut field)?),
                FLAGS => fields.flags = field.read().ok()?,
                AGE_ADD => fields.age_add = Some(field.read().ok()?),
                MAX_EARLY_DATA => fields.max_early_data = field.read().ok()?,
                ALPN => fields.alpn = Some(octets(&mut field)?),
                // A group past 16 bits names none, and the client then
                // predicts no share from it, as OpenSSL's does.
                GROUP => fields.group = u16::try_from(field.read::<u64>().ok()?).ok(),
                _ => {
                    while !field.is_empty() {
                        field.read_element().ok()?;
                    }
                }
            }
            field.finish().ok()?;
        }
        Some(fields)
    }

    /// The lifetime: the ticket's hint, else the timeout, at most seven
    /// days. A TLS 1.2 hint of 0 gives none (RFC 5077 §3.3), where TLS
    /// 1.3's says to use the ticket no more (RFC 9846 §4.6.1).
    fn lifetime(&self) -> Option<u32> {
        let hint = self
            .lifetime_hint
            .filter(|&hint| hint != 0 || self.version == TLS13);
        let lifetime = hint.unwrap_or(self.timeout);
        u32::try_from(lifetime.min(u64::from(MAX_TICKET_LIFETIME))).ok()
    }

    /// The server name, which must be UTF-8.
    fn server_name(&self) -> Result<Option<String>, Error> {
        self.hostname
            .map(|name| {
                core::str::from_utf8(name)
                    .map(String::from)
                    .map_err(|_| Error::InvalidSession)
            })
            .transpose()
    }

    /// The server's certificate, as the only one of its chain.
    fn peer_chain(&self) -> Result<Vec<Certificate>, Error> {
        if self.verify_result != 0 {
            return Err(Error::InvalidSession);
        }
        self.peer
            .map(|der| Certificate::from_der(der).map_err(|_| Error::InvalidSession))
            .into_iter()
            .collect()
    }

    fn ticket13(&self) -> Result<Ticket, Error> {
        let suite = CipherSuite::from_code(self.suite).ok_or(Error::InvalidSession)?;
        let identity = self
            .ticket
            .filter(|ticket| !ticket.is_empty())
            .ok_or(Error::InvalidSession)?;
        // A group the library has no name for is passed over, as OpenSSL's
        // client resumes under it.
        let group = self.group.and_then(NamedGroup::from_code);
        Ok(Ticket {
            server_name: self.server_name()?,
            suite,
            // A PSK not as long as the suite's hash does not convert.
            psk: ResumptionPsk::from_bytes(suite, self.master)
                .map_err(|_| Error::InvalidSession)?,
            identity: identity.to_vec(),
            age_add: u32::try_from(self.age_add.unwrap_or(0)).map_err(|_| Error::InvalidSession)?,
            lifetime: self.lifetime().ok_or(Error::InvalidSession)?,
            received: UnixTime(self.time),
            max_early_data: u32::try_from(self.max_early_data)
                .map_err(|_| Error::InvalidSession)?,
            group,
            alpn: self.alpn.map(<[u8]>::to_vec),
            record_size_limit: None,
            server_certificates: self.peer_chain()?.into(),
        })
    }

    fn session12(&self) -> Result<Tls12Session, Error> {
        let suite = Tls12CipherSuite::from_code(self.suite).ok_or(Error::InvalidSession)?;
        if self.flags & EXTENDED_MASTER_SECRET == 0 {
            return Err(Error::InvalidSession);
        }
        let master = MasterSecret::from_slice(suite, self.master).ok_or(Error::InvalidSession)?;
        let (id, ticket) = match self.ticket {
            Some(ticket) if !ticket.is_empty() => (Vec::new(), Some(ticket.to_vec())),
            Some(_) => return Err(Error::InvalidSession),
            None if self.session_id.is_empty() => return Err(Error::InvalidSession),
            None => (self.session_id.to_vec(), None),
        };
        let server_name = self.server_name()?;
        Ok(Tls12Session {
            id,
            ticket,
            state: Session12 {
                suite,
                master,
                issued: UnixTime(self.time),
                lifetime: self.lifetime().ok_or(Error::InvalidSession)?,
                server_name,
                psk_identity: self.psk_identity.map(<[u8]>::to_vec),
                peer_chain: self.peer_chain()?.into(),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use oxi_ssl_asn1::{OctetString, Writer};

    use super::{Fields, SavedSession, TLS12, TLS13};
    use crate::{Error, Ticket, Tls12CipherSuite, Tls12Session};

    /// The session `openssl s_client -tls1_2 -psk ... -psk_identity myid
    /// -sess_out` (OpenSSL 4.1.1) wrote after DHE-PSK-AES256-GCM-SHA384
    /// with `s_server -nocert -psk ... -psk_hint myhint`, 2026-12-06.
    const OPENSSL_PSK12: &str = "-----BEGIN SSL SESSION PARAMETERS-----\n\
MIIBSQIBAQICAwMEAgCrBCA+DOTYB/d6EBcBhO9feJwiqGuyKknK5TYAvyKLVs93\n\
IwQwCi3vIeaoiBj9dcdPdRmRaVbeG+QTgd417jjt3ZOi0/muD6BQRwTghb/BrV/K\n\
PI0+oQYCBGsVRXaiBAICHCCkAgQApwgEBm15aGludKgGBARteWlkqQQCAhwgqoGz\n\
BIGwJQhbo3w2ZgP3l5zHecqX0xfpCUyVSQsELgHAiaxKtn4nuJ49TlDk9/uAbII5\n\
48Wh5fVcYb8cGxaqyXAKL4gG0mwuEvoARgFfp0GZ6+3mGHTtyFRJyt9Jj2LRLmc1\n\
zNFsib94uyojP1h2SMcwbJJe13PHL9nzxcZ26oBf3FgFd1tjazHCDhWmM9OoLsaO\n\
UGylVAAtz9K/zfWda2jBXYf0M80HHQ9c/xZssxQXwT9HTDitAwIBAbMDAgEA\n\
-----END SSL SESSION PARAMETERS-----\n";

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn a_tls_1_2_session_openssl_wrote_reads_as_it_printed_it() {
        // `openssl sess_id -text` printed these fields.
        let session = Tls12Session::from_pem(OPENSSL_PSK12.as_bytes()).expect("reads");
        assert_eq!(session.suite(), Tls12CipherSuite::DhePskAes256GcmSha384);
        assert_eq!(
            session.state.master.as_bytes(),
            unhex(
                "0A2DEF21E6A88818FD75C74F7519916956DE1BE41381DE35EE38EDDD93A2D3F9AE0FA0504704E085BFC1AD5FCA3C8D3E"
            )
        );
        assert_eq!(session.state.psk_identity.as_deref(), Some(&b"myid"[..]));
        assert_eq!(session.lifetime(), 7200);
        assert_eq!(session.received().0, 0x6B15_4576);
        let ticket = session.ticket.as_deref().expect("a ticket");
        assert_eq!(ticket.len(), 176);
        assert_eq!(ticket[..4], [0x25, 0x08, 0x5b, 0xa3]);
        assert!(
            session.id.is_empty(),
            "a ticket session keeps no session ID"
        );
        assert!(
            session.server_certificates().is_empty(),
            "no certificate in PSK"
        );
        // The same tags as OpenSSL's file, less the PSK identity hint [7]
        // and the group [19], which a session here does not keep.
        let tags = |der: &[u8]| -> Vec<u32> {
            let mut outer = oxi_ssl_asn1::Reader::new(der);
            let mut fields = outer.read_sequence().expect("a SEQUENCE");
            let mut tags = Vec::new();
            while let Some(tag) = fields.peek_tag().expect("a tag") {
                if tag.class() == oxi_ssl_asn1::Class::ContextSpecific {
                    tags.push(tag.number());
                }
                fields.read_element().expect("an element");
            }
            tags
        };
        let theirs = oxi_ssl_pem::decode(OPENSSL_PSK12.as_bytes()).expect("PEM");
        assert_eq!(tags(theirs.contents()), [1, 2, 4, 7, 8, 9, 10, 13, 19]);
        assert_eq!(
            tags(&session.to_der().expect("DER")),
            [1, 2, 4, 8, 9, 10, 13]
        );
        // Written again, it reads the same; the session ID is then the
        // ticket's SHA-256 rather than the one OpenSSL drew.
        let again = Tls12Session::from_der(&session.to_der().expect("DER")).expect("reads");
        assert_eq!(
            *again.to_der().expect("DER"),
            *session.to_der().expect("DER")
        );
        assert_eq!(
            Ticket::from_pem(OPENSSL_PSK12.as_bytes()).err(),
            Some(Error::InvalidSession),
            "not TLS 1.3"
        );
    }

    /// The fields of a TLS 1.3 session with a ticket, which every refusal
    /// below changes one way.
    fn fields13<'a>(master: &'a [u8]) -> Fields<'a> {
        Fields {
            version: TLS13,
            suite: 0x1301,
            session_id: &[7; 32],
            master,
            time: 1_796_400_000,
            timeout: 7200,
            peer: None,
            verify_result: 0,
            hostname: None,
            psk_identity: None,
            lifetime_hint: Some(7200),
            ticket: Some(&[9; 40]),
            flags: 0,
            age_add: Some(5),
            max_early_data: 0,
            alpn: None,
            group: Some(0x001d),
        }
    }

    fn reads(fields: &Fields<'_>) -> Result<SavedSession, Error> {
        SavedSession::from_der(&fields.write().expect("writes"))
    }

    #[test]
    fn a_session_this_client_cannot_resume_is_refused() {
        let master = [1u8; 32];
        assert!(matches!(
            reads(&fields13(&master)),
            Ok(SavedSession::Tls13(_))
        ));
        let mut bad: Vec<(&str, Fields<'_>)> = Vec::new();
        let mut push = |name, change: fn(&mut Fields<'_>)| {
            let mut fields = fields13(&master);
            change(&mut fields);
            bad.push((name, fields));
        };
        push("a certificate that failed verification", |f| {
            f.verify_result = 18
        });
        push("an unknown suite", |f| f.suite = 0x1306);
        push("TLS 1.1", |f| f.version = 0x0302);
        push("a PSK of another length than the hash", |f| {
            f.master = &[1; 48]
        });
        push("no ticket", |f| f.ticket = None);
        push("an empty ticket", |f| f.ticket = Some(&[]));
        push("an age_add past 32 bits", |f| f.age_add = Some(1 << 32));
        for (name, fields) in &bad {
            assert_eq!(reads(fields).err(), Some(Error::InvalidSession), "{name}");
        }

        let master12 = [2u8; 48];
        let tls12 = |fields: &mut Fields<'_>| {
            fields.version = TLS12;
            fields.suite = 0xc02f;
            fields.flags = 1;
        };
        let mut fields = fields13(&master12);
        tls12(&mut fields);
        assert!(matches!(reads(&fields), Ok(SavedSession::Tls12(_))));
        fields.flags = 0;
        assert_eq!(
            reads(&fields).err(),
            Some(Error::InvalidSession),
            "without the extended master secret"
        );
        let mut fields = fields13(&master12);
        tls12(&mut fields);
        fields.ticket = None;
        fields.session_id = &[];
        assert_eq!(
            reads(&fields).err(),
            Some(Error::InvalidSession),
            "neither ticket nor session ID"
        );
        fields.session_id = &[3; 33];
        assert_eq!(
            reads(&fields).err(),
            Some(Error::InvalidSession),
            "an ID of 33 bytes"
        );
        let mut fields = fields13(&master12);
        tls12(&mut fields);
        fields.hostname = Some(&[0xff]);
        assert_eq!(
            reads(&fields).err(),
            Some(Error::InvalidSession),
            "a name not UTF-8"
        );
    }

    #[test]
    fn groups_and_lifetime_hints_read_as_openssl_s_client_resumes_them() {
        // A group the library has no name for, or one past 16 bits, is
        // none: OpenSSL's client resumes under either.
        let master = [1u8; 32];
        for group in [0x7777, 0xffff] {
            let mut fields = fields13(&master);
            fields.group = Some(group);
            match reads(&fields) {
                Ok(SavedSession::Tls13(ticket)) => assert_eq!(ticket.group, None, "{group}"),
                other => panic!("{group}: {:?}", other.err()),
            }
        }
        let mut w = Writer::new();
        w.sequence(|w| {
            w.write(&1u64);
            w.write(&TLS13);
            w.write(&OctetString::new(&[0x13, 0x01]));
            w.write(&OctetString::new(&[7; 32]));
            w.write(&OctetString::new(&master));
            w.explicit(10, |w| w.write(&OctetString::new(&[9; 40])));
            w.explicit(19, |w| w.write(&65_536u64));
        });
        assert!(matches!(
            SavedSession::from_der(&w.into_vec()),
            Ok(SavedSession::Tls13(_))
        ));
        // A TLS 1.2 lifetime hint of 0 is none and the timeout holds (RFC
        // 5077 §3.3); a TLS 1.3 one ends the ticket.
        let mut fields = fields13(&master);
        fields.lifetime_hint = Some(0);
        match reads(&fields) {
            Ok(SavedSession::Tls13(ticket)) => {
                assert_eq!(ticket.lifetime(), 0);
                // Never offered, even in the second it was received.
                assert!(!ticket.is_valid_at(ticket.received()));
            }
            other => panic!("{:?}", other.err()),
        }
        let master12 = [2u8; 48];
        let mut fields = fields13(&master12);
        fields.version = TLS12;
        fields.suite = 0xc02f;
        fields.flags = 1;
        fields.lifetime_hint = Some(0);
        assert!(
            matches!(reads(&fields), Ok(SavedSession::Tls12(session)) if session.lifetime() == 7200)
        );
        fields.lifetime_hint = Some(60);
        assert!(
            matches!(reads(&fields), Ok(SavedSession::Tls12(session)) if session.lifetime() == 60)
        );
    }

    #[test]
    fn der_that_is_not_one_session_is_refused() {
        let master = [1u8; 32];
        let good = fields13(&master).write().expect("writes");
        let mut trailing = good.to_vec();
        trailing.push(0);
        // Fields out of order, a field twice, a primitive context tag, and
        // another format version.
        let mut swapped = Writer::new();
        swapped.sequence(|w| {
            w.write(&1u64);
            w.write(&TLS13);
            w.write(&OctetString::new(&[0x13, 0x01]));
            w.write(&OctetString::new(&[7; 32]));
            w.write(&OctetString::new(&master));
            w.explicit(2, |w| w.write(&7200u64));
            w.explicit(1, |w| w.write(&0u64));
            w.explicit(10, |w| w.write(&OctetString::new(&[9; 40])));
        });
        let mut twice = Writer::new();
        twice.sequence(|w| {
            w.write(&1u64);
            w.write(&TLS13);
            w.write(&OctetString::new(&[0x13, 0x01]));
            w.write(&OctetString::new(&[7; 32]));
            w.write(&OctetString::new(&master));
            w.explicit(10, |w| w.write(&OctetString::new(&[9; 40])));
            w.explicit(10, |w| w.write(&OctetString::new(&[9; 40])));
        });
        let mut format2 = Writer::new();
        format2.sequence(|w| {
            w.write(&2u64);
            w.write(&TLS13);
            w.write(&OctetString::new(&[0x13, 0x01]));
            w.write(&OctetString::new(&[7; 32]));
            w.write(&OctetString::new(&master));
            w.explicit(10, |w| w.write(&OctetString::new(&[9; 40])));
        });
        for (name, der) in [
            ("trailing data", trailing),
            ("tags out of order", swapped.into_vec()),
            ("a tag twice", twice.into_vec()),
            ("format 2", format2.into_vec()),
            ("cut short", good[..good.len() - 1].to_vec()),
        ] {
            assert_eq!(
                SavedSession::from_der(&der).err(),
                Some(Error::InvalidSession),
                "{name}"
            );
        }
        let other_label = oxi_ssl_pem::encode("SSL SESSION", &good);
        assert_eq!(
            SavedSession::from_pem(other_label.as_bytes()).err(),
            Some(Error::InvalidSession)
        );
        // An unknown tag is passed over.
        let mut extra = Writer::new();
        extra.sequence(|w| {
            w.write(&1u64);
            w.write(&TLS13);
            w.write(&OctetString::new(&[0x13, 0x01]));
            w.write(&OctetString::new(&[7; 32]));
            w.write(&OctetString::new(&master));
            w.explicit(10, |w| w.write(&OctetString::new(&[9; 40])));
            w.explicit(17, |w| w.write(&OctetString::new(b"app data")));
        });
        assert!(SavedSession::from_der(&extra.into_vec()).is_ok());
    }
}
