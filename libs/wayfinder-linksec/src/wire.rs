//! The bytes after the link header (design 27 §4.2 and §4.3).
//!
//! ```text
//! data     TCI(1) key_id(4) counter(4) ciphertext(inner_proto(2) ‖ payload) ICV(16)
//! control  TCI(1) kind(1) flags(1) body
//! KeyReq   target_port(1) wanted(4) req_nonce(16) fingerprint(8) | cert
//! KeyResp  req_nonce(16) resp_nonce(16) fingerprint(8) | cert
//!          port(1) key_id(4) floor(4) [want_nonce(16)] wrapped_key(32) tag(16)
//! NeedCert req_nonce(16)
//! ```
//!
//! TCI is `version:2 | E:1 | C:1 | port:3 | reserved:1`, high bits first.

use wayfinder_auth::MembershipCert;

use crate::OVERHEAD;
use crate::Refusal;

/// `dst | src | protocol`.
pub(crate) const LINK_HEADER: usize = 14;
/// TCI and PN.
pub(crate) const DATA_HEADER: usize = 9;

const ENCRYPTED: u8 = 0x20;
const CONTROL: u8 = 0x10;

const KEY_REQ: u8 = 1;
const KEY_RESP: u8 = 2;
const NEED_CERT: u8 = 3;

/// A certificate follows in place of the fingerprint.
const FLAG_CERT: u8 = 0x01;
/// The responder wants the requester's key.
const FLAG_WANT: u8 = 0x02;

/// The largest control body: a `KeyResp` with a certificate and `want`.
const MAX_CONTROL: usize = 264;

/// The TCI of a data frame sent on interface `port`.
pub(crate) fn data_tci(port: u8) -> u8 {
    ENCRYPTED | (port << 1)
}

/// How a key message names its sender.
pub(crate) enum Sender {
    Fingerprint([u8; 8]),
    Cert(MembershipCert),
}

pub(crate) struct Data<'a> {
    pub tci: u8,
    pub port: u8,
    pub key_id: u32,
    pub counter: u32,
    pub ciphertext: &'a [u8],
    pub icv: &'a [u8; 16],
}

pub(crate) struct KeyReq {
    pub target_port: u8,
    pub wanted: u32,
    pub req_nonce: [u8; 16],
    pub sender: Sender,
}

pub(crate) struct KeyResp<'a> {
    /// Everything before the wrapped key: its AAD.
    pub header: &'a [u8],
    pub req_nonce: [u8; 16],
    pub resp_nonce: [u8; 16],
    pub sender: Sender,
    pub port: u8,
    pub key_id: u32,
    pub floor: u32,
    pub want: Option<[u8; 16]>,
    pub wrapped: &'a [u8; 32],
    pub tag: &'a [u8; 16],
}

pub(crate) enum Message<'a> {
    KeyReq(KeyReq),
    KeyResp(KeyResp<'a>),
    NeedCert { req_nonce: [u8; 16] },
}

#[expect(
    clippy::large_enum_variant,
    reason = "lives on the stack for one frame, and there is no allocator to box into"
)]
pub(crate) enum Body<'a> {
    Data(Data<'a>),
    Control { port: u8, message: Message<'a> },
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], Refusal> {
        let (head, rest) = self.0.split_first_chunk::<N>().ok_or(Refusal::BadTag)?;
        self.0 = rest;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, Refusal> {
        Ok(self.array::<1>()?[0])
    }

    fn u32(&mut self) -> Result<u32, Refusal> {
        Ok(u32::from_be_bytes(*self.array()?))
    }

    fn sender(&mut self, flags: u8) -> Result<Sender, Refusal> {
        if flags & FLAG_CERT == 0 {
            return Ok(Sender::Fingerprint(*self.array()?));
        }
        let bytes = self.array::<{ MembershipCert::SERIALIZED_LEN }>()?;
        MembershipCert::from_bytes(bytes)
            .map(Sender::Cert)
            .ok_or(Refusal::BadTag)
    }
}

/// The body of a frame an Ethernet card padded to its 60-byte minimum.
const ETHERNET_MIN_BODY: usize = 46;

/// Parse a body of the link-security protocol. Every byte must be accounted
/// for, except that padding may follow a key message short enough to be padded:
/// each kind's length is fixed by its kind and flags.
pub(crate) fn parse(body: &[u8]) -> Result<Body<'_>, Refusal> {
    let mut r = Reader(body);
    let tci = r.byte()?;
    // Version 0 is the only suite, and the low bit is reserved.
    if tci & 0xC1 != 0 {
        return Err(Refusal::BadTag);
    }
    let port = (tci >> 1) & 0x07;
    if tci & CONTROL == 0 {
        if body.len() < OVERHEAD {
            return Err(Refusal::BadTag);
        }
        if tci & ENCRYPTED == 0 {
            return Err(Refusal::Downgrade);
        }
        let key_id = r.u32()?;
        let counter = r.u32()?;
        let (ciphertext, icv) = r.0.split_last_chunk::<16>().ok_or(Refusal::BadTag)?;
        return Ok(Body::Data(Data {
            tci,
            port,
            key_id,
            counter,
            ciphertext,
            icv,
        }));
    }
    if tci & ENCRYPTED != 0 {
        return Err(Refusal::BadTag);
    }
    let kind = r.byte()?;
    let flags = r.byte()?;
    let allowed = match kind {
        KEY_REQ => FLAG_CERT,
        KEY_RESP => FLAG_CERT | FLAG_WANT,
        NEED_CERT => 0,
        _ => return Err(Refusal::BadTag),
    };
    if flags & !allowed != 0 {
        return Err(Refusal::BadTag);
    }
    let message = match kind {
        KEY_REQ => Message::KeyReq(KeyReq {
            target_port: r.byte()?,
            wanted: r.u32()?,
            req_nonce: *r.array()?,
            sender: r.sender(flags)?,
        }),
        KEY_RESP => {
            let req_nonce = *r.array()?;
            let resp_nonce = *r.array()?;
            let sender = r.sender(flags)?;
            let port = r.byte()?;
            let key_id = r.u32()?;
            let floor = r.u32()?;
            let want = if flags & FLAG_WANT == 0 {
                None
            } else {
                Some(*r.array()?)
            };
            let header = &body[..body.len() - r.0.len()];
            Message::KeyResp(KeyResp {
                header,
                req_nonce,
                resp_nonce,
                sender,
                port,
                key_id,
                floor,
                want,
                wrapped: r.array()?,
                tag: r.array()?,
            })
        }
        _ => Message::NeedCert {
            req_nonce: *r.array()?,
        },
    };
    if !r.0.is_empty() && body.len() > ETHERNET_MIN_BODY {
        return Err(Refusal::BadTag);
    }
    Ok(Body::Control { port, message })
}

/// A control body being built.
pub(crate) struct Writer {
    buf: [u8; MAX_CONTROL],
    len: usize,
}

impl Writer {
    pub(crate) fn control(port: u8) -> Self {
        let mut w = Self {
            buf: [0; MAX_CONTROL],
            len: 0,
        };
        w.put(&[CONTROL | (port << 1)]);
        w
    }

    /// Append `bytes`. [`MAX_CONTROL`] holds the largest message by
    /// construction, which the exchange's size test pins.
    pub(crate) fn put(&mut self, bytes: &[u8]) {
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    fn sender(&mut self, sender: &Sender) {
        match sender {
            Sender::Fingerprint(f) => self.put(f),
            Sender::Cert(c) => self.put(&c.to_bytes()),
        }
    }
}

fn cert_flag(sender: &Sender) -> u8 {
    match sender {
        Sender::Fingerprint(_) => 0,
        Sender::Cert(_) => FLAG_CERT,
    }
}

impl KeyReq {
    pub(crate) fn write(&self, out: &mut Writer) {
        out.put(&[KEY_REQ, cert_flag(&self.sender), self.target_port]);
        out.put(&self.wanted.to_be_bytes());
        out.put(&self.req_nonce);
        out.sender(&self.sender);
    }
}

impl KeyResp<'_> {
    /// Everything before the wrapped key, which the caller appends.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write_header(
        out: &mut Writer,
        req_nonce: &[u8; 16],
        resp_nonce: &[u8; 16],
        sender: &Sender,
        port: u8,
        key_id: u32,
        floor: u32,
        want: Option<&[u8; 16]>,
    ) {
        let want_flag = if want.is_some() { FLAG_WANT } else { 0 };
        out.put(&[KEY_RESP, cert_flag(sender) | want_flag]);
        out.put(req_nonce);
        out.put(resp_nonce);
        out.sender(sender);
        out.put(&[port]);
        out.put(&key_id.to_be_bytes());
        out.put(&floor.to_be_bytes());
        if let Some(want) = want {
            out.put(want);
        }
    }
}

pub(crate) fn write_need_cert(out: &mut Writer, req_nonce: &[u8; 16]) {
    out.put(&[NEED_CERT, 0]);
    out.put(req_nonce);
}
