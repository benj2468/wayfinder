//! Which member each IP address belongs to (design 70 §3.6), and what a frame
//! says about it. The first claim holds.

use std::collections::HashMap;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::time::Duration;

use interfaces::frame::Mac;

use crate::addr::in_ipv4_range;
use crate::addr::is_computed;

/// A claim ends after this long with no traffic from the address.
const IDLE: Duration = Duration::from_secs(600);

/// The most addresses one member holds, so that none can take a subnet. It also
/// bounds the table, at this many for each member.
const PER_MEMBER: usize = 8;

const ARP: u16 = 0x0806;
const IPV4: u16 = 0x0800;
const IPV6: u16 = 0x86DD;
const ICMPV6: u8 = 58;
const SOLICITATION: u8 = 135;
const ADVERTISEMENT: u8 = 136;

/// An address a frame uses.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Asserted {
    ip: IpAddr,
    /// ARP or neighbour discovery: it tells the host whose address this is, so
    /// it claims it. A packet's source only uses it.
    claims: bool,
}

/// The EtherType and payload under any VLAN tags: Linux reads through a
/// priority tag, so the checks must too.
fn untagged(mut ethertype: u16, mut payload: &[u8]) -> (u16, &[u8]) {
    while let (0x8100 | 0x88A8, [_, _, a, b, rest @ ..]) = (ethertype, payload) {
        ethertype = u16::from_be_bytes([*a, *b]);
        payload = rest;
    }
    (ethertype, payload)
}

fn v4(b: &[u8]) -> Option<Ipv4Addr> {
    Some(<[u8; 4]>::try_from(b).ok()?.into())
}

fn v6(b: &[u8]) -> Option<Ipv6Addr> {
    Some(<[u8; 16]>::try_from(b).ok()?.into())
}

/// The ICMPv6 message in an IPv6 packet, past any extension headers.
fn icmpv6(packet: &[u8]) -> Option<&[u8]> {
    let mut next = *packet.get(6)?;
    let mut rest = packet.get(40..)?;
    loop {
        let len = match next {
            ICMPV6 => return Some(rest),
            // Hop-by-hop, routing, destination options.
            0 | 43 | 60 => (usize::from(*rest.get(1)?) + 1) * 8,
            // Authentication header.
            51 => (usize::from(*rest.get(1)?) + 2) * 4,
            // Anything else, fragments included: Linux ignores fragmented
            // neighbour discovery (RFC 6980).
            _ => return None,
        };
        next = rest[0];
        rest = rest.get(len..)?;
    }
}

/// The link-layer address option `kind` of a neighbour discovery message whose
/// options start at `at`.
fn lladdr(message: &[u8], at: usize, kind: u8) -> Option<&[u8]> {
    let mut options = message.get(at..)?;
    while let [t, len, ..] = *options {
        let len = usize::from(len) * 8;
        if len == 0 {
            return None;
        }
        if t == kind {
            return options.get(2..8);
        }
        options = options.get(len..)?;
    }
    None
}

/// The addresses a frame from `src` uses, or `None` if it names another MAC as
/// the owner of one.
pub(crate) fn asserted(src: Mac, ethertype: u16, payload: &[u8]) -> Option<Vec<Asserted>> {
    let mut out = Vec::new();
    let mut add = |ip: IpAddr, claims| out.push(Asserted { ip, claims });
    let (ethertype, p) = untagged(ethertype, payload);
    match ethertype {
        ARP if p.len() >= 28 && p[4..6] == [6, 4] => {
            if p[8..14] != src.0 {
                return None;
            }
            add(v4(&p[14..18])?.into(), true);
        }
        IPV4 if p.len() >= 20 => add(v4(&p[12..16])?.into(), false),
        IPV6 if p.len() >= 40 => {
            let source = v6(&p[8..24])?;
            let mut claims_source = false;
            if let Some(m) = icmpv6(p) {
                // The option naming the MAC, by message type, and where the
                // options start.
                let option = match m.first() {
                    Some(133) => Some((8, 1)),
                    Some(134) => Some((16, 1)),
                    Some(&SOLICITATION) => Some((24, 1)),
                    Some(&ADVERTISEMENT) => Some((24, 2)),
                    _ => None,
                };
                if let Some((at, kind)) = option {
                    let named = lladdr(m, at, kind);
                    if named.is_some_and(|n| n != src.0) {
                        return None;
                    }
                    claims_source = named.is_some() && kind == 1;
                    if m[0] == ADVERTISEMENT
                        && let Some(target) = m.get(8..24).and_then(v6)
                    {
                        add(target.into(), true);
                    }
                }
            }
            add(source.into(), claims_source);
        }
        _ => {}
    }
    Some(out)
}

/// A member's computed addresses: IPv6, and IPv4 where a range is set.
pub(crate) type Computed = (Ipv6Addr, Option<Ipv4Addr>);

/// The host's ARP request: the address asked for, and who asked.
pub(crate) fn arp_request(ethertype: u16, p: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    (ethertype == ARP && p.len() >= 28 && p[4..8] == [6, 4, 0, 1])
        .then(|| Some((v4(&p[24..28])?, v4(&p[14..18])?)))?
}

/// The ARP reply telling `asker`, at `to`, that `target` is at `mac`.
pub(crate) fn arp_reply(target: Ipv4Addr, asker: Ipv4Addr, mac: Mac, to: Mac) -> Vec<u8> {
    // Ethernet, IPv4, their address lengths, and the reply opcode.
    let mut p = vec![0, 1, 8, 0, 6, 4, 0, 2];
    p.extend(mac.0);
    p.extend(target.octets());
    p.extend(to.0);
    p.extend(asker.octets());
    p
}

/// Whether one node can own `ip`.
fn claimable(ip: IpAddr) -> bool {
    !(ip.is_unspecified() || ip.is_multicast() || ip == IpAddr::V4(Ipv4Addr::BROADCAST))
}

/// The host's neighbour solicitation for a computed address: the address asked
/// for, and who asked.
pub(crate) fn computed_lookup(ethertype: u16, payload: &[u8]) -> Option<(Ipv6Addr, Ipv6Addr)> {
    if ethertype != IPV6 {
        return None;
    }
    let m = icmpv6(payload)?;
    let target = v6(m.get(8..24)?)?;
    (m[0] == SOLICITATION && is_computed(target))
        .then(|| Some((target, v6(payload.get(8..24)?)?)))?
}

/// The IPv6 packet advertising that `target`, asked for by `asker`, is at `mac`.
pub(crate) fn advertisement(target: Ipv6Addr, asker: Ipv6Addr, mac: Mac) -> Vec<u8> {
    let mut message = vec![ADVERTISEMENT, 0, 0, 0, 0x60, 0, 0, 0];
    message.extend(target.octets());
    message.extend([2, 1]);
    message.extend(mac.0);
    let mut packet = vec![0x60, 0, 0, 0, 0, message.len() as u8, ICMPV6, 255];
    packet.extend(target.octets());
    packet.extend(asker.octets());
    let mut sum = message.len() as u32 + u32::from(ICMPV6);
    // Both halves are of even length.
    let (addresses, _) = packet[8..].as_chunks::<2>();
    let (words, _) = message.as_chunks::<2>();
    for w in addresses.iter().chain(words) {
        sum += u32::from(u16::from_be_bytes(*w));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    message[2..4].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet.extend(message);
    packet
}

/// The address table.
#[derive(Default)]
pub(crate) struct Claims {
    /// Each address's owner, and when traffic from it was last seen.
    held: HashMap<IpAddr, (Mac, Duration)>,
    /// The start of the computed IPv4 range, if one is set.
    pub(crate) range: Option<Ipv4Addr>,
}

impl Claims {
    /// Whether `ip` is in a computed range, where only the key that computes an
    /// address may use it and there is nothing to claim.
    pub(crate) fn reserved(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V6(ip) => is_computed(ip),
            IpAddr::V4(ip) => self.range.is_some_and(|r| in_ipv4_range(r, ip)),
        }
    }

    fn owner(&self, now: Duration, ip: IpAddr) -> Option<Mac> {
        let (mac, seen) = self.held.get(&ip)?;
        (now.saturating_sub(*seen) < IDLE).then_some(*mac)
    }

    fn room(&self, now: Duration, mac: Mac, more: usize) -> bool {
        let count = self
            .held
            .values()
            .filter(|(m, seen)| *m == mac && now.saturating_sub(*seen) < IDLE)
            .count();
        count + more <= PER_MEMBER
    }

    /// Judge a frame from the mesh by `src`, which is a member if `computed`
    /// is its computed addresses. `false` refuses it; otherwise its claims are
    /// recorded.
    pub(crate) fn admit(
        &mut self,
        now: Duration,
        src: Mac,
        computed: Option<Computed>,
        frame: &[Asserted],
    ) -> bool {
        let mut new = 0;
        for a in frame {
            if self.reserved(a.ip) {
                let owned = computed.is_some_and(|(v6, v4)| match a.ip {
                    IpAddr::V6(ip) => ip == v6,
                    IpAddr::V4(ip) => v4 == Some(ip),
                });
                if !owned {
                    return false;
                }
                continue;
            }
            match self.owner(now, a.ip) {
                Some(owner) if owner != src => return false,
                None if a.claims && computed.is_some() && claimable(a.ip) => new += 1,
                _ => {}
            }
        }
        if new > 0 && !self.room(now, src, new) {
            return false;
        }
        for a in frame {
            self.record(now, src, a, computed.is_some());
        }
        true
    }

    /// Record what this node's own host uses. Its word is final.
    pub(crate) fn own(&mut self, now: Duration, mac: Mac, frame: &[Asserted]) {
        for a in frame {
            let new = self.owner(now, a.ip) != Some(mac);
            // Past the limit its older claims stand, and this one is not kept.
            if !new || self.room(now, mac, 1) {
                self.record(now, mac, a, true);
            }
        }
    }

    fn record(&mut self, now: Duration, mac: Mac, a: &Asserted, member: bool) {
        if self.reserved(a.ip) || !claimable(a.ip) {
            return;
        }
        if (a.claims && member) || self.owner(now, a.ip) == Some(mac) {
            self.held.insert(a.ip, (mac, now));
        }
    }

    /// End every claim `mac` holds.
    pub(crate) fn release(&mut self, mac: Mac) {
        self.held.retain(|_, (m, _)| *m != mac);
    }

    /// Drop the claims that have been idle too long.
    pub(crate) fn expire(&mut self, now: Duration) {
        self.held
            .retain(|_, (_, seen)| now.saturating_sub(*seen) < IDLE);
    }

    pub(crate) fn clear(&mut self) {
        self.held.clear();
    }
}
